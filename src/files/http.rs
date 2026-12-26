//! One HTTP/1.1 exchange per authenticated data connection. No redirects,
//! pipelining, cookie authentication, content negotiation or chunked bodies.
use super::{Fault, Outcome};
use dn7_protocol::transfer::v1::{MAX_BYTES, Operation, Redeem, Ticket, TransferId};
use std::time::Duration;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};
use zeroize::Zeroizing;

const JSON: &str = "application/json";
const RAW: &str = "application/octet-stream";
const STALL: Duration = Duration::from_secs(30);

pub(super) enum Action {
    Options,
    Transfer {
        request: Redeem,
        length: Option<u64>,
    },
}

fn route(path: &str) -> Option<(TransferId, Operation)> {
    let id = path.rsplit_once('/')?.1.parse().ok()?;
    let op = [Operation::List, Operation::Download, Operation::Upload]
        .into_iter()
        .find(|op| op.route(id) == path)?;
    Some((id, op))
}

fn parse(bytes: &[u8], host: &str, origin: &str) -> Option<Action> {
    if !bytes.ends_with(b"\r\n\r\n") || bytes.len() > MAX_BYTES {
        return None;
    }
    // httparse also accepts LF line endings. Authorize a single, strict
    // grammar here so each field has one interpretation.
    if bytes.iter().enumerate().any(|(i, &b)| match b {
        b'\n' => i == 0 || bytes[i - 1] != b'\r',
        b'\r' => bytes.get(i + 1) != Some(&b'\n'),
        _ => false,
    }) {
        return None;
    }
    let mut slots = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut slots);
    if req.parse(bytes).ok()? != httparse::Status::Complete(bytes.len()) || req.version != Some(1) {
        return None;
    }
    let (transfer_id, operation) = route(req.path?)?;
    let mut headers = http::HeaderMap::new();
    for field in req.headers.iter() {
        let name = http::HeaderName::from_bytes(field.name.as_bytes()).ok()?;
        let value = http::HeaderValue::from_bytes(field.value).ok()?;
        if headers.insert(name, value).is_some() {
            return None;
        }
    }
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    if get("host")? != host
        || get("origin")? != origin
        || [
            "cookie",
            "cookie2",
            "proxy-authorization",
            "transfer-encoding",
            "content-encoding",
            "content-range",
            "range",
            "if-range",
            "expect",
            "trailer",
            "upgrade",
            "idempotency-key",
            "x-csrf-token",
            "te",
            "access-control-request-private-network",
        ]
        .iter()
        .any(|k| headers.contains_key(*k))
    {
        return None;
    }
    if let Some(value) = headers.get("connection")
        && !matches!(
            value.to_str().ok()?.to_ascii_lowercase().as_str(),
            "close" | "keep-alive"
        )
    {
        return None;
    }
    let length = match headers.get("content-length") {
        None => None,
        Some(h) => {
            let text = h.to_str().ok()?;
            let value = text.parse::<u64>().ok()?;
            if text != value.to_string() {
                return None;
            }
            Some(value)
        }
    };
    if req.method? == "OPTIONS" {
        if get("access-control-request-method")? != operation.method()
            || headers.contains_key("authorization")
            || length.unwrap_or_default() != 0
            || headers.contains_key("content-type")
        {
            return None;
        }
        let mut auth = false;
        let mut content = false;
        for k in get("access-control-request-headers")?.split(',') {
            match k.trim().to_ascii_lowercase().as_str() {
                "authorization" if !auth => auth = true,
                "content-type" if !content && operation == Operation::Upload => content = true,
                _ => return None,
            }
        }
        return (auth && (operation != Operation::Upload || content)).then_some(Action::Options);
    }
    if req.method? != operation.method()
        || headers.contains_key("access-control-request-method")
        || headers.contains_key("access-control-request-headers")
    {
        return None;
    }
    if operation == Operation::Upload {
        if length.is_none() || !get("content-type")?.eq_ignore_ascii_case(RAW) {
            return None;
        }
    } else if length.unwrap_or_default() != 0 || headers.contains_key("content-type") {
        return None;
    }
    let ticket = Ticket::from_header(get("authorization")?).ok()?;
    Some(Action::Transfer {
        request: Redeem {
            operation,
            transfer_id,
            ticket,
        },
        length,
    })
}

pub(super) struct Exchange<S> {
    io: S,
    origin: String,
    // Bytes already received in the last TLS record with the headers.
    prefix: bytes::Bytes,
    responded: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Exchange<S> {
    pub(super) fn new(io: S, origin: String) -> Self {
        Self {
            io,
            origin,
            prefix: bytes::Bytes::new(),
            responded: false,
        }
    }
    pub(super) async fn request(&mut self, host: &str) -> Outcome<Action> {
        let mut input = Zeroizing::new(vec![0u8; MAX_BYTES]);
        let mut n = 0;
        while n < MAX_BYTES {
            let start = n.saturating_sub(3);
            let read = self
                .io
                .read(&mut input[n..])
                .await
                .map_err(|_| Fault::Invalid)?;
            if read == 0 {
                return Err(Fault::Invalid);
            }
            n += read;
            if let Some(split) = input[start..n].windows(4).position(|p| p == b"\r\n\r\n") {
                let end = start + split + 4;
                let action = parse(&input[..end], host, &self.origin).ok_or(Fault::Invalid)?;
                let max = match &action {
                    Action::Transfer {
                        length: Some(n), ..
                    } => *n,
                    _ => 0,
                };
                if (n - end) as u64 > max {
                    return Err(Fault::Invalid);
                }
                self.prefix = bytes::Bytes::copy_from_slice(&input[end..n]);
                return Ok(action);
            }
        }
        Err(Fault::Invalid)
    }
    pub(super) async fn block(&mut self, n: usize) -> Outcome<Vec<u8>> {
        if n == 0 || n > dn7_protocol::transfer::v1::BLOCK_BYTES {
            return Err(Fault::Invalid);
        }
        let mut block = vec![0; n];
        let prior = n.min(self.prefix.len());
        block[..prior].copy_from_slice(&self.prefix.split_to(prior));
        if prior < n {
            timeout(STALL, self.io.read_exact(&mut block[prior..]))
                .await
                .map_err(|_| Fault::Failed)?
                .map_err(|_| Fault::Failed)?;
        }
        Ok(block)
    }
    async fn headers(
        &mut self,
        status: &str,
        kind: &str,
        len: u64,
        id: Option<TransferId>,
    ) -> Outcome<()> {
        if self.responded {
            return Err(Fault::Failed);
        }
        self.responded = true;
        let mut text = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: no-store, no-transform\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nAccess-Control-Allow-Origin: {}\r\nVary: Origin\r\n",
            self.origin
        );
        if status.starts_with("204 ") {
            text.push_str("Access-Control-Allow-Methods: GET, PUT, OPTIONS\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\n");
        } else {
            text.push_str(&format!("Content-Type: {kind}\r\nContent-Length: {len}\r\nAccess-Control-Expose-Headers: Content-Length, Content-Type, X-DN7-Transfer-Id, Content-Encoding, Content-Range\r\n"));
            if let Some(id) = id {
                text.push_str(&format!("X-DN7-Transfer-Id: {id}\r\n"));
            }
        }
        text.push_str("\r\n");
        self.send(text.as_bytes()).await
    }
    pub(super) async fn options(&mut self) -> Outcome<()> {
        self.headers("204 No Content", JSON, 0, None).await
    }
    pub(super) async fn download(&mut self, id: TransferId, len: u64) -> Outcome<()> {
        self.headers("200 OK", RAW, len, Some(id)).await
    }
    pub(super) async fn json(&mut self, id: TransferId, bytes: &[u8]) -> Outcome<()> {
        self.headers("200 OK", JSON, bytes.len() as u64, Some(id))
            .await?;
        self.send(bytes).await
    }
    pub(super) async fn send(&mut self, data: &[u8]) -> Outcome<()> {
        timeout(STALL, async {
            self.io.write_all(data).await?;
            self.io.flush().await
        })
        .await
        .map_err(|_| Fault::Failed)?
        .map_err(|_| Fault::Failed)
    }
    pub(super) async fn finish(mut self, result: Outcome<()>) {
        if let Err(error) = result
            && !self.responded
        {
            let (status, code) = match error {
                Fault::Invalid => ("400 Bad Request", "invalid_request"),
                Fault::Denied | Fault::RenewalDenied => ("403 Forbidden", "transfer_denied"),
                Fault::Failed => ("409 Conflict", "transfer_failed"),
                Fault::AtCapacity | Fault::Unavailable => {
                    ("503 Service Unavailable", "transfer_unavailable")
                }
            };
            let body = format!(r#"{{"error":{{"code":"{code}"}}}}"#);
            if self
                .headers(status, JSON, body.len() as u64, None)
                .await
                .is_ok()
            {
                let _ = self.send(body.as_bytes()).await;
            }
        }
        // Partial downloads close short. Never append an error to binary data.
        let _ = self.io.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HOST: &str = "127.0.0.1:17445";
    const WEB: &str = "https://localhost:5173";
    const ID: &str = "3b2c96cd-5d27-41bb-b47e-f91c146a0d09";
    const AUTH: &str =
        "Authorization: Bearer dn7f1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n";
    fn head(method: &str, op: &str, extra: &str) -> String {
        format!(
            "{method} /transfer/v1/{op}/{ID} HTTP/1.1\r\nHost: {HOST}\r\nOrigin: {WEB}\r\n{extra}\r\n"
        )
    }
    fn put(n: u64) -> String {
        head(
            "PUT",
            "upload",
            &format!("{AUTH}Content-Type: application/octet-stream\r\nContent-Length: {n}\r\n"),
        )
    }
    fn accepted(data: &str) -> bool {
        parse(data.as_bytes(), HOST, WEB).is_some()
    }

    #[test]
    fn route_and_authorization_are_single_and_canonical() {
        let valid = head("GET", "list", AUTH);
        assert!(accepted(&valid));
        assert!(accepted(&head("GET", "download", AUTH)));
        assert!(accepted(&put(0)));
        for (from, to) in [
            ("GET", "HEAD"),
            ("list", "upload"),
            ("list", "list/.."),
            ("list", "%6cist"),
            ("list", "download?session=123"),
            ("HTTP/1.1", "HTTP/1.0"),
            (" HTTP", "? HTTP"),
            ("GET /", "GET https://127.0.0.1:17445/"),
            ("3b2c", "3B2C"),
            ("dn7f1_", "dn7t1_"),
            ("Bearer ", "Bearer  "),
            (AUTH, ""),
            ("\r\n", "\n"),
            (HOST, "localhost:17445"),
            (WEB, "https://localhost:5173.invalid"),
            (WEB, "null"),
        ] {
            assert!(
                !accepted(&valid.replace(from, to)),
                "accepted replacement of {from}"
            );
        }
        for extra in [
            "ORIGIN: https://localhost:5173",
            "hOSt: 127.0.0.1:17445",
            "Cookie: session=x",
            "Proxy-Authorization: Bearer fixture",
            "Range: bytes=0-1",
            "Content-Range: bytes 1-3/9",
            "Content-Length: 1",
            "Transfer-Encoding: chunked",
            "Content-Encoding: identity",
            "Connection: upgrade",
            "Expect: 100-continue",
            "TE: trailers",
            "X-CSRF-Token: x",
            " trailer",
            "Access-Control-Request-Method: GET",
        ] {
            assert!(
                !accepted(&head("GET", "list", &format!("{AUTH}{extra}\r\n"))),
                "{extra}"
            );
        }
        assert!(!accepted(&head("GET", "list", &AUTH.repeat(2))));
        assert!(!accepted(&valid.repeat(2)));
        assert!(!accepted(&head(
            "GET",
            "list",
            &format!("{AUTH}Ignored: {}\r\n", "x".repeat(MAX_BYTES))
        )));
        assert!(!accepted(&head(
            "GET",
            "list",
            &format!(
                "{AUTH}{}",
                (0..63).map(|n| format!("x-{n}: y\r\n")).collect::<String>()
            )
        )));
    }
    #[test]
    fn exact_upload_size_and_preflight() {
        for bad in [
            "",
            "-1",
            "+3",
            "00",
            "1.5",
            "1, 2",
            "3\r\nContent-Length: 3",
            "18446744073709551616",
        ] {
            assert!(!accepted(
                &put(3).replace("Length: 3", &format!("Length: {bad}"))
            ))
        }
        assert!(!accepted(&put(3).replace("Content-Length: 3\r\n", "")));
        assert!(!accepted(
            &put(3).replace("application/octet-stream", "text/plain")
        ));
        let pre = head(
            "OPTIONS",
            "upload",
            "Access-Control-Request-Method: PUT\r\nAccess-Control-Request-Headers: authorization,Content-Type\r\n",
        );
        assert!(accepted(&pre));
        for bad in [
            pre.replace(": PUT", ": GET"),
            pre.replace("Content-Type", "Cookie"),
            pre.replace("authorization,", ""),
            pre.replace(",Content-Type", ""),
            pre.replace("Origin:", &format!("{AUTH}Origin:")),
        ] {
            assert!(!accepted(&bad));
        }
        assert!(accepted(&head(
            "OPTIONS",
            "download",
            "Access-Control-Request-Method: GET\r\nAccess-Control-Request-Headers: AUTHORIZATION\r\n"
        )));
    }

    #[tokio::test]
    async fn split_headers_and_first_body_preserve_bytes_and_short_source_fails() {
        let (mut client, io) = tokio::io::duplex(7);
        let mut exchange = Exchange::new(io, WEB.into());
        let tx = async {
            client.write_all(put(13).as_bytes()).await.unwrap();
            client.write_all(b"\x00\xff\r\n\r\nAB1234").await.unwrap();
            client.shutdown().await.unwrap()
        };
        let rx = async {
            assert!(matches!(
                exchange.request(HOST).await,
                Ok(Action::Transfer {
                    length: Some(13),
                    ..
                })
            ));
            assert_eq!(exchange.block(2).await.unwrap(), b"\x00\xff");
            assert_eq!(exchange.block(7).await.unwrap(), b"\r\n\r\nAB1");
            assert_eq!(exchange.block(4).await, Err(Fault::Failed));
        };
        tokio::join!(tx, rx);
        let (mut client, io) = tokio::io::duplex(8192);
        client
            .write_all(format!("{}X", put(0)).as_bytes())
            .await
            .unwrap();
        let mut exchange = Exchange::new(io, WEB.into());
        assert!(matches!(exchange.request(HOST).await, Err(Fault::Invalid)));
    }

    #[tokio::test]
    async fn incomplete_download_never_appends_an_error_or_leaks_any_headers() {
        let (mut client, io) = tokio::io::duplex(8192);
        let mut exchange = Exchange::new(io, WEB.into());
        exchange.download(ID.parse().unwrap(), 10).await.unwrap();
        exchange.send(b"abc").await.unwrap();
        exchange.finish(Err(Fault::Failed)).await;
        let mut data = String::new();
        client.read_to_string(&mut data).await.unwrap();
        let (head, body) = data.split_once("\r\n\r\n").unwrap();
        assert_eq!(body, "abc");
        assert!(head.contains("Content-Length: 10\r\n"));
        assert!(head.contains(&format!("X-DN7-Transfer-Id: {ID}")));
        assert!(head.contains(&format!("Access-Control-Allow-Origin: {WEB}")));
        assert!(!head.contains("Content-Encoding:"));
        assert!(!head.contains("Allow-Credentials"));
        assert!(!data.contains("dn7f1_"));
    }
}
