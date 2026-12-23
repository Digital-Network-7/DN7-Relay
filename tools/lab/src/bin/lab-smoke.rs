//! Exercise the local lab using the same HTTPS and WSS endpoints as a client.
use std::{
    env, fs,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    process::ExitCode,
    time::Duration,
};

use dn7_protocol::{
    types::{ByteCount, RequestId, TerminalSize},
    v1::{
        Correlated, MAX_JSON_BYTES, OUTPUT_WINDOW_BYTES, Reason,
        http::{Issued, decode_issued},
        terminal::{self, Attach, ClientMessage, RelayMessage},
    },
};
use dn7_relay::{Result, config::Settings, tls, ws};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, Request, StatusCode, header, request::Builder};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

const CREATE: &[u8] = include_bytes!(
    "../../../../.deps/DN7-Core-transfer-v1/contracts/v1/fixtures/valid/request/create.json"
);

async fn dial(tls: &TlsConnector, addr: SocketAddr) -> Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    Ok(tls.connect(Ipv4Addr::LOCALHOST.into(), tcp).await?)
}

async fn api(
    tls: &TlsConnector,
    addr: SocketAddr,
    auth: &HeaderValue,
    request: Builder,
    body: &'static [u8],
    expected: StatusCode,
) -> Result<Bytes> {
    let request = request
        .header(header::HOST, addr.to_string())
        .header(header::AUTHORIZATION, auth)
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from_static(body)))?;
    let (mut sender, connection) = http1::Builder::new()
        .max_buf_size(MAX_JSON_BYTES)
        .handshake(TokioIo::new(dial(tls, addr).await?))
        .await?;
    // Drive HTTP/1 locally so the overall deadline also cancels transport work.
    let exchange = async move {
        let response = sender.send_request(request).await?;
        if response.status() != expected {
            return Err("unexpected API status".into());
        }
        let raw = Limited::new(response.into_body(), MAX_JSON_BYTES)
            .collect()
            .await?;
        Ok(raw.to_bytes())
    };
    let (body, transport) = tokio::join!(exchange, connection);
    transport?;
    body
}

async fn event(socket: &mut ws::Socket<TlsStream<TcpStream>>) -> Result<RelayMessage> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(raw))) => return Ok(terminal::decode_relay(raw.as_bytes())?),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("expected terminal event".into()),
        }
    }
}

type TerminalSocket = ws::Socket<TlsStream<TcpStream>>;

async fn output_until(
    socket: &mut TerminalSocket,
    received: &mut u64,
    expected: &[u8],
) -> Result<()> {
    let mut collected = Vec::new();
    while collected.len() < 32 * 1024 {
        let data = match socket.next().await {
            Some(Ok(Message::Binary(data))) => data,
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err("terminal stream interrupted".into()),
        };
        terminal::validate_chunk(&data)?;
        collected.extend_from_slice(&data);
        *received += data.len() as u64;
        send(
            socket,
            ClientMessage::Ack(terminal::Ack {
                consumed_bytes: ByteCount::new(*received),
            }),
        )
        .await?;
        if collected
            .windows(expected.len())
            .any(|chunk| chunk == expected)
        {
            return Ok(());
        }
    }
    Err("missing terminal output".into())
}

async fn send(socket: &mut TerminalSocket, msg: ClientMessage) -> Result<()> {
    let text = String::from_utf8(terminal::encode_client(&msg)?)?;
    socket.send(Message::text(text)).await?;
    Ok(())
}

async fn check_pty(socket: &mut TerminalSocket) -> Result<()> {
    eprintln!("PTY ready, checking initial size");
    let mut bytes = 0;
    output_until(socket, &mut bytes, b"43 137").await?;
    eprintln!("Checking PTY resize");
    send(
        socket,
        ClientMessage::Resize(TerminalSize::try_new(91, 27)?),
    )
    .await?;
    socket
        .send(Message::binary(b"stty size\r".as_slice()))
        .await?;
    output_until(socket, &mut bytes, b"27 91").await?;
    eprintln!("Checking split UTF-8");
    socket
        .send(Message::binary(b"unicode\r".as_slice()))
        .await?;
    output_until(socket, &mut bytes, "\x1b[32m第七网络\x1b[0m".as_bytes()).await?;
    socket.send(Message::binary(b"wait\r".as_slice())).await?;
    output_until(socket, &mut bytes, b"Interrupt me").await?;
    eprintln!("Checking interrupt");
    socket.send(Message::binary(vec![3])).await?;
    timeout(
        Duration::from_secs(4),
        output_until(socket, &mut bytes, b"SIGINT"),
    )
    .await??;

    eprintln!("Checking exit status");
    socket.send(Message::binary(b"exit\r".as_slice())).await?;
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(data))) => {
                terminal::validate_chunk(&data)?;
                bytes += data.len() as u64;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Text(text))) => {
                let reply = terminal::decode_relay(text.as_bytes())?;
                if matches!(
                    reply,
                    RelayMessage::Closed(terminal::Closed {
                        reason: Reason::Exit,
                        exit_code: Some(7)
                    })
                ) {
                    break;
                }

                return Err("missing process status".into());
            }
            _ => return Err("terminal exited without status".into()),
        }
    }
    println!("pty.read={bytes}");
    Ok(())
}

async fn run(dir: &Path, pty: bool) -> Result<()> {
    let cfg = Settings::read(dir)?;
    let addr: SocketAddr = fs::read_to_string(dir.join("api.addr"))?.parse()?;
    let endpoints = [cfg.terminal, cfg.admin, cfg.control];
    if addr.port() == 0
        || endpoints.contains(&addr)
        || endpoints
            .into_iter()
            .chain([addr])
            .any(|a| a.ip() != Ipv4Addr::LOCALHOST)
        || cfg.web_origin != format!("https://{addr}")
    {
        return Err("invalid lab endpoints".into());
    }
    let tls = tls::client(dir, "web-ca", None)?;
    let token = fs::read_to_string(dir.join("api.token"))?;
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid lab token".into());
    }
    let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))?;
    auth.set_sensitive(true);
    let post = Request::post("/api/v1/sessions")
        .header("Idempotency-Key", Uuid::new_v4().to_string())
        .header(header::CONTENT_TYPE, "application/json");
    let issued = decode_issued(&api(&tls, addr, &auth, post, CREATE, StatusCode::CREATED).await?)?;

    let session_id = issued.session_id;
    let mut socket = attach(&cfg, &tls, issued, pty).await?;
    if pty {
        return check_pty(&mut socket).await;
    }
    let delete = Request::delete(format!("/api/v1/sessions/{session_id}"));
    api(&tls, addr, &auth, delete, b"", StatusCode::NO_CONTENT).await?;
    match event(&mut socket).await? {
        RelayMessage::Closed(terminal::Closed {
            reason: Reason::Revoked,
            exit_code: None,
        }) => Ok(()),
        _ => Err("expected revocation".into()),
    }
}

/// Only the disposable integration harness sends a live Server response on
/// stdin. There is no token in the process arguments, log, or filesystem.
async fn issued_pty(dir: &Path) -> Result<()> {
    use tokio::io::AsyncReadExt;
    let cfg = Settings::read(dir)?;
    if cfg.terminal.ip() != Ipv4Addr::LOCALHOST || cfg.web_origin != dn7_relay_lab::WEB_ORIGIN {
        return Err("invalid loopback endpoints".into());
    }
    let mut raw = Vec::new();
    tokio::io::stdin()
        .take(MAX_JSON_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .await?;
    let issued = decode_issued(&raw)?;
    let tls = tls::client(dir, "web-ca", None)?;
    let mut socket = attach(&cfg, &tls, issued, true).await?;
    check_pty(&mut socket).await
}

async fn attach(
    cfg: &Settings,
    tls: &TlsConnector,
    issued: Issued,
    pty: bool,
) -> Result<TerminalSocket> {
    // The issuer cannot override the deployment's terminal destination.
    if !cfg.permits(&issued.relay_url)
        || issued.expires_at.unix_millis() <= chrono::Utc::now().timestamp_millis()
    {
        return Err("unapproved or expired assignment".into());
    }
    let io = dial(tls, cfg.terminal).await?;
    let mut socket = ws::connect(io, &issued.relay_url, Some(&cfg.web_origin)).await?;
    let request_id = RequestId::try_from(Uuid::new_v4())?;
    let session_id = issued.session_id;
    let attach = ClientMessage::Attach(Correlated {
        request_id,
        payload: Attach {
            session_id,
            ticket: issued.ticket,
        },
    });
    let text = String::from_utf8(terminal::encode_client(&attach)?)?;
    drop(attach);
    socket.send(Message::text(text)).await?;
    let response = event(&mut socket).await?;
    if pty && let RelayMessage::Error(failure) = &response {
        eprintln!("Setup refused: {:?}", failure.payload.code());
    }
    let RelayMessage::Ready(ready) = response else {
        return Err("expected ready".into());
    };
    if ready.request_id != request_id
        || ready.payload.session_id != session_id
        || ready.payload.terminal != TerminalSize::try_new(137, 43)?
        || ready.payload.output_window_bytes.get() != OUTPUT_WINDOW_BYTES
    {
        return Err("incorrect ready response".into());
    }

    Ok(socket)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let (dir, pty, live) = match args.as_slice() {
        [dir] => (dir, false, false),
        [arg, dir] if arg == "--pty" => (dir, true, false),
        [arg, dir] if arg == "--issued" => (dir, true, true),
        _ => {
            eprintln!("usage: lab-smoke [--pty|--issued] <directory>");
            return ExitCode::FAILURE;
        }
    };
    let check = async {
        if live {
            issued_pty(Path::new(dir)).await
        } else {
            run(Path::new(dir), pty).await
        }
    };
    match timeout(Duration::from_secs(30), check).await {
        Ok(Ok(())) => {
            println!("session.ready 137x43 window={OUTPUT_WINDOW_BYTES}");
            if pty {
                println!("OpenSSH: stty 43 137 -> 27 91, UTF-8, ANSI, SIGINT, exit 7");
            } else {
                println!("session.closed revoked");
            }
            ExitCode::SUCCESS
        }
        _ => {
            // Underlying errors may include HTTP or WebSocket payloads.
            eprintln!("Lab smoke test failed. Check lab settings and service readiness.");
            ExitCode::FAILURE
        }
    }
}
