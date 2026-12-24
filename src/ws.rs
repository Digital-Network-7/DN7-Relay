//! WebSocket upgrades over pre-authenticated TLS transports.
mod frames;

use base64::{Engine, engine::general_purpose::STANDARD};
use dn7_protocol::v1::{MAX_BINARY_BYTES, MAX_JSON_BYTES};
use http::{HeaderMap, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Duration, timeout},
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{
        client::IntoClientRequest,
        handshake::server::{ErrorResponse, Request, Response},
        protocol::WebSocketConfig,
    },
};

pub const TERMINAL_PATH: &str = "/ws/v1/terminal";
pub const CONTROL_PATH: &str = "/relay/v1/control";
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

pub type Socket<S> = WebSocketStream<frames::Guard<S>>;

/// Keep handshake errors opaque. HTTP errors can contain peer-supplied secrets.
#[derive(Debug, thiserror::Error)]
#[error("WebSocket upgrade rejected")]
pub struct Rejected;

fn route(origin: Option<&str>) -> &'static str {
    if origin.is_some() {
        TERMINAL_PATH
    } else {
        CONTROL_PATH
    }
}

fn config(terminal: bool) -> WebSocketConfig {
    let limit = if terminal {
        MAX_BINARY_BYTES
    } else {
        MAX_JSON_BYTES
    };
    WebSocketConfig::default()
        .read_buffer_size(8192)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_BINARY_BYTES)
        .max_frame_size(Some(limit))
        .max_message_size(Some(limit))
}

fn single(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all(name).iter().count() == 1
}

fn valid(request: &Request, host: &str, path: &str, origin: Option<&str>) -> bool {
    let h = request.headers();
    let uri = request.uri();
    uri.scheme().is_none()
        && uri.authority().is_none()
        && uri.query().is_none()
        && (origin.is_some() || !h.contains_key("sec-websocket-extensions"))
        && uri.path() == path
        && h.get_all("host")
            .iter()
            .map(|v| v.as_bytes())
            .eq([host.as_bytes()])
        && h.get_all("origin")
            .iter()
            .map(|v| v.as_bytes())
            .eq(origin.map(str::as_bytes))
        && [
            "connection",
            "upgrade",
            "sec-websocket-key",
            "sec-websocket-version",
        ]
        .iter()
        .all(|name| single(h, name))
        && STANDARD.decode_slice(&h["sec-websocket-key"], &mut [0; 16]) == Ok(16)
        && [
            "authorization",
            "proxy-authorization",
            "cookie",
            "idempotency-key",
            "content-length",
            "transfer-encoding",
            "sec-websocket-protocol",
        ]
        .iter()
        .all(|name| !h.contains_key(*name))
}

/// A browser must match the exact Origin. The mTLS control channel has no Origin.
pub async fn accept<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    host: &str,
    path: &str,
    origin: Option<&str>,
) -> Result<Socket<S>, Rejected> {
    if path != route(origin) {
        return Err(Rejected);
    }
    accept_exact(io, host, path, origin).await
}

pub(crate) async fn standby<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    host: &str,
) -> Result<Socket<S>, Rejected> {
    accept_exact(io, host, dn7_protocol::route::v1::STANDBY_PATH, None).await
}

async fn accept_exact<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    host: &str,
    path: &str,
    origin: Option<&str>,
) -> Result<Socket<S>, Rejected> {
    if host.is_empty() || origin == Some("") {
        return Err(Rejected);
    }
    // Browsers advertise extensions by default. Never echo an offer.
    #[allow(clippy::result_large_err)]
    let check = |request: &Request, response: Response| {
        if valid(request, host, path, origin) {
            Ok(response)
        } else {
            let mut denied = ErrorResponse::new(None);
            *denied.status_mut() = StatusCode::FORBIDDEN;
            Err(denied)
        }
    };
    let terminal = origin.is_some();
    let upgrade = accept_hdr_async_with_config(
        frames::Guard::new(io, true, terminal),
        check,
        Some(config(terminal)),
    );
    timeout(UPGRADE_TIMEOUT, upgrade)
        .await
        .map_err(|_| Rejected)?
        .map_err(|_| Rejected)
}

/// The caller verifies the destination allowlist before dialing and supplies TLS.
/// No redirect handling, credentials, subprotocols or compression.
pub async fn connect<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    url: &str,
    origin: Option<&str>,
) -> Result<Socket<S>, Rejected> {
    connect_exact(io, url, origin, route(origin)).await
}

pub(crate) async fn control<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    url: &str,
    path: &'static str,
) -> Result<Socket<S>, Rejected> {
    if !matches!(
        path,
        CONTROL_PATH
            | dn7_protocol::transfer::v1::CONTROL_PATH
            | dn7_protocol::route::v1::CONTROL_PATH
            | dn7_protocol::metering::v1::CONTROL_PATH
    ) {
        return Err(Rejected);
    }
    connect_exact(io, url, None, path).await
}

pub(crate) async fn preflight<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
) -> Result<Socket<S>, Rejected> {
    connect_exact(
        io,
        "wss://api.dn7.cn/relay/v1/preflight",
        None,
        "/relay/v1/preflight",
    )
    .await
}

async fn connect_exact<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    url: &str,
    origin: Option<&str>,
    path: &str,
) -> Result<Socket<S>, Rejected> {
    let authority = url
        .strip_prefix("wss://")
        .and_then(|rest| rest.strip_suffix(path))
        .ok_or(Rejected)?;
    let addr: http::uri::Authority = authority.parse().map_err(|_| Rejected)?;
    let suffix = authority.strip_prefix(addr.host()).ok_or(Rejected)?;
    if addr.host().is_empty() || authority.contains(['@', '%', '*']) || origin == Some("") {
        return Err(Rejected);
    }
    if !suffix.is_empty() {
        let port = suffix.strip_prefix(':').ok_or(Rejected)?;
        if !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<std::num::NonZeroU16>().is_err()
        {
            return Err(Rejected);
        }
    }
    let mut request = url.into_client_request().map_err(|_| Rejected)?;
    if let Some(expected) = origin {
        request
            .headers_mut()
            .insert("origin", expected.parse().map_err(|_| Rejected)?);
    }
    let terminal = origin.is_some();
    let upgrade = client_async_with_config(
        request,
        frames::Guard::new(io, false, terminal),
        Some(config(terminal)),
    );
    let (socket, response) = timeout(UPGRADE_TIMEOUT, upgrade)
        .await
        .map_err(|_| Rejected)?
        .map_err(|_| Rejected)?;
    let h = response.headers();
    if h.contains_key("sec-websocket-extensions")
        || h.contains_key("sec-websocket-protocol")
        || !["connection", "upgrade", "sec-websocket-accept"]
            .iter()
            .all(|name| single(h, name))
    {
        return Err(Rejected);
    }
    Ok(socket)
}

#[cfg(test)]
mod tests;
