//! WebSocket upgrades over pre-authenticated TLS transports.
mod frames;

use dn7_protocol::admission::v1 as admission;
use dn7_protocol::handshake::{self, PREFLIGHT_PATH, Peer};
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

pub use dn7_protocol::handshake::{CONTROL_PATH, TERMINAL_PATH};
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
    // Browser URL serializers omit the default WSS port. Only the terminal
    // listener has a browser peer, and its authority comes from SocketAddr.
    // Derive the only other spelling from that address. Core still checks
    // the complete request including duplicate Host and exact Origin.
    let expected = if origin.is_some()
        && path == TERMINAL_PATH
        && let Some(ip) = host.strip_suffix(":443")
        && request
            .headers()
            .get(http::header::HOST)
            .is_some_and(|h| h.as_bytes() == ip.as_bytes())
        && !ip.contains('%')
        && host
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| a.to_string() == host)
    {
        ip
    } else {
        host
    };
    handshake::valid(
        request,
        expected,
        path,
        origin.map_or(Peer::Machine, Peer::Browser),
    )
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
    connect_exact(io, url, origin, route(origin), false)
        .await
        .map(|(socket, _)| socket)
}

pub(crate) async fn control<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    url: &str,
    path: &'static str,
) -> Result<(Socket<S>, bool), Rejected> {
    if !matches!(
        path,
        CONTROL_PATH
            | dn7_protocol::transfer::v1::CONTROL_PATH
            | dn7_protocol::route::v1::CONTROL_PATH
            | dn7_protocol::network::v1::CONTROL_PATH
            | dn7_protocol::metering::v1::CONTROL_PATH
    ) {
        return Err(Rejected);
    }
    connect_exact(io, url, None, path, admission::supported(path)).await
}

pub(crate) async fn preflight<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
) -> Result<Socket<S>, Rejected> {
    connect_exact(
        io,
        &format!("wss://api.dn7.cn{PREFLIGHT_PATH}"),
        None,
        PREFLIGHT_PATH,
        false,
    )
    .await
    .map(|(socket, _)| socket)
}

async fn connect_exact<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    io: S,
    url: &str,
    origin: Option<&str>,
    path: &str,
    offer: bool,
) -> Result<(Socket<S>, bool), Rejected> {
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
    if offer {
        request.headers_mut().insert(
            admission::HEADER,
            http::HeaderValue::from_static(admission::VERSION),
        );
    }
    let terminal = origin.is_some();
    let mut limits = config(terminal);
    if path == dn7_protocol::network::v1::CONTROL_PATH {
        let max = dn7_protocol::network::v1::MAX_BYTES;
        limits = limits.max_message_size(Some(max)).max_frame_size(Some(max));
    }
    let upgrade = client_async_with_config(
        request,
        frames::Guard::new(io, false, terminal),
        Some(limits),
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
    Ok((socket, admission::negotiate(h, offer).ok_or(Rejected)?))
}

#[cfg(test)]
mod tests;
