//! Test authorization and a simulated endpoint.
pub mod api;
pub mod issuer;
pub mod openssh;
pub mod setup;
pub mod sim;
pub fn arguments() -> Result<(std::path::PathBuf, Option<openssh::Fixture>)> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [dir] => Ok((dir.into(), None)),
        [flag, dir] if flag == "--openssh" => {
            Ok((dir.into(), Some(openssh::Fixture::read(Path::new(dir))?)))
        }
        _ => Err("expected [--openssh] <lab directory>".into()),
    }
}

use dn7_relay::{Result, config::Settings};
use std::{net::SocketAddr, path::Path};

/// Convert lab ticket dates at millisecond precision without a local timezone.
pub fn timestamp_after(duration: std::time::Duration) -> Result<dn7_protocol::types::UtcTimestamp> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let time = SystemTime::now()
        .checked_add(duration)
        .ok_or("invalid expiry")?;
    let ms = i64::try_from(time.duration_since(UNIX_EPOCH)?.as_millis())?;
    Ok(dn7_protocol::types::UtcTimestamp::from_unix_millis(ms)?)
}

pub const WEB_ORIGIN: &str = "https://localhost:5173";

pub fn lab_settings(dir: &Path) -> Result<(Settings, SocketAddr)> {
    let cfg = Settings::read(dir)?;
    let api: SocketAddr = std::fs::read_to_string(dir.join("api.addr"))?
        .trim()
        .parse()?;
    if cfg.relay_id.to_string() != setup::RELAY_ID
        || [cfg.admin, cfg.control, cfg.terminal, api]
            .iter()
            .any(|a| a.ip() != std::net::Ipv4Addr::LOCALHOST)
        || api.port() == 0
        || (cfg.web_origin != format!("https://{api}") && cfg.web_origin != WEB_ORIGIN)
        || [cfg.admin, cfg.control, cfg.terminal].contains(&api)
    {
        return Err("invalid isolated lab environment".into());
    }
    Ok((cfg, api))
}
pub mod authority;
