//! Strict node settings. Paths for credentials are relative to this directory.
use crate::Result;
use dn7_protocol::types::RelayId;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::Path};

// Serde's struct visitor can also accept positional sequences. Require
// objects at every configuration boundary, preserving duplicate keys for
// the original typed deserializer to reject.
pub(crate) fn object<'a, T: Deserialize<'a>>(raw: &'a [u8]) -> Result<T> {
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err("expected a configuration object".into());
    }
    Ok(serde_json::from_slice(raw)?)
}
#[cfg(unix)]
pub(crate) fn objects<'de, D, T>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let rows = Vec::<&'de serde_json::value::RawValue>::deserialize(d)?;
    rows.into_iter()
        .map(|row| object(row.get().as_bytes()).map_err(serde::de::Error::custom))
        .collect()
}
#[cfg(unix)]
pub(crate) fn optional<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = <&'de serde_json::value::RawValue>::deserialize(d)?;
    object(value.get().as_bytes())
        .map(Some)
        .map_err(serde::de::Error::custom)
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub relay_id: RelayId,
    pub terminal: SocketAddr,
    pub admin: SocketAddr,
    pub control: SocketAddr,
    pub web_origin: String,
    pub max_sessions: usize,
}

impl Settings {
    pub fn read(dir: &Path) -> Result<Self> {
        let raw = std::fs::read(dir.join("node.json"))?;
        if raw.len() > 16 * 1024 {
            return Err("oversized node settings".into());
        }
        let cfg: Self = object(&raw).map_err(|_| "invalid node settings")?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn validate(&self) -> Result<()> {
        let addresses = [self.terminal, self.admin, self.control];
        if !self.admin.ip().is_loopback()
            || addresses
                .iter()
                .any(|a| a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast())
            || self.terminal == self.admin
            || self.terminal == self.control
            || self.control == self.admin
            || !(1..=128).contains(&self.max_sessions)
        {
            return Err("invalid listener, control address or session limit".into());
        }
        let origin = self
            .web_origin
            .strip_prefix("https://")
            .ok_or("expected HTTPS origin")?;
        let authority: http::uri::Authority = origin.parse().map_err(|_| "invalid origin")?;
        let suffix = origin
            .strip_prefix(authority.host())
            .ok_or("ambiguous origin")?;
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':').ok_or("bad port")?;
            if !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<std::num::NonZeroU16>().is_err()
            {
                return Err("invalid origin port".into());
            }
        }
        if authority.host().is_empty() || origin.contains('*') || origin.contains(['@', '%']) {
            return Err("invalid origin authority".into());
        }
        Ok(())
    }

    /// A deployment authorizes an exact endpoint, not a suffix or redirect.
    pub fn permits(&self, url: &str) -> bool {
        url == format!("wss://{}/ws/v1/terminal", self.terminal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn valid() -> Settings {
        serde_json::from_str(r#"{"relay_id":"79cf8a56-fc36-4583-9b19-09296e9ac863","web_origin":"https://web.example.invalid","terminal":"127.0.0.1:7443","control":"127.0.0.1:8443","admin":"127.0.0.1:9090","max_sessions":32}"#).unwrap()
    }
    #[test]
    fn environment_allowlist_is_separate_from_url_shape() {
        let cfg = valid();
        assert!(cfg.validate().is_ok());
        assert!(cfg.permits("wss://127.0.0.1:7443/ws/v1/terminal"));
        for url in [
            "wss://another.example.invalid/ws/v1/terminal",
            "wss://127.0.0.1:7444/ws/v1/terminal",
            "wss://127.0.0.1:7443/ws/v1/terminal?token=x",
            "ws://127.0.0.1:7443/ws/v1/terminal",
        ] {
            assert!(!cfg.permits(url));
        }
    }
    #[test]
    fn reject_public_admin_or_ambiguous_origins() {
        let mut cfg = valid();
        cfg.admin = "0.0.0.0:9000".parse().unwrap();
        assert!(cfg.validate().is_err());
        for value in [
            "http://localhost",
            "https://a@b",
            "https://host/",
            "https://host:0",
            "https://*/x",
            "https://*",
            "https://host:65536",
            "https://host:abc",
            "https://host:+80",
        ] {
            cfg = valid();
            cfg.web_origin = value.to_string();
            assert!(cfg.validate().is_err());
        }
    }
}
