//! Explicit, ephemeral policy for the restricted OpenSSH fixture only.
use dn7_protocol::{
    ErrorCode,
    v1::{
        control::{Accepted, HostKeyPolicy, Target},
        http,
    },
};
use dn7_relay::ssh::{Login, Method, ObservedKey, Policy};
use russh::keys::{Algorithm, PrivateKey};
use serde::Deserialize;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    port: NonZeroU16,
    username: String,
    fingerprint: String,
    #[serde(skip)]
    key: PathBuf,
}
impl Fixture {
    pub fn read(dir: &Path) -> dn7_relay::Result<Self> {
        let mut info: Self = serde_json::from_slice(&fs::read(dir.join("ssh-target.json"))?)?;
        if info.port.get() < 1024
            || info.username.is_empty()
            || info.username == "root"
            || !info.fingerprint.starts_with("SHA256:")
            || info.fingerprint.len() != 50
        {
            return Err("invalid isolated host profile".into());
        }
        info.key = dir.join("test-user.key");
        Ok(info)
    }

    pub(crate) fn target(&self) -> Target {
        Target::PublicSsh {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port: self.port,
        }
    }
    pub(crate) fn pin(&self) -> HostKeyPolicy {
        HostKeyPolicy::Pinned {
            algorithm: "ssh-ed25519".into(),
            fingerprint: self.fingerprint.clone(),
        }
    }
    fn validate(&self, grant: &Accepted) -> Result<(), ErrorCode> {
        let template = http::decode_request(crate::issuer::PROFILE)
            .map_err(|_| ErrorCode::AuthInvalidGrant)?;
        if grant.target != self.target()
            || grant.host_key_policy != self.pin()
            || grant.identity_id != template.identity_id
            || grant.device_id != template.device_id
            || grant.purpose != template.purpose
            || grant.config_version.get() != 1
            || grant.budget_ref != "lab-budget"
        {
            return Err(ErrorCode::AuthInvalidGrant);
        }
        Ok(())
    }
}
impl Policy for Fixture {
    async fn destination(&self, grant: &Accepted) -> Result<SocketAddr, ErrorCode> {
        self.validate(grant)?;
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port.get())))
    }
    async fn identity(&self, grant: &Accepted) -> Result<Login, ErrorCode> {
        self.validate(grant)?;
        let file = self.key.clone();
        let key = tokio::task::spawn_blocking(move || {
            let stat = fs::symlink_metadata(&file).ok()?;
            if !stat.is_file() || stat.permissions().mode() & 0o077 != 0 || stat.len() > 8192 {
                return None;
            }
            let bytes = Zeroizing::new(fs::read(file).ok()?);
            let key = PrivateKey::from_openssh(&*bytes).ok()?;
            (key.algorithm() == Algorithm::Ed25519 && !key.is_encrypted()).then_some(key)
        })
        .await
        .ok()
        .flatten()
        .ok_or(ErrorCode::SshAuthenticationFailed)?;
        Ok(Login {
            username: self.username.clone(),
            method: Method::Key(Arc::new(key)),
        })
    }
    async fn observe(&self, _grant: &Accepted, _key: &ObservedKey) {
        // Lab pins are approved by its offline launcher, never updated over SSH.
    }
}
