//! Policy for a single locally provisioned node. This stage deliberately
//! limits both the control address and all allowed SSH services to loopback.
//! No DNS resolution, arbitrary destinations or browser-provided keys.
use crate::{
    Result,
    config::Settings,
    ssh::{Login, Method, ObservedKey, Policy},
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use dn7_protocol::{
    ErrorCode::{self, AuthInvalidGrant, SshAuthenticationFailed},
    types::{DeviceId, IdentityId, RelayId},
    v1::control::{Accepted, HostKeyPolicy, Target},
};
use russh::keys::{Algorithm, PublicKey};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU16,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::net::UnixStream;
mod files;
mod limits;

/// Safe CLI boundary for an enrolled metering role. No remote frames,
/// filesystem details or account references are included.
#[derive(Debug, thiserror::Error)]
#[error("Relay stopped. The enrolled service or its metering authority is unavailable.")]
pub struct MeteredServiceStopped;
pub(crate) use files::FileNode;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provision {
    relay_id: RelayId,
    instance_id: String,
    #[serde(deserialize_with = "crate::config::objects")]
    bindings: Vec<Binding>,
    #[serde(default, deserialize_with = "crate::config::optional")]
    budget_simulation: Option<limits::Simulation>,
    #[serde(default)]
    online_metering: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    device_id: DeviceId,
    identity_id: IdentityId,
    device_version: u64,
    port: NonZeroU16,
    username: String,
    fingerprint: String,
    public_key: String,
    budget_ref: String,
}

struct Entry {
    binding: Binding,
    public: Arc<PublicKey>,
}

impl Entry {
    fn matches(&self, grant: &Accepted) -> bool {
        let Target::PublicSsh { host, port } = &grant.target;
        let HostKeyPolicy::Pinned {
            algorithm,
            fingerprint,
        } = &grant.host_key_policy
        else {
            return false;
        };
        let expected = &self.binding;
        grant.identity_id == expected.identity_id
            && grant.device_id == expected.device_id
            && grant.config_version.get() == expected.device_version
            && host == "127.0.0.1"
            && *port == expected.port
            && grant.budget_ref == expected.budget_ref
            && algorithm == "ssh-ed25519"
            && fingerprint == &expected.fingerprint
    }
}

#[derive(Clone)]
pub struct LocalNode {
    entries: Arc<HashMap<DeviceId, Entry>>,
    owner: u32,
    socket: PathBuf,
    signer_id: (u64, u64),
    instance: uuid::Uuid,
    books: crate::usage::LocalBooks,
}

fn protected_file(dir: &Path, name: &str, uid: u32) -> Result<()> {
    let meta = dir.join(name).symlink_metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || meta.len() == 0
        || meta.len() > 256 * 1024
    {
        return Err("node files must be private, bounded regular files".into());
    }
    Ok(())
}

impl LocalNode {
    pub fn load(dir: &Path) -> Result<(Settings, Self)> {
        Self::load_role(dir, false, false)
    }
    pub(crate) fn load_role(dir: &Path, files: bool, metered: bool) -> Result<(Settings, Self)> {
        let meta = dir.symlink_metadata()?;
        let uid = meta.uid();
        if !meta.is_dir()
            || meta.mode() & 0o077 != 0
            || uid != nix::unistd::geteuid().as_raw()
            || uid == 0
        {
            return Err("private node directory required".into());
        }
        if files {
            protected_file(dir, "files.json", uid)?;
        } else if !matches!(dir.join("files.json").symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound)
        {
            return Err("separate file role required".into());
        }
        protected_file(dir, "node.json", uid)?;
        let settings = Settings::read(dir)?;
        if [settings.terminal, settings.control, settings.admin]
            .iter()
            .any(|addr| addr.ip() != Ipv4Addr::LOCALHOST)
            || !matches!(
                settings.web_origin.as_str(),
                "https://localhost" | "https://localhost:5173"
            )
        {
            return Err("local control and browser endpoints required".into());
        }
        for name in [
            "instance.id",
            "instance.der",
            "instance.key",
            "control-ca.der",
            "terminal.der",
            "terminal.key",
            "admission.json",
        ] {
            protected_file(dir, name, uid)?;
        }
        for name in [
            "api.token",
            "test-user.key",
            "ssh-target.json",
            "control.key",
            "api.key",
            "relay.json",
            "transfer.json",
            "routes.json",
            "metering.json",
            "standby.key",
            "standby.der",
            "control.der",
            "account.json",
        ] {
            match dir.join(name).symlink_metadata() {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => return Err("mixed role directory".into()),
            }
        }
        let provision: Provision = crate::config::object(&fs::read(dir.join("admission.json"))?)?;
        if provision.online_metering != metered
            || (metered && provision.budget_simulation.is_some())
        {
            return Err("inconsistent authorization mode".into());
        }
        if provision.relay_id != settings.relay_id
            || !uuid::Uuid::parse_str(&provision.instance_id).is_ok_and(|id| {
                id.get_version_num() == 4 && id.to_string() == provision.instance_id
            })
            || provision.instance_id != fs::read_to_string(dir.join("instance.id"))?
            || provision.bindings.is_empty()
            || provision.bindings.len() > 1024
        {
            return Err("invalid node registration".into());
        }
        let instance = uuid::Uuid::parse_str(&provision.instance_id)?;
        let mut entries = HashMap::new();
        for binding in provision.bindings {
            let pin = binding
                .fingerprint
                .strip_prefix("SHA256:")
                .and_then(|fp| STANDARD_NO_PAD.decode(fp).ok());
            let public = PublicKey::from_openssh(&binding.public_key)?;
            if !(1..=9_007_199_254_740_991).contains(&binding.device_version)
                || binding.username.is_empty()
                || binding.username.len() > 64
                || binding
                    .username
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                || binding.port.get() < 1024
                || [settings.control, settings.terminal, settings.admin]
                    .iter()
                    .any(|a| a.port() == binding.port.get())
                || public.algorithm() != Algorithm::Ed25519
                || pin.is_none_or(|p| p.len() != 32)
                || binding.budget_ref.is_empty()
                || binding.budget_ref.len() > 128
                || !binding.budget_ref.bytes().all(|b| b.is_ascii_graphic())
                || entries
                    .insert(
                        binding.device_id,
                        Entry {
                            binding,
                            public: Arc::new(public),
                        },
                    )
                    .is_some()
            {
                return Err("invalid node binding".into());
            }
        }
        let books = match provision.budget_simulation {
            Some(simulation) => simulation.books(instance, &entries)?,
            None => crate::usage::LocalBooks::new(instance)?,
        };
        let socket = dir.join("signer.sock");
        let signer = socket.symlink_metadata()?;
        if !signer.file_type().is_socket() || signer.uid() != uid || signer.mode() & 0o077 != 0 {
            return Err("dedicated signer required".into());
        }
        Ok((
            settings,
            Self {
                entries: Arc::new(entries),
                books,
                instance,
                owner: uid,
                socket,
                signer_id: (signer.dev(), signer.ino()),
            },
        ))
    }

    /// All callers receive a handle to the same per-boot ledger and buckets.
    pub fn books(&self) -> crate::usage::LocalBooks {
        self.books.clone()
    }

    pub fn instance(&self) -> uuid::Uuid {
        self.instance
    }

    /// Reserve a provisioned boot once. A new process needs a fresh
    /// certificate, registration and directory even after a crash.
    pub fn claim(&self) -> Result<()> {
        claim(self.socket.parent().ok_or("invalid signer path")?)
    }

    fn entry(&self, grant: &Accepted) -> std::result::Result<&Entry, ErrorCode> {
        self.entries
            .get(&grant.device_id)
            .filter(|e| e.matches(grant))
            .ok_or(AuthInvalidGrant)
    }
}

/// Reserve this instance once for its configured role. Keep the durable
/// marker on abnormal exits so a restart cannot assume a prior identity.
pub(crate) fn claim(dir: &Path) -> Result<()> {
    fs::OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(dir.join("instance.claimed"))?
        .sync_all()?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

impl Policy for LocalNode {
    async fn destination(&self, grant: &Accepted) -> std::result::Result<SocketAddr, ErrorCode> {
        let port = self.entry(grant)?.binding.port;
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port.get())))
    }
    async fn identity(&self, grant: &Accepted) -> std::result::Result<Login, ErrorCode> {
        self.login(self.entry(grant)?).await
    }
    async fn observe(&self, _: &Accepted, _: &ObservedKey) {
        // This provisioned deployment has no online key enrollment path.
    }
}

impl LocalNode {
    async fn login(&self, entry: &Entry) -> std::result::Result<Login, ErrorCode> {
        let signer = self
            .socket
            .symlink_metadata()
            .map_err(|_| SshAuthenticationFailed)?;
        if !signer.file_type().is_socket()
            || signer.uid() != self.owner
            || signer.mode() & 0o077 != 0
            || (signer.dev(), signer.ino()) != self.signer_id
        {
            return Err(SshAuthenticationFailed);
        }
        let stream = UnixStream::connect(&self.socket)
            .await
            .map_err(|_| SshAuthenticationFailed)?;
        if stream
            .peer_cred()
            .map_err(|_| SshAuthenticationFailed)?
            .uid()
            != self.owner
        {
            return Err(SshAuthenticationFailed);
        }
        Ok(Login {
            username: entry.binding.username.clone(),
            method: Method::Signer {
                key: entry.public.clone(),
                stream,
            },
        })
    }
}

/// Claim the identity only after checking the complete enrollment. A
/// metered boot starts the business service inside the meter's lifetime.
pub async fn run(directory: &Path, metering: Option<&Path>) -> Result<()> {
    use crate::{metering::Config, runtime, ssh::Ssh, tls::Identity};
    let (settings, node) = LocalNode::load_role(directory, false, metering.is_some())?;
    let identity = Identity::load(directory)?;
    let config = metering
        .map(|path| Config::load(path, directory, &settings, node.instance()))
        .transpose()?;
    node.claim()?;
    let original = node.books();
    let start = |books| runtime::run(settings, identity, Ssh(node), books);
    match config {
        Some(meter) => meter
            .run(start)
            .await
            .map_err(|_| MeteredServiceStopped.into()),
        None => start(original).await,
    }
}
