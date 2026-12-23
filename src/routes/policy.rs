//! Dedicated, single-boot standby identity. There is no SSH target, signing
//! socket, web origin or terminal authorization in this role.
use crate::{
    Result,
    runtime::Listeners,
    tls::{
        self, Identity,
        validity::{Role, Window},
    },
};
use dn7_protocol::{
    route::v1::{InstanceId, PeerId, Route},
    types::RelayId,
};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

// Pinning and WebPKI authentication are mandatory. The client label is an
// additional provisioning check, so swapping two valid files fails at boot.
fn check_label(leaf: &CertificateDer<'_>, expected: &str) -> Result<()> {
    let (_, certificate) = x509_parser::parse_x509_certificate(leaf)?;
    let mut names = certificate.subject().iter_common_name();
    if names.next().and_then(|name| name.as_str().ok()) != Some(expected) || names.next().is_some()
    {
        return Err("unexpected standby client label".into());
    }
    Ok(())
}

const MAX_FILE: u64 = 256 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config<'a> {
    relay_id: RelayId,
    instance_id: InstanceId,
    standby: SocketAddr,
    control: SocketAddr,
    admin: SocketAddr,
    max_standby: usize,
    #[serde(borrow)]
    peers: Vec<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    peer_id: PeerId,
    certificate: String,
}

struct Directory<'a> {
    path: &'a Path,
    owner: u32,
    names: HashSet<String>,
    public_keys: HashSet<Vec<u8>>,
}
impl<'a> Directory<'a> {
    fn open(path: &'a Path) -> Result<Self> {
        let meta = path.symlink_metadata()?;
        let owner = nix::unistd::geteuid().as_raw();
        if !meta.is_dir() || owner == 0 || meta.uid() != owner || meta.mode() & 0o077 != 0 {
            return Err("private standby directory required".into());
        }
        Ok(Self {
            path,
            owner,
            names: HashSet::new(),
            public_keys: HashSet::new(),
        })
    }
    fn bytes(&mut self, name: &str) -> Result<Vec<u8>> {
        if !self.names.insert(name.into()) || name.contains('/') || name.starts_with('.') {
            return Err("unexpected role material".into());
        }
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(self.path.join(name))?;
        let meta = reader.metadata()?;
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.nlink() != 1
            || meta.mode() & 0o077 != 0
            || !(1..=MAX_FILE).contains(&meta.len())
        {
            return Err("invalid standby role material".into());
        }
        let mut data = Vec::new();
        reader.take(MAX_FILE + 1).read_to_end(&mut data)?;
        if data.len() as u64 != meta.len() {
            return Err("changed standby material".into());
        }
        Ok(data)
    }
    fn cert(&mut self, name: &str, role: Role) -> Result<(CertificateDer<'static>, Window)> {
        let bytes = self.bytes(name)?;
        let (window, key) = Window::read(&bytes, role)?;
        if !self.public_keys.insert(key) {
            return Err("role key reuse".into());
        }
        Ok((CertificateDer::from(bytes), window))
    }
    fn store(&mut self, name: &str) -> Result<(RootCertStore, Window)> {
        let (cert, window) = self.cert(name, Role::Root)?;
        let mut ca = RootCertStore::empty();
        ca.add(cert)?;
        Ok((ca, window))
    }
    fn key(&mut self, name: &str) -> Result<PrivateKeyDer<'static>> {
        Ok(PrivatePkcs8KeyDer::from(self.bytes(name)?).into())
    }
    fn check(self) -> Result<()> {
        for item in fs::read_dir(self.path)? {
            let name = item?.file_name();
            if !name.to_str().is_some_and(|s| self.names.contains(s)) {
                return Err("mixed or already claimed role".into());
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Peer {
    pub(super) id: PeerId,
    pub(super) valid: Window,
}

#[derive(Clone)]
pub(super) struct Admission {
    relay: RelayId,
    instance: InstanceId,
    pins: Arc<HashMap<Vec<u8>, Peer>>,
    pub(super) valid: Window,
}
impl Admission {
    pub(super) fn peer(&self, chain: &[CertificateDer<'_>]) -> Option<Peer> {
        let [leaf] = chain else { return None };
        self.pins
            .get(leaf.as_ref())
            .copied()
            .filter(|peer| peer.valid.live())
    }
    pub(super) fn permits(&self, peer: Peer, route: Route) -> bool {
        self.valid.live()
            && peer.valid.live()
            && self.relay == route.relay_id
            && self.instance == route.instance_id
            && peer.id == route.peer_id
    }
}

// Serde also accepts structs from positional arrays unless we explicitly
// require an object. Preserve the raw input so duplicate fields remain errors.
fn object<'a, T: Deserialize<'a>>(raw: &'a [u8]) -> Result<T> {
    if !raw.trim_ascii_start().starts_with(b"{") {
        return Err("expected a standby configuration object".into());
    }
    Ok(serde_json::from_slice(raw)?)
}

pub(super) fn load(path: &Path) -> Result<(Listeners<()>, Identity, Admission)> {
    let mut dir = Directory::open(path)?;
    let raw = dir.bytes("routes.json")?;
    let config: Config<'_> = object(&raw)?;
    let endpoints = [config.control, config.standby, config.admin];
    if !(1..=128).contains(&config.max_standby)
        || !(1..=256).contains(&config.peers.len())
        || endpoints
            .iter()
            .any(|addr| addr.ip() != Ipv4Addr::LOCALHOST || addr.port() < 1024)
        || endpoints.into_iter().collect::<HashSet<_>>().len() != 3
    {
        return Err("invalid standby configuration".into());
    }
    let (control, control_life) = dir.store("control-ca.der")?;
    let (standby, standby_life) = dir.store("standby-ca.der")?;
    let (controller, controller_life) = dir.cert("control.der", Role::Server)?;
    let (instance, instance_life) = dir.cert("instance.der", Role::Client)?;
    check_label(&instance, &format!("{}.instance", config.instance_id))?;
    let (server, server_life) = dir.cert("standby.der", Role::Server)?;
    let valid = control_life
        .intersect(controller_life)
        .intersect(standby_life)
        .intersect(instance_life)
        .intersect(server_life);
    let provider = Arc::new(default_provider());
    let control_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(control.clone()), provider.clone())
            .build()?;
    control_verifier.verify_client_cert(&instance, &[], UnixTime::now())?;
    let control_server =
        WebPkiServerVerifier::builder_with_provider(Arc::new(control.clone()), provider.clone())
            .build()?;
    control_server.verify_server_cert(
        &controller,
        &[],
        &config.control.ip().into(),
        &[],
        UnixTime::now(),
    )?;
    let server_verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(standby.clone()), provider.clone())
            .build()?;
    server_verifier.verify_server_cert(
        &server,
        &[],
        &config.standby.ip().into(),
        &[],
        UnixTime::now(),
    )?;
    let peer_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(standby.clone()), provider).build()?;
    let mut pins = HashMap::new();
    for source in config.peers {
        let pin: Pin = object(source.get().as_bytes())?;
        if pin.certificate != format!("{}.der", pin.peer_id) {
            return Err("unapproved peer certificate path".into());
        }
        let (leaf, life) = dir.cert(&pin.certificate, Role::Client)?;
        peer_verifier.verify_client_cert(&leaf, &[], UnixTime::now())?;
        check_label(&leaf, &format!("{}.peer", pin.peer_id))?;
        let peer = Peer {
            id: pin.peer_id,
            valid: valid.intersect(life),
        };
        pins.insert(leaf.to_vec(), peer);
    }
    let identity = Identity {
        terminal: tls::from_server(server, dir.key("standby.key")?, Some(standby))?,
        control: tls::from_client(control, Some((instance, dir.key("instance.key")?)))?,
    };
    dir.check()?;
    let settings = Listeners {
        data: config.standby,
        admin: config.admin,
        control: config.control,
        control_pin: Some(controller),
        limit: config.max_standby,
        policy: (),
    };
    let admission = Admission {
        relay: config.relay_id,
        instance: config.instance_id,
        pins: Arc::new(pins),
        valid,
    };
    Ok((settings, identity, admission))
}
