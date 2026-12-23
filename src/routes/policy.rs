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
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, UnixTime},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use crate::tls::directory::{Directory, check_label};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    relay_id: RelayId,
    instance_id: InstanceId,
    standby: SocketAddr,
    control: SocketAddr,
    admin: SocketAddr,
    max_standby: usize,
    #[serde(deserialize_with = "crate::config::objects")]
    peers: Vec<Pin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    peer_id: PeerId,
    certificate: String,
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

pub(super) fn load(path: &Path) -> Result<(Listeners<()>, Identity, Admission)> {
    let mut dir = Directory::open(path)?;
    let raw = dir.bytes("routes.json")?;
    let config: Config = crate::config::object(&raw)?;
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
    for pin in config.peers {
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
