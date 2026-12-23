//! Local, single-boot metering enrollment. The operator caps logical
//! forwarding permits independently from account grants.
use crate::{
    Result,
    config::Settings,
    tls::{
        self,
        directory::{Directory, check_label},
        validity::{Role, Window},
    },
    usage::pacing::{Node, Rate},
};
use dn7_protocol::{
    metering::v1::{InstanceId, Open},
    types::{ByteCount, RelayId},
};
use rustls::{
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, UnixTime},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    control: SocketAddr,
    relay_id: RelayId,
    instance_id: InstanceId,
    node_bps: u32,
    node_burst_bytes: ByteCount,
    forwarding_bytes: ByteCount,
    lifetime_ms: NonZeroU32,
}

pub(crate) struct Config {
    pub(super) address: SocketAddr,
    pub(super) request: Open,
    pub(super) tls: TlsConnector,
    pub(super) pin: CertificateDer<'static>,
    pub(super) valid: Window,
    pub(super) node: Node,
}

impl Config {
    pub(crate) fn load(
        path: &Path,
        business: &Path,
        settings: &Settings,
        instance: Uuid,
    ) -> Result<Self> {
        let mut dir = Directory::open(path)?;
        let v: Enrollment = crate::config::object(&dir.bytes("metering.json")?)?;
        if v.control.ip() != Ipv4Addr::LOCALHOST
            || v.control.port() < 1024
            || [settings.control, settings.admin, settings.terminal].contains(&v.control)
            || v.relay_id != settings.relay_id
            || *v.instance_id.value().as_uuid() != instance
            || v.forwarding_bytes.get() == 0
        {
            return Err("unbound metering role".into());
        }
        let node = Node {
            rate: Rate::new(v.node_bps.into(), v.node_burst_bytes.get())?,
            forwarding_bytes: v.forwarding_bytes.get(),
            expires: Instant::now() + Duration::from_millis(v.lifetime_ms.get().into()),
        };
        let (ca, root) = dir.store("control-ca.der")?;
        let (pin, server) = dir.cert("control.der", Role::Server)?;
        let (leaf, client) = dir.cert("instance.der", Role::Client)?;
        check_label(&leaf, &format!("{}.meter", v.instance_id))?;
        dir.forbid_keys(
            business,
            &["terminal.der", "control-ca.der", "instance.der"],
        )?;
        let provider = Arc::new(default_provider());
        let trust = Arc::new(ca.clone());
        WebPkiServerVerifier::builder_with_provider(trust.clone(), provider.clone())
            .build()?
            .verify_server_cert(&pin, &[], &v.control.ip().into(), &[], UnixTime::now())?;
        WebPkiClientVerifier::builder_with_provider(trust, provider)
            .build()?
            .verify_client_cert(&leaf, &[], UnixTime::now())?;
        let tls = tls::from_client(ca, Some((leaf, dir.key("instance.key")?)))?;
        dir.check()?;
        Ok(Self {
            request: Open {
                relay_id: v.relay_id,
                instance_id: v.instance_id,
            },
            address: v.control,
            valid: root.intersect(server).intersect(client),
            node,
            tls,
            pin,
        })
    }
}
