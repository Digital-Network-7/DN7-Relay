//! Isolated carrier invalidation role. No data socket, private-network keys
//! or SSH credentials are available to this process.
use crate::{
    Result, config, control,
    tls::{
        self,
        directory::{Directory, check_label},
        validity::{Role, Window},
    },
};
use dn7_policy::networks::NetworkId;
use dn7_protocol::network::v1::{self as wire, Carrier, Change, Direction, Notice};
use futures_util::{SinkExt, StreamExt};
use rustls::{
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, UnixTime},
    server::WebPkiClientVerifier,
};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    signal::unix::{SignalKind, signal},
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{WebSocketStream, tungstenite::Message as Frame};

const TIMEOUT: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(18);
/// Resource bound for one control connection, including withdrawal markers.
/// Never evict an earlier revision to accept an untracked update.
const MAX_HEADS: usize = 65_536;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "dn7_protocol::strict::object")]
    carrier: Carrier,
    control: SocketAddr,
}

struct Endpoint {
    config: Config,
    tls: TlsConnector,
    pin: CertificateDer<'static>,
    valid: Window,
}

impl Endpoint {
    fn load(path: &Path) -> Result<Self> {
        let mut dir = Directory::open(path)?;
        let config: Config = config::object(&dir.bytes("network.json")?)?;
        if config.control.ip() != Ipv4Addr::LOCALHOST || config.control.port() < 1024 {
            return Err("invalid local network endpoint".into());
        }
        let (ca, root_life) = dir.store("control-ca.der")?;
        let (pin, server_life) = dir.cert("control.der", Role::Server)?;
        let (instance, client_life) = dir.cert("instance.der", Role::Client)?;
        check_label(
            &instance,
            &format!("{}.network", config.carrier.instance_id),
        )?;
        let provider = Arc::new(default_provider());
        let roots = Arc::new(ca.clone());
        WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()?
            .verify_client_cert(&instance, &[], UnixTime::now())?;
        WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()?
            .verify_server_cert(&pin, &[], &config.control.ip().into(), &[], UnixTime::now())?;
        let tls = tls::client_versions(
            ca,
            Some((instance, dir.key("instance.key")?)),
            &[&rustls::version::TLS13],
        )?;
        dir.check()?;
        Ok(Self {
            config,
            tls,
            pin,
            valid: root_life.intersect(server_life).intersect(client_life),
        })
    }

    async fn supervise(&self) {
        let mut retry = Duration::from_millis(250);
        loop {
            let open = control::connect_control(
                self.config.control,
                &self.tls,
                Some(&self.pin),
                wire::CONTROL_PATH,
            );
            if let Ok(Ok((socket, server_valid, false))) = timeout(TIMEOUT, open).await {
                let connected = Instant::now();
                let live = self.valid.intersect(server_valid);
                // Dropping the connection also discards the entire mirror. A
                // subsequent link must replay state before it can synchronize.
                let _ = serve(socket, self.config.carrier, live).await;
                if connected.elapsed() >= Duration::from_secs(30) {
                    retry = Duration::from_millis(250);
                }
            }
            control::reconnect(&mut retry).await;
        }
    }
}

/// A mirror of invalidations only. No entry, including Recheck, can enable
/// forwarding. A sync acknowledges the preceding ordered stream on this link.
#[derive(Default)]
struct Mirror {
    heads: HashMap<NetworkId, Change>,
}

impl Mirror {
    fn apply(&mut self, carrier: Carrier, notice: Notice) -> Result<()> {
        if notice.carrier != carrier {
            return Err("wrong network carrier".into());
        }
        let Some(change) = notice.change else {
            return Ok(());
        };
        let id = change.network_id;
        if let Some(previous) = self.heads.get(&id) {
            if *previous == change {
                return Ok(());
            }
            if previous.revision >= change.revision {
                return Err("conflicting network state".into());
            }
        } else if self.heads.len() >= MAX_HEADS {
            return Err("network mirror capacity".into());
        }
        self.heads.insert(id, change);
        Ok(())
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: WebSocketStream<S>,
    carrier: Carrier,
    valid: Window,
) -> Result<()> {
    let work = async {
        let mut mirror = Mirror::default();
        loop {
            let Some(Ok(Frame::Text(raw))) = timeout(IDLE, socket.next()).await? else {
                return Err("unexpected network frame".into());
            };
            if !valid.live() {
                return Err("network identity expired".into());
            }
            let notice = wire::decode(Direction::Down, raw.as_bytes())?;
            mirror.apply(carrier, notice)?;
            let bytes = wire::encode(Direction::Up, &notice)?;
            let response = Frame::text(String::from_utf8(bytes)?);
            timeout(TIMEOUT, socket.send(response)).await??;
        }
    };
    // The authenticated server may expire before the local role does. Also
    // check the wall clock on every wakeup, including pending writes.
    let mut work = std::pin::pin!(work);
    let guarded = std::future::poll_fn(|cx| {
        if !valid.live() {
            return std::task::Poll::Ready(Err("network identity expired".into()));
        }
        work.as_mut().poll(cx)
    });
    tokio::select! {
        biased;
        _=valid.expired()=>Err("network identity expired".into()),
        result=guarded=>result,
    }
}

/// Run a dedicated local notice receiver with no admission listener. A
/// shutdown or certificate expiry cancels retries and all outstanding I/O.
pub async fn run(directory: &Path) -> Result<()> {
    let endpoint = Endpoint::load(directory)?;
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {
        biased;
        _=term.recv()=>Ok(()),
        _=interrupt.recv()=>Ok(()),
        _=endpoint.valid.expired()=>Err("network control certificate expired".into()),
        _=endpoint.supervise()=>Err("network control stopped".into()),
    }
}

#[cfg(test)]
mod tests;
