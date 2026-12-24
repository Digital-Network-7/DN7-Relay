//! One-shot deployment proof. Never installs a control channel or a grant.
use crate::{
    Result, config,
    tls::{
        directory::{Directory, check_label},
        validity::Role,
    },
    ws,
};
use dn7_protocol::types::RelayId;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;

const HOST: &str = "api.dn7.cn";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    relay_id: RelayId,
    control: SocketAddr,
}

/// The TCP hop is a private transport. The authenticated DNS name and
/// WebSocket authority always refer to the real Server.
pub async fn verify_server(dir: &Path) -> Result<()> {
    let mut files = Directory::open(dir)?;
    let check: Check = config::object(&files.bytes("proof.json")?)?;
    if !check.control.ip().is_loopback() || check.control.port() == 0 {
        return Err("private preflight transport required".into());
    }
    let (ca, root) = files.store("proof-ca.der")?;
    let (pin, server) = files.cert("proof-server.der", Role::Server)?;
    let (cert, client) = files.cert("proof-relay.der", Role::Client)?;
    check_label(&cert, &format!("dn7-preflight-{}", check.relay_id))?;
    let live = root.intersect(server).intersect(client);
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(ca)
    .with_client_auth_cert(vec![cert], files.key("proof-relay.key")?)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    timeout(Duration::from_secs(8), async {
        let stream = TcpStream::connect(check.control).await?;
        let tls = connector.connect(HOST.try_into()?, stream).await?;
        let session = tls.get_ref().1;
        if session.alpn_protocol() != Some(b"http/1.1")
            || session.peer_certificates() != Some(&[pin][..])
            || !live.live()
        {
            return Err("unapproved server".into());
        }
        let mut sock = ws::preflight(tls).await?;
        sock.send(Message::Text(check.relay_id.to_string().into()))
            .await?;
        let expected = Message::Text(format!("verified:{}", check.relay_id).into());
        if sock.next().await.transpose()? != Some(expected) || !live.live() {
            return Err("invalid preflight reply".into());
        }
        sock.close(None).await?;
        Result::Ok(())
    })
    .await?
}
