//! Real process + mTLS tests for the dedicated standby role. All credentials
//! are short-lived synthetic test identities. No user settings are read.
use dn7_protocol::route::v1::{self as wire, Body, Direction, Message};
use dn7_relay::{Result, tls};
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose as Usage,
    IsCa, KeyPair,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime},
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::Command,
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    accept_hdr_async, client_async,
    tungstenite::{
        Message as Frame,
        client::IntoClientRequest,
        handshake::server::{Request, Response},
    },
};
use uuid::Uuid;

struct Home(PathBuf);
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
fn save(root: &Path, name: &str, data: &[u8]) -> Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(root.join(name))?
        .write_all(data)?;
    Ok(())
}
type Ca = CertifiedIssuer<'static, KeyPair>;
fn ca(name: &str) -> Result<Ca> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    Ok(Ca::self_signed(params, KeyPair::generate()?)?)
}
fn issue(ca: &Ca, name: &str, role: Usage, key: &KeyPair) -> Result<Vec<u8>> {
    let mut params = CertificateParams::new(vec!["127.0.0.1".into()])?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages.push(role);
    params.not_after = (SystemTime::now() + Duration::from_secs(3600)).into();
    Ok(params.signed_by(key, ca)?.der().to_vec())
}

fn opening() -> Message {
    wire::decode(
        Direction::StandbyUp,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/route/v1/fixtures/valid/standby-up.open.json"
        )),
    )
    .unwrap()
}
fn granted() -> wire::Granted {
    let msg = wire::decode(
        Direction::RelayDown,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/route/v1/fixtures/valid/relay-down.granted.json"
        )),
    )
    .unwrap();
    let Body::Granted(g) = msg.body else { panic!() };
    g
}

struct Lab {
    home: Home,
    role: PathBuf,
    controller: TcpListener,
    holds: [TcpListener; 2],
    cfg: Value,
    peer: String,
}
impl Lab {
    async fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("dn7-test-{}", Uuid::new_v4()));
        dir(&root)?;
        let home = Home(root.clone());
        let role = root.join("relay");
        dir(&role)?;
        let standby = TcpListener::bind("127.0.0.1:0").await?;
        let controller = TcpListener::bind("127.0.0.1:0").await?;
        let admin = TcpListener::bind("127.0.0.1:0").await?;
        let control = ca("control")?;
        let authority = ca("standby")?;
        let route = granted().route;
        let peer = format!("{}.der", route.peer_id);
        for path in [&role, &root] {
            save(path, "control-ca.der", control.der())?;
            save(path, "standby-ca.der", authority.der())?;
        }
        for (ca, name, identity, kind, place) in [
            (
                &control,
                "control",
                "server".to_owned(),
                Usage::ServerAuth,
                &root,
            ),
            (
                &control,
                "rotated",
                "server".to_owned(),
                Usage::ServerAuth,
                &root,
            ),
            (
                &authority,
                "standby",
                "standby".to_owned(),
                Usage::ServerAuth,
                &role,
            ),
            (
                &control,
                "instance",
                format!("{}.instance", route.instance_id),
                Usage::ClientAuth,
                &role,
            ),
            (
                &authority,
                "agent",
                format!("{}.peer", route.peer_id),
                Usage::ClientAuth,
                &root,
            ),
            (
                &authority,
                "different",
                format!("{}.peer", route.peer_id),
                Usage::ClientAuth,
                &root,
            ),
        ] {
            let key = KeyPair::generate()?;
            let cert = issue(ca, &identity, kind, &key)?;
            save(place, &format!("{name}.der"), &cert)?;
            save(place, &format!("{name}.key"), &key.serialize_der())?;
            if name == "agent" {
                save(&role, &peer, &cert)?;
                save(
                    &root,
                    "reused.der",
                    &issue(&authority, "another.peer", Usage::ClientAuth, &key)?,
                )?;
            }
            if name == "control" {
                save(&role, "control.der", &cert)?;
            }
        }
        let cfg = json!({"relay_id":route.relay_id,"instance_id":route.instance_id,"max_standby":4,
            "standby":standby.local_addr()?.to_string(), "admin":admin.local_addr()?.to_string(),
            "control":controller.local_addr()?.to_string(),
            "peers":[{"peer_id":route.peer_id,"certificate":peer}]});
        save(&role, "routes.json", &serde_json::to_vec(&cfg)?)?;
        Ok(Self {
            home,
            role,
            controller,
            holds: [standby, admin],
            cfg,
            peer,
        })
    }
}

fn relay(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dn7-relay"));
    command
        .arg("--local-routes")
        .arg(path)
        .kill_on_drop(true)
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    command
}
async fn refused(role: &Path) -> Result<()> {
    let out = timeout(Duration::from_secs(4), relay(role).output()).await??;
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.starts_with(b"Startup refused."));
    assert!(!role.join("instance.claimed").exists());
    Ok(())
}

#[tokio::test]
async fn malformed_or_mixed_material_is_refused_before_single_boot_claim() -> Result<()> {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "run as an unprivileged service account"
    );
    let lab = Lab::new().await?;
    let role = &lab.role;
    let config = role.join("routes.json");
    for (key, value) in [
        ("max_standby", json!(0)),
        ("max_standby", json!(129)),
        ("instance_id", json!(Uuid::new_v4().to_string())),
        ("standby", json!("0.0.0.0:2222")),
        ("control", lab.cfg["admin"].clone()),
        ("admin", json!("127.0.0.1:42")),
        ("peers", json!([])),
        (
            "peers",
            json!([[
                lab.cfg["peers"][0]["peer_id"],
                lab.cfg["peers"][0]["certificate"]
            ]]),
        ),
        ("peers", json!([lab.cfg["peers"][0], lab.cfg["peers"][0]])),
        ("web_origin", json!("https://forbidden.invalid")),
    ] {
        let mut cfg = lab.cfg.clone();
        cfg[key] = value;
        fs::write(&config, serde_json::to_vec(&cfg)?)?;
        refused(role).await?;
    }
    let list = json!([
        lab.cfg["relay_id"],
        lab.cfg["instance_id"],
        lab.cfg["standby"],
        lab.cfg["control"],
        lab.cfg["admin"],
        lab.cfg["max_standby"],
        lab.cfg["peers"]
    ]);
    fs::write(&config, serde_json::to_vec(&list)?)?;
    refused(role).await?;
    let mut cfg = lab.cfg.clone();
    cfg["peers"][0]["certificate"] = json!("../agent.der");
    fs::write(&config, serde_json::to_vec(&cfg)?)?;
    refused(role).await?;
    fs::write(&config, serde_json::to_vec(&lab.cfg)?)?;
    let pin = role.join(&lab.peer);
    let original = fs::read(&pin)?;
    for source in [
        "control.der",
        "control-ca.der",
        "standby.der",
        "instance.der",
    ] {
        fs::write(&pin, fs::read(role.join(source))?)?;
        refused(role).await?;
    }
    fs::write(&pin, original)?;
    let mut cfg = lab.cfg.clone();
    let extra = Uuid::new_v4().to_string();
    let name = format!("{extra}.der");
    cfg["peers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"peer_id":extra,"certificate":name}));
    save(role, &name, &fs::read(lab.home.0.join("reused.der"))?)?;
    fs::write(&config, serde_json::to_vec(&cfg)?)?;
    refused(role).await?;
    fs::remove_file(role.join(name))?;
    fs::write(&config, serde_json::to_vec(&lab.cfg)?)?;
    let extra = role.join("signer.sock");
    fs::write(&extra, [])?;
    refused(role).await?;
    fs::remove_file(&extra)?;
    fs::set_permissions(&pin, fs::Permissions::from_mode(0o644))?;
    refused(role).await?;
    fs::set_permissions(&pin, fs::Permissions::from_mode(0o600))?;
    let copy = lab.home.0.join("pin");
    fs::hard_link(&pin, &copy)?;
    refused(role).await?;
    fs::remove_file(&pin)?;
    symlink(&copy, &pin)?;
    refused(role).await?;
    Ok(())
}

type Socket<S> = tokio_tungstenite::WebSocketStream<S>;
type Agent = Socket<tokio_rustls::client::TlsStream<TcpStream>>;
async fn connect(
    dir: &Path,
    endpoint: SocketAddr,
    name: &str,
    path: &str,
    extra: Option<(&'static str, &'static str)>,
) -> Result<Agent> {
    let tls = tls::client(dir, "standby-ca", Some(name))?;
    let stream = tls
        .connect(endpoint.ip().into(), TcpStream::connect(endpoint).await?)
        .await?;
    let mut request = format!("wss://{endpoint}{path}").into_client_request()?;
    if let Some((name, value)) = extra {
        request.headers_mut().insert(name, value.parse()?);
    }
    Ok(client_async(request, stream).await?.0)
}
fn frame(direction: Direction, m: &Message) -> Frame {
    Frame::Text(
        String::from_utf8(wire::encode(direction, m).unwrap())
            .unwrap()
            .into(),
    )
}
async fn receive<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    io: &mut Socket<S>,
    dir: Direction,
) -> Message {
    loop {
        match io.next().await.unwrap().unwrap() {
            Frame::Ping(_) => io.flush().await.unwrap(),
            Frame::Text(t) => return wire::decode(dir, t.as_bytes()).unwrap(),
            _ => panic!("unexpected standby frame"),
        }
    }
}
async fn exercise() -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Lab {
        home,
        role,
        controller,
        holds,
        ..
    } = Lab::new().await?;
    let endpoint = holds[0].local_addr()?;
    let admin = holds[1].local_addr()?;
    let root = &home.0;
    drop(holds);
    let mut child = relay(&role).spawn()?;

    // Same issuer and SAN, wrong pin. The connection must end before WSS.
    let wrong = tls::server(root, "rotated", Some("control-ca"))?;
    let mut socket = wrong.accept(controller.accept().await?.0).await?;
    let mut first = [0; 1];
    assert!(!matches!(socket.read(&mut first).await, Ok(1..)));
    let right = tls::server(root, "control", Some("control-ca"))?;
    let socket = right.accept(controller.accept().await?.0).await?;
    let certs = socket.get_ref().1.peer_certificates().unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].as_ref(), &fs::read(role.join("instance.der"))?);
    #[allow(clippy::result_large_err)]
    let check = |req: &Request, res: Response| {
        assert_eq!(req.uri().to_string(), wire::CONTROL_PATH);
        Ok(res)
    };
    let mut server = accept_hdr_async(socket, check).await?;

    loop {
        let mut probe = TcpStream::connect(admin).await?;
        probe
            .write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut reply = String::new();
        probe.read_to_string(&mut reply).await?;
        if reply.starts_with("HTTP/1.1 200 ") {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    for (client, path, extra) in [
        ("different", wire::STANDBY_PATH, None),
        (
            "agent",
            wire::STANDBY_PATH,
            Some(("origin", "https://browser.invalid")),
        ),
        (
            "agent",
            wire::STANDBY_PATH,
            Some(("sec-websocket-extensions", "permessage-deflate")),
        ),
        ("agent", "/agent/v1/standby?auth=example", None),
        ("agent", "/ws/v1/terminal", None),
    ] {
        assert!(connect(root, endpoint, client, path, extra).await.is_err());
    }
    for field in ["relay_id", "instance_id", "peer_id"] {
        let mut socket = connect(root, endpoint, "agent", wire::STANDBY_PATH, None).await?;
        let raw = wire::encode(Direction::StandbyUp, &opening()).unwrap();
        let mut msg: Value = serde_json::from_slice(&raw)?;
        msg["payload"]["route"][field] = json!(Uuid::new_v4().to_string());
        socket.send(Frame::Text(msg.to_string().into())).await?;
        assert!(!matches!(socket.next().await, Some(Ok(_))));
    }
    let mut agent = connect(root, endpoint, "agent", wire::STANDBY_PATH, None).await?;
    let msg = opening();
    agent.send(frame(Direction::StandbyUp, &msg)).await?;
    let request = receive(&mut server, Direction::RelayUp).await;
    let Body::Redeem(actual) = request.body else {
        panic!()
    };
    assert_eq!(Body::Open(actual), opening().body);
    let response = Message {
        request_id: request.request_id,
        body: Body::Granted(granted()),
    };
    server.send(frame(Direction::RelayDown, &response)).await?;
    let proof = receive(&mut agent, Direction::StandbyDown).await;
    assert!(proof.is_reply_to(&msg));
    let Body::Accepted(proof) = proof.body else {
        panic!()
    };
    assert_eq!(proof.challenge, granted().challenge);
    let stop = Message {
        request_id: None,
        body: Body::Stop(proof.route),
    };
    server.send(frame(Direction::RelayDown, &stop)).await?;
    assert!(!matches!(agent.next().await, Some(Ok(_))));
    let lost = receive(&mut server, Direction::RelayUp).await;
    assert_eq!(lost.body, Body::Lost(proof.route));
    assert!(child.try_wait()?.is_none());
    child.kill().await?;
    assert!(role.join("instance.claimed").is_file());
    let reused = relay(&role).output().await?;
    assert!(reused.stderr.starts_with(b"Startup refused."));
    assert_eq!(reused.status.code(), Some(1));
    Ok(())
}
#[tokio::test]
async fn control_and_standby_require_exact_peers_and_online_grant() -> Result<()> {
    assert!(
        !nix::unistd::geteuid().is_root(),
        "run as an unprivileged service account"
    );
    timeout(Duration::from_secs(15), exercise()).await?
}
