//! Run the production binary with a disposable identity and no lab service.
use dn7_relay::{Result, config::Settings};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use std::{
    fs,
    io::ErrorKind,
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::Command,
    time::{sleep, timeout},
};
use uuid::Uuid;

struct PrivateDir(PathBuf);

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn identities(dir: &Path) -> Result<()> {
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let issuer = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;
    fs::write(dir.join("control-ca.der"), issuer.der())?;
    for (name, role) in [
        ("terminal", ExtendedKeyUsagePurpose::ServerAuth),
        ("instance", ExtendedKeyUsagePurpose::ClientAuth),
    ] {
        let mut params = CertificateParams::new(vec!["127.0.0.1".into()])?;
        params.extended_key_usages.push(role);
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &issuer)?;
        fs::write(dir.join(format!("{name}.der")), cert.der())?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(dir.join(format!("{name}.key")))?;
        std::io::Write::write_all(&mut file, &key.serialize_der())?;
    }
    Ok(())
}

fn relay(mode: &str, dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dn7-relay"));
    cmd.arg(mode)
        .arg(dir)
        .kill_on_drop(true)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

async fn probe(addr: SocketAddr, path: &str) -> Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await?;
    Ok(reply)
}

async fn only_probes(
    mode: &str,
    dir: &Path,
    settings: &Settings,
    control: &TcpListener,
) -> Result<()> {
    let mut child = relay(mode, dir).spawn()?;
    let live = loop {
        assert!(child.try_wait()?.is_none(), "{mode} exited early");
        if let Ok(response) = probe(settings.admin, "/livez").await {
            break response;
        }
        sleep(Duration::from_millis(20)).await;
    };
    assert!(live.starts_with("HTTP/1.1 200 "));
    assert!(
        probe(settings.admin, "/readyz")
            .await?
            .starts_with("HTTP/1.1 503 ")
    );
    assert!(
        probe(settings.admin, "/ws/v1/terminal")
            .await?
            .starts_with("HTTP/1.1 404 ")
    );
    assert_eq!(
        TcpStream::connect(settings.terminal)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::ConnectionRefused
    );
    control.set_nonblocking(true)?;
    assert_eq!(control.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    let metrics = probe(settings.admin, "/metrics").await?;
    if mode == "--unpaired" {
        assert!(metrics.starts_with("HTTP/1.1 404 "));
    } else {
        assert!(metrics.starts_with("HTTP/1.1 200 "));
        assert!(metrics.contains("dn7_control_connected 0"));
    }
    child.kill().await?;
    Ok(())
}

async fn exercise(mode: &str) -> Result<()> {
    let path = std::env::temp_dir().join(format!("dn7-production-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    let root = PrivateDir(path);
    let dir = &root.0;
    let [terminal, admin, control] =
        std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let settings = Settings {
        relay_id: Uuid::new_v4().try_into()?,
        terminal: terminal.local_addr()?,
        admin: admin.local_addr()?,
        control: control.local_addr()?,
        web_origin: "https://web.example.invalid".into(),
        max_sessions: 1,
    };
    fs::write(dir.join("node.json"), serde_json::to_vec(&settings)?)?;
    if mode == "--unpaired" {
        drop((terminal, admin));
        for mode in [
            "--check",
            "--standby",
            "--local",
            "--local-files",
            "--local-routes",
            "--local-networks",
        ] {
            assert_eq!(relay(mode, dir).status().await?.code(), Some(1));
        }
        for extra in [vec!["--standby"], vec!["--metering-dir", "."]] {
            assert_eq!(
                relay("--unpaired", dir).args(extra).status().await?.code(),
                Some(1)
            );
        }
        let mut invalid = serde_json::to_value(&settings)?;
        invalid["admin"] = format!("0.0.0.0:{}", settings.admin.port()).into();
        fs::write(dir.join("node.json"), serde_json::to_vec(&invalid)?)?;
        assert_eq!(relay("--unpaired", dir).status().await?.code(), Some(1));
        fs::write(dir.join("node.json"), serde_json::to_vec(&settings)?)?;
        return only_probes(mode, dir, &settings, &control).await;
    }
    identities(dir)?;
    // All ports are reserved, so --check cannot rely on binding any of them.
    assert!(relay("--check", dir).status().await?.success());
    drop((terminal, admin));
    assert_eq!(relay("--lab", dir).status().await?.code(), Some(1));

    only_probes(mode, dir, &settings, &control).await?;

    fs::remove_file(dir.join("instance.key"))?;
    for mode in ["--check", "--standby"] {
        assert_eq!(relay(mode, dir).status().await?.code(), Some(1));
    }
    Ok(())
}

#[tokio::test]
async fn startup_refusals_never_echo_arguments_paths_or_bad_configuration() -> Result<()> {
    let marker = Uuid::new_v4().to_string();
    let dir = std::env::temp_dir().join(format!("dn7-private-{marker}"));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let root = PrivateDir(dir);
    fs::write(
        root.0.join("node.json"),
        format!(r#"{{"{marker}":"{marker}"}}"#),
    )?;
    for mode in [
        "--check",
        "--verify-server",
        "--unpaired",
        "--standby",
        "--local",
        "--local-files",
        "--local-routes",
        "--local-networks",
        &marker,
    ] {
        let result = timeout(
            Duration::from_secs(10),
            relay(mode, &root.0)
                .env("RUST_BACKTRACE", "full")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await??;
        assert_eq!(result.status.code(), Some(1));
        // Do not print the captured data, even on a regression in CI.
        assert!(result.stdout.is_empty());
        assert!(result.stderr == b"Startup refused. Check settings, TLS identity and mode (--check, --verify-server, --unpaired, --standby, --local, --local-files, --local-routes or --local-networks).\n");
    }
    Ok(())
}

#[tokio::test]
async fn unpaired_only_exposes_private_health_checks_without_tls() -> Result<()> {
    timeout(Duration::from_secs(10), exercise("--unpaired")).await?
}

#[tokio::test]
async fn production_only_exposes_standby_probes() -> Result<()> {
    timeout(Duration::from_secs(10), exercise("--standby")).await?
}
