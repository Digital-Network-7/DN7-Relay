//! Short-lived credentials for one isolated lab. No system trust changes.
use std::{
    fmt::Write as _,
    fs::{DirBuilder, OpenOptions},
    io::Write as _,
    net::{Ipv4Addr, SocketAddr},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime},
};

use dn7_relay::{Result, config::Settings};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use ring::rand::{SecureRandom, SystemRandom};
use uuid::Uuid;

pub(crate) const RELAY_ID: &str = "79cf8a56-fc36-4583-9b19-09296e9ac863";

fn write_new(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join(name))?
        .write_all(data)?;
    Ok(())
}

fn params(name: &str, sans: Vec<String>) -> Result<CertificateParams> {
    let mut params = CertificateParams::new(sans)?;
    let now = SystemTime::now();
    params.not_before = (now - Duration::from_secs(300)).into();
    params.not_after = (now + Duration::from_secs(24 * 60 * 60)).into();
    params.distinguished_name.push(DnType::CommonName, name);
    Ok(params)
}

fn ca(dir: &Path, name: &str) -> Result<CertifiedIssuer<'static, KeyPair>> {
    let mut params = params(&format!("DN7 lab {name}"), vec![])?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let issuer = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
    write_new(dir, &format!("{name}.der"), issuer.der())?;
    Ok(issuer)
}

fn issue(
    dir: &Path,
    issuer: &CertifiedIssuer<'_, KeyPair>,
    name: &str,
    instance: Option<Uuid>,
) -> Result<()> {
    let subject = instance.map_or_else(|| name.to_owned(), |id| id.to_string());
    let mut params = params(&subject, vec![Ipv4Addr::LOCALHOST.to_string()])?;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.extended_key_usages.push(if instance.is_some() {
        ExtendedKeyUsagePurpose::ClientAuth
    } else {
        ExtendedKeyUsagePurpose::ServerAuth
    });
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    write_new(dir, &format!("{name}.der"), cert.der())?;
    write_new(dir, &format!("{name}.key"), &key.serialize_der())
}

/// Initialize a new private directory. Ports are terminal, admin, control, API.
pub fn init(dir: &Path, ports: [u16; 4]) -> Result<()> {
    init_for_origin(dir, ports, false)
}

pub fn init_for_origin(dir: &Path, ports: [u16; 4], web: bool) -> Result<()> {
    let [terminal, admin, control, api] =
        ports.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    if api.port() == 0 || [terminal, admin, control].contains(&api) {
        return Err("invalid lab API port".into());
    }
    let settings = Settings {
        relay_id: RELAY_ID.parse()?,
        terminal,
        admin,
        control,
        web_origin: if web {
            crate::WEB_ORIGIN.to_string()
        } else {
            format!("https://{api}")
        },
        max_sessions: 32,
    };
    settings.validate()?;

    let instance = Uuid::new_v4();
    let mut secret = [0u8; 32];
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| "failed to generate lab token")?;
    let mut token = String::with_capacity(64);
    for byte in secret {
        write!(token, "{byte:02x}")?;
    }

    DirBuilder::new().mode(0o700).create(dir)?;
    let control_ca = ca(dir, "control-ca")?;
    issue(dir, &control_ca, "control", None)?;
    issue(dir, &control_ca, "instance", Some(instance))?;
    let web_ca = ca(dir, "web-ca")?;
    issue(dir, &web_ca, "terminal", None)?;
    issue(dir, &web_ca, "api", None)?;
    write_new(dir, "instance.id", instance.to_string().as_bytes())?;
    write_new(dir, "api.addr", api.to_string().as_bytes())?;
    write_new(dir, "api.token", token.as_bytes())?;
    // A partial initialization must never look like a configured node.
    write_new(dir, "node.json", &serde_json::to_vec_pretty(&settings)?)
}

/// Provision three single-purpose directories. A private CA signs
/// only these three short-lived identities. Its key is never written.
pub fn metering(root: &Path, instances: [Uuid; 2]) -> Result<()> {
    if instances[0] == instances[1] || instances.iter().any(|id| id.get_version_num() != 4) {
        return Err("two independent instances required".into());
    }
    let make = |dir: &Path| DirBuilder::new().mode(0o700).create(dir);
    make(root)?;
    let server = root.join("server");
    make(&server)?;
    let authority = ca(&server, "control-ca")?;
    issue(&server, &authority, "control", None)?;
    for (role, id) in ["terminal", "files"].into_iter().zip(instances) {
        let dir = root.join(role);
        make(&dir)?;
        write_new(&dir, "control-ca.der", authority.der())?;
        write_new(
            &dir,
            "control.der",
            &std::fs::read(server.join("control.der"))?,
        )?;
        let mut profile = params(&format!("{id}.meter"), vec![])?;
        profile.key_usages.push(KeyUsagePurpose::DigitalSignature);
        profile
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let key = KeyPair::generate()?;
        let cert = profile.signed_by(&key, &authority)?;
        write_new(&dir, "instance.key", &key.serialize_der())?;
        write_new(&dir, "instance.der", cert.der())?;
        write_new(&server, &format!("{id}.der"), cert.der())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dn7_relay::tls;
    use std::{env, fs, os::unix::fs::PermissionsExt, path::PathBuf};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct Lab(PathBuf);

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn lab() -> Result<Lab> {
        let dir = env::temp_dir().join(format!("dn7-lab-{}", Uuid::new_v4()));
        init(&dir, [17001, 17002, 17003, 17004])?;
        Ok(Lab(dir))
    }

    #[test]
    fn private_directory_and_credentials_are_never_reused() -> Result<()> {
        let lab = lab()?;
        let dir = &lab.0;
        assert_eq!(fs::metadata(dir)?.permissions().mode() & 0o777, 0o700);
        for entry in fs::read_dir(dir)? {
            assert_eq!(entry?.metadata()?.permissions().mode() & 0o777, 0o600);
        }
        assert!(!dir.join("web-ca.key").exists());
        assert!(!dir.join("control-ca.key").exists());
        let cfg = Settings::read(dir)?;
        assert_eq!(cfg.web_origin, "https://127.0.0.1:17004");
        assert_eq!(fs::read_to_string(dir.join("api.addr"))?, "127.0.0.1:17004");
        let id = Uuid::parse_str(&fs::read_to_string(dir.join("instance.id"))?)?;
        assert_eq!(id.get_version_num(), 4);
        let token = fs::read(dir.join("api.token"))?;
        assert!(token.len() == 64 && token.iter().all(u8::is_ascii_hexdigit));
        assert!(init(dir, [17001, 17002, 17003, 17004]).is_err());
        assert!(fs::read(dir.join("api.token"))? == token);
        for ports in [[1, 2, 3, 0], [1, 2, 3, 2], [1, 2, 1, 4], [0, 2, 3, 4]] {
            assert!(init(&dir.join("invalid"), ports).is_err());
            assert!(!dir.join("invalid").exists());
        }
        Ok(())
    }

    #[tokio::test]
    async fn another_valid_client_certificate_cannot_assume_the_registered_instance() -> Result<()>
    {
        // Both clients pass mTLS against the same CA. Only the enrolled leaf
        // may proceed to the control handshake.
        let lab = lab()?;
        let dir = &lab.0;
        let ca = ca(dir, "second-ca")?;
        issue(dir, &ca, "approved", Some(Uuid::new_v4()))?;
        issue(dir, &ca, "other", Some(Uuid::new_v4()))?;
        issue(dir, &ca, "second-control", None)?;
        let control = tls::server(dir, "second-control", Some("second-ca"))?;
        let approved = tls::client(dir, "second-ca", Some("approved"))?;
        let other = tls::client(dir, "second-ca", Some("other"))?;
        assert!(handshake(&control, &approved).await);
        assert!(handshake(&control, &other).await);
        let leaf = fs::read(dir.join("approved.der"))?;
        for (client, expected) in [(approved, true), (other, false)] {
            let (a, b) = tokio::io::duplex(32 * 1024);
            let name = rustls::pki_types::ServerName::from(Ipv4Addr::LOCALHOST);
            let (accepted, connected) = tokio::join!(control.accept(a), client.connect(name, b));
            let _client = connected?;
            assert_eq!(crate::authority::registered(&accepted?, &leaf), expected);
        }
        Ok(())
    }

    async fn handshake(server: &TlsAcceptor, client: &TlsConnector) -> bool {
        let (a, b) = tokio::io::duplex(32 * 1024);
        let name = rustls::pki_types::ServerName::from(Ipv4Addr::LOCALHOST);
        let (accepted, connected) = tokio::join!(server.accept(a), client.connect(name, b));
        accepted.is_ok() && connected.is_ok()
    }

    #[tokio::test]
    async fn roots_and_certificate_roles_are_isolated() -> Result<()> {
        let lab = lab()?;
        let dir = &lab.0;
        let identity = tls::Identity::load(dir)?;
        let control = tls::server(dir, "control", Some("control-ca"))?;
        let api = tls::server(dir, "api", None)?;
        let web = tls::client(dir, "web-ca", None)?;
        let anonymous = tls::client(dir, "control-ca", None)?;
        let wrong_role = tls::client(dir, "control-ca", Some("control"))?;
        let fake_server = tls::server(dir, "instance", None)?;

        assert!(handshake(&control, &identity.control).await);
        assert!(handshake(&identity.terminal, &web).await);
        assert!(handshake(&api, &web).await);
        assert!(!handshake(&control, &anonymous).await);
        assert!(!handshake(&control, &wrong_role).await);
        assert!(!handshake(&fake_server, &anonymous).await);
        assert!(!handshake(&identity.terminal, &identity.control).await);

        fs::remove_file(dir.join("instance.key"))?;
        assert!(tls::Identity::load(dir).is_err());
        Ok(())
    }
}
