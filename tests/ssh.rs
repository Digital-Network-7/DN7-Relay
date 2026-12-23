//! A fresh loopback SSH server and distinct ephemeral test credentials per case.
//! Nothing here reads system keys or connects to an external service.
use dn7_protocol::{
    ErrorCode,
    v1::control::{self, Accepted, HostKeyPolicy, ServerMessage},
};
use dn7_relay::{
    session::Target,
    ssh::{Login, Method, ObservedKey, Policy, Ssh},
};
use russh::{
    keys::{Algorithm, HashAlg, PrivateKey, PublicKey},
    server::{self, Auth, VerifiedPublicKey},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};
use zeroize::Zeroizing;

#[derive(Default)]
struct Counts {
    observations: AtomicUsize,
    requests: AtomicUsize,
    password: AtomicUsize,
    key: AtomicUsize,
}

struct Endpoint {
    accepts: PublicKey,
    password: Zeroizing<String>,
    counts: Arc<Counts>,
}
impl server::Handler for Endpoint {
    type Error = russh::Error;
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.counts.password.fetch_add(1, SeqCst);
        Ok(if user == "test" && self.password.as_str() == password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.counts.key.fetch_add(1, SeqCst);
        Ok(if user == "test" && &self.accepts == key.public_key {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
}

#[derive(Clone)]
enum Identity {
    Key(Arc<PrivateKey>),
    Password(Zeroizing<String>),
}
#[derive(Clone)]
struct Fixture {
    addr: SocketAddr,
    counts: Arc<Counts>,
    method: Identity,
}

impl Policy for Fixture {
    async fn destination(&self, _: &Accepted) -> Result<SocketAddr, ErrorCode> {
        Ok(self.addr)
    }
    async fn identity(&self, _: &Accepted) -> Result<Login, ErrorCode> {
        self.counts.requests.fetch_add(1, SeqCst);
        let method = match &self.method {
            Identity::Key(k) => Method::Key(k.clone()),
            Identity::Password(p) => Method::Password(p.clone()),
        };
        Ok(Login {
            username: "test".into(),
            method,
        })
    }
    async fn observe(&self, _: &Accepted, key: &ObservedKey) {
        assert_eq!(key.algorithm, "ssh-ed25519");
        assert!(key.fingerprint.starts_with("SHA256:"));
        self.counts.observations.fetch_add(1, SeqCst);
    }
}

fn key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
}

#[derive(PartialEq, Clone, Copy)]
enum Pin {
    Known,
    Wrong,
    Unknown,
    WrongAlgorithm,
}

async fn case(pin: Pin, password: bool, valid: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counts = Arc::new(Counts::default());
    let host = key();
    let pin_key = if pin == Pin::Wrong {
        key()
    } else {
        host.clone()
    };
    let user_key = key();
    let secret = Zeroizing::new(uuid::Uuid::new_v4().to_string());
    let server = Endpoint {
        accepts: user_key.public_key().clone(),
        password: secret.clone(),
        counts: counts.clone(),
    };
    let mut config = server::Config::default();
    config.keys.push(host);
    config.auth_rejection_time = Duration::from_millis(5);
    config.auth_rejection_time_initial = Some(Duration::from_millis(5));
    let task = tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        if let Ok(running) = server::run_stream(Arc::new(config), io, server).await {
            let _ = running.await;
        }
    });
    let method = if password {
        Identity::Password(if valid {
            secret
        } else {
            Zeroizing::new(uuid::Uuid::new_v4().to_string())
        })
    } else {
        Identity::Key(Arc::new(if valid { user_key } else { key() }))
    };
    let ServerMessage::Accepted(msg) = control::decode_server(include_bytes!(concat!(
        env!("DN7_CORE"),
        "/contracts/v1/fixtures/valid/downstream/accepted.json"
    )))
    .unwrap() else {
        unreachable!()
    };
    let mut grant = msg.payload;
    grant.host_key_policy = if pin == Pin::Unknown {
        HostKeyPolicy::Unknown {}
    } else {
        HostKeyPolicy::Pinned {
            algorithm: if pin == Pin::WrongAlgorithm {
                "ecdsa-sha2-nistp256"
            } else {
                "ssh-ed25519"
            }
            .into(),
            fingerprint: pin_key
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
        }
    };
    let result = Ssh(Fixture {
        addr,
        counts: counts.clone(),
        method,
    })
    .connect(&grant)
    .await;
    let expected = match pin {
        Pin::Wrong | Pin::WrongAlgorithm => Some(ErrorCode::SshHostKeyChanged),
        Pin::Unknown => Some(ErrorCode::SshHostKeyUnknown),
        Pin::Known if !valid => Some(ErrorCode::SshAuthenticationFailed),
        _ => None,
    };
    assert_eq!(result.err(), expected);
    task.await.unwrap();
    assert_eq!(
        counts.observations.load(SeqCst),
        usize::from(pin != Pin::Known)
    );
    assert_eq!(counts.requests.load(SeqCst), usize::from(pin == Pin::Known));
    assert_eq!(
        counts.key.load(SeqCst),
        usize::from(pin == Pin::Known && !password)
    );
    assert_eq!(
        counts.password.load(SeqCst),
        usize::from(pin == Pin::Known && password)
    );
}

#[tokio::test]
async fn pin_mismatch_or_unknown_never_requests_an_identity() {
    for pin in [Pin::Unknown, Pin::Wrong, Pin::WrongAlgorithm] {
        timeout(Duration::from_secs(6), case(pin, false, true))
            .await
            .unwrap();
    }
}
#[tokio::test]
async fn password_is_used_once_with_no_key_fallback() {
    for valid in [true, false] {
        timeout(Duration::from_secs(6), case(Pin::Known, true, valid))
            .await
            .unwrap();
    }
}
#[tokio::test]
async fn private_key_is_used_once_with_no_password_fallback() {
    for valid in [true, false] {
        timeout(Duration::from_secs(6), case(Pin::Known, false, valid))
            .await
            .unwrap();
    }
}
