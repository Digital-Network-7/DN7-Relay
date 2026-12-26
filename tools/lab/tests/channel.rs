//! Real loopback TLS, authenticated control and browser WebSockets. The
//! authorization fixture owns fake endpoints and never dials an SSH host.
use dn7_protocol::{
    ErrorCode,
    types::{RequestId, TerminalSize},
    v1::{
        Correlated, Reason, http,
        session::SessionState,
        terminal::{self, Attach, ClientMessage as Client, RelayMessage as Reply},
    },
};
use dn7_relay::{config::Settings, runtime, tls, ws};
use dn7_relay_lab::{
    authority::{Fault, Lab},
    issuer::Issuer,
    setup,
    sim::Simulated,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    net::TcpListener,
    path::PathBuf,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;
type Socket = ws::Socket<TlsStream<TcpStream>>;
#[path = "support/pressure.rs"]
mod pressure;
const CREATE: &[u8] = include_bytes!(concat!(
    env!("DN7_CORE"),
    "/contracts/v1/fixtures/valid/request/create.json"
));

struct Rig<T = Simulated> {
    dir: PathBuf,
    books: dn7_relay::usage::LocalBooks,
    cfg: Settings,
    issuer: Arc<Mutex<Issuer>>,
    tasks: JoinSet<dn7_relay::Result<()>>,
    target: T,
    drain: runtime::Drain,
    api: axum::Router,
}

impl<T> Drop for Rig<T> {
    fn drop(&mut self) {
        self.tasks.abort_all();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Rig {
    async fn start(fault: Fault, ttl: Duration) -> Self {
        Self::with_target(fault, ttl, Simulated::default()).await
    }
    fn counts(&self) -> (usize, usize, usize) {
        let c = &self.target.0;
        (
            c.connections.load(Ordering::Relaxed),
            c.ptys.load(Ordering::Relaxed),
            c.released.load(Ordering::Relaxed),
        )
    }
}

impl<T: dn7_relay::session::Target> Rig<T> {
    async fn with_target(fault: Fault, ttl: Duration, target: T) -> Self {
        Self::with_books(fault, ttl, target, |instance| {
            dn7_relay::usage::LocalBooks::new(instance).unwrap()
        })
        .await
    }
    async fn with_books(
        fault: Fault,
        ttl: Duration,
        target: T,
        init: impl FnOnce(Uuid) -> dn7_relay::usage::LocalBooks,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("dn7-rig-{}", Uuid::new_v4()));
        let sockets: [TcpListener; 4] =
            std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        setup::init(
            &dir,
            sockets.each_ref().map(|s| s.local_addr().unwrap().port()),
        )
        .unwrap();
        let cfg = Settings::read(&dir).unwrap();
        let lab = Lab::load(&dir, ttl, fault).unwrap();
        let instance =
            Uuid::parse_str(&std::fs::read_to_string(dir.join("instance.id")).unwrap()).unwrap();
        let mut rig = Self {
            books: init(instance),
            dir,
            cfg,
            issuer: lab.issuer.clone(),
            tasks: JoinSet::new(),
            target,
            drain: runtime::Drain::default(),
            api: lab.routes(),
        };
        // Never drop a reserved port before the listener takes ownership.
        let [terminal, admin, control, api] = sockets.map(|socket| {
            socket.set_nonblocking(true).unwrap();
            tokio::net::TcpListener::from_std(socket).unwrap()
        });
        rig.tasks.spawn(lab.run_bound(control, api));
        rig.tasks.spawn(runtime::run_bound(
            rig.cfg.clone(),
            tls::Identity::load(&rig.dir).unwrap(),
            rig.target.clone(),
            rig.drain.clone(),
            rig.books.clone(),
            terminal,
            admin,
        ));
        rig.wait_epoch(0).await;
        rig
    }
    async fn wait_epoch(&mut self, old: u64) {
        timeout(Duration::from_secs(6), async {
            while self.issuer.lock().unwrap().current_epoch().unwrap_or(0) <= old {
                tokio::select! {
                    _ = sleep(Duration::from_millis(15))=>{},
                    event = self.tasks.join_next()=>panic!("test service stopped before registering: {event:?}"),
                }
            }
        })
        .await
        .unwrap();
    }
    async fn revoke(&self, wire: &[u8]) {
        use tower::ServiceExt;
        let id = http::decode_issued(wire).unwrap().session_id;
        let secret = std::fs::read_to_string(self.dir.join("api.token")).unwrap();
        let request = axum::http::Request::delete(format!("/api/v1/sessions/{id}"))
            .header("authorization", format!("Bearer {secret}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let response = self.api.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 204);
    }
    fn ticket(&self, op: &str) -> Vec<u8> {
        let issued = self
            .issuer
            .lock()
            .unwrap()
            .issue(op, http::decode_request(CREATE).unwrap(), Instant::now())
            .unwrap();
        assert!(self.cfg.permits(&issued.relay_url));
        http::encode_issued(&issued).unwrap()
    }
    fn state(&self, op: &str) -> SessionState {
        self.issuer
            .lock()
            .unwrap()
            .status(op, &http::decode_request(CREATE).unwrap(), Instant::now())
            .unwrap()
            .1
    }
    async fn open(&self, wire: &[u8]) -> (Socket, RequestId) {
        let issued = http::decode_issued(wire).unwrap();
        let addr = self.cfg.terminal;
        let stream = TcpStream::connect(addr).await.unwrap();
        let connection = tls::client(&self.dir, "web-ca", None)
            .unwrap()
            .connect(addr.ip().into(), stream)
            .await
            .unwrap();
        let mut socket = ws::connect(connection, &issued.relay_url, Some(&self.cfg.web_origin))
            .await
            .unwrap();
        let id = RequestId::try_from(Uuid::new_v4()).unwrap();
        let msg = Client::Attach(Correlated {
            request_id: id,
            payload: Attach {
                session_id: issued.session_id,
                ticket: issued.ticket,
            },
        });
        let bytes = terminal::encode_client(&msg).unwrap();
        socket
            .send(Message::text(String::from_utf8(bytes).unwrap()))
            .await
            .unwrap();
        (socket, id)
    }
}

async fn event(socket: &mut Socket) -> Reply {
    let value = timeout(Duration::from_secs(8), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let Message::Text(body) = value else {
        panic!("unexpected payload")
    };
    terminal::decode_relay(body.as_bytes()).unwrap()
}
async fn close(socket: &mut Socket) {
    let message = Client::Close(terminal::Close {
        reason: Reason::User,
    });
    let body = String::from_utf8(terminal::encode_client(&message).unwrap()).unwrap();
    socket.send(Message::text(body)).await.unwrap();
    assert!(matches!(
        event(socket).await,
        Reply::Closed(terminal::Closed {
            reason: Reason::User,
            ..
        })
    ));
    let closed = timeout(Duration::from_secs(1), socket.next())
        .await
        .unwrap();
    assert!(
        matches!(closed, Some(Ok(Message::Close(Some(frame)))) if u16::from(frame.code) == 1000)
    );
}

// Only the re-executed test gets a lower descriptor ceiling. Queue the
// connection without yielding to this single-threaded runtime, then let the
// listener run against an exhausted descriptor table.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "current_thread")]
async fn terminal_survives_descriptor_pressure() {
    const CHILD: &str = "DN7_RELAY_LIMITED_ACCEPT_TEST";
    if std::env::var_os(CHILD).is_none() {
        let result = std::process::Command::new("/bin/sh")
            .args(["-c", r#"ulimit -n 48 || exit 1; exec "$@""#, "dn7-test"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "terminal_survives_descriptor_pressure",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{stderr}");
        assert!(stderr.contains("listener retry scheduled"), "{stderr}");
        assert!(stderr.contains("listener recovered"), "{stderr}");
        return;
    }
    let mut rig = Rig::start(Fault::None, Duration::from_secs(60)).await;
    let (mut active, _) = rig.open(&rig.ticket("active")).await;
    assert!(matches!(event(&mut active).await, Reply::Ready(_)));
    let epoch = rig.issuer.lock().unwrap().current_epoch();
    let pending = std::net::TcpStream::connect(rig.cfg.terminal).unwrap();
    let mut files = Vec::new();
    loop {
        assert!(files.len() < 48, "missing child descriptor limit");
        match std::fs::File::open("/dev/null") {
            Ok(file) => files.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(24)); // EMFILE on Darwin and Linux
                break;
            }
        }
    }
    sleep(Duration::from_millis(50)).await;
    drop(files);
    drop(pending);
    assert!(rig.tasks.try_join_next().is_none());
    let (mut next, _) = timeout(Duration::from_secs(5), rig.open(&rig.ticket("next")))
        .await
        .unwrap();
    assert!(matches!(event(&mut next).await, Reply::Ready(_)));
    assert_eq!(rig.issuer.lock().unwrap().current_epoch(), epoch);
    rig.drain.request(Duration::from_secs(5));
    close(&mut active).await;
    close(&mut next).await;
    timeout(Duration::from_secs(3), rig.tasks.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(rig.counts(), (2, 2, 2));
}

#[tokio::test]
async fn concurrent_redemption_and_unrelated_session_share_one_channel() {
    let rig = Rig::start(Fault::None, Duration::from_secs(60)).await;
    let (mut active, _) = rig.open(&rig.ticket("active")).await;
    assert!(matches!(event(&mut active).await, Reply::Ready(_)));
    let epoch = rig.issuer.lock().unwrap().current_epoch();
    let wire = rig.ticket("concurrent");
    let ((mut a, id_a), (mut b, id_b)) = tokio::join!(rig.open(&wire), rig.open(&wire));
    let (first, second) = tokio::join!(event(&mut a), event(&mut b));
    let mut successes = 0;
    for (id, msg, mut socket) in [(id_a, first, a), (id_b, second, b)] {
        match msg {
            Reply::Ready(r) => {
                assert_eq!(r.request_id, id);
                successes += 1;
                close(&mut socket).await
            }
            Reply::Error(e) => {
                assert_eq!(e.request_id, Some(id));
                assert_eq!(e.payload.code(), ErrorCode::AuthInvalidGrant);
                assert!(e.payload.fatal())
            }
            _ => panic!("unexpected reply"),
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(rig.issuer.lock().unwrap().current_epoch(), epoch);
    close(&mut active).await;
    assert_eq!(rig.counts(), (2, 2, 2));
}

async fn failed_setup(fault: Fault, calls: usize) {
    let rig = Rig::start(fault, Duration::from_secs(60)).await;
    let (mut client, id) = rig.open(&rig.ticket("drop")).await;
    assert!(matches!(event(&mut client).await, Reply::Error(e) if e.request_id == Some(id)));
    timeout(Duration::from_secs(1), async {
        while rig.state("drop") != SessionState::Failed {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(rig.counts(), (calls, calls, calls));
}
#[tokio::test]
async fn lost_connecting_ack_never_touches_target() {
    failed_setup(Fault::LoseConnecting, 0).await
}
#[tokio::test]
async fn cancellation_at_issuer_wins_before_connecting() {
    failed_setup(Fault::CancelBeforeConnecting, 0).await
}
#[tokio::test]
async fn lost_ready_ack_never_exposes_terminal_or_reopens_pty() {
    failed_setup(Fault::LoseReady, 1).await
}
#[tokio::test]
async fn ready_lost_before_commit_also_releases_exactly_one_pty() {
    failed_setup(Fault::LoseReadyBeforeCommit, 1).await
}

#[tokio::test]
async fn user_close_preempts_a_missing_connecting_confirmation() {
    let rig = Rig::start(Fault::LoseConnecting, Duration::from_secs(60)).await;
    let (mut client, _) = rig.open(&rig.ticket("early-close")).await;
    timeout(Duration::from_secs(2), async {
        while rig.state("early-close") != SessionState::Connecting {
            sleep(Duration::from_millis(5)).await;
        }
        close(&mut client).await;
        while rig.state("early-close") != SessionState::Failed {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(rig.counts(), (0, 0, 0));
}

#[tokio::test]
async fn mismatched_ready_ack_releases_target_once() {
    failed_setup(Fault::WrongReady, 1).await
}

#[tokio::test]
async fn fatal_control_error_ends_previous_generation() {
    fatal_error(Fault::Fatal).await;
}

#[tokio::test]
async fn fatal_unassociated_error_ends_previous_generation() {
    fatal_error(Fault::FatalWithoutId).await;
}

async fn fatal_error(fault: Fault) {
    let mut rig = Rig::start(fault, Duration::from_secs(60)).await;
    // Neither an unfinished TLS client nor an upgraded browser that has
    // not attached can continue using an obsolete control generation.
    use tokio::io::AsyncReadExt;
    let addr = rig.cfg.terminal;
    let mut pre_tls = TcpStream::connect(addr).await.unwrap();
    let socket = TcpStream::connect(addr).await.unwrap();
    let io = tls::client(&rig.dir, "web-ca", None)
        .unwrap()
        .connect(addr.ip().into(), socket)
        .await
        .unwrap();
    let url = format!("wss://{addr}{}", ws::TERMINAL_PATH);
    let mut pre_attach = ws::connect(io, &url, Some(&rig.cfg.web_origin))
        .await
        .unwrap();
    let wire = rig.ticket("fatal");
    let (mut active, _) = rig.open(&wire).await;
    assert!(matches!(event(&mut active).await, Reply::Ready(_)));
    let epoch = rig.issuer.lock().unwrap().current_epoch().unwrap();
    let (mut other, _) = rig.open(&wire).await;
    assert!(matches!(event(&mut other).await, Reply::Error(_)));
    assert!(matches!(
        event(&mut active).await,
        Reply::Error(_) | Reply::Closed(_)
    ));
    timeout(Duration::from_secs(2), async {
        let mut byte = [0u8];
        assert!(!matches!(pre_tls.read(&mut byte).await, Ok(1)));
        assert!(!matches!(
            pre_attach.next().await,
            Some(Ok(Message::Text(_)))
        ));
    })
    .await
    .unwrap();
    rig.wait_epoch(epoch).await;
    assert_eq!(rig.counts(), (1, 1, 1));
    let (mut next, _) = rig.open(&rig.ticket("fresh")).await;
    assert!(matches!(event(&mut next).await, Reply::Ready(_)));
    close(&mut next).await;
}

#[tokio::test]
async fn idle_terminal_requires_its_own_pong_across_lease_renewals() {
    let rig = Rig::start(Fault::None, Duration::from_secs(12)).await;
    let (mut idle, _) = rig.open(&rig.ticket("idle")).await;
    let (mut lost, _) = rig.open(&rig.ticket("lost")).await;
    assert!(matches!(event(&mut idle).await, Reply::Ready(_)));
    assert!(matches!(event(&mut lost).await, Reply::Ready(_)));
    let start = Instant::now();

    // Polling a client automatically queues a Pong. Keep the broken
    // receiver unread, but replay the healthy connection's answers on it.
    let mut previous = None;
    for _ in 0..2 {
        let Some(Ok(Message::Ping(nonce))) =
            timeout(Duration::from_secs(31), idle.next()).await.unwrap()
        else {
            panic!("expected terminal liveness probe");
        };
        assert_eq!(nonce.len(), 16);
        assert_ne!(previous.as_ref(), Some(&nonce));
        idle.flush().await.unwrap();
        lost.send(Message::Pong(nonce.clone())).await.unwrap();
        lost.send(Message::Ping(nonce.clone())).await.unwrap();
        previous = Some(nonce);
        assert_eq!(rig.state("lost"), SessionState::Ready);
    }
    timeout(Duration::from_secs(12), async {
        while rig.state("lost") == SessionState::Ready {
            sleep(Duration::from_millis(30)).await;
        }
    })
    .await
    .unwrap();
    assert!(start.elapsed() >= Duration::from_secs(54));
    assert_eq!(rig.state("lost"), SessionState::Failed);
    assert_eq!(rig.counts(), (2, 2, 1));
    assert_eq!(rig.state("idle"), SessionState::Ready);
    close(&mut idle).await;
    assert_eq!(rig.counts(), (2, 2, 2));
}

#[tokio::test]
async fn periodic_renewal_survives_original_expiry() {
    let rig = Rig::start(Fault::None, Duration::from_millis(1200)).await;
    let (mut client, _) = rig.open(&rig.ticket("renew")).await;
    assert!(matches!(event(&mut client).await, Reply::Ready(_)));
    sleep(Duration::from_millis(1700)).await;
    assert_eq!(rig.state("renew"), SessionState::Ready);
    close(&mut client).await;
}

#[tokio::test]
async fn resize_stream_does_not_starve_renewal() {
    let rig = Rig::start(Fault::None, Duration::from_millis(1200)).await;
    let (mut client, _) = rig.open(&rig.ticket("busy")).await;
    assert!(matches!(event(&mut client).await, Reply::Ready(_)));
    let size = TerminalSize::try_new(91, 27).unwrap();
    let body = String::from_utf8(terminal::encode_client(&Client::Resize(size)).unwrap()).unwrap();
    let until = Instant::now() + Duration::from_millis(1600);
    while Instant::now() < until {
        for _ in 0..64 {
            client.feed(Message::text(body.clone())).await.unwrap();
        }
        client.flush().await.unwrap();
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rig.state("busy"), SessionState::Ready);
    close(&mut client).await;
}

#[tokio::test]
async fn renewal_with_lost_reply_cannot_extend_the_local_lease() {
    let rig = Rig::start(Fault::LoseRenewal, Duration::from_millis(1200)).await;
    let (mut client, _) = rig.open(&rig.ticket("expired")).await;
    assert!(matches!(event(&mut client).await, Reply::Ready(_)));
    timeout(Duration::from_secs(3), async {
        assert!(matches!(
            event(&mut client).await,
            Reply::Closed(terminal::Closed {
                reason: Reason::Timeout,
                ..
            })
        ));
    })
    .await
    .unwrap();
    assert_eq!(rig.counts(), (1, 1, 1));
}

#[tokio::test]
async fn concurrent_starts_keep_all_four_listener_addresses_reserved() {
    let rigs = futures_util::future::join_all(
        (0..6).map(|_| Rig::start(Fault::None, Duration::from_secs(60))),
    )
    .await;
    let mut addresses = std::collections::HashSet::new();
    for rig in &rigs {
        let api: std::net::SocketAddr = std::fs::read_to_string(rig.dir.join("api.addr"))
            .unwrap()
            .parse()
            .unwrap();
        for addr in [rig.cfg.terminal, rig.cfg.admin, rig.cfg.control, api] {
            assert!(addresses.insert(addr));
            assert_eq!(
                TcpListener::bind(addr).unwrap_err().kind(),
                std::io::ErrorKind::AddrInUse
            );
        }
    }
}
