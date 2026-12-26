//! One authenticated transport owns all its waiters. A reconnect gets a new
//! mailbox and revocation stream. No request can migrate to another generation.
mod admission;
pub(crate) use admission::Source;
mod observation;
use crate::{Result, ws};
use dn7_protocol::{
    ErrorCode,
    types::RequestId,
    v1::control::{self, RelayMessage as Up, Revoked, ServerMessage as Down},
};
use futures_util::{SinkExt, StreamExt};
pub(crate) use observation::{Notice, Revocations};
use std::{collections::HashMap, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{broadcast, mpsc, oneshot, watch},
    time::{Instant, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message;

pub(crate) type Waiters<D = Down> = HashMap<RequestId, oneshot::Sender<D>>;

/// Each role owns its wire codec, pending table and revocation stream.
/// There is no generic path or public untyped dispatch entry point.
pub(crate) trait Role: Clone + Send + Sync + 'static {
    type Response: Send + 'static;
    type Event: Clone + Send + 'static;
    const PATH: &'static str;
    const SLOT_METRIC: &'static str;
    fn receive(
        data: &[u8],
        pending: &mut Waiters<Self::Response>,
        events: &broadcast::Sender<Self::Event>,
    ) -> Result<()>;
}
#[derive(Clone)]
pub(crate) struct Terminal;
impl Role for Terminal {
    type Response = Down;
    type Event = Notice<Revoked>;
    const PATH: &'static str = ws::CONTROL_PATH;
    const SLOT_METRIC: &'static str = "dn7_terminal_slots_used";
    fn receive(
        data: &[u8],
        pending: &mut Waiters,
        events: &broadcast::Sender<Notice<Revoked>>,
    ) -> Result<()> {
        let received = Instant::now();
        dispatch(control::decode_server(data)?, pending, events, received)
    }
}
pub(crate) type Channel = Link<Terminal>;
enum Outbound<D> {
    Call(Request<D>),
    Notify {
        data: Vec<u8>,
        sent: oneshot::Sender<()>,
    },
}
#[cfg(test)]
impl<D> Outbound<D> {
    fn call(self) -> Request<D> {
        let Self::Call(r) = self else {
            panic!("request expected")
        };
        r
    }
}

struct Request<D> {
    deadline: Instant,
    id: RequestId,
    data: Vec<u8>,
    reply: oneshot::Sender<D>,
}

impl<R: Role> Clone for Link<R> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            events: self.events.clone(),
            failed: self.failed.clone(),
            revocations: self.revocations.clone(),
        }
    }
}

pub(crate) struct Link<R: Role> {
    pub(crate) revocations: Revocations,
    tx: mpsc::Sender<Outbound<R::Response>>,
    failed: watch::Sender<bool>,
    events: broadcast::Sender<R::Event>,
}

const LIMIT: usize = 256;
pub(crate) const RPC_TIMEOUT: Duration = Duration::from_secs(5);

// Terminal and file owners check expiry before their renewal timer. During
// a drain Server may only echo (or shorten) the old deadline. Renewing
// after a third of each shrinking interval cannot extend that lease.
pub(crate) fn next_renewal(previous: Instant, base: Instant, expires: Instant) -> Instant {
    if expires <= previous {
        expires
    } else {
        base + expires.saturating_duration_since(base) / 3
    }
}

impl<R: Role> Link<R> {
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<R::Event> {
        self.events.subscribe()
    }
    pub(crate) async fn closed(&self) {
        self.tx.closed().await
    }
    pub(crate) fn alive(&self) -> bool {
        !self.tx.is_closed() && !*self.failed.borrow()
    }
    /// For a mandatory one-way notification, either complete a bounded
    /// write on the original link or retire that entire control generation.
    pub(crate) async fn notify(&self, data: Vec<u8>) {
        let (sent, rx) = oneshot::channel();
        let send = async {
            self.tx
                .send(Outbound::Notify { data, sent })
                .await
                .map_err(|_| ())?;
            rx.await.map_err(|_| ())
        };
        if !matches!(timeout(RPC_TIMEOUT, send).await, Ok(Ok(()))) {
            self.failed.send_replace(true);
        }
    }
    pub(crate) async fn rpc(
        &self,
        id: RequestId,
        data: Vec<u8>,
    ) -> std::result::Result<R::Response, ErrorCode> {
        let deadline = Instant::now() + RPC_TIMEOUT;
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(Outbound::Call(Request {
                deadline,
                id,
                data,
                reply,
            }))
            .map_err(|_| ErrorCode::RelayUnavailable)?;
        let response = tokio::time::timeout_at(deadline, rx)
            .await
            .map_err(|_| ErrorCode::RelayUnavailable)?
            .map_err(|_| ErrorCode::RelayUnavailable)?;
        // The response and timer can become ready in the same poll.
        if Instant::now() >= deadline || !self.alive() {
            return Err(ErrorCode::RelayUnavailable);
        }
        Ok(response)
    }
}

impl Channel {
    pub(crate) async fn request(&self, msg: Up) -> std::result::Result<Down, ErrorCode> {
        let id = match &msg {
            Up::Redeem(v) => v.request_id,
            Up::Progress(v) => v.request_id,
            Up::Renew(v) => v.request_id,
        };
        let data = control::encode_relay(&msg).map_err(|_| ErrorCode::ProtocolInvalidState)?;
        match self.rpc(id, data).await? {
            Down::Error(e) => Err(match e.payload.code() {
                ErrorCode::Unknown => ErrorCode::RelayUnavailable,
                code => code,
            }),
            other => Ok(other),
        }
    }
}

fn dispatch(
    message: Down,
    pending: &mut Waiters,
    events: &broadcast::Sender<Notice<Revoked>>,
    received: Instant,
) -> Result<()> {
    let id = match &message {
        Down::Error(e) if e.payload.fatal() => return Err("fatal control failure".into()),
        Down::Error(e) => e.request_id,
        Down::Accepted(v) => Some(v.request_id),
        Down::Progressed(v) => Some(v.request_id),
        Down::Renewed(v) => Some(v.request_id),
        Down::Revoked(event) => {
            let _ = events.send(Notice {
                received,
                event: *event,
            });
            return Ok(());
        }
    };
    if let Some(reply) = id.and_then(|id| pending.remove(&id)) {
        let _ = reply.send(message);
    }
    Ok(())
}

pub(crate) async fn drive<S: AsyncRead + AsyncWrite + Unpin, R: Role>(
    sock: ws::Socket<S>,
    links: &watch::Sender<Option<Link<R>>>,
) -> Result<()> {
    drive_observed(sock, links, Revocations::default(), None).await
}

async fn drive_observed<S: AsyncRead + AsyncWrite + Unpin, R: Role>(
    mut sock: ws::Socket<S>,
    links: &watch::Sender<Option<Link<R>>>,
    revocations: Revocations,
    source: Option<&Source>,
) -> Result<()> {
    // Do not publish the generation or start its heartbeat until the first
    // negotiated frame has been sent. Read local state afresh on reconnect.
    let active = if let Some(source) = source {
        let state = source.current();
        timeout(RPC_TIMEOUT, sock.send(Message::text(state.wire()))).await??;
        source.active(state)
    } else {
        None
    };
    let (tx, mut rx) = mpsc::channel(LIMIT);
    let (events, _) = broadcast::channel(LIMIT);
    let (failed, mut failure) = watch::channel(false);
    links.send_replace(Some(Link {
        revocations,
        failed,
        tx,
        events: events.clone(),
    }));
    // Both halves are owned by this generation. A stalled send must not
    // delay receipt of a revocation or a fatal error. Drop both together.
    let (mut sink, mut stream) = sock.split();
    let pending = std::sync::Mutex::new(Waiters::<R::Response>::new());
    let flush = tokio::sync::Notify::new();
    let read = async {
        loop {
            let frame = timeout(Duration::from_secs(30), stream.next()).await?;
            match frame {
                Some(Ok(Message::Text(body))) => {
                    let mut table = pending.lock().map_err(|_| "lost control waiters")?;
                    R::receive(body.as_bytes(), &mut table, &events)?;
                }
                Some(Ok(Message::Ping(_))) => flush.notify_one(),
                Some(Ok(Message::Pong(_))) => {}
                _ => return Err("control channel ended".into()),
            }
        }
    };
    let write = async {
        let period = Duration::from_secs(10);
        // The metering endpoint requires a typed open as its first frame.
        let first = if R::PATH == dn7_protocol::metering::v1::CONTROL_PATH {
            Instant::now() + period
        } else {
            Instant::now()
        };
        let mut heartbeat = tokio::time::interval_at(first, period);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut notice = std::pin::pin!(admission::next(active));
        loop {
            let outbound = tokio::select! {
                state = &mut notice => {
                    notice.set(admission::next(active.and_then(|s|s.active(state))));
                    Message::text(state.wire())
                }
                request = rx.recv() => {
                    let r = match request.ok_or("connection owner ended")?{
                        Outbound::Call(r)=>r,
                        Outbound::Notify{data,sent}=>{
                            let frame=Message::Text(String::from_utf8(data)?.into());
                            timeout(RPC_TIMEOUT,sink.send(frame)).await??;
                            let _=sent.send(());
                            continue
                        }
                    };
                    if r.reply.is_closed() || Instant::now() >= r.deadline {
                        continue;
                    }
                    let mut table = pending.lock().map_err(|_| "lost control waiters")?;
                    table.retain(|_, v| !v.is_closed());
                    if table.len() >= LIMIT || table.insert(r.id, r.reply).is_some() {
                        return Err("control capacity or correlation violation".into());
                    }
                    Message::Text(String::from_utf8(r.data)?.into())
                }
                _ = flush.notified() => {
                    timeout(RPC_TIMEOUT, sink.flush()).await??;
                    continue;
                }
                _ = heartbeat.tick() => Message::Ping(Default::default()),
            };
            timeout(RPC_TIMEOUT, sink.send(outbound)).await??;
        }
    };
    tokio::select! {
        biased;
        _=failure.changed()=>Err("control generation stopped".into()),
        result = read => result,
        result = write => result,
    }
}

/// Network notices use a separate message loop. They share the same exact
/// leaf check and validated WebSocket handshake with the request roles.
pub(crate) async fn connect_control(
    addr: SocketAddr,
    tls: &TlsConnector,
    pin: Option<&rustls::pki_types::CertificateDer<'_>>,
    path: &'static str,
) -> Result<(
    ws::Socket<tokio_rustls::client::TlsStream<TcpStream>>,
    crate::tls::validity::Window,
    bool,
)> {
    let stream = TcpStream::connect(addr).await?;
    let stream = tls.connect(addr.ip().into(), stream).await?;
    let [server] = stream
        .get_ref()
        .1
        .peer_certificates()
        .ok_or("control identity missing")?
    else {
        return Err("ambiguous control peer".into());
    };
    if pin.is_some_and(|leaf| leaf != server) {
        return Err("unexpected control identity".into());
    }
    let (valid, _) =
        crate::tls::validity::Window::read(server.as_ref(), crate::tls::validity::Role::Server)?;
    let url = format!("wss://{addr}{}", path);
    let (socket, enabled) = ws::control(stream, &url, path).await?;
    Ok((socket, valid, enabled))
}

pub(crate) async fn reconnect(retry: &mut Duration) {
    let jitter = Duration::from_millis(u64::from(uuid::Uuid::new_v4().as_bytes()[0]));
    tokio::time::sleep(*retry + jitter).await;
    *retry = (*retry * 2).min(Duration::from_secs(10));
}

pub(crate) async fn supervise<R: Role>(
    addr: SocketAddr,
    tls: TlsConnector,
    pin: Option<rustls::pki_types::CertificateDer<'static>>,
    links: watch::Sender<Option<Link<R>>>,
    revocations: Revocations,
    source: Source,
) {
    let mut retry = Duration::from_millis(250);
    loop {
        let open = connect_control(addr, &tls, pin.as_ref(), R::PATH);
        if let Ok(Ok((socket, valid, enabled))) = timeout(RPC_TIMEOUT, open).await {
            let connected = Instant::now();
            tokio::select! {
                biased;
                _=valid.expired()=>(),
                _=drive_observed(socket,&links,revocations.clone(),enabled.then_some(&source))=>(),
            }
            if connected.elapsed() >= Duration::from_secs(30) {
                retry = Duration::from_millis(250)
            }
        }
        links.send_replace(None);
        reconnect(&mut retry).await;
    }
}

#[cfg(test)]
pub(crate) async fn test_peer<R: Role>() -> (
    Link<R>,
    tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
) {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let url = format!("wss://authority.example{}", R::PATH);
    let (local, peer) = tokio::join!(
        ws::control(a, &url, R::PATH),
        tokio_tungstenite::accept_async(b)
    );
    let (links, mut current) = watch::channel(None::<Link<R>>);
    tokio::spawn(async move {
        let (socket, negotiated) = local.unwrap();
        assert!(!negotiated);
        let _ = drive(socket, &links).await;
    });
    current.changed().await.unwrap();
    let link = current.borrow().clone().unwrap();
    (link, peer.unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dn7_protocol::{ErrorPayload, v1::Failure};
    #[tokio::test(start_paused = true)]
    async fn mandatory_notifications_fence_a_stalled_control_generation() {
        let (tx, mut rx) = mpsc::channel(1);
        let channel = Channel {
            revocations: Default::default(),
            tx,
            failed: watch::channel(false).0,
            events: broadcast::channel(1).0,
        };
        let observer = channel.clone();
        let job = tokio::spawn(async move { channel.notify(Vec::new()).await });
        let write = rx.recv().await.unwrap();
        assert!(observer.alive());
        tokio::time::advance(RPC_TIMEOUT).await;
        job.await.unwrap();
        assert!(!observer.alive());
        let Outbound::Notify { sent, .. } = write else {
            panic!()
        };
        assert!(sent.send(()).is_err());
        assert!(!observer.alive());
    }
    #[tokio::test(start_paused = true)]
    async fn matching_reply_at_deadline_is_too_late() {
        let (tx, mut rx) = mpsc::channel(1);
        let channel = Channel {
            revocations: Default::default(),
            tx,
            failed: watch::channel(false).0,
            events: broadcast::channel(1).0,
        };
        let request = control::decode_relay(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/upstream/redeem.json"
        )))
        .unwrap();
        let response = control::decode_server(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/accepted.json"
        )))
        .unwrap();
        let op = channel.request(request);
        tokio::pin!(op);
        let pending = tokio::select! {
            biased;
            _ = &mut op => panic!("early completion"),
            r = rx.recv() => r.unwrap().call(),
        };
        tokio::time::advance(RPC_TIMEOUT).await;
        assert!(pending.reply.send(response).is_ok());
        assert!(matches!(op.await, Err(ErrorCode::RelayUnavailable)));
    }

    #[tokio::test(start_paused = true)]
    async fn old_channel_reply_at_23s_cannot_renew_at_20s_for_another_60s() {
        use dn7_protocol::v1::lease::{LeaseError, RelayLease};
        let Down::Renewed(response) = control::decode_server(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/renewed.json"
        )))
        .unwrap() else {
            panic!("expected renewal")
        };
        let clock = Instant::now();
        let grant = &response.payload;
        let mut lease = RelayLease::new(
            grant.session_id,
            grant.session_lease_id,
            grant.lease_ttl_ms,
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        let channel = Channel {
            revocations: Default::default(),
            tx,
            failed: watch::channel(false).0,
            events: broadcast::channel(1).0,
        };
        tokio::time::advance(Duration::from_secs(20)).await;
        let id = response.request_id;
        let payload = lease.begin_renewal(id, clock.elapsed()).unwrap();
        let renewal = channel.request(Up::Renew(dn7_protocol::v1::Correlated {
            request_id: id,
            payload,
        }));
        tokio::pin!(renewal);
        let waiter = tokio::select! {
            biased;
            _ = &mut renewal => panic!("early completion"),
            op = rx.recv() => op.unwrap().call()
        };
        drop(rx);
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(waiter.reply.send(Down::Renewed(response)).is_ok());
        assert!(matches!(renewal.await, Err(ErrorCode::RelayUnavailable)));
        lease.discard_renewal(id).unwrap();
        assert_eq!(
            lease.accept_renewal(id, grant, clock.elapsed()),
            Err(LeaseError::UnexpectedRenewal)
        );
        tokio::time::advance(Duration::from_secs(37)).await;
        assert_eq!(lease.check(clock.elapsed()), Err(LeaseError::Expired));
    }

    #[tokio::test]
    async fn unknown_denial_is_local_and_never_retried() {
        let (tx, mut rx) = mpsc::channel(1);
        let channel = Channel {
            revocations: Default::default(),
            tx,
            failed: watch::channel(false).0,
            events: broadcast::channel(1).0,
        };
        let msg = control::decode_relay(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/upstream/redeem.json"
        )))
        .unwrap();
        let request = channel.request(msg);
        tokio::pin!(request);
        let waiter = tokio::select! {
            biased;
            _ = &mut request => panic!("early completion"),
            op = rx.recv() => op.unwrap().call()
        };
        let wire = include_str!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/error.json"
        ))
        .replace("auth.invalid_grant", "future.new_denial")
        .replace("true", "false");
        let response = control::decode_server(wire.as_bytes()).unwrap();
        let mut requests = Waiters::from([(waiter.id, waiter.reply)]);
        dispatch(response, &mut requests, &channel.events, Instant::now()).unwrap();
        assert!(matches!(request.await, Err(ErrorCode::RelayUnavailable)));
        assert!(requests.is_empty() && rx.is_empty() && channel.alive());
    }

    #[tokio::test(start_paused = true)]
    async fn revocation_and_fatal_error_preempt_a_blocked_control_write() {
        // The peer stops consuming after the handshake. The request below
        // cannot fit into the duplex buffer even if no other frame is queued.
        let (a, b) = tokio::io::duplex(1024);
        let (client, peer) = tokio::join!(
            ws::connect(a, "wss://relay.example/relay/v1/control", None),
            ws::accept(b, "relay.example", ws::CONTROL_PATH, None)
        );
        let mut peer = peer.unwrap();
        let (links, mut current) = watch::channel(None);
        let task = tokio::spawn(async move { drive::<_, Terminal>(client.unwrap(), &links).await });
        current.changed().await.unwrap();
        let link = current.borrow().clone().unwrap();
        let mut events = link.subscribe();
        let (reply, mut rx) = oneshot::channel();
        link.tx
            .try_send(Outbound::Call(Request {
                deadline: Instant::now() + RPC_TIMEOUT,
                id: RequestId::try_from(uuid::Uuid::new_v4()).unwrap(),
                data: vec![b'x'; 8192],
                reply,
            }))
            .unwrap();
        tokio::task::yield_now().await;
        assert_eq!(link.tx.capacity(), LIMIT);
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let revoked = include_str!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/revoked.json"
        ));
        let fatal = include_str!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/error.json"
        ));
        timeout(Duration::from_millis(100), async {
            peer.send(Message::text(revoked)).await.unwrap();
            let event = events.recv().await.unwrap();
            assert_eq!(
                Down::Revoked(event.event),
                control::decode_server(revoked.as_bytes()).unwrap()
            );
            peer.send(Message::text(fatal)).await.unwrap();
            link.closed().await;
        })
        .await
        .unwrap();
        assert!(rx.await.is_err());
        assert!(task.await.unwrap().is_err());
    }

    fn deny(request_id: Option<RequestId>, fatal: bool) -> Down {
        Down::Error(Failure {
            request_id,
            payload: ErrorPayload::new(ErrorCode::AuthInvalidGrant, fatal, false),
        })
    }
    #[tokio::test]
    async fn distinguish_request_denial_from_fatal_link_failure() {
        let (events, _) = broadcast::channel(2);
        let mut pending = Waiters::new();
        let a = RequestId::try_from(uuid::Uuid::new_v4()).unwrap();
        let b = RequestId::try_from(uuid::Uuid::new_v4()).unwrap();
        let (at, ar) = oneshot::channel();
        let (bt, mut br) = oneshot::channel();
        pending.insert(a, at);
        pending.insert(b, bt);
        dispatch(deny(Some(a), false), &mut pending, &events, Instant::now()).unwrap();
        assert!(matches!(ar.await, Ok(Down::Error(_))));
        assert!(br.try_recv().is_err());
        assert_eq!(pending.len(), 1);
        for id in [Some(b), None] {
            assert!(dispatch(deny(id, true), &mut pending, &events, Instant::now()).is_err())
        }
    }
}
