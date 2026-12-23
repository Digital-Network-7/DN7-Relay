//! Isolated HTTPS issuance and a mutually authenticated WebSocket endpoint.
//! Every listener is loopback-only. Faults are injected from Rust tests only.
use crate::{api, issuer::Issuer, lab_settings};
use dn7_protocol::v1::{
    control::{self, Revoked, ServerMessage as Down},
    session::SessionState,
};
use dn7_relay::{Result, tls, ws};
use futures_util::{SinkExt, StreamExt};
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use std::{
    fs,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{broadcast, watch},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use uuid::Uuid;

type Events = broadcast::Sender<(u64, Revoked)>;
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default, Clone, Copy)]
pub enum Fault {
    #[default]
    None,
    CancelBeforeConnecting,
    LoseConnecting,
    LoseReady,
    LoseReadyBeforeCommit,
    LoseRenewal,
    WrongReady,
    Fatal,
    FatalWithoutId,
}

struct Authority {
    issuer: Arc<Mutex<Issuer>>,
    events: Events,
    peer: Vec<u8>,
    instance: Uuid,
    host: String,
    control: TlsAcceptor,
    generation: watch::Sender<u64>,
    fault: Fault,
}
struct Binding(Arc<Mutex<Issuer>>, u64);
impl Drop for Binding {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.lock() {
            state.disconnect(self.1)
        }
    }
}

pub(crate) fn registered<T>(stream: &tokio_rustls::server::TlsStream<T>, leaf: &[u8]) -> bool {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .is_some_and(|cert| cert.as_ref() == leaf)
}

impl Authority {
    async fn connection(&self, stream: TcpStream) -> Result<()> {
        let stream = timeout(TIMEOUT, self.control.accept(stream)).await??;
        if !registered(&stream, &self.peer) {
            return Err("instance certificate not registered".into());
        }
        let mut socket = ws::accept(stream, &self.host, ws::CONTROL_PATH, None).await?;
        let mut events = self.events.subscribe();
        let mut generation = self.generation.subscribe();
        let epoch = {
            let mut state = self.issuer.lock().map_err(|_| "issuer lock")?;
            let epoch = state.bind(self.instance);
            self.generation.send_replace(epoch);
            epoch
        };
        let _binding = Binding(self.issuer.clone(), epoch);
        let idle = Duration::from_secs(30);
        let mut deadline = tokio::time::Instant::now() + idle;
        loop {
            if *generation.borrow_and_update() != epoch {
                break;
            }
            let reply = tokio::select! {
                biased;
                _ = generation.changed() => break,
                _ = tokio::time::sleep_until(deadline) => break,
                item = events.recv() => {
                    let (source, event) = item?;
                    if source != epoch {
                        continue;
                    }
                    Down::Revoked(event)
                }
                incoming = socket.next() => {
                    deadline = tokio::time::Instant::now() + idle;
                    let body = match incoming {
                        Some(Ok(Message::Text(text))) => text,
                        Some(Ok(Message::Ping(_))) => {
                            timeout(TIMEOUT, socket.flush()).await??;
                            continue;
                        }
                        Some(Ok(Message::Pong(_))) => continue,
                        _ => break,
                    };
                    let request = control::decode_relay(body.as_bytes())?;
                    if matches!(self.fault, Fault::LoseReadyBeforeCommit)
                        && matches!(&request, control::RelayMessage::Progress(p) if p.payload.state == SessionState::Ready)
                    {
                        continue;
                    }
                    let mut response = self.issuer.lock().map_err(|_| "issuer lock")?.handle(
                        epoch,
                        request,
                        Instant::now(),
                    );
                    match (&mut response, self.fault) {
                        (Down::Accepted(grant), Fault::CancelBeforeConnecting) => {
                            // Simulate a cancellation committed at the Server while its
                            // notification is delayed. Only the previous grant arrives.
                            self.issuer
                                .lock()
                                .map_err(|_| "issuer lock")?
                                .cancel(grant.payload.session_id);
                        }
                        (Down::Progressed(ack), Fault::LoseConnecting)
                            if ack.payload.state == SessionState::Connecting =>
                        {
                            continue;
                        }
                        (Down::Progressed(ack), Fault::LoseReady)
                            if ack.payload.state == SessionState::Ready =>
                        {
                            continue;
                        }
                        (Down::Progressed(ack), Fault::WrongReady)
                            if ack.payload.state == SessionState::Ready =>
                        {
                            ack.payload.seq = dn7_protocol::types::SequenceNumber::new(3)
                        }
                        (Down::Renewed(_), Fault::LoseRenewal) => continue,
                        (Down::Error(e), Fault::Fatal | Fault::FatalWithoutId) => {
                            if matches!(self.fault, Fault::FatalWithoutId) {
                                e.request_id = None;
                            }
                            e.payload = dn7_protocol::ErrorPayload::new(e.payload.code(), true, false);
                        }
                        _ => {}
                    }
                    response
                }
            };
            let bytes = control::encode_server(&reply)?;
            timeout(
                TIMEOUT,
                socket.send(Message::Text(String::from_utf8(bytes)?.into())),
            )
            .await??;
        }
        Ok(())
    }
}

async fn https(listener: TcpListener, acceptor: TlsAcceptor, api: axum::Router) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            result = listener.accept() => {
                let (stream, _) = result?;
                if tasks.len() >= 32 {
                    continue;
                }
                let accept = acceptor.clone();
                let service = TowerToHyperService::new(api.clone());
                tasks.spawn(async move {
                    let Ok(Ok(tls)) = timeout(TIMEOUT, accept.accept(stream)).await else {
                        return;
                    };
                    let conn = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .max_buf_size(32 * 1024)
                        .serve_connection(TokioIo::new(tls), service);
                    let _ = timeout(Duration::from_secs(10), conn).await;
                });
            }
        }
    }
}
pub struct Lab {
    pub issuer: Arc<Mutex<Issuer>>,
    control: SocketAddr,
    api: SocketAddr,
    service: Authority,
    router: axum::Router,
    web_tls: TlsAcceptor,
}

impl Lab {
    pub fn load(dir: &Path, ttl: Duration, fault: Fault) -> Result<Self> {
        let (settings, api) = lab_settings(dir)?;
        let token = fs::read_to_string(dir.join("api.token"))?;
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid token".into());
        }
        let instance = fs::read_to_string(dir.join("instance.id"))?.parse::<Uuid>()?;
        if instance.get_version_num() != 4 {
            return Err("invalid instance".into());
        }
        let issuer = Arc::new(Mutex::new(Issuer::new(
            format!("wss://{}{}", settings.terminal, ws::TERMINAL_PATH),
            ttl,
        )));
        let (events, _) = broadcast::channel(256);
        let router = api::router(issuer.clone(), events.clone(), token);
        let service = Authority {
            issuer: issuer.clone(),
            events,
            instance,
            host: settings.control.to_string(),
            fault,
            control: tls::server(dir, "control", Some("control-ca"))?,
            peer: fs::read(dir.join("instance.der"))?,
            generation: watch::channel(0).0,
        };
        Ok(Self {
            issuer,
            control: settings.control,
            api,
            service,
            router,
            web_tls: tls::server(dir, "api", None)?,
        })
    }

    /// Test harnesses can drive the same authenticated routes in memory.
    pub fn routes(&self) -> axum::Router {
        self.router.clone()
    }

    pub fn with_ssh(self, fixture: crate::openssh::Fixture) -> Result<Self> {
        self.issuer.lock().map_err(|_| "issuer lock")?.openssh = Some(fixture);
        Ok(self)
    }

    pub async fn run(self) -> Result<()> {
        let control = TcpListener::bind(self.control).await?;
        let api = TcpListener::bind(self.api).await?;
        self.run_bound(control, api).await
    }
    /// Adopt reserved loopback ports for parallel in-process tests.
    pub async fn run_bound(self, control: TcpListener, api: TcpListener) -> Result<()> {
        if control.local_addr()? != self.control || api.local_addr()? != self.api {
            return Err("listener differs from lab configuration".into());
        }
        let http = https(api, self.web_tls, self.router);
        tokio::pin!(http);
        let service = Arc::new(self.service);
        let mut sweep = tokio::time::interval(Duration::from_millis(250));
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                r = &mut http => return r,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                _ = sweep.tick() => self.issuer.lock().map_err(|_|"issuer lock")?.sweep(Instant::now()),
                incoming = control.accept() => {
                    let (stream, _) = incoming?;
                    if tasks.len() >= 8 {
                        continue;
                    }
                    let service = service.clone();
                    tasks.spawn(async move {
                        let _ = service.connection(stream).await;
                    });
                }
            }
        }
    }
}
