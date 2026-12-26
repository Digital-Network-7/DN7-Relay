//! Bounded browser entry, private probes, and one authenticated control owner.
mod accept;
mod drain;
use crate::{
    Result,
    config::Settings,
    control::{self, Channel, Link, Role, Terminal},
    session::{self, Target},
    tls::Identity,
    usage::LocalBooks,
    ws,
};
use axum::{Router, http::StatusCode, routing::get};
pub use drain::Drain;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

fn ready<R: Role>(link: &watch::Receiver<Option<Link<R>>>) -> bool {
    link.borrow().as_ref().is_some_and(Link::alive)
}

fn liveness() -> Router {
    Router::new().route("/livez", get(|| async { StatusCode::OK }))
}

fn probes<R: Role>(
    link: watch::Receiver<Option<Link<R>>>,
    slots: Arc<Semaphore>,
    limit: usize,
    drain: Drain,
    books: Option<LocalBooks>,
    revocations: control::Revocations,
) -> Router {
    let rx = link.clone();
    let capacity = slots.clone();
    let admission = drain.clone();
    let policy = books.clone();
    liveness()
        .route(
            "/readyz",
            get(move || async move {
                if !admission.is_draining()
                    && ready(&rx)
                    && capacity.available_permits() > 0
                    && policy.as_ref().is_none_or(LocalBooks::admits)
                {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        )
        .route(
            "/metrics",
            get(move || async move {
                use axum::response::IntoResponse;
                use std::fmt::Write;
                let mut metrics = format!(
                    "dn7_control_connected {}\ndn7_draining {}\n{} {}\n",
                    u8::from(ready(&link)),
                    u8::from(drain.is_draining()),
                    R::SLOT_METRIC,
                    limit - slots.available_permits()
                );
                if let Some(books) = books {
                    revocations.render(&mut metrics);
                    let Ok(totals) = books.totals() else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
                    match books.remaining() {
                        Ok(Some(n)) => {
                            let _ = writeln!(metrics, "dn7_forwarding_permits_bytes {n}");
                            let high = totals.high_speed;
                            for (state, n) in [
                                ("confirmed_total", high.confirmed),
                                ("pending", high.pending),
                                ("unknown", high.unknown),
                            ] {
                                let _ = writeln!(metrics, "dn7_high_speed_bytes_{state} {n}");
                            }
                        }
                        Ok(None) => (),
                        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
                    }
                    for (direction, counts) in
                        [("upload", totals.upload), ("download", totals.download)]
                    {
                        for (kind, value) in [
                            ("confirmed_total", counts.confirmed),
                            ("pending", counts.pending),
                            ("unknown", counts.unknown),
                        ] {
                            let _ = writeln!(
                                metrics,
                                "dn7_payload_bytes_{kind}{{direction=\"{direction}\"}} {value}"
                            );
                        }
                    }
                }
                metrics.into_response()
            }),
        )
}

/// An unpaired node cannot acquire a control link or become ready.
pub async fn unpaired(settings: Settings) -> Result<()> {
    settings.validate()?;
    let app = liveness().route("/readyz", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
    axum::serve(TcpListener::bind(settings.admin).await?, app).await?;
    Ok(())
}

/// Standby exposes only private health probes without an admission policy.
pub async fn standby(settings: Settings) -> Result<()> {
    settings.validate()?;
    let (_, rx) = watch::channel(None::<Channel>);
    let app = probes(
        rx,
        Arc::new(Semaphore::new(settings.max_sessions)),
        settings.max_sessions,
        Drain::default(),
        None,
        control::Revocations::default(),
    );
    axum::serve(TcpListener::bind(settings.admin).await?, app).await?;
    Ok(())
}

/// A caller must explicitly supply a target implementation. There is no default.
/// SIGTERM or Ctrl+C closes admission first. A second signal ends the grace period.
#[cfg(unix)]
pub async fn run<T: Target>(
    settings: Settings,
    identity: Identity,
    target: T,
    books: LocalBooks,
) -> Result<()> {
    run_service(settings, identity, TerminalService(target), books).await
}

pub(crate) type Transport = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
/// Browser sessions and Agent standby have different admission policies.
/// Standby has no browser origin or payload budget, by construction.
#[derive(Clone)]
pub(crate) struct Browser {
    pub(crate) books: LocalBooks,
    pub(crate) origin: String,
}
pub(crate) trait Admission: Clone + Send + Sync + 'static {
    fn books(&self) -> Option<LocalBooks> {
        None
    }
}
impl Admission for Browser {
    fn books(&self) -> Option<LocalBooks> {
        Some(self.books.clone())
    }
}
impl Admission for () {}

pub(crate) struct Listeners<P: Admission> {
    pub(crate) data: SocketAddr,
    pub(crate) control: SocketAddr,
    pub(crate) control_pin: Option<rustls::pki_types::CertificateDer<'static>>,
    pub(crate) admin: SocketAddr,
    pub(crate) limit: usize,
    pub(crate) policy: P,
}
impl Listeners<Browser> {
    fn browser(settings: Settings, books: LocalBooks) -> Result<Self> {
        settings.validate()?;
        Ok(Self {
            data: settings.terminal,
            control: settings.control,
            control_pin: None,
            admin: settings.admin,
            limit: settings.max_sessions,
            policy: Browser {
                books,
                origin: settings.web_origin,
            },
        })
    }
}

pub(crate) struct Context<R: Role, P: Admission = Browser> {
    pub(crate) link: Link<R>,
    pub(crate) drain: Drain,
    pub(crate) expected: String,
    pub(crate) policy: P,
}

pub(crate) trait Service: Clone + Send + Sync + 'static {
    type Control: Role;
    type Policy: Admission;
    fn serve(
        self,
        io: Transport,
        ctx: Context<Self::Control, Self::Policy>,
    ) -> impl Future<Output = ()> + Send;
}

#[derive(Clone)]
struct TerminalService<T>(T);
impl<T: Target> Service for TerminalService<T> {
    type Control = Terminal;
    type Policy = Browser;
    async fn serve(self, io: Transport, ctx: Context<Terminal>) {
        let Context {
            link,
            drain,
            expected,
            policy: Browser { books, origin },
        } = ctx;
        let socket = tokio::select! {
            biased;
            _=drain.started()=>return,
            _=link.closed()=>return,
            s=ws::accept(io,&expected,ws::TERMINAL_PATH,Some(&origin))=>s,
        };
        if let Ok(socket) = socket
            && link.alive()
        {
            session::serve(socket, link, self.0, drain, books).await
        }
    }
}

#[cfg(unix)]
pub(crate) async fn run_service<S: Service<Policy = Browser>>(
    settings: Settings,
    identity: Identity,
    service: S,
    books: LocalBooks,
) -> Result<()> {
    run_listeners(Listeners::browser(settings, books)?, identity, service).await
}

#[cfg(unix)]
pub(crate) async fn run_listeners<S: Service>(
    settings: Listeners<S::Policy>,
    identity: Identity,
    service: S,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let drain = Drain::default();
    let public = TcpListener::bind(settings.data).await?;
    let admin = TcpListener::bind(settings.admin).await?;
    let relay = serve_bound(settings, identity, service, drain.clone(), public, admin);
    tokio::pin!(relay);
    for grace in [Drain::MAX_GRACE, Duration::ZERO] {
        tokio::select! {
            result=&mut relay=>return result,
            _=term.recv()=>drain.request(grace),
            _=interrupt.recv()=>drain.request(grace),
        }
    }
    relay.await
}

/// Only the local supervisor can request a drain. No public management route.
pub async fn run_with_drain<T: Target>(
    settings: Settings,
    identity: Identity,
    target: T,
    drain: Drain,
    books: LocalBooks,
) -> Result<()> {
    settings.validate()?;
    let public = TcpListener::bind(settings.terminal).await?;
    let admin = TcpListener::bind(settings.admin).await?;
    run_bound(settings, identity, target, drain, books, public, admin).await
}

/// Use existing listeners without giving up their reservations between
/// address selection and startup. The configured endpoints remain binding.
pub async fn run_bound<T: Target>(
    settings: Settings,
    identity: Identity,
    target: T,
    drain: Drain,
    books: LocalBooks,
    public: TcpListener,
    admin: TcpListener,
) -> Result<()> {
    serve_bound(
        Listeners::browser(settings, books)?,
        identity,
        TerminalService(target),
        drain,
        public,
        admin,
    )
    .await
}

async fn serve_bound<S: Service>(
    settings: Listeners<S::Policy>,
    identity: Identity,
    service: S,
    drain: Drain,
    public: TcpListener,
    admin: TcpListener,
) -> Result<()> {
    if public.local_addr()? != settings.data || admin.local_addr()? != settings.admin {
        return Err("listener differs from node settings".into());
    }
    let slots = Arc::new(Semaphore::new(settings.limit));
    let (links, current) = watch::channel(None::<Link<S::Control>>);
    let revocations = control::Revocations::default();
    let app = probes(
        current.clone(),
        slots.clone(),
        settings.limit,
        drain.clone(),
        settings.policy.books(),
        revocations.clone(),
    );
    let address = settings.control;
    let supervise = control::supervise(
        address,
        identity.control,
        settings.control_pin,
        links,
        revocations,
        control::Source {
            drain: drain.clone(),
            books: settings.policy.books(),
        },
    );
    let listen = async move {
        let mut incoming = accept::Accept::default();
        let mut tasks = JoinSet::new();
        let announced = drain.started();
        tokio::pin!(announced);
        loop {
            tokio::select! {
                biased;
                _ = &mut announced => break,
                task = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(error))=task {return Err(error.into());}
                }
                next = incoming.next(|| public.accept()) => {
                    let (tcp, _) = next?;
                    if settings.policy.books().is_some_and(|books|!books.admits()){continue}
                    let Some(channel) = current.borrow().clone().filter(Link::alive) else {
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let drain = drain.clone();
                    let tls = identity.terminal.clone();
                    let expected = settings.data.to_string();
                    let policy = settings.policy.clone();
                    let adapter = service.clone();
                    tasks.spawn(async move {
                        let _slot = permit;
                        let transport = tokio::select! {
                            biased;
                            _ = drain.started() => return,
                            _ = channel.closed() => return,
                            v = timeout(Duration::from_secs(5),tls.accept(tcp)) => v,
                        };
                        if let Ok(Ok(io))=transport && channel.alive() {
                            adapter.serve(io,Context{link:channel,drain,expected,policy}).await;
                        }
                    });
                }
            }
        }
        drop(public);
        let join = async {
            while let Some(task) = tasks.join_next().await {
                task?;
            }
            Ok::<(), tokio::task::JoinError>(())
        };
        // At the deadline owners release the target immediately. Give only
        // their final state reports and close frames a bounded cleanup period.
        tokio::select! {
            result=join=>result?,
            _=async { drain.deadline().await; tokio::time::sleep(control::RPC_TIMEOUT).await; }=>{
                tasks.shutdown().await;
            }
        }
        Ok(())
    };
    tokio::select! {
        _ = supervise => Err("control supervisor terminated".into()),
        r = axum::serve(admin,app) => Ok(r?),
        r = listen => r,
    }
}
