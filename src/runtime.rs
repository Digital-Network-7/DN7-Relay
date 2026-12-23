//! Bounded browser entry, private probes, and one authenticated control owner.
mod drain;
use crate::{
    Result,
    config::Settings,
    control::{self, Channel},
    session::{self, Target},
    tls::Identity,
    usage::LocalBooks,
    ws,
};
use axum::{Router, http::StatusCode, routing::get};
pub use drain::Drain;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::timeout,
};

fn ready(link: &watch::Receiver<Option<Channel>>) -> bool {
    link.borrow().as_ref().is_some_and(Channel::alive)
}

fn probes(
    link: watch::Receiver<Option<Channel>>,
    slots: Arc<Semaphore>,
    limit: usize,
    drain: Drain,
    books: Option<LocalBooks>,
) -> Router {
    let rx = link.clone();
    let capacity = slots.clone();
    let admission = drain.clone();
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(move || async move {
                if !admission.is_draining() && ready(&rx) && capacity.available_permits() > 0 {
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
                    "dn7_control_connected {}\ndn7_draining {}\ndn7_terminal_slots_used {}\n",
                    u8::from(ready(&link)),
                    u8::from(drain.is_draining()),
                    limit - slots.available_permits()
                );
                if let Some(books) = books {
                    let Ok(totals) = books.totals() else {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    };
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

/// Standby exposes only private health probes without an admission policy.
pub async fn standby(settings: Settings) -> Result<()> {
    settings.validate()?;
    let (_, rx) = watch::channel(None);
    let app = probes(
        rx,
        Arc::new(Semaphore::new(settings.max_sessions)),
        settings.max_sessions,
        Drain::default(),
        None,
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
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let drain = Drain::default();
    let relay = run_with_drain(settings, identity, target, drain.clone(), books);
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
    settings.validate()?;
    if public.local_addr()? != settings.terminal || admin.local_addr()? != settings.admin {
        return Err("listener differs from node settings".into());
    }
    let slots = Arc::new(Semaphore::new(settings.max_sessions));
    let (links, current) = watch::channel(None);
    let app = probes(
        current.clone(),
        slots.clone(),
        settings.max_sessions,
        drain.clone(),
        Some(books.clone()),
    );
    let address = settings.control;
    let supervise = control::supervise(address, identity.control, links);
    let listen = async move {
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
                next = public.accept() => {
                    let (tcp, _) = next?;
                    let Some(channel) = current.borrow().clone().filter(Channel::alive) else {
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let drain = drain.clone();
                    let tls = identity.terminal.clone();
                    let expected = settings.terminal.to_string();
                    let origin = settings.web_origin.clone();
                    let adapter = target.clone();
                    let books=books.clone();
                    tasks.spawn(async move {
                        let _slot = permit;
                        let upgrade = async {
                            let io = timeout(Duration::from_secs(5), tls.accept(tcp)).await.ok()?.ok()?;
                            ws::accept(io, &expected, ws::TERMINAL_PATH, Some(&origin)).await.ok()
                        };
                        let Some(socket) = (tokio::select! {
                            biased;
                            _ = drain.started() => None,
                            _ = channel.closed() => None,
                            socket = upgrade => socket,
                        }) else { return };
                        if channel.alive() {
                            session::serve(socket, channel, adapter,drain,books).await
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
