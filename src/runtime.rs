//! Bounded browser entry, private probes, and one authenticated control owner.
use crate::{
    Result,
    config::Settings,
    control::{self, Channel},
    session::{self, Target},
    tls::Identity,
    ws,
};
use axum::{Router, http::StatusCode, routing::get};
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

fn probes(link: watch::Receiver<Option<Channel>>, slots: Arc<Semaphore>, limit: usize) -> Router {
    let rx = link.clone();
    let capacity = slots.clone();
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(move || async move {
                if ready(&rx) && capacity.available_permits() > 0 {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }),
        )
        .route(
            "/metrics",
            get(move || async move {
                format!(
                    "dn7_control_connected {}\ndn7_terminal_slots_used {}\n",
                    u8::from(ready(&link)),
                    limit - slots.available_permits()
                )
            }),
        )
}

/// The production binary has no target policy in M2. It can expose only its
/// private health surface, never a test fallback or public session endpoint.
pub async fn standby(settings: Settings) -> Result<()> {
    settings.validate()?;
    let (_, rx) = watch::channel(None);
    let app = probes(
        rx,
        Arc::new(Semaphore::new(settings.max_sessions)),
        settings.max_sessions,
    );
    axum::serve(TcpListener::bind(settings.admin).await?, app).await?;
    Ok(())
}

/// A caller must explicitly supply a target implementation. There is no default.
pub async fn run<T: Target>(settings: Settings, identity: Identity, target: T) -> Result<()> {
    settings.validate()?;
    let public = TcpListener::bind(settings.terminal).await?;
    let admin = TcpListener::bind(settings.admin).await?;
    let slots = Arc::new(Semaphore::new(settings.max_sessions));
    let (links, current) = watch::channel(None);
    let app = probes(current.clone(), slots.clone(), settings.max_sessions);
    let address = settings.control;
    let supervise = control::supervise(address, identity.control, links);
    let listen = async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                next = public.accept() => {
                    let (tcp, _) = next?;
                    let Some(channel) = current.borrow().clone().filter(Channel::alive) else {
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let tls = identity.terminal.clone();
                    let expected = settings.terminal.to_string();
                    let origin = settings.web_origin.clone();
                    let adapter = target.clone();
                    tasks.spawn(async move {
                        let _slot = permit;
                        let upgrade = async {
                            let io = timeout(Duration::from_secs(5), tls.accept(tcp)).await.ok()?.ok()?;
                            ws::accept(io, &expected, ws::TERMINAL_PATH, Some(&origin)).await.ok()
                        };
                        let Some(socket) = (tokio::select! {
                            biased;
                            _ = channel.closed() => None,
                            socket = upgrade => socket,
                        }) else { return };
                        if channel.alive() {
                            session::serve(socket, channel, adapter).await
                        }
                    });
                }
            }
        }
    };
    tokio::select! {
        _ = supervise => Err("control supervisor terminated".into()),
        r = axum::serve(admin,app) => Ok(r?),
        r = listen => r,
    }
}
