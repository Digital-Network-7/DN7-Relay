//! Per-terminal owner. The transport is responsible for cancellation, timers
//! and binding Core's transitions to the same control generation.
use crate::{
    control::{Channel, RPC_TIMEOUT},
    ws::Socket,
};
use dn7_protocol::{
    ErrorCode::{self, AuthInvalidGrant, ProtocolInvalidState, RelayUnavailable},
    ErrorPayload,
    types::{RequestId, SequenceNumber, SessionId, TerminalSize},
    v1::{
        Correlated, Failure, OUTPUT_WINDOW_BYTES, Reason,
        control::{Accepted, Progress, RelayMessage as Up, Revoked, ServerMessage as Down},
        exchange::PendingGrant,
        lease::RelayLease,
        session::{RelaySession, SessionState},
        terminal::{self, ClientMessage as Client, RelayMessage as Terminal},
    },
};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use std::{num::NonZeroU32, time::Duration};
use tokio::{
    net::TcpStream,
    sync::broadcast,
    time::{Instant, sleep_until, timeout},
};
use tokio_tungstenite::tungstenite::Message;

type Browser = Socket<tokio_rustls::server::TlsStream<TcpStream>>;
type In = SplitStream<Browser>;
type Out = SplitSink<Browser, Message>;
type Outcome<T> = Result<T, ErrorCode>;

/// Implementations must enforce their target, identity and budget policy
/// before attempting any I/O. M2.2 provides a separate, simulated adapter.
pub trait Target: Clone + Send + Sync + 'static {
    type Connection: Connection;
    fn connect(&self, grant: &Accepted) -> impl Future<Output = Outcome<Self::Connection>> + Send;
}

pub trait Connection: Send {
    fn open_pty(&mut self, size: TerminalSize) -> impl Future<Output = Outcome<()>> + Send;
}

fn fresh() -> RequestId {
    RequestId::try_from(uuid::Uuid::new_v4()).expect("valid v4 UUID")
}
async fn text(out: &mut Out, msg: Terminal) -> Outcome<()> {
    let raw = terminal::encode_relay(&msg).map_err(|_| ProtocolInvalidState)?;
    let body = String::from_utf8(raw).map_err(|_| ProtocolInvalidState)?;
    timeout(RPC_TIMEOUT, out.send(Message::Text(body.into())))
        .await
        .map_err(|_| RelayUnavailable)?
        .map_err(|_| RelayUnavailable)
}

async fn input(reader: &mut In) -> Outcome<Client> {
    loop {
        match reader.next().await {
            Some(Ok(Message::Text(body))) => {
                return terminal::decode_client(body.as_bytes()).map_err(|_| ProtocolInvalidState);
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            _ => return Err(ProtocolInvalidState),
        }
    }
}

struct Grant {
    data: std::sync::Arc<Accepted>,
    lease: RelayLease,
    start: Instant,
    expires: Instant,
    renew_at: Instant,
    last: u64,
}
impl Grant {
    fn new(data: Accepted, start: Instant, sent: Duration) -> Outcome<Self> {
        let ttl = Duration::from_millis(data.lease_ttl_ms.get().into());
        let lease = RelayLease::new(
            data.session_id,
            data.session_lease_id,
            data.lease_ttl_ms,
            sent,
            start.elapsed(),
        )
        .map_err(|_| AuthInvalidGrant)?;
        Ok(Self {
            data: std::sync::Arc::new(data),
            lease,
            start,
            expires: start + sent + ttl,
            renew_at: start + sent + ttl / 3,
            last: 0,
        })
    }
    fn progress(&mut self, state: SessionState) -> Correlated<Progress> {
        // Consume a sequence on allocation. A lost reply never frees it.
        self.last += 1;
        Correlated {
            request_id: fresh(),
            payload: Progress {
                session_id: self.data.session_id,
                session_lease_id: self.data.session_lease_id,
                state,
                seq: SequenceNumber::new(self.last),
            },
        }
    }
}

struct Owner {
    machine: RelaySession,
    channel: Channel,
    events: broadcast::Receiver<Revoked>,
    id: SessionId,
    deadline: Instant,
    grant: Option<Grant>,
    closing: bool,
    revoke_reason: Option<Reason>,
    ready_write_pending: bool,
}

impl Owner {
    fn revoke(&mut self, event: Revoked) -> bool {
        if event.session_id != self.id {
            return false;
        }
        // Before the grant is routed, cancellation for this unique session is
        // sufficient to stop setup. Afterwards both identifiers must match.
        if let Some(g) = &mut self.grant
            && g.lease.revoke(&event).is_err()
        {
            return false;
        }
        self.revoke_reason = Some(event.reason);
        self.machine.stop();
        true
    }
    fn check(&mut self) -> Outcome<()> {
        loop {
            match self.events.try_recv() {
                Ok(event) => {
                    if self.revoke(event) {
                        return Err(AuthInvalidGrant);
                    }
                }
                Err(broadcast::error::TryRecvError::Empty) => break,
                Err(_) => return Err(RelayUnavailable),
            }
        }
        if !self.channel.alive() || Instant::now() >= self.deadline {
            return Err(RelayUnavailable);
        }
        if let Some(g) = &mut self.grant {
            g.lease
                .check(g.start.elapsed())
                .map_err(|_| AuthInvalidGrant)?;
        }
        Ok(())
    }

    // Calls into target futures are first polled only after all high-priority
    // branches. Dropping the pending operation cancels it on any terminal event.
    async fn wait<T>(
        &mut self,
        reader: &mut In,
        op: impl Future<Output = Outcome<T>>,
    ) -> Outcome<T> {
        tokio::pin!(op);
        loop {
            self.check()?;
            tokio::select! {
                biased;
                _ = self.channel.closed() => return Err(RelayUnavailable),
                item = self.events.recv() => {
                    if self.revoke(item.map_err(|_| RelayUnavailable)?) {
                        return Err(AuthInvalidGrant);
                    }
                }
                _ = sleep_until(self.deadline) => return Err(RelayUnavailable),
                next = input(reader) => {
                    let msg = next?;
                    self.machine
                        .on_client(&msg)
                        .map_err(|_| ProtocolInvalidState)?;
                    self.closing = matches!(msg, Client::Close(_));
                    if self.closing {
                        return Err(ProtocolInvalidState);
                    }
                    // Valid ACKs and resizes may be continuously readable.
                    // Poll the pending RPC once per message, including its timer.
                    self.check()?;
                    if let std::task::Poll::Ready(result) = futures_util::poll!(&mut op) {
                        self.check()?;
                        return result;
                    }
                }
                result = &mut op => {
                    self.check()?;
                    return result;
                }
            }
        }
    }
    async fn request(&mut self, reader: &mut In, msg: Up) -> Outcome<Down> {
        let ch = self.channel.clone();
        self.wait(reader, ch.request(msg)).await
    }
    async fn establish<T: Target>(
        &mut self,
        reader: &mut In,
        out: &mut Out,
        start: Instant,
        attach: Correlated<terminal::Attach>,
        target: T,
    ) -> Outcome<T::Connection> {
        let (pending, redeem) =
            PendingGrant::begin(attach, fresh()).map_err(|_| AuthInvalidGrant)?;
        let sent = start.elapsed();
        let Down::Accepted(response) = self.request(reader, Up::Redeem(redeem)).await? else {
            return Err(AuthInvalidGrant);
        };
        let original = pending.accept(&response).map_err(|_| AuthInvalidGrant)?;
        let grant = Grant::new(response.payload, start, sent)?;
        self.deadline = self.deadline.min(grant.expires);
        self.grant = Some(grant);
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        let report = self
            .machine
            .accepted(&g.data, fresh())
            .map_err(|_| AuthInvalidGrant)?;
        g.last = 1;
        let ack = self.request(reader, Up::Progress(report)).await?;
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        self.machine
            .confirm_connecting(&ack, &mut g.lease, start.elapsed())
            .map_err(|_| AuthInvalidGrant)?;
        let data = g.data.clone();
        let mut connection = self.wait(reader, target.connect(&data)).await?;
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        self.machine
            .begin_pty(&mut g.lease, start.elapsed())
            .map_err(|_| AuthInvalidGrant)?;
        self.wait(reader, connection.open_pty(data.terminal))
            .await?;
        self.machine.pty_ready().map_err(|_| ProtocolInvalidState)?;
        let ready = self
            .grant
            .as_mut()
            .ok_or(AuthInvalidGrant)?
            .progress(SessionState::Ready);
        let response = self.request(reader, Up::Progress(ready)).await?;
        if !matches!(response, Down::Progressed(r) if r == ready) {
            return Err(AuthInvalidGrant);
        }
        let msg = Terminal::Ready(Correlated {
            request_id: original,
            payload: terminal::Ready {
                session_id: self.id,
                terminal: data.terminal,
                output_window_bytes: NonZeroU32::new(OUTPUT_WINDOW_BYTES)
                    .ok_or(ProtocolInvalidState)?,
            },
        });
        // A cancelled send may have left a partial ready frame in the sink.
        // Never flush that sink as part of closing a failed connection.
        self.ready_write_pending = true;
        self.wait(reader, text(out, msg)).await?;
        self.ready_write_pending = false;
        self.machine
            .ready_sent()
            .map_err(|_| ProtocolInvalidState)?;
        Ok(connection)
    }

    async fn renew(&mut self, reader: &mut In) -> Outcome<()> {
        let id = fresh();
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        let sent = g.start.elapsed();
        let request = g
            .lease
            .begin_renewal(id, sent)
            .map_err(|_| AuthInvalidGrant)?;
        let reply = self
            .request(
                reader,
                Up::Renew(Correlated {
                    request_id: id,
                    payload: request,
                }),
            )
            .await;
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        let Ok(Down::Renewed(reply)) = reply else {
            let _ = g.lease.discard_renewal(id);
            return Err(reply.err().unwrap_or(ProtocolInvalidState));
        };
        g.lease
            .accept_renewal(reply.request_id, &reply.payload, g.start.elapsed())
            .map_err(|_| AuthInvalidGrant)?;
        let ttl = Duration::from_millis(reply.payload.lease_ttl_ms.get().into());
        g.expires = g.start + sent + ttl;
        g.renew_at = g.start + sent + ttl / 3;
        Ok(())
    }

    // M2.2 keeps the authorized session alive for renewal/revocation tests.
    // No terminal byte stream is produced or forwarded by this milestone.
    async fn active(&mut self, reader: &mut In) -> Outcome<()> {
        loop {
            let g = self.grant.as_ref().ok_or(AuthInvalidGrant)?;
            let renew = g.renew_at;
            self.deadline = g.expires;
            self.check()?;
            tokio::select! {
                biased;
                _ = self.channel.closed() => return Err(RelayUnavailable),
                event = self.events.recv() => {
                    if self.revoke(event.map_err(|_| RelayUnavailable)?) {
                        return Err(AuthInvalidGrant);
                    }
                }
                _ = sleep_until(self.deadline) => return Err(AuthInvalidGrant),
                _ = sleep_until(renew) => self.renew(reader).await?,
                incoming = input(reader) => {
                    let msg = incoming?;
                    self.machine
                        .on_client(&msg)
                        .map_err(|_| ProtocolInvalidState)?;
                    if matches!(msg, Client::Close(_)) {
                        self.closing = true;
                        return Ok(());
                    }
                }
            }
        }
    }

    async fn finish(&mut self, normal: bool) {
        self.machine.stop();
        if !self.machine.take_cleanup() {
            return;
        }
        let Some(g) = &mut self.grant else { return };
        let states: &[_] = if normal {
            &[SessionState::Closing, SessionState::Closed]
        } else {
            &[SessionState::Failed]
        };
        for state in states {
            if g.lease.check(g.start.elapsed()).is_err() {
                break;
            }
            let report = g.progress(*state);
            if !matches!(self.channel.request(Up::Progress(report)).await, Ok(Down::Progressed(ack)) if ack == report)
            {
                break;
            }
        }
    }
}

pub(crate) async fn serve<T: Target>(socket: Browser, channel: Channel, target: T) {
    let (mut out, mut reader) = socket.split();
    let mut machine = RelaySession::default();
    let first = tokio::select! {
        biased;
        _ = channel.closed() => return,
        result = timeout(Duration::from_secs(5), input(&mut reader)) => result,
    };
    let Ok(Ok(Client::Attach(attach))) = first else {
        return;
    };
    let msg = Client::Attach(attach);
    if machine.on_client(&msg).is_err() {
        return;
    }
    let Client::Attach(attach) = msg else { return };
    let id = attach.request_id;
    let start = Instant::now();
    let mut owner = Owner {
        machine,
        events: channel.subscribe(),
        channel,
        id: attach.payload.session_id,
        grant: None,
        deadline: start + Duration::from_secs(20),
        closing: false,
        revoke_reason: None,
        ready_write_pending: false,
    };
    let opened = owner
        .establish(&mut reader, &mut out, start, attach, target)
        .await;
    let entered = opened.is_ok();
    let outcome = match opened {
        Ok(connection) => {
            let result = owner.active(&mut reader).await;
            drop(connection);
            result
        }
        Err(code) => Err(code),
    };
    owner.machine.stop();
    if owner.ready_write_pending {
        drop(out);
        drop(reader);
        let _ = timeout(RPC_TIMEOUT, owner.finish(false)).await;
        return;
    }
    let reason = if owner.closing {
        Some(Reason::User)
    } else if entered && owner.revoke_reason.is_some() {
        owner.revoke_reason
    } else if entered && !owner.channel.alive() {
        Some(Reason::Disconnected)
    } else if entered && Instant::now() >= owner.deadline {
        Some(Reason::Timeout)
    } else {
        None
    };
    let last = if let Some(reason) = reason {
        Terminal::Closed(terminal::Closed {
            reason,
            exit_code: None,
        })
    } else {
        Terminal::Error(Failure {
            request_id: (!entered).then_some(id),
            payload: ErrorPayload::new(outcome.err().unwrap_or(RelayUnavailable), true, false),
        })
    };
    let normal = entered && owner.closing;
    let _ = tokio::join!(
        timeout(RPC_TIMEOUT, owner.finish(normal)),
        timeout(RPC_TIMEOUT, async {
            if text(&mut out, last).await.is_ok() {
                use tokio_tungstenite::tungstenite::protocol::{
                    CloseFrame, frame::coding::CloseCode,
                };
                let _ = out
                    .send(Message::Close(Some(CloseFrame {
                        code: CloseCode::Normal,
                        reason: Default::default(),
                    })))
                    .await;
            }
        })
    );
}
