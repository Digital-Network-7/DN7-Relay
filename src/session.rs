//! Per-terminal owner. The transport is responsible for cancellation, timers
//! and binding Core's transitions to the same control generation.
mod forwarding;
pub use forwarding::{Input, Output, Pty, PtyReader, PtyWriter};

use crate::{
    control::{Channel, Notice, RPC_TIMEOUT},
    runtime::Drain,
    usage::{LocalBooks, Task},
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
    type Reader: PtyReader;
    type Writer: PtyWriter;
    fn open_pty(
        self,
        size: TerminalSize,
    ) -> impl Future<Output = Outcome<Pty<Self::Reader, Self::Writer>>> + Send;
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
    drain: Drain,
    channel: Channel,
    events: broadcast::Receiver<Notice<Revoked>>,
    id: SessionId,
    deadline: Instant,
    grant: Option<Grant>,
    closing: bool,
    revoke_reason: Option<Reason>,
    ready_write_pending: bool,
    books: LocalBooks,
    usage: Option<Task>,
}

impl Owner {
    fn revoke(&mut self, Notice { event, received }: Notice<Revoked>) -> bool {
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
        // An attachment waiting for redemption can share the session ID
        // with its existing owner. It must stop too, but has no lease to count.
        if self.grant.is_some() {
            self.channel.revocations.stopped(received);
        }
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
        if self
            .usage
            .as_ref()
            .and_then(Task::lease)
            .is_some_and(|l| l.check().is_err())
            || !self.books.permits_active()
            || self.drain.expired()
            || (self.drain.is_draining()
                && self.machine.state() != dn7_protocol::v1::session::RelayState::Forwarding)
        {
            return Err(RelayUnavailable);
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
        let usage = self.usage.as_ref().and_then(Task::lease);
        loop {
            self.check()?;
            tokio::select! {
                biased;
                _ = self.drain.started() => return Err(RelayUnavailable),
                _ = self.books.expired() => return Err(RelayUnavailable),
                _ = crate::metering::revoked(usage.as_ref())=>return Err(RelayUnavailable),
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
    ) -> Outcome<Pty<<T::Connection as Connection>::Reader, <T::Connection as Connection>::Writer>>
    {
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
        let books = self.books.clone();
        let session = *self.id.as_uuid();
        let permission = async {
            books
                .authorize(
                    &data.budget_ref,
                    session,
                    dn7_protocol::metering::v1::Kind::Terminal,
                )
                .await
                .map_err(|_| RelayUnavailable)
        };
        self.usage = Some(self.wait(reader, permission).await?);
        let connection = self.wait(reader, target.connect(&data)).await?;
        let g = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
        self.machine
            .begin_pty(&mut g.lease, start.elapsed())
            .map_err(|_| AuthInvalidGrant)?;
        let pty = self
            .wait(reader, connection.open_pty(data.terminal))
            .await?;
        if !pty.early.is_empty() {
            self.machine
                .buffer_output(pty.early.len())
                .map_err(|_| ProtocolInvalidState)?;
        }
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
        Ok(pty)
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

pub(crate) async fn serve<T: Target>(
    socket: Browser,
    channel: Channel,
    target: T,
    drain: Drain,
    books: LocalBooks,
) {
    let (mut out, mut reader) = socket.split();
    let mut machine = RelaySession::default();
    let first = tokio::select! {
        biased;
        _ = drain.started() => return,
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
        drain,
        events: channel.subscribe(),
        channel,
        id: attach.payload.session_id,
        grant: None,
        deadline: start + Duration::from_secs(20),
        closing: false,
        revoke_reason: None,
        ready_write_pending: false,
        books,
        usage: None,
    };
    let opened = owner
        .establish(&mut reader, &mut out, start, attach, target)
        .await;
    let entered = opened.is_ok();
    let mut available = Some(out);
    let outcome = match opened {
        Ok(pty) => owner.active(&mut reader, &mut available, pty).await,
        Err(code) => Err(code),
    };
    drop(reader);
    conclude(owner, id, entered, outcome, available).await;
}

async fn conclude(
    mut owner: Owner,
    id: RequestId,
    entered: bool,
    outcome: Outcome<Option<u32>>,
    available: Option<Out>,
) {
    if let Some(mut usage) = owner.usage.take() {
        usage.stop();
    }
    owner.machine.stop();
    // Only a validated client Close or a clean PTY exit returns Ok from
    // active. The sink can be owned by a cancelled binary write in either
    // case. Never flush a partial frame or derive Server state from the sink.
    let normal = entered && outcome.is_ok();
    let Some(mut out) = available.filter(|_| !owner.ready_write_pending) else {
        let _ = timeout(RPC_TIMEOUT, owner.finish(normal)).await;
        return;
    };
    let reason = if owner.closing {
        Some(Reason::User)
    } else if outcome.is_ok() {
        Some(Reason::Exit)
    } else if entered && owner.revoke_reason.is_some() {
        owner.revoke_reason
    } else if entered && (!owner.channel.alive() || owner.drain.expired()) {
        Some(Reason::Disconnected)
    } else if entered && Instant::now() >= owner.deadline {
        Some(Reason::Timeout)
    } else {
        None
    };
    let last = if let Some(reason) = reason {
        Terminal::Closed(terminal::Closed {
            reason,
            exit_code: outcome.as_ref().ok().copied().flatten(),
        })
    } else {
        Terminal::Error(Failure {
            request_id: (!entered).then_some(id),
            payload: ErrorPayload::new(outcome.err().unwrap_or(RelayUnavailable), true, false),
        })
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{Terminal as TerminalRole, test_peer};
    use dn7_protocol::v1::control::{decode_relay, decode_server, encode_server};

    #[tokio::test(start_paused = true)]
    async fn final_progress_survives_cancellation_of_the_browser_output_writer() {
        use SessionState::{Closed, Closing, Failed};
        for (entered, closing, result, expected) in [
            (true, true, Ok(None), &[Closing, Closed][..]),
            (true, false, Ok(Some(7)), &[Closing, Closed][..]),
            (true, false, Err(RelayUnavailable), &[Failed][..]),
            (true, false, Err(ProtocolInvalidState), &[Failed][..]),
            (false, true, Err(ProtocolInvalidState), &[Failed][..]),
        ] {
            let (channel, mut peer) = test_peer::<TerminalRole>().await;
            let Down::Accepted(reply) = decode_server(include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/v1/fixtures/valid/downstream/accepted.json"
            )))
            .unwrap() else {
                panic!()
            };
            let start = Instant::now();
            let id = reply.payload.session_id;
            let mut grant = Grant::new(reply.payload, start, Duration::ZERO).unwrap();
            grant.last = if entered { 2 } else { 1 };
            let seq = grant.last + 1;
            let owner = Owner {
                machine: RelaySession::default(),
                drain: Drain::default(),
                events: channel.subscribe(),
                channel,
                id,
                deadline: start + Duration::from_secs(20),
                grant: Some(grant),
                closing,
                revoke_reason: None,
                ready_write_pending: !entered,
                books: LocalBooks::new(uuid::Uuid::new_v4()).unwrap(),
                usage: None,
            };
            // During an async write, the browser sink is owned by the
            // cancelled send future. No final browser send is possible.
            let server = async {
                for (offset, state) in expected.iter().enumerate() {
                    let frame = loop {
                        match peer.next().await.unwrap().unwrap() {
                            Message::Ping(_) => peer.flush().await.unwrap(),
                            Message::Text(frame) => break frame,
                            _ => panic!("unexpected control frame"),
                        }
                    };
                    let Up::Progress(report) = decode_relay(frame.as_bytes()).unwrap() else {
                        panic!()
                    };
                    assert_eq!(report.payload.state, *state);
                    assert_eq!(report.payload.session_id, id);
                    assert_eq!(report.payload.seq.get(), seq + offset as u64);
                    let ack = encode_server(&Down::Progressed(report)).unwrap();
                    peer.send(Message::text(String::from_utf8(ack).unwrap()))
                        .await
                        .unwrap();
                }
            };
            timeout(RPC_TIMEOUT * 2, async {
                tokio::join!(conclude(owner, fresh(), entered, result, None), server)
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_lease_owner_counts_a_revoke_seen_during_duplicate_attachment() {
        let (channel, mut peer) = test_peer::<TerminalRole>().await;
        let Down::Accepted(reply) = decode_server(include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/accepted.json"
        )))
        .unwrap() else {
            panic!("expected grant")
        };
        let start = Instant::now();
        let id = reply.payload.session_id;
        let owner = |grant| Owner {
            machine: RelaySession::default(),
            drain: Drain::default(),
            channel: channel.clone(),
            events: channel.subscribe(),
            id,
            deadline: start + Duration::from_secs(20),
            grant,
            closing: false,
            revoke_reason: None,
            ready_write_pending: false,
            books: LocalBooks::new(uuid::Uuid::new_v4()).unwrap(),
            usage: None,
        };
        let mut current = owner(Some(
            Grant::new(reply.payload, start, Duration::ZERO).unwrap(),
        ));
        let mut waiting = owner(None);
        let revoked = include_str!(concat!(
            env!("DN7_CORE"),
            "/contracts/v1/fixtures/valid/downstream/revoked.json"
        ));
        peer.send(Message::text(revoked)).await.unwrap();
        let notification = waiting.events.recv().await.unwrap();
        let actual = current.events.recv().await.unwrap();
        let mut stale = actual;
        stale.event.session_lease_id = uuid::Uuid::new_v4().try_into().unwrap();
        assert!(!current.revoke(stale));
        assert!(waiting.revoke(notification));
        let mut before = String::new();
        channel.revocations.render(&mut before);
        assert!(before.contains("_count 0\n"));
        assert!(current.revoke(actual));
        let mut metrics = String::new();
        channel.revocations.render(&mut metrics);
        assert!(metrics.contains("_count 1\n"), "{metrics}");
    }
}
