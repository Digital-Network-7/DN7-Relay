//! One owner serializes Core transitions. No spawned task can keep writing
//! to the user or SSH after its owner is dropped.
mod peer;
use super::*;
use crate::usage::{Direction, Reservation, pacing::Traffic as Lane};
use bytes::Bytes;
use dn7_protocol::v1::{INPUT_QUEUE_BYTES, MAX_BINARY_BYTES, control::Renew, flow::FlowError};
use futures_util::stream::FuturesUnordered;
use std::collections::VecDeque;

const STALL: Duration = Duration::from_secs(30);

pub enum Input {
    Data(Bytes),
    Resize(TerminalSize),
}

pub enum Output {
    Data(Bytes),
    /// Remote exit or EOF observed. Cancel all input while draining
    /// remaining output within one absolute close deadline.
    Finishing,
    Exit(Option<u32>),
}

pub struct Pty<R, W> {
    pub reader: R,
    pub writer: W,
    /// Kept private to this session until both setup confirmations have arrived.
    pub early: Bytes,
}

/// Reading must be cancellation-safe. No unbounded read-ahead.
pub trait PtyReader: Send {
    fn read(&mut self) -> impl Future<Output = Outcome<Output>> + Send;
}

/// Complete a whole action in order. An incomplete action is dropped only
/// when the entire session terminates, and is never retried.
pub trait PtyWriter: Send {
    fn write(&mut self, item: Input) -> impl Future<Output = Outcome<()>> + Send;
}

// Each resize is coalesced only with its immediate predecessor. Bound
// metadata separately from Core's byte credit, including one-byte inputs
// interleaved with window changes. Each data run owns its compact storage.
const COMMAND_LIMIT: usize = 512;
const INPUT_DRAIN: Duration = Duration::from_millis(50);
const EXIT_GRACE: Duration = Duration::from_secs(5);

enum Pending {
    Data(Vec<u8>),
    Resize(TerminalSize),
}

#[derive(Default)]
struct InputQueue {
    commands: VecDeque<Pending>,
    finished: bool,
    resume_at: Option<Instant>,
}
impl InputQueue {
    // V1 has no SSH input receipts. Give a burst one short chance to drain
    // before reading a message that might not fit. Never hold an extra frame.
    fn pause_until(
        &mut self,
        pending: usize,
        credit: usize,
        stall: Option<Instant>,
    ) -> Option<Instant> {
        if self.finished || pending <= INPUT_QUEUE_BYTES - MAX_BINARY_BYTES {
            self.resume_at = None;
            return None;
        }
        let now = Instant::now();
        let until = self.resume_at.get_or_insert(now + INPUT_DRAIN);
        // ACKs, resizes and user close share this stream. Once resumed,
        // never pause again until a full input frame fits.
        if credit == 0 || stall.is_some_and(|by| by <= *until) {
            *until = (*until).min(now);
        }
        (*until > now).then_some(*until)
    }

    fn append(&mut self, item: Pending) -> Outcome<()> {
        if self.commands.len() >= COMMAND_LIMIT {
            return Err(ErrorCode::TerminalSlowConsumer);
        }
        self.commands.push_back(item);
        Ok(())
    }
    fn resize(&mut self, size: TerminalSize) -> Outcome<()> {
        if self.finished {
            return Ok(());
        }
        if let Some(Pending::Resize(prev)) = self.commands.back_mut() {
            *prev = size;
            return Ok(());
        }
        self.append(Pending::Resize(size))
    }
    fn data(&mut self, bytes: &[u8]) -> Outcome<()> {
        if self.finished || bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > MAX_BINARY_BYTES {
            return Err(ProtocolInvalidState);
        }
        if let Some(Pending::Data(prev)) = self.commands.back_mut()
            && bytes.len() <= MAX_BINARY_BYTES - prev.len()
        {
            prev.extend_from_slice(bytes);
            return Ok(());
        }
        self.append(Pending::Data(bytes.to_vec()))
    }
    fn next(&mut self) -> Option<Input> {
        self.commands.pop_front().map(|item| match item {
            Pending::Data(data) => Input::Data(data.into()),
            Pending::Resize(size) => Input::Resize(size),
        })
    }
    fn finish(&mut self) {
        self.finished = true;
        self.commands.clear();
    }
}

async fn write_input<W: PtyWriter>(
    mut writer: W,
    item: Input,
    mut reservation: Option<Reservation>,
) -> Outcome<(W, usize)> {
    let bytes = match &item {
        Input::Data(bytes) => bytes.len(),
        Input::Resize(_) => 0,
    };
    if let Some(r) = reservation.as_mut() {
        r.start().map_err(|_| RelayUnavailable)?;
    }
    writer.write(item).await?;
    if let Some(r) = reservation {
        r.confirm_all().map_err(|_| RelayUnavailable)?;
    }
    Ok((writer, bytes))
}

enum Delivery {
    Data(Bytes, Reservation),
    Ping(Bytes),
}

async fn write_output(mut out: Out, item: Delivery) -> Outcome<(Out, Option<usize>)> {
    let (data, mut reservation) = match item {
        Delivery::Ping(payload) => {
            out.send(Message::Ping(payload))
                .await
                .map_err(|_| RelayUnavailable)?;
            return Ok((out, None));
        }
        Delivery::Data(data, reservation) => (data, reservation),
    };
    let len = data.len();
    reservation.start().map_err(|_| RelayUnavailable)?;
    out.send(Message::Binary(data))
        .await
        .map_err(|_| RelayUnavailable)?;
    reservation.confirm_all().map_err(|_| RelayUnavailable)?;
    Ok((out, Some(len)))
}

struct Renewal {
    id: RequestId,
    sent: Duration,
    reply: Outcome<Down>,
}

impl Grant {
    fn renew(
        &mut self,
        channel: Channel,
    ) -> Outcome<impl Future<Output = Renewal> + Send + 'static> {
        let id = fresh();
        let sent = self.start.elapsed();
        let payload: Renew = self
            .lease
            .begin_renewal(id, sent)
            .map_err(|_| AuthInvalidGrant)?;
        Ok(async move {
            let reply = channel
                .request(Up::Renew(Correlated {
                    request_id: id,
                    payload,
                }))
                .await;
            Renewal { id, sent, reply }
        })
    }

    fn complete(&mut self, renewal: Renewal) -> Outcome<()> {
        let Renewal { id, sent, reply } = renewal;
        let Ok(Down::Renewed(reply)) = reply else {
            let _ = self.lease.discard_renewal(id);
            return Err(reply.err().unwrap_or(ProtocolInvalidState));
        };
        self.lease
            .accept_renewal(reply.request_id, &reply.payload, self.start.elapsed())
            .map_err(|_| AuthInvalidGrant)?;
        let ttl = Duration::from_millis(reply.payload.lease_ttl_ms.get().into());
        let base = self.start + sent;
        self.renew_at = crate::control::next_renewal(self.expires, base, base + ttl);
        self.expires = base + ttl;
        Ok(())
    }
}

enum Traffic {
    Client(Option<Result<Message, tokio_tungstenite::tungstenite::Error>>),
    Remote(Outcome<Output>),
}

impl Owner {
    fn client_frame(
        &mut self,
        msg: Message,
        queue: &mut InputQueue,
        peer: &mut peer::Peer,
    ) -> Outcome<()> {
        match msg {
            Message::Text(body) => {
                let msg =
                    terminal::decode_client(body.as_bytes()).map_err(|_| ProtocolInvalidState)?;
                self.machine
                    .on_client(&msg)
                    .map_err(|_| ProtocolInvalidState)?;
                match msg {
                    Client::Close(_) => self.closing = true,
                    Client::Resize(size) => queue.resize(size)?,
                    Client::Ack(_) => {}
                    Client::Attach(_) => return Err(ProtocolInvalidState),
                }
            }
            Message::Binary(data) if !data.is_empty() && !queue.finished => {
                self.machine
                    .receive_input(data.len())
                    .map_err(|e| match e {
                        FlowError::InputFull => ErrorCode::TerminalSlowConsumer,
                        _ => ProtocolInvalidState,
                    })?;
                queue.data(&data)?;
            }
            Message::Pong(data) => peer.pong(&data, Instant::now())?,
            Message::Binary(_) | Message::Ping(_) => {}
            _ => return Err(ProtocolInvalidState),
        }
        Ok(())
    }

    pub(super) async fn active<R: PtyReader, W: PtyWriter>(
        &mut self,
        browser: &mut In,
        out: &mut Option<Out>,
        pty: Pty<R, W>,
    ) -> Outcome<Option<u32>> {
        let Pty {
            mut reader,
            writer,
            mut early,
        } = pty;
        let mut writer = Some(writer);
        let mut queue = InputQueue::default();
        let mut peer = peer::Peer::new(Instant::now());
        let drain = self.drain.clone();
        let end = drain.deadline();
        tokio::pin!(end);
        // Each set has at most one entry. A renewal and both independent
        // writes may be outstanding while control messages keep flowing.
        let mut input_budget = FuturesUnordered::new();
        let mut output_budget = FuturesUnordered::new();
        let mut remainder = Bytes::new();
        let books = self.books.clone();
        let lease = self.usage.as_ref().and_then(Task::lease);
        let budget_end = async {
            tokio::select! {
               _=books.expired()=>(),
               _=crate::metering::revoked(lease.as_ref())=>(),
            }
        };
        tokio::pin!(budget_end);
        let mut to_ssh = FuturesUnordered::new();
        let mut to_web = FuturesUnordered::new();
        let mut renewals = FuturesUnordered::new();
        let mut output_stall: Option<Instant> = None;
        let mut input_stall: Option<Instant> = None;
        let mut finish_by: Option<Instant> = None;
        loop {
            let g = self.grant.as_ref().ok_or(AuthInvalidGrant)?;
            self.deadline = g.expires;
            let renew_at = g.renew_at;
            self.check()?;

            // Validate complete input frames before queueing. A partial
            // write stays ahead of any subsequent resize or data.
            let task = self.usage.as_ref().ok_or(RelayUnavailable)?;
            if to_ssh.is_empty() && input_budget.is_empty() {
                if remainder.is_empty()
                    && let Some(item) = queue.next()
                {
                    match item {
                        Input::Data(data) => remainder = data,
                        Input::Resize(_) => {
                            input_stall = Some(Instant::now() + STALL);
                            to_ssh.push(write_input(
                                writer.take().ok_or(ProtocolInvalidState)?,
                                item,
                                None,
                            ));
                        }
                    }
                }
                if !remainder.is_empty() {
                    input_budget.push(task.schedule(
                        Direction::Upload,
                        Lane::Terminal,
                        remainder.len(),
                    ));
                }
            }
            let credit = self.machine.output_available();
            let writable = credit.min(MAX_BINARY_BYTES).min(early.len());
            if to_web.is_empty() && output_budget.is_empty() && writable != 0 {
                output_budget.push(task.schedule(Direction::Download, Lane::Terminal, writable));
            }
            let stall = output_stall.into_iter().chain(input_stall).min();
            let may_read = early.is_empty() && to_web.is_empty() && credit > 0;
            let resume = queue.pause_until(self.machine.pending_input(), credit, stall);
            tokio::select! {
                biased;
                _ = &mut end => return Err(RelayUnavailable),
                _ = &mut budget_end => return Err(RelayUnavailable),
                _ = self.channel.closed() => return Err(RelayUnavailable),
                event = self.events.recv() => {
                    if self.revoke(event.map_err(|_| RelayUnavailable)?) {
                        return Err(AuthInvalidGrant);
                    }
                }
                _ = sleep_until(self.deadline) => return Err(AuthInvalidGrant),
                _ = sleep_until(finish_by.unwrap_or(self.deadline)), if finish_by.is_some() => {
                    return Err(RelayUnavailable);
                }
                _ = sleep_until(stall.unwrap_or(self.deadline)), if stall.is_some() => {
                    return Err(ErrorCode::TerminalSlowConsumer);
                }
                _ = sleep_until(peer.alarm(to_web.is_empty())) => {
                    let ping = peer.challenge(Instant::now())?;
                    to_web.push(write_output(out.take().ok_or(ProtocolInvalidState)?,Delivery::Ping(ping)));
                }
                Some(renewal) = renewals.next(), if !renewals.is_empty() => {
                    self.check()?;
                    self.grant.as_mut().ok_or(AuthInvalidGrant)?.complete(renewal)?;
                }
                _ = sleep_until(renew_at), if renewals.is_empty() => {
                    let grant = self.grant.as_mut().ok_or(AuthInvalidGrant)?;
                    renewals.push(grant.renew(self.channel.clone())?);
                }
                // A client may acknowledge a frame as soon as send completes.
                // Record the completion before admitting any receipt for it.
                Some(result) = to_web.next(), if !to_web.is_empty() => {
                    let (sink, len) = result?;
                    *out = Some(sink);
                    if let Some(len) = len {
                        self.machine.commit_output(len).map_err(|_| ProtocolInvalidState)?;
                    }
                }
                Some(result) = to_ssh.next(), if !to_ssh.is_empty() => {
                    let (sink, len) = result?;
                    writer = Some(sink);
                    input_stall = None;
                    if len > 0 {
                        self.machine.input_written(len).map_err(|_| ProtocolInvalidState)?;
                    }
                }
                Some(permit)=input_budget.next(),if !input_budget.is_empty()=>{
                    self.check()?;
                    let permit=permit.map_err(|_|RelayUnavailable)?;
                    let n=permit.bytes();
                    if n==0||n>remainder.len(){return Err(ProtocolInvalidState)}
                    input_stall=Some(Instant::now()+STALL);
                    to_ssh.push(write_input(writer.take().ok_or(ProtocolInvalidState)?,Input::Data(remainder.split_to(n)),Some(permit)));
                }
                Some(permit)=output_budget.next(),if !output_budget.is_empty() && to_web.is_empty()=>{
                    self.check()?;
                    let permit=permit.map_err(|_|RelayUnavailable)?;
                    let n=permit.bytes();
                    if n==0||n>writable{return Err(ProtocolInvalidState)}
                    // The output window and blocked-write timer only begin
                    // once the scheduler has granted this exact slice.
                    self.machine.send_output(n).map_err(|_|ProtocolInvalidState)?;
                    output_stall.get_or_insert_with(||Instant::now()+STALL);
                    to_web.push(write_output(out.take().ok_or(ProtocolInvalidState)?,Delivery::Data(early.split_to(n),permit)));
                }
                event = async {
                    // Fair selection between two high-volume data sources.
                    tokio::select! {
                        frame = async {
                            if let Some(at) = resume {
                                sleep_until(at).await;
                            }
                            browser.next().await
                        } => Traffic::Client(frame),
                        output = reader.read(), if may_read => Traffic::Remote(output),
                    }
                } => match event {
                    Traffic::Client(Some(Ok(msg))) => {
                        let previous = self.machine.consumed();
                        self.client_frame(msg, &mut queue, &mut peer)?;
                        if self.closing {
                            return Ok(None);
                        }
                        if previous != self.machine.consumed() {
                            output_stall = (self.machine.output_available() != OUTPUT_WINDOW_BYTES as usize)
                                .then(|| Instant::now() + STALL);
                        }
                    }
                    Traffic::Client(_) => return Err(RelayUnavailable),
                    Traffic::Remote(event) => match event? {
                        Output::Data(bytes) => {
                            if bytes.is_empty() || bytes.len() > OUTPUT_WINDOW_BYTES as usize {
                                return Err(ProtocolInvalidState);
                            }
                            early = bytes;
                        }
                        Output::Finishing => {
                            finish_by.get_or_insert_with(|| Instant::now() + EXIT_GRACE);
                            queue.finish();
                            remainder=Bytes::new();
                            input_budget.clear();
                            input_stall = None;
                            to_ssh.clear();
                            writer = None;
                        }
                        Output::Exit(code) => return Ok(code),
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_input_pause_per_backlog_never_blocks_full_window_or_stall_recovery() {
        let mut queue = InputQueue::default();
        let threshold = INPUT_QUEUE_BYTES - MAX_BINARY_BYTES;
        let full = INPUT_QUEUE_BYTES;
        let until = Instant::now() + INPUT_DRAIN;
        assert_eq!(queue.pause_until(threshold, 1, None), None);
        assert_eq!(queue.pause_until(full, 1, None), Some(until));
        tokio::time::advance(INPUT_DRAIN / 2).await;
        assert_eq!(queue.pause_until(threshold + 1, 1, None), Some(until));
        tokio::time::advance(INPUT_DRAIN / 2).await;
        assert_eq!(queue.pause_until(full, 1, None), None);
        tokio::time::advance(INPUT_DRAIN).await;
        assert_eq!(queue.pause_until(full, 1, None), None);

        assert_eq!(queue.pause_until(threshold, 1, None), None);
        assert!(queue.pause_until(full, 1, None).is_some());
        assert_eq!(queue.pause_until(full, 0, None), None);
        assert_eq!(queue.pause_until(full, 1, None), None);
        assert_eq!(queue.pause_until(0, 1, None), None);
        let stall = Instant::now() + INPUT_DRAIN;
        assert_eq!(queue.pause_until(full, 1, Some(stall)), None);
        assert_eq!(queue.pause_until(0, 1, None), None);
        assert!(queue.pause_until(full, 1, None).is_some());
        queue.finish();
        assert_eq!(queue.pause_until(full, 1, None), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_capped_terminal_renewal_keeps_the_cutoff_without_another_early_request() {
        use dn7_protocol::v1::control::decode_server;
        for (ttl_ms, expiry, next) in [(40_000, 60, 60), (9_000, 29, 29), (60_000, 80, 40)] {
            let Down::Accepted(accepted) = decode_server(include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/v1/fixtures/valid/downstream/accepted.json"
            )))
            .unwrap() else {
                panic!()
            };
            let Down::Renewed(mut reply) = decode_server(include_bytes!(concat!(
                env!("DN7_CORE"),
                "/contracts/v1/fixtures/valid/downstream/renewed.json"
            )))
            .unwrap() else {
                panic!()
            };
            let start = Instant::now();
            let mut grant = Grant::new(accepted.payload, start, Duration::ZERO).unwrap();
            let sent = grant.renew_at - start;
            tokio::time::advance(sent).await;
            let id = reply.request_id;
            grant.lease.begin_renewal(id, sent).unwrap();
            reply.payload.lease_ttl_ms = NonZeroU32::new(ttl_ms).unwrap();
            grant
                .complete(Renewal {
                    id,
                    sent,
                    reply: Ok(Down::Renewed(reply)),
                })
                .unwrap();
            assert_eq!(grant.expires, start + Duration::from_secs(expiry));
            assert_eq!(grant.renew_at, start + Duration::from_secs(next));
            assert!(grant.lease.check(Duration::from_secs(expiry)).is_err());
        }
    }

    #[test]
    fn resize_order_around_binary_input_is_stable() {
        let mut queue = InputQueue::default();
        for cols in 1..=100 {
            queue
                .resize(TerminalSize::try_new(cols, 27).unwrap())
                .unwrap();
        }
        queue.data(&[3]).unwrap();
        queue
            .resize(TerminalSize::try_new(91, 27).unwrap())
            .unwrap();
        assert_eq!(queue.commands.len(), 3);
        assert!(matches!(queue.next(), Some(Input::Resize(s)) if s.cols()==100));
        assert!(matches!(queue.next(), Some(Input::Data(b)) if b.as_ref()==[3]));
        assert!(matches!(queue.next(), Some(Input::Resize(s)) if s.cols()==91));
    }

    #[test]
    fn single_byte_bursts_use_bounded_runs_and_preserve_every_byte() {
        let mut queue = InputQueue::default();
        let bytes = (0..MAX_BINARY_BYTES * 2)
            .map(|n| n as u8)
            .collect::<Vec<_>>();
        for b in &bytes {
            queue.data(std::slice::from_ref(b)).unwrap();
        }
        assert_eq!(queue.commands.len(), 2);
        for chunk in bytes.chunks(MAX_BINARY_BYTES) {
            assert!(matches!(queue.next(),Some(Input::Data(data)) if data==chunk));
        }
        assert!(queue.next().is_none());
    }

    #[test]
    fn alternating_frames_have_a_hard_command_limit_and_freeze_on_exit() {
        let mut queue = InputQueue::default();
        let size = TerminalSize::try_new(137, 43).unwrap();
        for _ in 0..COMMAND_LIMIT / 2 {
            queue.data(&[1]).unwrap();
            queue.resize(size).unwrap();
        }
        assert_eq!(queue.data(&[1]), Err(ErrorCode::TerminalSlowConsumer));
        assert_eq!(queue.commands.len(), COMMAND_LIMIT);
        queue.finish();
        queue.resize(size).unwrap();
        queue.data(&[3]).unwrap();
        assert!(queue.next().is_none());
    }
}
