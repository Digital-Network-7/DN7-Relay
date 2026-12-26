//! Slow or overproducing PTYs in the real web/control transport harness.
use super::*;
use dn7_protocol::{
    types::ByteCount,
    v1::{MAX_BINARY_BYTES, OUTPUT_WINDOW_BYTES, control::Accepted},
};
use dn7_relay::session::{Connection, Input, Output, Pty, PtyReader, PtyWriter, Target};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::sync::Notify;

#[derive(Default)]
struct State {
    reads: AtomicUsize,
    writes: AtomicUsize,
    released: AtomicUsize,
    blocked: Notify,
    resume: Notify,
    delivered: Mutex<Vec<Input>>,
    ending: Notify,
    write_ended: Notify,
}
#[derive(Clone, Default)]
struct Slow {
    state: Arc<State>,
    stream: bool,
}

struct Remote(Slow);
impl Drop for Remote {
    fn drop(&mut self) {
        self.0.state.released.fetch_add(1, SeqCst);
    }
}
impl Target for Slow {
    type Connection = Self;
    async fn connect(&self, _: &Accepted) -> Result<Self, ErrorCode> {
        Ok(self.clone())
    }
}
impl Connection for Slow {
    type Reader = Remote;
    type Writer = Self;
    async fn open_pty(self, _: TerminalSize) -> Result<Pty<Remote, Self>, ErrorCode> {
        Ok(Pty {
            reader: Remote(self.clone()),
            writer: self,
            early: Default::default(),
        })
    }
}
impl PtyReader for Remote {
    async fn read(&mut self) -> Result<Output, ErrorCode> {
        if !self.0.stream {
            self.0.state.ending.notified().await;
            return Ok(Output::Finishing);
        }
        let value = self.0.state.reads.fetch_add(1, SeqCst) as u8;
        Ok(Output::Data(vec![value; MAX_BINARY_BYTES].into()))
    }
}
impl PtyWriter for Slow {
    async fn write(&mut self, item: Input) -> Result<(), ErrorCode> {
        self.state.writes.fetch_add(1, SeqCst);
        struct WriteGuard(Arc<State>);
        impl Drop for WriteGuard {
            fn drop(&mut self) {
                self.0.write_ended.notify_one();
            }
        }
        let _guard = WriteGuard(self.state.clone());
        self.state.blocked.notify_one();
        self.state.resume.notified().await;
        self.state.delivered.lock().unwrap().push(item);
        Ok(())
    }
}

async fn frame(socket: &mut Socket, expected: u8, len: usize) {
    let next = timeout(Duration::from_secs(2), socket.next())
        .await
        .unwrap();
    let Some(Ok(Message::Binary(data))) = next else {
        panic!("missing frame")
    };
    assert_eq!(data.len(), len);
    assert!(data.iter().all(|&v| v == expected));
}
async fn ack(socket: &mut Socket, bytes: u64) {
    let msg = Client::Ack(terminal::Ack {
        consumed_bytes: ByteCount::new(bytes),
    });
    let text = String::from_utf8(terminal::encode_client(&msg).unwrap()).unwrap();
    socket.send(Message::text(text)).await.unwrap();
}
async fn closed(socket: &mut Socket, reason: Reason) {
    let reply = timeout(Duration::from_secs(1), event(socket))
        .await
        .unwrap();
    assert!(matches!(reply,Reply::Closed(c) if c.reason==reason && c.exit_code.is_none()));
}

#[tokio::test]
async fn full_window_renews_releases_only_acknowledged_bytes_and_remains_revocable() {
    let target = Slow {
        stream: true,
        ..Default::default()
    };
    let rig = Rig::with_target(Fault::None, Duration::from_millis(1200), target).await;
    let ticket = rig.ticket("full");
    let (mut socket, _) = rig.open(&ticket).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    let n = OUTPUT_WINDOW_BYTES as usize / MAX_BINARY_BYTES;
    for i in 0..n {
        frame(&mut socket, i as u8, MAX_BINARY_BYTES).await;
    }
    let state = &rig.target.state;
    sleep(Duration::from_millis(1600)).await;
    assert_eq!(state.reads.load(SeqCst), n);
    assert_eq!(rig.state("full"), SessionState::Ready);
    ack(&mut socket, 17).await;
    frame(&mut socket, n as u8, 17).await;
    ack(&mut socket, 17).await;
    assert!(
        timeout(Duration::from_millis(100), socket.next())
            .await
            .is_err()
    );
    assert_eq!(state.reads.load(SeqCst), n + 1);
    rig.revoke(&ticket).await;
    closed(&mut socket, Reason::Revoked).await;
    assert_eq!(state.released.load(SeqCst), 1);
    let totals = rig.books.totals().unwrap();
    assert_eq!(
        totals.download.confirmed,
        u64::from(OUTPUT_WINDOW_BYTES) + 17
    );
    assert_eq!(totals.download.pending + totals.download.unknown, 0);
    assert_eq!(totals.upload.confirmed, 0);
}

async fn fill_input(socket: &mut Socket, state: &State) {
    socket
        .send(Message::binary(vec![1; MAX_BINARY_BYTES]))
        .await
        .unwrap();
    timeout(Duration::from_secs(2), state.blocked.notified())
        .await
        .unwrap();
    socket
        .send(Message::binary(vec![2; MAX_BINARY_BYTES]))
        .await
        .unwrap();
}

#[tokio::test]
async fn brief_input_backlog_preserves_every_byte_and_resize_in_order() {
    let rig = Rig::with_target(Fault::None, Duration::from_secs(60), Slow::default()).await;
    let (mut socket, _) = rig.open(&rig.ticket("paste")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    let state = &rig.target.state;
    fill_input(&mut socket, state).await;
    let size = TerminalSize::try_new(121, 35).unwrap();
    let resize = terminal::encode_client(&Client::Resize(size)).unwrap();
    socket
        .send(Message::text(String::from_utf8(resize).unwrap()))
        .await
        .unwrap();
    socket.send(Message::binary(vec![3])).await.unwrap();

    // SSH has not accepted any bytes yet. Let it catch up after a short stall.
    assert!(
        timeout(Duration::from_millis(12), state.write_ended.notified())
            .await
            .is_err()
    );
    for _ in 0..4 {
        state.resume.notify_one();
        timeout(Duration::from_secs(1), state.write_ended.notified())
            .await
            .unwrap();
    }
    close(&mut socket).await;
    let delivered = state.delivered.lock().unwrap();
    assert!(matches!(delivered.as_slice(),
        [Input::Data(first), Input::Data(second), Input::Resize(s), Input::Data(last)]
        if first.as_ref() == [1; MAX_BINARY_BYTES] && second.as_ref() == [2; MAX_BINARY_BYTES]
            && *s == size && last.as_ref() == [3]
    ));
    let totals = rig.books.totals().unwrap();
    assert_eq!(totals.upload.confirmed, (2 * MAX_BINARY_BYTES + 1) as u64);
    assert_eq!(totals.upload.unknown + totals.upload.pending, 0);
}

#[tokio::test]
async fn blocked_input_allows_output_receipts_and_user_close() {
    for stream in [false, true] {
        let target = Slow {
            stream,
            ..Default::default()
        };
        let rig = Rig::with_target(Fault::None, Duration::from_secs(60), target).await;
        let (mut socket, _) = rig.open(&rig.ticket("busy")).await;
        assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
        let n = OUTPUT_WINDOW_BYTES as usize / MAX_BINARY_BYTES;
        if stream {
            for i in 0..n {
                frame(&mut socket, i as u8, MAX_BINARY_BYTES).await;
            }
        }
        fill_input(&mut socket, &rig.target.state).await;
        if stream {
            ack(&mut socket, 17).await;
            frame(&mut socket, n as u8, 17).await;
        }
        timeout(Duration::from_secs(1), close(&mut socket))
            .await
            .unwrap();
        assert_eq!(rig.target.state.writes.load(SeqCst), 1);
    }
}

#[tokio::test]
async fn stalled_target_write_is_dropped_on_revocation() {
    let rig = Rig::with_target(Fault::None, Duration::from_secs(60), Slow::default()).await;
    let wire = rig.ticket("stalled");
    let (mut socket, _) = rig.open(&wire).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    let state = &rig.target.state;
    fill_input(&mut socket, state).await;
    rig.revoke(&wire).await;
    closed(&mut socket, Reason::Revoked).await;
    assert_eq!(state.writes.load(SeqCst), 1);
    assert_eq!(state.released.load(SeqCst), 1);
    // The first write was polled and then interrupted. The second remained
    // queued. Neither can be charged without proof of transport completion.
    let totals = rig.books.totals().unwrap();
    assert_eq!(totals.upload.confirmed + totals.upload.pending, 0);
    assert_eq!(totals.upload.unknown, MAX_BINARY_BYTES as u64);
    assert_eq!(totals.download.confirmed, 0);
}

#[tokio::test]
async fn overflow_and_invalid_receipts_end_only_the_affected_session() {
    let rig = Rig::with_target(Fault::None, Duration::from_secs(60), Slow::default()).await;
    let (mut active, _) = rig.open(&rig.ticket("other")).await;
    assert!(matches!(event(&mut active).await, Reply::Ready(_)));
    let (mut invalid, _) = rig.open(&rig.ticket("invalid")).await;
    assert!(matches!(event(&mut invalid).await, Reply::Ready(_)));
    ack(&mut invalid, 1).await;
    assert!(
        matches!(event(&mut invalid).await,Reply::Error(e) if e.payload.code()==ErrorCode::ProtocolInvalidState)
    );
    let (mut busy, _) = rig.open(&rig.ticket("overflow")).await;
    assert!(matches!(event(&mut busy).await, Reply::Ready(_)));
    for len in [MAX_BINARY_BYTES, MAX_BINARY_BYTES, 1] {
        busy.send(Message::binary(vec![42; len])).await.unwrap();
    }
    let Reply::Error(error) = event(&mut busy).await else {
        panic!("overflow must end the affected session")
    };
    assert_eq!(error.payload.code(), ErrorCode::TerminalSlowConsumer);
    assert!(error.payload.fatal());
    assert!(!error.payload.retryable());
    close(&mut active).await;
    assert_eq!(rig.target.state.writes.load(SeqCst), 1);
    assert_eq!(rig.target.state.released.load(SeqCst), 3);
    let totals = rig.books.totals().unwrap();
    assert_eq!(totals.upload.confirmed + totals.upload.pending, 0);
    assert_eq!(totals.upload.unknown, MAX_BINARY_BYTES as u64);
}

#[tokio::test]
async fn drain_stops_admission_and_force_closes_at_shortened_deadline() {
    let rig = Rig::start(Fault::None, Duration::from_secs(60)).await;
    let (mut socket, _) = rig.open(&rig.ticket("active")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    rig.drain.request(Duration::from_secs(30));
    assert!(
        timeout(Duration::from_millis(80), socket.next())
            .await
            .is_err()
    );
    assert!(TcpStream::connect(rig.cfg.terminal).await.is_err());
    assert_eq!(rig.counts(), (1, 1, 0));
    rig.drain.request(Duration::ZERO);
    closed(&mut socket, Reason::Disconnected).await;
    assert_eq!(rig.counts(), (1, 1, 1));
}

#[tokio::test]
async fn drain_during_pending_setup_never_opens_a_target() {
    let rig = Rig::start(Fault::LoseConnecting, Duration::from_secs(60)).await;
    let (mut socket, _) = rig.open(&rig.ticket("pending")).await;
    timeout(Duration::from_secs(2), async {
        while rig.state("pending") != SessionState::Connecting {
            sleep(Duration::from_millis(5)).await;
        }
        rig.drain.request(Duration::from_secs(30));
        assert!(matches!(event(&mut socket).await, Reply::Error(_)));
    })
    .await
    .unwrap();
    assert_eq!(rig.counts(), (0, 0, 0));
}

#[tokio::test]
async fn remote_process_exit_stops_input_and_bounds_the_wait_for_channel_close() {
    let rig = Rig::with_target(Fault::None, Duration::from_secs(60), Slow::default()).await;
    let (mut socket, _) = rig.open(&rig.ticket("exit-hang")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    let state = &rig.target.state;
    socket.send(Message::binary(vec![1])).await.unwrap();
    timeout(Duration::from_secs(2), state.blocked.notified())
        .await
        .unwrap();
    socket.send(Message::binary(vec![2])).await.unwrap();
    state.ending.notify_one();
    timeout(Duration::from_secs(2), state.write_ended.notified())
        .await
        .unwrap();
    // A second notice (EOF after exit status) must not restart the grace period.
    sleep(Duration::from_secs(2)).await;
    state.ending.notify_one();
    socket.send(Message::binary(vec![3])).await.unwrap();
    let reply = timeout(Duration::from_secs(4), event(&mut socket))
        .await
        .unwrap();
    assert!(matches!(reply,Reply::Error(e) if e.payload.code()==ErrorCode::RelayUnavailable));
    assert_eq!(state.writes.load(SeqCst), 1);
    assert_eq!(state.released.load(SeqCst), 1);
}

#[tokio::test]
async fn alternating_one_byte_inputs_and_resizes_exhaust_only_this_command_queue() {
    let rig = Rig::with_target(Fault::None, Duration::from_secs(60), Slow::default()).await;
    let (mut socket, _) = rig.open(&rig.ticket("fragmented")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    socket.send(Message::binary(vec![1])).await.unwrap();
    timeout(Duration::from_secs(2), rig.target.state.blocked.notified())
        .await
        .unwrap();
    let resize = Client::Resize(TerminalSize::try_new(121, 35).unwrap());
    let frame =
        Message::text(String::from_utf8(terminal::encode_client(&resize).unwrap()).unwrap());
    for _ in 0..256 {
        socket.feed(Message::binary(vec![2])).await.unwrap();
        socket.feed(frame.clone()).await.unwrap();
    }
    socket.send(Message::binary(vec![3])).await.unwrap();
    assert!(
        matches!(event(&mut socket).await,Reply::Error(e) if e.payload.code()==ErrorCode::TerminalSlowConsumer)
    );
    assert_eq!(rig.target.state.writes.load(SeqCst), 1);
    assert_eq!(rig.target.state.released.load(SeqCst), 1);
    let (mut clean, _) = rig.open(&rig.ticket("clean")).await;
    assert!(matches!(event(&mut clean).await, Reply::Ready(_)));
    close(&mut clean).await;
    assert_eq!(rig.target.state.released.load(SeqCst), 2);
}

// Exercise the native Pong path without granting output credit or
// resetting the application's absolute deadline.
async fn answer_probe(socket: &mut Socket) {
    let Some(Ok(Message::Ping(payload))) = socket.next().await else {
        panic!("expected one WebSocket liveness probe before the stall limit")
    };
    assert_eq!(payload.len(), 16);
    socket.flush().await.unwrap();
}

#[tokio::test]
async fn real_stall_deadline_covers_both_directions_and_keeps_control_live() {
    // A real monotonic clock exercises control heartbeats and renewal while
    // each PTY is stalled. Both directions share a single wall-clock wait.
    async fn stalled(input: Option<Message>) {
        let rig = Rig::with_target(
            Fault::None,
            Duration::from_secs(12),
            Slow {
                stream: input.is_none(),
                ..Default::default()
            },
        )
        .await;
        let (mut socket, _) = rig.open(&rig.ticket("stall-deadline")).await;
        assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
        if let Some(msg) = input {
            socket.send(msg).await.unwrap();
            timeout(Duration::from_secs(2), rig.target.state.blocked.notified())
                .await
                .unwrap();
        } else {
            for n in 0..OUTPUT_WINDOW_BYTES as usize / MAX_BINARY_BYTES {
                frame(&mut socket, n as u8, MAX_BINARY_BYTES).await;
            }
        }
        let now = Instant::now();
        let next = timeout(Duration::from_secs(38), async {
            answer_probe(&mut socket).await;
            socket.next().await
        })
        .await
        .unwrap();
        let Some(Ok(Message::Text(raw))) = next else {
            panic!("expected terminal error")
        };
        let reply = terminal::decode_relay(raw.as_bytes()).unwrap();
        assert!(
            matches!(reply,Reply::Error(e) if e.payload.code()==ErrorCode::TerminalSlowConsumer)
        );
        assert!(now.elapsed() >= Duration::from_secs(27));
        assert_eq!(rig.target.state.released.load(SeqCst), 1);
    }
    let resize = Client::Resize(TerminalSize::try_new(121, 35).unwrap());
    let text = String::from_utf8(terminal::encode_client(&resize).unwrap()).unwrap();
    tokio::join!(
        stalled(None),
        stalled(Some(Message::binary(vec![1]))),
        stalled(Some(Message::text(text))),
    );
}

fn metered(instance: Uuid, rate: u64, ceiling: u64) -> dn7_relay::usage::LocalBooks {
    use dn7_relay::usage::{
        LocalBooks,
        pacing::{Node, Rate, Share},
    };
    let rate = Rate::quarter_second(rate).unwrap();
    let node = Node {
        // Keep the one-byte pressure at the per-account bucket shared by
        // all sessions. Physical interactive and bulk pools are independent.
        rate: Rate::quarter_second(30_000_000).unwrap(),
        expires: tokio::time::Instant::now() + Duration::from_secs(90),
        forwarding_bytes: ceiling,
    };
    let share = Share {
        allocation: Uuid::new_v4(),
        rate,
        period: 202612,
        priority: 2,
        high_bytes: ceiling,
        overage: None,
    };
    LocalBooks::provisioned(instance, node, [("lab-budget".to_owned(), share)]).unwrap()
}

#[tokio::test]
async fn paced_input_keeps_renewing_while_waiting_longer_than_the_writer_stall_limit() {
    use dn7_relay::usage::{Direction, pacing::Traffic};
    use futures_util::stream::FuturesUnordered;
    let rig = Rig::with_books(
        Fault::None,
        Duration::from_secs(12),
        Slow::default(),
        |id| metered(id, 32, 1000),
    )
    .await;
    let ticket = rig.ticket("paced");
    let (mut socket, _) = rig.open(&ticket).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));

    // The real bucket permits one byte every 250 ms. Queue 129 other task
    // directions to delay this PTY over 30 seconds without delaying its
    // lease renewals, cancellation reader or consuming its input credit.
    let mut holders = Vec::new();
    let mut work = FuturesUnordered::new();
    let start = Instant::now();
    for _ in 0..129 {
        let task = rig.books.begin("lab-budget", Uuid::new_v4()).unwrap();
        work.push(task.schedule(Direction::Download, Traffic::File, 1));
        holders.push(task);
    }
    let clear = async {
        while let Some(r) = work.next().await {
            let mut r = r.unwrap();
            r.start().unwrap();
            r.confirm_all().unwrap();
        }
    };
    tokio::pin!(clear);
    assert!(futures_util::poll!(&mut clear).is_pending());
    socket
        .send(Message::binary(vec![1; MAX_BINARY_BYTES]))
        .await
        .unwrap();
    timeout(Duration::from_secs(42), async {
        tokio::join!(clear, answer_probe(&mut socket));
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(2), rig.target.state.blocked.notified())
        .await
        .unwrap();
    assert!(start.elapsed() >= Duration::from_secs(30));
    rig.revoke(&ticket).await;
    closed(&mut socket, Reason::Revoked).await;
    let totals = rig.books.totals().unwrap();
    assert_eq!(totals.download.confirmed, 129);
    assert_eq!(totals.upload.unknown, 1);
    assert_eq!(totals.upload.confirmed + totals.upload.pending, 0);
    assert_eq!(rig.target.state.writes.load(SeqCst), 1);
    drop(holders);
}

#[tokio::test]
async fn paced_output_cannot_exceed_the_remaining_node_permits() {
    let rig = Rig::with_books(
        Fault::None,
        Duration::from_secs(12),
        Slow {
            stream: true,
            ..Default::default()
        },
        |instance| metered(instance, 1_000_000, 4096),
    )
    .await;
    let (mut socket, _) = rig.open(&rig.ticket("budget-stop")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    frame(&mut socket, 0, 4096).await;
    assert!(matches!(event(&mut socket).await, Reply::Error(_)));
    assert_eq!(rig.books.remaining(), Ok(Some(0)));
    assert_eq!(rig.books.totals().unwrap().download.confirmed, 4096);
    assert!(!rig.books.admits());
    assert_eq!(rig.target.state.released.load(SeqCst), 1);
}

#[tokio::test]
async fn a_hard_meter_stop_preempts_a_blocked_write_without_charging_unproven_bytes() {
    let rig = Rig::with_books(
        Fault::None,
        Duration::from_secs(60),
        Slow::default(),
        |id| metered(id, 1_000_000, 10_000),
    )
    .await;
    let (mut socket, _) = rig.open(&rig.ticket("meter-loss")).await;
    assert!(matches!(event(&mut socket).await, Reply::Ready(_)));
    socket.send(Message::binary(vec![2; 6000])).await.unwrap();
    timeout(Duration::from_secs(2), rig.target.state.blocked.notified())
        .await
        .unwrap();
    rig.books.hard_stop().unwrap();
    timeout(
        Duration::from_secs(1),
        rig.target.state.write_ended.notified(),
    )
    .await
    .unwrap();
    assert!(matches!(event(&mut socket).await, Reply::Error(_)));
    assert!(!rig.books.admits());
    let counts = rig.books.totals().unwrap();
    assert_eq!(counts.upload.unknown, 6000);
    assert_eq!(counts.high_speed.unknown, 6000);
    assert_eq!(counts.upload.confirmed + counts.upload.pending, 0);
    assert_eq!(rig.target.state.released.load(SeqCst), 1);
}
