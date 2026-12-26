//! The real RPC codec on a split WebSocket. Only time and the Server
//! endpoint are supplied by the tests.
mod rollover;
use super::*;
use crate::{
    control::test_peer,
    usage::{
        Direction as Side,
        pacing::{Node, Rate, Traffic},
    },
};
use dn7_protocol::types::{ByteCount, UtcTimestamp};
use futures_util::{SinkExt, StreamExt};
use std::{cell::Cell, num::NonZeroU32, time::Duration};
use tokio::{
    io::DuplexStream,
    task::{JoinHandle, yield_now},
    time::{Instant, advance},
};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message as Frame};

type Socket = WebSocketStream<DuplexStream>;
thread_local! {
    static ORIGIN: Cell<Instant> = Cell::new(Instant::now());
    static SHIFT: Cell<i64> = const { Cell::new(0) };
}
fn now() -> usage::Result<UtcTimestamp> {
    let base: UtcTimestamp = "2026-12-23T02:12:00.000Z".parse().unwrap();
    Ok(at(
        base,
        SHIFT.get() + ORIGIN.get().elapsed().as_millis() as i64,
    ))
}
fn at(base: UtcTimestamp, ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(base.unix_millis() + ms).unwrap()
}

fn fixture() -> wire::Allocation {
    let message = wire::decode(
        Direction::Down,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/metering/v1/fixtures/valid/down.granted.json"
        )),
    )
    .unwrap();
    let Body::Granted(mut g) = message.body else {
        panic!()
    };
    g.allocation.high_bytes = ByteCount::new(7);
    g.allocation
}
fn extend(a: &mut wire::Allocation, ttl: u32) {
    a.issued_at = now().unwrap();
    a.expires_at = at(a.issued_at, ttl.into());
    a.ttl_ms = NonZeroU32::new(ttl).unwrap();
}
async fn next(socket: &mut Socket) -> Message {
    timeout(Duration::from_secs(70), read_request(socket))
        .await
        .expect("missing metering request")
}
async fn read_request(socket: &mut Socket) -> Message {
    loop {
        match socket.next().await.unwrap().unwrap() {
            Frame::Text(raw) => return wire::decode(Direction::Up, raw.as_bytes()).unwrap(),
            Frame::Ping(_) => socket.flush().await.unwrap(),
            _ => panic!("unexpected frame"),
        }
    }
}
async fn send(socket: &mut Socket, request_id: Option<RequestId>, body: Body) {
    let data = wire::encode(Direction::Down, &Message { request_id, body }).unwrap();
    socket
        .send(Frame::Text(String::from_utf8(data).unwrap().into()))
        .await
        .unwrap();
}
type OpenTask = JoinHandle<usage::Result<Task>>;
struct Lab {
    io: Socket,
    books: LocalBooks,
    grant: wire::Allocation,
    task: JoinHandle<Result<()>>,
    close: oneshot::Sender<()>,
}
impl Lab {
    fn pool(grant: &wire::Allocation) -> LocalBooks {
        let node = Node {
            rate: Rate::quarter_second(1_000_000).unwrap(),
            forwarding_bytes: 100_000,
            expires: Instant::now() + Duration::from_secs(300),
        };
        LocalBooks::managed(*grant.scope.instance_id.value().as_uuid(), node).unwrap()
    }
    async fn start() -> Self {
        ORIGIN.set(Instant::now());
        SHIFT.set(0);
        let grant = fixture();
        let (link, io) = test_peer::<Meter>().await;
        let events = link.subscribe();
        let pool = Self::pool(&grant);
        let (mut controller, books) =
            driver::Controller::new(link, grant.scope.control(), events, pool);
        controller.clock = now;
        let (close, rx) = oneshot::channel();
        let task = tokio::spawn(controller.run(async move { Ok(rx.await?) }));
        Self {
            io,
            books,
            grant,
            task,
            close,
        }
    }
    async fn begin(&mut self, kind: Kind) -> (OpenTask, Message) {
        let books = self.books.clone();
        let reference = self.grant.budget_ref.clone();
        let id = Uuid::new_v4();
        let pending = tokio::spawn(async move { books.authorize(&reference, id, kind).await });
        let query = next(&mut self.io).await;
        let Body::Acquire(a) = &query.body else {
            panic!("expected acquisition")
        };
        assert_eq!(a.kind, kind);
        assert_eq!(*a.task_id.value().as_uuid(), id);
        assert_eq!(a.control, self.grant.scope.control());
        (pending, query)
    }
    async fn issue(&mut self, request: Message) {
        let Body::Acquire(a) = request.body else {
            panic!()
        };
        let grant = wire::Granted {
            allocation: self.grant.clone(),
            task_id: a.task_id,
            kind: a.kind,
        };
        send(&mut self.io, request.request_id, Body::Granted(grant)).await;
    }
    async fn open(&mut self, kind: Kind) -> Task {
        let (pending, q) = self.begin(kind).await;
        self.issue(q).await;
        pending.await.unwrap().unwrap()
    }
    async fn report(&mut self) -> wire::Report {
        let q = next(&mut self.io).await;
        let Body::Report(report) = q.body else {
            panic!("expected report")
        };
        send(&mut self.io, q.request_id, Body::Recorded(report)).await;
        report
    }
    async fn returned(&mut self) -> wire::Return {
        let q = next(&mut self.io).await;
        let Body::Return(r) = q.body else {
            panic!("expected release")
        };
        send(&mut self.io, q.request_id, Body::Returned(r)).await;
        r
    }
    async fn end(self) {
        self.close.send(()).unwrap();
        self.task.await.unwrap().unwrap();
        assert!(!self.books.admits());
    }
}
async fn write(t: &Task, direction: Side, n: usize, high: bool) {
    let mut grant = t.schedule(direction, Traffic::File, n).await.unwrap();
    assert_eq!(grant.bytes(), n);
    assert_eq!(grant.high_speed(), high);
    grant.start().unwrap();
    grant.confirm_all().unwrap();
}

#[tokio::test(start_paused = true)]
async fn simultaneous_tasks_use_one_balance_and_account_for_both_directions() {
    let mut lab = Lab::start().await;
    assert!(
        lab.books
            .begin(&lab.grant.budget_ref, Uuid::new_v4())
            .is_err()
    );
    let first = lab.open(Kind::Terminal).await;
    write(&first, Side::Upload, 5, true).await;
    let second = lab.open(Kind::Download).await;
    write(&second, Side::Download, 2, true).await;
    write(&first, Side::Download, 6, false).await;
    drop(first);
    let report = lab.report().await;
    assert!(report.final_report);
    assert_eq!(
        (report.up.get(), report.down.get(), report.high.get()),
        (5, 6, 5)
    );
    write(&second, Side::Download, 5, false).await;
    drop(second);
    let report = lab.report().await;
    assert_eq!(
        (report.up.get(), report.down.get(), report.high.get()),
        (0, 7, 2)
    );
    let returned = lab.returned().await;
    assert_eq!(
        (
            returned.task_count,
            returned.up.get(),
            returned.down.get(),
            returned.high.get(),
            returned.unused_high.get()
        ),
        (2, 5, 13, 7, 0)
    );
    yield_now().await;
    assert_eq!(lab.books.remaining().unwrap(), Some(99_982));
    assert_eq!(lab.books.totals().unwrap().download.confirmed, 13);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_acquisition_still_accounts_for_a_zero_byte_task() {
    let mut lab = Lab::start().await;
    let (pending, q) = lab.begin(Kind::Upload).await;
    pending.abort();
    assert!(pending.await.is_err());
    lab.issue(q).await;
    let report = lab.report().await;
    assert!(report.final_report);
    assert_eq!(report.up.get(), 0);
    assert_eq!(lab.returned().await.unused_high.get(), 7);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn expired_first_grant_is_closed_without_affecting_a_sibling() {
    let mut lab = Lab::start().await;
    let sibling = lab.open(Kind::Terminal).await;
    lab.grant.budget_ref = "second".into();
    lab.grant.scope.allocation_id = fresh().into();
    extend(&mut lab.grant, 2);
    let (pending, q) = lab.begin(Kind::Upload).await;
    advance(Duration::from_millis(10)).await;
    lab.issue(q).await;
    assert!(pending.await.unwrap().is_err());
    assert!(
        lab.books.admits(),
        "other accounts must survive expired replies"
    );
    assert_eq!(lab.report().await.up.get(), 0);
    assert_eq!(lab.returned().await.unused_high.get(), 7);
    write(&sibling, Side::Upload, 2, true).await;
    drop(sibling);
    assert_eq!(lab.report().await.up.get(), 2);
    assert_eq!(lab.returned().await.unused_high.get(), 5);
    lab.end().await
}

#[tokio::test(start_paused = true)]
async fn stop_before_grant_is_remembered_and_never_opens_the_operation() {
    let mut lab = Lab::start().await;
    let (pending, q) = lab.begin(Kind::Upload).await;
    send(&mut lab.io, None, Body::Stop(lab.grant.scope)).await;
    lab.issue(q).await;
    assert!(pending.await.unwrap().is_err());
    assert!(lab.report().await.final_report);
    assert_eq!(lab.returned().await.unused_high.get(), 7);
    lab.end().await
}

#[tokio::test(start_paused = true)]
async fn an_unknown_write_is_never_silently_refunded() {
    let mut lab = Lab::start().await;
    let t = lab.open(Kind::Upload).await;
    let mut grant = t.schedule(Side::Upload, Traffic::File, 6).await.unwrap();
    let receipt = grant.start().unwrap();
    drop(t);
    yield_now().await;
    drop(grant);
    let report = lab.report().await;
    assert!(report.final_report);
    assert_eq!(
        (
            report.up.get(),
            report.unknown_up.get(),
            report.unknown_high.get()
        ),
        (0, 6, 6)
    );
    lab.end().await;
    assert_eq!(
        receipt.reconcile(usage::Proof {
            confirmed: 6,
            unknown: 0
        }),
        Err(usage::Error::State)
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_scope_during_acquire_cannot_replace_the_old_ledger() {
    let mut lab = Lab::start().await;
    let original = lab.open(Kind::Upload).await;
    write(&original, Side::Upload, 3, true).await;
    let prior = lab.grant.scope;
    let (pending, q) = lab.begin(Kind::Download).await;
    send(&mut lab.io, None, Body::Stop(prior)).await;
    lab.grant.scope.allocation_id = fresh().into();
    lab.issue(q).await;
    assert!(pending.await.unwrap().is_err());
    assert!(
        lab.books.admits(),
        "a race must not end the entire controller"
    );
    assert_eq!(lab.report().await.down.get(), 0);
    assert_eq!(lab.returned().await.scope, lab.grant.scope);
    drop(original);
    assert_eq!(lab.report().await.up.get(), 3);
    assert_eq!(lab.returned().await.unused_high.get(), 4);
    lab.end().await
}

#[tokio::test(start_paused = true)]
async fn a_late_receipt_updates_the_final_before_return() {
    let mut lab = Lab::start().await;
    let t = lab.open(Kind::Upload).await;
    let mut grant = t.schedule(Side::Upload, Traffic::File, 5).await.unwrap();
    let evidence = grant.start().unwrap();
    drop(grant);
    drop(t);
    let before = lab.report().await;
    assert_eq!(before.unknown_high.get(), 5);
    assert!(
        evidence
            .reconcile(usage::Proof {
                confirmed: 3,
                unknown: 2
            })
            .unwrap()
    );
    let partial = lab.report().await;
    assert_eq!(partial.sequence.get(), 2);
    assert_eq!((partial.up.get(), partial.unknown_high.get()), (3, 2));
    assert!(partial.change_from(Some(&before)).is_ok());
    assert!(
        evidence
            .reconcile(usage::Proof {
                confirmed: 4,
                unknown: 0
            })
            .unwrap()
    );
    let finalised = lab.report().await;
    assert_eq!(finalised.sequence.get(), 3);
    assert_eq!(finalised.up.get(), 4);
    assert_eq!(finalised.unknown_high.get(), 0);
    assert!(finalised.change_from(Some(&partial)).is_ok());
    assert_eq!(lab.returned().await.unused_high.get(), 3);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn a_racing_correction_aborts_sealing_for_every_task_on_the_share() {
    ORIGIN.set(Instant::now());
    let grant = fixture();
    let pool = Lab::pool(&grant);
    let lease = Lease::new(&grant, Instant::now(), now).unwrap();
    let mut account = account::Account::new(&pool, &grant, lease)
        .unwrap()
        .unwrap();
    let mut receipts = std::collections::HashMap::new();
    for _ in 0..2 {
        let (send, rx) = oneshot::channel();
        let id = fresh().into();
        let intent = Intent {
            id,
            kind: Kind::Upload,
            reference: account.grant.budget_ref.clone(),
            send,
        };
        account.attach(&pool, Default::default(), intent).unwrap();
        let task = rx.await.unwrap();
        let mut write = task.schedule(Side::Upload, Traffic::File, 3).await.unwrap();
        receipts.insert(id, write.start().unwrap());
    }
    // Both reports refer to the same two held entries. Read their actual
    // traversal order so the race always changes the last one checked.
    let report = |account: &mut account::Account| {
        let at = Instant::now();
        let mut deadline = at + Duration::from_secs(60);
        let Some(Body::Report(report)) = account.next(at, &mut deadline).unwrap() else {
            panic!("expected final evidence")
        };
        assert!(report.final_report);
        account.recorded(report).unwrap();
        report
    };
    let first = report(&mut account);
    let second = report(&mut account);
    assert_eq!(
        (first.unknown_high.get(), second.unknown_high.get()),
        (3, 3)
    );
    assert!(account.release().unwrap().is_none());
    let proof = usage::Proof {
        confirmed: 2,
        unknown: 0,
    };
    assert!(receipts[&second.task.task_id].reconcile(proof).unwrap());
    assert!(!account.seal(false).unwrap());
    assert!(receipts[&first.task.task_id].reconcile(proof).unwrap());
    assert!(account.release().unwrap().is_none());

    for previous in [first, second] {
        let update = report(&mut account);
        assert!(update.change_from(Some(&previous)).is_ok());
        assert_eq!(update.sequence.get(), 2);
    }
    let returned = account.release().unwrap().unwrap();
    assert_eq!(returned.task_count, 2);
    assert_eq!((returned.up.get(), returned.unused_high.get()), (4, 3));
}

#[tokio::test(start_paused = true)]
async fn held_tasks_at_capacity_block_only_new_joins_on_that_share() {
    let mut lab = Lab::start().await;
    let owner = lab.open(Kind::Terminal).await;
    let mut last = None;
    for _ in 0..255 {
        let task = lab.open(Kind::Upload).await;
        let mut write = task.schedule(Side::Upload, Traffic::File, 1).await.unwrap();
        last = Some(write.start().unwrap());
        drop(write);
        drop(task);
        let report = lab.report().await;
        assert!(report.final_report);
        assert_eq!(report.unknown_up.get(), 1);
    }

    // A grant binds a new task on Server. Refuse before asking for one
    // when its evidence would not fit, even with only one live writer.
    let books = lab.books.clone();
    let reference = lab.grant.budget_ref.clone();
    let mut pending = tokio::spawn(async move {
        books
            .authorize(&reference, Uuid::new_v4(), Kind::Upload)
            .await
    });
    let acquired = tokio::select! {
        result=&mut pending=>{
            assert!(result.unwrap().is_err());
            false
        }
        q=next(&mut lab.io)=>{
            lab.issue(q).await;
            assert!(pending.await.unwrap().is_err());
            true
        }
    };
    assert!(
        lab.books.admits(),
        "one full account stopped the controller"
    );
    assert!(!acquired, "the extra task was bound on Server");
    assert_eq!(lab.books.totals().unwrap().upload.unknown, 255);
    write(&owner, Side::Download, 1, false).await;

    last.unwrap()
        .reconcile(usage::Proof {
            confirmed: 1,
            unknown: 0,
        })
        .unwrap();
    let corrected = lab.report().await;
    assert_eq!((corrected.sequence.get(), corrected.up.get()), (2, 1));
    drop(lab.open(Kind::Upload).await);
    assert_eq!(lab.report().await.up.get(), 0);

    lab.grant.budget_ref = "independent".into();
    lab.grant.scope.allocation_id = fresh().into();
    let other = lab.open(Kind::Terminal).await;
    write(&other, Side::Upload, 2, true).await;
    drop(other);
    assert_eq!(lab.report().await.up.get(), 2);
    assert_eq!(lab.returned().await.unused_high.get(), 5);
    drop(owner);
    assert_eq!(lab.report().await.down.get(), 1);
    let books = lab.books.clone();
    lab.end().await;
    assert_eq!(books.totals().unwrap().upload.unknown, 254);
}

#[tokio::test(start_paused = true)]
async fn denial_of_an_individual_report_freezes_only_that_owner() {
    let mut lab = Lab::start().await;
    let a = lab.open(Kind::Terminal).await;
    let control = lab.grant.scope.control();
    lab.grant.scope.allocation_id = fresh().into();
    lab.grant.budget_ref = "unrelated".into();
    let b = lab.open(Kind::Terminal).await;
    write(&a, Side::Download, 1, true).await;
    drop(a);
    let report = next(&mut lab.io).await;
    assert!(matches!(report.body, Body::Report(_)));
    send(
        &mut lab.io,
        report.request_id,
        Body::Denied(wire::Denied {
            control,
            code: wire::Denial::Conflict,
        }),
    )
    .await;
    write(&b, Side::Upload, 4, true).await;
    drop(b);
    assert_eq!(lab.report().await.up.get(), 4);
    assert_eq!(lab.returned().await.unused_high.get(), 3);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn stale_revocations_are_ignored_and_matching_stop_interrupts_scheduled_writes() {
    let mut lab = Lab::start().await;
    let a = lab.open(Kind::Terminal).await;
    let mut stale = lab.grant.scope;
    stale.control_id = fresh().into();
    send(&mut lab.io, None, Body::Stop(stale)).await;
    yield_now().await;
    let mut queued = a.schedule(Side::Upload, Traffic::File, 6).await.unwrap();
    send(&mut lab.io, None, Body::Stop(lab.grant.scope)).await;
    let lease = a.lease().unwrap();
    timeout(Duration::from_millis(500), lease.expired())
        .await
        .unwrap();
    assert!(queued.start().is_err());
    assert!(a.schedule(Side::Upload, Traffic::File, 1).await.is_err());
    drop(queued);
    drop(a);
    assert_eq!(lab.report().await.unknown_high.get(), 0);
    assert_eq!(lab.returned().await.unused_high.get(), 7);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn renewal_keeps_the_old_balance_and_reporting_sequence() {
    let mut lab = Lab::start().await;
    let task = lab.open(Kind::Terminal).await;
    write(&task, Side::Upload, 7, true).await;
    let first = lab.report().await;
    assert_eq!(first.sequence.get(), 1);
    assert!(!first.final_report);
    let renew = next(&mut lab.io).await;
    assert_eq!(renew.body, Body::Renew(lab.grant.scope));
    extend(&mut lab.grant, 60_000);
    send(
        &mut lab.io,
        renew.request_id,
        Body::Renewed(lab.grant.clone()),
    )
    .await;
    let again = lab.report().await;
    assert_eq!(again.sequence.get(), 2);
    write(&task, Side::Download, 6, false).await;
    drop(task);
    let last = lab.report().await;
    assert!(last.final_report);
    assert_eq!(last.sequence.get(), 3);
    assert_eq!((last.up.get(), last.down.get(), last.high.get()), (7, 6, 7));
    assert_eq!(lab.returned().await.unused_high.get(), 0);
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn node_expiry_stops_forwarding_before_the_final_report_and_return() {
    let mut lab = Lab::start().await;
    let task = lab.open(Kind::Terminal).await;
    write(&task, Side::Upload, 3, true).await;
    let mut queued = task
        .schedule(Side::Download, Traffic::File, 4)
        .await
        .unwrap();
    let until = Instant::now() + Duration::from_secs(1);
    lab.books.drain_at(until).unwrap();
    advance(Duration::from_secs(1)).await;
    yield_now().await;
    assert!(!lab.books.admits());
    assert!(queued.start().is_err());
    assert!(task.schedule(Side::Upload, Traffic::File, 1).await.is_err());
    assert!(lab.close.is_closed(), "business future was not dropped");
    assert!(!lab.task.is_finished(), "dropped the unreported ledger");
    drop(queued);
    drop(task);
    let report = lab.report().await;
    assert!(report.final_report);
    assert_eq!((report.up.get(), report.unknown_down.get()), (3, 0));
    let returned = lab.returned().await;
    assert_eq!((returned.high.get(), returned.unused_high.get()), (3, 4));
    assert!(lab.task.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn node_expiry_reconciles_late_grants_on_new_and_existing_shares() {
    let mut lab = Lab::start().await;
    let owner = lab.open(Kind::Terminal).await;
    write(&owner, Side::Upload, 2, true).await;
    let (joined, first) = lab.begin(Kind::Upload).await;
    let prior = lab.grant.clone();
    lab.grant.budget_ref = "other".into();
    lab.grant.scope.allocation_id = fresh().into();
    let (new, second) = lab.begin(Kind::Download).await;
    lab.books.hard_stop().unwrap();
    yield_now().await;
    assert!(!lab.task.is_finished(), "lost both pending grants");

    lab.issue(second).await;
    assert!(new.await.unwrap().is_err());
    assert_eq!(lab.report().await.down.get(), 0);
    let returned = lab.returned().await;
    assert_eq!(returned.scope, lab.grant.scope);
    assert_eq!((returned.task_count, returned.unused_high.get()), (1, 7));

    lab.grant = prior;
    lab.issue(first).await;
    assert!(joined.await.unwrap().is_err());
    assert_eq!(lab.report().await.up.get(), 0);
    drop(owner);
    assert_eq!(lab.report().await.up.get(), 2);
    let returned = lab.returned().await;
    assert_eq!(returned.scope, lab.grant.scope);
    assert_eq!((returned.task_count, returned.unused_high.get()), (2, 5));
    assert!(lab.task.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn node_expiry_keeps_a_correction_that_arrives_during_the_final_rpc() {
    let mut lab = Lab::start().await;
    let task = lab.open(Kind::Upload).await;
    let mut write = task.schedule(Side::Upload, Traffic::File, 5).await.unwrap();
    let receipt = write.start().unwrap();
    drop(write);
    drop(task);
    let q = next(&mut lab.io).await;
    let Body::Report(before) = q.body else {
        panic!("missing final report")
    };
    assert_eq!(before.unknown_up.get(), 5);
    lab.books.hard_stop().unwrap();
    yield_now().await;
    assert!(
        receipt
            .reconcile(usage::Proof {
                confirmed: 3,
                unknown: 0
            })
            .unwrap()
    );
    send(&mut lab.io, q.request_id, Body::Recorded(before)).await;
    let finalised = lab.report().await;
    assert!(finalised.change_from(Some(&before)).is_ok());
    assert_eq!((finalised.up.get(), finalised.unknown_up.get()), (3, 0));
    assert_eq!(lab.returned().await.unused_high.get(), 4);
    assert!(lab.task.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn node_expiry_bounds_unfinished_writes_without_refunding_them() {
    let mut lab = Lab::start().await;
    let task = lab.open(Kind::Upload).await;
    let mut write = task.schedule(Side::Upload, Traffic::File, 4).await.unwrap();
    write.start().unwrap();
    drop(task);
    lab.books.hard_stop().unwrap();
    let start = Instant::now();
    yield_now().await;
    advance(RPC_TIMEOUT).await;
    assert!(!lab.task.is_finished(), "abandoned a pending write early");
    let result = timeout(RPC_TIMEOUT * 2, lab.task).await.unwrap().unwrap();
    assert!(result.is_err());
    assert_eq!(start.elapsed(), RPC_TIMEOUT * 2);
    drop(write);
    assert_eq!(lab.books.totals().unwrap().upload.unknown, 4);
}

#[tokio::test(start_paused = true)]
async fn loss_of_meter_ends_blocked_work_and_never_reopens_locally() {
    let mut lab = Lab::start().await;
    let a = lab.open(Kind::Terminal).await;
    let mut held = a.schedule(Side::Download, Traffic::File, 2).await.unwrap();
    drop(lab.io);
    assert!(lab.task.await.unwrap().is_err());
    assert!(!lab.books.admits());
    assert!(held.start().is_err());
    assert!(
        lab.books
            .authorize(&lab.grant.budget_ref, Uuid::new_v4(), Kind::Upload)
            .await
            .is_err()
    );
}
