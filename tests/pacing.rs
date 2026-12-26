//! Deterministic, joint upload / download accounting under a virtual clock.
use dn7_relay::usage::{
    Direction::{self, Download, Upload},
    Error, LocalBooks, Proof, Task,
    pacing::{
        Node, Rate, Share,
        Traffic::{self, File, Terminal},
    },
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{Instant, advance};
use uuid::Uuid;

fn node(rate: u64) -> Node {
    Node {
        rate: Rate::quarter_second(rate).unwrap(),
        forwarding_bytes: u64::MAX,
        expires: Instant::now() + Duration::from_secs(3600),
    }
}
fn share(rate: u64, priority: u8) -> Share {
    Share {
        allocation: Uuid::new_v4(),
        period: 202612,
        priority,
        rate: Rate::quarter_second(rate).unwrap(),
        high_bytes: u64::MAX,
        overage: None,
    }
}
fn policy(n: Node, shares: &[(&str, Share)]) -> LocalBooks {
    LocalBooks::provisioned(
        Uuid::new_v4(),
        n,
        shares.iter().map(|(s, v)| (s.to_string(), *v)),
    )
    .unwrap()
}
fn start(books: &LocalBooks, reference: &str) -> Task {
    books.begin(reference, Uuid::new_v4()).unwrap()
}

#[derive(Debug, Copy, Clone)]
struct Sample {
    at: Instant,
    n: u64,
    fast: bool,
}
async fn copy(task: &Task, dir: Direction, lane: Traffic, bytes: usize) -> Vec<Sample> {
    let original = (0..bytes).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let mut written = Vec::new();
    let mut trace = Vec::new();
    while written.len() < bytes {
        let mut permit = task
            .schedule(dir, lane, (bytes - written.len()).min(65536))
            .await
            .unwrap();
        let n = permit.bytes();
        assert!(n > 0 && n <= 16384);
        permit.start().unwrap();
        trace.push(Sample {
            at: Instant::now(),
            n: n as u64,
            fast: permit.high_speed(),
        });
        written.extend_from_slice(&original[written.len()..][..n]);
        permit.confirm_all().unwrap();
    }
    assert_eq!(original, written);
    trace
}

// Check every contiguous interval of the actual grants, including a zero
// duration burst and intervals that start after the initial burst.
fn envelope(trace: &[Sample], rate: Rate) {
    assert!(!trace.is_empty());
    for start in 0..trace.len() {
        let mut n = 0;
        for sample in &trace[start..] {
            n += u128::from(sample.n);
            let elapsed = (sample.at - trace[start].at).as_nanos();
            let upper =
                elapsed * u128::from(rate.bps()) / 8_000_000_000 + u128::from(rate.burst_bytes());
            assert!(
                n <= upper,
                "{n} bytes > {upper} after {elapsed} ns at {rate:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn v07_four_kib_high_speed_then_shared_overage_without_reordering() {
    let mut a = share(1_000_000, 2);
    assert_eq!(a.rate.burst_bytes(), 31250);
    a.high_bytes = 4096;
    a.overage = Some(Rate::quarter_second(128_000).unwrap());
    let books = policy(node(30_000_000), &[("alice", a)]);
    let first = start(&books, "alice");
    let second = start(&books, "alice");
    let now = Instant::now();
    let (mut trace, other) = tokio::join!(
        copy(&first, Download, Terminal, 32768),
        copy(&second, Upload, File, 65536)
    );
    trace.extend(other);
    trace.sort_by_key(|s| s.at);
    let slow: Vec<_> = trace.iter().copied().filter(|s| !s.fast).collect();
    assert_eq!(
        trace.iter().filter(|s| s.fast).map(|s| s.n).sum::<u64>(),
        4096
    );
    envelope(&trace, a.rate);
    envelope(&slow, a.overage.unwrap());
    assert!((Duration::from_millis(5638)..Duration::from_secs(6)).contains(&now.elapsed()));
    let total = books.totals().unwrap();
    assert_eq!(total.high_speed.confirmed, 4096);
    assert_eq!(total.upload.confirmed, 65536);
    assert_eq!(total.download.confirmed, 32768);
    assert_eq!(total.high_speed.pending + total.high_speed.unknown, 0);
}

#[tokio::test(start_paused = true)]
async fn steady_traffic_cannot_multiply_the_burst_by_direction_or_session_count() {
    let a = share(1_000_000, 1);
    let books = policy(node(200_000_000), &[("owner", a)]);
    let t = start(&books, "owner");
    let f = start(&books, "owner");
    let (mut all, rx, up, down) = tokio::join!(
        copy(&t, Upload, Terminal, 32768),
        copy(&t, Download, Terminal, 32768),
        copy(&f, Upload, File, 65536),
        copy(&f, Download, File, 65536)
    );
    all.extend(rx);
    all.extend(up);
    all.extend(down);
    all.sort_by_key(|s| s.at);
    envelope(&all, a.rate);
    assert_eq!(books.totals().unwrap().high_speed.confirmed, 196608);
    drop((f, t));
    let fresh = start(&books, "owner");
    all.extend(copy(&fresh, Download, Terminal, 32768).await);
    envelope(&all, a.rate);
}

#[tokio::test(start_paused = true)]
async fn weighted_lanes_rotate_accounts_before_tasks_and_keep_the_last_lane_moving() {
    let mut n = node(8000);
    n.rate = Rate::new(8000, 4).unwrap();
    let books = policy(
        n,
        &[
            ("one", share(30_000_000, 1)),
            ("two", share(30_000_000, 1)),
            ("three", share(30_000_000, 2)),
            ("four", share(10_000_000, 3)),
        ],
    );
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut jobs = tokio::task::JoinSet::new();
    for (index, key) in ["one", "one", "one", "two", "three", "four"]
        .into_iter()
        .enumerate()
    {
        let t = start(&books, key);
        let log = log.clone();
        jobs.spawn(async move {
            for _ in 0..50 {
                let mut r = t.schedule(Download, File, 1).await.unwrap();
                r.start().unwrap();
                log.lock().unwrap().push(index);
                r.confirm_all().unwrap();
            }
        });
    }
    while let Some(t) = jobs.join_next().await {
        t.unwrap()
    }
    let log = log.lock().unwrap();
    let mut count = [0; 6];
    // The physical four-byte burst leaves exactly two bulk bytes. Evaluate
    // ten complete rotations after both have been used.
    for i in &log[2..72] {
        count[*i] += 1
    }
    assert_eq!(&count[3..], &[20, 20, 10]);
    assert_eq!(count[..3].iter().sum::<i32>(), 20);
    assert!(count[..3].iter().all(|v| (6..=7).contains(v)));
    assert_eq!(log.len(), 300);
}

#[tokio::test(start_paused = true)]
async fn cancelling_an_unstarted_waiter_never_resurrects_a_task_id() {
    // Constrain the shared account across both independent pools.
    let books = policy(node(8000), &[("one", share(32, 2))]);
    let id = Uuid::new_v4();
    let mut task = books.begin("one", id).unwrap();
    copy(&task, Upload, File, 1).await;
    let not_polled = task.schedule(Download, Terminal, 10);
    let mut waiting = Box::pin(task.schedule(Upload, Terminal, 1));
    assert!(futures_util::poll!(&mut waiting).is_pending());
    let mut duplicate = Box::pin(task.schedule(Upload, Terminal, 1));
    assert!(matches!(
        futures_util::poll!(&mut duplicate),
        std::task::Poll::Ready(Err(Error::State))
    ));
    let other = start(&books, "one");
    let mut next = Box::pin(other.schedule(Download, File, 1));
    assert!(futures_util::poll!(&mut next).is_pending());
    task.stop();
    let _replacement = books.begin("one", id).unwrap();
    assert!(matches!(waiting.await, Err(Error::State)));
    assert!(matches!(not_polled.await, Err(Error::State)));
    let mut grant = next.await.unwrap();
    grant.start().unwrap();
    grant.confirm_all().unwrap();
    assert_eq!(books.totals().unwrap().high_speed.confirmed, 2);
}

#[tokio::test(start_paused = true)]
async fn dropped_head_wakes_an_already_waiting_neighbor() {
    let mut n = node(8000);
    n.forwarding_bytes = 2;
    let books = policy(n, &[("owner", share(32, 1))]);
    let t = start(&books, "owner");
    copy(&t, Download, File, 1).await;
    let mut first = Box::pin(t.schedule(Upload, File, 1));
    let mut next = Box::pin(t.schedule(Download, File, 1));
    assert!(futures_util::poll!(&mut first).is_pending());
    assert!(futures_util::poll!(&mut next).is_pending());
    drop(first);
    let mut r = tokio::time::timeout(Duration::from_millis(300), next)
        .await
        .unwrap()
        .unwrap();
    assert!(!books.admits());
    r.start().unwrap();
    r.confirm_all().unwrap();
    assert_eq!(books.remaining(), Ok(Some(0)));
    assert!(matches!(
        t.schedule(Upload, File, 1).await,
        Err(Error::Capacity)
    ));
    assert!(books.begin("owner", Uuid::new_v4()).is_err());
}

#[tokio::test(start_paused = true)]
async fn deadline_and_meter_loss_preempt_sleep_and_refuse_unused_grants() {
    for force in [false, true] {
        let books = policy(node(8000), &[("owner", share(32, 1))]);
        let mut t = start(&books, "owner");
        let mut reserved = t.schedule(Download, Terminal, 1).await.unwrap();
        let mut waiting = Box::pin(t.schedule(Upload, Terminal, 1));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        let originally = Instant::now();
        books
            .drain_at(originally + Duration::from_millis(30))
            .unwrap();
        books.drain_at(originally + Duration::from_secs(2)).unwrap();
        assert!(!books.admits());
        assert!(books.begin("owner", Uuid::new_v4()).is_err());
        if force {
            books.hard_stop().unwrap()
        }
        assert!(matches!(waiting.await, Err(Error::Capacity)));
        books.expired().await;
        assert!(originally.elapsed() <= Duration::from_millis(if force { 1 } else { 31 }));
        assert!(matches!(reserved.start(), Err(Error::Capacity)));
        assert!(matches!(t.reserve(Upload, 1, false), Err(Error::State)));
        drop(reserved);
        let totals = books.totals().unwrap();
        assert_eq!(totals.high_speed, Default::default());
    }
}

#[tokio::test(start_paused = true)]
async fn unconfirmed_credit_stays_frozen_and_only_proven_failure_releases_it() {
    let mut a = share(1_000_000, 1);
    a.high_bytes = 12;
    let books = policy(node(30_000_000), &[("a", a)]);
    let first = start(&books, "a");
    let next = start(&books, "a");
    let mut issued = first.schedule(Download, Terminal, 300).await.unwrap();
    assert_eq!(issued.bytes(), 12);
    let receipt = issued.start().unwrap();
    drop(issued);
    drop(first);
    assert!(matches!(
        next.schedule(Upload, File, 1).await,
        Err(Error::Capacity)
    ));
    let proof = Proof {
        confirmed: 3,
        unknown: 4,
    };
    assert!(receipt.reconcile(proof).unwrap());
    assert!(!receipt.reconcile(proof).unwrap());
    assert!(
        receipt
            .reconcile(Proof {
                confirmed: 9,
                unknown: 0
            })
            .is_err()
    );
    let mut r = next.schedule(Upload, File, 6).await.unwrap();
    assert_eq!(r.bytes(), 5);
    r.start().unwrap();
    r.confirm_all().unwrap();
    assert_eq!(books.totals().unwrap().high_speed.confirmed, 8);
    assert_eq!(books.totals().unwrap().high_speed.unknown, 4);
    assert!(matches!(
        next.schedule(Download, Terminal, 1).await,
        Err(Error::Capacity)
    ));
}

#[tokio::test(start_paused = true)]
async fn small_interactive_input_gets_a_turn_without_starving_background_work() {
    let n = node(8000);
    let books = policy(n, &[("a", share(32, 1))]);
    let first = start(&books, "a");
    let second = start(&books, "a");
    copy(&first, Upload, File, 1).await;
    let mut bulk = Box::pin(first.schedule(Download, File, 4096));
    assert!(futures_util::poll!(&mut bulk).is_pending());
    let mut key = Box::pin(second.schedule(Upload, Terminal, 1));
    assert!(futures_util::poll!(&mut key).is_pending());
    advance(Duration::from_millis(250)).await;
    let mut input = key.await.unwrap();
    input.start().unwrap();
    input.confirm_all().unwrap();
    let mut more = Box::pin(second.schedule(Upload, Terminal, 1));
    assert!(futures_util::poll!(&mut more).is_pending());
    advance(Duration::from_millis(250)).await;
    let mut next = bulk.await.unwrap();
    next.start().unwrap();
    next.confirm_all().unwrap();
    assert_eq!(books.totals().unwrap().download.confirmed, 1);
}

#[tokio::test(start_paused = true)]
async fn isolated_scopes_and_bad_policy_fail_closed() {
    assert!(Rate::new(1_000_000, 31_251).is_err());
    assert!(Rate::quarter_second(31).is_err());
    let mut s = share(10_000_000, 3);
    let make = |items: Vec<(&str, Share)>| {
        LocalBooks::provisioned(
            Uuid::new_v4(),
            node(200_000_000),
            items
                .into_iter()
                .map(|(name, item)| (name.to_owned(), item)),
        )
    };
    assert!(make(vec![("a", s), ("b", s)]).is_err());
    assert!(make(vec![("a", s), ("a", share(10_000_000, 3))]).is_err());
    let books = make(vec![("a", s)]).unwrap();
    assert!(books.begin("b", Uuid::new_v4()).is_err());
    let task = start(&books, "a");
    for invalid in [0, 65537] {
        assert!(matches!(
            task.schedule(Download, File, invalid).await,
            Err(Error::Capacity)
        ));
    }
    s.priority = 0;
    assert!(make(vec![("a", s)]).is_err());
    s.priority = 1;
    s.overage = Some(Rate::quarter_second(11_000_000).unwrap());
    assert!(make(vec![("a", s)]).is_err());
}

// Model an active file transport which can poll for more bytes before a
// full scheduling interval passes. Even at high rates, consuming every
// fractional refill as a new write can cost one poll and receipt per byte.
#[tokio::test(start_paused = true)]
async fn bulk_repolls_are_batched_without_losing_throughput_or_credit() {
    let rate = 29_000_000;
    let a = share(rate, 2);
    let burst = a.rate.burst_bytes() as usize;
    let books = policy(node(200_000_000), &[("alice", a)]);
    let task = start(&books, "alice");
    let mut trace = copy(&task, Upload, File, burst).await;
    let mut left = 131_072;
    let mut writes = 0;
    let start = Instant::now();
    while left > 0 {
        advance(Duration::from_micros(20)).await;
        let mut permit = task
            .schedule(Download, File, left.min(16_384))
            .await
            .unwrap();
        let bytes = permit.bytes();
        assert!(bytes > 0 && bytes <= left && bytes <= 16384);
        permit.start().unwrap();
        trace.push(Sample {
            at: Instant::now(),
            n: bytes as u64,
            fast: permit.high_speed(),
        });
        permit.confirm_all().unwrap();
        left -= bytes;
        writes += 1;
    }
    eprintln!(
        "128 KiB after burst: {writes} bulk writes in {:?}",
        start.elapsed()
    );
    assert!(writes <= 64, "{writes} bulk writes for 128 KiB");
    assert!(start.elapsed() <= Duration::from_millis(55));
    envelope(&trace, a.rate);
    let counts = books.totals().unwrap();
    assert_eq!(counts.upload.confirmed, burst as u64);
    assert_eq!(counts.download.confirmed, 131_072);
    assert_eq!(counts.high_speed.confirmed, burst as u64 + 131_072);
}

#[tokio::test(start_paused = true)]
async fn waiting_for_a_file_batch_never_reserves_interactive_credit() {
    let a = share(800_000, 1);
    let books = policy(node(30_000_000), &[("owner", a)]);
    let bulk = start(&books, "owner");
    let interactive = start(&books, "owner");
    copy(&bulk, Upload, File, a.rate.burst_bytes() as usize).await;
    advance(Duration::from_micros(40)).await;
    let mut file = Box::pin(bulk.schedule(Download, File, 16_384));
    assert!(futures_util::poll!(&mut file).is_pending());
    let now = Instant::now();
    let mut key = interactive.schedule(Upload, Terminal, 4).await.unwrap();
    assert_eq!(key.bytes(), 4);
    assert_eq!(now.elapsed(), Duration::ZERO);
    key.start().unwrap();
    key.confirm_all().unwrap();
    let mut block = file.await.unwrap();
    assert!(block.bytes() >= 1000);
    assert!(now.elapsed() <= Duration::from_millis(11));
    block.start().unwrap();
    block.confirm_all().unwrap();
}

#[tokio::test(start_paused = true)]
async fn final_small_credits_are_never_held_for_an_unreachable_batch() {
    let mut n = node(30_000_000);
    let mut a = share(1_000_000, 3);
    let burst = a.rate.burst_bytes();
    n.forwarding_bytes = burst + 3;
    a.high_bytes = burst + 3;
    let books = policy(n, &[("owner", a)]);
    let task = start(&books, "owner");
    copy(&task, Download, File, burst as usize).await;
    advance(Duration::from_micros(24)).await;
    let now = Instant::now();
    let mut last = task.schedule(Upload, File, 16_384).await.unwrap();
    assert_eq!(last.bytes(), 3);
    assert_eq!(now.elapsed(), Duration::ZERO);
    last.start().unwrap();
    last.confirm_all().unwrap();
    assert_eq!(books.remaining().unwrap(), Some(0));
    assert!(matches!(
        task.schedule(Download, File, 1).await,
        Err(Error::Capacity)
    ));
}

#[tokio::test(start_paused = true)]
async fn saturated_tokyo_bulk_budget_keeps_interactive_capacity_available() {
    let n = node(30_000_000);
    let books = policy(
        n,
        &[
            ("heavy", share(30_000_000, 1)),
            ("shell", share(10_000_000, 3)),
        ],
    );
    let heavy = start(&books, "heavy");
    let second = start(&books, "heavy");
    let interactive = start(&books, "shell");
    let now = Instant::now();
    let budget = Rate::quarter_second(21_000_000).unwrap();
    let samples = copy(&heavy, Download, File, budget.burst_bytes() as usize).await;
    envelope(&samples, budget);
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert!(books.admits());
    let mut network = Box::pin(second.schedule(Upload, Traffic::PrivateNetwork, 4096));
    assert!(futures_util::poll!(&mut network).is_pending());
    copy(&interactive, Upload, Terminal, 1).await;
    copy(&interactive, Download, Terminal, 1024).await;
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert!(futures_util::poll!(&mut network).is_pending());
    let granted = network.await.unwrap();
    assert!(now.elapsed() > Duration::ZERO && now.elapsed() <= Duration::from_millis(11));
    assert!(granted.bytes() > 0);
}

#[tokio::test(start_paused = true)]
async fn files_and_networks_share_one_aggregate_rate_in_both_directions() {
    for (physical, cap) in [(30_000_000, 21_000_000), (200_000_000, 140_000_000)] {
        let owner = share(30_000_000, 1);
        let all = (0..8)
            .map(|i| (i.to_string(), share(30_000_000, i % 3 + 1)))
            .collect::<Vec<_>>();
        let books = LocalBooks::provisioned(
            Uuid::new_v4(),
            node(physical),
            all.into_iter().chain([("several".to_owned(), owner)]),
        )
        .unwrap();
        let mut jobs = tokio::task::JoinSet::new();
        for i in 0..12 {
            let multi = i >= 8;
            let name = if multi {
                "several".to_owned()
            } else {
                i.to_string()
            };
            let task = start(&books, &name);
            let direction = if i % 2 == 0 { Download } else { Upload };
            let kind = if i % 3 == 0 {
                Traffic::PrivateNetwork
            } else {
                File
            };
            jobs.spawn(async move { (multi, copy(&task, direction, kind, 512 * 1024).await) });
        }
        let mut trace = Vec::new();
        let mut one = Vec::new();
        while let Some(result) = jobs.join_next().await {
            let (multi, samples) = result.unwrap();
            if multi {
                one.extend_from_slice(&samples)
            }
            trace.extend(samples)
        }
        trace.sort_by_key(|s| s.at);
        one.sort_by_key(|s| s.at);
        envelope(&trace, Rate::quarter_second(cap).unwrap());
        envelope(&one, owner.rate);
        let totals = books.totals().unwrap();
        assert_eq!(totals.download.confirmed, 3 * 1024 * 1024);
        assert_eq!(totals.upload.confirmed, 3 * 1024 * 1024);
    }
}

#[tokio::test(start_paused = true)]
async fn many_small_terminal_writes_cannot_take_the_entire_interactive_reserve() {
    let books = policy(
        node(30_000_000),
        &[
            ("busy", share(30_000_000, 1)),
            ("other", share(10_000_000, 3)),
        ],
    );
    let task = start(&books, "busy");
    let now = Instant::now();
    copy(&task, Download, File, 21_000_000 / 32).await;
    for i in 0..16 {
        let other = start(&books, "busy");
        copy(
            &other,
            if i % 2 == 0 { Upload } else { Download },
            Terminal,
            1024,
        )
        .await;
    }
    let mut overflow = Box::pin(task.schedule(Upload, Terminal, 1));
    assert!(futures_util::poll!(&mut overflow).is_pending());
    copy(&start(&books, "other"), Download, Terminal, 1024).await;
    assert_eq!(now.elapsed(), Duration::ZERO);
    let grant = overflow.await.unwrap();
    assert_eq!(grant.bytes(), 1);
    assert!(now.elapsed() > Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn missing_reservations_fail_at_setup_even_with_a_valid_total_rate() {
    let mut physical = node(30_000_000);
    physical.rate = Rate::new(30_000_000, 3).unwrap();
    assert!(matches!(
        LocalBooks::provisioned(
            Uuid::new_v4(),
            physical,
            [("owner".to_owned(), share(30_000_000, 1))]
        ),
        Err(Error::Capacity)
    ));
}
