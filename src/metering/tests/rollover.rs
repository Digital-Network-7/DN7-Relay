//! Test the last in-flight write, the original rate reservation and the
//! next grant independently. The control path is the real Metering V1 codec.
use super::*;
use dn7_protocol::types::SequenceNumber;

fn queue(lab: &Lab) -> OpenTask {
    let books = lab.books.clone();
    let reference = lab.grant.budget_ref.clone();
    tokio::spawn(async move {
        books
            .authorize(&reference, Uuid::new_v4(), Kind::Upload)
            .await
    })
}

async fn rollover(queue_before_ack: bool, ack_delay: u64) {
    let mut lab = Lab::start().await;
    let boundary: UtcTimestamp = "2027-01-01T00:00:00.000Z".parse().unwrap();
    SHIFT.set(boundary.unix_millis() - now().unwrap().unix_millis() - 1000);
    extend(&mut lab.grant, 1000);
    assert_eq!(lab.grant.expires_at, boundary);
    let old_scope = lab.grant.scope;
    let t = lab.open(Kind::Upload).await;
    let old_lease = t.lease().unwrap();
    let mut write = t.schedule(Side::Upload, Traffic::File, 6).await.unwrap();
    let receipt = write.start().unwrap();
    advance(Duration::from_secs(1)).await;
    assert!(old_lease.check().is_err());
    assert!(old_lease.until().is_none());
    drop(write);
    drop(t);
    let q = next(&mut lab.io).await;
    let Body::Report(report) = q.body else {
        panic!("expected final evidence")
    };
    assert!(report.final_report);
    assert_eq!(report.unknown_high.get(), 6);
    assert_eq!(report.task.scope, old_scope);
    let queued = queue_before_ack.then(|| queue(&lab));
    yield_now().await;
    if ack_delay > 0 {
        assert!(
            timeout(Duration::from_millis(ack_delay), read_request(&mut lab.io))
                .await
                .is_err()
        );
    }
    send(&mut lab.io, q.request_id, Body::Recorded(report)).await;
    for _ in 0..3 {
        yield_now().await;
    }
    let pending = queued.unwrap_or_else(|| queue(&lab));
    if ack_delay < 249 {
        assert!(
            timeout(
                Duration::from_millis(249 - ack_delay),
                read_request(&mut lab.io)
            )
            .await
            .is_err()
        );
    }
    let acquire = timeout(Duration::from_millis(50), read_request(&mut lab.io))
        .await
        .expect("the old reservation has already cooled");
    assert!(matches!(acquire.body, Body::Acquire(_)));
    lab.grant.scope.allocation_id = fresh().into();
    lab.grant.scope.period = SequenceNumber::new((boundary.unix_millis() / 1000) as u64);
    extend(&mut lab.grant, 60_000);
    lab.issue(acquire).await;
    let new = pending.await.unwrap().unwrap();
    send(&mut lab.io, None, Body::Stop(old_scope)).await;
    yield_now().await;
    assert!(old_lease.check().is_err());
    assert_eq!(
        receipt.reconcile(usage::Proof {
            confirmed: 6,
            unknown: 0
        }),
        Err(usage::Error::State)
    );
    super::write(&new, Side::Upload, 3, true).await;
    drop(new);
    let finalised = lab.report().await;
    assert_eq!(finalised.task.scope, lab.grant.scope);
    assert_eq!(finalised.high.get(), 3);
    let returned = lab.returned().await;
    assert_eq!(returned.scope, lab.grant.scope);
    assert_eq!(returned.unused_high.get(), 4);
    let totals = lab.books.totals().unwrap();
    assert_eq!((totals.upload.confirmed, totals.upload.unknown), (3, 6));
    assert_eq!(
        (totals.high_speed.confirmed, totals.high_speed.unknown),
        (3, 6)
    );
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn an_unresolved_write_does_not_add_a_new_minute_at_the_month_boundary() {
    rollover(false, 0).await
}

#[tokio::test(start_paused = true)]
async fn a_new_request_during_the_last_receipt_waits_for_retirement_and_cooldown() {
    rollover(true, 100).await
}

#[tokio::test(start_paused = true)]
async fn a_delayed_receipt_does_not_restart_an_elapsed_cooldown() {
    rollover(true, 500).await
}

async fn frozen_renewal(late: bool) {
    let mut lab = Lab::start().await;
    extend(&mut lab.grant, 6000);
    let old = lab.open(Kind::Upload).await;
    let mut write = old.schedule(Side::Upload, Traffic::File, 4).await.unwrap();
    write.start().unwrap();
    let renew = next(&mut lab.io).await;
    assert_eq!(renew.body, Body::Renew(lab.grant.scope));
    if late {
        // A longer renewal already issued by Server can cross a stop.
        extend(&mut lab.grant, 5000);
        send(&mut lab.io, None, Body::Stop(lab.grant.scope)).await;
        timeout(Duration::from_millis(100), old.lease().unwrap().expired())
            .await
            .unwrap();
        advance(Duration::from_millis(200)).await;
    } else {
        extend(&mut lab.grant, 1000);
    }
    send(
        &mut lab.io,
        renew.request_id,
        Body::Renewed(lab.grant.clone()),
    )
    .await;
    yield_now().await;
    if !late {
        advance(Duration::from_secs(1)).await;
    }
    assert!(old.lease().unwrap().check().is_err());
    drop(write);
    drop(old);
    assert_eq!(lab.report().await.unknown_up.get(), 4);
    for _ in 0..3 {
        yield_now().await;
    }
    let pending = queue(&lab);
    let remaining_ms = if late { 5250 } else { 2250 };
    assert!(
        timeout(
            Duration::from_millis(remaining_ms - 1),
            read_request(&mut lab.io)
        )
        .await
        .is_err()
    );
    let acquire = timeout(Duration::from_millis(50), read_request(&mut lab.io))
        .await
        .expect("the longer original cooldown should be over");
    assert!(matches!(acquire.body, Body::Acquire(_)));
    send(
        &mut lab.io,
        acquire.request_id,
        Body::Denied(wire::Denied {
            control: lab.grant.scope.control(),
            code: wire::Denial::Exhausted,
        }),
    )
    .await;
    assert!(pending.await.unwrap().is_err());
    assert_eq!(lab.books.totals().unwrap().upload.unknown, 4);
    lab.end().await
}

#[tokio::test(start_paused = true)]
async fn a_shorter_renewal_cannot_release_the_original_rate_reservation() {
    frozen_renewal(false).await
}

#[tokio::test(start_paused = true)]
async fn a_late_renewal_can_extend_the_rate_hold_but_never_restore_writes() {
    frozen_renewal(true).await
}

#[tokio::test(start_paused = true)]
async fn a_waiting_request_still_times_out_and_cannot_outlive_its_caller() {
    let mut lab = Lab::start().await;
    extend(&mut lab.grant, 1000);
    let old = lab.open(Kind::Upload).await;
    let mut write = old.schedule(Side::Upload, Traffic::File, 4).await.unwrap();
    write.start().unwrap();
    advance(Duration::from_secs(1)).await;
    assert!(old.lease().unwrap().check().is_err());
    let start = Instant::now();
    assert!(
        timeout(Duration::from_secs(11), queue(&lab))
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(start.elapsed() >= RPC_TIMEOUT * 2);
    drop(write);
    drop(old);
    assert_eq!(lab.report().await.unknown_up.get(), 4);
    assert!(
        timeout(Duration::from_secs(1), read_request(&mut lab.io))
            .await
            .is_err()
    );
    lab.end().await;
}

#[tokio::test(start_paused = true)]
async fn refused_evidence_still_blocks_the_account_after_expiry_and_cooldown() {
    let mut lab = Lab::start().await;
    extend(&mut lab.grant, 1000);
    let old = lab.open(Kind::Upload).await;
    let mut write = old.schedule(Side::Upload, Traffic::File, 4).await.unwrap();
    write.start().unwrap();
    advance(Duration::from_secs(1)).await;
    drop(write);
    drop(old);
    let q = next(&mut lab.io).await;
    assert!(matches!(q.body, Body::Report(_)));
    let pending = queue(&lab);
    send(
        &mut lab.io,
        q.request_id,
        Body::Denied(wire::Denied {
            control: lab.grant.scope.control(),
            code: wire::Denial::Conflict,
        }),
    )
    .await;
    assert!(pending.await.unwrap().is_err());
    advance(Duration::from_secs(1)).await;
    assert!(queue(&lab).await.unwrap().is_err());
    assert_eq!(lab.books.totals().unwrap().upload.unknown, 4);
    assert!(
        timeout(Duration::from_secs(1), read_request(&mut lab.io))
            .await
            .is_err()
    );
    lab.end().await;
}
