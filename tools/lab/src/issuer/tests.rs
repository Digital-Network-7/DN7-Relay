use super::*;
use dn7_protocol::{
    types::RequestId,
    v1::{
        control::{self, Redeem, RelayMessage as Up, Renew, ServerMessage as Down},
        lease::{LeaseError, RelayLease},
        session::SessionState::*,
    },
};

const URL: &str = "wss://127.0.0.1:7443/ws/v1/terminal";
const TTL: Duration = Duration::from_secs(60);

fn new() -> (Issuer, u64, Instant) {
    let mut issuer = Issuer::new(URL.to_owned(), TTL);
    let epoch = issuer.bind(Uuid::new_v4());
    (issuer, epoch, Instant::now())
}

fn request() -> CreateSession {
    http::decode_request(PROFILE).unwrap()
}

fn message<T>(payload: T) -> Correlated<T> {
    Correlated {
        request_id: RequestId::try_from(Uuid::new_v4()).unwrap(),
        payload,
    }
}

fn redeem(issued: &http::Issued) -> Correlated<Redeem> {
    message(Redeem {
        session_id: issued.session_id,
        ticket: issued.ticket.expose_secret().parse().unwrap(),
    })
}

fn accept(issuer: &mut Issuer, epoch: u64, issued: &http::Issued, now: Instant) -> Accepted {
    let msg = redeem(issued);
    let expected = msg.request_id;
    let response = issuer.handle(epoch, Up::Redeem(msg), now);
    let wire = control::encode_server(&response).unwrap();
    let Down::Accepted(reply) = control::decode_server(&wire).unwrap() else {
        panic!("missing grant");
    };
    assert_eq!(reply.request_id, expected);
    assert_eq!(reply.payload.session_id, issued.session_id);
    reply.payload
}

fn report(grant: &Accepted, state: SessionState, seq: u64) -> Correlated<Progress> {
    message(Progress {
        session_id: grant.session_id,
        session_lease_id: grant.session_lease_id,
        seq: SequenceNumber::new(seq),
        state,
    })
}

fn renew(grant: &Accepted, seq: u64) -> Correlated<Renew> {
    message(Renew {
        session_id: grant.session_id,
        session_lease_id: grant.session_lease_id,
        renew_seq: SequenceNumber::new(seq),
    })
}

fn active(issuer: &mut Issuer, epoch: u64, now: Instant) -> Accepted {
    let issued = issuer.issue("a", request(), now).unwrap();
    let grant = accept(issuer, epoch, &issued, now);
    for msg in [report(&grant, Connecting, 1), report(&grant, Ready, 2)] {
        assert_eq!(
            issuer.handle(epoch, Up::Progress(msg), now),
            Down::Progressed(msg)
        );
    }
    grant
}

fn denied(issuer: &mut Issuer, epoch: u64, msg: Up, now: Instant) {
    let (id, redeem) = match &msg {
        Up::Redeem(m) => (m.request_id, true),
        Up::Progress(m) => (m.request_id, false),
        Up::Renew(m) => (m.request_id, false),
    };
    let Down::Error(failure) = issuer.handle(epoch, msg, now) else {
        panic!("request should have failed");
    };
    assert_eq!(failure.request_id, Some(id));
    if redeem {
        assert_eq!(failure.payload.code(), ErrorCode::AuthInvalidGrant);
    }
    assert!(!failure.payload.fatal());
    assert!(!failure.payload.retryable());
}

#[test]
fn restrict_issuance_to_an_online_assignment_and_fixed_profile() {
    let (mut issuer, epoch, now) = new();
    for key in ["", "key with spaces", &"a".repeat(129)] {
        assert_eq!(
            issuer.issue(key, request(), now).unwrap_err(),
            IssueError::InvalidKey
        );
    }
    for (index, mut req) in [request(), request()].into_iter().enumerate() {
        if index == 0 {
            req.device_id = Uuid::new_v4().try_into().unwrap();
        } else {
            req.identity_id = Uuid::new_v4().try_into().unwrap();
        }
        assert_eq!(issuer.issue("a", req, now).unwrap_err(), IssueError::Denied);
    }
    assert!(issuer.records.is_empty());
    issuer.disconnect(epoch);
    assert_eq!(issuer.current_epoch(), None);
    assert_eq!(
        issuer.issue("a", request(), now).unwrap_err(),
        IssueError::Unavailable
    );

    for (url, ttl) in [
        (URL, Duration::ZERO),
        (URL, Duration::MAX),
        ("ws://localhost", TTL),
    ] {
        let mut invalid = Issuer::new(url.to_owned(), ttl);
        invalid.bind(Uuid::new_v4());
        assert_eq!(
            invalid.issue("a", request(), now).unwrap_err(),
            IssueError::Unavailable
        );
        assert!(invalid.records.is_empty());
    }
}

#[test]
fn lost_http_and_grant_responses_never_create_a_second_session_or_lease() {
    let (mut issuer, epoch, now) = new();
    let mut custom = request();
    custom.terminal = TerminalSize::try_new(91, 27).unwrap();
    let retry = || http::decode_request(&http::encode_request(&custom).unwrap()).unwrap();
    let original = issuer.issue("a", retry(), now).unwrap();
    assert_eq!(
        issuer.issue("a", retry(), now).unwrap_err(),
        IssueError::Duplicate
    );
    assert_eq!(
        issuer.issue("a", request(), now).unwrap_err(),
        IssueError::Conflict
    );
    let (id, state, first) = issuer.status("a", &custom, now).unwrap();
    assert_eq!((id, state, first.get()), (original.session_id, Issued, 1));
    let later = now + Duration::from_secs(10);
    let replacement = issuer.replace_ticket("a", &custom, first, later).unwrap();
    assert_eq!(id, replacement.session_id);
    assert_eq!(
        issuer
            .replace_ticket("a", &custom, first, later)
            .unwrap_err(),
        IssueError::Unavailable
    );
    denied(&mut issuer, epoch, Up::Redeem(redeem(&original)), later);

    // The original ticket's timer cannot retire the replacement.
    let when = now + TICKET_TTL;
    let grant = accept(&mut issuer, epoch, &replacement, when);
    assert_eq!(grant.terminal, custom.terminal);
    assert_eq!(
        grant.target,
        Target::PublicSsh {
            host: "host.example.invalid".into(),
            port: NonZeroU16::new(22).unwrap(),
        }
    );
    assert_eq!(grant.budget_ref, "lab-budget");
    assert_eq!(
        grant.host_key_policy,
        HostKeyPolicy::Pinned {
            algorithm: "ssh-ed25519".into(),
            fingerprint: "SHA256:EXAMPLE_ONLY".into(),
        }
    );
    denied(&mut issuer, epoch, Up::Redeem(redeem(&replacement)), when);
    let second = SequenceNumber::new(2);
    assert_eq!(
        issuer.status("a", &custom, when).unwrap(),
        (id, Attaching, second)
    );
    assert_eq!(
        issuer
            .replace_ticket("a", &custom, second, when)
            .unwrap_err(),
        IssueError::Unavailable
    );
    assert_eq!(issuer.records.len(), 1);
}

#[test]
fn pending_tickets_follow_only_the_original_instance_and_live_leases_never_migrate() {
    let (mut issuer, first, now) = new();
    let instance = issuer.instance.unwrap();
    let first_ticket = issuer.issue("a", request(), now).unwrap();
    issuer.disconnect(first);
    let second = issuer.bind(instance);
    issuer.disconnect(first);
    assert_eq!(issuer.current_epoch(), Some(second));
    // Even a stale event carrying a later time cannot sweep the current channel.
    denied(
        &mut issuer,
        first,
        Up::Redeem(redeem(&first_ticket)),
        now + TTL,
    );
    let grant = accept(&mut issuer, second, &first_ticket, now);
    let third = issuer.bind(instance);
    for epoch in [second, third] {
        denied(&mut issuer, epoch, Up::Renew(renew(&grant, 1)), now);
        denied(
            &mut issuer,
            epoch,
            Up::Progress(report(&grant, Connecting, 1)),
            now,
        );
    }
    let old = issuer.issue("b", request(), now).unwrap();
    let restarted = issuer.bind(Uuid::new_v4());
    denied(&mut issuer, restarted, Up::Redeem(redeem(&old)), now);
    let original = issuer.bind(instance);
    denied(&mut issuer, original, Up::Redeem(redeem(&old)), now);
}

#[test]
fn crossed_tickets_and_leases_neither_advance_nor_poison_other_sessions() {
    let (mut issuer, epoch, now) = new();
    let a = issuer.issue("a", request(), now).unwrap();
    let b = issuer.issue("b", request(), now).unwrap();
    let mut mixed = redeem(&a);
    mixed.payload.session_id = b.session_id;
    denied(&mut issuer, epoch, Up::Redeem(mixed), now);
    let one = accept(&mut issuer, epoch, &a, now);
    let two = accept(&mut issuer, epoch, &b, now);

    let mut progress = report(&one, Connecting, 1);
    progress.payload.session_lease_id = two.session_lease_id;
    denied(&mut issuer, epoch, Up::Progress(progress), now);
    let mut renewal = renew(&two, 1);
    renewal.payload.session_id = one.session_id;
    denied(&mut issuer, epoch, Up::Renew(renewal), now);
    for grant in [one, two] {
        denied(
            &mut issuer,
            epoch,
            Up::Progress(report(&grant, Ready, 2)),
            now,
        );
        let msg = report(&grant, Connecting, 1);
        assert_eq!(
            issuer.handle(epoch, Up::Progress(msg), now),
            Down::Progressed(msg)
        );
    }
}

#[test]
fn lost_progress_acknowledgments_do_not_reuse_sequence_or_reopen_cleanup() {
    for (ready_sent, ready_committed) in [(false, false), (true, false), (true, true)] {
        let (mut issuer, epoch, now) = new();
        let issued = issuer.issue("a", request(), now).unwrap();
        let grant = accept(&mut issuer, epoch, &issued, now);
        let first = report(&grant, Connecting, 1);
        assert_eq!(
            issuer.handle(epoch, Up::Progress(first), now),
            Down::Progressed(first)
        );
        let ready = report(&grant, Ready, 2);
        if ready_committed {
            assert_eq!(
                issuer.handle(epoch, Up::Progress(ready), now),
                Down::Progressed(ready)
            );
            denied(
                &mut issuer,
                epoch,
                Up::Progress(report(&grant, Failed, 2)),
                now,
            );
        }
        let failure = report(&grant, Failed, if ready_sent { 3 } else { 2 });
        for _ in 0..2 {
            assert_eq!(
                issuer.handle(epoch, Up::Progress(failure), now),
                Down::Progressed(failure)
            );
        }
        denied(&mut issuer, epoch, Up::Progress(first), now);
        denied(&mut issuer, epoch, Up::Progress(ready), now);
        assert_eq!(issuer.status("a", &request(), now).unwrap().1, Failed);
        assert!(
            !issuer
                .records
                .get_mut(&issued.session_id)
                .unwrap()
                .intent
                .take_cleanup()
        );
    }
}

#[test]
fn exact_deadlines_win_over_a_late_exchange_progress_or_cleanup() {
    let (mut issuer, epoch, now) = new();
    let ticket = issuer.issue("a", request(), now).unwrap();
    denied(
        &mut issuer,
        epoch,
        Up::Redeem(redeem(&ticket)),
        now + TICKET_TTL,
    );
    assert_eq!(
        issuer.records[&ticket.session_id]
            .intent
            .session()
            .timeout_reason(),
        Some(SessionTimeout::Ticket)
    );
    let (mut issuer, epoch, now) = new();
    let ticket = issuer.issue("a", request(), now).unwrap();
    let grant = accept(&mut issuer, epoch, &ticket, now);
    denied(
        &mut issuer,
        epoch,
        Up::Progress(report(&grant, Connecting, 1)),
        now + SETUP_LIMIT,
    );
    assert_eq!(
        issuer.records[&ticket.session_id]
            .intent
            .session()
            .timeout_reason(),
        Some(SessionTimeout::Establishment)
    );
    let (mut issuer, epoch, now) = new();
    let grant = active(&mut issuer, epoch, now);
    let closing = report(&grant, Closing, 3);
    assert_eq!(
        issuer.handle(epoch, Up::Progress(closing), now),
        Down::Progressed(closing)
    );
    issuer.sweep(now + CLEANUP_LIMIT);
    let session = issuer.records[&grant.session_id].intent.session();
    assert_eq!(session.timeout_reason(), Some(SessionTimeout::Cleanup));
    assert_eq!(session.state(), Closed);
}

#[test]
fn duplicate_renewal_returns_only_the_remainder_and_cannot_extend_the_deadline() {
    let (mut issuer, epoch, now) = new();
    let grant = active(&mut issuer, epoch, now);
    denied(&mut issuer, epoch, Up::Renew(renew(&grant, 0)), now);
    let first = renew(&grant, 1);
    let renewed_at = now + Duration::from_secs(20);
    for (at, remaining) in [(renewed_at, 60_000), (now + TTL, 20_000)] {
        let Down::Renewed(reply) = issuer.handle(epoch, Up::Renew(first), at) else {
            panic!("missing renewal");
        };
        assert_eq!(reply.request_id, first.request_id);
        assert_eq!(reply.payload.renew_seq, first.payload.renew_seq);
        assert_eq!(reply.payload.session_id, grant.session_id);
        assert_eq!(reply.payload.session_lease_id, grant.session_lease_id);
        assert_eq!(reply.payload.lease_ttl_ms.get(), remaining);
    }
    let end = renewed_at + TTL;
    denied(
        &mut issuer,
        epoch,
        Up::Renew(first),
        end - Duration::from_nanos(1),
    );
    denied(&mut issuer, epoch, Up::Renew(renew(&grant, 2)), end);
    assert_eq!(
        issuer.records[&grant.session_id]
            .intent
            .session()
            .timeout_reason(),
        Some(SessionTimeout::Lease)
    );
}

#[test]
fn cancellation_wins_before_setup_and_revokes_only_the_matching_lease_after_ready() {
    let (mut issuer, epoch, now) = new();
    let ticket = issuer.issue("pending", request(), now).unwrap();
    assert_eq!(issuer.cancel(ticket.session_id), None);
    denied(&mut issuer, epoch, Up::Redeem(redeem(&ticket)), now);
    let ticket = issuer.issue("starting", request(), now).unwrap();
    let grant = accept(&mut issuer, epoch, &ticket, now);
    assert!(matches!(
        issuer.cancel(grant.session_id),
        Some(Down::Revoked(_))
    ));
    denied(
        &mut issuer,
        epoch,
        Up::Progress(report(&grant, Connecting, 1)),
        now,
    );
    assert!(
        issuer.records[&grant.session_id]
            .intent
            .session()
            .was_cancelled()
    );

    let grant = active(&mut issuer, epoch, now);
    let mut lease = RelayLease::new(
        grant.session_id,
        grant.session_lease_id,
        grant.lease_ttl_ms,
        Duration::ZERO,
        Duration::ZERO,
    )
    .unwrap();
    let Some(Down::Revoked(revocation)) = issuer.cancel(grant.session_id) else {
        panic!("missing revocation");
    };
    assert_eq!(issuer.cancel(grant.session_id), None);
    lease.revoke(&revocation).unwrap();
    assert_eq!(lease.check(Duration::ZERO), Err(LeaseError::Revoked));
    denied(&mut issuer, epoch, Up::Renew(renew(&grant, 1)), now);
    denied(
        &mut issuer,
        epoch,
        Up::Progress(report(&grant, Ready, 2)),
        now,
    );
    let closed = report(&grant, Closed, 4);
    assert_eq!(
        issuer.handle(epoch, Up::Progress(closed), now),
        Down::Progressed(closed)
    );
    assert_eq!(issuer.status("a", &request(), now).unwrap().1, Closed);
}

#[test]
fn bounded_history_does_not_evict_unexpired_operations_under_pressure() {
    let (mut issuer, epoch, now) = new();
    let first = issuer.issue("first", request(), now).unwrap();
    for n in 1..MAX_RECORDS {
        issuer.issue(&n.to_string(), request(), now).unwrap();
    }
    assert_eq!(
        issuer.issue("extra", request(), now).unwrap_err(),
        IssueError::Unavailable
    );
    accept(&mut issuer, epoch, &first, now);
    assert_eq!(
        issuer
            .issue("first", request(), now + TICKET_TTL)
            .unwrap_err(),
        IssueError::Duplicate
    );
    issuer.sweep(now + TICKET_TTL + HISTORY_TTL);
    assert!(issuer.records.is_empty());
    issuer
        .issue("extra", request(), now + TICKET_TTL + HISTORY_TTL)
        .unwrap();
}
