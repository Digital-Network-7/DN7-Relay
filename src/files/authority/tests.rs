use super::*;
use crate::control::test_peer;
use futures_util::SinkExt;
use std::future::pending;
use tokio::{io::DuplexStream, time::advance};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message as Frame};
use wire::Renewed;

mod publication;

type Peer = WebSocketStream<DuplexStream>;
fn grant() -> Grant {
    let Body::Granted(g) = wire::decode_control(
        Direction::Down,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/transfer/v1/fixtures/valid/down.granted.json"
        )),
    )
    .unwrap()
    .body
    else {
        panic!("grant expected")
    };
    g
}
fn request() -> Redeem {
    let Body::Redeem(r) = wire::decode_control(
        Direction::Up,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/transfer/v1/fixtures/valid/up.redeem.json"
        )),
    )
    .unwrap()
    .body
    else {
        panic!("redeem expected")
    };
    r
}
async fn recv(peer: &mut Peer) -> Message {
    loop {
        match peer.next().await.unwrap().unwrap() {
            Frame::Text(bytes) => {
                return wire::decode_control(Direction::Up, bytes.as_bytes()).unwrap();
            }
            Frame::Ping(_) => peer.flush().await.unwrap(),
            _ => panic!("unexpected control frame"),
        }
    }
}
async fn send(peer: &mut Peer, request_id: Option<RequestId>, body: Body) {
    let data = wire::encode_control(Direction::Down, &Message { request_id, body }).unwrap();
    peer.send(Frame::Text(String::from_utf8(data).unwrap().into()))
        .await
        .unwrap()
}
async fn active(ttl: u32) -> (Authority, Progress, Peer) {
    let (link, mut peer) = test_peer::<Files>().await;
    let reply = async {
        let msg = recv(&mut peer).await;
        assert!(matches!(msg.body, Body::Redeem(_)));
        let mut g = grant();
        g.lease_ttl_ms = ttl.try_into().unwrap();
        send(&mut peer, msg.request_id, Body::Granted(g)).await;
    };
    let (result, ()) = tokio::join!(Authority::redeem(&link, request()), reply);
    let (guard, progress) = result.unwrap();
    (guard, progress, peer)
}

#[tokio::test(start_paused = true)]
async fn wrong_grant_denies_open_even_with_right_request_id() {
    let (link, mut peer) = test_peer::<Files>().await;
    let reply = async {
        let msg = recv(&mut peer).await;
        let mut g = grant();
        g.transfer_id = Uuid::new_v4().to_string().parse().unwrap();
        send(&mut peer, msg.request_id, Body::Granted(g)).await;
    };
    let (result, ()) = tokio::join!(Authority::redeem(&link, request()), reply);
    assert!(matches!(result, Err(Fault::Unavailable)));
}

#[tokio::test(start_paused = true)]
async fn lost_or_changed_record_never_generates_conflicting_sequence() {
    for lost in [true, false] {
        let (_guard, mut log, mut peer) = active(60000).await;
        let reply = async {
            let msg = recv(&mut peer).await;
            let Body::Report(mut status) = msg.body else {
                panic!("expected report")
            };
            assert_eq!(status.sequence.get(), 1);
            if lost {
                advance(Duration::from_secs(5)).await;
            } else {
                status.phase = Phase::Failed;
                send(&mut peer, msg.request_id, Body::Recorded(status)).await;
            }
        };
        let (result, ()) = tokio::join!(log.record(Phase::Streaming), reply);
        assert_eq!(result, Err(Fault::Unavailable));
        assert_eq!(log.status().phase, Phase::Pending);
        log.stop().await;
        assert_eq!(log.status().phase, Phase::Pending);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), recv(&mut peer))
                .await
                .is_err()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn revoke_during_a_blocked_operation_drops_only_the_matching_lease() {
    let (guard, log, mut peer) = active(60000).await;
    let drain = Drain::default();
    let lease = Lease {
        transfer_id: log.grant.transfer_id,
        lease_id: log.grant.lease_id,
    };
    let other = Lease {
        lease_id: Uuid::new_v4().to_string().parse().unwrap(),
        ..lease
    };
    let latency = guard.control.revocations.clone();
    send(&mut peer, None, Body::Revoked(other)).await;
    let task = guard.guard(&drain, pending::<Outcome<()>>());
    tokio::pin!(task);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), &mut task)
            .await
            .is_err()
    );
    let mut before = String::new();
    latency.render(&mut before);
    assert!(before.contains("_count 0\n"));
    send(&mut peer, None, Body::Revoked(lease)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(10), task)
            .await
            .unwrap(),
        Err(Fault::Denied)
    );
    let mut after = String::new();
    latency.render(&mut after);
    assert!(after.contains("_count 1\n"));
}

#[tokio::test(start_paused = true)]
async fn renewal_can_never_outlive_old_expiry_without_a_timely_ack() {
    for accept in [false, true] {
        let (guard, _progress, mut peer) = active(3000).await;
        let drain = Drain::default();
        let work = async {
            tokio::time::sleep(Duration::from_millis(3500)).await;
            Ok(())
        };
        let reply = async {
            let msg = recv(&mut peer).await;
            let Body::Renew(r) = msg.body else {
                panic!("renew required")
            };
            assert_eq!(r.renewal_sequence.get(), 1);
            if accept {
                send(
                    &mut peer,
                    msg.request_id,
                    Body::Renewed(Renewed {
                        transfer_id: r.transfer_id,
                        lease_id: r.lease_id,
                        renewal_sequence: r.renewal_sequence,
                        lease_ttl_ms: 15000.try_into().unwrap(),
                    }),
                )
                .await;
            }
        };
        let (result, ()) = tokio::join!(guard.guard(&drain, work), reply);
        assert_eq!(result, if accept { Ok(()) } else { Err(Fault::Denied) });
    }
}

#[tokio::test(start_paused = true)]
async fn a_capped_file_renewal_stops_at_the_cutoff_without_another_early_request() {
    for ttl_ms in [2000_u32, 600] {
        let (guard, _progress, mut peer) = active(3000).await;
        let drain = Drain::default();
        let task = guard.guard(&drain, pending::<Outcome<()>>());
        tokio::pin!(task);
        let msg = tokio::select! {
            _=&mut task=>panic!("first renewal missing"),
            msg=recv(&mut peer)=>msg,
        };
        let Body::Renew(r) = msg.body else {
            panic!("renew required")
        };
        let at = Instant::now();
        send(
            &mut peer,
            msg.request_id,
            Body::Renewed(Renewed {
                transfer_id: r.transfer_id,
                lease_id: r.lease_id,
                renewal_sequence: r.renewal_sequence,
                lease_ttl_ms: ttl_ms.try_into().unwrap(),
            }),
        )
        .await;
        tokio::select! {
            result=&mut task=>assert_eq!(result, Err(Fault::Denied)),
            _=recv(&mut peer)=>panic!("repeated renewal against a fixed cutoff"),
        }
        assert_eq!(at.elapsed(), Duration::from_millis(ttl_ms.into()));
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_and_control_failure_preempt_pending_file_work() {
    for closed in [false, true] {
        let (guard, _log, mut peer) = active(60000).await;
        let drain = Drain::default();
        let op = guard.guard(&drain, pending::<Outcome<()>>());
        tokio::pin!(op);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut op)
                .await
                .is_err()
        );
        if closed {
            peer.close(None).await.unwrap()
        } else {
            drain.request(Duration::from_secs(1));
        }
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), op)
                .await
                .unwrap(),
            Err(Fault::Unavailable)
        );
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Receipt {
    Exact,
    Changed,
    Missing,
    Revoked,
    IntentOnly,
}

async fn simultaneous_denial(receipt: Receipt) -> (Status, String) {
    use crate::files::{http::Exchange, service::finish_transfer};
    use tokio::io::AsyncReadExt;

    let (guard, mut log, mut peer) = active(3000).await;
    let drain = Drain::default();
    let result = {
        let upload = async {
            log.record(Phase::Streaming).await?;
            log.confirmed = log.grant.max_bytes.get();
            log.record(Phase::Committing).await?;
            assert!(receipt != Receipt::IntentOnly, "publication after denial");
            log.record(Phase::Succeeded).await?;
            Ok(())
        };
        let task = guard.guard(&drain, upload);
        tokio::pin!(task);
        for phase in [Phase::Streaming, Phase::Committing] {
            if receipt == Receipt::IntentOnly && phase == Phase::Committing {
                break;
            }
            let msg = tokio::select! {
                _=&mut task=>panic!("upload ended before commit"),
                msg=recv(&mut peer)=>msg,
            };
            let Body::Report(r) = msg.body else {
                panic!("progress expected")
            };
            assert_eq!(r.phase, phase);
            send(&mut peer, msg.request_id, Body::Recorded(r)).await;
        }
        let final_rpc = tokio::select! {
            _=&mut task=>panic!("missing success report"),
            msg=recv(&mut peer)=>msg,
        };
        let Body::Report(mut report) = final_rpc.body else {
            panic!("report expected")
        };
        let expected = if receipt == Receipt::IntentOnly {
            Phase::Committing
        } else {
            Phase::Succeeded
        };
        assert_eq!(report.phase, expected);
        let renewal = tokio::select! {
            _=&mut task=>panic!("premature completion"),
            msg=recv(&mut peer)=>msg,
        };
        assert!(matches!(renewal.body, Body::Renew(_)));
        // Once Server commits the upload it removes the live task. Queue
        // both replies on the original link before polling the owner again.
        if receipt == Receipt::Changed {
            report.cleanup_pending = !report.cleanup_pending;
        }
        if receipt != Receipt::Missing {
            send(&mut peer, final_rpc.request_id, Body::Recorded(report)).await;
        }
        if receipt == Receipt::Revoked {
            send(
                &mut peer,
                None,
                Body::Revoked(Lease {
                    transfer_id: report.transfer_id,
                    lease_id: report.lease_id,
                }),
            )
            .await;
        }
        send(
            &mut peer,
            renewal.request_id,
            Body::Denied(wire::Denied {
                transfer_id: report.transfer_id,
            }),
        )
        .await;
        tokio::task::yield_now().await;
        task.await
    };
    let (mut client, io) = tokio::io::duplex(8192);
    let mut web = Exchange::new(io, "https://localhost".into());
    let outcome = finish_transfer(&mut web, &mut log, result).await;
    web.finish(outcome).await;
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), recv(&mut peer))
            .await
            .is_err()
    );
    (log.status(), response)
}

#[tokio::test(start_paused = true)]
async fn a_committed_upload_survives_a_simultaneous_renewal_denial() {
    let (status, response) = simultaneous_denial(Receipt::Exact).await;
    assert_eq!(status.phase, Phase::Succeeded);
    assert_eq!(status.sequence.get(), 3);
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(body.as_bytes(), wire::encode(&status).unwrap());
}

#[tokio::test(start_paused = true)]
async fn renewal_denial_cannot_promote_missing_changed_or_revoked_upload_evidence() {
    for receipt in [Receipt::Changed, Receipt::Missing, Receipt::Revoked] {
        let (status, response) = simultaneous_denial(receipt).await;
        assert_eq!(status.phase, Phase::Committing);
        let code = if receipt == Receipt::Revoked {
            403
        } else {
            503
        };
        assert!(response.starts_with(&format!("HTTP/1.1 {code} ")));
    }
    let (status, response) = simultaneous_denial(Receipt::IntentOnly).await;
    assert_eq!(status.phase, Phase::Streaming);
    assert!(response.starts_with("HTTP/1.1 403 "));
}

#[tokio::test(start_paused = true)]
async fn broken_generation_cannot_confirm_another_commit() {
    let (guard, mut progress, mut peer) = active(60000).await;
    let drain = Drain::default();
    let work = async {
        progress.record(Phase::Streaming).await?;
        progress.confirmed = progress.grant.max_bytes.get();
        progress.record(Phase::Committing).await?;
        panic!("a late reply must not authorize publication")
    };
    let server = async {
        let initial = recv(&mut peer).await;
        let Body::Report(status) = initial.body else {
            panic!("report expected")
        };
        send(&mut peer, initial.request_id, Body::Recorded(status)).await;
        let next = recv(&mut peer).await;
        let Body::Report(status) = next.body else {
            panic!("commit expected")
        };
        assert_eq!(status.phase, Phase::Committing);
        assert_eq!(status.sequence.get(), 2);
        send(&mut peer, initial.request_id, Body::Recorded(status)).await;
        peer.close(None).await.unwrap();
    };
    let (result, ()): (Outcome<()>, ()) = tokio::join!(guard.guard(&drain, work), server);
    assert_eq!(result, Err(Fault::Unavailable));
    assert_eq!(progress.status().phase, Phase::Streaming);
}

#[tokio::test(start_paused = true)]
async fn denied_or_lost_checkpoint_fences_cleanup_even_if_link_stays_live() {
    for denied in [true, false] {
        let (_guard, mut log, mut peer) = active(60000).await;
        log.grant.max_bytes = ByteCount::new(524288);
        log.machine = Machine::new(log.grant.clone()).unwrap();
        let server = async {
            let first = recv(&mut peer).await;
            let Body::Report(initial) = first.body else {
                panic!()
            };
            send(&mut peer, first.request_id, Body::Recorded(initial)).await;
            let next = recv(&mut peer).await;
            let Body::Report(progress) = next.body else {
                panic!()
            };
            assert_eq!(progress.confirmed_bytes.get(), 262144);
            if denied {
                send(
                    &mut peer,
                    next.request_id,
                    Body::Denied(wire::Denied {
                        transfer_id: progress.transfer_id,
                    }),
                )
                .await;
            } else {
                advance(Duration::from_millis(5100)).await;
            }
        };
        let file = async {
            log.record(Phase::Streaming).await.unwrap();
            log.confirmed = 262144;
            log.cleanup = true;
            assert_eq!(
                log.checkpoint().await,
                Err(if denied {
                    Fault::Denied
                } else {
                    Fault::Unavailable
                })
            );
            assert!(log.link.alive());
            let mut polled = false;
            log.cleanup_if_authorized(async {
                polled = true;
                Ok::<(), ()>(())
            })
            .await;
            assert!(!polled && log.cleanup);
            log.stop().await;
        };
        tokio::join!(file, server);
    }
}
