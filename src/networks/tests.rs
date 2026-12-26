use super::*;
use dn7_policy::networks::Region;
use dn7_protocol::network::v1::Action;
use tokio::io::{DuplexStream, duplex};
use tokio_tungstenite::tungstenite::protocol::Role as HttpRole;
use uuid::Uuid;

fn peer() -> Carrier {
    Carrier {
        relay_id: Uuid::new_v4().try_into().unwrap(),
        instance_id: Uuid::new_v4().to_string().parse().unwrap(),
        region: Region::Mainland,
    }
}

fn state(carrier: Carrier, change: Option<Change>) -> Notice {
    Notice {
        request_id: Uuid::new_v4().try_into().unwrap(),
        carrier,
        change,
    }
}
fn change(revision: u64, action: Action) -> Change {
    Change {
        network_id: Uuid::new_v4().to_string().parse().unwrap(),
        revision,
        action,
    }
}

#[test]
fn distinct_networks_keep_independent_monotone_withdrawal_markers() {
    let carrier = peer();
    let mut mirror = Mirror::default();
    let first = change(5, Action::Freeze);
    let second = change(2, Action::Recheck);
    let withdrawn = Change {
        revision: 6,
        action: Action::Withdraw,
        ..first
    };
    for ch in [
        Some(first),
        Some(second),
        Some(first),
        None,
        Some(withdrawn),
        Some(withdrawn),
    ] {
        mirror.apply(carrier, state(carrier, ch)).unwrap();
    }
    for ch in [
        first,
        Change {
            action: Action::Recheck,
            ..withdrawn
        },
    ] {
        assert!(mirror.apply(carrier, state(carrier, Some(ch))).is_err());
    }
    assert_eq!(mirror.heads.len(), 2);
    assert_eq!(mirror.heads[&second.network_id], second);
    assert_eq!(mirror.heads[&first.network_id], withdrawn);
    for wrong in [
        Carrier {
            region: Region::Overseas,
            ..carrier
        },
        Carrier {
            instance_id: peer().instance_id,
            ..carrier
        },
        Carrier {
            relay_id: peer().relay_id,
            ..carrier
        },
    ] {
        for ch in [None, Some(change(1, Action::Recheck))] {
            assert!(mirror.apply(carrier, state(wrong, ch)).is_err());
        }
    }
    assert_eq!(mirror.heads.len(), 2);
}

#[test]
fn structured_carrier_requires_one_exact_object() {
    let peer = peer();
    let good = serde_json::json!({"control":"127.0.0.1:17448","carrier":peer});
    let config = config::object::<Config>(good.to_string().as_bytes()).unwrap();
    assert_eq!(config.carrier, peer);
    let mut positional = good.clone();
    positional["carrier"] = serde_json::json!([peer.relay_id, peer.instance_id, peer.region]);
    let duplicate = good
        .to_string()
        .replace("\"region\":", "\"region\":\"mainland\",\"region\":");
    assert!(config::object::<Config>(positional.to_string().as_bytes()).is_err());
    assert!(config::object::<Config>(duplicate.as_bytes()).is_err());
}

async fn sockets() -> (WebSocketStream<DuplexStream>, WebSocketStream<DuplexStream>) {
    let (a, b) = duplex(4096);
    tokio::join!(
        WebSocketStream::from_raw_socket(a, HttpRole::Client, None),
        WebSocketStream::from_raw_socket(b, HttpRole::Server, None)
    )
}

fn command(notice: Notice) -> Frame {
    Frame::text(String::from_utf8(wire::encode(Direction::Down, &notice).unwrap()).unwrap())
}

#[tokio::test(start_paused = true)]
async fn exact_receipts_follow_application_and_a_conflict_terminates_without_acknowledgement() {
    let carrier = peer();
    let (client, mut server) = sockets().await;
    let job = tokio::spawn(serve(
        client,
        carrier,
        Window::for_duration(Duration::from_secs(60)),
    ));
    let active = change(3, Action::Freeze);
    for body in [Some(active), None, Some(active)] {
        let request = state(carrier, body);
        server.send(command(request)).await.unwrap();
        let reply = server.next().await.unwrap().unwrap().into_text().unwrap();
        assert_eq!(
            wire::decode(Direction::Up, reply.as_bytes()).unwrap(),
            request
        );
    }
    let conflict = Change {
        action: Action::Recheck,
        ..active
    };
    server
        .send(command(state(carrier, Some(conflict))))
        .await
        .unwrap();
    assert!(job.await.unwrap().is_err());
    assert!(!matches!(server.next().await, Some(Ok(Frame::Text(_)))));
}

#[tokio::test(start_paused = true)]
async fn disconnected_stalled_or_expired_channels_have_no_lingering_state() {
    let carrier = peer();
    for deadline in [Duration::from_secs(2), Duration::from_secs(30)] {
        let (client, _server) = sockets().await;
        let start = Instant::now();
        let result = serve(client, carrier, Window::for_duration(deadline)).await;
        assert!(result.is_err());
        assert_eq!(start.elapsed(), deadline.min(IDLE));
    }
    for invalid in [
        Frame::binary(vec![1]),
        Frame::text("{}"),
        Frame::text(" ".repeat(wire::MAX_BYTES + 1)),
        command(state(peer(), None)),
    ] {
        let (client, mut server) = sockets().await;
        server.send(invalid).await.unwrap();
        assert!(
            serve(
                client,
                carrier,
                Window::for_duration(Duration::from_secs(60))
            )
            .await
            .is_err()
        );
        assert!(!matches!(server.next().await, Some(Ok(Frame::Text(_)))));
    }
}
