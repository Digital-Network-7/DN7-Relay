use super::*;
use crate::{control::test_peer, runtime::Drain, tls::validity::Window};
use tokio::{
    io::{DuplexStream, duplex},
    task::JoinHandle,
    time::advance,
};
use tokio_tungstenite::tungstenite::protocol::Role as HttpRole;

type Wire = Socket<DuplexStream>;
fn open() -> wire::Open {
    let msg = wire::decode(
        Direction::StandbyUp,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/route/v1/fixtures/valid/standby-up.open.json"
        )),
    )
    .unwrap();
    let Body::Open(open) = msg.body else { panic!() };
    open
}
fn grant() -> wire::Granted {
    let msg = wire::decode(
        Direction::RelayDown,
        include_bytes!(concat!(
            env!("DN7_CORE"),
            "/contracts/route/v1/fixtures/valid/relay-down.granted.json"
        )),
    )
    .unwrap();
    let Body::Granted(grant) = msg.body else {
        panic!()
    };
    grant
}
async fn next(io: &mut Wire, direction: Direction) -> Message {
    loop {
        match io.next().await.unwrap().unwrap() {
            Frame::Text(raw) => return wire::decode(direction, raw.as_bytes()).unwrap(),
            Frame::Ping(_) => io.flush().await.unwrap(),
            _ => panic!("unexpected frame"),
        }
    }
}
async fn down(io: &mut Wire, id: Option<RequestId>, body: Body) {
    let bytes = wire::encode(
        Direction::RelayDown,
        &Message {
            request_id: id,
            body,
        },
    )
    .unwrap();
    io.send(Frame::Text(String::from_utf8(bytes).unwrap().into()))
        .await
        .unwrap();
}

struct Standby {
    control: Wire,
    agent: Wire,
    drain: Drain,
    task: JoinHandle<()>,
    request: RequestId,
    client_request: RequestId,
}
impl Standby {
    async fn begin(valid: Duration) -> Self {
        let (link, mut control) = test_peer::<Routes>().await;
        let drain = Drain::default();
        let ctx = Context {
            link,
            drain: drain.clone(),
            expected: String::new(),
            policy: (),
        };
        let (a, b) = duplex(32768);
        let server = Wire::from_raw_socket(a, HttpRole::Server, None).await;
        let agent = Wire::from_raw_socket(b, HttpRole::Client, None).await;
        let client_request = fresh();
        let opening = open();
        let peer = Peer {
            id: opening.route.peer_id,
            valid: Window::for_duration(valid),
        };
        let task =
            tokio::spawn(
                async move { serve_standby(server, ctx, peer, client_request, opening).await },
            );
        let msg = next(&mut control, Direction::RelayUp).await;
        assert_eq!(msg.body, Body::Redeem(open()));
        let request = msg.request_id.unwrap();
        assert_ne!(request, client_request);
        Self {
            control,
            agent,
            drain,
            task,
            request,
            client_request,
        }
    }
    async fn allow(&mut self, ttl: u32) {
        let initial = wire::Granted {
            ttl_ms: ttl.try_into().unwrap(),
            ..grant()
        };
        down(
            &mut self.control,
            Some(self.request),
            Body::Granted(initial),
        )
        .await;
        let proof = next(&mut self.agent, Direction::StandbyDown).await;
        assert_eq!(proof.request_id, Some(self.client_request));
        assert_eq!(
            proof.body,
            Body::Accepted(Proof {
                route: open().route,
                challenge: grant().challenge
            })
        );
    }
    async fn established() -> Self {
        let mut s = Self::begin(Duration::from_secs(180)).await;
        s.allow(60000).await;
        s
    }
    async fn ended(mut self, notify: bool) {
        timeout(Duration::from_millis(50), self.task)
            .await
            .unwrap()
            .unwrap();
        assert!(!matches!(
            self.agent.next().await,
            Some(Ok(Frame::Text(_) | Frame::Binary(_)))
        ));
        if notify {
            let msg = next(&mut self.control, Direction::RelayUp).await;
            assert_eq!(msg.request_id, None);
            assert_eq!(msg.body, Body::Lost(open().route));
        }
        // The driver may have one pending ping. No extra RPC or loss event.
        assert!(
            timeout(
                Duration::from_millis(10),
                next(&mut self.control, Direction::RelayUp)
            )
            .await
            .is_err()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn failed_replay_cannot_tear_down_another_connection() {
    for denied in [true, false] {
        let mut s = Standby::begin(Duration::from_secs(60)).await;
        let mut g = grant();
        g.route.relay_control_id = Uuid::new_v4().to_string().parse().unwrap();
        let body = if denied {
            Body::Denied(open().route)
        } else {
            Body::Granted(g)
        };
        down(&mut s.control, Some(s.request), body).await;
        s.ended(false).await;
    }
}
#[tokio::test(start_paused = true)]
async fn stale_stop_only_applies_to_its_own_full_identity() {
    let mut s = Standby::established().await;
    let mut previous = open().route;
    previous.route_epoch = "16".parse().unwrap();
    down(&mut s.control, None, Body::Stop(previous)).await;
    advance(Duration::from_millis(50)).await;
    s.agent.send(Frame::Ping(vec![7].into())).await.unwrap();
    assert_eq!(
        s.agent.next().await.unwrap().unwrap(),
        Frame::Pong(vec![7].into())
    );
    down(&mut s.control, None, Body::Stop(open().route)).await;
    s.ended(true).await;
}
#[tokio::test(start_paused = true)]
async fn pending_stop_or_drain_wins_before_delivery_of_the_proof() {
    for stop in [true, false] {
        let mut s = Standby::begin(Duration::from_secs(60)).await;
        if stop {
            down(&mut s.control, None, Body::Stop(open().route)).await
        } else {
            s.drain.request(Duration::from_secs(30))
        }
        down(&mut s.control, Some(s.request), Body::Granted(grant())).await;
        s.ended(false).await;
    }
}
#[tokio::test(start_paused = true)]
async fn cancellation_never_waits_for_a_silent_redeem() {
    for cause in 0..4 {
        let mut s = Standby::begin(Duration::from_millis(250)).await;
        match cause {
            0 => down(&mut s.control, None, Body::Stop(open().route)).await,
            1 => s.drain.request(Drain::MAX_GRACE),
            2 => advance(Duration::from_millis(250)).await,
            _ => s.agent.send(Frame::Close(None)).await.unwrap(),
        }
        s.ended(false).await;
    }
}
#[tokio::test(start_paused = true)]
async fn other_routes_do_not_interrupt_a_pending_redeem() {
    let mut s = Standby::begin(Duration::from_secs(60)).await;
    let mut old = open().route;
    old.relay_control_id = Uuid::new_v4().to_string().parse().unwrap();
    down(&mut s.control, None, Body::Stop(old)).await;
    s.allow(60000).await;
    s.drain.request(Drain::MAX_GRACE);
    s.ended(true).await;
}
#[tokio::test(start_paused = true)]
async fn any_business_payload_ends_standby() {
    for frame in [Frame::Binary(vec![1].into()), Frame::Text("{}".into())] {
        let mut s = Standby::established().await;
        s.agent.send(frame).await.unwrap();
        s.ended(true).await;
    }
}

#[tokio::test(start_paused = true)]
async fn stop_does_not_wait_for_an_outstanding_renewal() {
    let mut s = Standby::begin(Duration::from_secs(60)).await;
    s.allow(1000).await;
    let request = next(&mut s.control, Direction::RelayUp).await;
    assert!(matches!(request.body, Body::Renew(_)));
    down(&mut s.control, None, Body::Stop(open().route)).await;
    s.ended(true).await;
}
#[tokio::test(start_paused = true)]
async fn renewals_match_sequence_and_never_reset_to_reply_time() {
    for wrong in [true, false] {
        let mut s = Standby::begin(Duration::from_secs(60)).await;
        let start = Instant::now();
        s.allow(1000).await;
        for n in 1..=2 {
            let msg = next(&mut s.control, Direction::RelayUp).await;
            let Body::Renew(r) = msg.body else { panic!() };
            assert_eq!(r.sequence.get(), n);
            assert_eq!(r.route, open().route);
            assert_eq!(start.elapsed(), Duration::from_millis(500 * n));
            if n == 2 {
                if wrong {
                    let reply = wire::Renewed {
                        route: r.route,
                        sequence: "3".parse().unwrap(),
                        ttl_ms: wire::LEASE_MS,
                    };
                    down(&mut s.control, msg.request_id, Body::Renewed(reply)).await;
                } else {
                    // The original lease remains binding while the RPC is pending.
                    advance(Duration::from_millis(500)).await;
                }
                break;
            }
            advance(Duration::from_millis(150)).await;
            let reply = wire::Renewed {
                route: r.route,
                sequence: r.sequence,
                ttl_ms: 1000u32.try_into().unwrap(),
            };
            down(&mut s.control, msg.request_id, Body::Renewed(reply)).await;
        }
        s.ended(true).await;
    }
}
#[tokio::test(start_paused = true)]
async fn a_matching_pong_is_required_even_when_the_peer_is_sending_frames() {
    let mut s = Standby::established().await;
    let Frame::Ping(nonce) = s.agent.next().await.unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(nonce.len(), 16);
    // An explicit Pong replaces tungstenite's queued automatic response.
    s.agent.send(Frame::Pong(vec![1].into())).await.unwrap();
    s.agent.send(Frame::Ping(vec![2].into())).await.unwrap();
    assert_eq!(
        s.agent.next().await.unwrap().unwrap(),
        Frame::Pong(vec![2].into())
    );
    advance(PING).await;
    s.ended(true).await;
}
#[tokio::test(start_paused = true)]
async fn heartbeat_and_control_renew_independently_on_a_healthy_pair() {
    let mut s = Standby::established().await;
    let first = Instant::now();
    let peers = async {
        for _ in 0..7 {
            assert!(matches!(s.agent.next().await, Some(Ok(Frame::Ping(_)))));
            s.agent.flush().await.unwrap();
        }
        s.agent.send(Frame::Close(None)).await.unwrap();
    };
    let authority = async {
        for n in 1..=2 {
            let msg = next(&mut s.control, Direction::RelayUp).await;
            let Body::Renew(r) = msg.body else { panic!() };
            assert_eq!(r.sequence.get(), n);
            let reply = wire::Renewed {
                route: r.route,
                sequence: r.sequence,
                ttl_ms: wire::LEASE_MS,
            };
            down(&mut s.control, msg.request_id, Body::Renewed(reply)).await;
        }
    };
    tokio::join!(peers, authority);
    assert!(first.elapsed() >= Duration::from_secs(70));
    s.ended(true).await;
}
#[tokio::test(start_paused = true)]
async fn loss_of_control_drops_the_original_session() {
    let mut s = Standby::established().await;
    drop(s.control);
    timeout(Duration::from_millis(50), s.task)
        .await
        .unwrap()
        .unwrap();
    assert!(!matches!(s.agent.next().await, Some(Ok(_))));
}
#[tokio::test(start_paused = true)]
async fn the_peer_lifetime_and_drain_bound_the_connection_independently() {
    for drain in [true, false] {
        let mut s = Standby::begin(Duration::from_secs(2)).await;
        s.allow(60000).await;
        if drain {
            s.drain.request(Drain::MAX_GRACE)
        } else {
            advance(Duration::from_secs(2)).await
        }
        s.ended(true).await;
    }
}
