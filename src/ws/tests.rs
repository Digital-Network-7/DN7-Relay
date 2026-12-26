use super::*;
use futures_util::{FutureExt, SinkExt, StreamExt};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, duplex};
use tokio_tungstenite::tungstenite::{Error, Message, handshake::derive_accept_key};

const HOST: &str = "relay.example:7443";
const ORIGIN: Option<&str> = Some("https://app.example");
const URL: &str = "wss://relay.example:7443/ws/v1/terminal";
const GET: &str = "GET /ws/v1/terminal HTTP/1.1\r\n\
    Host: relay.example:7443\r\n\
    Origin: https://app.example\r\n\
    Upgrade: websocket\r\nConnection: Upgrade\r\n\
    Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

async fn raw_terminal() -> (Socket<DuplexStream>, DuplexStream) {
    let (io, mut peer) = duplex(128 * 1024);
    peer.write_all(format!("{GET}Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let socket = accept(io, HOST, TERMINAL_PATH, ORIGIN).await.unwrap();
    let mut response = [0; 1024];
    let n = peer.read(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response[..n]).to_lowercase();
    assert!(response.starts_with("http/1.1 101"));
    assert!(!response.contains("extensions"));
    (socket, peer)
}

#[tokio::test]
async fn requires_single_matching_host_origin_and_path_and_no_credentials() {
    let request = format!("{GET}\r\n");
    for bad in [
        request.replace(HOST, "relay.example"),
        request.replace(TERMINAL_PATH, CONTROL_PATH),
        request.replace(TERMINAL_PATH, "/ws/v1/terminal?ticket=private"),
        request.replace(TERMINAL_PATH, "/ws/v1/terminal#private"),
        format!("\r\n{request}"),
        request.replace(TERMINAL_PATH, "https://relay.example:7443/ws/v1/terminal"),
        request.replace("Origin: https://app.example\r\n", ""),
        request.replace("https://app.example", "https://app.example.evil"),
        request.replace("dGhlIHNhbXBsZSBub25jZQ==", "private"),
        format!("{GET}hOsT: {HOST}\r\n\r\n"),
        format!("{GET}origin: https://app.example\r\n\r\n"),
        format!("{GET}cookie: login=private\r\n\r\n"),
        format!("{GET}Authorization: Bearer private\r\n\r\n"),
        format!("{GET}Sec-WebSocket-Protocol: private\r\n\r\n"),
        format!("{GET}Transfer-Encoding: chunked\r\n\r\n"),
        format!("{GET}Content-Length: 1\r\n\r\n"),
        format!("{GET}padding: {}\r\n\r\n", "x".repeat(8192)),
        format!("{request}private"),
    ] {
        let (io, mut peer) = duplex(16384);
        peer.write_all(bad.as_bytes()).await.unwrap();
        let err = accept(io, HOST, TERMINAL_PATH, ORIGIN)
            .await
            .err()
            .expect("bad request");
        assert!(!format!("{err:?} {err}").contains("private"));
        let mut response = String::new();
        peer.read_to_string(&mut response).await.unwrap();
        assert!(!response.contains("private"));
        assert!(!response.contains("101"));
    }
}

#[tokio::test]
async fn control_requires_absent_origin_and_only_text_in_both_directions() {
    let (io, mut peer) = duplex(1024);
    let request = format!("{GET}\r\n").replace(TERMINAL_PATH, CONTROL_PATH);
    peer.write_all(request.as_bytes()).await.unwrap();
    assert!(accept(io, HOST, CONTROL_PATH, None).await.is_err());

    let (a, b) = duplex(1024);
    let (server, client) = tokio::join!(
        accept(a, HOST, CONTROL_PATH, None),
        connect(b, "wss://relay.example:7443/relay/v1/control", None)
    );
    let (mut sink, mut stream) = server.unwrap().split();
    let mut client = client.unwrap();
    client.send(Message::text("{}")).await.unwrap();
    assert_eq!(stream.next().await.unwrap().unwrap(), Message::text("{}"));
    sink.send(Message::binary(vec![1])).await.unwrap();
    client.send(Message::binary(vec![1])).await.unwrap();
    assert!(stream.next().await.unwrap().is_err());
    assert!(client.next().await.unwrap().is_err());
}

fn masked(first: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    if bytes.len() < 126 {
        out.push(0x80 | bytes.len() as u8);
    } else {
        out.push(0xfe);
        out.extend((bytes.len() as u16).to_be_bytes());
    }
    let mask = [2, 4, 6, 8];
    out.extend(mask);
    out.extend(bytes.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

#[tokio::test]
async fn exact_limits_and_split_utf8_survive_control_frames() {
    let (mut socket, mut peer) = raw_terminal().await;
    for (op, size) in [(1, MAX_JSON_BYTES), (2, MAX_BINARY_BYTES)] {
        let bytes = vec![b'x'; size];
        peer.write_all(&masked(op | 0x80, &bytes)).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap().into_data(), bytes);
        peer.write_all(&masked(op, &bytes[..1])).await.unwrap();
        peer.write_all(&masked(0x80, &bytes[1..])).await.unwrap();
        assert_eq!(socket.next().await.unwrap().unwrap().into_data(), bytes);
    }
    for (op, data) in [
        (1, &[0xe4][..]),
        (0x89, b"?"),
        (0x8a, b"!"),
        (0x80, &[0xb8, 0xad]),
        (0x88, &[]),
    ] {
        peer.write_all(&masked(op, data)).await.unwrap();
    }
    for expected in [
        Message::Ping(b"?".as_slice().into()),
        Message::Pong(b"!".as_slice().into()),
        Message::text("中"),
        Message::Close(None),
    ] {
        assert_eq!(socket.next().await.unwrap().unwrap(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn reject_from_length_prefix_without_waiting_for_mask_or_payload() {
    for (op, limit) in [(1, MAX_JSON_BYTES), (2, MAX_BINARY_BYTES)] {
        for fragmented in [false, true] {
            let (mut socket, mut peer) = raw_terminal().await;
            let header = if fragmented {
                peer.write_all(&masked(op, &vec![b'x'; limit]))
                    .await
                    .unwrap();
                peer.write_all(&masked(0x89, b"")).await.unwrap();
                assert!(socket.next().await.unwrap().unwrap().is_ping());
                vec![0x80, 0x81]
            } else {
                let [hi, lo] = ((limit + 1) as u16).to_be_bytes();
                vec![op | 0x80, 0xfe, hi, lo]
            };
            for &byte in &header[..header.len() - 1] {
                peer.write_all(&[byte]).await.unwrap();
                assert!(socket.next().now_or_never().is_none());
            }
            peer.write_all(header.last_chunk::<1>().unwrap())
                .await
                .unwrap();
            assert!(socket.next().now_or_never().unwrap().unwrap().is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reject_noncanonical_unmasked_compressed_or_orphan_frames() {
    for bytes in [
        &[0x81, 0xff][..],
        &[0x81, 0xfe, 0, 1],
        &[0x81, 0],
        &[0xc1, 0x80],
        &[0x80, 0x80],
        &[0x09, 0x80],
        &[0x89, 0xfe, 0, 126],
    ] {
        let (mut socket, mut peer) = raw_terminal().await;
        peer.write_all(bytes).await.unwrap();
        assert!(socket.next().now_or_never().unwrap().unwrap().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn empty_fragments_count_and_ping_never_renews_the_deadline() {
    for count in [64, 65] {
        let (mut socket, mut peer) = raw_terminal().await;
        let mut bytes = masked(1, b"");
        for _ in 2..count {
            bytes.extend(masked(0, b""));
        }
        bytes.extend(masked(0x80, b"x"));
        peer.write_all(&bytes).await.unwrap();
        assert_eq!(socket.next().await.unwrap().is_ok(), count == 64);
    }
    let (mut socket, mut peer) = raw_terminal().await;
    peer.write_all(&masked(1, b"")).await.unwrap();
    assert!(socket.next().now_or_never().is_none());
    tokio::time::advance(Duration::from_secs(4)).await;
    peer.write_all(&masked(0x89, b"")).await.unwrap();
    assert!(socket.next().await.unwrap().unwrap().is_ping());
    tokio::time::advance(Duration::from_secs(2)).await;
    peer.write_all(&masked(0x80, b"late")).await.unwrap();
    assert!(
        matches!(socket.next().await, Some(Err(Error::Io(e))) if e.kind() == std::io::ErrorKind::TimedOut)
    );
}

#[tokio::test(start_paused = true)]
async fn bounded_upgrade_and_no_timeout_between_complete_messages() {
    let (io, _peer) = duplex(1024);
    assert!(accept(io, HOST, TERMINAL_PATH, ORIGIN).await.is_err());
    let (mut socket, mut peer) = raw_terminal().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    peer.write_all(&masked(0x81, b"ok")).await.unwrap();
    assert_eq!(socket.next().await.unwrap().unwrap(), Message::text("ok"));
    peer.write_all(&[0x81]).await.unwrap();
    assert!(
        matches!(socket.next().await, Some(Err(Error::Io(e))) if e.kind() == std::io::ErrorKind::TimedOut)
    );
}

// Simulate a server that places the first frame in the same read as the 101.
async fn reply(io: DuplexStream, headers: &str, frame: &[u8]) -> DuplexStream {
    let mut peer = BufReader::new(io);
    let mut request = String::new();
    while !request.ends_with("\r\n\r\n") {
        assert!(peer.read_line(&mut request).await.unwrap() > 0);
    }
    let key = request
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    let accept = derive_accept_key(key.as_bytes());
    let mut response = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{headers}\r\n").into_bytes();
    response.extend(frame);
    peer.get_mut().write_all(&response).await.unwrap();
    peer.into_inner()
}

#[tokio::test(start_paused = true)]
async fn client_checks_coalesced_first_frame_and_rejects_negotiated_extensions() {
    let (a, b) = duplex(1024);
    let (client, _peer) = tokio::join!(connect(a, URL, ORIGIN), reply(b, "", &[0x81, 126, 64, 1]));
    assert!(
        client
            .unwrap()
            .next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .is_err()
    );
    let (a, b) = duplex(1024);
    let (client, _peer) = tokio::join!(
        connect(a, URL, ORIGIN),
        reply(b, "Sec-WebSocket-Extensions: permessage-deflate\r\n", &[])
    );
    assert!(client.is_err());
}

#[tokio::test(start_paused = true)]
async fn client_rejects_invalid_wss_targets_before_sending_any_request() {
    for url in [
        "ws://relay.example/ws/v1/terminal",
        "wss://relay.example/relay/v1/control",
        "wss://user@relay.example/ws/v1/terminal",
        "wss://relay.example/ws/v1/terminal?ticket=private",
        "wss://relay.example/ws/v1/terminal#private",
        "wss://relay.example/other/ws/v1/terminal",
        "wss://relay.example:0/ws/v1/terminal",
        "wss://relay.example:65536/ws/v1/terminal",
        "wss://relay.example:+443/ws/v1/terminal",
    ] {
        let (io, mut peer) = duplex(1024);
        assert!(connect(io, url, ORIGIN).await.is_err());
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn admission_echo_needs_a_business_offer_and_a_single_matching_version() {
    for path in [
        dn7_protocol::metering::v1::CONTROL_PATH,
        dn7_protocol::route::v1::CONTROL_PATH,
        dn7_protocol::network::v1::CONTROL_PATH,
    ] {
        let (a, b) = duplex(2048);
        let url = format!("wss://authority.example{path}");
        let (result, _) = tokio::join!(
            control(a, &url, path),
            reply(b, "X-DN7-Admission: 1\r\n", &[])
        );
        assert!(result.is_err());
    }
    for (url, origin) in [
        (URL, ORIGIN),
        ("wss://authority.example/relay/v1/control", None),
    ] {
        let (a, b) = duplex(2048);
        let (result, _) = tokio::join!(
            connect(a, url, origin),
            reply(b, "X-DN7-Admission: 1\r\n", &[])
        );
        assert!(result.is_err());
    }
    for path in [CONTROL_PATH, dn7_protocol::transfer::v1::CONTROL_PATH] {
        for header in [
            "X-DN7-Admission: 1\r\nx-dn7-admission: 1\r\n",
            "X-DN7-Admission: 0\r\n",
            "X-DN7-Admission: 1, 1\r\n",
        ] {
            let (a, b) = duplex(2048);
            let url = format!("wss://authority.example{path}");
            let (result, _) = tokio::join!(control(a, &url, path), reply(b, header, &[]));
            assert!(result.is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn network_handshake_enforces_its_own_smaller_frame_limit() {
    use dn7_protocol::network::v1::{CONTROL_PATH, MAX_BYTES};
    let (a, b) = duplex(2048);
    let url = format!("wss://server.invalid{CONTROL_PATH}");
    let n = u16::try_from(MAX_BYTES + 1).unwrap().to_be_bytes();
    let header = [0x81, 126, n[0], n[1]];
    let (link, _peer) = tokio::join!(control(a, &url, CONTROL_PATH), reply(b, "", &header));
    assert!(
        link.unwrap()
            .0
            .next()
            .now_or_never()
            .unwrap()
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn browser_default_wss_port_matches_only_the_configured_terminal_ip() {
    async fn upgrade(host: &str, wire: &str, browser: bool) -> bool {
        let (io, mut peer) = duplex(16384);
        let mut request = format!("{GET}\r\n").replace(HOST, wire);
        if !browser {
            request = request
                .replace(TERMINAL_PATH, CONTROL_PATH)
                .replace("Origin: https://app.example\r\n", "");
        }
        peer.write_all(request.as_bytes()).await.unwrap();
        let origin = if browser { ORIGIN } else { None };
        accept(io, host, route(origin), origin).await.is_ok()
    }
    for (configured, bare) in [("127.0.0.1:443", "127.0.0.1"), ("[::1]:443", "[::1]")] {
        assert!(upgrade(configured, configured, true).await);
        assert!(upgrade(configured, bare, true).await);
        assert!(upgrade(configured, configured, false).await);
        assert!(!upgrade(configured, bare, false).await);
        assert!(!upgrade(&format!("{bare}:7443"), bare, true).await);
        for extra in [
            "\r\nHost: other.invalid",
            "\r\nhOsT: 127.0.0.1",
            "\r\nOrigin: https://app.example",
            "\r\nCookie: private",
            ":0443",
            ":4430",
            "@example.invalid",
            ".",
        ] {
            assert!(!upgrade(configured, &format!("{bare}{extra}"), true).await);
        }
    }
    for (configured, wrong) in [
        ("127.0.0.1:443", "127.0.0.2"),
        ("127.0.0.1:443", "localhost"),
        ("127.0.0.1:443", "[::1]"),
        ("[::1]:443", "::1"),
        ("[::1]:443", "[0:0:0:0:0:0:0:1]"),
        ("127.0.0.1:0443", "127.0.0.1"),
        ("relay.example:443", "relay.example"),
    ] {
        assert!(!upgrade(configured, wrong, true).await);
    }
}
