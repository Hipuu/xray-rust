//! bpf2socks flow-metadata mode on a SOCKS inbound, end to end against the
//! Rust core's own freedom outbound.

use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use xray_core_rs::Core;

const TOKEN: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const TOKEN_TEXT: &str = "0123456789abcdef0123456789abcdef";
const DEADLINE: Duration = Duration::from_secs(5);

fn flow_header(
    source: SocketAddr,
    destination: SocketAddr,
    uid: u32,
    udp: bool,
    token: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(src), IpAddr::V4(dst)) = (source.ip(), destination.ip()) else {
        panic!("IPv4 only");
    };
    let n = 12usize;
    let mut b = vec![0u8; 16 + n + 40];
    b[..12].copy_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    b[12] = 0x21;
    b[13] = 0x10 | if udp { 2 } else { 1 };
    b[15] = (n + 40) as u8;
    b[16..20].copy_from_slice(&src.octets());
    b[20..24].copy_from_slice(&dst.octets());
    b[24..26].copy_from_slice(&source.port().to_be_bytes());
    b[26..28].copy_from_slice(&destination.port().to_be_bytes());
    b[28..32].copy_from_slice(&[0xe0, 0x00, 37, 1]);
    b[32..64].copy_from_slice(token);
    b[64..68].copy_from_slice(&uid.to_be_bytes());
    b
}

/// Returns (source, destination, uid, payload) of a flow-framed UDP reply.
fn parse_reply(packet: &[u8], token: &[u8]) -> (SocketAddr, SocketAddr, u32, Vec<u8>) {
    assert_eq!(&packet[..12], b"\r\n\r\n\0\r\nQUIT\n");
    assert_eq!(packet[12], 0x21);
    assert_eq!(packet[13], 0x12);
    assert_eq!(packet[14], 0);
    assert_eq!(packet[15], 52);
    let src = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let dst = Ipv4Addr::new(packet[20], packet[21], packet[22], packet[23]);
    let src_port = u16::from_be_bytes([packet[24], packet[25]]);
    let dst_port = u16::from_be_bytes([packet[26], packet[27]]);
    assert_eq!(&packet[28..32], &[0xe0, 0x00, 37, 1]);
    assert_eq!(&packet[32..64], token);
    let uid = u32::from_be_bytes([packet[64], packet[65], packet[66], packet[67]]);
    (
        SocketAddr::new(IpAddr::V4(src), src_port),
        SocketAddr::new(IpAddr::V4(dst), dst_port),
        uid,
        packet[68..].to_vec(),
    )
}

fn flow_config(rules: serde_json::Value) -> xray_config::CoreConfig {
    let profile = json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "tag": "flow-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
            "settings": {"auth": "password", "udp": true, "accounts": [
                {"user": "someone-else", "pass": "other-password"},
                {"user": "__asterisk_flow_v1", "pass": TOKEN_TEXT}
            ]}
        }],
        "outbounds": [
            {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
            {"tag": "routed", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}
        ],
        "routing": {"rules": rules}
    });
    xray_config::parse_xray_json(&profile.to_string())
        .expect("flow config must parse")
        .config
}

async fn tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (addr, task)
}

async fn udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            let _ = socket.send_to(&buffer[..n], peer).await;
        }
    });
    (addr, task)
}

async fn wait_for_snapshot(
    core: &Core,
    predicate: impl Fn(&xray_core_rs::ConnectionSnapshot) -> bool,
) -> xray_core_rs::ConnectionSnapshot {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let snapshot = core.connection_snapshot();
        if predicate(&snapshot) {
            return snapshot;
        }
        assert!(tokio::time::Instant::now() < deadline, "snapshot timeout");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn flow_mode_tcp_uses_header_source_and_uid_for_routing() {
    let (echo, _echo_task) = tcp_echo().await;
    let config = flow_config(json!([
        {"type": "field", "process": ["10123"], "outboundTag": "routed"},
        {"type": "field", "sourceIP": ["203.0.113.5"], "outboundTag": "routed"}
    ]));
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let proxy = core.inbound_addr(Some("flow-in")).unwrap();

    // uid matches the process rule, and the flow header source is what
    // routing sees.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let header = flow_header(
        "203.0.113.5:40000".parse().unwrap(),
        echo,
        10123,
        false,
        TOKEN,
    );
    // Header and payload in one write: the reader must leave the payload for
    // the relay untouched.
    let mut packet = header;
    packet.extend_from_slice(b"hello flow tcp");
    stream.write_all(&packet).await.unwrap();
    let mut echoed = vec![0u8; b"hello flow tcp".len()];
    timeout(DEADLINE, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"hello flow tcp");
    let snapshot = wait_for_snapshot(&core, |s| s.connections.len() == 1).await;
    assert_eq!(
        snapshot.connections[0].outbound_tag.as_deref(),
        Some("routed")
    );
    drop(stream);
    wait_for_snapshot(&core, |s| s.connections.is_empty()).await;

    // uid 7 matches neither rule; the source 203.0.113.5 alone matches.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut packet = flow_header("198.51.100.8:40001".parse().unwrap(), echo, 7, false, TOKEN);
    packet.extend_from_slice(b"second");
    stream.write_all(&packet).await.unwrap();
    let mut echoed = [0u8; 6];
    timeout(DEADLINE, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echoed, b"second");
    let snapshot = wait_for_snapshot(&core, |s| s.connections.len() == 1).await;
    assert_eq!(
        snapshot.connections[0].outbound_tag.as_deref(),
        Some("direct")
    );
    drop(stream);
    wait_for_snapshot(&core, |s| s.connections.is_empty()).await;

    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let header = flow_header("203.0.113.5:40002".parse().unwrap(), echo, 7, false, TOKEN);
    stream.write_all(&header).await.unwrap();
    let snapshot = wait_for_snapshot(&core, |s| s.connections.len() == 1).await;
    assert_eq!(
        snapshot.connections[0].outbound_tag.as_deref(),
        Some("routed"),
        "the flow header source, not the bridge peer, is the routing source"
    );
    drop(stream);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn flow_mode_tcp_rejects_bad_tokens_and_does_not_serve_socks() {
    let (echo, _echo_task) = tcp_echo().await;
    let config = flow_config(json!([]));
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let proxy = core.inbound_addr(Some("flow-in")).unwrap();

    // A wrong token closes the connection without relaying.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut packet = flow_header(
        "192.168.1.5:40000".parse().unwrap(),
        echo,
        7,
        false,
        b"ffffffffffffffffffffffffffffffff",
    );
    packet.extend_from_slice(b"x");
    stream.write_all(&packet).await.unwrap();
    let mut byte = [0u8; 1];
    match timeout(DEADLINE, stream.read(&mut byte)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("wrong token relayed {n} bytes"),
        Err(_) => panic!("wrong token left the connection open"),
    }

    // Flow mode replaces SOCKS/HTTP: a SOCKS5 greeting gets no method reply.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream
        .write_all(&[5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    match timeout(DEADLINE, stream.read_exact(&mut reply)).await {
        Ok(Err(_)) | Err(_) => {}
        Ok(Ok(n)) => panic!("SOCKS handshake must not be served in flow mode: {n} bytes {reply:?}"),
    }
    core.stop().await.unwrap();
}

#[tokio::test]
async fn flow_mode_udp_round_trip_routes_by_uid_and_frames_replies() {
    let (echo, _echo_task) = udp_echo().await;
    let config = flow_config(json!([
        {"type": "field", "process": ["10123"], "outboundTag": "routed"}
    ]));
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let proxy = core.inbound_addr(Some("flow-in")).unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut buffer = [0u8; 2048];

    // Two clients share the one flow UDP socket; replies come back to the
    // bridge sender framed for each header's source.
    for (source, uid, outbound) in [
        ("10.0.0.1:1234", 10123u32, "routed"),
        ("10.0.0.2:5678", 7u32, "direct"),
    ] {
        let source: SocketAddr = source.parse().unwrap();
        let mut datagram = flow_header(source, echo, uid, true, TOKEN);
        datagram.extend_from_slice(b"ping");
        client.send_to(&datagram, proxy).await.unwrap();
        let (len, from) = timeout(DEADLINE, client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, proxy);
        let (peer, destination, reply_uid, payload) = parse_reply(&buffer[..len], TOKEN);
        assert_eq!(peer, echo);
        assert_eq!(destination, source);
        assert_eq!(reply_uid, u32::MAX);
        assert_eq!(payload, b"ping");
        let snapshot = wait_for_snapshot(&core, |s| {
            s.connections.iter().any(|c| {
                c.network == xray_routing::Network::Udp
                    && c.outbound_tag.as_deref() == Some(outbound)
            })
        })
        .await;
        assert!(snapshot.connections.iter().any(|c| {
            c.network == xray_routing::Network::Udp && c.outbound_tag.as_deref() == Some(outbound)
        }));
    }

    // A datagram without a payload, a wrong token or a bad header is dropped.
    let mut header_only = flow_header("10.0.0.3:1".parse().unwrap(), echo, 1, true, TOKEN);
    header_only.truncate(68);
    client.send_to(&header_only, proxy).await.unwrap();
    let mut wrong = flow_header(
        "10.0.0.3:2".parse().unwrap(),
        echo,
        1,
        true,
        b"ffffffffffffffffffffffffffffffff",
    );
    wrong.extend_from_slice(b"drop");
    client.send_to(&wrong, proxy).await.unwrap();
    client.send_to(b"not a flow header", proxy).await.unwrap();
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buffer))
            .await
            .is_err(),
        "invalid datagrams must be dropped without a reply"
    );
    core.stop().await.unwrap();
}
