//! bpf2socks "flow metadata" wire format, ported from the Magic V2Ray fork's
//! `proxy/socks/flow.go` and `native/bpf2socks/core/flow_metadata.h`.
//!
//! Instead of a SOCKS handshake the bridge prefixes each TCP stream, and every
//! UDP datagram, with a PROXY v2 header carrying the original source,
//! destination, a shared token and the owner UID (TLV `0xe0`). The account
//! named `__asterisk_flow_v1` on a password-authenticated SOCKS inbound turns
//! the inbound into flow mode; its password is the token.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The account that enables flow mode; its password is the token.
pub(crate) const FLOW_USERNAME: &[u8] = b"__asterisk_flow_v1";
/// `flowUnknownUID`: forwarded (tethered) traffic, which no rule names.
pub(crate) const FLOW_UNKNOWN_UID: u32 = u32::MAX;
pub(crate) const FLOW_TOKEN_LEN: usize = 32;
const FLOW_TLV_LEN: usize = 40;
const FLOW_SIGNATURE: [u8; 12] = [
    b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n',
];
/// `readFlow`'s first read holds 16 bytes and accepts at most 76 more (the
/// IPv6 header: 16 + 36 + 40 - 16).
pub(crate) const FLOW_TCP_REST_MAX: usize = 36 + FLOW_TLV_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FlowHeader {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub uid: u32,
}

/// Go's `subtle.ConstantTimeCompare(a, b) == 1`.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in a.iter().zip(b) {
        diff |= left ^ right;
    }
    diff == 0
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => match ipv6.to_ipv4_mapped() {
            Some(ipv4) => IpAddr::V4(ipv4),
            None => IpAddr::V6(ipv6),
        },
        ip => ip,
    }
}

/// Go's `parseFlow`: parses the header at the start of `b` and returns it with
/// its length. `udp` selects the DGRAM protocol byte.
pub(crate) fn parse_flow(b: &[u8], udp: bool, token: &[u8]) -> Option<(FlowHeader, usize)> {
    if b.len() < 16 || b[..12] != FLOW_SIGNATURE || b[12] != 0x21 || b[14] != 0 {
        return None;
    }
    let proto: u8 = if udp { 2 } else { 1 };
    let width: usize = if b[13] == 0x10 | proto {
        4
    } else if b[13] == 0x20 | proto {
        16
    } else {
        return None;
    };
    let n = 2 * width + 4;
    let size = 16 + n + FLOW_TLV_LEN;
    if b[15] as usize != n + FLOW_TLV_LEN || b.len() < size {
        return None;
    }
    let tlv = &b[16 + n..size];
    if tlv[0] != 0xe0
        || tlv[1] != 0
        || tlv[2] as usize != FLOW_TLV_LEN - 3
        || tlv[3] != 1
        || token.len() != FLOW_TOKEN_LEN
        || !constant_time_eq(&tlv[4..36], token)
    {
        return None;
    }
    let parse_ip = |bytes: &[u8]| -> IpAddr {
        if width == 4 {
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[..16]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    };
    let src = parse_ip(&b[16..16 + width]);
    let dst = parse_ip(&b[16 + width..16 + 2 * width]);
    let ports = &b[16 + 2 * width..];
    let src_port = u16::from_be_bytes([ports[0], ports[1]]);
    let dst_port = u16::from_be_bytes([ports[2], ports[3]]);
    let uid = u32::from_be_bytes([tlv[36], tlv[37], tlv[38], tlv[39]]);
    Some((
        FlowHeader {
            source: SocketAddr::new(src, src_port),
            destination: SocketAddr::new(dst, dst_port),
            uid,
        },
        size,
    ))
}

/// Go's `readFlow`: reads one TCP flow header from a stream without consuming
/// any payload. The caller reads the first 16 bytes (the length byte at index
/// 15 is part of them) and hands them over with the rest of the stream.
pub(crate) fn parse_tcp_flow(first: &[u8; 16], rest: &[u8], token: &[u8]) -> Option<FlowHeader> {
    if first[14] != 0 || (first[15] as usize) > FLOW_TCP_REST_MAX {
        return None;
    }
    let rest_len = first[15] as usize;
    if rest.len() < rest_len {
        return None;
    }
    let mut full = Vec::with_capacity(16 + rest_len);
    full.extend_from_slice(first);
    full.extend_from_slice(&rest[..rest_len]);
    parse_flow(&full, false, token).map(|(header, _)| header)
}

/// Go's `encodeFlowReply`: builds a UDP reply whose header's source is the
/// remote peer. The bridge checks the token but ignores the destination, which
/// is zeroed when its family differs from the source's; the UID is
/// [`FLOW_UNKNOWN_UID`].
pub(crate) fn encode_flow_reply(
    peer: SocketAddr,
    client: SocketAddr,
    payload: &[u8],
    token: &[u8],
) -> Vec<u8> {
    let src = unmap(peer.ip());
    let dst = unmap(client.ip());
    let (width, family) = if src.is_ipv6() {
        (16usize, 0x22u8)
    } else {
        (4usize, 0x12u8)
    };
    let n = 2 * width + 4;
    let mut b = vec![0u8; 16 + n + FLOW_TLV_LEN];
    b[..12].copy_from_slice(&FLOW_SIGNATURE);
    b[12] = 0x21;
    b[13] = family;
    b[15] = (n + FLOW_TLV_LEN) as u8;
    match src {
        IpAddr::V4(ip) => b[16..20].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => b[16..32].copy_from_slice(&ip.octets()),
    }
    if src.is_ipv6() == dst.is_ipv6() {
        match dst {
            IpAddr::V4(ip) => b[16 + width..16 + width + 4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => b[16 + width..16 + width + 16].copy_from_slice(&ip.octets()),
        }
    }
    b[16 + 2 * width..18 + 2 * width].copy_from_slice(&peer.port().to_be_bytes());
    b[18 + 2 * width..20 + 2 * width].copy_from_slice(&client.port().to_be_bytes());
    let tlv = &mut b[16 + n..];
    tlv[0] = 0xe0;
    tlv[2] = (FLOW_TLV_LEN - 3) as u8;
    tlv[3] = 1;
    let token_len = token.len().min(FLOW_TOKEN_LEN);
    tlv[4..4 + token_len].copy_from_slice(&token[..token_len]);
    tlv[36..40].copy_from_slice(&FLOW_UNKNOWN_UID.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn ipv4_header(source: &str, destination: &str, uid: u32, udp: bool) -> Vec<u8> {
        let source: SocketAddr = source.parse().unwrap();
        let destination: SocketAddr = destination.parse().unwrap();
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (source.ip(), destination.ip()) else {
            panic!("ipv4 only");
        };
        let n = 12usize;
        let mut b = vec![0u8; 16 + n + FLOW_TLV_LEN];
        b[..12].copy_from_slice(&FLOW_SIGNATURE);
        b[12] = 0x21;
        b[13] = 0x10 | if udp { 2 } else { 1 };
        b[15] = (n + FLOW_TLV_LEN) as u8;
        b[16..20].copy_from_slice(&src.octets());
        b[20..24].copy_from_slice(&dst.octets());
        b[24..26].copy_from_slice(&source.port().to_be_bytes());
        b[26..28].copy_from_slice(&destination.port().to_be_bytes());
        b[28..32].copy_from_slice(&[0xe0, 0x00, 37, 1]);
        b[32..64].copy_from_slice(TOKEN);
        b[64..68].copy_from_slice(&uid.to_be_bytes());
        b
    }

    #[test]
    fn parse_udp_v4_header_matches_go_wire_format() {
        let header = ipv4_header("192.168.1.5:40000", "1.1.1.1:53", 10123, true);
        let (parsed, consumed) = parse_flow(&header, true, TOKEN).expect("valid header");
        assert_eq!(consumed, 68);
        assert_eq!(parsed.source, "192.168.1.5:40000".parse().unwrap());
        assert_eq!(parsed.destination, "1.1.1.1:53".parse().unwrap());
        assert_eq!(parsed.uid, 10123);
    }

    #[test]
    fn parse_rejects_bad_signature_family_length_token_or_tlv() {
        let good = ipv4_header("192.168.1.5:40000", "1.1.1.1:53", 10123, true);
        // TCP header on a UDP datagram is rejected by the protocol byte.
        assert!(parse_flow(&good, false, TOKEN).is_none());
        // Wrong token.
        assert!(parse_flow(&good, true, b"ffffffffffffffffffffffffffffffff").is_none());
        // Token that is not 32 bytes.
        assert!(parse_flow(&good, true, b"short").is_none());
        // Truncated.
        assert!(parse_flow(&good[..good.len() - 1], true, TOKEN).is_none());
        // Wrong signature.
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        // Version/command.
        let mut bad = good.clone();
        bad[12] = 0x20;
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        // Reserved byte 14 must be zero.
        let mut bad = good.clone();
        bad[14] = 1;
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        // Length byte must equal n + 40.
        let mut bad = good.clone();
        bad[15] += 1;
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        // TLV type/version must match.
        let mut bad = good.clone();
        bad[28] = 0xe1;
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        let mut bad = good.clone();
        bad[31] = 2;
        assert!(parse_flow(&bad, true, TOKEN).is_none());
        // Length mismatch.
        assert!(parse_flow(&good[..67], true, TOKEN).is_none());
        // A valid header with trailing payload still parses; the payload stays.
        let mut with_payload = good.clone();
        with_payload.extend_from_slice(b"payload");
        let (_, consumed) = parse_flow(&with_payload, true, TOKEN).unwrap();
        assert_eq!(consumed, 68);
    }

    #[test]
    fn parse_udp_v6_header() {
        let source: SocketAddr = "[2001:db8::1]:5353".parse().unwrap();
        let destination: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (source.ip(), destination.ip()) else {
            panic!("ipv6");
        };
        let n = 36usize;
        let mut b = vec![0u8; 16 + n + FLOW_TLV_LEN];
        b[..12].copy_from_slice(&FLOW_SIGNATURE);
        b[12] = 0x21;
        b[13] = 0x22;
        b[15] = (n + FLOW_TLV_LEN) as u8;
        b[16..32].copy_from_slice(&src.octets());
        b[32..48].copy_from_slice(&dst.octets());
        b[48..50].copy_from_slice(&source.port().to_be_bytes());
        b[50..52].copy_from_slice(&destination.port().to_be_bytes());
        b[52..56].copy_from_slice(&[0xe0, 0x00, 37, 1]);
        b[56..88].copy_from_slice(TOKEN);
        b[88..92].copy_from_slice(&42u32.to_be_bytes());
        let (parsed, consumed) = parse_flow(&b, true, TOKEN).unwrap();
        assert_eq!(consumed, 92);
        assert_eq!(parsed.source, source);
        assert_eq!(parsed.destination, destination);
        assert_eq!(parsed.uid, 42);
    }

    #[test]
    fn parse_tcp_flow_requires_whole_header_and_zero_reserved() {
        let mut header = ipv4_header("192.168.1.5:40000", "1.1.1.1:443", 7, false);
        let rest = header.split_off(16);
        let mut first = [0u8; 16];
        first.copy_from_slice(&header);
        let parsed = parse_tcp_flow(&first, &rest, TOKEN).expect("valid tcp header");
        assert_eq!(parsed.source, "192.168.1.5:40000".parse().unwrap());
        assert_eq!(parsed.destination, "1.1.1.1:443".parse().unwrap());
        assert_eq!(parsed.uid, 7);
        // Short rest.
        assert!(parse_tcp_flow(&first, &rest[..rest.len() - 1], TOKEN).is_none());
        // Reserved byte must be zero (Go's readFlow checks b[14] != 0).
        let mut bad_first = first;
        bad_first[14] = 9;
        assert!(parse_tcp_flow(&bad_first, &rest, TOKEN).is_none());
        // Rest longer than the IPv6 header max is rejected.
        let mut bad_first = first;
        bad_first[15] = FLOW_TCP_REST_MAX as u8 + 1;
        assert!(parse_tcp_flow(&bad_first, &rest, TOKEN).is_none());
    }

    #[test]
    fn encode_reply_sets_peer_source_client_destination_and_unknown_uid() {
        let peer: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let client: SocketAddr = "192.168.1.5:40000".parse().unwrap();
        let packet = encode_flow_reply(peer, client, b"answer", TOKEN);
        assert_eq!(&packet[..12], &FLOW_SIGNATURE);
        assert_eq!(packet[12], 0x21);
        assert_eq!(packet[13], 0x12); // AF_INET | DGRAM
        assert_eq!(packet[14], 0);
        assert_eq!(packet[15], 52);
        assert_eq!(&packet[16..20], &[1, 1, 1, 1]);
        assert_eq!(&packet[20..24], &[192, 168, 1, 5]);
        assert_eq!(&packet[24..26], &53u16.to_be_bytes());
        assert_eq!(&packet[26..28], &40000u16.to_be_bytes());
        assert_eq!(&packet[28..32], &[0xe0, 0x00, 37, 1]);
        assert_eq!(&packet[32..64], TOKEN);
        assert_eq!(&packet[64..68], &u32::MAX.to_be_bytes());
        assert_eq!(&packet[68..], b"answer");
        // The bridge decodes it; the destination is the client endpoint.
        let (parsed, consumed) = parse_flow(&packet, true, TOKEN).unwrap();
        assert_eq!(consumed, 68);
        assert_eq!(parsed.source, peer);
        assert_eq!(parsed.destination, client);
        assert_eq!(parsed.uid, FLOW_UNKNOWN_UID);
    }

    #[test]
    fn encode_reply_v6_and_mixed_families_zero_destination() {
        let peer6: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
        let client6: SocketAddr = "[2001:db8::5]:40000".parse().unwrap();
        let packet = encode_flow_reply(peer6, client6, b"dns", TOKEN);
        assert_eq!(packet[13], 0x22);
        assert_eq!(packet[15], 76);
        assert_eq!(packet.len(), 92 + 3);
        assert_eq!(
            &packet[16..32],
            &"2001:db8::53".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(
            &packet[32..48],
            &"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&packet[48..50], &53u16.to_be_bytes());
        assert_eq!(&packet[50..52], &40000u16.to_be_bytes());

        // Peer family differs from the client's: the destination address is
        // left zero, while the ports are still written.
        let client4: SocketAddr = "192.168.1.5:40000".parse().unwrap();
        let packet = encode_flow_reply(peer6, client4, b"dns", TOKEN);
        assert_eq!(&packet[32..48], &[0u8; 16]);
        assert_eq!(&packet[50..52], &40000u16.to_be_bytes());
        let (parsed, _) = parse_flow(&packet, true, TOKEN).unwrap();
        assert_eq!(parsed.source, peer6);
        assert_eq!(
            parsed.destination,
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 40000))
        );

        // IPv4-mapped inputs are unmapped, as in Go.
        let mapped: SocketAddr = "[::ffff:1.2.3.4]:53".parse().unwrap();
        let mapped_client: SocketAddr = "[::ffff:10.0.0.5]:1234".parse().unwrap();
        let packet = encode_flow_reply(mapped, mapped_client, b"x", TOKEN);
        assert_eq!(packet[13], 0x12);
        assert_eq!(&packet[16..20], &[1, 2, 3, 4]);
        assert_eq!(&packet[20..24], &[10, 0, 0, 5]);
    }
}
