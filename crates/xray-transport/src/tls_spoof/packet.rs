//! Pure packet building and parsing for TLS spoofing, ported from the Go
//! fork's `tlsspoof/packet.go`, `tcpip.go`, `client_hello.go` and
//! `endpoints.go`.

use std::net::{IpAddr, SocketAddr};

pub(crate) const IPV4_HEADER_LEN: usize = 20;
pub(crate) const IPV6_HEADER_LEN: usize = 40;
pub(crate) const TCP_HEADER_LEN: usize = 20;
pub(crate) const TCP_PROTOCOL: u8 = 6;

#[allow(dead_code)]
pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
#[allow(dead_code)]
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
#[allow(dead_code)]
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
#[allow(dead_code)]
pub(crate) const TCP_FLAG_PSH: u8 = 0x08;
#[allow(dead_code)]
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;

pub(crate) const TCP_OPTION_EOL: u8 = 0;
pub(crate) const TCP_OPTION_NOP: u8 = 1;
pub(crate) const TCP_OPTION_TS: u8 = 8;
pub(crate) const TCP_OPTION_TS_LEN: usize = 10;
const TCP_OPTION_MD5_SIGNATURE: u8 = 19;
const TCP_OPTION_MD5_SIGNATURE_LEN: usize = 18;
const TCP_TIMESTAMP_BACKDATE: u32 = 3_600_000;

pub(crate) const DEFAULT_TTL: u8 = 64;
pub(crate) const DEFAULT_WINDOW_SIZE: u16 = 0xFFFF;

/// IPv4/IPv6 header fields copied into the fake packet.
#[derive(Clone, Copy, Default)]
pub(crate) struct IpHeaderInfo {
    pub(crate) ttl: u8,
    pub(crate) id: u16,
    pub(crate) tos: u8,
    pub(crate) df: bool,
}

pub(crate) struct SpoofPacketInfo {
    pub(crate) seq_num: u32,
    pub(crate) ack_num: u32,
    pub(crate) corrupt: bool,
    pub(crate) options: Vec<u8>,
}

pub(crate) fn random_ip_id() -> u16 {
    loop {
        let id: u16 = rand::random();
        if id != 0 {
            return id;
        }
    }
}

#[allow(dead_code)]
pub(crate) fn fake_ttl(method: super::SpoofMethod, configured: u8, inherited: u8) -> u8 {
    if method == super::SpoofMethod::LowTtl {
        configured
    } else {
        inherited
    }
}

/// The Go fork's `Checksum`: a one's-complement sum over big-endian 16-bit
/// words, folding carries, *not* complemented.
pub(crate) fn checksum(data: &[u8], initial: u16) -> u16 {
    let mut sum = initial as u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum as u16
}

pub(crate) fn pseudo_header_checksum(protocol: u8, src: &[u8], dst: &[u8], total_len: u16) -> u16 {
    let mut sum: u32 = 0;
    for pair in src.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    for pair in dst.chunks_exact(2) {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    sum += protocol as u32;
    sum += total_len as u32;
    while sum > 0xFFFF {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum as u16
}

pub(crate) fn combine_checksum(c1: u16, c2: u16) -> u16 {
    let mut sum = c1 as u32 + c2 as u32;
    while sum > 0xFFFF {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }
    sum as u16
}

fn encode_ts_option(value: u32, ecr: u32, out: &mut [u8]) {
    out[0] = TCP_OPTION_TS;
    out[1] = TCP_OPTION_TS_LEN as u8;
    out[2..6].copy_from_slice(&value.to_be_bytes());
    out[6..10].copy_from_slice(&ecr.to_be_bytes());
}

/// `rewriteTCPOptionTimestamp`: finds the TS option in `tcp_options` and
/// writes `timestamp` into its TSVal field in place.
pub(crate) fn rewrite_tcp_option_timestamp(tcp_options: &mut [u8], timestamp: u32) -> bool {
    let mut i = 0usize;
    while i < tcp_options.len() {
        match tcp_options[i] {
            TCP_OPTION_EOL => return false,
            TCP_OPTION_NOP => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= tcp_options.len() {
            return false;
        }
        let option_len = tcp_options[i + 1] as usize;
        if option_len < 2 || i + option_len > tcp_options.len() {
            return false;
        }
        if tcp_options[i] == TCP_OPTION_TS && option_len == TCP_OPTION_TS_LEN {
            tcp_options[i + 2..i + 6].copy_from_slice(&timestamp.to_be_bytes());
            return true;
        }
        i += option_len;
    }
    false
}

/// `ParseTCPOptions`: returns the TSVal of the timestamp option, if present.
#[allow(dead_code)]
pub(crate) fn parse_tcp_options(options: &[u8]) -> (u32, bool) {
    let mut i = 0usize;
    while i < options.len() {
        match options[i] {
            TCP_OPTION_EOL => break,
            TCP_OPTION_NOP => {
                i += 1;
                continue;
            }
            _ => {}
        }
        if i + 1 >= options.len() {
            break;
        }
        let option_len = options[i + 1] as usize;
        if option_len < 2 || i + option_len > options.len() {
            break;
        }
        if options[i] == TCP_OPTION_TS && option_len == TCP_OPTION_TS_LEN {
            let val = u32::from_be_bytes([
                options[i + 2],
                options[i + 3],
                options[i + 4],
                options[i + 5],
            ]);
            return (val, true);
        }
        i += option_len;
    }
    (0, false)
}

fn build_wrong_timestamp_options(timestamp: u32, tcp_options: Option<&[u8]>) -> Vec<u8> {
    let spoofed = timestamp.saturating_sub(TCP_TIMESTAMP_BACKDATE);
    if let Some(options) = tcp_options {
        let mut rewritten = options.to_vec();
        if rewrite_tcp_option_timestamp(&mut rewritten, spoofed) {
            return rewritten;
        }
    }
    let mut options = vec![0u8; TCP_OPTION_TS_LEN + 2];
    encode_ts_option(spoofed, 0, &mut options);
    options
}

/// `resolveSpoofPacketInfo`: the TCP header fields the method changes.
pub(crate) fn resolve_spoof_packet_info(
    method: super::SpoofMethod,
    send_next: u32,
    receive_next: u32,
    timestamp: u32,
    tcp_options: Option<&[u8]>,
    payload_len: usize,
) -> Result<SpoofPacketInfo, String> {
    let mut info = SpoofPacketInfo {
        seq_num: send_next,
        ack_num: receive_next,
        corrupt: false,
        options: Vec::new(),
    };
    match method {
        super::SpoofMethod::WrongSequence => {
            info.seq_num = send_next.wrapping_sub(payload_len as u32);
        }
        super::SpoofMethod::WrongChecksum => info.corrupt = true,
        super::SpoofMethod::WrongAck => {
            info.ack_num = receive_next.wrapping_sub((DEFAULT_WINDOW_SIZE / 2) as u32);
        }
        super::SpoofMethod::WrongMd5Sig => {
            let mut options = vec![0u8; TCP_OPTION_MD5_SIGNATURE_LEN + 2];
            options[0] = TCP_OPTION_MD5_SIGNATURE;
            options[1] = TCP_OPTION_MD5_SIGNATURE_LEN as u8;
            info.options = options;
        }
        super::SpoofMethod::WrongTimestamp => {
            info.options = build_wrong_timestamp_options(timestamp, tcp_options);
        }
        super::SpoofMethod::LowTtl => {}
        super::SpoofMethod::Decoy222 => {
            return Err("tls_spoof: unknown method decoy222".to_owned());
        }
    }
    Ok(info)
}

fn encode_tcp(
    frame: &mut [u8],
    ip_header_len: usize,
    src: SocketAddr,
    dst: SocketAddr,
    packet: &SpoofPacketInfo,
    payload: &[u8],
) {
    let options_len = packet.options.len();
    let tcp_start = ip_header_len;
    let tcp = &mut frame[tcp_start..];
    tcp[TCP_HEADER_LEN..TCP_HEADER_LEN + options_len].copy_from_slice(&packet.options);
    tcp[TCP_HEADER_LEN + options_len..TCP_HEADER_LEN + options_len + payload.len()]
        .copy_from_slice(payload);
    tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&packet.seq_num.to_be_bytes());
    tcp[8..12].copy_from_slice(&packet.ack_num.to_be_bytes());
    let data_offset = (TCP_HEADER_LEN + options_len) as u8;
    tcp[12] = (data_offset / 4) << 4;
    tcp[13] = TCP_FLAG_ACK | TCP_FLAG_PSH;
    tcp[14..16].copy_from_slice(&DEFAULT_WINDOW_SIZE.to_be_bytes());
    tcp[16] = 0;
    tcp[17] = 0;
    tcp[18..20].copy_from_slice(&0u16.to_be_bytes());

    let (src_bytes, dst_bytes): (Vec<u8>, Vec<u8>) = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (s.octets().to_vec(), d.octets().to_vec()),
        (IpAddr::V6(s), IpAddr::V6(d)) => (s.octets().to_vec(), d.octets().to_vec()),
        _ => unreachable!(),
    };
    let tcp_len = data_offset as u16 + payload.len() as u16;
    let pseudo = pseudo_header_checksum(TCP_PROTOCOL, &src_bytes, &dst_bytes, tcp_len);
    let payload_sum = checksum(payload, 0);
    let tcp_sum = checksum(&frame[tcp_start..], combine_checksum(pseudo, payload_sum));
    let mut tcp_checksum = !tcp_sum;
    if packet.corrupt {
        tcp_checksum ^= 0xFFFF;
    }
    frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_checksum.to_be_bytes());
}

pub(crate) fn build_tcp_segment(
    src: SocketAddr,
    dst: SocketAddr,
    packet: &SpoofPacketInfo,
    ip_info: IpHeaderInfo,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let (src_ip, dst_ip) = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => (IpAddr::V4(s), IpAddr::V4(d)),
        (IpAddr::V6(s), IpAddr::V6(d)) => (IpAddr::V6(s), IpAddr::V6(d)),
        _ => return Err("tls_spoof: mixed IPv4/IPv6 address family".to_owned()),
    };
    let ttl = if ip_info.ttl == 0 {
        DEFAULT_TTL
    } else {
        ip_info.ttl
    };
    let ip_payload_len = TCP_HEADER_LEN + packet.options.len() + payload.len();
    let mut frame = Vec::with_capacity(IPV6_HEADER_LEN + ip_payload_len);
    let ip_header_len = if src_ip.is_ipv4() {
        let id = if ip_info.id == 0 {
            random_ip_id()
        } else {
            ip_info.id
        };
        let total_len = (IPV4_HEADER_LEN + ip_payload_len) as u16;
        let mut header = [0u8; IPV4_HEADER_LEN];
        header[0] = (4 << 4) | 5;
        header[1] = ip_info.tos;
        header[2..4].copy_from_slice(&total_len.to_be_bytes());
        header[4..6].copy_from_slice(&id.to_be_bytes());
        let flags: u16 = if ip_info.df { 0x4000 } else { 0 };
        header[6..8].copy_from_slice(&flags.to_be_bytes());
        header[8] = ttl;
        header[9] = TCP_PROTOCOL;
        if let IpAddr::V4(v4) = src_ip {
            header[12..16].copy_from_slice(&v4.octets());
        }
        if let IpAddr::V4(v4) = dst_ip {
            header[16..20].copy_from_slice(&v4.octets());
        }
        let sum = checksum(&header, 0);
        header[10..12].copy_from_slice(&(!sum).to_be_bytes());
        frame.extend_from_slice(&header);
        IPV4_HEADER_LEN
    } else {
        let mut header = [0u8; IPV6_HEADER_LEN];
        let first = (6u32 << 28) | ((ip_info.tos as u32) << 20);
        header[0..4].copy_from_slice(&first.to_be_bytes());
        header[4..6].copy_from_slice(&(ip_payload_len as u16).to_be_bytes());
        header[6] = TCP_PROTOCOL;
        header[7] = ttl;
        if let IpAddr::V6(v6) = src_ip {
            header[8..24].copy_from_slice(&v6.octets());
        }
        if let IpAddr::V6(v6) = dst_ip {
            header[24..40].copy_from_slice(&v6.octets());
        }
        frame.extend_from_slice(&header);
        IPV6_HEADER_LEN
    };
    frame.resize(ip_header_len + ip_payload_len, 0);
    encode_tcp(&mut frame, ip_header_len, src, dst, packet, payload);
    Ok(frame)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_spoof_frame(
    method: super::SpoofMethod,
    src: SocketAddr,
    dst: SocketAddr,
    send_next: u32,
    receive_next: u32,
    timestamp: u32,
    ip_info: IpHeaderInfo,
    tcp_options: Option<&[u8]>,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let info = resolve_spoof_packet_info(
        method,
        send_next,
        receive_next,
        timestamp,
        tcp_options,
        payload.len(),
    )?;
    build_tcp_segment(src, dst, &info, ip_info, payload)
}

/// `buildSpoofTCPSegment`: a TCP segment without an IP header, for platforms
/// where the kernel synthesises the IP header (macOS/FreeBSD IPv6).
#[allow(dead_code)]
pub(crate) fn build_spoof_tcp_segment(
    method: super::SpoofMethod,
    src: SocketAddr,
    dst: SocketAddr,
    send_next: u32,
    receive_next: u32,
    timestamp: u32,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let info = resolve_spoof_packet_info(
        method,
        send_next,
        receive_next,
        timestamp,
        None,
        payload.len(),
    )?;
    let len = TCP_HEADER_LEN + info.options.len() + payload.len();
    let mut segment = vec![0u8; len];
    encode_tcp(&mut segment, 0, src, dst, &info, payload);
    Ok(segment)
}

// ------------------------------------------------------------ inbound parsing

#[allow(dead_code)]
pub(crate) struct ParsedTcp {
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    #[allow(dead_code)]
    pub(crate) options: Vec<u8>,
    pub(crate) payload_len: usize,
}

/// `parseTCPPacket`: parses an inbound or outbound TCP packet and clones the
/// TCP options.
#[allow(dead_code)]
pub(crate) fn parse_tcp_packet(pkt: &[u8], is_v6: bool) -> Option<ParsedTcp> {
    let (header_len, total_len) = if is_v6 {
        if pkt.len() < IPV6_HEADER_LEN + TCP_HEADER_LEN || pkt[6] != TCP_PROTOCOL {
            return None;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        let mut total = IPV6_HEADER_LEN + payload_len;
        if total == IPV6_HEADER_LEN || total > pkt.len() {
            total = pkt.len();
        }
        (IPV6_HEADER_LEN, total)
    } else {
        if pkt.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN || pkt[9] != TCP_PROTOCOL {
            return None;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < IPV4_HEADER_LEN || ihl + TCP_HEADER_LEN > pkt.len() {
            return None;
        }
        let mut total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total == 0 || total > pkt.len() {
            total = pkt.len();
        }
        (ihl, total)
    };
    let tcp = &pkt[header_len..];
    let tcp_header_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_header_len < TCP_HEADER_LEN || header_len + tcp_header_len > pkt.len() {
        return None;
    }
    if total_len < header_len + tcp_header_len {
        return None;
    }
    Some(ParsedTcp {
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        options: tcp[TCP_HEADER_LEN..tcp_header_len].to_vec(),
        payload_len: total_len - header_len - tcp_header_len,
    })
}

/// `parseInboundTCP`.
#[allow(dead_code)]
pub(crate) fn parse_inbound_tcp(pkt: &[u8], is_v6: bool) -> Option<ParsedTcp> {
    parse_tcp_packet(pkt, is_v6)
}

/// The raw socket sees every inbound TCP packet of the host; keep the ones
/// from `server` to `client`.
#[allow(dead_code)]
pub(crate) fn inbound_tcp_matches_flow(
    pkt: &[u8],
    is_v6: bool,
    server: SocketAddr,
    client: SocketAddr,
) -> bool {
    let (src, dst, src_port, dst_port) = if is_v6 {
        if pkt.len() < IPV6_HEADER_LEN + TCP_HEADER_LEN || pkt[6] != TCP_PROTOCOL {
            return false;
        }
        let src = IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&pkt[8..24]).unwrap(),
        ));
        let dst = IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(&pkt[24..40]).unwrap(),
        ));
        let tcp = &pkt[IPV6_HEADER_LEN..];
        (
            src,
            dst,
            u16::from_be_bytes([tcp[0], tcp[1]]),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        )
    } else {
        if pkt.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN || pkt[9] != TCP_PROTOCOL {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < IPV4_HEADER_LEN || ihl + TCP_HEADER_LEN > pkt.len() {
            return false;
        }
        let src = IpAddr::V4(std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
        let tcp = &pkt[ihl..];
        (
            src,
            dst,
            u16::from_be_bytes([tcp[0], tcp[1]]),
            u16::from_be_bytes([tcp[2], tcp[3]]),
        )
    };
    fn same_ip(a: IpAddr, b: IpAddr) -> bool {
        match (a, b) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a == b,
            (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
            (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
        }
    }
    same_ip(src, server.ip())
        && same_ip(dst, client.ip())
        && src_port == server.port()
        && dst_port == client.port()
}

/// `matchInboundDupAck`: the server answers the out-of-window fake with a
/// pure ACK: `seq == our receiveNext` and `ack == our sendNext`.
#[allow(dead_code)]
pub(crate) fn match_inbound_dup_ack(
    pkt: &[u8],
    is_v6: bool,
    expected_seq: u32,
    expected_ack: u32,
) -> bool {
    let Some(tcp) = parse_inbound_tcp(pkt, is_v6) else {
        return false;
    };
    if tcp.payload_len != 0 {
        return false;
    }
    if tcp.flags & (TCP_FLAG_SYN | TCP_FLAG_RST | TCP_FLAG_FIN) != 0 {
        return false;
    }
    if tcp.flags & TCP_FLAG_ACK == 0 {
        return false;
    }
    tcp.seq == expected_seq && tcp.ack == expected_ack
}

/// `ipHeaderInfoFromPacket`: copies the packet's IP header fields for the
/// fake (Windows). The fake goes on the wire first, so it gets `id - 1`.
#[allow(dead_code)]
pub(crate) fn ip_header_info_from_packet(pkt: &[u8], is_v6: bool) -> IpHeaderInfo {
    if is_v6 {
        IpHeaderInfo {
            ttl: pkt[7],
            tos: ((pkt[0] & 0x0f) << 4) | (pkt[1] >> 4),
            df: false,
            id: 0,
        }
    } else {
        IpHeaderInfo {
            ttl: pkt[8],
            tos: pkt[1],
            df: pkt[6] & 0x40 != 0,
            id: u16::from_be_bytes([pkt[4], pkt[5]]).wrapping_sub(1),
        }
    }
}

// ------------------------------------------------------------ fake ClientHello

/// `isClientHelloRecord`: whether `b` starts with a TLS handshake record
/// carrying a ClientHello (record type 0x16, handshake type 0x01).
pub(crate) fn is_client_hello_record(b: &[u8]) -> bool {
    b.len() >= 6 && b[0] == 0x16 && b[5] == 0x01
}

/// Builds the fake ClientHello with the Go fork's shape: TLS 1.2–1.3,
/// classical key shares only (so the record stays under one MSS), ALPN
/// `h2`/`http/1.1` and SNI set to the decoy name.
pub(crate) fn build_fake_client_hello(sni: &str) -> Result<Vec<u8>, String> {
    use rustls::pki_types::ServerName;
    use std::sync::Arc;

    if sni.is_empty() {
        return Err("tls_spoof: empty sni".to_owned());
    }
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("tls_spoof: tls ClientHello: {error}"))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let name = ServerName::try_from(sni.to_owned())
        .map_err(|error| format!("tls_spoof: tls ClientHello: {error}"))?;
    let mut connection = rustls::ClientConnection::new(Arc::new(config), name)
        .map_err(|error| format!("tls_spoof: tls ClientHello: {error}"))?;
    let mut out = Vec::new();
    connection
        .write_tls(&mut out)
        .map_err(|error| format!("tls_spoof: tls ClientHello: {error}"))?;
    if out.is_empty() {
        return Err("tls_spoof: tls ClientHello not produced".to_owned());
    }
    Ok(out)
}

/// `tcpEndpoints`: unmaps IPv4-mapped IPv6 addresses and requires both ends
/// to share a family.
pub(crate) fn normalized_endpoints(
    local: SocketAddr,
    remote: SocketAddr,
) -> Result<(SocketAddr, SocketAddr), String> {
    let unmap = |addr: SocketAddr| match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        addr => addr,
    };
    let local = unmap(local);
    let remote = unmap(remote);
    if local.is_ipv4() != remote.is_ipv4() {
        return Err("tls_spoof: local/remote address family mismatch".to_owned());
    }
    Ok((local, remote))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_spoof::SpoofMethod;
    use std::net::Ipv4Addr;

    #[test]
    fn checksum_matches_go_reference_values() {
        // RFC 1071 example: header 4500 0073 0000 4000 4011 b861 c0a8 0001 c0a8 00c7.
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(!checksum(&header, 0), 0);
        assert_eq!(checksum(&[0x01], 0), 0x0100);
        assert_eq!(combine_checksum(0xFFFF, 1), 1);
    }

    fn ipv4(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), port)
    }

    #[test]
    fn low_ttl_frame_is_a_valid_ipv4_tcp_ack_psh_with_the_payload() {
        let payload = b"hello";
        let frame = build_spoof_frame(
            SpoofMethod::LowTtl,
            ipv4(40000),
            ipv4(443),
            1000,
            2000,
            0,
            IpHeaderInfo {
                ttl: 5,
                id: 0x1234,
                tos: 0,
                df: true,
            },
            None,
            payload,
        )
        .unwrap();
        assert_eq!(frame[0], 0x45);
        assert_eq!(frame[8], 5);
        assert_eq!(frame[9], 6);
        assert_eq!(
            u16::from_be_bytes([frame[2], frame[3]]) as usize,
            frame.len()
        );
        assert_eq!(!checksum(&frame[..20], 0), 0);
        let tcp = &frame[20..];
        assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), 40000);
        assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), 443);
        assert_eq!(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]), 1000);
        assert_eq!(u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]), 2000);
        assert_eq!(tcp[12], 0x50);
        assert_eq!(tcp[13], TCP_FLAG_ACK | TCP_FLAG_PSH);
        assert_eq!(&tcp[20..], payload);
    }

    #[test]
    fn wrong_methods_adjust_sequence_ack_options_and_checksum() {
        let frame = |method, timestamp| {
            build_spoof_frame(
                method,
                ipv4(40000),
                ipv4(443),
                1000,
                2000,
                timestamp,
                IpHeaderInfo {
                    ttl: 64,
                    id: 1,
                    tos: 0,
                    df: true,
                },
                None,
                b"abc",
            )
            .unwrap()
        };
        let wrong_seq = frame(SpoofMethod::WrongSequence, 0);
        assert_eq!(
            u32::from_be_bytes([wrong_seq[24], wrong_seq[25], wrong_seq[26], wrong_seq[27]]),
            997
        );
        let wrong_ack = frame(SpoofMethod::WrongAck, 0);
        assert_eq!(
            u32::from_be_bytes([wrong_ack[28], wrong_ack[29], wrong_ack[30], wrong_ack[31]]),
            2000u32.wrapping_sub(0x7FFF)
        );
        let wrong_md5 = frame(SpoofMethod::WrongMd5Sig, 0);
        assert_eq!(wrong_md5[20 + 12], (40u8 / 4) << 4);
        assert_eq!(&wrong_md5[40..42], &[19, 18]);
        let wrong_ts = frame(SpoofMethod::WrongTimestamp, 5_000_000);
        assert_eq!(wrong_ts[20 + 12], (32u8 / 4) << 4);
        assert_eq!(&wrong_ts[40..42], &[8, 10]);
        assert_eq!(
            u32::from_be_bytes([wrong_ts[42], wrong_ts[43], wrong_ts[44], wrong_ts[45]]),
            5_000_000 - 3_600_000
        );
        let valid = frame(SpoofMethod::LowTtl, 0);
        let bad_checksum = frame(SpoofMethod::WrongChecksum, 0);
        assert_ne!(&valid[36..38], &bad_checksum[36..38]);
        assert_eq!(&valid[20..36], &bad_checksum[20..36]);
    }

    #[test]
    fn wrong_timestamp_rewrites_the_real_packets_ts_option() {
        let mut options = vec![1, 1, 8, 10];
        options.extend_from_slice(&100u32.to_be_bytes());
        options.extend_from_slice(&200u32.to_be_bytes());
        let info = resolve_spoof_packet_info(
            SpoofMethod::WrongTimestamp,
            1000,
            2000,
            5_000_000,
            Some(&options),
            0,
        )
        .unwrap();
        assert_eq!(info.options.len(), options.len());
        assert_eq!(
            u32::from_be_bytes([
                info.options[4],
                info.options[5],
                info.options[6],
                info.options[7]
            ]),
            5_000_000 - 3_600_000
        );
        assert_eq!(
            u32::from_be_bytes([
                info.options[8],
                info.options[9],
                info.options[10],
                info.options[11]
            ]),
            200
        );
        assert_eq!(parse_tcp_options(&info.options).0, 5_000_000 - 3_600_000);
    }

    fn build_test_ipv4_tcp(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; IPV4_HEADER_LEN + TCP_HEADER_LEN + payload_len];
        let total = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = TCP_PROTOCOL;
        if let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) {
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
        }
        let sum = checksum(&pkt[..IPV4_HEADER_LEN], 0);
        pkt[10..12].copy_from_slice(&(!sum).to_be_bytes());
        let tcp = &mut pkt[IPV4_HEADER_LEN..];
        tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&0xFFFFu16.to_be_bytes());
        pkt
    }

    #[test]
    fn inbound_dup_ack_matching_requires_pure_ack_for_the_flow() {
        let server = ipv4(443);
        let client = ipv4(40000);
        let dup = build_test_ipv4_tcp(server, client, 1000, 2000, TCP_FLAG_ACK, 0);
        assert!(match_inbound_dup_ack(&dup, false, 1000, 2000));
        assert!(!match_inbound_dup_ack(&dup, false, 1001, 2000));
        assert!(inbound_tcp_matches_flow(&dup, false, server, client));
        assert!(!inbound_tcp_matches_flow(&dup, false, client, server));
        for (flags, payload) in [
            (TCP_FLAG_PSH, 0),
            (TCP_FLAG_ACK | TCP_FLAG_SYN, 0),
            (TCP_FLAG_ACK | TCP_FLAG_RST, 0),
            (TCP_FLAG_ACK | TCP_FLAG_FIN, 0),
            (TCP_FLAG_ACK, 4),
        ] {
            let pkt = build_test_ipv4_tcp(server, client, 1000, 2000, flags, payload);
            assert!(!match_inbound_dup_ack(&pkt, false, 1000, 2000));
        }
        let truncated = &dup[..10];
        assert!(!match_inbound_dup_ack(truncated, false, 1000, 2000));
    }

    #[test]
    fn build_tcp_segment_realistic_ip_header_and_defaults() {
        let src: SocketAddr = "198.51.100.9:50000".parse().unwrap();
        let dst: SocketAddr = "203.0.113.5:443".parse().unwrap();
        let frame = build_spoof_frame(
            SpoofMethod::WrongSequence,
            src,
            dst,
            2000,
            1000,
            0,
            IpHeaderInfo {
                ttl: 55,
                id: 0xABCD,
                tos: 0x10,
                df: true,
            },
            None,
            b"hello",
        )
        .unwrap();
        assert_eq!(frame[8], 55);
        assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 0xABCD);
        assert_eq!(frame[1], 0x10);
        assert_eq!(frame[6] & 0x40, 0x40);
        assert_eq!(checksum(&frame[..IPV4_HEADER_LEN], 0), 0xFFFF);

        let frame = build_spoof_frame(
            SpoofMethod::WrongSequence,
            src,
            dst,
            2000,
            1000,
            0,
            IpHeaderInfo::default(),
            None,
            b"x",
        )
        .unwrap();
        assert_eq!(frame[8], DEFAULT_TTL);
        assert_ne!(u16::from_be_bytes([frame[4], frame[5]]), 0);
    }

    #[test]
    fn build_tcp_segment_ipv6_traffic_class_hop_limit() {
        let src: SocketAddr = "[2001:db8::9]:50000".parse().unwrap();
        let dst: SocketAddr = "[2001:db8::5]:443".parse().unwrap();
        let frame = build_spoof_frame(
            SpoofMethod::WrongSequence,
            src,
            dst,
            2000,
            1000,
            0,
            IpHeaderInfo {
                ttl: 40,
                tos: 0x20,
                id: 0,
                df: false,
            },
            None,
            b"hi",
        )
        .unwrap();
        assert_eq!(frame[7], 40);
        assert_eq!((frame[0] >> 4), 6);
        let traffic_class =
            (u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) >> 20) & 0xff;
        assert_eq!(traffic_class, 0x20);
        let segment =
            build_spoof_tcp_segment(SpoofMethod::LowTtl, src, dst, 2000, 1000, 0, b"hi").unwrap();
        assert_eq!(segment.len(), TCP_HEADER_LEN + 2);
        assert_eq!(&segment[20..], b"hi");
    }

    #[test]
    fn fake_client_hello_names_the_decoy_sni_and_fits_one_segment() {
        let hello = build_fake_client_hello("www.speedtest.net").unwrap();
        assert!(is_client_hello_record(&hello));
        let needle = b"www.speedtest.net";
        assert!(hello.windows(needle.len()).any(|window| window == needle));
        assert!(hello.len() < 1400, "ClientHello is {} bytes", hello.len());
        assert!(build_fake_client_hello("").is_err());
    }

    #[test]
    fn fake_ttl_uses_configured_only_for_low_ttl() {
        assert_eq!(fake_ttl(SpoofMethod::LowTtl, 3, 64), 3);
        assert_eq!(fake_ttl(SpoofMethod::WrongSequence, 3, 64), 64);
    }

    #[test]
    fn ip_header_info_copies_tos_ttl_df_and_previous_id() {
        let mut v4 = [0u8; 20];
        v4[1] = 0x28; // TOS
        v4[4..6].copy_from_slice(&7u16.to_be_bytes());
        v4[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        v4[8] = 63;
        let info = ip_header_info_from_packet(&v4, false);
        assert_eq!(info.tos, 0x28);
        assert_eq!(info.ttl, 63);
        assert!(info.df);
        assert_eq!(info.id, 6);
        // id wraps around to 65535 like Go's uint16 subtraction.
        v4[4..6].copy_from_slice(&0u16.to_be_bytes());
        v4[6..8].copy_from_slice(&0u16.to_be_bytes());
        let info = ip_header_info_from_packet(&v4, false);
        assert!(!info.df);
        assert_eq!(info.id, u16::MAX);

        let mut v6 = [0u8; 40];
        v6[0] = 0x6b; // version 6, traffic class 0xab...
        v6[1] = 0xc0; // ...low nibble 0xb, hop limit below
        v6[7] = 55;
        let info = ip_header_info_from_packet(&v6, true);
        assert_eq!(info.tos, 0xbc);
        assert_eq!(info.ttl, 55);
        assert!(!info.df);
        assert_eq!(info.id, 0);
    }
}
