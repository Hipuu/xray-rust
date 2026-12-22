//! Magic V2Ray fork SNI spoofing (`tlsSettings.spoof`, `spoofMethod`,
//! `spoofCount`, `spoofTTL`), ported from the Go fork's
//! `transport/internet/tls/tlsspoof` raw-socket path (Linux/Android).
//!
//! Before the real TLS handshake, a fake ClientHello naming `spoof` is sent
//! as a raw TCP packet built to look like part of the connection: the
//! `wrong-*` methods corrupt it so the server drops it, while `low-ttl` sends
//! a valid packet with a small IP TTL so middleboxes close to the device see
//! the decoy SNI but the packet expires before the server. The real
//! handshake then proceeds through the normal stream. `decoy222` (which works
//! without raw sockets) is not implemented here yet and fails the connection
//! with a clear error instead of silently connecting without spoofing.

use std::io;

use crate::{BoxedTransportStream, TlsSpoofConfig, TransportError};

/// `tls_spoof` errors are dial-time TLS errors, as in the Go fork where
/// `WrapWithSpoof` returns them to the transport dialer.
fn spoof_error(message: String) -> TransportError {
    TransportError::Tls(io::Error::other(message))
}

const METHOD_WRONG_SEQUENCE: &str = "wrong-sequence";
const METHOD_WRONG_CHECKSUM: &str = "wrong-checksum";
const METHOD_WRONG_ACKNOWLEDGMENT: &str = "wrong-ack";
const METHOD_WRONG_MD5_SIGNATURE: &str = "wrong-md5";
const METHOD_WRONG_TIMESTAMP: &str = "wrong-timestamp";
const METHOD_LOW_TTL: &str = "low-ttl";
const METHOD_DECOY222: &str = "decoy222";

/// What `low-ttl` falls back to when no TTL is configured and the hop count
/// cannot be measured (the Go fork's `DefaultLowTTL`).
const DEFAULT_LOW_TTL: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpoofMethod {
    WrongSequence,
    WrongChecksum,
    WrongAck,
    WrongMd5Sig,
    WrongTimestamp,
    LowTtl,
    Decoy222,
}

#[derive(Clone, Debug)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) struct SpoofOptions {
    pub(crate) fake_sni: String,
    pub(crate) method: SpoofMethod,
    pub(crate) count: u32,
    pub(crate) ttl: u8,
}

fn parse_method(method: &str) -> Result<SpoofMethod, String> {
    Ok(match method {
        "" | METHOD_WRONG_SEQUENCE => SpoofMethod::WrongSequence,
        METHOD_WRONG_CHECKSUM => SpoofMethod::WrongChecksum,
        METHOD_WRONG_ACKNOWLEDGMENT => SpoofMethod::WrongAck,
        METHOD_WRONG_MD5_SIGNATURE => SpoofMethod::WrongMd5Sig,
        METHOD_WRONG_TIMESTAMP => SpoofMethod::WrongTimestamp,
        METHOD_LOW_TTL => SpoofMethod::LowTtl,
        METHOD_DECOY222 => SpoofMethod::Decoy222,
        other => return Err(format!("tls_spoof: unknown method: {other}")),
    })
}

/// Validates `spoofTTL` as the Go fork's `ParseTTL` does.
fn parse_ttl(method: SpoofMethod, ttl: i32) -> Result<u8, String> {
    if !(0..=255).contains(&ttl) {
        return Err(format!(
            "tls_spoof: spoofTTL must be between 1 and 255, got {ttl}"
        ));
    }
    if method == SpoofMethod::Decoy222 {
        return Ok(ttl as u8);
    }
    if method != SpoofMethod::LowTtl {
        if ttl != 0 {
            return Err(
                "tls_spoof: spoofTTL is only used by the low-ttl and decoy222 methods".to_owned(),
            );
        }
        return Ok(0);
    }
    Ok(ttl as u8)
}

/// The Go fork's `ParseOptions` + `WrapWithSpoof` validation. `Ok(None)`
/// means spoofing is disabled.
pub(crate) fn validate_options(
    spoof: &TlsSpoofConfig,
    server_name: &str,
) -> Result<Option<SpoofOptions>, String> {
    let spoof_sni = spoof.spoof.as_str();
    if spoof_sni.is_empty() {
        if !spoof.method.is_empty() {
            return Err("tls_spoof: spoof_method requires spoof".to_owned());
        }
        return Ok(None);
    }
    if spoof_sni.parse::<std::net::IpAddr>().is_ok() {
        return Err("tls_spoof: IP-literal server names are not allowed".to_owned());
    }
    let method = parse_method(&spoof.method)?;
    if server_name.is_empty() {
        return Err("tls_spoof: requires a TLS server name (SNI)".to_owned());
    }
    if server_name.parse::<std::net::IpAddr>().is_ok() {
        return Err("tls_spoof: cannot spoof when server name is an IP literal".to_owned());
    }
    if spoof_sni.eq_ignore_ascii_case(server_name) {
        return Err("tls_spoof: spoof must differ from server_name".to_owned());
    }
    let ttl = parse_ttl(method, spoof.ttl)?;
    if method == SpoofMethod::Decoy222 {
        return Err(
            "tls_spoof: decoy222 is not supported yet by this engine; use low-ttl or a wrong-* method"
                .to_owned(),
        );
    }
    let count = if spoof.count > 0 {
        spoof.count as u32
    } else {
        1
    };
    // With no configured TTL the Go fork measures the hop count and falls
    // back to DefaultLowTTL (3); the measurement is not ported here, so the
    // same fallback value is used.
    let ttl = if method == SpoofMethod::LowTtl && ttl == 0 {
        DEFAULT_LOW_TTL
    } else {
        ttl
    };
    Ok(Some(SpoofOptions {
        fake_sni: spoof_sni.to_owned(),
        method,
        count,
        ttl,
    }))
}

/// Wraps `stream` with TLS spoofing when `spoof` enables it.
pub(crate) fn wrap_with_spoof(
    stream: BoxedTransportStream,
    spoof: &TlsSpoofConfig,
    server_name: &str,
) -> Result<BoxedTransportStream, TransportError> {
    let Some(options) = validate_options(spoof, server_name).map_err(spoof_error)? else {
        return Ok(stream);
    };
    imp::wrap(stream, options).map_err(spoof_error)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use super::*;

    use std::io::IoSlice;
    use std::net::{IpAddr, SocketAddr};
    use std::os::unix::io::RawFd;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use crate::{TcpSocketInfo, TransportStream};

    const IPV4_HEADER_LEN: usize = 20;
    const IPV6_HEADER_LEN: usize = 40;
    const TCP_HEADER_LEN: usize = 20;
    const TCP_PROTOCOL: u8 = 6;

    const TCP_FLAG_FIN: u8 = 0x01;
    const TCP_FLAG_SYN: u8 = 0x02;
    const TCP_FLAG_RST: u8 = 0x04;
    const TCP_FLAG_PSH: u8 = 0x08;
    const TCP_FLAG_ACK: u8 = 0x10;

    const TCP_OPTION_TS: u8 = 8;
    const TCP_OPTION_TS_LEN: usize = 10;
    const TCP_OPTION_MD5_SIGNATURE: u8 = 19;
    const TCP_OPTION_MD5_SIGNATURE_LEN: usize = 18;
    const TCP_TIMESTAMP_BACKDATE: u32 = 3_600_000;

    const DEFAULT_TTL: u8 = 64;
    const DEFAULT_WINDOW_SIZE: u16 = 0xFFFF;

    // Linux TCP socket options used for the sequence-number read and raw
    // sending: `include/net/tcp.h` / `uapi/linux/tcp.h`, not exported by the
    // libc crate.
    const TCP_REPAIR: libc::c_int = 19;
    const TCP_REPAIR_QUEUE: libc::c_int = 20;
    const TCP_QUEUE_SEQ: libc::c_int = 21;
    const TCP_TIMESTAMP: libc::c_int = 24;
    const TCP_RECV_QUEUE: libc::c_int = 1;
    const TCP_SEND_QUEUE: libc::c_int = 2;
    const TCP_REPAIR_OFF: libc::c_int = 0;
    const TCP_REPAIR_ON: libc::c_int = 1;

    /// The raw socket destination address.
    #[derive(Clone, Copy)]
    enum RawTarget {
        V4(libc::sockaddr_in),
        V6(libc::sockaddr_in6),
    }

    /// IPv4/IPv6 header fields copied into the fake packet.
    #[derive(Clone, Copy)]
    struct IpHeaderInfo {
        ttl: u8,
        id: u16,
        tos: u8,
        df: bool,
    }

    struct SpoofPacketInfo {
        seq_num: u32,
        ack_num: u32,
        corrupt: bool,
        options: Vec<u8>,
    }

    fn random_ip_id() -> u16 {
        loop {
            let id: u16 = rand::random();
            if id != 0 {
                return id;
            }
        }
    }

    fn fake_ttl(method: SpoofMethod, configured: u8, inherited: u8) -> u8 {
        if method == SpoofMethod::LowTtl {
            configured
        } else {
            inherited
        }
    }

    // ------------------------------------------------------------ socket syscalls

    fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value and len are valid for the duration of the call.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(value)
        }
    }

    fn setsockopt_int(
        fd: RawFd,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: value is a valid c_int for the duration of the call.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn open_raw_socket(dst: SocketAddr) -> Result<(RawFd, RawTarget, libc::socklen_t), String> {
        // SAFETY: plain socket/setsockopt calls with valid arguments; every
        // opened descriptor is closed on the error paths.
        unsafe {
            match dst {
                SocketAddr::V4(v4) => {
                    let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP);
                    if fd < 0 {
                        return Err(format!(
                            "tls_spoof: open AF_INET SOCK_RAW: {}",
                            io::Error::last_os_error()
                        ));
                    }
                    if let Err(error) = setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_HDRINCL, 1) {
                        libc::close(fd);
                        return Err(format!("tls_spoof: set IP_HDRINCL: {error}"));
                    }
                    let mut addr: libc::sockaddr_in = std::mem::zeroed();
                    addr.sin_family = libc::AF_INET as libc::sa_family_t;
                    addr.sin_port = v4.port().to_be();
                    addr.sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    };
                    Ok((
                        fd,
                        RawTarget::V4(addr),
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    ))
                }
                SocketAddr::V6(v6) => {
                    let fd = libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_TCP);
                    if fd < 0 {
                        return Err(format!(
                            "tls_spoof: open AF_INET6 SOCK_RAW: {}",
                            io::Error::last_os_error()
                        ));
                    }
                    if let Err(error) =
                        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL, 1)
                    {
                        libc::close(fd);
                        return Err(format!("tls_spoof: set IPV6_HDRINCL: {error}"));
                    }
                    let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    // Linux raw IPv6 sockets read sin6_port as the next-header
                    // protocol; 0 keeps sendto happy with IPV6_HDRINCL and the
                    // destination comes from the IPv6 header.
                    addr.sin6_port = 0;
                    addr.sin6_flowinfo = 0;
                    addr.sin6_addr = libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    };
                    addr.sin6_scope_id = 0;
                    Ok((
                        fd,
                        RawTarget::V6(addr),
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    ))
                }
            }
        }
    }

    fn send_raw(
        fd: RawFd,
        frame: &[u8],
        target: &RawTarget,
        sockaddr_len: libc::socklen_t,
    ) -> io::Result<()> {
        let addr: *const libc::sockaddr = match target {
            RawTarget::V4(addr) => addr as *const libc::sockaddr_in as *const libc::sockaddr,
            RawTarget::V6(addr) => addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
        };
        // SAFETY: frame and addr are valid for the duration of the call.
        let n = unsafe {
            libc::sendto(
                fd,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                addr,
                sockaddr_len,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else if n as usize != frame.len() {
            Err(io::Error::new(io::ErrorKind::WriteZero, "short raw sendto"))
        } else {
            Ok(())
        }
    }

    // ------------------------------------------------------------ packet building

    /// The Go fork's `Checksum`: a one's-complement sum over big-endian
    /// 16-bit words, folding carries, *not* complemented.
    fn checksum(data: &[u8], initial: u16) -> u16 {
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

    fn pseudo_header_checksum(protocol: u8, src: &[u8], dst: &[u8], total_len: u16) -> u16 {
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

    fn combine_checksum(c1: u16, c2: u16) -> u16 {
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

    /// `resolveSpoofPacketInfo`: the TCP header fields the method changes.
    fn resolve_spoof_packet_info(
        method: SpoofMethod,
        send_next: u32,
        receive_next: u32,
        timestamp: u32,
        payload_len: usize,
    ) -> Result<SpoofPacketInfo, String> {
        let mut info = SpoofPacketInfo {
            seq_num: send_next,
            ack_num: receive_next,
            corrupt: false,
            options: Vec::new(),
        };
        match method {
            SpoofMethod::WrongSequence => {
                info.seq_num = send_next.wrapping_sub(payload_len as u32);
            }
            SpoofMethod::WrongChecksum => info.corrupt = true,
            SpoofMethod::WrongAck => {
                info.ack_num = receive_next.wrapping_sub((DEFAULT_WINDOW_SIZE / 2) as u32);
            }
            SpoofMethod::WrongMd5Sig => {
                let mut options = vec![0u8; TCP_OPTION_MD5_SIGNATURE_LEN + 2];
                options[0] = TCP_OPTION_MD5_SIGNATURE;
                options[1] = TCP_OPTION_MD5_SIGNATURE_LEN as u8;
                info.options = options;
            }
            SpoofMethod::WrongTimestamp => {
                // The fake hello carries no TCP options of its own, so
                // `rewriteTCPOptionTimestamp(nil, ..)` misses and a fresh
                // timestamp option is appended, as in the Go fork.
                let spoofed = if timestamp > TCP_TIMESTAMP_BACKDATE {
                    timestamp - TCP_TIMESTAMP_BACKDATE
                } else {
                    0
                };
                let mut options = vec![0u8; TCP_OPTION_TS_LEN + 2];
                encode_ts_option(spoofed, 0, &mut options);
                info.options = options;
            }
            SpoofMethod::LowTtl => {}
            SpoofMethod::Decoy222 => {
                return Err("tls_spoof: unknown method decoy222".to_owned());
            }
        }
        Ok(info)
    }

    fn build_spoof_frame(
        method: SpoofMethod,
        src: SocketAddr,
        dst: SocketAddr,
        send_next: u32,
        receive_next: u32,
        timestamp: u32,
        ip_info: IpHeaderInfo,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let info =
            resolve_spoof_packet_info(method, send_next, receive_next, timestamp, payload.len())?;
        build_tcp_segment(src, dst, &info, ip_info, payload)
    }

    fn build_tcp_segment(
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
            // header[10..12] stays zero for the checksum calculation.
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

        let tcp_start = ip_header_len;
        frame.resize(ip_header_len + ip_payload_len, 0);
        let tcp = &mut frame[tcp_start..];
        tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&packet.seq_num.to_be_bytes());
        tcp[8..12].copy_from_slice(&packet.ack_num.to_be_bytes());
        let data_offset = (TCP_HEADER_LEN + packet.options.len()) as u8;
        tcp[12] = (data_offset / 4) << 4;
        tcp[13] = TCP_FLAG_ACK | TCP_FLAG_PSH;
        tcp[14..16].copy_from_slice(&DEFAULT_WINDOW_SIZE.to_be_bytes());
        tcp[16] = 0;
        tcp[17] = 0;
        tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
        tcp[TCP_HEADER_LEN..TCP_HEADER_LEN + packet.options.len()].copy_from_slice(&packet.options);
        tcp[TCP_HEADER_LEN + packet.options.len()..].copy_from_slice(payload);

        let (src_bytes, dst_bytes): (Vec<u8>, Vec<u8>) = match (src_ip, dst_ip) {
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
        Ok(frame)
    }

    // ------------------------------------------------------------ inbound parsing

    struct InboundTcp {
        seq: u32,
        ack: u32,
        flags: u8,
        payload_len: usize,
    }

    fn parse_inbound_tcp(packet: &[u8], is_v6: bool) -> Option<InboundTcp> {
        let (header_len, total_len) = if is_v6 {
            if packet.len() < IPV6_HEADER_LEN + TCP_HEADER_LEN {
                return None;
            }
            if packet[6] != TCP_PROTOCOL {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let mut total = IPV6_HEADER_LEN + payload_len;
            if payload_len == 0 || total > packet.len() {
                total = packet.len();
            }
            (IPV6_HEADER_LEN, total)
        } else {
            if packet.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN {
                return None;
            }
            if packet[9] != TCP_PROTOCOL {
                return None;
            }
            let ihl = ((packet[0] & 0x0F) as usize) * 4;
            if ihl < IPV4_HEADER_LEN || ihl + TCP_HEADER_LEN > packet.len() {
                return None;
            }
            let mut total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total == 0 || total > packet.len() {
                total = packet.len();
            }
            (ihl, total)
        };
        let tcp = &packet[header_len..];
        let tcp_header_len = ((tcp[12] >> 4) as usize) * 4;
        if tcp_header_len < TCP_HEADER_LEN || header_len + tcp_header_len > packet.len() {
            return None;
        }
        if total_len < header_len + tcp_header_len {
            return None;
        }
        Some(InboundTcp {
            seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            flags: tcp[13],
            payload_len: total_len - header_len - tcp_header_len,
        })
    }

    /// The raw socket sees every inbound TCP packet of the host; keep the
    /// ones from `server` to `client`.
    fn inbound_tcp_matches_flow(
        packet: &[u8],
        is_v6: bool,
        server: SocketAddr,
        client: SocketAddr,
    ) -> bool {
        if is_v6 {
            if packet.len() < IPV6_HEADER_LEN + TCP_HEADER_LEN || packet[6] != TCP_PROTOCOL {
                return false;
            }
            let src = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[8..24]).unwrap(),
            ));
            let dst = IpAddr::V6(std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(&packet[24..40]).unwrap(),
            ));
            let tcp = &packet[IPV6_HEADER_LEN..];
            return src == server.ip()
                && dst == client.ip()
                && u16::from_be_bytes([tcp[0], tcp[1]]) == server.port()
                && u16::from_be_bytes([tcp[2], tcp[3]]) == client.port();
        }
        if packet.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN || packet[9] != TCP_PROTOCOL {
            return false;
        }
        let ihl = ((packet[0] & 0x0F) as usize) * 4;
        if ihl < IPV4_HEADER_LEN || ihl + TCP_HEADER_LEN > packet.len() {
            return false;
        }
        let src = IpAddr::V4(std::net::Ipv4Addr::new(
            packet[12], packet[13], packet[14], packet[15],
        ));
        let dst = IpAddr::V4(std::net::Ipv4Addr::new(
            packet[16], packet[17], packet[18], packet[19],
        ));
        let tcp = &packet[ihl..];
        src == server.ip()
            && dst == client.ip()
            && u16::from_be_bytes([tcp[0], tcp[1]]) == server.port()
            && u16::from_be_bytes([tcp[2], tcp[3]]) == client.port()
    }

    /// The server answers an out-of-window fake with a pure ACK:
    /// `seq == our receiveNext` and `ack == our sendNext`.
    fn match_inbound_dup_ack(
        packet: &[u8],
        is_v6: bool,
        expected_seq: u32,
        expected_ack: u32,
    ) -> bool {
        let Some(tcp) = parse_inbound_tcp(packet, is_v6) else {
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

    // ------------------------------------------------------------ fake ClientHello

    /// Builds the fake ClientHello with the Go fork's shape: TLS 1.2–1.3,
    /// classical key shares only (so the record stays under one MSS), ALPN
    /// `h2`/`http/1.1` and SNI set to the decoy name.
    fn build_fake_client_hello(sni: &str) -> Result<Vec<u8>, String> {
        use rustls::pki_types::ServerName;
        use std::sync::Arc;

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

    // ------------------------------------------------------------ connection state

    struct SpoofConn {
        method: SpoofMethod,
        src: SocketAddr,
        dst: SocketAddr,
        info: TcpSocketInfo,
        raw_fd: RawFd,
        target: RawTarget,
        sockaddr_len: libc::socklen_t,
        send_next: u32,
        receive_next: u32,
        timestamp: u32,
        ttl: u8,
        configured_ttl: u8,
        fake_sni: String,
        fake_hello: Vec<u8>,
        injection_count: u32,
        max_injections: u32,
        confirm: bool,
    }

    impl Drop for SpoofConn {
        fn drop(&mut self) {
            self.close();
        }
    }

    impl SpoofConn {
        fn new(
            info: TcpSocketInfo,
            src: SocketAddr,
            dst: SocketAddr,
            options: SpoofOptions,
            fake_hello: Vec<u8>,
        ) -> Result<Self, String> {
            let (raw_fd, target, sockaddr_len) = open_raw_socket(dst)?;
            let max_injections = options.count.max(1);
            Ok(Self {
                method: options.method,
                src,
                dst,
                info,
                raw_fd,
                target,
                sockaddr_len,
                send_next: 0,
                receive_next: 0,
                timestamp: 0,
                ttl: 0,
                configured_ttl: options.ttl,
                fake_sni: options.fake_sni,
                fake_hello,
                injection_count: 0,
                max_injections,
                confirm: options.method == SpoofMethod::WrongSequence,
            })
        }

        fn close(&mut self) {
            if self.raw_fd >= 0 {
                // SAFETY: raw_fd is an open descriptor owned by this struct.
                unsafe { libc::close(self.raw_fd) };
                self.raw_fd = -1;
            }
        }

        /// Puts the socket briefly into `TCP_REPAIR` to read `snd_nxt` and
        /// `rcv_nxt` from the kernel; needs CAP_NET_ADMIN (xray keeps all
        /// ambient capabilities). Mirrors `linuxSpoofer.loadSequenceNumbers`.
        fn load_sequence_numbers(&mut self) -> Result<(), String> {
            let fd = self.info.fd;
            let is_v4 = self.src.is_ipv4();
            let inherited = if is_v4 {
                getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL)
                    .ok()
                    .filter(|ttl| *ttl > 0)
                    .map(|ttl| ttl as u8)
                    .unwrap_or(0)
            } else {
                getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
                    .ok()
                    .filter(|hops| *hops > 0)
                    .map(|hops| hops as u8)
                    .unwrap_or(0)
            };
            self.ttl = inherited;

            if self.method == SpoofMethod::WrongTimestamp {
                let timestamp = getsockopt_int(fd, libc::IPPROTO_TCP, TCP_TIMESTAMP)
                    .map_err(|error| format!("tls_spoof: read timestamp: {error}"))?;
                self.timestamp = timestamp as u32;
            }

            setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR, TCP_REPAIR_ON).map_err(|error| {
                format!("tls_spoof: enter TCP_REPAIR (need CAP_NET_ADMIN): {error}")
            })?;
            let read = (|| -> Result<(u32, u32), String> {
                setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE)
                    .map_err(|error| format!("tls_spoof: select TCP_SEND_QUEUE: {error}"))?;
                let send = getsockopt_int(fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ)
                    .map_err(|error| format!("tls_spoof: read send queue sequence: {error}"))?;
                setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR_QUEUE, TCP_RECV_QUEUE)
                    .map_err(|error| format!("tls_spoof: select TCP_RECV_QUEUE: {error}"))?;
                let receive = getsockopt_int(fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ)
                    .map_err(|error| format!("tls_spoof: read recv queue sequence: {error}"))?;
                Ok((send as u32, receive as u32))
            })();
            let off = setsockopt_int(fd, libc::IPPROTO_TCP, TCP_REPAIR, TCP_REPAIR_OFF)
                .map_err(|error| format!("tls_spoof: leave TCP_REPAIR: {error}"));
            match (read, off) {
                (Ok((send, receive)), Ok(())) => {
                    self.send_next = send;
                    self.receive_next = receive;
                    self.ttl = fake_ttl(self.method, self.configured_ttl, self.ttl);
                    Ok(())
                }
                (Err(primary), Ok(())) => Err(primary),
                (Err(primary), Err(off)) => Err(format!("{primary}; also {off}")),
                (Ok(_), Err(off)) => Err(off),
            }
        }

        fn inject(&self) -> Result<(), String> {
            let ip_info = IpHeaderInfo {
                ttl: if self.ttl == 0 { DEFAULT_TTL } else { self.ttl },
                id: random_ip_id(),
                tos: 0,
                df: self.src.is_ipv4(),
            };
            let frame = build_spoof_frame(
                self.method,
                self.src,
                self.dst,
                self.send_next,
                self.receive_next,
                self.timestamp,
                ip_info,
                &self.fake_hello,
            )?;
            send_raw(self.raw_fd, &frame, &self.target, self.sockaddr_len)
                .map_err(|error| format!("tls_spoof: sendto raw socket: {error}"))
        }

        /// Waits for the duplicate ACK the server sends when the fake
        /// `wrong-sequence` packet is out of window; gives up after two
        /// seconds (the Go `defaultConfirmTimeout`) and lets the connection
        /// continue, as the default passthrough fallback does.
        fn confirm_fake_dropped(&mut self) -> Result<(), String> {
            if !self.confirm || !self.src.is_ipv4() {
                return Ok(());
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buf = [0u8; IPV4_HEADER_LEN + 60 + TCP_HEADER_LEN + 40];
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(());
                }
                let remaining = deadline - now;
                let tv = libc::timeval {
                    tv_sec: remaining.as_secs() as libc::time_t,
                    tv_usec: remaining.subsec_micros() as libc::suseconds_t,
                };
                // SAFETY: tv is a valid timeval for the duration of the call.
                let rc = unsafe {
                    libc::setsockopt(
                        self.raw_fd,
                        libc::SOL_SOCKET,
                        libc::SO_RCVTIMEO,
                        &tv as *const libc::timeval as *const libc::c_void,
                        std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(format!(
                        "tls_spoof: set SO_RCVTIMEO: {}",
                        io::Error::last_os_error()
                    ));
                }
                // SAFETY: buf is writable and passed with its length.
                let n = unsafe {
                    libc::recvfrom(
                        self.raw_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(libc::EINTR) => continue,
                        Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                            return Ok(())
                        }
                        _ => return Err(format!("tls_spoof: recvfrom raw socket: {error}")),
                    }
                }
                let packet = &buf[..n as usize];
                if !inbound_tcp_matches_flow(packet, false, self.dst, self.src) {
                    continue;
                }
                if match_inbound_dup_ack(packet, false, self.receive_next, self.send_next) {
                    return Ok(());
                }
            }
        }

        fn rearm(&mut self) -> Result<(), String> {
            // Build a fresh spoofer (current sequence numbers) before touching
            // self, as the Go `rearm` leaves the Conn untouched on failure.
            let fake_hello = build_fake_client_hello(&self.fake_sni)?;
            let (raw_fd, target, sockaddr_len) = open_raw_socket(self.dst)?;
            let mut fresh = SpoofConn {
                method: self.method,
                src: self.src,
                dst: self.dst,
                info: self.info,
                raw_fd,
                target,
                sockaddr_len,
                send_next: 0,
                receive_next: 0,
                timestamp: 0,
                ttl: 0,
                configured_ttl: self.configured_ttl,
                fake_sni: self.fake_sni.clone(),
                fake_hello,
                injection_count: 0,
                max_injections: self.max_injections,
                confirm: self.confirm,
            };
            if let Err(error) = fresh.load_sequence_numbers() {
                fresh.close();
                return Err(error);
            }
            let old = std::mem::replace(self, fresh);
            drop(old);
            Ok(())
        }
    }

    fn is_client_hello_record(bytes: &[u8]) -> bool {
        bytes.len() >= 6 && bytes[0] == 0x16 && bytes[5] == 0x01
    }

    pub(super) struct SpoofStream {
        inner: BoxedTransportStream,
        state: Option<SpoofConn>,
    }

    impl SpoofStream {
        /// Advances the spoofing state machine before one real write of
        /// `first` (the first non-empty buffer of the write). Mirrors the Go
        /// `tlsspoof.Conn.Write`.
        fn before_write(&mut self, first: &[u8]) -> io::Result<()> {
            let Some(conn) = self.state.as_mut() else {
                return Ok(());
            };
            if conn.injection_count >= conn.max_injections {
                if !is_client_hello_record(first) {
                    return Ok(());
                }
                conn.rearm().map_err(|error| io::Error::other(error))?;
            }
            conn.inject().map_err(|error| io::Error::other(error))?;
            conn.injection_count += 1;
            if conn.confirm {
                if let Err(error) = conn.confirm_fake_dropped() {
                    conn.close();
                    return Err(io::Error::other(error));
                }
            }
            Ok(())
        }

        fn after_write(&mut self) {
            if let Some(conn) = self.state.as_mut() {
                if conn.injection_count >= conn.max_injections {
                    conn.close();
                }
            }
        }
    }

    impl Drop for SpoofStream {
        fn drop(&mut self) {
            if let Some(conn) = self.state.as_mut() {
                conn.close();
            }
        }
    }

    impl AsyncRead for SpoofStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            Pin::new(&mut *this.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for SpoofStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if let Err(error) = this.before_write(buf) {
                return Poll::Ready(Err(error));
            }
            let result = Pin::new(&mut *this.inner).poll_write(cx, buf);
            this.after_write();
            result
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let first: &[u8] = bufs
                .iter()
                .map(|buf| &buf[..])
                .find(|buf| !buf.is_empty())
                .unwrap_or(&[]);
            if let Err(error) = this.before_write(first) {
                return Poll::Ready(Err(error));
            }
            let result = Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs);
            this.after_write();
            result
        }

        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            Pin::new(&mut *this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if let Some(conn) = this.state.as_mut() {
                conn.close();
            }
            Pin::new(&mut *this.inner).poll_shutdown(cx)
        }
    }

    impl TransportStream for SpoofStream {
        fn poll_read_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            Pin::new(&mut *this.inner).poll_read_direct(cx, output)
        }

        fn poll_write_direct(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if let Err(error) = this.before_write(input) {
                return Poll::Ready(Err(error));
            }
            let result = Pin::new(&mut *this.inner).poll_write_direct(cx, input);
            this.after_write();
            result
        }
    }

    pub(super) fn wrap(
        stream: BoxedTransportStream,
        options: SpoofOptions,
    ) -> Result<BoxedTransportStream, String> {
        let info = stream
            .tcp_socket_info()
            .ok_or_else(|| "tls_spoof: underlying conn is not a TCP socket".to_owned())?;
        let (src, dst) = normalized_endpoints(info.local, info.remote)?;
        let fake_hello = build_fake_client_hello(&options.fake_sni)?;
        let mut conn = SpoofConn::new(info, src, dst, options, fake_hello)?;
        conn.load_sequence_numbers()?;
        Ok(Box::new(SpoofStream {
            inner: stream,
            state: Some(conn),
        }))
    }

    /// Unmaps IPv4-mapped IPv6 addresses and requires both ends to share a
    /// family, as the Go fork's `tcpEndpoints` does.
    fn normalized_endpoints(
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
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10)), port)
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
            // IPv4 header checksum verifies to zero over the header.
            assert_eq!(!checksum(&frame[..20], 0), 0);
            let tcp = &frame[20..];
            assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), 40000);
            assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), 443);
            assert_eq!(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]), 1000);
            assert_eq!(u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]), 2000);
            assert_eq!(tcp[12], 0x50);
            assert_eq!(tcp[13], TCP_FLAG_ACK | TCP_FLAG_PSH);
            assert_eq!(&tcp[20..], payload);
            // TCP checksum covers pseudo header + segment.
            let pseudo =
                pseudo_header_checksum(6, &[192, 0, 2, 10], &[192, 0, 2, 10], tcp.len() as u16);
            assert_eq!(combine_checksum(checksum(tcp, 0), pseudo), 0xFFFF);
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
                2000 - 0x7FFF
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
            // A wrong-checksum frame has a different TCP checksum from the
            // valid low-ttl one but the same header fields.
            let valid = frame(SpoofMethod::LowTtl, 0);
            let bad_checksum = frame(SpoofMethod::WrongChecksum, 0);
            assert_ne!(&valid[36..38], &bad_checksum[36..38]);
            assert_eq!(&valid[20..36], &bad_checksum[20..36]);
        }

        #[test]
        fn inbound_dup_ack_matching_requires_pure_ack_for_the_flow() {
            // Build a server->client packet for the flow using the same
            // builder with swapped endpoints and ACK-only flags patched in.
            let server = ipv4(443);
            let client = ipv4(40000);
            let mut frame = build_spoof_frame(
                SpoofMethod::LowTtl,
                server,
                client,
                2000,
                1000,
                0,
                IpHeaderInfo {
                    ttl: 64,
                    id: 1,
                    tos: 0,
                    df: true,
                },
                &[],
            )
            .unwrap();
            frame[20 + 13] = TCP_FLAG_ACK;
            // Recompute TCP checksum after clearing PSH (not checked by the matcher).
            frame[36..38].copy_from_slice(&[0, 0]);
            let pseudo = pseudo_header_checksum(6, &[192, 0, 2, 10], &[192, 0, 2, 10], 20);
            let sum = checksum(&frame[20..], pseudo);
            frame[36..38].copy_from_slice(&(!sum).to_be_bytes());
            assert!(inbound_tcp_matches_flow(&frame, false, server, client));
            assert!(!inbound_tcp_matches_flow(&frame, false, client, server));
            assert!(match_inbound_dup_ack(&frame, false, 2000, 1000));
            assert!(!match_inbound_dup_ack(&frame, false, 2001, 1000));
            frame[20 + 13] = TCP_FLAG_ACK | TCP_FLAG_RST;
            assert!(!match_inbound_dup_ack(&frame, false, 2000, 1000));
        }

        #[test]
        fn fake_client_hello_names_the_decoy_sni_and_fits_one_segment() {
            let hello = build_fake_client_hello("www.speedtest.net").unwrap();
            assert!(is_client_hello_record(&hello));
            let needle = b"www.speedtest.net";
            assert!(hello.windows(needle.len()).any(|window| window == needle));
            // Classical groups only: the record stays well under a 1460-byte MSS.
            assert!(hello.len() < 1400, "ClientHello is {} bytes", hello.len());
            assert!(build_fake_client_hello("").is_err());
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod imp {
    use super::*;

    pub(super) fn wrap(
        _stream: BoxedTransportStream,
        _options: SpoofOptions,
    ) -> Result<BoxedTransportStream, String> {
        Err("tls_spoof is not supported on this platform".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(spoof: &str, method: &str, count: i32, ttl: i32) -> TlsSpoofConfig {
        TlsSpoofConfig {
            spoof: spoof.to_owned(),
            method: method.to_owned(),
            count,
            ttl,
        }
    }

    #[test]
    fn empty_spoof_disables_spoofing_but_a_method_alone_is_an_error() {
        assert!(validate_options(&TlsSpoofConfig::default(), "example.com")
            .unwrap()
            .is_none());
        let error = validate_options(&config("", "low-ttl", 0, 0), "example.com").unwrap_err();
        assert_eq!(error, "tls_spoof: spoof_method requires spoof");
    }

    #[test]
    fn validates_like_the_go_fork() {
        let ok = validate_options(
            &config("www.speedtest.net", "low-ttl", 1, 5),
            "test.example.com",
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.method, SpoofMethod::LowTtl);
        assert_eq!(ok.count, 1);
        assert_eq!(ok.ttl, 5);
        assert_eq!(ok.fake_sni, "www.speedtest.net");

        // Default method is wrong-sequence; count <= 0 means one injection.
        let ok = validate_options(&config("decoy.example", "", 0, 0), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.method, SpoofMethod::WrongSequence);
        assert_eq!(ok.count, 1);

        // low-ttl with no TTL falls back to DefaultLowTTL.
        let ok = validate_options(&config("decoy.example", "low-ttl", 2, 0), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.ttl, DEFAULT_LOW_TTL);

        assert_eq!(
            validate_options(&config("1.2.3.4", "", 0, 0), "real.example").unwrap_err(),
            "tls_spoof: IP-literal server names are not allowed"
        );
        assert!(
            validate_options(&config("decoy.example", "bogus", 0, 0), "real.example")
                .unwrap_err()
                .contains("unknown method: bogus")
        );
        assert_eq!(
            validate_options(&config("decoy.example", "", 0, 0), "").unwrap_err(),
            "tls_spoof: requires a TLS server name (SNI)"
        );
        assert_eq!(
            validate_options(&config("decoy.example", "", 0, 0), "127.0.0.1").unwrap_err(),
            "tls_spoof: cannot spoof when server name is an IP literal"
        );
        assert_eq!(
            validate_options(&config("Decoy.Example", "", 0, 0), "decoy.example").unwrap_err(),
            "tls_spoof: spoof must differ from server_name"
        );
        assert!(
            validate_options(&config("decoy.example", "", 0, 256), "real.example")
                .unwrap_err()
                .contains("spoofTTL must be between 1 and 255")
        );
        assert!(
            validate_options(&config("decoy.example", "wrong-ack", 0, 5), "real.example")
                .unwrap_err()
                .contains("spoofTTL is only used by the low-ttl and decoy222 methods")
        );
        // decoy222 is accepted by the Go validation but not implemented here yet.
        assert!(
            validate_options(&config("decoy.example", "decoy222", 0, 5), "real.example")
                .unwrap_err()
                .contains("decoy222 is not supported yet")
        );
    }
}
