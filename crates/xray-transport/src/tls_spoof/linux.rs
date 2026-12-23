//! Port of the Go fork's `tlsspoof/raw_linux.go` (also used on Android):
//! raw-socket injection with TCP sequence numbers read through `TCP_REPAIR`.

use super::engine::{ConfirmConfig, RawSpoofer};
use super::packet::{
    build_spoof_frame, fake_ttl, inbound_tcp_matches_flow, match_inbound_dup_ack, random_ip_id,
    IpHeaderInfo, DEFAULT_TTL, IPV4_HEADER_LEN, TCP_HEADER_LEN,
};
use super::SpoofMethod;
use crate::TcpSocketInfo;

use std::io;
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

// Linux TCP socket options used for the sequence-number read: `include/net/tcp.h`.
const TCP_REPAIR: libc::c_int = 19;
const TCP_REPAIR_QUEUE: libc::c_int = 20;
const TCP_QUEUE_SEQ: libc::c_int = 21;
const TCP_TIMESTAMP: libc::c_int = 24;
const TCP_RECV_QUEUE: libc::c_int = 1;
const TCP_SEND_QUEUE: libc::c_int = 2;
const TCP_REPAIR_OFF: libc::c_int = 0;
const TCP_REPAIR_ON: libc::c_int = 1;

#[derive(Clone, Copy)]
enum RawTarget {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}

fn getsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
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
                if let Err(error) = setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_HDRINCL, 1) {
                    libc::close(fd);
                    return Err(format!("tls_spoof: set IPV6_HDRINCL: {error}"));
                }
                let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
                addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                // Linux raw IPv6 sockets read sin6_port as the next-header protocol;
                // 0 keeps sendto happy with IPV6_HDRINCL.
                addr.sin6_port = 0;
                addr.sin6_flowinfo = 0;
                addr.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                addr.sin6_scope_id = v6.scope_id();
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

struct LinuxSpoofer {
    method: SpoofMethod,
    confirm: ConfirmConfig,
    src: SocketAddr,
    dst: SocketAddr,
    raw_fd: RawFd,
    target: RawTarget,
    sockaddr_len: libc::socklen_t,
    send_next: u32,
    receive_next: u32,
    timestamp: u32,
    ttl: u8,
}

impl Drop for LinuxSpoofer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl LinuxSpoofer {
    fn load_sequence_numbers(&mut self, fd: RawFd, configured_ttl: u8) -> Result<(), String> {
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
                self.ttl = fake_ttl(self.method, configured_ttl, self.ttl);
                Ok(())
            }
            (Err(primary), Ok(())) => Err(primary),
            (Err(primary), Err(off)) => Err(format!("{primary}; also {off}")),
            (Ok(_), Err(off)) => Err(off),
        }
    }
}

impl RawSpoofer for LinuxSpoofer {
    fn inject(&mut self, payload: &[u8]) -> Result<(), String> {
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
            None,
            payload,
        )?;
        send_raw(self.raw_fd, &frame, &self.target, self.sockaddr_len)
            .map_err(|error| format!("tls_spoof: sendto raw socket: {error}"))
    }

    fn confirm_drop(&mut self, timeout: Duration) -> Option<Result<(bool, bool), String>> {
        if !self.confirm.enabled {
            return Some(Ok((false, true)));
        }
        if !self.src.is_ipv4() {
            return Some(Ok((false, false)));
        }
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; IPV4_HEADER_LEN + 60 + TCP_HEADER_LEN + 40];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Some(Ok((false, true)));
            }
            let remaining = deadline - now;
            let tv = libc::timeval {
                tv_sec: remaining.as_secs() as libc::time_t,
                tv_usec: remaining.subsec_micros() as libc::suseconds_t,
            };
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
                return Some(Err(format!(
                    "tls_spoof: set SO_RCVTIMEO: {}",
                    io::Error::last_os_error()
                )));
            }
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
                        return Some(Ok((false, true)));
                    }
                    _ => {
                        return Some(Err(format!("tls_spoof: recvfrom raw socket: {error}")));
                    }
                }
            }
            let pkt = &buf[..n as usize];
            if !inbound_tcp_matches_flow(pkt, false, self.dst, self.src) {
                continue;
            }
            if match_inbound_dup_ack(pkt, false, self.receive_next, self.send_next) {
                return Some(Ok((true, true)));
            }
        }
    }

    fn close(&mut self) -> Result<(), String> {
        if self.raw_fd < 0 {
            return Ok(());
        }
        let fd = self.raw_fd;
        self.raw_fd = -1;
        let rc = unsafe { libc::close(fd) };
        if rc != 0 {
            Err(format!(
                "tls_spoof: close raw socket: {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }
}

pub(crate) fn new_raw_spoofer(
    info: Option<TcpSocketInfo>,
    method: SpoofMethod,
    confirm: ConfirmConfig,
    ttl: u8,
) -> Result<Box<dyn RawSpoofer>, String> {
    let info = info.ok_or_else(|| "tls_spoof: underlying conn is not a TCP socket".to_owned())?;
    let (src, dst) = super::packet::normalized_endpoints(info.local, info.remote)?;
    let (raw_fd, target, sockaddr_len) = open_raw_socket(dst)?;
    let mut spoofer = LinuxSpoofer {
        method,
        confirm,
        src,
        dst,
        raw_fd,
        target,
        sockaddr_len,
        send_next: 0,
        receive_next: 0,
        timestamp: 0,
        ttl: 0,
    };
    if let Err(error) = spoofer.load_sequence_numbers(info.fd, ttl) {
        let _ = spoofer.close();
        return Err(error);
    }
    Ok(Box::new(spoofer))
}
