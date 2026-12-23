//! Port of the Go fork's `tlsspoof/raw_darwin.go` and `raw_freebsd.go`:
//! raw-socket injection on macOS and FreeBSD. IPv4 uses IP_HDRINCL with the
//! BSD host-byte-order ip_len/ip_off quirk; IPv6 lets the kernel build the
//! IPv6 header and sends a bare TCP segment.

use super::engine::{ConfirmConfig, RawSpoofer};
use super::packet::{build_spoof_frame, build_spoof_tcp_segment, fake_ttl, IpHeaderInfo};
use super::SpoofMethod;
use crate::TcpSocketInfo;

#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "macos")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::io::RawFd;
use std::time::Duration;

#[cfg(target_os = "macos")]
extern "C" {
    fn sysctlbyname(
        name: *const libc::c_char,
        oldp: *mut libc::c_void,
        oldlenp: *mut libc::size_t,
        newp: *mut libc::c_void,
        newlen: libc::size_t,
    ) -> libc::c_int;
}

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

fn read_socket_ttl(fd: RawFd, is_v4: bool) -> u8 {
    if is_v4 {
        getsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL)
            .ok()
            .filter(|value| *value > 0)
            .map(|value| value as u8)
            .unwrap_or(0)
    } else {
        getsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
            .ok()
            .filter(|value| *value > 0)
            .map(|value| value as u8)
            .unwrap_or(0)
    }
}

fn open_raw_socket(
    src: SocketAddr,
    dst: SocketAddr,
) -> Result<(RawFd, RawTarget, libc::socklen_t), String> {
    if let (SocketAddr::V4(_), SocketAddr::V4(dst4)) = (src, dst) {
        unsafe {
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
            addr.sin_port = dst4.port().to_be();
            addr.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(dst4.ip().octets()),
            };
            Ok((
                fd,
                RawTarget::V4(addr),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ))
        }
    } else if let (SocketAddr::V6(src6), SocketAddr::V6(dst6)) = (src, dst) {
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_TCP);
            if fd < 0 {
                return Err(format!(
                    "tls_spoof: open AF_INET6 SOCK_RAW: {}",
                    io::Error::last_os_error()
                ));
            }
            // macOS/FreeBSD do not accept IPV6_HDRINCL on SOCK_RAW/IPPROTO_TCP
            // sockets: bind to the real source address so the kernel builds
            // the IPv6 header itself.
            let mut bind_addr: libc::sockaddr_in6 = std::mem::zeroed();
            bind_addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            bind_addr.sin6_addr = libc::in6_addr {
                s6_addr: src6.ip().octets(),
            };
            bind_addr.sin6_scope_id = src6.scope_id();
            let rc = libc::bind(
                fd,
                &bind_addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            );
            if rc != 0 {
                let error = io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("tls_spoof: bind AF_INET6 SOCK_RAW: {error}"));
            }
            let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = dst6.port().to_be();
            addr.sin6_addr = libc::in6_addr {
                s6_addr: dst6.ip().octets(),
            };
            addr.sin6_scope_id = dst6.scope_id();
            Ok((
                fd,
                RawTarget::V6(addr),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            ))
        }
    } else {
        Err("tls_spoof: local/remote address family mismatch".to_owned())
    }
}

fn send_raw(
    fd: RawFd,
    frame: &[u8],
    target: &RawTarget,
    sockaddr_len: libc::socklen_t,
) -> Result<(), String> {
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
        Err(format!(
            "tls_spoof: sendto raw socket: {}",
            io::Error::last_os_error()
        ))
    } else if n as usize != frame.len() {
        Err("tls_spoof: sendto raw socket: short write".to_owned())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn sysctl_raw(name: &str) -> Result<Vec<u8>, String> {
    let cname = CString::new(name).map_err(|error| error.to_string())?;
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!("{name}: {}", io::Error::last_os_error()));
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(format!("{name}: {}", io::Error::last_os_error()));
    }
    buf.truncate(len);
    Ok(buf)
}

#[cfg(target_os = "macos")]
fn read_sequence(fd: RawFd, src: SocketAddr, dst: SocketAddr) -> Result<(u32, u32), String> {
    let _ = fd;
    const XINPGEN_SIZE: usize = 24;
    const XINPCB_FOREIGN_PORT: usize = 16;
    const XINPCB_LOCAL_PORT: usize = 18;
    const XINPCB_VFLAG: usize = 44;
    const XINPCB_FOREIGN_ADDR: usize = 48;
    const XINPCB_LOCAL_ADDR: usize = 64;
    const XINPCB_IPV4_OFFSET: usize = 12;
    const TCP_EXTRA_SIZE: usize = 208;
    const XTCPCB_SND_NXT: usize = 56;
    const XTCPCB_RCV_NXT: usize = 80;

    let release = String::from_utf8_lossy(&sysctl_raw("kern.osrelease")?)
        .trim_end_matches('\0')
        .to_owned();
    let (major, _) = release
        .split_once('.')
        .ok_or_else(|| format!("unexpected kern.osrelease format: {release}"))?;
    let major: i64 = major
        .parse()
        .map_err(|_| format!("parse kern.osrelease major version: {major}"))?;
    // Darwin 22 (macOS 13 Ventura) grew xinpcb_n from 384 to 408 bytes.
    let struct_size = if major >= 22 { 408 } else { 384 };
    let buffer = sysctl_raw("net.inet.tcp.pcblist_n")?;
    let item_size = struct_size + TCP_EXTRA_SIZE;
    let mut i = XINPGEN_SIZE;
    while i + item_size <= buffer.len() {
        let inpcb = &buffer[i..i + 104];
        let xtcpcb = &buffer[i + struct_size..i + item_size];
        let local_port =
            u16::from_be_bytes([inpcb[XINPCB_LOCAL_PORT], inpcb[XINPCB_LOCAL_PORT + 1]]);
        let remote_port =
            u16::from_be_bytes([inpcb[XINPCB_FOREIGN_PORT], inpcb[XINPCB_FOREIGN_PORT + 1]]);
        if local_port != src.port() || remote_port != dst.port() {
            i += item_size;
            continue;
        }
        let vflag = inpcb[XINPCB_VFLAG];
        let local_addr: IpAddr;
        let remote_addr: IpAddr;
        if vflag & 0x1 != 0 {
            let l = XINPCB_LOCAL_ADDR + XINPCB_IPV4_OFFSET;
            let f = XINPCB_FOREIGN_ADDR + XINPCB_IPV4_OFFSET;
            local_addr = IpAddr::V4(Ipv4Addr::new(
                inpcb[l],
                inpcb[l + 1],
                inpcb[l + 2],
                inpcb[l + 3],
            ));
            remote_addr = IpAddr::V4(Ipv4Addr::new(
                inpcb[f],
                inpcb[f + 1],
                inpcb[f + 2],
                inpcb[f + 3],
            ));
        } else if vflag & 0x2 != 0 {
            local_addr = IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&inpcb[XINPCB_LOCAL_ADDR..XINPCB_LOCAL_ADDR + 16]).unwrap(),
            ));
            remote_addr = IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&inpcb[XINPCB_FOREIGN_ADDR..XINPCB_FOREIGN_ADDR + 16])
                    .unwrap(),
            ));
        } else {
            i += item_size;
            continue;
        }
        let unmap = |ip: IpAddr| match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            ip => ip,
        };
        if unmap(local_addr) != src.ip() || unmap(remote_addr) != dst.ip() {
            i += item_size;
            continue;
        }
        let send_next = u32::from_ne_bytes([
            xtcpcb[XTCPCB_SND_NXT],
            xtcpcb[XTCPCB_SND_NXT + 1],
            xtcpcb[XTCPCB_SND_NXT + 2],
            xtcpcb[XTCPCB_SND_NXT + 3],
        ]);
        let receive_next = u32::from_ne_bytes([
            xtcpcb[XTCPCB_RCV_NXT],
            xtcpcb[XTCPCB_RCV_NXT + 1],
            xtcpcb[XTCPCB_RCV_NXT + 2],
            xtcpcb[XTCPCB_RCV_NXT + 3],
        ]);
        return Ok((send_next, receive_next));
    }
    Err(format!(
        "tls_spoof: connection {src}->{dst} not found in pcblist_n"
    ))
}

#[cfg(target_os = "freebsd")]
fn read_sequence(fd: RawFd, _src: SocketAddr, _dst: SocketAddr) -> Result<(u32, u32), String> {
    const FREEBSD_TCP_INFO_SND_NXT_OFFSET: usize = 108;
    const FREEBSD_TCP_INFO_RCV_NXT_OFFSET: usize = 112;
    const FREEBSD_TCP_INFO_MIN_SIZE: usize = 116;
    const FREEBSD_TCP_INFO_OPT: libc::c_int = 0x20;
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            FREEBSD_TCP_INFO_OPT,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!(
            "tls_spoof: getsockopt TCP_INFO: {}",
            io::Error::last_os_error()
        ));
    }
    let len_usize = len as usize;
    if len_usize < FREEBSD_TCP_INFO_MIN_SIZE {
        return Err(format!(
            "tls_spoof: TCP_INFO too short: {} < {}",
            len_usize, FREEBSD_TCP_INFO_MIN_SIZE
        ));
    }
    let send_next = u32::from_ne_bytes([
        buf[FREEBSD_TCP_INFO_SND_NXT_OFFSET],
        buf[FREEBSD_TCP_INFO_SND_NXT_OFFSET + 1],
        buf[FREEBSD_TCP_INFO_SND_NXT_OFFSET + 2],
        buf[FREEBSD_TCP_INFO_SND_NXT_OFFSET + 3],
    ]);
    let receive_next = u32::from_ne_bytes([
        buf[FREEBSD_TCP_INFO_RCV_NXT_OFFSET],
        buf[FREEBSD_TCP_INFO_RCV_NXT_OFFSET + 1],
        buf[FREEBSD_TCP_INFO_RCV_NXT_OFFSET + 2],
        buf[FREEBSD_TCP_INFO_RCV_NXT_OFFSET + 3],
    ]);
    Ok((send_next, receive_next))
}

struct BsdSpoofer {
    method: SpoofMethod,
    src: SocketAddr,
    dst: SocketAddr,
    raw_fd: RawFd,
    target: RawTarget,
    sockaddr_len: libc::socklen_t,
    send_next: u32,
    receive_next: u32,
    ttl: u8,
}

impl Drop for BsdSpoofer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl RawSpoofer for BsdSpoofer {
    fn inject(&mut self, payload: &[u8]) -> Result<(), String> {
        if !self.src.is_ipv4() {
            // IPv6: kernel builds the IP header, we supply TCP segment only.
            let segment = build_spoof_tcp_segment(
                self.method,
                self.src,
                self.dst,
                self.send_next,
                self.receive_next,
                0,
                payload,
            )?;
            return send_raw(self.raw_fd, &segment, &self.target, self.sockaddr_len);
        }
        let ip_info = IpHeaderInfo {
            ttl: self.ttl,
            id: 0,
            tos: 0,
            df: true,
        };
        let mut frame = build_spoof_frame(
            self.method,
            self.src,
            self.dst,
            self.send_next,
            self.receive_next,
            0,
            ip_info,
            None,
            payload,
        )?;
        // Darwin/FreeBSD inherit the historical BSD quirk: with IP_HDRINCL the
        // kernel expects ip_len and ip_off in host byte order.
        let total = u16::from_be_bytes([frame[2], frame[3]]);
        frame[2..4].copy_from_slice(&total.to_ne_bytes());
        let flags_off = u16::from_be_bytes([frame[6], frame[7]]);
        frame[6..8].copy_from_slice(&flags_off.to_ne_bytes());
        send_raw(self.raw_fd, &frame, &self.target, self.sockaddr_len)
    }

    fn confirm_drop(&mut self, _timeout: Duration) -> Option<Result<(bool, bool), String>> {
        // TODO: needs bpf to see the dup ack, caller just delays for now.
        Some(Ok((false, false)))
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
    if method == SpoofMethod::WrongTimestamp {
        let os = if cfg!(target_os = "macos") {
            "macOS"
        } else {
            "FreeBSD"
        };
        return Err(format!(
            "tls_spoof: wrong-timestamp is not supported on {os}"
        ));
    }
    let info = info.ok_or_else(|| "tls_spoof: underlying conn is not a TCP socket".to_owned())?;
    let (src, dst) = super::packet::normalized_endpoints(info.local, info.remote)?;
    let (raw_fd, target, sockaddr_len) = match open_raw_socket(src, dst) {
        Ok(value) => value,
        Err(error) => return Err(error),
    };
    let (send_next, receive_next) = match read_sequence(info.fd, src, dst) {
        Ok(value) => value,
        Err(error) => {
            unsafe {
                libc::close(raw_fd);
            }
            return Err(error);
        }
    };
    let inherited = read_socket_ttl(info.fd, src.is_ipv4());
    let _ = confirm;
    Ok(Box::new(BsdSpoofer {
        method,
        src,
        dst,
        raw_fd,
        target,
        sockaddr_len,
        send_next,
        receive_next,
        ttl: fake_ttl(method, ttl, inherited),
    }))
}
