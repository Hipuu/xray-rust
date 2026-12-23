//! Port of the Go fork's `decoy/conn_linux.go` and `lowttl_linux.go`: the
//! decoy222 stream on Linux and Android using memfd/sendfile or
//! vmsplice/splice page tricks and socket options to drop the decoy, plus
//! automatic low-ttl hop measurement.

use super::*;

use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::unix::io::RawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{BoxedTransportStream, SocketHandle, SocketProtector, TcpSocketInfo, TransportStream};

// Linux TCP socket option numbers not exported (or not on Android) by libc.
const SOL_SOCKET_OPT: libc::c_int = 1;
const SO_BINDTODEVICE: libc::c_int = 25;
const SO_MARK: libc::c_int = 36;
const SO_PROTOCOL: libc::c_int = 38;
const SO_MEMINFO: libc::c_int = 55;
const SK_MEMINFO_VARS: usize = 9;
const SK_MEMINFO_WMEM_ALLOC: usize = 2;
const TCP_FASTOPEN_CONNECT_OPT: libc::c_int = 30;
const TCP_INFO_OPT: libc::c_int = 11;
const TCP_MD5SIG_OPT: libc::c_int = 14;
const IPPROTO_MPTCP_VAL: libc::c_int = 262;
const SIOCOUTQNSD: libc::c_ulong = 0x894B;
const SPLICE_F_NONBLOCK: libc::c_uint = 0x02;

const BPF_TCP_ESTABLISHED: u8 = 1;
const BPF_TCP_CLOSE: u8 = 7;
const BPF_TCP_CLOSE_WAIT: u8 = 8;

fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        addr => addr,
    }
}

// ------------------------------------------------------------ socket helpers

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

fn setsockopt_bytes(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    bytes: &[u8],
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn getsockopt_bytes(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    out: &mut [u8],
) -> io::Result<usize> {
    let mut len = out.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            out.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(len as usize)
    }
}

fn get_bind_device(fd: RawFd) -> io::Result<Vec<u8>> {
    let mut buf = [0u8; 256];
    let n = getsockopt_bytes(fd, SOL_SOCKET_OPT, SO_BINDTODEVICE, &mut buf)?;
    let n = n.min(buf.len());
    let end = buf[..n].iter().position(|&b| b == 0).unwrap_or(n);
    Ok(buf[..end].to_vec())
}

fn ttl_sockopt(ipv6: bool) -> (libc::c_int, libc::c_int) {
    if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    }
}

fn sockaddr_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &sa as *const libc::sockaddr_in6 as *const u8,
                    &mut storage as *mut libc::sockaddr_storage as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

fn bind_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    let (storage, len) = sockaddr_storage(addr);
    let rc = unsafe {
        libc::bind(
            fd,
            &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
            len,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn connect_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    let (storage, len) = sockaddr_storage(addr);
    let rc = unsafe {
        libc::connect(
            fd,
            &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
            len,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn getsockname_local(fd: RawFd) -> io::Result<SocketAddr> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockname(
            fd,
            &mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let family = unsafe {
        (*(&storage as *const libc::sockaddr_storage as *const libc::sockaddr)).sa_family
            as libc::c_int
    };
    match family {
        libc::AF_INET => {
            let sa =
                unsafe { *(&storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
            Ok(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sa.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let sa = unsafe {
                *(&storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
            Ok(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sa.sin6_port),
                u32::from_be(sa.sin6_flowinfo),
                sa.sin6_scope_id,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown address family",
        )),
    }
}

fn poll_writable(fd: RawFd) -> io::Result<()> {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
        if rc >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

/// Writes all of `buf` to a non-blocking socket, polling for room.
fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = unsafe {
            libc::send(
                fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n > 0 {
            buf = &buf[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short socket write",
            ));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                poll_writable(fd)?;
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

fn shutdown_fd(fd: RawFd) {
    unsafe {
        libc::shutdown(fd, 2);
    }
}

fn close_linger0(fd: RawFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
        libc::close(fd);
    }
}

// ------------------------------------------------------------ TCP_INFO

#[derive(Clone, Copy, Default)]
struct TcpInfo {
    state: u8,
    rtt: u32,
    rttvar: u32,
    total_retrans: u32,
    bytes_acked: u64,
    bytes_received: u64,
    bytes_retrans: u64,
}

fn read_u32_le(buf: &[u8], at: usize) -> u32 {
    let mut b = [0u8; 4];
    if at + 4 <= buf.len() {
        b.copy_from_slice(&buf[at..at + 4]);
    }
    u32::from_ne_bytes(b)
}

fn read_u64_le(buf: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    if at + 8 <= buf.len() {
        b.copy_from_slice(&buf[at..at + 8]);
    }
    u64::from_ne_bytes(b)
}

fn tcp_info(fd: RawFd) -> Option<TcpInfo> {
    let mut buf = [0u8; 256];
    let mut len = buf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_INFO_OPT,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = (len as usize).min(buf.len());
    Some(TcpInfo {
        state: if len > 0 { buf[0] } else { 0 },
        rtt: read_u32_le(&buf[..len], 68),
        rttvar: read_u32_le(&buf[..len], 72),
        total_retrans: read_u32_le(&buf[..len], 100),
        bytes_acked: read_u64_le(&buf[..len], 120),
        bytes_received: read_u64_le(&buf[..len], 128),
        bytes_retrans: read_u64_le(&buf[..len], 208),
    })
}

// ------------------------------------------------------------ drop modes

#[repr(C)]
struct TcpMd5Sig {
    addr: [u8; 128],
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: i32,
    key: [u8; 80],
}

const _: () = assert!(std::mem::size_of::<TcpMd5Sig>() == 216);

fn set_md5(fd: RawFd, ip: IpAddr, key: Option<&[u8]>) -> io::Result<()> {
    let mut s: TcpMd5Sig = unsafe { std::mem::zeroed() };
    let key = key.unwrap_or(&[]);
    s.keylen = key.len() as u16;
    let n = key.len().min(s.key.len());
    s.key[..n].copy_from_slice(&key[..n]);
    match ip {
        IpAddr::V4(v4) => {
            let family = (libc::AF_INET as u16).to_ne_bytes();
            s.addr[0..2].copy_from_slice(&family);
            s.addr[4..8].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            let family = (libc::AF_INET6 as u16).to_ne_bytes();
            s.addr[0..2].copy_from_slice(&family);
            s.addr[8..24].copy_from_slice(&v6.octets());
        }
    }
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_MD5SIG_OPT,
            &s as *const TcpMd5Sig as *const libc::c_void,
            std::mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

static MD5_SUPPORTED: OnceLock<bool> = OnceLock::new();

fn md5_supported() -> bool {
    *MD5_SUPPORTED.get_or_init(|| {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let ok = set_md5(fd, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), Some(b"xray")).is_ok();
        unsafe {
            libc::close(fd);
        }
        ok
    })
}

enum Undo {
    Ttl {
        level: libc::c_int,
        opt: libc::c_int,
        old: libc::c_int,
    },
    Options,
    Md5(IpAddr),
}

fn set_drop(fd: RawFd, drop: DecoyDrop, ip: IpAddr, ipv6: bool) -> io::Result<Undo> {
    match drop.kind {
        DropMode::Ttl => {
            let (level, opt) = ttl_sockopt(ipv6);
            let old = getsockopt_int(fd, level, opt)?;
            setsockopt_int(fd, level, opt, drop.ttl)?;
            Ok(Undo::Ttl { level, opt, old })
        }
        DropMode::Options => {
            setsockopt_bytes(fd, libc::IPPROTO_IP, libc::IP_OPTIONS, &IP_OPTION_NOPS)?;
            Ok(Undo::Options)
        }
        DropMode::Md5 => {
            set_md5(fd, ip, Some(b"xray"))?;
            Ok(Undo::Md5(ip))
        }
        DropMode::Auto => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "auto drop is not set directly",
        )),
    }
}

fn undo_drop(fd: RawFd, undo: &Undo) -> io::Result<()> {
    match undo {
        Undo::Ttl { level, opt, old } => setsockopt_int(fd, *level, *opt, *old),
        Undo::Options => setsockopt_bytes(fd, libc::IPPROTO_IP, libc::IP_OPTIONS, &[]),
        Undo::Md5(ip) => set_md5(fd, *ip, None),
    }
}

// ------------------------------------------------------------ decoy buffer

static DECOY_NO_MEMFD: AtomicBool = AtomicBool::new(false);

/// `memfd_create`: not in Android's libc (the syscall wrapper was added
/// with API 30), so call the kernel syscall as `unix.MemfdCreate` does.
unsafe fn memfd_create(name: *const libc::c_char, flags: libc::c_uint) -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        libc::syscall(libc::SYS_memfd_create, name, flags) as libc::c_int
    }
    #[cfg(target_os = "android")]
    {
        let nr: libc::c_long = if cfg!(target_arch = "x86_64") {
            319 // __NR_memfd_create
        } else if cfg!(target_arch = "x86") {
            356
        } else if cfg!(target_arch = "arm") {
            385
        } else {
            279 // arm64 and the asm-generic table
        };
        libc::syscall(nr, name, flags) as libc::c_int
    }
}

struct DecoyBuffer {
    mem: *mut u8,
    len: usize,
    memfd: RawFd,
    pipe: [RawFd; 2],
}

impl Drop for DecoyBuffer {
    fn drop(&mut self) {
        if !self.mem.is_null() {
            unsafe {
                libc::munmap(self.mem as *mut libc::c_void, self.len);
            }
        }
        for fd in [self.memfd, self.pipe[0], self.pipe[1]] {
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

impl DecoyBuffer {
    fn new(decoy: &[u8]) -> Result<Self, String> {
        let len = decoy.len();
        let mut memfd: RawFd = -1;
        let mut pipe: [RawFd; 2] = [-1, -1];
        if !DECOY_NO_MEMFD.load(Ordering::Relaxed) {
            if let Ok(name) = CString::new("xray-decoy") {
                let fd = unsafe { memfd_create(name.as_ptr(), 1) };
                if fd >= 0 {
                    memfd = fd;
                } else {
                    let error = io::Error::last_os_error();
                    DECOY_NO_MEMFD.store(true, Ordering::Relaxed);
                    tracing::info!("Decoy222: memfd_create failed ({error}), using vmsplice");
                }
            }
        }
        const RW: libc::c_int = libc::PROT_READ | libc::PROT_WRITE;
        let mem: *mut u8;
        if memfd >= 0 {
            if unsafe { libc::ftruncate(memfd, len as libc::off_t) } != 0 {
                let error = io::Error::last_os_error();
                unsafe {
                    libc::close(memfd);
                }
                return Err(format!("decoy buffer: {error}"));
            }
            let p =
                unsafe { libc::mmap(std::ptr::null_mut(), len, RW, libc::MAP_SHARED, memfd, 0) };
            if p == libc::MAP_FAILED {
                let error = io::Error::last_os_error();
                unsafe {
                    libc::close(memfd);
                }
                return Err(format!("decoy buffer: {error}"));
            }
            mem = p as *mut u8;
        } else {
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    RW,
                    libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                let error = io::Error::last_os_error();
                return Err(format!("decoy buffer: {error}"));
            }
            mem = p as *mut u8;
            if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                let error = io::Error::last_os_error();
                unsafe {
                    libc::munmap(p, len);
                }
                return Err(format!("decoy buffer: {error}"));
            }
        }
        unsafe {
            std::ptr::copy_nonoverlapping(decoy.as_ptr(), mem, len);
        }
        Ok(Self {
            mem,
            len,
            memfd,
            pipe,
        })
    }

    fn send(&self, fd: RawFd) -> Result<(), String> {
        if self.memfd >= 0 {
            send_file(fd, self.memfd, self.len)
        } else {
            splice_decoy(fd, self.pipe, self.mem, self.len)
        }
    }
}

fn send_file(out_fd: RawFd, in_fd: RawFd, len: usize) -> Result<(), String> {
    let mut off: libc::off_t = 0;
    loop {
        if off >= len as libc::off_t {
            return Ok(());
        }
        let n = unsafe { libc::sendfile(out_fd, in_fd, &mut off, len - off as usize) };
        if n > 0 {
            off += n as libc::off_t;
            continue;
        }
        if n == 0 {
            return Err("sendfile failed: short write".to_owned());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                poll_writable(out_fd).map_err(|e| format!("sendfile failed: {e}"))?;
            }
            _ => return Err(format!("sendfile failed: {error}")),
        }
    }
}

fn splice_decoy(out_fd: RawFd, pipe: [RawFd; 2], mem: *mut u8, len: usize) -> Result<(), String> {
    let iov = libc::iovec {
        iov_base: mem as *mut libc::c_void,
        iov_len: len,
    };
    let queued = unsafe { libc::vmsplice(pipe[1], &iov, 1, 0) };
    if queued < 0 {
        let error = io::Error::last_os_error();
        return Err(format!("vmsplice failed: {error}"));
    }
    if queued as usize != len {
        return Err(format!("vmsplice queued {} of {} bytes", queued, len));
    }
    let mut left = len;
    while left > 0 {
        let n = unsafe {
            libc::splice(
                pipe[0],
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                left,
                SPLICE_F_NONBLOCK,
            )
        };
        if n > 0 {
            left -= n as usize;
            continue;
        }
        if n == 0 {
            return Err("splice failed: short write".to_owned());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK => {
                poll_writable(out_fd).map_err(|e| format!("splice failed: {e}"))?;
            }
            _ => return Err(format!("splice failed: {error}")),
        }
    }
    Ok(())
}

fn wmem_alloc(fd: RawFd) -> i32 {
    let mut m = [0u32; SK_MEMINFO_VARS];
    let mut len = std::mem::size_of_val(&m) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_SOCKET_OPT,
            SO_MEMINFO,
            m.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        m[SK_MEMINFO_WMEM_ALLOC] as i32
    } else {
        -1
    }
}

fn wait_unsent(fd: RawFd) -> bool {
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while Instant::now() < deadline {
        let mut unsent: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(fd, SIOCOUTQNSD as _, &mut unsent) };
        if rc != 0 || unsent == 0 {
            return true;
        }
        std::thread::sleep(DECOY_POLL);
    }
    false
}

fn wait_sent(fd: RawFd, settle: Duration) -> bool {
    let sent = wait_unsent(fd);
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while wmem_alloc(fd) > 0 {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(DECOY_POLL);
    }
    std::thread::sleep(settle);
    sent
}

/// Sends `decoy` with `drop` applied, then overwrites the queued pages with
/// `real`. `queued` false means nothing was sent.
fn decoy_send(
    fd: RawFd,
    ip: IpAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
    ipv6: bool,
) -> (bool, Result<(), String>) {
    if real.len() != decoy.len() || real.is_empty() {
        return (
            false,
            Err("internal error, the decoy and the real bytes differ in length".to_owned()),
        );
    }
    let buf = match DecoyBuffer::new(decoy) {
        Ok(buf) => buf,
        Err(error) => return (false, Err(error)),
    };
    // the decoy may still sit in a queue (a shaper) after the socket memory is freed
    let mut settle = DECOY_SETTLE;
    if let Some(info) = tcp_info(fd) {
        let rtt = Duration::from_micros(info.rtt as u64 + info.rttvar as u64);
        settle = settle.max(rtt).min(DECOY_SETTLE_MOST);
    }
    wait_unsent(fd);
    let undo = match set_drop(fd, drop, ip, ipv6) {
        Ok(undo) => undo,
        Err(error) => {
            return (false, Err(format!("failed to set {drop}: {error}")));
        }
    };
    let mut err: Option<String> = None;
    if let Err(error) = buf.send(fd) {
        err = Some(error);
    }
    if err.is_none() && !wait_sent(fd, settle) {
        // still queued: overwriting now would send the real bytes with the decoy's drop
        err = Some(format!(
            "the decoy was not sent within {}",
            fmt_duration(DECOY_QUEUE_WAIT)
        ));
    }
    if err.is_none() {
        unsafe {
            std::ptr::copy_nonoverlapping(real.as_ptr(), buf.mem, real.len());
        }
    }
    // restore at once: a retransmit must carry the swapped-in real bytes without the drop
    if let Err(rerr) = undo_drop(fd, &undo) {
        if err.is_none() {
            err = Some(format!("failed to restore the socket after {drop}: {rerr}"));
        }
    }
    (true, err.map_or(Ok(()), Err))
}

// ------------------------------------------------------------ hop measurement

pub(super) struct HopProbe {
    remote: SocketAddr,
    local: SocketAddr,
    mark: libc::c_int,
    dev: Vec<u8>,
    ipv6: bool,
    wait: Duration,
    protector: Option<Arc<dyn SocketProtector>>,
}

impl HopProbe {
    fn round(&self, ttls: &[i32]) -> i32 {
        let mut fds: Vec<RawFd> = Vec::with_capacity(ttls.len());
        let mut failed = false;
        for &ttl in ttls {
            let family = if self.ipv6 {
                libc::AF_INET6
            } else {
                libc::AF_INET
            };
            let fd = unsafe {
                libc::socket(
                    family,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                failed = true;
                break;
            }
            fds.push(fd);
            if let Err(error) = self.connect(fd, ttl) {
                if error.raw_os_error() != Some(libc::EINPROGRESS) {
                    failed = true;
                    break;
                }
            }
        }
        let result = if failed || fds.len() != ttls.len() {
            0
        } else {
            poll_hop(&fds, ttls, self.wait)
        };
        for fd in fds {
            close_linger0(fd);
        }
        result
    }

    fn connect(&self, fd: RawFd, ttl: i32) -> io::Result<()> {
        if let Some(protector) = &self.protector {
            protector
                .protect(SocketHandle::from_raw(fd as i64))
                .map_err(|error| io::Error::new(error.kind(), error.to_string()))?;
        }
        // a controller may have marked it already, and setting a mark needs CAP_NET_ADMIN
        let got = getsockopt_int(fd, SOL_SOCKET_OPT, SO_MARK).unwrap_or(0);
        if got != self.mark {
            if let Err(error) = setsockopt_int(fd, SOL_SOCKET_OPT, SO_MARK, self.mark) {
                tracing::warn!(
                    "Decoy222: can't copy the socket mark {} to the hop probes ({}), set a fixed ttl",
                    self.mark,
                    error
                );
                return Err(error);
            }
        }
        if !self.dev.is_empty() {
            setsockopt_bytes(fd, SOL_SOCKET_OPT, SO_BINDTODEVICE, &self.dev)?;
        }
        let mut local = self.local;
        match &mut local {
            SocketAddr::V4(v4) => *v4 = SocketAddrV4::new(*v4.ip(), 0),
            SocketAddr::V6(v6) => {
                *v6 = SocketAddrV6::new(*v6.ip(), 0, v6.flowinfo(), v6.scope_id())
            }
        }
        bind_addr(fd, local)?;
        let (level, opt) = ttl_sockopt(self.ipv6);
        setsockopt_int(fd, level, opt, ttl)?;
        connect_addr(fd, self.remote)
    }
}

fn poll_hop(fds: &[RawFd], ttls: &[i32], wait: Duration) -> i32 {
    let mut polls: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        })
        .collect();
    let mut hop = 0;
    let start = Instant::now();
    let mut deadline = start + wait;
    loop {
        let mut pending = false;
        for (i, p) in polls.iter().enumerate() {
            if p.fd >= 0 && (hop == 0 || ttls[i] < hop) {
                pending = true;
            }
        }
        let now = Instant::now();
        if now >= deadline || !pending {
            return hop;
        }
        let left = deadline - now;
        let timeout_ms = (left.as_millis() as i64 + 1).min(i32::MAX as i64) as libc::c_int;
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return hop;
            }
        }
        for i in 0..polls.len() {
            let p = &mut polls[i];
            if p.fd < 0 || p.revents == 0 {
                continue;
            }
            let ok = getsockopt_int(p.fd, SOL_SOCKET_OPT, libc::SO_ERROR).unwrap_or(-1) == 0;
            if ok && (hop == 0 || ttls[i] < hop) {
                let grace = HOP_GRACE.max(start.elapsed() / 4);
                if hop == 0 && Instant::now() + grace < deadline {
                    deadline = Instant::now() + grace;
                }
                hop = ttls[i];
            }
            p.fd = -1;
        }
    }
}

/// Returns the lowest TTL whose SYN completes, 0 when none does, -1 when the
/// real socket is closed already.
fn measure_hop(
    fd: RawFd,
    remote: SocketAddr,
    ipv6: bool,
    protector: Option<&Arc<dyn SocketProtector>>,
) -> i32 {
    if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return -1;
    }
    let info = tcp_info(fd);
    let mark = match getsockopt_int(fd, SOL_SOCKET_OPT, SO_MARK) {
        Ok(mark) => mark,
        Err(_) => return 0,
    };
    let dev = match get_bind_device(fd) {
        Ok(dev) => dev,
        Err(_) => return 0,
    };
    let local = match getsockname_local(fd) {
        Ok(local) => local,
        Err(_) => return 0,
    };
    let mut wait = HOP_WAIT;
    if let Some(info) = info {
        if info.rtt > 0 {
            wait = HOP_WAIT
                .min(Duration::from_micros(2 * info.rtt as u64) + Duration::from_millis(100));
        }
    }
    let probe = HopProbe {
        remote,
        local,
        mark,
        dev,
        ipv6,
        wait,
        protector: protector.cloned(),
    };
    search_hop(|ttls| probe.round(ttls))
}

// ------------------------------------------------------------ watcher

struct StreamShared {
    fd: RawFd,
    closing: Mutex<Option<TcpInfo>>,
    reported: AtomicBool,
}

impl StreamShared {
    fn info(&self) -> (Option<TcpInfo>, bool) {
        if let Some(info) = tcp_info(self.fd) {
            return (Some(info), false);
        }
        let closing = *self
            .closing
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (closing, true)
    }
}

struct WatchCtx {
    shared: Arc<StreamShared>,
    key: String,
    drop: DecoyDrop,
    end: usize,
    sent_at: Instant,
    remote: SocketAddr,
}

fn report_reached(shared: &StreamShared, key: &str, drop: DecoyDrop, remote: SocketAddr) {
    if shared.reported.swap(true, Ordering::SeqCst) {
        return;
    }
    tracing::warn!("Decoy222: the decoy sent with {drop} reached {remote}");
    if !key.is_empty() {
        count(Count::Reached);
        ttls().reached(key, drop);
    }
}

impl WatchCtx {
    fn watch_decoy(&self, before: TcpInfo) {
        let mut last = before;
        let track = !self.key.is_empty();
        let deadline = Instant::now() + DECOY_ACK_WAIT;
        let mut wait = Duration::from_millis(5);
        while Instant::now() < deadline {
            let (info, gone) = self.shared.info();
            let Some(info) = info else {
                break;
            };
            last = info;
            if info.bytes_acked.wrapping_sub(before.bytes_acked) >= self.end as u64 {
                if info.bytes_retrans == before.bytes_retrans
                    && info.total_retrans == before.total_retrans
                {
                    report_reached(&self.shared, &self.key, self.drop, self.remote);
                } else {
                    tracing::debug!(
                        "Decoy222: the decoy sent with {} to {} was dropped before the server",
                        self.drop,
                        self.remote
                    );
                }
                break;
            }
            if gone || info.state == BPF_TCP_CLOSE {
                break;
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(Duration::from_millis(100));
        }
        if track {
            self.verdict(before, last);
        }
    }

    fn verdict(&self, before: TcpInfo, initial: TcpInfo) {
        let mut info = Some(initial);
        let mut wait = DECOY_POLL;
        let deadline = Instant::now() + DECOY_VERDICT_WAIT;
        let mut gone = false;
        loop {
            let closed = gone
                || info.is_none()
                || matches!(
                    info,
                    Some(ref i) if i.state == BPF_TCP_CLOSE || i.state == BPF_TCP_CLOSE_WAIT
                );
            let mut got = 0u64;
            if let Some(ref i) = info {
                got = i.bytes_received.wrapping_sub(before.bytes_received);
            }
            if got > 1
                || (got == 1
                    && (!closed
                        || (gone && matches!(info, Some(ref i) if i.state == BPF_TCP_ESTABLISHED))))
            {
                ttls().worked(&self.key);
                return;
            }
            if closed || Instant::now() >= deadline {
                if self.shared.reported.load(Ordering::SeqCst) {
                    return;
                }
                // our own close says nothing, unless the ClientHello stayed unacked for a second
                if gone && got == 0 {
                    if let Some(ref i) = info {
                        if i.state == BPF_TCP_ESTABLISHED
                            && (i.bytes_acked.wrapping_sub(before.bytes_acked) >= self.end as u64
                                || self.sent_at.elapsed() < Duration::from_secs(1))
                        {
                            return;
                        }
                    }
                }
                count(Count::NoReply);
                tracing::warn!(
                    "Decoy222: no answer from {} after the decoy sent with {}",
                    self.remote,
                    self.drop
                );
                ttls().failed(&self.key, self.drop);
                return;
            }
            // short steps: an fd closed right after the server data reads as a failure
            std::thread::sleep(wait);
            wait = (wait * 2).min(Duration::from_millis(5));
            let (next, g) = self.shared.info();
            info = next;
            gone = g;
        }
    }
}

// ------------------------------------------------------------ stream

pub(super) struct DecoyStream {
    inner: BoxedTransportStream,
    shared: Arc<StreamShared>,
    options: Options,
    fd: RawFd,
    remote: SocketAddr,
    ipv6: bool,
    key: String,
    phase: u8,
    drop: DecoyDrop,
    end: usize,
    sent_at: Option<Instant>,
    sid: Option<Vec<u8>>,
    protector: Option<Arc<dyn SocketProtector>>,
}

impl Drop for DecoyStream {
    fn drop(&mut self) {
        if let Some(info) = tcp_info(self.fd) {
            *self
                .shared
                .closing
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(info);
        }
    }
}

impl DecoyStream {
    fn usable(&self, drop: DecoyDrop) -> bool {
        match drop.kind {
            DropMode::Ttl => true,
            DropMode::Options => !self.ipv6,
            DropMode::Md5 => md5_supported(),
            DropMode::Auto => false,
        }
    }

    fn auto_ttl(&self) -> i32 {
        let key = self.key.clone();
        let fd = self.fd;
        let remote = self.remote;
        let ipv6 = self.ipv6;
        let protector = self.protector.clone();
        ttls().decoy_ttl(&key, || {
            let hop = measure_hop(fd, remote, ipv6, protector.as_ref());
            tracing::debug!("Decoy222: hop {} for {}", hop, remote);
            hop
        })
    }

    fn pick_drop(&self) -> (DecoyDrop, bool) {
        if self.options.drop.kind != DropMode::Auto {
            let drop = self.options.drop;
            return (drop, self.usable(drop));
        }
        let ttl = self.auto_ttl();
        for _ in 0..2 {
            if ttl > 0 && ttls().works(&self.key, DropMode::Ttl) {
                return (DecoyDrop::ttl(ttl), true);
            }
            for (kind, drop) in [
                (DropMode::Options, DecoyDrop::options()),
                (DropMode::Md5, DecoyDrop::md5()),
            ] {
                if self.usable(drop) && ttls().works(&self.key, kind) {
                    return (drop, true);
                }
            }
            ttls().forgive(&self.key);
        }
        (DecoyDrop::default(), false)
    }

    fn unchanged(&self, p: &[u8], why: &str) -> io::Result<usize> {
        if self.options.strict {
            shutdown_fd(self.fd);
            let message = format!(
                "Decoy222 strict: closed the connection to {}, {}",
                self.remote, why
            );
            tracing::warn!("{message}");
            return Err(io::Error::other(message));
        }
        count(Count::Unchanged);
        tracing::warn!("Decoy222: sent unchanged to {}, {}", self.remote, why);
        write_all_fd(self.fd, p)?;
        Ok(p.len())
    }

    fn write_plain(&self, p: &[u8]) -> io::Result<usize> {
        write_all_fd(self.fd, p)?;
        Ok(p.len())
    }

    fn report_reached_stream(&self) {
        report_reached(&self.shared, &self.key, self.drop, self.remote);
    }

    fn spawn_watch(&self, before: Option<TcpInfo>) {
        let Some(before) = before else {
            return;
        };
        let ctx = WatchCtx {
            shared: Arc::clone(&self.shared),
            key: self.key.clone(),
            drop: self.drop,
            end: self.end,
            sent_at: self.sent_at.unwrap_or_else(Instant::now),
            remote: self.remote,
        };
        std::thread::spawn(move || ctx.watch_decoy(before));
    }

    fn spoof(&mut self, p: &[u8], skip: usize, first: bool) -> io::Result<usize> {
        let (plan, ok) = build_decoy_plan(&p[skip..], &self.options);
        if !ok {
            return self.unchanged(p, &plan.why);
        }
        if !plan.why.is_empty() && self.options.strict {
            let why = format!("the decoy would fall back to {}: {}", plan.how, plan.why);
            return self.unchanged(p, &why);
        }
        let (drop, ok) = self.pick_drop();
        if !ok {
            return self.unchanged(p, "no way to drop the decoy is known");
        }
        let pre = &p[..skip];
        let before = tcp_info(self.fd);
        let mut sent = 0usize;
        if !pre.is_empty() {
            self.write_plain(pre)?;
            sent += pre.len();
        }
        if first {
            // set before the send: the answer can arrive before decoySend returns
            self.drop = drop;
            self.end = pre.len() + plan.real.len();
            self.sent_at = Some(Instant::now());
            if drop.kind == DropMode::Ttl {
                if let Some(sid) = hello_session_id(&plan.decoy) {
                    if hello_session_id(p) != Some(sid) {
                        self.sid = Some(sid.to_vec());
                    }
                }
            }
        }
        let (queued, result) = decoy_send(
            self.fd,
            self.remote.ip(),
            &plan.real,
            &plan.decoy,
            drop,
            self.ipv6,
        );
        if let Err(error) = result {
            if !queued {
                let why = format!("the decoy could not be sent: {error}");
                let n = self.unchanged(&p[sent..], &why)?;
                return Ok(sent + n);
            }
            tracing::warn!(
                "Decoy222: closed the connection to {}: {}",
                self.remote,
                error
            );
            shutdown_fd(self.fd);
            return Err(io::Error::other(error));
        }
        if first {
            count(Count::Sent);
            self.spawn_watch(before);
        }
        if !plan.why.is_empty() {
            tracing::warn!(
                "Decoy222: {} decoy sent to {} with {}, {}",
                plan.how,
                self.remote,
                drop,
                plan.why
            );
        } else {
            tracing::info!(
                "Decoy222: {} decoy sent to {} with {}",
                plan.how,
                self.remote,
                drop
            );
        }
        if !plan.tail.is_empty() {
            self.write_plain(&plan.tail)?;
        }
        Ok(p.len())
    }

    /// Handles one write while the decoy stream is still before the second
    /// ClientHello; `None` means phase 2 and the write goes to `inner`.
    fn spoof_or_none(&mut self, p: &[u8]) -> Option<io::Result<usize>> {
        if self.phase == 0 {
            self.phase = 1;
            return Some(self.spoof(p, 0, true));
        }
        if self.phase == 1 && !is_change_cipher_spec(p) {
            self.phase = 2;
            let at = second_hello_at(p);
            if at >= 0 {
                return Some(self.spoof(p, at as usize, false));
            }
            return Some(self.write_plain(p));
        }
        if self.phase == 1 {
            // a ChangeCipherSpec before a second ClientHello
            return Some(self.write_plain(p));
        }
        None
    }
}

impl AsyncRead for DecoyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut *this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.len() > before {
                    let matched = match this.sid.take() {
                        Some(sid) => hello_session_id(&filled[before..]) == Some(sid.as_slice()),
                        None => false,
                    };
                    if matched {
                        this.report_reached_stream();
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for DecoyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.phase < 2 {
            if let Some(result) = this.spoof_or_none(buf) {
                return Poll::Ready(result);
            }
        }
        Pin::new(&mut *this.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.phase < 2 {
            let flat: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
            if let Some(result) = this.spoof_or_none(&flat) {
                return Poll::Ready(result);
            }
        }
        Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.phase >= 2 && self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(info) = tcp_info(this.fd) {
            *this
                .shared
                .closing
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = Some(info);
        }
        Pin::new(&mut *this.inner).poll_shutdown(cx)
    }
}

impl TransportStream for DecoyStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }

    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> crate::RawRead<'_> {
        self.inner.raw_read()
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> crate::RawRead<'_> {
        self.inner.raw_read_direct()
    }
}

pub(super) fn wrap(
    stream: BoxedTransportStream,
    options: Options,
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, String> {
    let info = stream
        .bare_tcp_socket_info()
        .ok_or_else(|| "Decoy222 needs the TCP connection itself".to_owned())?;
    let fd = info.fd;
    let fast_open = getsockopt_int(fd, libc::IPPROTO_TCP, TCP_FASTOPEN_CONNECT_OPT).unwrap_or(0);
    if fast_open != 0 {
        return Err("Decoy222 can't be combined with tcpFastOpen".to_owned());
    }
    // an MPTCP socket takes no IP_TTL, IP_OPTIONS or TCP_MD5SIG
    let protocol = getsockopt_int(fd, SOL_SOCKET_OPT, SO_PROTOCOL).unwrap_or(0);
    if protocol == IPPROTO_MPTCP_VAL {
        return Err("Decoy222 can't be combined with tcpMptcp".to_owned());
    }
    let local = unmap(info.local);
    let remote = unmap(info.remote);
    let ipv6 = remote.is_ipv6();
    let key = if options.drop.kind == DropMode::Auto {
        ttl_key_for(local, remote)
    } else {
        String::new()
    };
    warn_foreign_address(options.decoy.clone(), remote.ip());
    let shared = Arc::new(StreamShared {
        fd,
        closing: Mutex::new(None),
        reported: AtomicBool::new(false),
    });
    Ok(Box::new(DecoyStream {
        inner: stream,
        shared,
        options,
        fd,
        remote,
        ipv6,
        key,
        phase: 0,
        drop: DecoyDrop::default(),
        end: 0,
        sent_at: None,
        sid: None,
        protector,
    }))
}

pub(super) fn auto_low_ttl(
    info: TcpSocketInfo,
    protector: Option<Arc<dyn SocketProtector>>,
) -> (u8, Option<SpoofReport>) {
    let local = unmap(info.local);
    let remote = unmap(info.remote);
    let key = ttl_key_for(local, remote);
    let ipv6 = remote.is_ipv6();
    let t = ttls().decoy_ttl(&key, || {
        measure_hop(info.fd, remote, ipv6, protector.as_ref())
    });
    if t <= 0 {
        return (0, None);
    }
    let ttl = t as u8;
    let key_for_report = key.clone();
    let report: SpoofReport = Box::new(move |fake: &[u8], server: &[u8]| {
        if !answers(fake, server) {
            ttls().worked(&key_for_report);
            return;
        }
        tracing::warn!(
            "tls_spoof: the fake sent with ttl {} reached {}, lowering it",
            ttl,
            remote
        );
        ttls().reached(&key_for_report, DecoyDrop::ttl(ttl as i32));
    });
    (ttl, Some(report))
}
