//! Port of the Go fork's `decoy/conn_windows.go` and `decoy/divert_windows.go`:
//! the decoy222 stream on Windows using TransmitFile with a temp file, or
//! WinDivert when xray runs as administrator (and `transmitfile` is not set).

use super::*;

use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Seek, SeekFrom};
use std::net::SocketAddr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, RawHandle};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_DRIVER_FAILED_PRIOR_UNLOAD, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    send, setsockopt, shutdown, WSAGetLastError, WSAPoll, IPPROTO_IP, IPPROTO_IPV6,
    IPV6_UNICAST_HOPS, IP_TTL, POLLOUT, SD_BOTH, SEND_RECV_FLAGS, SOCKET, SOL_SOCKET, SO_ERROR,
    TF_USE_KERNEL_APC, TF_WRITE_BEHIND, WSAEINTR, WSAEWOULDBLOCK, WSAPOLLFD,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::System::IO::CancelIoEx;

use crate::windivert;
use crate::{BoxedTransportStream, SocketHandle, SocketProtector, TransportStream};

const SLOT_WAIT: Duration = Duration::from_millis(6000);
const SIO_TCP_INFO: u32 = 0xD8000027;
const IP_OPTIONS: i32 = 1;
const TCP_ESTABLISHED: u32 = 4;
const DIVERT_WAIT: Duration = Duration::from_secs(1);
const DIVERT_SAFE_LENGTH: usize = 1280;
const TCP_MD5_OPTION: u8 = 19;

fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        addr => addr,
    }
}

fn ensure_winsock() {
    static WINSOCK: OnceLock<()> = OnceLock::new();
    WINSOCK.get_or_init(|| {
        let mut data: windows_sys::Win32::Networking::WinSock::WSADATA =
            unsafe { std::mem::zeroed() };
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSAStartup(0x0202, &mut data);
        }
    });
}

fn wsa_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

// ------------------------------------------------------------ TCP_INFO v0

/// `TCP_INFO_v0` from mstcpip.h, Windows 10 1703 and later (88 bytes).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TcpInfo {
    state: u32,
    mss: u32,
    conn_ms: u64,
    timestamps: u8,
    _pad: [u8; 3],
    rtt_us: u32,
    min_rtt_us: u32,
    in_flight: u32,
    cwnd: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rcv_buf: u32,
    bytes_out: u64,
    bytes_in: u64,
    reordered: u32,
    bytes_retrans: u32,
    fast_retrans: u32,
    dup_acks: u32,
    timeouts: u32,
    syn_retrans: u8,
    _pad2: [u8; 3],
}

const _: () = assert!(std::mem::size_of::<TcpInfo>() == 88);

fn handle_info(socket: SOCKET) -> Option<TcpInfo> {
    ensure_winsock();
    let version: u32 = 0;
    let mut info = TcpInfo::default();
    let mut returned: u32 = 0;
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::WSAIoctl(
            socket,
            SIO_TCP_INFO,
            &version as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
            &mut info as *mut TcpInfo as *mut c_void,
            std::mem::size_of::<TcpInfo>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(info)
}

// ------------------------------------------------------------ Winsock helpers

fn setsockopt_int(socket: SOCKET, level: i32, name: i32, value: i32) -> io::Result<()> {
    let rc = unsafe {
        setsockopt(
            socket,
            level,
            name,
            &value as *const i32 as *const u8,
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        Err(wsa_error())
    } else {
        Ok(())
    }
}

fn getsockopt_int(socket: SOCKET, level: i32, name: i32) -> io::Result<i32> {
    let mut value: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as i32;
    let rc = unsafe {
        windows_sys::Win32::Networking::WinSock::getsockopt(
            socket,
            level,
            name,
            &mut value as *mut i32 as *mut u8,
            &mut len,
        )
    };
    if rc != 0 {
        Err(wsa_error())
    } else {
        Ok(value)
    }
}

fn setsockopt_bytes(socket: SOCKET, level: i32, name: i32, bytes: &[u8]) -> io::Result<()> {
    let rc = unsafe { setsockopt(socket, level, name, bytes.as_ptr(), bytes.len() as i32) };
    if rc != 0 {
        Err(wsa_error())
    } else {
        Ok(())
    }
}

fn poll_writable(socket: SOCKET) -> io::Result<()> {
    loop {
        let mut fd = WSAPOLLFD {
            fd: socket,
            events: POLLOUT,
            revents: 0,
        };
        let rc = unsafe { WSAPoll(&mut fd, 1, -1) };
        if rc >= 0 {
            return Ok(());
        }
        let code = unsafe { WSAGetLastError() };
        if code == WSAEINTR {
            continue;
        }
        return Err(io::Error::from_raw_os_error(code));
    }
}

/// Writes all of `buf` to a non-blocking socket, polling for room.
fn send_all_socket(socket: SOCKET, mut buf: &[u8]) -> io::Result<()> {
    ensure_winsock();
    while !buf.is_empty() {
        let chunk = buf.len().min(i32::MAX as usize) as i32;
        let n = unsafe { send(socket, buf.as_ptr(), chunk, 0 as SEND_RECV_FLAGS) };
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
        let code = unsafe { WSAGetLastError() };
        if code == WSAEWOULDBLOCK {
            poll_writable(socket)?;
        } else if code == WSAEINTR {
            continue;
        } else {
            return Err(io::Error::from_raw_os_error(code));
        }
    }
    Ok(())
}

fn shutdown_socket(socket: SOCKET) {
    unsafe {
        shutdown(socket, SD_BOTH);
    }
}

fn ttl_sockopt(ipv6: bool) -> (i32, i32) {
    if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
    } else {
        (IPPROTO_IP, IP_TTL)
    }
}

// ------------------------------------------------------------ WinDivert readiness

fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut returned: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

fn describe_divert_error(error: &windivert::Error) -> String {
    if let Some(code) = error.code {
        let why = match code {
            577 /* ERROR_INVALID_IMAGE_HASH */ => Some("the WinDivert driver has no valid signature"),
            1058 /* ERROR_SERVICE_DISABLED */ => Some("the WinDivert driver service is disabled"),
            x if x == ERROR_DRIVER_FAILED_PRIOR_UNLOAD => Some("another version of the WinDivert driver is loaded"),
            1275 /* ERROR_DRIVER_BLOCKED */ => Some("the WinDivert driver is blocked by security software"),
            1753 /* EPT_S_NOT_REGISTERED */ => Some("the Base Filtering Engine service is disabled"),
            _ => None,
        };
        if let Some(why) = why {
            return format!("{why}: {error}");
        }
    }
    error.to_string()
}

fn open_divert(filter: &windivert::Filter) -> Result<windivert::Handle, String> {
    windivert::open(filter, windivert::LAYER_NETWORK, 0, 0)
        .map_err(|error| describe_divert_error(&error))
}

static DIVERT_READY: OnceLock<bool> = OnceLock::new();

fn divert_ready() -> bool {
    *DIVERT_READY.get_or_init(|| {
        // the embedded drivers: no arm64 one
        if !cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
            tracing::debug!(
                "Decoy222: no WinDivert driver for {}, using the TransmitFile method instead",
                std::env::consts::ARCH
            );
            return false;
        }
        if !is_elevated() {
            tracing::debug!(
                "Decoy222: WinDivert needs xray to run as administrator, using the TransmitFile method instead"
            );
            return false;
        }
        // matches nothing: only loads the driver
        match open_divert(&windivert::Filter::reject_all()) {
            Ok(handle) => {
                let _ = handle.close();
                tracing::info!("Decoy222: using WinDivert {}", windivert::ASSET_VERSION);
                true
            }
            Err(error) => {
                tracing::warn!(
                    "Decoy222: WinDivert did not start ({error}), using the TransmitFile method instead"
                );
                false
            }
        }
    })
}

// ------------------------------------------------------------ stream state

struct StreamShared {
    socket: SOCKET,
    reported: AtomicBool,
}

fn report_reached(
    shared: &StreamShared,
    key: &str,
    drop: DecoyDrop,
    remote: SocketAddr,
    divert: bool,
    before: Option<TcpInfo>,
) {
    if shared.reported.swap(true, Ordering::SeqCst) {
        return;
    }
    // answered after a retransmit: most likely the resend still carried the decoy
    let info = handle_info(shared.socket);
    let retransmitted = match (&info, before) {
        (Some(info), Some(before)) if !divert => info.bytes_retrans > before.bytes_retrans,
        _ => false,
    };
    if retransmitted {
        count(Count::NoSwap);
        tracing::warn!(
            "Decoy222: the decoy reached {remote} in a retransmit, the TransmitFile swap may not work here"
        );
    } else {
        tracing::warn!("Decoy222: the decoy sent with {drop} reached {remote}");
    }
    if !key.is_empty() {
        count(Count::Reached);
        ttls().reached(key, drop);
    }
}

struct WatchCtx {
    shared: Arc<StreamShared>,
    key: String,
    drop: DecoyDrop,
    end: usize,
    before: TcpInfo,
    divert: bool,
    remote: SocketAddr,
}

impl WatchCtx {
    fn watch_decoy(&self) {
        let before = self.before;
        let mut acked = false;
        let mut deadline = Instant::now() + DECOY_ACK_WAIT;
        let mut wait = Duration::from_millis(5);
        loop {
            let Some(info) = handle_info(self.shared.socket) else {
                return;
            };
            if !acked
                && info.in_flight == 0
                && info.bytes_out.wrapping_sub(before.bytes_out) >= self.end as u64
            {
                acked = true;
                deadline = Instant::now() + DECOY_VERDICT_WAIT;
                // all acked with no retransmit: the server took the decoy itself.
                // with WinDivert TCP never sent the decoy, so a clean ack proves nothing
                if info.bytes_retrans == before.bytes_retrans && !self.divert {
                    report_reached(
                        &self.shared,
                        &self.key,
                        self.drop,
                        self.remote,
                        self.divert,
                        Some(self.before),
                    );
                }
            }
            if info.bytes_in > before.bytes_in {
                if !self.key.is_empty() {
                    ttls().worked(&self.key);
                }
                return;
            }
            if info.state != TCP_ESTABLISHED || Instant::now() >= deadline {
                if !self.key.is_empty() && !self.shared.reported.load(Ordering::SeqCst) {
                    count(Count::NoReply);
                    tracing::warn!(
                        "Decoy222: no answer from {} after the decoy sent with {}",
                        self.remote,
                        self.drop
                    );
                    ttls().failed(&self.key, self.drop);
                }
                return;
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(Duration::from_millis(100));
        }
    }
}

// ------------------------------------------------------------ TransmitFile slots and files

struct SlotState {
    used: usize,
    warned: Option<Instant>,
}

static SLOTS: LazyLock<(Mutex<SlotState>, std::sync::Condvar)> = LazyLock::new(|| {
    (
        Mutex::new(SlotState {
            used: 0,
            warned: None,
        }),
        std::sync::Condvar::new(),
    )
});

fn take_slot() -> bool {
    let (lock, cv) = &*SLOTS;
    let mut st = lock.lock().unwrap_or_else(|error| error.into_inner());
    if st.used < 2 {
        st.used += 1;
        return true;
    }
    let now = Instant::now();
    let should_warn = match st.warned {
        None => true,
        Some(last) => now.duration_since(last) >= Duration::from_secs(10),
    };
    if should_warn {
        st.warned = Some(now);
        tracing::warn!(
            "Decoy222: Windows sends two TransmitFile decoys at a time, new connections wait"
        );
    }
    let deadline = now + SLOT_WAIT;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (guard, timeout) = cv
            .wait_timeout(st, deadline - now)
            .unwrap_or_else(|error| error.into_inner());
        st = guard;
        if st.used < 2 {
            st.used += 1;
            return true;
        }
        if timeout.timed_out() {
            if st.used < 2 {
                st.used += 1;
                return true;
            }
            return false;
        }
    }
}

fn release_slot() {
    let (lock, cv) = &*SLOTS;
    let mut st = lock.lock().unwrap_or_else(|error| error.into_inner());
    if st.used > 0 {
        st.used -= 1;
    }
    cv.notify_one();
}

static FILE_SERIAL: AtomicU64 = AtomicU64::new(0);

fn sweep_stale() {
    static SWEEP: OnceLock<()> = OnceLock::new();
    SWEEP.get_or_init(|| {
        if let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with("xray-decoy-") {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
    });
}

struct DecoyFile {
    file: File,
    event: HANDLE,
    ov: Box<windows_sys::Win32::System::IO::OVERLAPPED>,
    started: bool,
}

unsafe impl Send for DecoyFile {}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

impl DecoyFile {
    fn new(decoy: &[u8]) -> Result<Self, String> {
        sweep_stale();
        let path = std::env::temp_dir().join(format!(
            "xray-decoy-{}-{}",
            std::process::id(),
            FILE_SERIAL.fetch_add(1, Ordering::Relaxed) + 1
        ));
        let name = wide(&path.to_string_lossy());
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ
                    | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE,
                std::ptr::null(),
                windows_sys::Win32::Storage::FileSystem::CREATE_ALWAYS,
                FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            let error = io::Error::last_os_error();
            return Err(format!("decoy file: {error}"));
        }
        let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
        if let Err(error) = file.seek_write(decoy, 0) {
            return Err(format!("decoy file: {error}"));
        }
        // TransmitFile sends from the current file position: write_at / seek_write
        // leaves it at the end of the written bytes on Windows.
        if let Err(error) = file.seek(SeekFrom::Start(0)) {
            return Err(format!("decoy file: {error}"));
        }
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            let error = io::Error::last_os_error();
            return Err(format!("decoy file: {error}"));
        }
        let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
        // the low bit keeps the completion off the Go runtime's completion port
        ov.hEvent = ((event as usize) | 1) as HANDLE;
        Ok(Self {
            file,
            event,
            ov: Box::new(ov),
            started: false,
        })
    }

    fn send(
        &mut self,
        socket: SOCKET,
        real: &[u8],
        drop: DecoyDrop,
        ipv6: bool,
    ) -> (bool, Result<(), String>) {
        let before = match handle_info(socket) {
            Some(info) => info,
            None => {
                return (
                    false,
                    Err("needs Windows 10 1703 or later (no SIO_TCP_INFO)".to_owned()),
                );
            }
        };
        let undo = match set_drop(socket, drop, ipv6) {
            Ok(undo) => undo,
            Err(error) => return (false, Err(format!("failed to set {drop}: {error}"))),
        };
        let n = real.len() as u32;
        let ok = unsafe {
            windows_sys::Win32::Networking::WinSock::TransmitFile(
                socket,
                self.file.as_raw_handle() as HANDLE,
                n,
                n,
                &mut *self.ov,
                std::ptr::null(),
                TF_USE_KERNEL_APC | TF_WRITE_BEHIND,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(997) {
                let _ = undo_drop(socket, &undo);
                return (false, Err(format!("TransmitFile failed: {error}")));
            }
        }
        self.started = true;
        if !wait_out(socket, Some(&before), n as u64) {
            // still in the kernel, where a swap would send the real bytes with
            // the drop: the caller closes
            unsafe {
                CancelIoEx(socket as HANDLE, &*self.ov);
            }
            let _ = undo_drop(socket, &undo);
            return (
                true,
                Err(format!(
                    "the decoy was not sent within {}",
                    fmt_duration(DECOY_QUEUE_WAIT)
                )),
            );
        }
        // the decoy may still sit in a queue below TCP (Wi-Fi, a tunnel adapter)
        let settle = DECOY_SETTLE
            .max(Duration::from_micros(before.rtt_us as u64))
            .min(DECOY_SETTLE_MOST);
        std::thread::sleep(settle);
        let mut result = self
            .file
            .seek_write(real, 0)
            .map(|_| ())
            .map_err(|error| error.to_string());
        // restore at once: the retransmit must carry the swapped-in real bytes without the drop
        if let Err(rerr) = undo_drop(socket, &undo) {
            if result.is_ok() {
                result = Err(format!("failed to restore the socket after {drop}: {rerr}"));
            }
        }
        (true, result)
    }

    fn finish(self, socket: SOCKET) {
        let DecoyFile {
            file,
            event,
            ov,
            started,
        } = self;
        if started {
            let wait = unsafe { WaitForSingleObject(event, DECOY_ACK_WAIT.as_millis() as u32) };
            if wait != WAIT_OBJECT_0 {
                unsafe {
                    CancelIoEx(socket as HANDLE, &*ov);
                    WaitForSingleObject(event, INFINITE);
                }
            }
        }
        // the file closes before the event; then the slot is free
        drop(file);
        drop(ov);
        unsafe {
            CloseHandle(event);
        }
        release_slot();
    }
}

enum Undo {
    Ttl { level: i32, opt: i32, old: i32 },
    Options,
}

fn set_drop(socket: SOCKET, drop: DecoyDrop, ipv6: bool) -> io::Result<Undo> {
    if drop.kind == DropMode::Options {
        setsockopt_bytes(socket, IPPROTO_IP, IP_OPTIONS, &IP_OPTION_NOPS)?;
        return Ok(Undo::Options);
    }
    let (level, opt) = ttl_sockopt(ipv6);
    let old = getsockopt_int(socket, level, opt)?;
    setsockopt_int(socket, level, opt, drop.ttl)?;
    Ok(Undo::Ttl { level, opt, old })
}

fn undo_drop(socket: SOCKET, undo: &Undo) -> io::Result<()> {
    match undo {
        Undo::Ttl { level, opt, old } => setsockopt_int(socket, *level, *opt, *old),
        Undo::Options => setsockopt_bytes(socket, IPPROTO_IP, IP_OPTIONS, &[]),
    }
}

fn wait_out(socket: SOCKET, before: Option<&TcpInfo>, n: u64) -> bool {
    let Some(before) = before else {
        return true;
    };
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while Instant::now() < deadline {
        match handle_info(socket) {
            None => return false,
            Some(info) => {
                if info.bytes_out.wrapping_sub(before.bytes_out) >= n {
                    return true;
                }
            }
        }
        std::thread::sleep(DECOY_POLL);
    }
    false
}

fn decoy_send_tf(
    socket: SOCKET,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
    ipv6: bool,
) -> (bool, Result<(), SendError>) {
    if real.len() != decoy.len() || real.is_empty() {
        return (
            false,
            Err(SendError::other(
                "internal error, the decoy and the real bytes differ in length",
            )),
        );
    }
    if !take_slot() {
        return (
            false,
            Err(SendError::other(format!(
                "no free TransmitFile slot within {}",
                fmt_duration(SLOT_WAIT)
            ))),
        );
    }
    let mut file = match DecoyFile::new(decoy) {
        Ok(file) => file,
        Err(error) => {
            release_slot();
            return (false, Err(SendError::other(error)));
        }
    };
    let (queued, result) = file.send(socket, real, drop, ipv6);
    std::thread::spawn(move || file.finish(socket));
    (queued, result.map_err(SendError::other))
}

// ------------------------------------------------------------ WinDivert send path

struct SendError {
    no_decoy: bool,
    message: String,
}

impl SendError {
    fn other(message: impl Into<String>) -> Self {
        Self {
            no_decoy: false,
            message: message.into(),
        }
    }

    fn no_decoy(message: impl Into<String>) -> Self {
        Self {
            no_decoy: true,
            message: message.into(),
        }
    }
}

struct DivertPacket {
    data: Vec<u8>,
    addr: windivert::Address,
    ip: usize,
    tcp: usize,
    at: i32,
}

impl DivertPacket {
    fn inject(&self, handle: &windivert::Handle) -> Result<(), String> {
        handle
            .send(&self.data, &self.addr)
            .map(|_| ())
            .map_err(|error| format!("WinDivert send failed: {error}"))
    }

    /// Copies the packet's headers around its share of `decoy`, making the
    /// server or the path drop it. A drop that lengthens a packet which may
    /// fill the MTU already gives two.
    fn fakes(&self, decoy: &[u8], drop: DecoyDrop) -> Result<Vec<DivertPacket>, String> {
        let n = self.data.len().saturating_sub(self.ip + self.tcp);
        if self.at < 0 || (self.at as usize) + n > decoy.len() {
            return Err("a packet outside the ClientHello".to_owned());
        }
        let payload = &decoy[self.at as usize..self.at as usize + n];
        let extra = match drop.kind {
            DropMode::Options => IP_OPTION_NOPS.len(),
            DropMode::Md5 => 20,
            _ => 0,
        };
        let mut cut = n as isize;
        let over =
            (self.data.len() + extra) as isize - self.data.len().max(DIVERT_SAFE_LENGTH) as isize;
        if over > 0 {
            cut -= over;
        }
        if cut <= 0 {
            return Err(format!("{drop} does not fit the packet"));
        }
        let cut = cut as usize;
        let mut out = Vec::new();
        let mut from = 0usize;
        let mut to = cut;
        while from < n {
            let fake = self.fake(&payload[from..to], from as u32, drop)?;
            out.push(fake);
            from = to;
            to = n;
        }
        Ok(out)
    }

    fn fake(&self, payload: &[u8], shift: u32, drop: DecoyDrop) -> Result<DivertPacket, String> {
        let v4 = self.data[0] >> 4 == 4;
        let mut f = Vec::with_capacity(self.data.len() + 24);
        f.extend_from_slice(&self.data[..self.ip]);
        if drop.kind == DropMode::Options {
            if !v4 || self.ip >= 60 {
                return Err("no room for IP options".to_owned());
            }
            f.extend_from_slice(&IP_OPTION_NOPS);
            f[0] = f[0].wrapping_add(1);
        }
        let t = f.len();
        f.extend_from_slice(&self.data[self.ip..self.ip + self.tcp]);
        let seq = u32::from_be_bytes([f[t + 4], f[t + 5], f[t + 6], f[t + 7]]);
        f[t + 4..t + 8].copy_from_slice(&seq.wrapping_add(shift).to_be_bytes());
        if drop.kind == DropMode::Md5 {
            if self.tcp > 40 {
                return Err("no room for the TCP MD5 option".to_owned());
            }
            f.extend_from_slice(&[1, 1, TCP_MD5_OPTION, 18]);
            f.resize(f.len() + 16, 0);
            f[t + 12] = f[t + 12].wrapping_add(5 << 4);
        }
        f.extend_from_slice(payload);
        if v4 {
            let total = f.len() as u16;
            put_u16_be(&mut f, 2, total);
            // Windows numbers a zero id itself (seen in a capture)
            put_u16_be(&mut f, 4, 0);
            if drop.kind == DropMode::Ttl {
                f[8] = drop.ttl as u8;
            }
        } else {
            let payload_len = (f.len() - 40) as u16;
            put_u16_be(&mut f, 4, payload_len);
            if drop.kind == DropMode::Ttl {
                f[7] = drop.ttl as u8;
            }
        }
        let mut addr = self.addr;
        if !windivert::calc_checksums(&mut f, &mut addr) {
            return Err("no checksum for the decoy packet".to_owned());
        }
        Ok(DivertPacket {
            data: f,
            addr,
            ip: 0,
            tcp: 0,
            at: 0,
        })
    }
}

fn put_u16_be(buf: &mut [u8], at: usize, value: u16) {
    if at + 1 < buf.len() {
        buf[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
}

fn packet_headers(b: &[u8]) -> (usize, usize, bool) {
    if b.len() < 40 {
        return (0, 0, false);
    }
    let (ip, ok) = match b[0] >> 4 {
        4 => (((b[0] & 15) as usize) * 4, b[9] == 6),
        6 => (40, b[6] == 6),
        _ => (0, false),
    };
    if !ok || ip < 20 || b.len() < ip + 20 {
        return (0, 0, false);
    }
    let tcp = ((b[ip + 12] >> 4) as usize) * 4;
    (ip, tcp, tcp >= 20 && b.len() >= ip + tcp)
}

fn divert_send(
    socket: SOCKET,
    local: SocketAddr,
    remote: SocketAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
) -> (bool, Result<(), SendError>) {
    let filter = match windivert::Filter::outbound_tcp_payload(remote, local.port()) {
        Ok(filter) => filter,
        Err(error) => {
            return (false, Err(SendError::other(format!("WinDivert: {error}"))));
        }
    };
    let handle = match open_divert(&filter) {
        Ok(handle) => Arc::new(handle),
        Err(error) => {
            return (false, Err(SendError::other(format!("WinDivert: {error}"))));
        }
    };
    if let Err(error) = send_all_socket(socket, real) {
        let _ = handle.close();
        return (true, Err(SendError::other(error.to_string())));
    }
    let h2 = Arc::clone(&handle);
    let real_len = real.len();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; windivert::MTU_MAX];
        let mut packets: Vec<DivertPacket> = Vec::new();
        let mut have = 0usize;
        let mut whole = true;
        let mut base = 0u32;
        while have < real_len {
            let (n, addr) = match h2.recv(&mut buf) {
                Ok(value) => value,
                Err(_) => break,
            };
            let data = buf[..n].to_vec();
            let (ip, tcp, ok) = packet_headers(&data);
            let seq = if ok {
                u32::from_be_bytes([data[ip + 4], data[ip + 5], data[ip + 6], data[ip + 7]])
            } else {
                0
            };
            // kept even when odd: every packet taken goes back on the wire
            packets.push(DivertPacket {
                data,
                addr,
                ip,
                tcp,
                at: 0,
            });
            whole = ok;
            if !whole {
                break;
            }
            if packets.len() == 1 {
                base = seq;
            }
            let packet = packets.last_mut().expect("packet pushed");
            packet.at = seq.wrapping_sub(base) as i32;
            have += packet.data.len() - packet.ip - packet.tcp;
        }
        let _ = tx.send((packets, whole, have));
    });
    let first = rx.recv_timeout(DIVERT_WAIT).ok();
    let _ = handle.shutdown_recv();
    let (packets, whole, have) = match first {
        Some(value) => value,
        None => rx.recv().unwrap_or_else(|_| (Vec::new(), false, 0)),
    };
    if packets.is_empty() {
        let _ = handle.close();
        return (
            true,
            Err(SendError::no_decoy(format!(
                "WinDivert saw no packet within {} (another WinDivert program?)",
                fmt_duration(DIVERT_WAIT)
            ))),
        );
    }
    let mut error: Option<SendError> = None;
    let mut fakes: Vec<DivertPacket> = Vec::new();
    if !whole || have != real.len() {
        error = Some(SendError::no_decoy(format!(
            "WinDivert saw {} of {} bytes",
            have,
            real.len()
        )));
    } else {
        for packet in &packets {
            match packet.fakes(decoy, drop) {
                Ok(mut list) => fakes.append(&mut list),
                Err(ferr) => {
                    fakes.clear();
                    error = Some(SendError::no_decoy(ferr));
                    break;
                }
            }
        }
    }
    for packet in fakes.iter().chain(packets.iter()) {
        if let Err(error_text) = packet.inject(&handle) {
            if error.is_none() {
                error = Some(SendError::no_decoy(error_text));
            }
        }
    }
    let _ = handle.close();
    (true, error.map_or(Ok(()), Err))
}

// ------------------------------------------------------------ hop measurement

struct HopProbe {
    remote: SocketAddr,
    local: SocketAddr,
    ipv6: bool,
    wait: Duration,
    protector: Option<Arc<dyn SocketProtector>>,
}

impl HopProbe {
    fn start(&self, ttl: i32) -> Option<socket2::Socket> {
        let domain = if self.ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .ok()?;
        if let Some(protector) = &self.protector {
            protector
                .protect(SocketHandle::from_raw(sock.as_raw_socket() as i64))
                .ok()?;
        }
        sock.set_nonblocking(true).ok()?;
        let socket = sock.as_raw_socket() as SOCKET;
        let (level, opt) = ttl_sockopt(self.ipv6);
        setsockopt_int(socket, level, opt, ttl).ok()?;
        let local = match self.local {
            SocketAddr::V4(v4) => SocketAddr::V4(std::net::SocketAddrV4::new(*v4.ip(), 0)),
            SocketAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(
                *v6.ip(),
                0,
                v6.flowinfo(),
                v6.scope_id(),
            )),
        };
        sock.bind(&socket2::SockAddr::from(local)).ok()?;
        match sock.connect(&socket2::SockAddr::from(self.remote)) {
            Ok(()) => Some(sock),
            Err(error) => {
                let raw = error.raw_os_error().unwrap_or(0);
                if error.kind() == io::ErrorKind::WouldBlock || raw == WSAEWOULDBLOCK {
                    Some(sock)
                } else {
                    None
                }
            }
        }
    }

    fn round(&self, ttls: &[i32]) -> i32 {
        struct Probe {
            sock: Option<socket2::Socket>,
            ttl: i32,
        }
        let mut probes: Vec<Probe> = Vec::with_capacity(ttls.len());
        for &ttl in ttls {
            probes.push(Probe {
                sock: self.start(ttl),
                ttl,
            });
        }
        let mut active = probes.iter().filter(|p| p.sock.is_some()).count();
        let mut hop = 0;
        let start = Instant::now();
        let mut deadline = start + self.wait;
        while active > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let mut fds: Vec<WSAPOLLFD> = Vec::with_capacity(active);
            let mut idxs: Vec<usize> = Vec::with_capacity(active);
            for (i, probe) in probes.iter().enumerate() {
                if let Some(sock) = &probe.sock {
                    fds.push(WSAPOLLFD {
                        fd: sock.as_raw_socket() as SOCKET,
                        events: POLLOUT,
                        revents: 0,
                    });
                    idxs.push(i);
                }
            }
            if fds.is_empty() {
                break;
            }
            let remaining = deadline - now;
            let timeout = remaining.as_millis().min(i32::MAX as u128) as i32;
            let rc = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, timeout) };
            if rc < 0 {
                let code = unsafe { WSAGetLastError() };
                if code == WSAEINTR {
                    continue;
                }
                break;
            }
            if rc == 0 {
                continue;
            }
            for (k, pfd) in fds.iter().enumerate() {
                if pfd.revents == 0 {
                    continue;
                }
                let i = idxs[k];
                if let Some(sock) = &probes[i].sock {
                    let socket = sock.as_raw_socket() as SOCKET;
                    let ok = getsockopt_int(socket, SOL_SOCKET, SO_ERROR).unwrap_or(-1) == 0;
                    if ok {
                        let _ = sock.set_linger(Some(Duration::ZERO));
                        let ttl = probes[i].ttl;
                        if hop == 0 || ttl < hop {
                            let grace = HOP_GRACE.max(start.elapsed() / 4);
                            if hop == 0 && Instant::now() + grace < deadline {
                                deadline = Instant::now() + grace;
                            }
                            hop = ttl;
                        }
                    }
                }
                probes[i].sock = None;
                active -= 1;
            }
        }
        probes.clear();
        hop
    }
}

/// Returns the lowest TTL whose SYN completes, 0 when none does, -1 when the
/// real socket is closed already.
fn measure_hop(
    socket: SOCKET,
    local: SocketAddr,
    remote: SocketAddr,
    ipv6: bool,
    protector: Option<&Arc<dyn SocketProtector>>,
) -> i32 {
    let info = handle_info(socket);
    let mut wait = HOP_WAIT;
    if let Some(info) = info {
        if info.rtt_us > 0 {
            wait = HOP_WAIT
                .min(Duration::from_micros(2 * info.rtt_us as u64) + Duration::from_millis(100));
        }
    }
    let probe = HopProbe {
        remote,
        local,
        ipv6,
        wait,
        protector: protector.cloned(),
    };
    search_hop(|ttls| probe.round(ttls))
}

// ------------------------------------------------------------ stream

pub(super) struct DecoyStream {
    inner: BoxedTransportStream,
    shared: Arc<StreamShared>,
    options: Options,
    socket: SOCKET,
    local: SocketAddr,
    remote: SocketAddr,
    ipv6: bool,
    key: String,
    phase: u8,
    drop: DecoyDrop,
    end: usize,
    before: Option<TcpInfo>,
    divert: bool,
    sid: Option<Vec<u8>>,
    protector: Option<Arc<dyn SocketProtector>>,
}

impl DecoyStream {
    fn use_divert(&self) -> bool {
        !self.options.transmit_file() && divert_ready()
    }

    fn usable(&self, drop: DecoyDrop) -> bool {
        match drop.kind {
            DropMode::Ttl => true,
            DropMode::Options => !self.ipv6,
            DropMode::Md5 => self.use_divert(),
            DropMode::Auto => false,
        }
    }

    fn auto_ttl(&self) -> i32 {
        let key = self.key.clone();
        let socket = self.socket;
        let local = self.local;
        let remote = self.remote;
        let ipv6 = self.ipv6;
        let protector = self.protector.clone();
        ttls().decoy_ttl(&key, || {
            let hop = measure_hop(socket, local, remote, ipv6, protector.as_ref());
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

    fn unchanged(&mut self, p: &[u8], why: &str) -> io::Result<usize> {
        if self.options.strict {
            shutdown_socket(self.socket);
            let message = format!(
                "Decoy222 strict: closed the connection to {}, {}",
                self.remote, why
            );
            tracing::warn!("{message}");
            return Err(io::Error::other(message));
        }
        count(Count::Unchanged);
        tracing::warn!("Decoy222: sent unchanged to {}, {}", self.remote, why);
        send_all_socket(self.socket, p)?;
        Ok(p.len())
    }

    fn write_plain(&self, p: &[u8]) -> io::Result<usize> {
        send_all_socket(self.socket, p)?;
        Ok(p.len())
    }

    fn report_reached_stream(&self) {
        report_reached(
            &self.shared,
            &self.key,
            self.drop,
            self.remote,
            self.divert,
            self.before,
        );
    }

    fn spawn_watch(&self) {
        let Some(before) = self.before else {
            return;
        };
        let ctx = WatchCtx {
            shared: Arc::clone(&self.shared),
            key: self.key.clone(),
            drop: self.drop,
            end: self.end,
            before,
            divert: self.divert,
            remote: self.remote,
        };
        std::thread::spawn(move || ctx.watch_decoy());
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
            let mut why = "no way to drop the decoy is known".to_owned();
            if drop.kind == DropMode::Md5 {
                why = format!(
                    "{drop} needs WinDivert, which needs xray to run as administrator (x86 builds only)"
                );
                if self.options.transmit_file() {
                    why = format!("{drop} needs WinDivert, which transmitfile turns off");
                }
            }
            return self.unchanged(p, &why);
        }
        let pre = &p[..skip];
        let before = handle_info(self.socket);
        let mut sent = 0usize;
        if !pre.is_empty() {
            self.write_plain(pre)?;
            sent += pre.len();
            // the prefix must leave before the drop is set
            let left = wait_out(self.socket, before.as_ref(), pre.len() as u64);
            if !left {
                let why = "the bytes before the ClientHello did not leave";
                let n = self.unchanged(&p[sent..], why)?;
                return Ok(sent + n);
            }
        }
        let divert = self.use_divert();
        if first {
            // set before the send: the answer can arrive before it returns
            self.drop = drop;
            self.end = pre.len() + plan.real.len();
            self.before = before;
            self.divert = divert;
            if let Some(sid) = hello_session_id(&plan.decoy) {
                if hello_session_id(p) != Some(sid) {
                    self.sid = Some(sid.to_vec());
                }
            }
        }
        let (queued, result): (bool, Result<(), SendError>) = if divert {
            divert_send(
                self.socket,
                self.local,
                self.remote,
                &plan.real,
                &plan.decoy,
                drop,
            )
        } else {
            decoy_send_tf(self.socket, &plan.real, &plan.decoy, drop, self.ipv6)
        };
        match result {
            Ok(()) => {
                if first {
                    count(Count::Sent);
                    self.spawn_watch();
                }
                let by = if divert { "WinDivert" } else { "TransmitFile" };
                if !plan.why.is_empty() {
                    tracing::warn!(
                        "Decoy222: {} decoy sent to {} with {} by {}, {}",
                        plan.how,
                        self.remote,
                        drop,
                        by,
                        plan.why
                    );
                } else {
                    tracing::info!(
                        "Decoy222: {} decoy sent to {} with {} by {}",
                        plan.how,
                        self.remote,
                        drop,
                        by
                    );
                }
            }
            Err(error) if error.no_decoy && !self.options.strict => {
                count(Count::Unchanged);
                tracing::warn!(
                    "Decoy222: sent unchanged to {}, {}",
                    self.remote,
                    error.message
                );
            }
            Err(error) if !queued => {
                let why = format!("the decoy could not be sent: {}", error.message);
                let n = self.unchanged(&p[sent..], &why)?;
                return Ok(sent + n);
            }
            Err(error) => {
                tracing::warn!(
                    "Decoy222: closed the connection to {}: {}",
                    self.remote,
                    error.message
                );
                shutdown_socket(self.socket);
                return Err(io::Error::other(error.message));
            }
        }
        if !plan.tail.is_empty() {
            self.write_plain(&plan.tail)?;
        }
        Ok(p.len())
    }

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
}

pub(super) fn wrap(
    stream: BoxedTransportStream,
    options: Options,
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, String> {
    let info = stream
        .bare_tcp_socket_info()
        .ok_or_else(|| "Decoy222 needs the TCP connection itself".to_owned())?;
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
        socket: info.socket,
        reported: AtomicBool::new(false),
    });
    Ok(Box::new(DecoyStream {
        inner: stream,
        shared,
        options,
        socket: info.socket,
        local,
        remote,
        ipv6,
        key,
        phase: 0,
        drop: DecoyDrop::default(),
        end: 0,
        before: None,
        divert: false,
        sid: None,
        protector,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_packet_v4(payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 20 + 20 + payload.len()];
        let total = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1000u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&40000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn packet(data: Vec<u8>) -> DivertPacket {
        let (ip, tcp, ok) = packet_headers(&data);
        assert!(ok);
        DivertPacket {
            data,
            addr: windivert::Address::default(),
            ip,
            tcp,
            at: 0,
        }
    }

    #[test]
    fn packet_headers_handles_ipv4_options_and_ipv6() {
        let mut pkt = real_packet_v4(b"abc");
        assert_eq!(packet_headers(&pkt), (20, 20, true));
        // IPv4 with 4 bytes of options: ihl=6, TCP starts at 24.
        let mut with_opts = pkt[..20].to_vec();
        with_opts[0] = 0x46;
        with_opts.extend_from_slice(&[1, 1, 1, 1]);
        with_opts.extend_from_slice(&pkt[20..]);
        let (ip, tcp, ok) = packet_headers(&with_opts);
        assert!(ok);
        assert_eq!((ip, tcp), (24, 20));
        // IPv6 header + TCP.
        let mut v6 = vec![0u8; 40 + 20];
        v6[0] = 0x60;
        v6[6] = 6;
        v6[52] = 0x50;
        assert_eq!(packet_headers(&v6), (40, 20, true));
        // Truncated and wrong protocol.
        assert!(!packet_headers(&pkt[..39]).2);
        pkt[9] = 17;
        assert!(!packet_headers(&pkt).2);
    }

    #[test]
    fn fakes_ttl_and_md5_and_options_rewrite_headers() {
        let real = real_packet_v4(b"REALDATA");
        let ttl_fakes = packet(real.clone())
            .fakes(b"DECOYDAT", DecoyDrop::ttl(7))
            .unwrap();
        assert_eq!(ttl_fakes.len(), 1);
        let fake = &ttl_fakes[0];
        assert_eq!(fake.data.len(), real.len());
        assert_eq!(fake.data[8], 7);
        assert_eq!(&fake.data[4..6], &[0, 0]);
        assert_eq!(&fake.data[40..], b"DECOYDAT");
        assert_eq!(&fake.data[24..28], &1000u32.to_be_bytes());
        assert_ne!(fake.addr.bits & (1 << 21), 0);
        assert_ne!(fake.addr.bits & (1 << 22), 0);
        assert_eq!(
            u16::from_be_bytes([fake.data[2], fake.data[3]]) as usize,
            fake.data.len()
        );

        let md5_fakes = packet(real.clone())
            .fakes(b"DECOYDAT", DecoyDrop::md5())
            .unwrap();
        let md5_fake = &md5_fakes[0];
        assert_eq!(md5_fake.data.len(), real.len() + 20);
        assert_eq!(md5_fake.data[20 + 12], 0xa0);
        assert_eq!(&md5_fake.data[40..44], &[1, 1, 19, 18]);
        assert_eq!(&md5_fake.data[44..60], &[0u8; 16]);
        assert_eq!(&md5_fake.data[60..], b"DECOYDAT");
        assert_eq!(
            u16::from_be_bytes([md5_fake.data[2], md5_fake.data[3]]) as usize,
            md5_fake.data.len()
        );

        let opt_fakes = packet(real.clone())
            .fakes(b"DECOYDAT", DecoyDrop::options())
            .unwrap();
        let opt_fake = &opt_fakes[0];
        assert_eq!(opt_fake.data.len(), real.len() + 4);
        assert_eq!(opt_fake.data[0], 0x46);
        assert_eq!(&opt_fake.data[20..24], &[1, 1, 1, 1]);
        assert_eq!(&opt_fake.data[24 + 20..], b"DECOYDAT");
    }

    #[test]
    fn fakes_reject_bad_offsets_and_split_long_payloads() {
        let real = real_packet_v4(b"0123456789");
        let mut p = packet(real.clone());
        p.at = 5;
        assert!(p.fakes(b"0123456789", DecoyDrop::ttl(5)).is_err());
        p.at = -1;
        assert!(p.fakes(b"0123456789", DecoyDrop::ttl(5)).is_err());

        // A 1400-byte payload with MD5 lengthens past the largest safe packet:
        // the first fake carries 1380 bytes and a second one carries the rest.
        let big: Vec<u8> = (0..1400u32).map(|i| (i % 251) as u8).collect();
        let real_big = real_packet_v4(&big);
        let fakes = packet(real_big.clone())
            .fakes(&big, DecoyDrop::md5())
            .unwrap();
        assert_eq!(fakes.len(), 2);
        let first_payload = &fakes[0].data[60..];
        let second_payload = &fakes[1].data[60..];
        assert_eq!(first_payload.len(), 1380);
        assert_eq!(second_payload.len(), 20);
        assert_eq!(first_payload, &big[..1380]);
        assert_eq!(second_payload, &big[1380..]);
        assert_eq!(fakes[0].data.len(), real_big.len());
        let seq1 = u32::from_be_bytes([
            fakes[1].data[24],
            fakes[1].data[25],
            fakes[1].data[26],
            fakes[1].data[27],
        ]);
        assert_eq!(seq1, 1000 + 1380);
        assert_eq!(
            u16::from_be_bytes([fakes[1].data[2], fakes[1].data[3]]) as usize,
            fakes[1].data.len()
        );
    }

    #[test]
    fn decoy_file_round_trips_to_temp_storage() {
        let file = DecoyFile::new(b"fake-clienthello").expect("create decoy file");
        assert!(!file.event.is_null());
        let mut buf = [0u8; 16];
        use std::os::windows::fs::FileExt;
        assert_eq!(file.file.seek_read(&mut buf, 0).unwrap(), 16);
        assert_eq!(&buf, b"fake-clienthello");
        file.finish(0);
    }

    #[test]
    #[ignore = "network test against 1.1.1.1:443 exercising the TransmitFile path"]
    fn transmitfile_decoy_reaches_a_real_tls_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let sent_before = count_of(Count::Sent);
            let options = crate::decoy::parse("transmitfile.hello.5.allowed.example.com")
                .expect("parse transmitfile decoy");
            assert!(options.transmit_file());
            let addr: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut stream = crate::decoy::wrap(Box::new(stream), options, None)
                .unwrap_or_else(|error| panic!("wrap: {error}"));
            let hello = crate::decoy::fresh_hello("cloudflare.com").unwrap();
            stream.write_all(&hello).await.unwrap();
            assert!(
                count_of(Count::Sent) > sent_before,
                "TransmitFile decoy must send"
            );
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(std::time::Duration::from_secs(8), stream.read(&mut buf))
                .await
                .expect("read timed out")
                .expect("read");
            assert!(n > 0, "expected server bytes");
        });
    }
}
