//! Port of the Go fork's two `windivert` packages (under `decoy` and
//! `tlsspoof`), merged into one internal module: a pure user-mode binding to
//! the signed WinDivert 2.2.2 kernel driver on Windows amd64 and x86. The
//! driver is embedded and installed on first use; no WinDivert.dll is needed.
//!
//! Upstream: https://github.com/basil00/WinDivert v2.2.2, redistributed under
//! its LGPL v3 option; see `assets/windivert/LICENSE.txt`.

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_DRIVER_FAILED_PRIOR_UNLOAD,
    ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DISABLED, ERROR_SERVICE_EXISTS, GENERIC_READ, GENERIC_WRITE, HANDLE,
    WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, StartServiceW,
    SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
    SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, ReleaseMutex, WaitForSingleObject, INFINITE,
};
#[cfg(target_arch = "x86")]
use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process, OpenProcessToken};
use windows_sys::Win32::System::IO::{DeviceIoControl, GetOverlappedResult, OVERLAPPED};

pub(crate) const ASSET_VERSION: &str = "2.2.2";

/// `WINDIVERT_MTU_MAX`: a receive buffer this long holds any packet.
pub(crate) const MTU_MAX: usize = 40 + 0xffff;

pub(crate) const LAYER_NETWORK: u32 = 0;

pub(crate) const FLAG_SNIFF: u64 = 0x0001;
#[allow(dead_code)]
pub(crate) const FLAG_SEND_ONLY: u64 = 0x0008;

pub(crate) const PRIORITY_HIGHEST: i32 = 30000;
const PRIORITY_LOWEST: i32 = -30000;

// IOCTLs from windivert_device.h: CTL_CODE(FILE_DEVICE_NETWORK, function, method, access).
const FILE_DEVICE_NETWORK: u32 = 0x12;
const METHOD_IN_DIRECT: u32 = 1;
const METHOD_OUT_DIRECT: u32 = 2;
const ACCESS_READ: u32 = 1;
const ACCESS_READ_WRITE: u32 = 3;

const fn ctl_code(function: u32, method: u32, access: u32) -> u32 {
    (FILE_DEVICE_NETWORK << 16) | (access << 14) | (function << 2) | method
}

const IOCTL_INITIALIZE: u32 = ctl_code(0x921, METHOD_OUT_DIRECT, ACCESS_READ_WRITE);
const IOCTL_STARTUP: u32 = ctl_code(0x922, METHOD_IN_DIRECT, ACCESS_READ_WRITE);
const IOCTL_RECV: u32 = ctl_code(0x923, METHOD_OUT_DIRECT, ACCESS_READ);
const IOCTL_SEND: u32 = ctl_code(0x924, METHOD_IN_DIRECT, ACCESS_READ_WRITE);
const IOCTL_SHUTDOWN: u32 = ctl_code(0x927, METHOD_IN_DIRECT, ACCESS_READ_WRITE);

const IOCTL_SIZE: usize = 16;
const VERSION_SIZE: usize = 64;
const MAGIC_DLL: u64 = 0x4c4c447669645724;
const MAGIC_SYS: u64 = 0x5359537669645723;
const VERSION_MAJOR: u32 = 2;
const VERSION_MINOR: u32 = 2;

const SHUTDOWN_RECV: u32 = 1;

#[derive(Debug, Clone)]
pub(crate) struct Error {
    pub(crate) code: Option<u32>,
    pub(crate) message: String,
}

impl Error {
    pub(crate) fn msg(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
        }
    }

    pub(crate) fn os(code: u32, context: &str) -> Self {
        Self {
            code: Some(code),
            message: format!("{context}: {}", io::Error::from_raw_os_error(code as i32)),
        }
    }

    fn last(context: &str) -> Self {
        Self::os(unsafe { GetLastError() }, context)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

fn wide(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

// ------------------------------------------------------------ Address

/// `WINDIVERT_ADDRESS` from windivert.h: 80 bytes, little-endian on amd64 and 386.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Address {
    pub(crate) timestamp: i64,
    pub(crate) bits: u32,
    pub(crate) reserved2: u32,
    pub(crate) union_data: [u8; 64],
}

impl Default for Address {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bits: 0,
            reserved2: 0,
            union_data: [0; 64],
        }
    }
}

const ADDR_BIT_IPV6: u32 = 20;
const ADDR_BIT_IP_CHECKSUM: u32 = 21;
const ADDR_BIT_TCP_CHECKSUM: u32 = 22;

impl Address {
    pub(crate) fn ipv6(&self) -> bool {
        self.bits & (1 << ADDR_BIT_IPV6) != 0
    }

    pub(crate) fn set_ip_checksum(&mut self, value: bool) {
        self.set_bit(ADDR_BIT_IP_CHECKSUM, value);
    }

    pub(crate) fn set_tcp_checksum(&mut self, value: bool) {
        self.set_bit(ADDR_BIT_TCP_CHECKSUM, value);
    }

    fn set_bit(&mut self, bit: u32, value: bool) {
        if value {
            self.bits |= 1 << bit;
        } else {
            self.bits &= !(1 << bit);
        }
    }
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

// ------------------------------------------------------------ filters

const FILTER_INST_BYTES: usize = 24;
const FILTER_MAX_INSTS: usize = 256;

const FIELD_ZERO: u16 = 0;
const FIELD_OUTBOUND: u16 = 2;
const FIELD_IP: u16 = 5;
const FIELD_IPV6: u16 = 6;
const FIELD_TCP: u16 = 8;
const FIELD_IP_SRC_ADDR: u16 = 21;
const FIELD_IP_DST_ADDR: u16 = 22;
const FIELD_IPV6_SRC_ADDR: u16 = 28;
const FIELD_IPV6_DST_ADDR: u16 = 29;
const FIELD_TCP_SRC_PORT: u16 = 38;
const FIELD_TCP_DST_PORT: u16 = 39;
const FIELD_TCP_PAYLOAD_LENGTH: u16 = 52;

const TEST_EQ: u8 = 0;
const TEST_GT: u8 = 4;

const RESULT_ACCEPT: u16 = 0x7ffe;
const RESULT_REJECT: u16 = 0x7fff;

const FILTER_FLAG_INBOUND: u64 = 0x0010;
const FILTER_FLAG_OUTBOUND: u64 = 0x0020;
const FILTER_FLAG_IP: u64 = 0x0040;
const FILTER_FLAG_IPV6: u64 = 0x0080;

#[derive(Clone)]
struct FilterInst {
    field: u16,
    test: u8,
    arg: [u32; 4],
}

/// A compiled-shaped filter specification for `open`; the zero value rejects all.
#[derive(Clone, Default)]
pub(crate) struct Filter {
    insts: Vec<FilterInst>,
    flags: u64,
}

fn unmap(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        addr => addr,
    }
}

fn arg_uint32(value: u32) -> [u32; 4] {
    [value, 0, 0, 0]
}

fn arg_ipv4(addr: std::net::IpAddr) -> [u32; 4] {
    match addr {
        std::net::IpAddr::V4(v4) => {
            let b = v4.octets();
            // IPv4-mapped IPv6 form the driver compares against.
            [u32::from_be_bytes(b), 0x0000ffff, 0, 0]
        }
        std::net::IpAddr::V6(_) => [0; 4],
    }
}

fn arg_ipv6(addr: std::net::IpAddr) -> [u32; 4] {
    match addr {
        std::net::IpAddr::V6(v6) => {
            let b = v6.octets();
            [
                u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
                u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
                u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            ]
        }
        std::net::IpAddr::V4(_) => [0; 4],
    }
}

impl Filter {
    /// `RejectAll`: matches nothing, only loads the driver.
    pub(crate) fn reject_all() -> Self {
        Self::default()
    }

    fn add(&mut self, field: u16, test: u8, arg: [u32; 4]) {
        self.insts.push(FilterInst { field, test, arg });
    }

    /// `OutboundTCPPayload`: outbound TCP packets with a payload from local
    /// port `src_port` to `dst`.
    pub(crate) fn outbound_tcp_payload(
        dst: std::net::SocketAddr,
        src_port: u16,
    ) -> Result<Self, Error> {
        let dst = unmap(dst);
        let mut f = Self {
            insts: Vec::new(),
            flags: FILTER_FLAG_OUTBOUND,
        };
        f.add(FIELD_OUTBOUND, TEST_EQ, arg_uint32(1));
        if dst.ip().is_ipv4() {
            f.flags |= FILTER_FLAG_IP;
            f.add(FIELD_IP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_TCP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_IP_DST_ADDR, TEST_EQ, arg_ipv4(dst.ip()));
        } else {
            f.flags |= FILTER_FLAG_IPV6;
            f.add(FIELD_IPV6, TEST_EQ, arg_uint32(1));
            f.add(FIELD_TCP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_IPV6_DST_ADDR, TEST_EQ, arg_ipv6(dst.ip()));
        }
        f.add(FIELD_TCP_DST_PORT, TEST_EQ, arg_uint32(dst.port() as u32));
        f.add(FIELD_TCP_SRC_PORT, TEST_EQ, arg_uint32(src_port as u32));
        f.add(FIELD_TCP_PAYLOAD_LENGTH, TEST_GT, arg_uint32(0));
        Ok(f)
    }

    /// `OutboundTCP`: outbound TCP packets of the 5-tuple `src -> dst`.
    pub(crate) fn outbound_tcp(
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
    ) -> Result<Self, Error> {
        Self::tcp_flow(src, dst, true)
    }

    /// `InboundTCP`: the reverse of `OutboundTCP`.
    pub(crate) fn inbound_tcp(
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
    ) -> Result<Self, Error> {
        Self::tcp_flow(src, dst, false)
    }

    fn tcp_flow(
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        outbound: bool,
    ) -> Result<Self, Error> {
        let src = unmap(src);
        let dst = unmap(dst);
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(Error::msg("windivert: filter: mixed IPv4/IPv6"));
        }
        let (src, dst) = if outbound { (src, dst) } else { (dst, src) };
        let mut f = Self {
            insts: Vec::new(),
            flags: if outbound {
                FILTER_FLAG_OUTBOUND
            } else {
                FILTER_FLAG_INBOUND
            },
        };
        f.add(
            FIELD_OUTBOUND,
            TEST_EQ,
            arg_uint32(if outbound { 1 } else { 0 }),
        );
        if src.is_ipv4() {
            f.flags |= FILTER_FLAG_IP;
            f.add(FIELD_IP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_TCP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_IP_SRC_ADDR, TEST_EQ, arg_ipv4(src.ip()));
            f.add(FIELD_IP_DST_ADDR, TEST_EQ, arg_ipv4(dst.ip()));
        } else {
            f.flags |= FILTER_FLAG_IPV6;
            f.add(FIELD_IPV6, TEST_EQ, arg_uint32(1));
            f.add(FIELD_TCP, TEST_EQ, arg_uint32(1));
            f.add(FIELD_IPV6_SRC_ADDR, TEST_EQ, arg_ipv6(src.ip()));
            f.add(FIELD_IPV6_DST_ADDR, TEST_EQ, arg_ipv6(dst.ip()));
        }
        f.add(FIELD_TCP_SRC_PORT, TEST_EQ, arg_uint32(src.port() as u32));
        f.add(FIELD_TCP_DST_PORT, TEST_EQ, arg_uint32(dst.port() as u32));
        Ok(f)
    }

    fn encode(&self) -> Result<(Vec<u8>, u64), Error> {
        if self.insts.is_empty() {
            return Ok((
                encode_inst(
                    &FilterInst {
                        field: FIELD_ZERO,
                        test: TEST_EQ,
                        arg: [0; 4],
                    },
                    RESULT_REJECT,
                    RESULT_REJECT,
                ),
                0,
            ));
        }
        if self.insts.len() >= FILTER_MAX_INSTS {
            return Err(Error::msg("windivert: filter too long"));
        }
        let mut out = Vec::with_capacity(FILTER_INST_BYTES * self.insts.len());
        for (i, inst) in self.insts.iter().enumerate() {
            let success = if i + 1 == self.insts.len() {
                RESULT_ACCEPT
            } else {
                (i + 1) as u16
            };
            out.extend_from_slice(&encode_inst(inst, success, RESULT_REJECT));
        }
        Ok((out, self.flags))
    }
}

fn encode_inst(inst: &FilterInst, success: u16, failure: u16) -> Vec<u8> {
    let mut b = vec![0u8; FILTER_INST_BYTES];
    let word0 =
        (inst.field as u32 & 0x7ff) | ((inst.test as u32 & 0x1f) << 11) | ((success as u32) << 16);
    let word1 = failure as u32;
    b[0..4].copy_from_slice(&word0.to_le_bytes());
    b[4..8].copy_from_slice(&word1.to_le_bytes());
    for (i, arg) in inst.arg.iter().enumerate() {
        let at = 8 + 4 * i;
        b[at..at + 4].copy_from_slice(&arg.to_le_bytes());
    }
    b
}

// ------------------------------------------------------------ checksums

fn sum(mut s: u32, mut b: &[u8]) -> u32 {
    while b.len() >= 2 {
        s += ((b[0] as u32) << 8) | b[1] as u32;
        b = &b[2..];
    }
    if let Some(&last) = b.first() {
        s += (last as u32) << 8;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s >> 16) + (s & 0xffff);
    }
    !(s as u16)
}

/// `CalcChecksums`: fills in the IPv4 header checksum and the TCP checksum of
/// an IPv4 or IPv6 TCP packet and marks them valid in `addr`.
pub(crate) fn calc_checksums(packet: &mut [u8], addr: &mut Address) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let version = packet[0] >> 4;
    let ip_len: usize;
    let pseudo: Vec<u8>;
    match version {
        4 => {
            ip_len = ((packet[0] & 15) as usize) * 4;
            if ip_len < 20 || packet.len() < ip_len + 20 || packet[9] != 6 {
                return false;
            }
            packet[10] = 0;
            packet[11] = 0;
            let csum = fold(sum(0, &packet[..ip_len]));
            packet[10..12].copy_from_slice(&csum.to_be_bytes());
            let mut p = Vec::with_capacity(12);
            p.extend_from_slice(&packet[12..20]);
            p.extend_from_slice(&[0, 6, 0, 0]);
            let tcp_len = (packet.len() - ip_len) as u16;
            p[10..12].copy_from_slice(&tcp_len.to_be_bytes());
            pseudo = p;
        }
        6 => {
            ip_len = 40;
            if packet.len() < ip_len + 20 || packet[6] != 6 {
                return false;
            }
            let mut p = Vec::with_capacity(40);
            p.extend_from_slice(&packet[8..40]);
            p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 6]);
            let tcp_len = (packet.len() - ip_len) as u32;
            p[32..36].copy_from_slice(&tcp_len.to_be_bytes());
            pseudo = p;
        }
        _ => return false,
    }
    let tcp = &mut packet[ip_len..];
    tcp[16] = 0;
    tcp[17] = 0;
    let csum = fold(sum(sum(0, &pseudo), tcp));
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    if version == 4 {
        addr.set_ip_checksum(true);
    }
    addr.set_tcp_checksum(true);
    true
}

// ------------------------------------------------------------ driver install

const DRIVER_SERVICE_NAME: &str = "WinDivert";
const DRIVER_DEVICE_NAME: &str = r"\\.\WinDivert";

static DRIVER: OnceLock<Result<(), Error>> = OnceLock::new();

fn ensure_driver() -> Result<(), Error> {
    DRIVER.get_or_init(install_driver).clone()
}

fn install_driver() -> Result<(), Error> {
    #[cfg(target_arch = "x86")]
    {
        let mut wow64: i32 = 0;
        if unsafe { IsWow64Process(GetCurrentProcess(), &mut wow64) } != 0 && wow64 != 0 {
            return Err(Error::msg(
                "windivert: 386 build detected running under WOW64 on a 64-bit kernel; use the amd64 build",
            ));
        }
    }
    let (asset_name, asset_data): (&str, &[u8]) = driver_asset()?;
    let dir = ensure_extracted(asset_name, asset_data)?;
    let sys_path = dir.join(asset_name);
    let sys_wide = wide(&sys_path.to_string_lossy());

    let mutex_name = wide("WinDivertDriverInstallMutex");
    let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
    if mutex.is_null() {
        return Err(Error::last("windivert: create install mutex"));
    }
    let wait = unsafe { WaitForSingleObject(mutex, INFINITE) };
    if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
        let err = Error::last("windivert: wait install mutex");
        unsafe {
            CloseHandle(mutex);
        }
        return Err(err);
    }

    let result = (|| -> Result<(), Error> {
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if manager.is_null() {
            return Err(Error::last("windivert: open SCM"));
        }
        let service_result = (|| -> Result<(), Error> {
            let service_name = wide(DRIVER_SERVICE_NAME);
            let mut service =
                unsafe { OpenServiceW(manager, service_name.as_ptr(), SERVICE_ALL_ACCESS) };
            if service.is_null() {
                let display = wide(DRIVER_SERVICE_NAME);
                service = unsafe {
                    CreateServiceW(
                        manager,
                        service_name.as_ptr(),
                        display.as_ptr(),
                        SERVICE_ALL_ACCESS,
                        SERVICE_KERNEL_DRIVER,
                        SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL,
                        sys_wide.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                };
                if service.is_null() {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_SERVICE_EXISTS {
                        service = unsafe {
                            OpenServiceW(manager, service_name.as_ptr(), SERVICE_ALL_ACCESS)
                        };
                    }
                    if service.is_null() {
                        return Err(wrap_driver_install_error(code));
                    }
                }
            }
            let start_result = (|| -> Result<(), Error> {
                let mut ok = unsafe { StartServiceW(service, 0, std::ptr::null()) };
                if ok == 0 {
                    let code = unsafe { GetLastError() };
                    if code == ERROR_SERVICE_DISABLED {
                        // A prior process called DeleteService on a still-running
                        // kernel driver: re-enable so we can start it instead of
                        // waiting for a reboot.
                        let changed = unsafe {
                            windows_sys::Win32::System::Services::ChangeServiceConfigW(
                                service,
                                SERVICE_NO_CHANGE,
                                SERVICE_DEMAND_START,
                                SERVICE_NO_CHANGE,
                                std::ptr::null(),
                                std::ptr::null(),
                                std::ptr::null_mut(),
                                std::ptr::null(),
                                std::ptr::null(),
                                std::ptr::null(),
                                std::ptr::null(),
                            )
                        };
                        if changed == 0 {
                            return Err(Error::last("windivert: re-enable disabled service"));
                        }
                        ok = unsafe { StartServiceW(service, 0, std::ptr::null()) };
                        if ok == 0 {
                            let code2 = unsafe { GetLastError() };
                            if code2 == ERROR_SERVICE_ALREADY_RUNNING {
                                return Ok(());
                            }
                            return Err(Error::os(code2, "windivert: start service"));
                        }
                    } else if code != ERROR_SERVICE_ALREADY_RUNNING {
                        return Err(Error::os(code, "windivert: start service"));
                    }
                }
                if ok != 0 {
                    // Mark for deletion so the driver unregisters when the last
                    // handle closes or on next reboot.
                    unsafe {
                        DeleteService(service);
                    }
                }
                Ok(())
            })();
            let _ = unsafe { CloseServiceHandle(service) };
            start_result
        })();
        let _ = unsafe { CloseServiceHandle(manager) };
        service_result
    })();

    let _ = unsafe { ReleaseMutex(mutex) };
    let _ = unsafe { CloseHandle(mutex) };
    result
}

fn wrap_driver_install_error(code: u32) -> Error {
    if code == ERROR_ACCESS_DENIED {
        Error {
            code: Some(code),
            message: format!(
                "windivert: installing the kernel driver requires Administrator privileges: {}",
                io::Error::from_raw_os_error(code as i32)
            ),
        }
    } else {
        Error::os(code, "windivert: create service")
    }
}

fn driver_asset() -> Result<(&'static str, &'static [u8]), Error> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok((
            "WinDivert64.sys",
            include_bytes!("../assets/windivert/WinDivert64.sys"),
        ))
    }
    #[cfg(target_arch = "x86")]
    {
        Ok((
            "WinDivert32.sys",
            include_bytes!("../assets/windivert/WinDivert32.sys"),
        ))
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        Err(Error::msg(format!(
            "windivert: unsupported architecture {}",
            std::env::consts::ARCH
        )))
    }
}

static EXTRACTED: OnceLock<Result<PathBuf, Error>> = OnceLock::new();

fn ensure_extracted(asset_name: &'static str, asset_data: &'static [u8]) -> Result<PathBuf, Error> {
    EXTRACTED
        .get_or_init(|| extract_impl(asset_name, asset_data))
        .clone()
}

fn extract_impl(asset_name: &str, asset_data: &[u8]) -> Result<PathBuf, Error> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| Error::msg("windivert: locate user cache dir"))?;
    let dir = base
        .join("xray-core")
        .join("windivert")
        .join(format!("v{ASSET_VERSION}"));
    std::fs::create_dir_all(&dir)
        .map_err(|error| Error::msg(format!("windivert: mkdir {}: {error}", dir.display())))?;
    ensure_asset(&dir, asset_name, asset_data)?;
    Ok(dir)
}

fn ensure_asset(dir: &std::path::Path, name: &str, data: &[u8]) -> Result<(), Error> {
    let target = dir.join(name);
    match std::fs::metadata(&target) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Error::msg(format!("windivert: stat {name}: {error}")));
        }
    }
    let tmp = dir.join(format!("{name}.tmp-{}", std::process::id()));
    std::fs::write(&tmp, data)
        .map_err(|error| Error::msg(format!("windivert: write {name}: {error}")))?;
    if let Err(error) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        if std::fs::metadata(&target).is_ok() {
            return Ok(());
        }
        return Err(Error::msg(format!("windivert: rename {name}: {error}")));
    }
    Ok(())
}

// ------------------------------------------------------------ Handle

/// A WinDivert handle at the network layer. Recv, Send and ShutdownRecv may
/// run at the same time.
pub(crate) struct Handle {
    device: AtomicUsize,
}

unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    fn device(&self) -> Result<HANDLE, Error> {
        let raw = self.device.load(Ordering::Acquire);
        if raw == 0 {
            return Err(Error::msg("windivert: handle is closed"));
        }
        Ok(raw as HANDLE)
    }

    /// Closes the handle: packets still queued are dropped. Idempotent, and
    /// aborts any in-flight I/O on the handle.
    pub(crate) fn close(&self) -> Result<(), Error> {
        loop {
            let current = self.device.load(Ordering::Acquire);
            if current == 0 {
                return Ok(());
            }
            if self
                .device
                .compare_exchange(current, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let ok = unsafe { CloseHandle(current as HANDLE) };
                if ok == 0 {
                    return Err(Error::last("windivert: close"));
                }
                return Ok(());
            }
        }
    }

    fn initialize(&self, layer: u32, priority: i32, flags: u64) -> Result<(), Error> {
        let mut input = [0u8; IOCTL_SIZE];
        input[0..4].copy_from_slice(&layer.to_le_bytes());
        input[4..8].copy_from_slice(&((priority + PRIORITY_HIGHEST) as u32).to_le_bytes());
        input[8..16].copy_from_slice(&flags.to_le_bytes());
        let mut output = [0u8; VERSION_SIZE];
        output[0..8].copy_from_slice(&MAGIC_DLL.to_le_bytes());
        output[8..12].copy_from_slice(&VERSION_MAJOR.to_le_bytes());
        output[12..16].copy_from_slice(&VERSION_MINOR.to_le_bytes());
        output[16..20].copy_from_slice(&((std::mem::size_of::<usize>() * 8) as u32).to_le_bytes());
        let device = self.device()?;
        do_ioctl(device, IOCTL_INITIALIZE, &input, Some(&mut output))?;
        let got_magic = u64::from_le_bytes(output[0..8].try_into().unwrap());
        if got_magic != MAGIC_SYS {
            return Err(Error {
                code: Some(ERROR_DRIVER_FAILED_PRIOR_UNLOAD),
                message: format!("windivert: driver magic mismatch (got {got_magic})"),
            });
        }
        let got_major = u32::from_le_bytes(output[8..12].try_into().unwrap());
        if got_major < VERSION_MAJOR {
            let got_minor = u32::from_le_bytes(output[12..16].try_into().unwrap());
            return Err(Error {
                code: Some(ERROR_DRIVER_FAILED_PRIOR_UNLOAD),
                message: format!("windivert: driver version too old: {got_major}.{got_minor}"),
            });
        }
        Ok(())
    }

    fn startup(&self, filter_bin: &[u8], filter_flags: u64) -> Result<(), Error> {
        let mut input = [0u8; IOCTL_SIZE];
        input[0..8].copy_from_slice(&filter_flags.to_le_bytes());
        let mut filter = filter_bin.to_vec();
        let device = self.device()?;
        do_ioctl(device, IOCTL_STARTUP, &input, Some(&mut filter))?;
        Ok(())
    }

    /// Takes the next packet the filter matched; after `shutdown_recv` it
    /// fails with `ERROR_NO_DATA` once the queue is empty.
    pub(crate) fn recv(&self, buf: &mut [u8]) -> Result<(usize, Address), Error> {
        if buf.is_empty() {
            return Err(Error::msg("windivert: recv: zero-length buffer"));
        }
        let device = self.device()?;
        let mut addr = Box::new(Address::default());
        let mut input = [0u8; IOCTL_SIZE];
        let ptr = (&mut *addr as *mut Address) as usize as u64;
        input[0..8].copy_from_slice(&ptr.to_le_bytes());
        let n = do_ioctl(device, IOCTL_RECV, &input, Some(buf))?;
        Ok((n as usize, *addr))
    }

    /// Injects a packet; `addr` is the one `recv` gave, its checksum bits set
    /// by `calc_checksums` for a packet changed or made.
    pub(crate) fn send(&self, packet: &[u8], addr: &Address) -> Result<usize, Error> {
        if packet.is_empty() {
            return Err(Error::msg("windivert: send: empty packet"));
        }
        let device = self.device()?;
        let mut a = Box::new(*addr);
        let mut input = [0u8; IOCTL_SIZE];
        let ptr = (&mut *a as *mut Address) as usize as u64;
        input[0..8].copy_from_slice(&ptr.to_le_bytes());
        input[8..16].copy_from_slice(&(std::mem::size_of::<Address>() as u64).to_le_bytes());
        let mut out = packet.to_vec();
        let n = do_ioctl(device, IOCTL_SEND, &input, Some(&mut out))?;
        Ok(n as usize)
    }

    /// Stops the queueing of new packets; those queued still come from `recv`.
    pub(crate) fn shutdown_recv(&self) -> Result<(), Error> {
        let device = self.device()?;
        let mut input = [0u8; IOCTL_SIZE];
        input[0..4].copy_from_slice(&SHUTDOWN_RECV.to_le_bytes());
        do_ioctl(device, IOCTL_SHUTDOWN, &input, None)?;
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn do_ioctl(
    device: HANDLE,
    code: u32,
    input: &[u8],
    output: Option<&mut [u8]>,
) -> Result<u32, Error> {
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(Error::last("windivert: create event"));
    }
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = event;
    let mut returned: u32 = 0;
    let in_ptr = if input.is_empty() {
        std::ptr::null()
    } else {
        input.as_ptr() as *const c_void
    };
    let (out_ptr, out_len) = match output {
        Some(buf) if !buf.is_empty() => (buf.as_mut_ptr() as *mut c_void, buf.len() as u32),
        _ => (std::ptr::null_mut(), 0),
    };
    let ok = unsafe {
        DeviceIoControl(
            device,
            code,
            in_ptr,
            input.len() as u32,
            out_ptr,
            out_len,
            &mut returned,
            &mut ov,
        )
    };
    let result = if ok != 0 {
        Ok(returned)
    } else {
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let ok2 = unsafe { GetOverlappedResult(device, &ov, &mut returned, 1) };
            if ok2 != 0 {
                Ok(returned)
            } else {
                Err(Error::last("windivert: ioctl"))
            }
        } else {
            Err(Error::os(err, "windivert: ioctl"))
        }
    };
    unsafe {
        CloseHandle(event);
    }
    result
}

fn open_device() -> Result<HANDLE, Error> {
    let name = wide(DRIVER_DEVICE_NAME);
    let handle = unsafe {
        windows_sys::Win32::Storage::FileSystem::CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING,
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL
                | windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        let code = unsafe { GetLastError() };
        let context = if code == ERROR_ACCESS_DENIED {
            "windivert: open device (administrator required)"
        } else {
            "windivert: open device"
        };
        return Err(Error::os(code, context));
    }
    Ok(handle)
}

/// Opens a handle with the given layer, priority and flags that diverts the
/// packets `filter` matches, installing the driver when it is not loaded.
pub(crate) fn open(
    filter: &Filter,
    layer: u32,
    priority: i32,
    flags: u64,
) -> Result<Handle, Error> {
    if layer != LAYER_NETWORK {
        return Err(Error::msg(format!("windivert: invalid layer {layer}")));
    }
    if !(PRIORITY_LOWEST..=PRIORITY_HIGHEST).contains(&priority) {
        return Err(Error::msg("windivert: priority out of range"));
    }
    const SUPPORTED_FLAGS: u64 = FLAG_SNIFF | FLAG_SEND_ONLY;
    if flags & !SUPPORTED_FLAGS != 0 {
        return Err(Error::msg("windivert: unknown flag bits"));
    }
    if flags & FLAG_SNIFF != 0 && flags & FLAG_SEND_ONLY != 0 {
        return Err(Error::msg(
            "windivert: FlagSniff and FlagSendOnly are mutually exclusive",
        ));
    }
    let (filter_bin, filter_flags) = filter.encode()?;
    let device = match open_device() {
        Ok(handle) => handle,
        Err(error)
            if error.code == Some(ERROR_FILE_NOT_FOUND)
                || error.code == Some(ERROR_PATH_NOT_FOUND) =>
        {
            ensure_driver()?;
            open_device()?
        }
        Err(error) => return Err(error),
    };
    let handle = Handle {
        device: AtomicUsize::new(device as usize),
    };
    if let Err(error) = handle.initialize(layer, priority, flags) {
        let _ = handle.close();
        return Err(error);
    }
    if let Err(error) = handle.startup(&filter_bin, filter_flags) {
        let _ = handle.close();
        return Err(error);
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum_word(data: &[u8]) -> u32 {
        let mut s = 0u32;
        let mut i = 0;
        while i + 1 < data.len() {
            s += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            s += (data[i] as u32) << 8;
        }
        s
    }

    fn fold16(mut s: u32) -> u16 {
        while s > 0xffff {
            s = (s >> 16) + (s & 0xffff);
        }
        !(s as u16)
    }

    #[test]
    fn reject_all_encodes_one_rejecting_instruction() {
        let (bin, flags) = Filter::reject_all().encode().unwrap();
        assert_eq!(flags, 0);
        assert_eq!(bin.len(), 24);
        assert_eq!(
            u32::from_le_bytes(bin[0..4].try_into().unwrap()),
            0x7fff_0000
        );
        assert_eq!(u32::from_le_bytes(bin[4..8].try_into().unwrap()), 0x7fff);
    }

    #[test]
    fn outbound_tcp_payload_filter_matches_go_layout() {
        let dst: std::net::SocketAddr = "1.2.3.4:443".parse().unwrap();
        let f = Filter::outbound_tcp_payload(dst, 12345).unwrap();
        let (bin, flags) = f.encode().unwrap();
        assert_eq!(flags, 0x20 | 0x40);
        assert_eq!(bin.len(), 7 * 24);
        let inst = |i: usize| &bin[i * 24..(i + 1) * 24];
        let fields = [2u32, 5, 8, 22, 39, 38, 52];
        for (i, field) in fields.iter().enumerate() {
            let word0 = u32::from_le_bytes(inst(i)[0..4].try_into().unwrap());
            assert_eq!(word0 & 0x7ff, *field);
        }
        // IPDstAddr: host-order IPv4 and 0xffff marker.
        let at = 3 * 24 + 8;
        assert_eq!(
            u32::from_le_bytes(bin[at..at + 4].try_into().unwrap()),
            0x01020304
        );
        assert_eq!(
            u32::from_le_bytes(bin[at + 4..at + 8].try_into().unwrap()),
            0xffff
        );
        let port_arg = |i: usize| u32::from_le_bytes(inst(i)[8..12].try_into().unwrap());
        assert_eq!(port_arg(4), 443);
        assert_eq!(port_arg(5), 12345);
        assert_eq!(port_arg(6), 0);
        let word0 = u32::from_le_bytes(inst(6)[0..4].try_into().unwrap());
        assert_eq!((word0 >> 11) & 0x1f, 4); // GT
        assert_eq!((word0 >> 16) & 0xffff, 0x7ffe); // last success ACCEPT

        let dst6: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let f = Filter::outbound_tcp_payload(dst6, 7).unwrap();
        let (bin, flags) = f.encode().unwrap();
        assert_eq!(flags, 0x20 | 0x80);
        let at = 3 * 24 + 8;
        let words: Vec<u32> = (0..4)
            .map(|k| u32::from_le_bytes(bin[at + 4 * k..at + 4 * k + 4].try_into().unwrap()))
            .collect();
        assert_eq!(words, vec![1, 0, 0, 0x20010db8]);
    }

    #[test]
    fn outbound_inbound_tcp_filters_and_family_check() {
        let src: std::net::SocketAddr = "192.168.1.5:5000".parse().unwrap();
        let dst: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
        let fields = |bin: &[u8]| -> Vec<u32> {
            (0..bin.len() / 24)
                .map(|i| u32::from_le_bytes(bin[i * 24..i * 24 + 4].try_into().unwrap()) & 0x7ff)
                .collect()
        };
        let (bin, flags) = Filter::outbound_tcp(src, dst).unwrap().encode().unwrap();
        assert_eq!(flags, 0x20 | 0x40);
        assert_eq!(fields(&bin), vec![2, 5, 8, 21, 22, 38, 39]);
        let arg = |i: usize| -> u32 {
            u32::from_le_bytes(bin[i * 24 + 8..i * 24 + 12].try_into().unwrap())
        };
        assert_eq!(arg(0), 1); // outbound
        assert_eq!(arg(3), 0xc0a80105); // src ip
        assert_eq!(arg(4), 0xcb007109); // dst ip
        assert_eq!(arg(5), 5000);
        assert_eq!(arg(6), 443);

        let (bin, flags) = Filter::inbound_tcp(src, dst).unwrap().encode().unwrap();
        assert_eq!(flags, 0x10 | 0x40);
        assert_eq!(fields(&bin), vec![2, 5, 8, 21, 22, 38, 39]);
        let arg = |i: usize| -> u32 {
            u32::from_le_bytes(bin[i * 24 + 8..i * 24 + 12].try_into().unwrap())
        };
        assert_eq!(arg(0), 0); // inbound
        assert_eq!(arg(3), 0xcb007109); // src is server
        assert_eq!(arg(4), 0xc0a80105); // dst is client
        assert_eq!(arg(5), 443);
        assert_eq!(arg(6), 5000);

        let mixed = "2001:db8::1:443".parse::<std::net::SocketAddr>();
        let _ = mixed;
        let v6: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert!(Filter::outbound_tcp(src, v6).is_err());
    }

    #[test]
    #[ignore = "loads the WinDivert kernel driver; needs Administrator"]
    fn open_reject_all_loads_and_closes_the_driver() {
        let handle = open(&Filter::reject_all(), LAYER_NETWORK, 0, 0)
            .unwrap_or_else(|error| panic!("open WinDivert: {error}"));
        handle
            .shutdown_recv()
            .unwrap_or_else(|error| panic!("shutdown: {error}"));
        handle
            .close()
            .unwrap_or_else(|error| panic!("close: {error}"));
    }

    #[test]
    fn calc_checksums_ipv4_and_ipv6() {
        let mut pkt = vec![0u8; 20 + 20 + 5];
        let pkt_len = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&pkt_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = 0x18;
        pkt[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
        pkt[40..].copy_from_slice(b"hello");
        let mut addr = Address::default();
        assert!(calc_checksums(&mut pkt, &mut addr));
        assert_eq!(fold16(sum_word(&pkt[..20])), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, 6, 0, 0]);
        pseudo[10..12].copy_from_slice(&((pkt.len() - 20) as u16).to_be_bytes());
        let total = sum_word(&pseudo) + sum_word(&pkt[20..]);
        assert_eq!(fold16(total), 0);
        assert_ne!(addr.bits & (1 << 21), 0);
        assert_ne!(addr.bits & (1 << 22), 0);
        assert!(!addr.ipv6());

        let mut pkt6 = vec![0u8; 40 + 20 + 3];
        let payload_len = (pkt6.len() - 40) as u16;
        pkt6[0] = 0x60;
        pkt6[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt6[6] = 6;
        pkt6[7] = 64;
        pkt6[8] = 0x20;
        pkt6[9] = 0x01;
        pkt6[39] = 2;
        pkt6[40..42].copy_from_slice(&1234u16.to_be_bytes());
        pkt6[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt6[52] = 0x50;
        pkt6[53] = 0x18;
        pkt6[60..].copy_from_slice(b"abc");
        let mut addr6 = Address::default();
        addr6.bits |= 1 << 20;
        assert!(calc_checksums(&mut pkt6, &mut addr6));
        let mut pseudo6 = Vec::new();
        pseudo6.extend_from_slice(&pkt6[8..40]);
        pseudo6.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 6]);
        pseudo6[32..36].copy_from_slice(&((pkt6.len() - 40) as u32).to_be_bytes());
        let total = sum_word(&pseudo6) + sum_word(&pkt6[40..]);
        assert_eq!(fold16(total), 0);
        // IPv4 checksum bit is not set for IPv6, TCP checksum bit is.
        assert_eq!(addr6.bits & (1 << 21), 0);
        assert_ne!(addr6.bits & (1 << 22), 0);
        assert!(addr6.ipv6());
        // Too short or non-TCP packets are refused.
        let mut bad = vec![0u8; 30];
        assert!(!calc_checksums(&mut bad, &mut Address::default()));
    }
}
