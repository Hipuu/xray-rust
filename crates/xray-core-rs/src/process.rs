//! Process lookup for routing `process` rules, ported from the Magic V2Ray
//! Go fork's `common/net/find_process_*.go` and `find_uid_*.go`.
//!
//! Android has no `/proc/<pid>` view of other apps, so `process` rules match
//! the owner UID of the socket: the finder returns the UID as the process name
//! (`"10123"`), and `"-1"` when the connection is local but its socket cannot
//! be found (the token `__unknown_apps__` of the WebUI, which the WebUI turns
//! into `-1` when it builds the config). When the socket belongs to the
//! engine's own UID the finder reports the engine's PID, which makes `self/`
//! match, as in Go.
//!
//! Two ways to learn the UID, chosen at run time:
//! - `MV_UID_SOCK` is set (non-root: the engine is a child of the VPN app and
//!   cannot read `/proc/net`): ask the app, which calls
//!   `ConnectivityManager.getConnectionOwnerUid` (full 5-tuple needed);
//! - otherwise (root mode): read the socket tables in `/proc/net`.
//!
//! On desktop Linux the socket tables (inode + owner UID) and `/proc/<pid>/fd`
//! give the executable name and absolute path the rules name. On Windows the
//! TCP/UDP owner-PID tables and `QueryFullProcessImageNameW` do the same.
//! Other platforms have no lookup, as Go's `find_process_others.go` returns an
//! error there.

use std::net::SocketAddr;

/// What a successful process lookup tells routing about a flow's owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessIdentity {
    /// The process name the fork's matcher compares plain rule tokens with:
    /// the decimal UID string (or `"-1"`) on Android, the executable name
    /// elsewhere (with `.exe` trimmed on Windows).
    pub name: String,
    /// The absolute executable path when the lookup found one; `None` on
    /// Android (where Go returns `""`).
    pub abs_path: Option<String>,
    /// Whether the owning process is this engine itself (`self/`).
    pub is_self: bool,
}

/// `FindProcess`'s supported networks; anything else is an error.
fn network_string(network: &str) -> Option<&'static str> {
    match network {
        "tcp" => Some("tcp"),
        "udp" => Some("udp"),
        _ => None,
    }
}

/// The process owning the local socket `source` talking to `target`, or `None`
/// when the lookup fails (the rule then does not match, as in Go).
pub(crate) fn lookup(
    network: &str,
    source: SocketAddr,
    target: Option<SocketAddr>,
) -> Option<ProcessIdentity> {
    let network = network_string(network)?;
    #[cfg(target_os = "android")]
    {
        android_process_lookup(network, source, target)
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let _ = target;
        linux_process_lookup(network, source)
    }
    #[cfg(windows)]
    {
        let _ = target;
        windows_process_lookup(network, source)
    }
    #[cfg(not(any(target_os = "android", target_os = "linux", windows)))]
    {
        let _ = (network, source, target);
        None
    }
}

/// The `-1` token the WebUI maps `__unknown_apps__` to.
#[cfg(any(target_os = "android", test))]
pub(crate) const UNKNOWN_APP_NAME: &str = "-1";

/// `procNetAddrHex`: every 32-bit word of the address as native-endian hex,
/// then `:` and the port as 4 hex digits.
#[cfg(any(
    test,
    target_os = "android",
    all(target_os = "linux", not(target_os = "android"))
))]
fn proc_net_addr_hex(addr: &[u8], port: u16) -> String {
    let mut out = String::new();
    let mut index = 0usize;
    while index + 4 <= addr.len() {
        let word = u32::from_ne_bytes([
            addr[index],
            addr[index + 1],
            addr[index + 2],
            addr[index + 3],
        ]);
        out.push_str(&format!("{word:08X}"));
        index += 4;
    }
    out.push_str(&format!(":{port:04X}"));
    out
}

/// One line of `appUIDLookup`'s reply: `"10123"` is a UID, `"-1"` an unknown
/// owner, `"err ..."` an error (all three map to the parsed number or `None`).
#[cfg(any(target_os = "android", test))]
fn parse_uid_reply(line: &str) -> Option<i32> {
    let line = line.trim();
    if line.starts_with("err") {
        return None;
    }
    line.parse::<i32>().ok()
}

#[cfg(target_os = "android")]
fn android_process_lookup(
    network: &str,
    source: SocketAddr,
    target: Option<SocketAddr>,
) -> Option<ProcessIdentity> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy)]
    struct CacheEntry {
        uid: i32,
        found: bool,
        expires: Instant,
    }

    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();

    let ip = source.ip();
    // Traffic of tethering clients is not from this machine: it has no owner
    // app here (Go: `IsLocal` -> `ErrNotLocal`). A failing listing is ignored,
    // as Go only rejects when `IsLocal` succeeded and returned false.
    if is_local_address(ip) == Some(false) {
        return None;
    }
    let app_sock = std::env::var("MV_UID_SOCK").unwrap_or_default();
    let ip_string = ip.to_string();
    let mut key = format!("{network}|{ip_string}|{}", source.port());
    let (dst_ip, dst_port) = match (&app_sock[..], target) {
        ("", _) => (String::new(), 0u16),
        (_, Some(target)) => {
            let dst_ip = target.ip().to_string();
            let dst_port = target.port();
            key.push_str(&format!("|{dst_ip}|{dst_port}"));
            (dst_ip, dst_port)
        }
        (_, None) => (String::new(), 0u16),
    };

    let now = Instant::now();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(&key) {
            if now <= entry.expires {
                return Some(android_identity(entry.uid, entry.found));
            }
        }
    }
    let (uid, found) = if app_sock.is_empty() {
        proc_net_uid_lookup("/proc/net", network, ip, source.port())?
    } else {
        let uid = app_uid_lookup(&app_sock, network, ip, source.port(), &dst_ip, dst_port)?;
        (uid, uid >= 0)
    };
    {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 4096 {
            guard.clear();
        }
        guard.insert(
            key,
            CacheEntry {
                uid,
                found,
                expires: now + Duration::from_secs(3),
            },
        );
    }
    Some(android_identity(uid, found))
}

/// Go's Android finder returns `(pid, name, absPath)`:
/// - not found: `pid = -1`, `name = "-1"`, `absPath = ""`;
/// - found: `name = strconv.Itoa(uid)`, `absPath = ""`, and
///   `pid = os.Getpid()` when `uid == os.Getuid()` (so `self/` matches).
#[cfg(target_os = "android")]
fn android_identity(uid: i32, found: bool) -> ProcessIdentity {
    if !found {
        return ProcessIdentity {
            name: UNKNOWN_APP_NAME.to_string(),
            abs_path: None,
            is_self: false,
        };
    }
    ProcessIdentity {
        name: uid.to_string(),
        abs_path: None,
        is_self: uid == current_uid(),
    }
}

#[cfg(target_os = "android")]
fn current_uid() -> i32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() as i32 }
}

/// `appUIDLookup`: one line `"tcp|udp SRC_IP SRC_PORT DST_IP DST_PORT"` over
/// the app's abstract unix socket, answered with the UID or `"err MESSAGE"`.
#[cfg(target_os = "android")]
fn app_uid_lookup(
    sock: &str,
    network: &str,
    src_ip: std::net::IpAddr,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
) -> Option<i32> {
    use std::io::{Read, Write};
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};
    use std::time::Duration;

    if dst_ip.is_empty() {
        return None;
    }
    let address = if sock.starts_with('@') || sock.starts_with('/') {
        sock.to_string()
    } else {
        format!("@{sock}")
    };
    let addr = if let Some(name) = address.strip_prefix('@') {
        SocketAddr::from_abstract_name(name.as_bytes()).ok()?
    } else {
        SocketAddr::from_pathname(&address).ok()?
    };
    // Go: net.DialTimeout(1s) then SetDeadline(2s).
    let mut stream = UnixStream::connect_addr(&addr).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = format!("{network} {src_ip} {src_port} {dst_ip} {dst_port}\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut line = String::new();
    let mut buf = [0u8; 64];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                line.push_str(&String::from_utf8_lossy(&buf[..n]));
                if line.contains('\n') {
                    break;
                }
                if line.len() > 128 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    parse_uid_reply(&line)
}

/// `IsLocal`: whether `ip` is assigned to an interface of this machine.
/// `None` when the interface listing itself fails (Go's `IsLocal` error, which
/// the Android finder ignores).
#[cfg(target_os = "android")]
fn is_local_address(ip: std::net::IpAddr) -> Option<bool> {
    let ifaces = local_interface_addresses()?;
    Some(ifaces.iter().any(|address| *address == ip))
}

/// Device interface addresses, used by the Android owner check.
#[cfg(target_os = "android")]
fn local_interface_addresses() -> Option<Vec<std::net::IpAddr>> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes an owned list; freeifaddrs releases it.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: cursor is a valid node of the list until freed below.
        let ifa = unsafe { &*cursor };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr owned by the list.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                // SAFETY: family says this is a sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let octets = sin.sin_addr.s_addr.to_ne_bytes();
                out.push(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    octets[0], octets[1], octets[2], octets[3],
                )));
            } else if family == libc::AF_INET6 {
                // SAFETY: family says this is a sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    sin6.sin6_addr.s6_addr,
                )));
            }
        }
        // SAFETY: ifa_next is the next node or null.
        cursor = unsafe { (*cursor).ifa_next };
    }
    // SAFETY: list came from getifaddrs above.
    unsafe { libc::freeifaddrs(list) };
    Some(out)
}

/// `procNetUIDLookup`: read the kernel socket tables in `<root>/{tcp,tcp6,
/// udp,udp6}`. `Some((uid, found))`: `found` is false when the tables are
/// readable but hold no such socket; `None` is an error (no table readable).
#[cfg(target_os = "android")]
fn proc_net_uid_lookup(
    root: &str,
    network: &str,
    ip: std::net::IpAddr,
    port: u16,
) -> Option<(i32, bool)> {
    let contents: Vec<(&str, Option<String>)> = match network {
        "tcp" => ["tcp", "tcp6"],
        "udp" => ["udp", "udp6"],
        _ => return None,
    }
    .iter()
    .map(|name| {
        (
            *name,
            std::fs::read_to_string(format!("{root}/{name}")).ok(),
        )
    })
    .collect();
    let readable = contents.iter().any(|(_, text)| text.is_some());
    if !readable {
        return None;
    }
    proc_net_uid_from_contents(network, ip, port, &contents).map(|found| match found {
        Some(uid) => (uid, true),
        None => (0, false),
    })
}

/// The pure part of `procNetUIDLookup`, over already-read table contents.
#[cfg(any(test, target_os = "android"))]
fn proc_net_uid_from_contents(
    network: &str,
    ip: std::net::IpAddr,
    port: u16,
    contents: &[(&str, Option<String>)],
) -> Option<Option<i32>> {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let v4 = match ip {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    };
    let ip16 = match ip {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        std::net::IpAddr::V6(ip) => ip,
    };
    let mut wildcard_uid: Option<i32> = None;
    for (name, content) in contents {
        let Some(content) = content else {
            continue;
        };
        let is_v6_file = name.ends_with('6');
        let (exact, wildcard) = if is_v6_file {
            (
                proc_net_addr_hex(&ip16.octets(), port),
                proc_net_addr_hex(&Ipv6Addr::UNSPECIFIED.octets(), port),
            )
        } else {
            let Some(v4) = v4 else {
                // An IPv6 address cannot be in the IPv4 table (as in Go's
                // `procNetUIDLookup`, which skips the v4 table for v6).
                continue;
            };
            (
                proc_net_addr_hex(&v4.octets(), port),
                proc_net_addr_hex(&Ipv4Addr::UNSPECIFIED.octets(), port),
            )
        };
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ...
            if fields.len() < 8 {
                continue;
            }
            let local = fields[1];
            if local != exact && !(network == "udp" && local == wildcard) {
                continue;
            }
            if network == "tcp" && fields[3] == "06" {
                continue; // TIME_WAIT sockets have lost their owner (uid 0)
            }
            let Ok(uid) = fields[7].parse::<i32>() else {
                continue;
            };
            if local == exact {
                return Some(Some(uid));
            }
            if wildcard_uid.is_none() {
                wildcard_uid = Some(uid);
            }
        }
    }
    Some(wildcard_uid)
}

/// Desktop Linux `FindProcess`: socket inode from the `/proc/net` tables,
/// then the PID owning that inode in `/proc/<pid>/fd`, then its `/proc/pid/exe`.
#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_process_lookup(network: &str, source: SocketAddr) -> Option<ProcessIdentity> {
    let ip = source.ip();
    if !linux_is_local(ip) {
        return None;
    }
    let (uid, inode) = linux_proc_net_socket(network, ip, source.port())?;
    let pid = linux_pid_by_inode(inode, uid)?;
    let abs_path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let abs_path = abs_path.to_string_lossy().into_owned();
    let name = abs_path
        .rsplit('/')
        .next()
        .unwrap_or(abs_path.as_str())
        .to_string();
    Some(ProcessIdentity {
        name,
        abs_path: Some(abs_path),
        is_self: pid == std::process::id() as i32,
    })
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_is_local(ip: std::net::IpAddr) -> bool {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes an owned list; freeifaddrs releases it.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return false;
    }
    let mut found = false;
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: cursor is a valid list node.
        let ifa = unsafe { &*cursor };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_addr is a sockaddr owned by the list.
            let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if family == libc::AF_INET {
                // SAFETY: family says sockaddr_in.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let octets = sin.sin_addr.s_addr.to_ne_bytes();
                if ip
                    == std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                        octets[0], octets[1], octets[2], octets[3],
                    ))
                {
                    found = true;
                    break;
                }
            } else if family == libc::AF_INET6 {
                // SAFETY: family says sockaddr_in6.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                if ip == std::net::IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)) {
                    found = true;
                    break;
                }
            }
        }
        // SAFETY: ifa_next is the next node or null.
        cursor = unsafe { (*cursor).ifa_next };
    }
    // SAFETY: list came from getifaddrs above.
    unsafe { libc::freeifaddrs(list) };
    found
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_proc_net_socket(network: &str, ip: std::net::IpAddr, port: u16) -> Option<(u32, u64)> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let names: &[&str] = match network {
        "tcp" => &["tcp", "tcp6"],
        "udp" => &["udp", "udp6"],
        _ => return None,
    };
    let v4 = match ip {
        std::net::IpAddr::V4(ip) => Some(ip),
        std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped(),
    };
    let ip16 = match ip {
        std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        std::net::IpAddr::V6(ip) => ip,
    };
    let mut wildcard: Option<(u32, u64)> = None;
    for name in names {
        let is_v6_file = name.ends_with('6');
        let (exact, wild) = if is_v6_file {
            (
                proc_net_addr_hex(&ip16.octets(), port),
                proc_net_addr_hex(&Ipv6Addr::UNSPECIFIED.octets(), port),
            )
        } else {
            let Some(v4) = v4 else {
                // Go's desktop Linux finder also asks the IPv4 table for a
                // wildcard UDP socket bound to 0.0.0.0 on the same port.
                if network != "udp" {
                    continue;
                }
                (
                    String::new(),
                    proc_net_addr_hex(&Ipv4Addr::UNSPECIFIED.octets(), port),
                )
            };
            (
                proc_net_addr_hex(&v4.octets(), port),
                proc_net_addr_hex(&Ipv4Addr::UNSPECIFIED.octets(), port),
            )
        };
        let Ok(content) = std::fs::read_to_string(format!("/proc/net/{name}")) else {
            continue;
        };
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let local = fields[1];
            if local != exact && !(network == "udp" && local == wild) {
                continue;
            }
            if network == "tcp" && fields[3] == "06" {
                continue;
            }
            let Ok(uid) = fields[7].parse::<u32>() else {
                continue;
            };
            let Ok(inode) = fields[9].parse::<u64>() else {
                continue;
            };
            if local == exact {
                return Some((uid, inode));
            }
            if wildcard.is_none() {
                wildcard = Some((uid, inode));
            }
        }
    }
    wildcard
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn linux_pid_by_inode(inode: u64, uid: u32) -> Option<i32> {
    use std::os::unix::fs::MetadataExt;
    let target = format!("socket:[{inode}]");
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if pid <= 0 {
            continue;
        }
        let Ok(meta) = std::fs::metadata(format!("/proc/{pid}")) else {
            continue;
        };
        if meta.uid() != uid {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == target {
                    return Some(pid);
                }
            }
        }
    }
    None
}

/// Windows `FindProcess`: owner-PID tables from `GetExtendedTcpTable` /
/// `GetExtendedUdpTable`, then the executable path from
/// `QueryFullProcessImageNameW`, as in the fork's `find_process_windows.go`.
#[cfg(windows)]
fn windows_process_lookup(network: &str, source: SocketAddr) -> Option<ProcessIdentity> {
    let ip = source.ip().to_canonical();
    if !windows_is_local(ip) {
        return None;
    }
    let pid = windows_owner_pid(network, ip, source.port())?;
    let path = windows_exec_path(pid)?;
    let abs_path = path.replace('\\', "/");
    let name = abs_path
        .rsplit('/')
        .next()
        .unwrap_or(abs_path.as_str())
        .trim_end_matches(".exe")
        .to_string();
    Some(ProcessIdentity {
        name,
        abs_path: Some(abs_path),
        is_self: pid == std::process::id(),
    })
}

#[cfg(windows)]
fn windows_owner_pid(network: &str, ip: std::net::IpAddr, port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let is_v6 = ip.is_ipv6();
    // (family, class, item_size, port offset, ip offset, ip size, pid offset, tcp state offset)
    let (family, class, item_size, port_off, ip_off, ip_size, pid_off, tcp_state) =
        match (network, is_v6) {
            ("tcp", false) => (
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                24,
                8,
                4,
                4,
                20,
                Some(0),
            ),
            ("tcp", true) => (
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                56,
                20,
                0,
                16,
                52,
                Some(48),
            ),
            ("udp", false) => (AF_INET as u32, UDP_TABLE_OWNER_PID, 12, 4, 0, 4, 8, None),
            ("udp", true) => (
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                28,
                20,
                0,
                16,
                24,
                None,
            ),
            _ => return None,
        };
    let mut size: u32 = 8;
    let mut buf = vec![0u8; 8];
    loop {
        let result = unsafe {
            if network == "tcp" {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family, class, 0)
            } else {
                GetExtendedUdpTable(buf.as_mut_ptr().cast(), &mut size, 0, family, class, 0)
            }
        };
        if result == NO_ERROR {
            break;
        }
        if result == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            continue;
        }
        return None;
    }
    let count = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?) as usize;
    for index in 0..count {
        let start = 4 + item_size * index;
        let row = buf.get(start..start + item_size)?;
        if let Some(state_off) = tcp_state {
            let state = u32::from_ne_bytes(row[state_off..state_off + 4].try_into().ok()?);
            // MIB_TCP_STATE_ESTAB: only established TCP connections count.
            if state != 5 {
                continue;
            }
        }
        let raw_port = u32::from_ne_bytes(row[port_off..port_off + 4].try_into().ok()?);
        let src_port = u16::from_be((raw_port & 0xffff) as u16);
        if src_port != port {
            continue;
        }
        let src_ip = if ip_size == 4 {
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                row[ip_off],
                row[ip_off + 1],
                row[ip_off + 2],
                row[ip_off + 3],
            ))
        } else {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&row[ip_off..ip_off + 16]);
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_canonical()
        };
        if src_ip != ip && !(network == "udp" && src_ip.is_unspecified()) {
            continue;
        }
        return Some(u32::from_ne_bytes(
            row[pid_off..pid_off + 4].try_into().ok()?,
        ));
    }
    None
}

#[cfg(windows)]
fn windows_exec_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    match pid {
        // Reserved PIDs the fork names like this.
        0 => return Some(":System Idle Process".to_string()),
        4 => return Some(":System".to_string()),
        _ => {}
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..size as usize]))
}

/// `IsLocal` on Windows: the machine's interface addresses via
/// `GetAdaptersAddresses`, plus the loopback ranges.
#[cfg(windows)]
fn windows_is_local(ip: std::net::IpAddr) -> bool {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    if ip.is_loopback() {
        return true;
    }
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    loop {
        let mut buffer = vec![0u8; size as usize];
        let result = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if result != NO_ERROR {
            return false;
        }
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            // SAFETY: adapter points into the buffer returned by
            // GetAdaptersAddresses.
            let entry = unsafe { &*adapter };
            let mut unicast = entry.FirstUnicastAddress;
            while !unicast.is_null() {
                // SAFETY: unicast points into the adapter's address list.
                let address = unsafe { &*unicast };
                let socket_address = address.Address;
                if !socket_address.lpSockaddr.is_null() {
                    // SAFETY: lpSockaddr is a valid sockaddr of its family.
                    let found = unsafe {
                        let sockaddr = socket_address.lpSockaddr;
                        match (*sockaddr).sa_family {
                            family if family == AF_INET => {
                                let sin = &*(sockaddr as *const SOCKADDR_IN);
                                let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                                ip == std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                                    octets[0], octets[1], octets[2], octets[3],
                                ))
                            }
                            family if family == AF_INET6 => {
                                let sin6 = &*(sockaddr as *const SOCKADDR_IN6);
                                ip == std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                                    sin6.sin6_addr.u.Byte,
                                ))
                            }
                            _ => false,
                        }
                    };
                    if found {
                        return true;
                    }
                }
                unicast = address.Next;
            }
            adapter = entry.Next;
        }
        return false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_matches_go_unknown_apps() {
        assert_eq!(UNKNOWN_APP_NAME, "-1");
    }

    #[test]
    fn uid_reply_parses_numbers_and_rejects_errors() {
        assert_eq!(parse_uid_reply("10123\n"), Some(10123));
        assert_eq!(parse_uid_reply(" -1\n"), Some(-1));
        assert_eq!(parse_uid_reply("err forbidden\n"), None);
        assert_eq!(parse_uid_reply("garbage\n"), None);
    }

    #[test]
    fn proc_net_addr_hex_prints_native_words_and_port() {
        let hex = proc_net_addr_hex(&[127, 0, 0, 1], 53);
        if cfg!(target_endian = "little") {
            assert_eq!(hex, "0100007F:0035");
        } else {
            assert_eq!(hex, "7F000001:0035");
        }
        let v6 = proc_net_addr_hex(&std::net::Ipv6Addr::LOCALHOST.octets(), 443);
        assert!(v6.ends_with(":01BB"));
        assert_eq!(v6.len(), 37);
    }

    #[cfg(any(test, target_os = "android"))]
    #[test]
    fn proc_net_uid_lookup_matches_exact_and_udp_wildcard_entries() {
        let ip: std::net::IpAddr = "192.168.1.5".parse().unwrap();
        let exact = proc_net_addr_hex(&[192, 168, 1, 5], 40000);
        let wildcard = proc_net_addr_hex(&[0, 0, 0, 0], 40000);
        let table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: {exact} 00000000:0000 01 00000000:00000000 00:00000000 00000000  10123        0 12345 1 0\n"
        );
        let tcp = [("tcp", Some(table.clone() as String)), ("tcp6", None)];
        assert_eq!(
            proc_net_uid_from_contents("tcp", ip, 40000, &tcp),
            Some(Some(10123))
        );
        // A TIME_WAIT socket has lost its owner and is skipped.
        let time_wait = table.replace(" 01 ", " 06 ");
        let tcp_wait = [("tcp", Some(time_wait)), ("tcp6", None)];
        assert_eq!(
            proc_net_uid_from_contents("tcp", ip, 40000, &tcp_wait),
            Some(None)
        );
        let udp_table = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
             5: {wildcard} 00000000:0000 07 00000000:00000000 00:00000000 00000000  10678        0 22222 2 0 0\n"
        );
        let udp = [("udp", Some(udp_table)), ("udp6", None)];
        assert_eq!(
            proc_net_uid_from_contents("udp", ip, 40000, &udp),
            Some(Some(10678))
        );
        // Tables readable but nothing matches: found = false.
        let empty = [("tcp", Some(String::new())), ("tcp6", None)];
        assert_eq!(
            proc_net_uid_from_contents("tcp", ip, 40000, &empty),
            Some(None)
        );
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    #[test]
    fn linux_finds_the_current_process_for_a_tcp_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let identity = lookup("tcp", addr, None).expect("listener is owned by this test");
        assert!(!identity.name.is_empty());
        assert!(identity.is_self);
    }

    #[cfg(windows)]
    #[test]
    fn windows_finds_the_current_process_for_an_established_tcp_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let local = client.local_addr().unwrap();
        let identity = lookup("tcp", local, Some(addr)).expect("client socket is ours");
        assert!(identity.is_self);
        let abs = identity.abs_path.expect("executable path");
        assert!(abs.contains('/'));
    }
}
