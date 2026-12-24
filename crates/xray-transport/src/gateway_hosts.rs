//! Built-in dynamic DNS host `gateway.magicv2ray.huskydg.internal`, ported
//! from the Magic V2Ray fork's `app/dns/gateway_addrs.go` and
//! `hosts_gateway.go`.
//!
//! It resolves at query time to the addresses this device has right now (e.g.
//! `192.168.43.1` on a hotspot). A `hosts` entry with the same name in the
//! config wins because the hosts lookup runs first. The dynamic form is the
//! counterpart of the `gateway.local` alias the WebUI pins into `dns.hosts`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// `gatewayHostName` in the Go fork.
pub(crate) const GATEWAY_HOST_NAME: &str = "gateway.magicv2ray.huskydg.internal";

/// Collapses bursts of queries (A + AAAA, several clients); a network change
/// is visible on the next query after it expires.
const GATEWAY_CACHE_TTL: Duration = Duration::from_secs(1);

/// One address configured on one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IfaceAddr {
    pub name: String,
    pub ip: IpAddr,
}

/// `isGatewayHostName`: names are normalized (lowercased, trailing dot
/// trimmed) by the DNS resolver before this check, as in Go's `LookupIP`.
pub(crate) fn is_gateway_host_name(domain: &str) -> bool {
    domain.eq_ignore_ascii_case(GATEWAY_HOST_NAME)
}

/// `gatewaySkipIface`: `(?i)^(lo|xraytun\d*|tun\d*)$`. Keep in sync with
/// `LOCAL_ADDR_SKIP_IFACE_RE` (main.js) and `NetInfo.skipIface` (Java).
fn skip_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "lo" {
        return true;
    }
    for prefix in ["xraytun", "tun"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

/// `usableGatewayIP`: drops what a client cannot use to reach this device:
/// loopback, wildcard, link-local and multicast.
fn usable_gateway_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let unicast_link_local = (segments[0] & 0xffc0) == 0xfe80;
            let multicast_link_local =
                (segments[0] & 0xff00) == 0xff00 && (segments[1] & 0x000f) == 0x0002;
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !unicast_link_local
                && !multicast_link_local
                && !ip.is_multicast()
        }
    }
}

/// Canonicalizes an IPv4-mapped IPv6 address to IPv4, so `::ffff:192.168.1.20`
/// deduplicates against `192.168.1.20` as Go's `To4` does.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ipv6) => match ipv6.to_ipv4_mapped() {
            Some(ipv4) => IpAddr::V4(ipv4),
            None => IpAddr::V6(ipv6),
        },
        ip => ip,
    }
}

/// `collectGatewayIPs`: filters and de-duplicates addresses; IPv4 comes
/// first, then IPv6, each in the order the interfaces were listed.
pub(crate) fn collect_gateway_ips(addrs: &[IfaceAddr]) -> Vec<IpAddr> {
    let mut seen = std::collections::HashSet::with_capacity(addrs.len());
    let mut out = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if skip_iface(&addr.name) || !usable_gateway_ip(addr.ip) {
            continue;
        }
        let ip = canonical_ip(addr.ip);
        if !seen.insert(ip) {
            continue;
        }
        out.push(ip);
    }
    // Stable sort: the relative order inside each family stays as listed.
    out.sort_by_key(|ip| ip.is_ipv6());
    out
}

/// `gatewayAddrCache`: memoizes the last listing for `ttl`. A failed listing
/// is not cached.
struct GatewayAddrCache {
    ttl: Duration,
    state: Mutex<GatewayAddrState>,
}

#[derive(Default)]
struct GatewayAddrState {
    ips: Vec<IpAddr>,
    at: Option<Instant>,
    ok: bool,
}

impl GatewayAddrCache {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(GatewayAddrState::default()),
        }
    }

    fn get_with(
        &self,
        now: Instant,
        list: impl FnOnce() -> io::Result<Vec<IpAddr>>,
    ) -> io::Result<Vec<IpAddr>> {
        let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
        if state.ok {
            if let Some(at) = state.at {
                if now.saturating_duration_since(at) < self.ttl {
                    return Ok(state.ips.clone());
                }
            }
        }
        match list() {
            Ok(ips) => {
                state.ips = ips;
                state.at = Some(now);
                state.ok = true;
                Ok(state.ips.clone())
            }
            Err(err) => {
                state.ok = false;
                Err(err)
            }
        }
    }
}

static GATEWAY_ADDRS: OnceLock<GatewayAddrCache> = OnceLock::new();

/// `lookupGatewayHost`'s address listing: the device's usable interface
/// addresses as of now.
pub(crate) fn gateway_host_ips() -> io::Result<Vec<IpAddr>> {
    let cache = GATEWAY_ADDRS.get_or_init(|| GatewayAddrCache::new(GATEWAY_CACHE_TTL));
    cache.get_with(Instant::now(), list_gateway_ips)
}

fn list_gateway_ips() -> io::Result<Vec<IpAddr>> {
    let addrs = list_iface_addrs()?;
    Ok(collect_gateway_ips(&addrs))
}

/// Reads the device's interface addresses. Interfaces that are down or
/// loopback are left out already.
#[cfg(unix)]
fn list_iface_addrs() -> io::Result<Vec<IfaceAddr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs initializes an owned list on success; freeifaddrs
    // releases it below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cursor = list;
    while !cursor.is_null() {
        // SAFETY: cursor is a valid node of the list until freed below.
        let ifa = unsafe { &*cursor };
        let flags = ifa.ifa_flags as u32;
        let up = flags & libc::IFF_UP as u32 != 0;
        let loopback = flags & libc::IFF_LOOPBACK as u32 != 0;
        if up && !loopback && !ifa.ifa_name.is_null() {
            // SAFETY: ifa_name is a NUL-terminated string owned by the list.
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            // SAFETY: ifa_addr is either null or a sockaddr owned by the list.
            if let Some(ip) = unsafe { sockaddr_ip(ifa.ifa_addr) } {
                out.push(IfaceAddr { name, ip });
            }
        }
        // SAFETY: ifa_next is the next node or null.
        cursor = unsafe { (*cursor).ifa_next };
    }
    // SAFETY: list came from getifaddrs above.
    unsafe { libc::freeifaddrs(list) };
    Ok(out)
}

/// # Safety
/// `addr` must be null or point to a valid `sockaddr` whose family matches its
/// concrete type.
#[cfg(unix)]
unsafe fn sockaddr_ip(addr: *const libc::sockaddr) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    match (*addr).sa_family as i32 {
        libc::AF_INET => {
            // SAFETY: the family says this is a sockaddr_in.
            let sin = &*(addr as *const libc::sockaddr_in);
            // s_addr is in network byte order; its memory bytes are the
            // address octets on every endianness.
            let octets = sin.sin_addr.s_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::new(
                octets[0], octets[1], octets[2], octets[3],
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this is a sockaddr_in6.
            let sin6 = &*(addr as *const libc::sockaddr_in6);
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

/// Windows has no `getifaddrs`; `GetAdaptersAddresses` is the platform
/// equivalent of Go's `net.Interfaces` + `ifi.Addrs()`.
#[cfg(windows)]
fn list_iface_addrs() -> io::Result<Vec<IfaceAddr>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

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
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let mut out = Vec::new();
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            // SAFETY: adapter points into the buffer returned by
            // GetAdaptersAddresses.
            let entry = unsafe { &*adapter };
            if entry.OperStatus == IfOperStatusUp && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                let name = if entry.FriendlyName.is_null() {
                    String::new()
                } else {
                    // SAFETY: FriendlyName is a NUL-terminated UTF-16 string.
                    let mut len = 0usize;
                    while unsafe { *entry.FriendlyName.add(len) } != 0 {
                        len += 1;
                    }
                    String::from_utf16_lossy(unsafe {
                        std::slice::from_raw_parts(entry.FriendlyName, len)
                    })
                };
                let mut unicast = entry.FirstUnicastAddress;
                while !unicast.is_null() {
                    // SAFETY: unicast points into the adapter's address list.
                    let address = unsafe { &*unicast };
                    let socket_address = address.Address;
                    if !socket_address.lpSockaddr.is_null() {
                        // SAFETY: lpSockaddr is a valid sockaddr of the given
                        // family.
                        let ip = unsafe {
                            let sockaddr = socket_address.lpSockaddr;
                            match (*sockaddr).sa_family {
                                family if family == AF_INET => {
                                    let sin = &*(sockaddr as *const SOCKADDR_IN);
                                    let octets = sin.sin_addr.S_un.S_addr.to_ne_bytes();
                                    Some(IpAddr::V4(Ipv4Addr::new(
                                        octets[0], octets[1], octets[2], octets[3],
                                    )))
                                }
                                family if family == AF_INET6 => {
                                    let sin6 = &*(sockaddr as *const SOCKADDR_IN6);
                                    let octets = sin6.sin6_addr.u.Byte;
                                    Some(IpAddr::V6(Ipv6Addr::from(octets)))
                                }
                                _ => None,
                            }
                        };
                        if let Some(ip) = ip {
                            out.push(IfaceAddr {
                                name: name.clone(),
                                ip,
                            });
                        }
                    }
                    unicast = address.Next;
                }
            }
            adapter = entry.Next;
        }
        return Ok(out);
    }
}

#[cfg(not(any(unix, windows)))]
fn list_iface_addrs() -> io::Result<Vec<IfaceAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface listing is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(items: &[&str]) -> Vec<IpAddr> {
        items.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn gateway_host_name_is_case_insensitive() {
        assert!(is_gateway_host_name("gateway.magicv2ray.huskydg.internal"));
        assert!(is_gateway_host_name("Gateway.MagicV2Ray.HuskyDG.Internal"));
        assert!(!is_gateway_host_name("gateway.local"));
        assert!(!is_gateway_host_name(""));
    }

    #[test]
    fn collect_matches_go_rules() {
        let parse = |ip: &str| IfaceAddr {
            name: String::new(),
            ip: ip.parse().unwrap(),
        };
        let named = |name: &str, ip: &str| IfaceAddr {
            name: name.to_string(),
            ip: ip.parse().unwrap(),
        };
        let in_list = [
            named("lo", "127.0.0.1"),
            named("xraytun0", "198.18.0.1"),
            named("TUN1", "10.8.0.2"),
            named("wlan0", "fe80::1"),
            named("wlan0", "2001:db8::10"),
            named("wlan0", "192.168.1.20"),
            named("wlan0", "::ffff:192.168.1.20"),
            named("ap0", "192.168.43.1"),
            named("ap0", "169.254.3.4"),
            named("ap0", "0.0.0.0"),
            named("ap0", "224.0.0.251"),
            named("rmnet_data0", "10.20.30.40"),
            named("rmnet_data0", "::"),
            named("tunnel0", "10.9.9.9"),
        ];
        let got = collect_gateway_ips(&in_list);
        assert_eq!(
            got,
            ips(&[
                "192.168.1.20",
                "192.168.43.1",
                "10.20.30.40",
                "10.9.9.9",
                "2001:db8::10",
            ])
        );
        // IPv4 addresses are plain IPv4 (4-byte) values, IPv6 stays IPv6.
        assert!(got[..4].iter().all(|ip| ip.is_ipv4()));
        assert!(got[4].is_ipv6());
        let _ = parse;
    }

    #[test]
    fn collect_empty_is_empty() {
        assert!(collect_gateway_ips(&[]).is_empty());
    }

    #[test]
    fn skip_iface_matches_go_regex() {
        for skipped in [
            "lo",
            "LO",
            "xraytun",
            "xraytun0",
            "xraytun12",
            "tun",
            "tun0",
            "TUN1",
        ] {
            assert!(skip_iface(skipped), "{skipped} should be skipped");
        }
        for kept in [
            "tunnel0",
            "wlan0",
            "rmnet_data0",
            "eth0",
            "xraytunx",
            "tun-0",
        ] {
            assert!(!skip_iface(kept), "{kept} should be kept");
        }
    }

    #[test]
    fn usable_filters_loopback_wildcard_link_local_multicast() {
        let unusable = [
            "127.0.0.1",
            "0.0.0.0",
            "169.254.3.4",
            "224.0.0.251",
            "::1",
            "::",
            "fe80::1",
            "ff02::1",
            "ff01::1",
        ];
        for ip in unusable {
            assert!(!usable_gateway_ip(ip.parse().unwrap()), "{ip} unusable");
        }
        for ip in ["192.168.1.20", "10.0.0.1", "2001:db8::10", "fd00::1"] {
            assert!(usable_gateway_ip(ip.parse().unwrap()), "{ip} usable");
        }
    }

    #[test]
    fn gateway_addr_cache_memoizes_and_recovers() {
        use std::cell::RefCell;

        let base = Instant::now();
        let cache = GatewayAddrCache::new(Duration::from_secs(1));
        let calls = RefCell::new(0usize);
        let cur = RefCell::new(ips(&["192.168.1.2"]));
        let fail = RefCell::new(false);

        let get = |now: Instant| -> io::Result<Vec<IpAddr>> {
            cache.get_with(now, || {
                *calls.borrow_mut() += 1;
                if *fail.borrow() {
                    return Err(io::Error::other("boom"));
                }
                Ok(cur.borrow().clone())
            })
        };

        let first = get(base).unwrap();
        assert_eq!(first, ips(&["192.168.1.2"]));
        assert_eq!(*calls.borrow(), 1);

        *cur.borrow_mut() = ips(&["10.0.0.5"]);
        let again = get(base + Duration::from_millis(500)).unwrap();
        assert_eq!(*calls.borrow(), 1);
        assert_eq!(again, ips(&["192.168.1.2"]));

        let fresh = get(base + Duration::from_millis(1100)).unwrap();
        assert_eq!(*calls.borrow(), 2);
        assert_eq!(fresh, ips(&["10.0.0.5"]));

        // A failed read is reported and not cached.
        *fail.borrow_mut() = true;
        let t = base + Duration::from_millis(3100);
        assert!(get(t).is_err());
        *fail.borrow_mut() = false;
        let recovered = get(t + Duration::from_millis(1)).unwrap();
        assert_eq!(*calls.borrow(), 4);
        assert_eq!(recovered, ips(&["10.0.0.5"]));
    }

    #[test]
    fn local_listing_has_no_loopback_or_link_local() {
        // Reading the real machine must not fail on supported platforms and
        // must never yield addresses clients cannot use.
        let listed = list_gateway_ips().expect("interface listing works on this host");
        for ip in &listed {
            assert!(usable_gateway_ip(*ip), "{ip} should not be listed");
        }
    }
}
