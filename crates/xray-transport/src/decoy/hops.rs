//! Port of the Go fork's `transport/internet/decoy/hops.go`: the per-server
//! TTL cache with single-flight measurement, neighbour guesses, and automatic
//! drop give-up/retry bookkeeping.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::{DecoyDrop, DropMode, DROP_KINDS};

pub(crate) const TTL_LIFETIME: Duration = Duration::from_secs(6 * 60 * 60);
pub(crate) const TTL_RETRY: Duration = Duration::from_secs(30);
pub(crate) const TTL_NEAREST: i32 = 4;
pub(crate) const TTL_MARGIN: i32 = 2;
pub(crate) const TTL_MAX_MARGIN: i32 = 8;
pub(crate) const TTL_FAIL_LIMIT: i32 = 2;
pub(crate) const TTL_STRIKE_LIMIT: i32 = 2;
pub(crate) const TTL_WAIT: Duration = Duration::from_secs(4);

#[derive(Clone)]
struct Entry {
    hop: i32,
    margin: i32,
    fails: i32,
    strikes: i32,
    struck: bool,
    guessed: bool,
    /// `bad`: the decoy reached the server. `gone`: given up after decoys
    /// that got no answer.
    bad: [bool; DROP_KINDS],
    gone: [bool; DROP_KINDS],
    at: Instant,
    /// `None` is Go's zero `time.Time{}` (always expired).
    until: Option<Instant>,
    busy: bool,
}

impl Entry {
    fn ttl(&self) -> i32 {
        if self.hop < TTL_NEAREST || self.hop - self.margin < 1 {
            return 0;
        }
        self.hop - self.margin
    }
}

struct NetHop {
    hop: i32,
    at: Instant,
}

#[derive(Default)]
struct State {
    map: HashMap<String, Entry>,
    nets: HashMap<String, NetHop>,
}

pub(crate) struct TtlCache {
    state: Mutex<State>,
    cv: Condvar,
    now: Box<dyn Fn() -> Instant + Send + Sync>,
    wait: Duration,
}

fn server_of(key: &str) -> &str {
    key.split_once('>').map_or(key, |(_, rest)| rest)
}

/// `netOf`: the local address and the remote /24 (IPv4) or /48 (IPv6).
pub(crate) fn net_of(key: &str) -> String {
    let Some((local, remote)) = key.split_once('>') else {
        return String::new();
    };
    let Some(host) = split_host_port_host(remote) else {
        return String::new();
    };
    let Ok(ip) = host.parse::<IpAddr>() else {
        return String::new();
    };
    let masked = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut kept = [0u8; 16];
            kept[..6].copy_from_slice(&o[..6]);
            IpAddr::V6(Ipv6Addr::from(kept))
        }
    };
    format!("{local}>{masked}")
}

/// The host part of a `SplitHostPort` string, without its port.
fn split_host_port_host(addr: &str) -> Option<&str> {
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        after.strip_prefix(':')?;
        return Some(&rest[..end]);
    }
    let (host, _port) = addr.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some(host)
}

/// `ttlKey`: local IP only, then the remote host:port.
pub(crate) fn ttl_key(local: IpAddr, remote: std::net::SocketAddr) -> String {
    format!("{local}>{remote}")
}

impl TtlCache {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
            now: Box::new(Instant::now),
            wait: TTL_WAIT,
        }
    }

    #[cfg(test)]
    fn with_clock(now: Box<dyn Fn() -> Instant + Send + Sync>) -> Self {
        Self {
            state: Mutex::new(State::default()),
            cv: Condvar::new(),
            now,
            wait: TTL_WAIT,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `decoyTTL`: a little under the measured hop count, cached like the
    /// decoy222 TTL. Returns 0 when unknown.
    pub(crate) fn decoy_ttl(&self, key: &str, measure: impl FnOnce() -> i32) -> i32 {
        let now = (self.now)();
        let mut st = self.lock();
        if let Some(e) = st.map.get(key) {
            if e.busy {
                // Single flight: wait for the measurement in progress.
                let deadline = Instant::now() + self.wait;
                loop {
                    let Some(e) = st.map.get(key) else {
                        return 0;
                    };
                    if !e.busy {
                        return e.ttl();
                    }
                    let now_real = Instant::now();
                    if now_real >= deadline {
                        return 0;
                    }
                    let (guard, _) = self
                        .cv
                        .wait_timeout(st, deadline - now_real)
                        .unwrap_or_else(|e| e.into_inner());
                    st = guard;
                }
            }
            if let Some(until) = e.until {
                if now <= until {
                    return e.ttl();
                }
            }
        }

        let entry_existed = st.map.contains_key(key);
        let (margin, bad, gone, strikes) = match st.map.get(key) {
            Some(e) => {
                // past ttlLifetime a drop given up gets another try
                if now.saturating_duration_since(e.at) < TTL_LIFETIME {
                    (e.margin, e.bad, e.gone, e.strikes)
                } else {
                    (e.margin, e.bad, [false; DROP_KINDS], 0)
                }
            }
            None => (TTL_MARGIN, [false; DROP_KINDS], [false; DROP_KINDS], 0),
        };

        self.prune(&mut st, now);

        let network = net_of(key);
        if !entry_existed {
            if let Some(h) = st.nets.get(&network) {
                let hop = h.hop;
                let entry = Entry {
                    hop,
                    margin: TTL_MARGIN,
                    fails: 0,
                    strikes: 0,
                    struck: false,
                    guessed: true,
                    bad: [false; DROP_KINDS],
                    gone: [false; DROP_KINDS],
                    at: now,
                    until: Some(now + TTL_LIFETIME),
                    busy: false,
                };
                let ttl = entry.ttl();
                st.map.insert(key.to_owned(), entry);
                drop(st);
                tracing::debug!(
                    "Decoy222: hop {} for {} taken from a neighbour",
                    hop,
                    server_of(key)
                );
                return ttl;
            }
        }

        st.map.insert(
            key.to_owned(),
            Entry {
                hop: 0,
                margin,
                fails: 0,
                strikes,
                struck: false,
                guessed: false,
                bad,
                gone,
                at: now,
                until: None,
                busy: true,
            },
        );
        drop(st);

        let hop = measure();

        let now2 = (self.now)();
        let mut st = self.lock();
        let ttl = {
            let entry = st.map.get_mut(key).expect("decoy TTL entry");
            entry.hop = hop.max(0);
            entry.at = now2;
            entry.until = Some(now2 + TTL_LIFETIME);
            if hop < 0 {
                entry.until = Some(now2);
            } else if hop == 0 {
                entry.until = Some(now2 + TTL_RETRY);
            }
            entry.busy = false;
            entry.ttl()
        };
        if hop > 0 && !network.is_empty() {
            st.nets.insert(network, NetHop { hop, at: now2 });
        }
        self.cv.notify_all();
        ttl
    }

    fn prune(&self, st: &mut State, now: Instant) {
        st.map
            .retain(|_, e| e.busy || now.saturating_duration_since(e.at) <= 2 * TTL_LIFETIME);
        st.nets
            .retain(|_, h| now.saturating_duration_since(h.at) <= TTL_LIFETIME);
    }

    fn settled<'a>(st: &'a mut State, key: &str) -> Option<&'a mut Entry> {
        st.map.get_mut(key).filter(|e| !e.busy)
    }

    pub(crate) fn reached(&self, key: &str, d: DecoyDrop) {
        let mut st = self.lock();
        if let Some(e) = Self::settled(&mut st, key) {
            if d.kind != DropMode::Ttl {
                e.bad[d.kind.index()] = true;
            } else if e.ttl() > 0 {
                e.margin = e
                    .margin
                    .max((e.hop - d.ttl + 1).min(TTL_MAX_MARGIN).min(e.hop - 1));
            }
        }
    }

    pub(crate) fn works(&self, key: &str, kind: DropMode) -> bool {
        let st = self.lock();
        match st.map.get(key) {
            None => true,
            Some(e) => !e.bad[kind.index()] && !e.gone[kind.index()],
        }
    }

    /// `failed`: a decoy got no answer. `ttlFailLimit` in a row re-measure the
    /// hop, or give a drop without a TTL up; the TTL drop is given up once
    /// `ttlStrikeLimit` measurements ended that way.
    pub(crate) fn failed(&self, key: &str, d: DecoyDrop) {
        let mut st = self.lock();
        let Some(e) = Self::settled(&mut st, key) else {
            return;
        };
        if d.kind == DropMode::Ttl && d.ttl != e.ttl() {
            return;
        }
        e.fails += 1;
        if e.fails < TTL_FAIL_LIMIT {
            return;
        }
        e.fails = 0;
        if d.kind == DropMode::Ttl {
            // one strike per measurement: the connections of one burst fail together
            if e.struck {
                return;
            }
            e.struck = true;
            e.margin = (e.margin - 1).max(TTL_MARGIN);
            let retry = e.at + TTL_RETRY;
            if e.guessed {
                e.until = None;
            } else if let Some(until) = e.until {
                if retry < until {
                    e.until = Some(retry);
                }
            }
            e.strikes += 1;
            if e.strikes < TTL_STRIKE_LIMIT {
                return;
            }
            e.strikes = 0;
        }
        e.gone[d.kind.index()] = true;
        let server = server_of(key).to_owned();
        drop(st);
        tracing::warn!(
            "Decoy222: no answer from {} after several decoys sent with {}, auto tries another drop",
            server,
            d
        );
    }

    pub(crate) fn worked(&self, key: &str) {
        let mut st = self.lock();
        if let Some(e) = Self::settled(&mut st, key) {
            e.fails = 0;
            e.strikes = 0;
        }
    }

    /// `forgive`: every drop was given up here, so the cause was likely not
    /// the drop.
    pub(crate) fn forgive(&self, key: &str) {
        let mut st = self.lock();
        if let Some(e) = st.map.get_mut(key) {
            e.gone = [false; DROP_KINDS];
            e.strikes = 0;
        }
    }
}

static TTLS: OnceLock<TtlCache> = OnceLock::new();

pub(crate) fn ttls() -> &'static TtlCache {
    TTLS.get_or_init(TtlCache::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Arc;

    fn ttl_drop(n: i32) -> DecoyDrop {
        DecoyDrop::ttl(n)
    }

    fn fake_hop(hop: i32, calls: &AtomicI32) -> impl FnOnce() -> i32 + '_ {
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            hop
        }
    }

    #[test]
    fn decoy_ttl_single_flight() {
        let c = Arc::new(TtlCache::new());
        let calls = Arc::new(AtomicI32::new(0));
        let mut threads = Vec::new();
        for _ in 0..10 {
            let c = Arc::clone(&c);
            let calls = Arc::clone(&calls);
            threads.push(std::thread::spawn(move || {
                c.decoy_ttl("k", || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                    19
                })
            }));
        }
        for t in threads {
            assert_eq!(t.join().unwrap(), 17);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // A waiter past c.wait must give up.
        let mut c = TtlCache::new();
        c.wait = Duration::from_millis(10);
        let c = Arc::new(c);
        let c2 = Arc::clone(&c);
        let starter = std::thread::spawn(move || {
            c2.decoy_ttl("k", || {
                std::thread::sleep(Duration::from_millis(50));
                19
            })
        });
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(
            c.decoy_ttl("k", || panic!("second measurement must wait")),
            0
        );
        starter.join().unwrap();
    }

    #[test]
    fn decoy_ttl_too_near_or_unknown() {
        for hop in [3, 0] {
            let calls = AtomicI32::new(0);
            assert_eq!(TtlCache::new().decoy_ttl("k", fake_hop(hop, &calls)), 0);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn decoy_ttl_reached_steps_down() {
        let c = TtlCache::new();
        let calls = AtomicI32::new(0);
        assert_eq!(c.decoy_ttl("k", fake_hop(12, &calls)), 10);
        c.reached("k", ttl_drop(10));
        c.reached("k", ttl_drop(10));
        assert_eq!(c.decoy_ttl("k", fake_hop(12, &calls)), 9);
        for _ in 0..6 {
            let ttl = c.lock().map["k"].ttl();
            c.reached("k", ttl_drop(ttl));
        }
        assert_eq!(c.decoy_ttl("k", fake_hop(12, &calls)), 4);
        c.lock().map.get_mut("k").unwrap().hop = 5;
        assert_eq!(c.decoy_ttl("k", fake_hop(12, &calls)), 0);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn decoy_ttl_fails_invalidate() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let c = TtlCache::with_clock(Box::new(move || *clock.lock().unwrap()));
        let calls = AtomicI32::new(0);
        c.decoy_ttl("k", fake_hop(19, &calls));
        let ttl = c.lock().map["k"].ttl();
        c.failed("k", ttl_drop(ttl));
        c.worked("k");
        c.failed("k", ttl_drop(ttl));
        c.decoy_ttl("k", fake_hop(19, &calls));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        c.failed("k", ttl_drop(ttl));
        c.decoy_ttl("k", fake_hop(19, &calls));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        *now.lock().unwrap() += TTL_RETRY + Duration::from_secs(1);
        assert_eq!(c.decoy_ttl("k", fake_hop(19, &calls)), 17);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let ttl = c.lock().map["k"].ttl();
        c.reached("k", ttl_drop(ttl));
        *now.lock().unwrap() += TTL_LIFETIME + Duration::from_secs(1);
        assert_eq!(c.decoy_ttl("k", fake_hop(19, &calls)), 16);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn decoy_ttl_expires() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let c = TtlCache::with_clock(Box::new(move || *clock.lock().unwrap()));
        let calls = AtomicI32::new(0);
        c.decoy_ttl("k", fake_hop(19, &calls));
        *now.lock().unwrap() += TTL_LIFETIME;
        c.decoy_ttl("k", fake_hop(19, &calls));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        *now.lock().unwrap() += Duration::from_secs(1);
        c.decoy_ttl("k", fake_hop(19, &calls));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn ttl_key_separates_networks() {
        let remote: std::net::SocketAddr = "1.2.3.4:443".parse().unwrap();
        let a = ttl_key("10.0.0.2".parse().unwrap(), remote);
        let b = ttl_key("10.0.0.2".parse().unwrap(), remote);
        let c = ttl_key("192.168.1.5".parse().unwrap(), remote);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, "10.0.0.2>1.2.3.4:443");
    }

    #[test]
    fn neighbour_guess() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let c = TtlCache::with_clock(Box::new(move || *clock.lock().unwrap()));
        let calls = AtomicI32::new(0);
        let first = "10.0.0.2>1.2.3.4:443";
        let second = "10.0.0.2>1.2.3.9:8443";
        assert_eq!(c.decoy_ttl(first, fake_hop(19, &calls)), 17);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(c.decoy_ttl(second, fake_hop(12, &calls)), 17);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for key in ["10.0.0.2>1.2.4.9:443", "192.168.1.5>1.2.3.9:443"] {
            let n = calls.load(Ordering::SeqCst);
            c.decoy_ttl(key, fake_hop(19, &calls));
            assert_eq!(calls.load(Ordering::SeqCst), n + 1);
        }
        c.reached(second, ttl_drop(17));
        {
            let st = c.lock();
            assert_eq!(st.map[first].ttl(), 17);
            assert_eq!(st.map[second].ttl(), 16);
        }
        let n = calls.load(Ordering::SeqCst);
        c.failed(second, ttl_drop(16));
        c.failed(second, ttl_drop(16));
        assert_eq!(c.decoy_ttl(second, fake_hop(12, &calls)), 10);
        assert_eq!(calls.load(Ordering::SeqCst), n + 1);
        {
            let st = c.lock();
            assert!(!st.map[second].guessed);
            assert_eq!(st.map[first].ttl(), 17);
        }
        assert_eq!(net_of("k"), "");
        assert_eq!(net_of("a>[2001:db8:1:2::3]:443"), "a>2001:db8:1::");
    }

    #[test]
    fn auto_gives_up_a_failing_drop() {
        let now = Arc::new(Mutex::new(Instant::now()));
        let clock = Arc::clone(&now);
        let c = TtlCache::with_clock(Box::new(move || *clock.lock().unwrap()));
        let calls = AtomicI32::new(0);
        for round in 0..TTL_STRIKE_LIMIT {
            assert!(c.works("k", DropMode::Ttl), "round {round}");
            let ttl = c.decoy_ttl("k", fake_hop(19, &calls));
            for _ in 0..2 * TTL_FAIL_LIMIT {
                c.failed("k", ttl_drop(ttl));
            }
            *now.lock().unwrap() += TTL_RETRY + Duration::from_secs(1);
        }
        assert!(!c.works("k", DropMode::Ttl));
        assert!(c.works("k", DropMode::Md5));
        for _ in 0..TTL_FAIL_LIMIT {
            c.failed("k", DecoyDrop::md5());
        }
        assert!(!c.works("k", DropMode::Md5));
        assert!(c.works("k", DropMode::Options));
        c.forgive("k");
        assert!(c.works("k", DropMode::Ttl));
        assert!(c.works("k", DropMode::Md5));
        for _ in 0..TTL_FAIL_LIMIT {
            c.failed("k", DecoyDrop::md5());
        }
        *now.lock().unwrap() += TTL_LIFETIME;
        c.decoy_ttl("k", fake_hop(19, &calls));
        assert!(c.works("k", DropMode::Md5));
    }
}
