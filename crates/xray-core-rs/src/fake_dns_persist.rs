//! FakeDNS map persistence across engine restarts, ported from the Magic
//! V2Ray Go fork's `app/dns/fakedns/persist.go` / `persist_unix.go`.
//!
//! The engine's parent (the helper daemon on Android, see
//! `mv2r-helper::service::runtime::fakedns_maps_fd`) creates one regular file
//! and passes its descriptor in `MV_FAKEDNS_MAPS_FD`. The file is a log of
//! `pool\tdomain\tip\n` lines, newest last. A mapper reads it when it is built
//! (adopting the mappings of its own pool, newest `lruSize` of them) and
//! appends every new mapping it hands out. On non-unix platforms, or when the
//! variable is unset or names something that is not a regular file, nothing
//! is read or written.
//!
//! The in-process [`FakeIpStore`](crate::FakeIpStore) keeps working beside
//! this: it carries mappings between cores in one process, the file carries
//! them across processes (an engine restart on the same service).

use std::net::Ipv4Addr;
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};

/// Environment variable holding the inherited file descriptor.
#[cfg(unix)]
const MAPS_FD_ENV: &str = "MV_FAKEDNS_MAPS_FD";
/// The file is compacted once it grows past this many bytes.
#[cfg(unix)]
const MAPS_MAX_BYTES: u64 = 16 << 20;
/// After compaction the file is cut down to this many bytes when still larger.
#[cfg(unix)]
const MAPS_COMPACT_BYTES: usize = (16 << 20) / 2;

/// One `pool\tdomain\tip` line.
#[cfg(any(unix, test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct MapEntry {
    pool: String,
    domain: String,
    ip: String,
}

/// `latestEntries(data)`: drops entries superseded by a newer one with the
/// same domain or IP in the same pool, keeping the original order of the
/// surviving lines. Only newline-terminated lines count (the last element of
/// `split('\n')` is dropped, like Go's `lines[:len(lines)-1]`), so a line cut
/// off while being written is ignored.
#[cfg(any(unix, test))]
fn latest_entries(data: &str) -> Vec<MapEntry> {
    let mut lines: Vec<&str> = data.split('\n').collect();
    if !lines.is_empty() {
        lines.pop();
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out: Vec<MapEntry> = Vec::new();
    for line in lines.into_iter().rev() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() != 3 || fields[1].is_empty() {
            continue;
        }
        let by_domain = format!("{}\td{}", fields[0], fields[1]);
        let by_ip = format!("{}\ti{}", fields[0], fields[2]);
        if !seen.contains(&by_domain) && !seen.contains(&by_ip) {
            out.push(MapEntry {
                pool: fields[0].to_string(),
                domain: fields[1].to_string(),
                ip: fields[2].to_string(),
            });
        }
        seen.insert(by_domain);
        seen.insert(by_ip);
    }
    out.reverse();
    out
}

#[cfg(unix)]
fn encode_entries(entries: &[MapEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&entry.pool);
        out.push('\t');
        out.push_str(&entry.domain);
        out.push('\t');
        out.push_str(&entry.ip);
        out.push('\n');
    }
    out
}

/// The Go fork's pool key: `fkdns.ipRange.String()`, the masked network
/// address followed by the prefix length (`198.18.0.0/15`).
#[cfg(any(unix, test))]
fn pool_key(network_base: u32, prefix: u8) -> String {
    format!("{}/{prefix}", Ipv4Addr::from(network_base))
}

/// `Holder.restore(lruSize)`: this pool's mappings, at most the newest
/// `lru_size` of them, in file order.
#[cfg(any(unix, test))]
fn pool_entries(entries: Vec<MapEntry>, pool: &str, lru_size: usize) -> Vec<MapEntry> {
    let mut mine: Vec<MapEntry> = entries.into_iter().filter(|e| e.pool == pool).collect();
    if mine.len() > lru_size {
        mine.drain(..mine.len() - lru_size);
    }
    mine
}

#[cfg(unix)]
struct FdStore {
    fd: std::os::unix::io::RawFd,
    size: u64,
}

#[cfg(unix)]
impl FdStore {
    /// `fdStore.open()`: parses `MV_FAKEDNS_MAPS_FD`, accepts only a regular
    /// file descriptor (`>= 3`), and fstats it for the initial size.
    fn open_from_env() -> Self {
        let mut store = Self { fd: -1, size: 0 };
        let Ok(raw) = std::env::var(MAPS_FD_ENV) else {
            return store;
        };
        let Ok(fd) = raw.trim().parse::<std::os::unix::io::RawFd>() else {
            return store;
        };
        if fd < 3 {
            return store;
        }
        store.open_fd(fd);
        store
    }

    fn open_fd(&mut self, fd: std::os::unix::io::RawFd) {
        // SAFETY: fstat on a borrowed descriptor; the buffer is plain data.
        let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
        let rc = unsafe { libc::fstat(fd, stat.as_mut_ptr()) };
        if rc != 0 {
            return;
        }
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return;
        }
        self.fd = fd;
        self.size = stat.st_size.max(0) as u64;
    }

    /// `fdStore.read()`: the deduplicated content. Call with the mutex held.
    fn read(&self) -> Vec<MapEntry> {
        let mut buf = vec![0u8; self.size as usize];
        let mut n = 0usize;
        while n < buf.len() {
            let rc = unsafe {
                libc::pread(
                    self.fd,
                    buf[n..].as_mut_ptr() as *mut libc::c_void,
                    buf.len() - n,
                    n as libc::off_t,
                )
            };
            if rc <= 0 {
                break;
            }
            n += rc as usize;
        }
        latest_entries(&String::from_utf8_lossy(&buf[..n]))
    }

    fn write(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let rc = unsafe {
                libc::pwrite(
                    self.fd,
                    data.as_ptr() as *const libc::c_void,
                    data.len(),
                    self.size as libc::off_t,
                )
            };
            if rc <= 0 {
                return;
            }
            data = &data[rc as usize..];
            self.size += rc as u64;
        }
    }

    /// `fdStore.compact()`: rewrites the file without superseded lines,
    /// dropping the oldest lines when it is still larger than half of
    /// `mapsMaxBytes`. Call with the mutex held.
    fn compact(&mut self) -> Vec<MapEntry> {
        let mut entries = self.read();
        let mut data = encode_entries(&entries);
        if data.len() > MAPS_COMPACT_BYTES {
            let cut = data.len() - MAPS_COMPACT_BYTES;
            // Go: `data = data[cut+strings.IndexByte(data[cut:], '\n')+1:]`.
            // When no newline follows, IndexByte is -1 and the cut stays.
            let index = data[cut..].find('\n').map_or(-1isize, |i| i as isize);
            let start = (cut as isize + index + 1) as usize;
            data = data[start..].to_string();
            entries = latest_entries(&data);
        }
        let rc = unsafe { libc::ftruncate(self.fd, 0) };
        if rc != 0 {
            return entries;
        }
        self.size = 0;
        self.write(data.as_bytes());
        entries
    }
}

#[cfg(unix)]
static MAP_STORE: OnceLock<Mutex<FdStore>> = OnceLock::new();

/// `mapStore.load()`: compacts the inherited file and returns its
/// deduplicated content. The descriptor is opened once per process.
#[cfg(unix)]
fn load_entries() -> Vec<MapEntry> {
    let store = MAP_STORE.get_or_init(|| Mutex::new(FdStore::open_from_env()));
    let mut store = store.lock().unwrap_or_else(|e| e.into_inner());
    if store.fd < 0 {
        return Vec::new();
    }
    store.compact()
}

/// The mappings a previous process left for this pool: at most the newest
/// `lru_size` of them, in file order.
pub(crate) fn persisted_entries(
    network_base: u32,
    prefix: u8,
    lru_size: usize,
) -> Vec<(String, String)> {
    #[cfg(unix)]
    {
        let pool = pool_key(network_base, prefix);
        pool_entries(load_entries(), &pool, lru_size)
            .into_iter()
            .map(|entry| (entry.domain, entry.ip))
            .collect()
    }
    #[cfg(not(unix))]
    {
        let _ = (network_base, prefix, lru_size);
        Vec::new()
    }
}

/// `mapStore.append(fkdns.ipRange.String(), domain, ip.String())`.
pub(crate) fn append_mapping(network_base: u32, prefix: u8, domain: &str, ip: Ipv4Addr) {
    #[cfg(unix)]
    {
        let store = MAP_STORE.get_or_init(|| Mutex::new(FdStore::open_from_env()));
        let mut store = store.lock().unwrap_or_else(|e| e.into_inner());
        if store.fd < 0 || domain.contains('\t') || domain.contains('\n') {
            return;
        }
        let pool = pool_key(network_base, prefix);
        let line = format!("{pool}\t{domain}\t{ip}\n");
        store.write(line.as_bytes());
        if store.size > MAPS_MAX_BYTES {
            store.compact();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (network_base, prefix, domain, ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_entries_dedupes_by_domain_and_ip_and_ignores_cut_off_lines() {
        let data = "198.18.0.0/15\ta.example\t198.18.0.1\n\
                    198.18.0.0/15\tb.example\t198.18.0.2\n\
                    198.18.0.0/15\ta.example\t198.18.0.3\n\
                    198.18.0.0/15\tc.example\t198.18.0.1\n\
                    198.18.0.0/15\tcut.example\t198.18.0.9";
        let entries = latest_entries(data);
        let got: Vec<(&str, &str, &str)> = entries
            .iter()
            .map(|e| (e.pool.as_str(), e.domain.as_str(), e.ip.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("198.18.0.0/15", "b.example", "198.18.0.2"),
                ("198.18.0.0/15", "a.example", "198.18.0.3"),
                ("198.18.0.0/15", "c.example", "198.18.0.1"),
            ]
        );
    }

    #[test]
    fn latest_entries_skips_malformed_and_same_ip_replacements() {
        let data = "p\tone.example\t1.1.1.1\n\
                    p\tone.example\t1.1.1.2\n\
                    bad line\n\
                    p\t\t1.1.1.3\n\
                    p\ttwo.example\t1.1.1.1\n";
        let entries = latest_entries(data);
        let names: Vec<&str> = entries.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(names, vec!["one.example", "two.example"]);
        assert_eq!(entries[0].ip, "1.1.1.2");
    }

    #[test]
    fn pool_key_matches_go_ipnet_string() {
        assert_eq!(
            pool_key(u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15),
            "198.18.0.0/15"
        );
        assert_eq!(
            pool_key(u32::from(Ipv4Addr::new(198, 19, 0, 0)), 16),
            "198.19.0.0/16"
        );
    }

    #[test]
    fn pool_entries_keeps_only_the_newest_entries_of_the_pool() {
        let entries = vec![
            MapEntry {
                pool: "198.18.0.0/15".into(),
                domain: "one.example".into(),
                ip: "198.18.0.1".into(),
            },
            MapEntry {
                pool: "10.0.0.0/8".into(),
                domain: "other.example".into(),
                ip: "10.0.0.1".into(),
            },
            MapEntry {
                pool: "198.18.0.0/15".into(),
                domain: "two.example".into(),
                ip: "198.18.0.2".into(),
            },
        ];
        let mine = pool_entries(entries, "198.18.0.0/15", 1);
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].domain, "two.example");
    }

    #[cfg(unix)]
    #[test]
    fn fd_store_round_trips_across_instances_and_compacts() {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "xray-fake-dns-persist-{}-{}.txt",
            std::process::id(),
            rand::random::<u32>()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
        let mut first = FdStore { fd: -1, size: 0 };
        first.open_fd(fd);
        assert_eq!(first.fd, fd);
        first.write(b"p\tone.example\t198.18.0.1\n");
        first.write(b"p\ttwo.example\t198.18.0.2\n");
        first.write(b"p\tone.example\t198.18.0.3\n");
        // A restarted process opens the same file descriptor and sees the
        // compacted, deduplicated log, newest mapping for a domain winning.
        let mut restarted = FdStore { fd: -1, size: 0 };
        restarted.open_fd(fd);
        let entries = restarted.compact();
        assert_eq!(
            entries
                .iter()
                .map(|e| (e.domain.as_str(), e.ip.as_str()))
                .collect::<Vec<_>>(),
            vec![("two.example", "198.18.0.2"), ("one.example", "198.18.0.3")]
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            text,
            "p\ttwo.example\t198.18.0.2\np\tone.example\t198.18.0.3\n"
        );
        let mut extra = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        extra.write_all(b"p\tthree.example\t198.18.0.4\n").unwrap();
        drop(extra);
        let mut third = FdStore { fd: -1, size: 0 };
        third.open_fd(fd);
        assert_eq!(third.compact().len(), 3);
        drop(first);
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
