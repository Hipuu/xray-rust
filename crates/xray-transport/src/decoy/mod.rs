//! Port of the Go fork's `transport/internet/decoy` package: the decoy222
//! ClientHello replacement used by `tlsSettings.spoofMethod = "decoy222"`.
//!
//! The pure planning code here is platform independent; `linux` implements
//! the socket-page swap on Linux and Android, `windows` the TransmitFile and
//! WinDivert paths, and every other platform refuses `decoy222` like the Go
//! fork does.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

mod hops;
pub(crate) use hops::{ttl_key, ttls};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
mod other;
#[cfg(target_os = "windows")]
mod windows;

pub(crate) const DECOY_VERDICT_WAIT: Duration = Duration::from_secs(3);
pub(crate) const DECOY_QUEUE_WAIT: Duration = Duration::from_secs(1);
pub(crate) const DECOY_POLL: Duration = Duration::from_millis(1);
pub(crate) const DECOY_ACK_WAIT: Duration = Duration::from_secs(5);
pub(crate) const DECOY_SETTLE: Duration = Duration::from_millis(5);
pub(crate) const DECOY_SETTLE_MOST: Duration = Duration::from_millis(500);
pub(crate) const HOP_LAST: i32 = 30;
pub(crate) const HOP_FINE_TRIES: usize = 2;
pub(crate) const HOP_WAIT: Duration = Duration::from_millis(2500);
pub(crate) const HOP_GRACE: Duration = Duration::from_millis(20);
pub(crate) const HOP_COARSE: [i32; 5] = [4, 6, 12, 20, 24];

/// `searchHop`: a coarse round, then every TTL below its answer.
pub(crate) fn search_hop(mut round: impl FnMut(&[i32]) -> i32) -> i32 {
    let mut hop = round(&HOP_COARSE);
    let mut below = 0;
    if hop == 0 {
        hop = round(&[HOP_LAST]);
        below = HOP_COARSE[HOP_COARSE.len() - 1];
    }
    if hop == 0 {
        return 0;
    }
    for &ttl in &HOP_COARSE {
        if ttl < hop {
            below = ttl;
        }
    }
    // per-flow load balancing gives one server several path lengths: two flows per TTL
    let mut fine = Vec::new();
    let mut ttl = (below + 1).max(hops::TTL_NEAREST - 1);
    while ttl < hop {
        for _ in 0..HOP_FINE_TRIES {
            fine.push(ttl);
        }
        ttl += 1;
    }
    let lower = round(&fine);
    if lower > 0 {
        hop = lower;
    }
    hop
}

/// Formats a duration the way Go's `time.Duration.String` does for the
/// values the fork logs.
pub(crate) fn fmt_duration(d: Duration) -> String {
    let secs = d.as_secs();
    let nanos = d.subsec_nanos();
    if nanos == 0 {
        return format!("{secs}s");
    }
    if secs > 0 {
        let mut frac = format!("{nanos:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        return format!("{secs}.{frac}s");
    }
    if nanos.is_multiple_of(1_000_000) {
        return format!("{}ms", nanos / 1_000_000);
    }
    if nanos.is_multiple_of(1_000) {
        return format!("{}µs", nanos / 1_000);
    }
    format!("{nanos}ns")
}

/// The Go fork's `expvar` map `decoy222`: counters of what the decoys did.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub(crate) enum Count {
    Sent = 0,
    Unchanged = 1,
    Reached = 2,
    NoReply = 3,
    NoSwap = 4,
}

static COUNTS: [AtomicU64; 5] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];

pub(crate) fn count(what: Count) {
    COUNTS[what as usize].fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn count_of(what: Count) -> u64 {
    COUNTS[what as usize].load(Ordering::Relaxed)
}

/// A callback the automatic low-ttl report uses for the server's first bytes.
pub(crate) type SpoofReport = Box<dyn Fn(&[u8], &[u8]) + Send + Sync>;

use crate::{BoxedTransportStream, SocketProtector, TcpSocketInfo};

/// Wraps `stream` in the decoy222 connection (`decoy.NewConn`). The stream
/// must be a bare TCP connection, as the Go fork's `decoyConn` requires the
/// `syscall.Conn` methods a masked Go connection does not promote.
pub(crate) fn wrap(
    stream: BoxedTransportStream,
    options: Options,
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, String> {
    if options.embedded() {
        return Err("Decoy222: embed is not a kernel decoy".to_owned());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::wrap(stream, options, protector)
    }
    #[cfg(target_os = "windows")]
    {
        windows::wrap(stream, options, protector)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
    {
        other::wrap(stream, options, protector)
    }
}

/// `AutoLowTTL`: the measured TTL for a `low-ttl` fake sent beside `info`'s
/// socket, and the report that lowers it when the fake reaches the server.
/// Only Linux and Android measure it; every other platform returns
/// `(0, None)` and `low-ttl` uses `DefaultLowTTL`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn auto_low_ttl(
    info: TcpSocketInfo,
    protector: Option<Arc<dyn SocketProtector>>,
) -> (u8, Option<SpoofReport>) {
    linux::auto_low_ttl(info, protector)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn auto_low_ttl(
    _info: TcpSocketInfo,
    _protector: Option<Arc<dyn SocketProtector>>,
) -> (u8, Option<SpoofReport>) {
    (0, None)
}

/// `answers`: whether `server` is a ServerHello echoing `fake`'s session ID.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) fn answers(fake: &[u8], server: &[u8]) -> bool {
    let Some(sid) = hello_session_id(fake) else {
        return false;
    };
    hello_session_id(server) == Some(sid)
}

/// `ttlKey`: the local IP only, then the remote address.
pub(crate) fn ttl_key_for(local: SocketAddr, remote: SocketAddr) -> String {
    fn unmap(addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                None => addr,
            },
            addr => addr,
        }
    }
    let remote = unmap(remote);
    let local_ip = unmap(local).ip();
    ttl_key(local_ip, remote)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DecoyMethod {
    #[default]
    Hello,
    Swap,
    Hex,
    Get,
    Post,
    Embed,
}

impl DecoyMethod {
    #[allow(dead_code)]
    fn word(self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Swap => "swap",
            Self::Hex => "hex",
            Self::Get => "get",
            Self::Post => "post",
            Self::Embed => "embed",
        }
    }
}

fn method_by_word(word: &str) -> Option<DecoyMethod> {
    if word.is_empty() {
        return None;
    }
    match word {
        "hello" | "clienthello" => Some(DecoyMethod::Hello),
        "swap" | "fullhello" => Some(DecoyMethod::Swap),
        "hex" => Some(DecoyMethod::Hex),
        "get" => Some(DecoyMethod::Get),
        "post" => Some(DecoyMethod::Post),
        "embed" => Some(DecoyMethod::Embed),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(usize)]
pub(crate) enum DropMode {
    #[default]
    Auto = 0,
    Ttl = 1,
    Options = 2,
    Md5 = 3,
}

pub(crate) const DROP_KINDS: usize = 4;

impl DropMode {
    pub(crate) fn index(self) -> usize {
        self as usize
    }

    fn word(self) -> Option<&'static str> {
        match self {
            Self::Auto => Some("auto"),
            Self::Ttl => None,
            Self::Options => Some("ipopt"),
            Self::Md5 => Some("md5"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DecoyDrop {
    pub(crate) kind: DropMode,
    pub(crate) ttl: i32,
}

impl DecoyDrop {
    pub(crate) fn ttl(ttl: i32) -> Self {
        Self {
            kind: DropMode::Ttl,
            ttl,
        }
    }

    pub(crate) fn options() -> Self {
        Self {
            kind: DropMode::Options,
            ttl: 0,
        }
    }

    pub(crate) fn md5() -> Self {
        Self {
            kind: DropMode::Md5,
            ttl: 0,
        }
    }
}

impl fmt::Display for DecoyDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == DropMode::Ttl {
            write!(f, "ttl {}", self.ttl)
        } else {
            f.write_str(self.kind.word().unwrap_or("auto"))
        }
    }
}

pub(crate) const IP_OPTION_NOPS: [u8; 4] = [1, 1, 1, 1];

fn parse_drop(word: &str) -> Option<DecoyDrop> {
    for kind in [DropMode::Auto, DropMode::Options, DropMode::Md5] {
        if kind.word() == Some(word) {
            return Some(DecoyDrop { kind, ttl: 0 });
        }
    }
    // Go's strconv.Atoi: optional sign and decimal digits only.
    let ttl = parse_go_int(word)?;
    Some(DecoyDrop {
        kind: DropMode::Ttl,
        ttl,
    })
}

/// A bounded stand-in for `strconv.Atoi`: returns `None` on anything that is
/// not an optionally signed decimal integer in `i32` range.
fn parse_go_int(word: &str) -> Option<i32> {
    let bytes = word.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let digits = match bytes[0] {
        b'+' | b'-' => &bytes[1..],
        _ => bytes,
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    word.parse::<i32>().ok()
}

pub(crate) type HelloCallback = Arc<dyn Fn(&str, usize) -> Option<Vec<u8>> + Send + Sync>;

pub(crate) struct Options {
    pub(crate) method: DecoyMethod,
    pub(crate) drop: DecoyDrop,
    pub(crate) strict: bool,
    pub(crate) decoy: String,
    pub(crate) raw: Vec<u8>,
    pub(crate) fresh: Vec<(usize, usize)>,
    pub(crate) hello: Option<HelloCallback>,
    /// Windows: TransmitFile even as administrator, no WinDivert.
    pub(crate) transmit_file: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            method: DecoyMethod::Hello,
            drop: DecoyDrop::default(),
            strict: false,
            decoy: String::new(),
            raw: Vec::new(),
            fresh: Vec::new(),
            hello: None,
            transmit_file: false,
        }
    }
}

impl Options {
    pub(crate) fn embedded(&self) -> bool {
        self.method == DecoyMethod::Embed
    }

    #[allow(dead_code)]
    pub(crate) fn strict(&self) -> bool {
        self.strict
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) fn transmit_file(&self) -> bool {
        self.transmit_file
    }

    #[allow(dead_code)]
    pub(crate) fn method_name(&self) -> &'static str {
        self.method.word()
    }

    #[allow(dead_code)]
    pub(crate) fn embed_ttl(&self) -> i32 {
        if self.drop.kind == DropMode::Ttl {
            self.drop.ttl
        } else {
            1
        }
    }

    #[allow(dead_code)]
    pub(crate) fn embed_name(&self) -> &str {
        &self.decoy
    }
}

fn cut(s: &str) -> (&str, &str) {
    match s.split_once('.') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    }
}

pub(crate) fn parse(spec: &str) -> Option<Options> {
    let mut o = Options::default();
    let (mut word, mut rest) = cut(spec);
    if word == "strict" {
        o.strict = true;
        let next = cut(rest);
        word = next.0;
        rest = next.1;
    }
    if word == "transmitfile" && rest.contains('.') {
        o.transmit_file = true;
        let next = cut(rest);
        word = next.0;
        rest = next.1;
    }
    if (word == "hellostart" || word == "hostname") && rest.contains('.') {
        return None;
    }
    if let Some(m) = method_by_word(word) {
        if m == DecoyMethod::Hex || rest.contains('.') {
            o.method = m;
            let next = cut(rest);
            word = next.0;
            rest = next.1;
        }
    }
    let mut explicit_drop = false;
    let joined = if !rest.is_empty() {
        if word == "auto-ipopt" {
            return None;
        }
        if let Some(d) = parse_drop(word) {
            if d.kind == DropMode::Ttl && (d.ttl < 1 || d.ttl > 255 || d.ttl.to_string() != word) {
                return None;
            }
            o.drop = d;
            explicit_drop = true;
            Some(rest.to_owned())
        } else {
            Some(format!("{word}.{rest}"))
        }
    } else {
        None
    };
    let name: &str = joined.as_deref().unwrap_or(word);
    if o.method == DecoyMethod::Embed
        && o.drop.kind != DropMode::Auto
        && o.drop.kind != DropMode::Ttl
    {
        return None;
    }
    if o.method == DecoyMethod::Hex {
        let hex = name.strip_prefix("0x").unwrap_or(name);
        let (raw, ok) = decode_hex(hex);
        o.fresh = fresh_spans(&raw);
        o.raw = raw;
        return (ok && o.raw.len() > TLS_RECORD_HEADER).then_some(o);
    }
    if !valid_name(name) || (!explicit_drop && !name.contains('.')) {
        return None;
    }
    o.decoy = name.to_ascii_lowercase();
    Some(o)
}

fn decode_hex(s: &str) -> (Vec<u8>, bool) {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let value = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i + 1 < bytes.len() {
        let (Some(hi), Some(lo)) = (value(bytes[i]), value(bytes[i + 1])) else {
            return (out, false);
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    if i < bytes.len() {
        return (out, false);
    }
    (out, true)
}

fn valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
    }
    name.bytes().all(|c| {
        c.is_ascii_lowercase()
            || c.is_ascii_uppercase()
            || c.is_ascii_digit()
            || c == b'.'
            || c == b'-'
    })
}

#[derive(Default)]
pub(crate) struct DecoyPlan {
    pub(crate) real: Vec<u8>,
    pub(crate) decoy: Vec<u8>,
    pub(crate) tail: Vec<u8>,
    pub(crate) how: &'static str,
    pub(crate) why: String,
}

pub(crate) fn build_decoy_plan(data: &[u8], o: &Options) -> (DecoyPlan, bool) {
    let Some((start, end)) = sni_span(data) else {
        return (
            DecoyPlan {
                why: "the write is no whole ClientHello with a server name (a mask above split or prefixed it?)".to_owned(),
                ..DecoyPlan::default()
            },
            false,
        );
    };
    let plan = match o.method {
        DecoyMethod::Hello => hello_plan(data, start, end, o),
        DecoyMethod::Swap => swap_plan(data, start, end, o),
        DecoyMethod::Hex => hex_plan(data, o),
        DecoyMethod::Get | DecoyMethod::Post => request_plan(data, o),
        DecoyMethod::Embed => DecoyPlan::default(),
    };
    let ok = !plan.real.is_empty();
    (plan, ok)
}

fn fell_back(mut p: DecoyPlan, why: &str) -> DecoyPlan {
    let why = if p.why.is_empty() {
        why.to_owned()
    } else {
        format!("{why}; {}", p.why)
    };
    p.why = why;
    p
}

fn swap_plan(data: &[u8], start: usize, end: usize, o: &Options) -> DecoyPlan {
    let head = match fake_sni_decoy(data, start, end, &o.decoy) {
        Ok(head) => head,
        Err(error) => {
            return DecoyPlan {
                why: format!("swap: {error}"),
                ..DecoyPlan::default()
            }
        }
    };
    let Some(rec_end) = tls_record_end(data) else {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".to_owned(),
            ..DecoyPlan::default()
        };
    };
    let Some(hello_end) = tls_hello_end(data) else {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".to_owned(),
            ..DecoyPlan::default()
        };
    };
    if data.len() < rec_end || rec_end < hello_end {
        return DecoyPlan {
            why: "swap: the ClientHello is not one whole record".to_owned(),
            ..DecoyPlan::default()
        };
    }
    let mut cut = end + BYTES_AFTER_NAME;
    let last = rec_end - TLS_RECORD_HEADER;
    if cut >= last {
        cut = (start + end) / 2;
    }
    // the last few bytes go out as a record of their own after the decoy: some filters
    // keep the first copy of a hello until bytes past it arrive, and put it back into a resend
    let Some(framed) = tls_record_split(data, &[cut, last]) else {
        return DecoyPlan {
            why: "swap: the ClientHello is too short to frame".to_owned(),
            ..DecoyPlan::default()
        };
    };
    let mut whole = head;
    whole.extend_from_slice(&data[end..rec_end]);
    let real = framed[..rec_end].to_vec();
    let tail = framed[rec_end..].to_vec();
    DecoyPlan {
        real,
        decoy: whole,
        tail,
        how: "swap",
        why: String::new(),
    }
}

fn hello_plan(data: &[u8], start: usize, end: usize, o: &Options) -> DecoyPlan {
    let mut decoy: Option<Vec<u8>> = None;
    let mut framed: Option<Vec<u8>> = None;
    if let Some(callback) = &o.hello {
        if let Some(candidate) = callback(&o.decoy, data.len()) {
            framed = tls_record_split(data, &[candidate.len()]);
            decoy = Some(candidate);
        }
    }
    if framed.is_none() {
        match fresh_hello(&o.decoy) {
            Ok(fresh) => {
                framed = tls_record_split(data, &[fresh.len()]);
                decoy = Some(fresh);
            }
            Err(error) => {
                return DecoyPlan {
                    why: format!("hello: no decoy ClientHello, {error}"),
                    ..DecoyPlan::default()
                }
            }
        }
    }
    let (Some(decoy), Some(framed)) = (decoy, framed) else {
        return fell_back(
            swap_plan(data, start, end, o),
            "hello: the ClientHello is not whole in the write, or not longer than the decoy",
        );
    };
    let n = decoy.len();
    DecoyPlan {
        real: framed[..n].to_vec(),
        decoy,
        tail: framed[n..].to_vec(),
        how: "hello",
        why: String::new(),
    }
}

fn hex_plan(data: &[u8], o: &Options) -> DecoyPlan {
    let n = o.raw.len();
    let Some(framed) = tls_record_split(data, &[n]) else {
        return DecoyPlan {
            why: "the hex decoy is not shorter than the ClientHello".to_owned(),
            ..DecoyPlan::default()
        };
    };
    DecoyPlan {
        real: framed[..n].to_vec(),
        decoy: refreshed(&o.raw, &o.fresh),
        tail: framed[n..].to_vec(),
        how: "hex",
        why: String::new(),
    }
}

const REQUEST_DECOY_BYTES: usize = 1200;

fn request_plan(data: &[u8], o: &Options) -> DecoyPlan {
    let (verb, path, how) = if o.method == DecoyMethod::Post {
        ("POST", "/api", "post")
    } else {
        ("GET", "/", "get")
    };
    let n = data.len().saturating_sub(1).min(REQUEST_DECOY_BYTES);
    DecoyPlan {
        real: data[..n].to_vec(),
        decoy: request_decoy(verb, path, &o.decoy, n),
        tail: data[n..].to_vec(),
        how,
        why: String::new(),
    }
}

fn request_decoy(verb: &str, path: &str, name: &str, n: usize) -> Vec<u8> {
    let head = format!("{verb} {path} HTTP/1.1\r\nHost: {name}\r\nX-Pad: ");
    let pad = n.saturating_sub(head.len() + 4);
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(head.as_bytes());
    out.resize(out.len() + pad, b'a');
    out.extend_from_slice(b"\r\n\r\n");
    out.truncate(n);
    out
}

const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
pub(crate) const TLS_RECORD_HEADER: usize = 5;
const TLS_HANDSHAKE_HEADER: usize = 4;
const TLS_SESSION_ID_AT: usize = TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2 + 32;
const TLS_EXTENSION_HEADER: usize = 4;
const SNI_NAME_AT: usize = 9;
const SNI_LENGTH_AT: usize = 2;
const SNI_LIST_LENGTH_AT: usize = 4;
const SNI_NAME_LENGTH_AT: usize = 7;
const BYTES_AFTER_NAME: usize = 16;

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    let hi = *b.get(at)? as usize;
    let lo = *b.get(at + 1)? as usize;
    Some(hi << 8 | lo)
}

fn put_u16(b: &mut [u8], at: usize, v: usize) {
    if at + 1 < b.len() {
        b[at] = (v >> 8) as u8;
        b[at + 1] = v as u8;
    }
}

fn add_u16(b: &mut [u8], at: usize, delta: i32) -> Option<()> {
    let old = u16_at(b, at)? as i32;
    let value = old.checked_add(delta)?;
    if !(0..=0xFFFF).contains(&value) {
        return None;
    }
    put_u16(b, at, value as usize);
    Some(())
}

pub(crate) fn tls_record_end(b: &[u8]) -> Option<usize> {
    Some(TLS_RECORD_HEADER + u16_at(b, 3)?)
}

fn tls_hello_end(b: &[u8]) -> Option<usize> {
    let a = *b.get(6)? as usize;
    let c = *b.get(7)? as usize;
    let d = *b.get(8)? as usize;
    Some(TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + (a << 16 | c << 8 | d))
}

pub(crate) fn hello_session_id(b: &[u8]) -> Option<&[u8]> {
    if b.len() <= TLS_SESSION_ID_AT || b[0] != TLS_HANDSHAKE_RECORD {
        return None;
    }
    let n = b[TLS_SESSION_ID_AT] as usize;
    if n == 0 || b.len() < TLS_SESSION_ID_AT + 1 + n {
        return None;
    }
    Some(&b[TLS_SESSION_ID_AT + 1..TLS_SESSION_ID_AT + 1 + n])
}

fn hello_extensions(b: &[u8]) -> Option<(usize, usize)> {
    let mut p = TLS_SESSION_ID_AT;
    let sid_len = *b.get(p)? as usize;
    p = p.checked_add(1)?.checked_add(sid_len)?;
    let cipher_len = u16_at(b, p)?;
    p = p.checked_add(2)?.checked_add(cipher_len)?;
    let comp_len = *b.get(p)? as usize;
    p = p.checked_add(1)?.checked_add(comp_len)?;
    let ext_len = u16_at(b, p)?;
    Some((p, p.checked_add(2)?.checked_add(ext_len)?))
}

pub(crate) fn sni_span(b: &[u8]) -> Option<(usize, usize)> {
    if b.len() <= TLS_RECORD_HEADER
        || b[0] != TLS_HANDSHAKE_RECORD
        || b[TLS_RECORD_HEADER] != TLS_CLIENT_HELLO
    {
        return None;
    }
    let limit = b.len().min(tls_record_end(b)?);
    let (mut p, ext_end) = hello_extensions(b)?;
    p += 2;
    let bound = ext_end.min(limit);
    while p + TLS_EXTENSION_HEADER <= bound {
        let typ = u16_at(b, p)?;
        let len = u16_at(b, p + 2)?;
        if typ == 0 {
            let start = p + SNI_NAME_AT;
            let n = u16_at(b, p + SNI_NAME_LENGTH_AT)?;
            if n > 0 && start + n <= limit {
                return Some((start, start + n));
            }
            return None;
        }
        p += TLS_EXTENSION_HEADER + len;
    }
    None
}

fn extension_types(b: &[u8], p: usize, end: usize) -> std::collections::HashSet<u16> {
    let mut seen = std::collections::HashSet::new();
    let mut q = p + 2;
    let bound = end.min(b.len());
    while q + TLS_EXTENSION_HEADER <= bound {
        let Some(typ) = u16_at(b, q) else {
            break;
        };
        seen.insert(typ as u16);
        let Some(len) = u16_at(b, q + 2) else {
            break;
        };
        q += TLS_EXTENSION_HEADER + len;
    }
    seen
}

fn spare_type(seen: &std::collections::HashSet<u16>) -> Option<[u8; 2]> {
    let mut v = 0x0a;
    while v < 0x100 {
        let typ = ((v << 8) | v) as u16;
        if !seen.contains(&typ) {
            return Some([v as u8, v as u8]);
        }
        v += 0x10;
    }
    None
}

/// `fakeSNIDecoy` keeps the length: a shorter name is padded with a spare
/// extension, a longer one takes its bytes from the session ID.
pub(crate) fn fake_sni_decoy(
    hello: &[u8],
    start: usize,
    end: usize,
    name: &str,
) -> Result<Vec<u8>, String> {
    let malformed = || "malformed ClientHello".to_owned();
    if start > end || end > hello.len() || start < SNI_NAME_AT {
        return Err(malformed());
    }
    let white = name.as_bytes();
    let shrink = (end - start) as i64 - white.len() as i64;
    let sid_len = *hello.get(TLS_SESSION_ID_AT).ok_or_else(malformed)? as usize;
    let (ext_len_at, ext_end) = hello_extensions(hello).ok_or_else(malformed)?;
    let ext_at = start - SNI_NAME_AT;
    let mut filler = Vec::new();
    let cut: usize;
    if shrink < 0 {
        cut = (-shrink) as usize;
    } else if shrink > 0 {
        let shrink_i32 = shrink as i32;
        cut = (TLS_EXTENSION_HEADER as i32 - shrink_i32).max(0) as usize;
        let seen = extension_types(hello, ext_len_at, ext_end);
        let spare = spare_type(&seen).ok_or_else(|| "no spare extension type".to_owned())?;
        let body = (shrink_i32 - TLS_EXTENSION_HEADER as i32).max(0) as usize;
        filler.extend_from_slice(&spare);
        filler.push((body >> 8) as u8);
        filler.push(body as u8);
        filler.resize(filler.len() + body, 0);
    } else {
        cut = 0;
    }
    if cut > sid_len {
        return Err("the session ID is too short for the longer name".to_owned());
    }
    let mut d = hello[..start].to_vec();
    add_u16(&mut d, ext_len_at, cut as i32).ok_or_else(malformed)?;
    for at in [SNI_LENGTH_AT, SNI_LIST_LENGTH_AT, SNI_NAME_LENGTH_AT] {
        add_u16(&mut d, ext_at + at, -(shrink as i32)).ok_or_else(malformed)?;
    }
    d.extend_from_slice(white);
    d.extend_from_slice(&filler);
    if d.len() <= TLS_SESSION_ID_AT {
        return Err(malformed());
    }
    d[TLS_SESSION_ID_AT] = (sid_len - cut) as u8;
    let from = TLS_SESSION_ID_AT + 1 + sid_len - cut;
    if from > d.len() || from + cut > d.len() {
        return Err(malformed());
    }
    let mut out = d[..from].to_vec();
    out.extend_from_slice(&d[from + cut..]);
    Ok(out)
}

pub(crate) fn tls_record_split(data: &[u8], cuts: &[usize]) -> Option<Vec<u8>> {
    if data.len() <= TLS_RECORD_HEADER || data[0] != TLS_HANDSHAKE_RECORD {
        return None;
    }
    let end = tls_record_end(data)?;
    if end > data.len() {
        return None;
    }
    let body = &data[TLS_RECORD_HEADER..end];
    let mut bounds = vec![0usize];
    for &c in cuts {
        if c < TLS_RECORD_HEADER {
            return None;
        }
        let c = c - TLS_RECORD_HEADER;
        let last = *bounds.last()?;
        if c <= last || c >= body.len() {
            return None;
        }
        bounds.push(c);
    }
    bounds.push(body.len());
    let mut out = Vec::with_capacity(data.len() + cuts.len() * TLS_RECORD_HEADER);
    for pair in bounds.windows(2) {
        let part = &body[pair[0]..pair[1]];
        out.extend_from_slice(&data[..3]);
        out.push((part.len() >> 8) as u8);
        out.push(part.len() as u8);
        out.extend_from_slice(part);
    }
    out.extend_from_slice(&data[end..]);
    Some(out)
}

fn small_hello(name: &str) -> Result<Vec<u8>, String> {
    use rustls::pki_types::ServerName;
    use std::sync::Arc as StdArc;

    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let mut config = rustls::ClientConfig::builder_with_provider(StdArc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_name = ServerName::try_from(name.to_owned()).map_err(|error| error.to_string())?;
    let mut connection = rustls::ClientConnection::new(StdArc::new(config), server_name)
        .map_err(|error| error.to_string())?;
    let mut out = Vec::new();
    connection
        .write_tls(&mut out)
        .map_err(|error| error.to_string())?;
    if out.is_empty() {
        return Err("tls ClientHello not produced".to_owned());
    }
    Ok(out)
}

struct HelloTemplate {
    hello: Vec<u8>,
    fresh: Vec<(usize, usize)>,
}

static HELLO_TEMPLATES: LazyLock<Mutex<std::collections::HashMap<String, Arc<HelloTemplate>>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

pub(crate) fn fresh_hello(name: &str) -> Result<Vec<u8>, String> {
    let template = {
        let templates = HELLO_TEMPLATES
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        templates.get(name).cloned()
    };
    let template = match template {
        Some(template) => template,
        None => {
            let hello = small_hello(name)?;
            let fresh = fresh_spans(&hello);
            let template = Arc::new(HelloTemplate { hello, fresh });
            let mut templates = HELLO_TEMPLATES
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            templates
                .entry(name.to_owned())
                .or_insert_with(|| Arc::clone(&template));
            template
        }
    };
    Ok(refreshed(&template.hello, &template.fresh))
}

pub(crate) fn fresh_spans(h: &[u8]) -> Vec<(usize, usize)> {
    fn inner(h: &[u8]) -> Option<Vec<(usize, usize)>> {
        if h.len() <= TLS_SESSION_ID_AT {
            return Some(Vec::new());
        }
        if h[0] != TLS_HANDSHAKE_RECORD || h[TLS_RECORD_HEADER] != TLS_CLIENT_HELLO {
            return Some(Vec::new());
        }
        let mut spans = Vec::new();
        let mut add = |from: usize, to: usize| -> Option<()> {
            if from > to || to > h.len() {
                return None;
            }
            spans.push((from, to));
            Some(())
        };
        add(
            TLS_RECORD_HEADER + TLS_HANDSHAKE_HEADER + 2,
            TLS_SESSION_ID_AT,
        )?;
        let sid = h[TLS_SESSION_ID_AT] as usize;
        add(TLS_SESSION_ID_AT + 1, TLS_SESSION_ID_AT + 1 + sid)?;
        let (p, end) = hello_extensions(h)?;
        let mut q = p + 2;
        while q + TLS_EXTENSION_HEADER <= end {
            if q + TLS_EXTENSION_HEADER > h.len() {
                return None;
            }
            let typ = u16_at(h, q)?;
            let len = u16_at(h, q + 2)?;
            if typ == 51 {
                let list = q + TLS_EXTENSION_HEADER + 2;
                if list < 2 || list > h.len() {
                    return None;
                }
                let list_end = list + u16_at(h, list - 2)?;
                let mut k = list;
                while k + 4 <= list_end {
                    if k + 4 > h.len() {
                        return None;
                    }
                    let entry_len = u16_at(h, k + 2)?;
                    add(k + 4, k + 4 + entry_len)?;
                    k += 4 + entry_len;
                }
            }
            q += TLS_EXTENSION_HEADER + len;
        }
        Some(spans)
    }
    inner(h).unwrap_or_default()
}

fn refreshed(hello: &[u8], spans: &[(usize, usize)]) -> Vec<u8> {
    let mut h = hello.to_vec();
    let mut rng = rand::thread_rng();
    for &(from, to) in spans {
        if from <= to && to <= h.len() {
            use rand::RngCore;
            rng.fill_bytes(&mut h[from..to]);
        }
    }
    h
}

pub(crate) fn is_change_cipher_spec(p: &[u8]) -> bool {
    p.len() == 6 && p[0] == 0x14 && p[3] == 0 && p[4] == 1
}

pub(crate) fn second_hello_at(p: &[u8]) -> i32 {
    let mut at = 0usize;
    if p.len() > 6 && is_change_cipher_spec(&p[..6]) {
        at = 6;
    }
    if p.len() > at + TLS_RECORD_HEADER
        && p[at] == TLS_HANDSHAKE_RECORD
        && p[at + TLS_RECORD_HEADER] == TLS_CLIENT_HELLO
    {
        return at as i32;
    }
    -1
}

#[allow(dead_code)]
pub(crate) fn split_name(hello: &[u8]) -> Option<Vec<u8>> {
    let (start, end) = sni_span(hello)?;
    tls_record_split(hello, &[(start + end) / 2])
}

#[allow(dead_code)]
pub(crate) fn auto_ttl(hop: i32) -> i32 {
    let margin = hops::TTL_MARGIN;
    if hop < hops::TTL_NEAREST || hop - margin < 1 {
        0
    } else {
        hop - margin
    }
}

fn ip_equal(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a == b,
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
        (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
    }
}

/// Pure part of `foreignAddress`: whether `ip` is not one of `name`'s own
/// addresses. `lookup` returns `None` when the name does not resolve.
fn foreign_address_lookup(
    ip: std::net::IpAddr,
    lookup: impl FnOnce() -> Option<Vec<std::net::IpAddr>>,
) -> bool {
    let Some(own) = lookup() else {
        return false;
    };
    if own.is_empty() {
        return false;
    }
    !own.into_iter().any(|o| ip_equal(o, ip))
}

static FOREIGN_SEEN: LazyLock<Mutex<std::collections::HashSet<String>>> =
    LazyLock::new(|| Mutex::new(std::collections::HashSet::new()));

/// `warnForeignAddress`: some filters honour an allowed name only on that
/// name's own addresses.
pub(crate) fn warn_foreign_address(name: String, ip: std::net::IpAddr) {
    if name.is_empty() {
        return;
    }
    let key = format!("{name}|{ip}");
    let seen = {
        let mut seen = FOREIGN_SEEN
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let already = seen.contains(&key);
        if seen.len() >= 1024 {
            seen.clear();
        }
        seen.insert(key);
        already
    };
    if seen {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    handle.spawn(async move {
        let lookup = tokio::time::timeout(Duration::from_secs(3), async {
            let addrs = tokio::net::lookup_host((name.as_str(), 0)).await.ok()?;
            Some(addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
        });
        let own = lookup.await.ok().flatten();
        let foreign = foreign_address_lookup(ip, || own);
        if foreign {
            tracing::warn!(
                "Decoy222: {ip} is not an address of {name}. some filters count the decoy only on the name's own addresses: use {name} as the outbound address"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn hello(name: &str) -> Vec<u8> {
        small_hello(name).expect("small hello")
    }

    fn name_of(b: &[u8]) -> String {
        let (s, e) = sni_span(b).unwrap_or_else(|| panic!("no server name in {:x?}", b));
        String::from_utf8_lossy(&b[s..e]).into_owned()
    }

    fn tls_record_end_usize(b: &[u8]) -> usize {
        tls_record_end(b).expect("record end")
    }

    fn well_formed(b: &[u8]) {
        assert_eq!(b.len(), tls_record_end_usize(b), "record length off");
        assert_eq!(tls_hello_end(b).unwrap(), b.len(), "handshake length off");
        let (p, end) = hello_extensions(b).expect("extensions");
        let seen = extension_types(b, p, end);
        let stopped = {
            let mut q = p + 2;
            let bound = end.min(b.len());
            while q + TLS_EXTENSION_HEADER <= bound {
                q += TLS_EXTENSION_HEADER + u16_at(b, q + 2).unwrap();
            }
            q
        };
        assert_eq!(end, b.len(), "extensions end mismatch");
        let _ = seen;
        assert_eq!(stopped, end, "extensions walk stops early");
    }

    fn reassemble(mut b: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        while !b.is_empty() {
            assert!(b.len() >= TLS_RECORD_HEADER, "truncated record");
            let end = tls_record_end(b).expect("record end");
            assert!(b.len() >= end, "truncated record");
            body.extend_from_slice(&b[TLS_RECORD_HEADER..end]);
            b = &b[end..];
        }
        body
    }

    #[test]
    fn parse_matches_go_cases() {
        let ttl = |n: i32| DecoyDrop::ttl(n);
        struct Case {
            spec: &'static str,
            method: DecoyMethod,
            drop: DecoyDrop,
            strict: bool,
            decoy: &'static str,
        }
        let c = |spec, method, drop, strict, decoy| Case {
            spec,
            method,
            drop,
            strict,
            decoy,
        };
        let cases = [
            c(
                "chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "chatgpt.com",
            ),
            c(
                "auto.chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "chatgpt.com",
            ),
            c(
                "auto.ChatGPT.COM",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "chatgpt.com",
            ),
            c(
                "17.a.b.example.com",
                DecoyMethod::Hello,
                ttl(17),
                false,
                "a.b.example.com",
            ),
            c(
                "hello.www.chess.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "www.chess.com",
            ),
            c(
                "hello.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "hello.com",
            ),
            c(
                "swap.17.chess.com",
                DecoyMethod::Swap,
                ttl(17),
                false,
                "chess.com",
            ),
            c(
                "get.chess.com",
                DecoyMethod::Get,
                DecoyDrop::default(),
                false,
                "chess.com",
            ),
            c(
                "get.auto.chess.com",
                DecoyMethod::Get,
                DecoyDrop::default(),
                false,
                "chess.com",
            ),
            c(
                "strict.post.9.chess.com",
                DecoyMethod::Post,
                ttl(9),
                true,
                "chess.com",
            ),
            c(
                "strict.www.chess.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                true,
                "www.chess.com",
            ),
            c(
                "strict.auto.chatgpt.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                true,
                "chatgpt.com",
            ),
            c(
                "embed.chatgpt.com",
                DecoyMethod::Embed,
                DecoyDrop::default(),
                false,
                "chatgpt.com",
            ),
            c(
                "embed.auto.chatgpt.com",
                DecoyMethod::Embed,
                DecoyDrop::default(),
                false,
                "chatgpt.com",
            ),
            c(
                "strict.embed.3.chatgpt.com",
                DecoyMethod::Embed,
                ttl(3),
                true,
                "chatgpt.com",
            ),
            c("embed.17.com", DecoyMethod::Embed, ttl(17), false, "com"),
            c(
                "auto.get.example.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "get.example.com",
            ),
            c(
                "auto.hostname.md5.example.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "hostname.md5.example.com",
            ),
            c(
                "clienthello.auto.hello.com",
                DecoyMethod::Hello,
                DecoyDrop::default(),
                false,
                "hello.com",
            ),
            c(
                "strict.fullhello.17.chatgpt.com",
                DecoyMethod::Swap,
                ttl(17),
                true,
                "chatgpt.com",
            ),
            c(
                "hex.474554202F20",
                DecoyMethod::Hex,
                DecoyDrop::default(),
                false,
                "",
            ),
            c(
                "hex.0x474554202f20",
                DecoyMethod::Hex,
                DecoyDrop::default(),
                false,
                "",
            ),
            c("hex.17.474554202F20", DecoyMethod::Hex, ttl(17), false, ""),
            c(
                "strict.hex.md5.0x474554202F20",
                DecoyMethod::Hex,
                DecoyDrop::md5(),
                true,
                "",
            ),
        ];
        for case in cases {
            let got = parse(case.spec).unwrap_or_else(|| panic!("{} must parse", case.spec));
            assert_eq!(got.method, case.method, "{}", case.spec);
            assert_eq!(got.drop, case.drop, "{}", case.spec);
            assert_eq!(got.strict, case.strict, "{}", case.spec);
            assert_eq!(got.decoy, case.decoy, "{}", case.spec);
            if got.method == DecoyMethod::Hex {
                assert_eq!(got.raw, b"GET / ", "{}", case.spec);
            }
        }
        let mut bad: Vec<String> = [
            "",
            "auto",
            "auto.",
            "embed",
            "md5",
            "strict",
            "strict.auto",
            "hellostart",
            "0.a.com",
            "256.a.com",
            "+5.a.com",
            "017.a.com",
            "auto-ipopt.chatgpt.com",
            "hellostart.auto.chatgpt.com",
            "hostname.17.chatgpt.com",
            "embed.auto-ipopt.a.com",
            "get.auto-ipopt.a.com",
            "embed.md5.a.com",
            "embed.ipopt.a.com",
            "hex.0x47455",
            "hex.0xzz",
            "hex.0x",
            "hex.SSH-2.0-OpenSSH",
            "hex.auto.4745542",
            "hex.auto.4745542F20",
            "hex.auto.chatgpt.com",
            "hex.auto.",
            "auto.1.2.3.4",
            "auto.a.com.",
            "auto.a b.com",
            "auto.a..com",
            "auto.a_b.com",
        ]
        .map(str::to_owned)
        .into_iter()
        .collect();
        bad.push(format!("auto.{}.com", "a".repeat(64)));
        bad.push(format!("auto.{}com", "a.".repeat(127)));
        for spec in bad {
            assert!(parse(&spec).is_none(), "{spec:?} must be refused");
        }
    }

    #[test]
    fn option_accessors() {
        for (spec, method, drop) in [
            ("chess.com", "hello", "auto"),
            ("fullhello.17.chess.com", "swap", "ttl 17"),
            ("get.ipopt.chess.com", "get", "ipopt"),
            ("hex.md5.474554202F20", "hex", "md5"),
        ] {
            let o = parse(spec).unwrap();
            assert_eq!(o.method_name(), method);
            assert_eq!(o.drop.to_string(), drop);
        }
        let o = parse("embed.a.com").unwrap();
        assert!(o.embedded());
        assert_eq!(o.embed_ttl(), 1);
        assert_eq!(o.embed_name(), "a.com");
        assert_eq!(parse("embed.3.a.com").unwrap().embed_ttl(), 3);
    }

    #[test]
    fn sni_span_matches_go() {
        let h = hello("blocked.example.org");
        assert_eq!(name_of(&h), "blocked.example.org");
        let long = [0x16u8, 1].repeat(40);
        let samples: [&[u8]; 5] = [
            &[],
            &[0x16],
            &h[..20],
            &h[..60],
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        ];
        for b in samples {
            assert!(sni_span(b).is_none());
        }
        assert!(sni_span(&long).is_none());
    }

    #[test]
    fn fake_sni_decoy_keeps_length() {
        let real = "blocked-site.example.org";
        let h = hello(real);
        let (start, end) = sni_span(&h).unwrap();
        for decoy in [
            "whitelist-ok.example.org",
            "a-much-longer-whitelisted.example.org",
            "blocked-site.example.or",
            "blocked-site.example.o",
            "blocked-site.example.",
            "w.com",
        ] {
            let d = fake_sni_decoy(&h, start, end, decoy).unwrap();
            assert_eq!(d.len(), end, "{decoy}");
            assert_eq!(name_of(&d), decoy, "{decoy}");
        }
        let too_long = "x".repeat(real.len() + 33);
        assert!(fake_sni_decoy(&h, start, end, &too_long).is_err());
    }

    #[test]
    fn tls_record_split_round_trips() {
        let h = hello("blocked.example.org");
        assert_eq!(
            reassemble(&tls_record_split(&h, &[50, 100]).unwrap()),
            h[TLS_RECORD_HEADER..]
        );
        for cuts in [vec![0usize], vec![5], vec![h.len()], vec![60, 50]] {
            assert!(tls_record_split(&h, &cuts).is_none(), "cuts {cuts:?}");
        }
    }

    #[test]
    fn plan_per_method() {
        let h = hello("blocked-site.example.org");
        let mut data = h.clone();
        data.extend_from_slice(&[0x17, 3, 3, 0, 2, b'h', b'i']);
        let long = "a.very.long.whitelisted.name.example.com";
        let swap_long = format!("swap.{long}");
        let hex_spec = format!(
            "hex.5.{}",
            b"SSH-2.0-OpenSSH_9.6\r\n"
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let cases: Vec<(&str, &str, &str, &str)> = vec![
            ("swap.ok.example.com", "swap", "ok.example.com", ""),
            (swap_long.as_str(), "swap", long, ""),
            ("hello.ok.example.com", "hello", "ok.example.com", ""),
            (
                "get.chess.com",
                "get",
                "",
                "GET / HTTP/1.1\r\nHost: chess.com\r\nX-Pad: a",
            ),
            (
                "post.chess.com",
                "post",
                "",
                "POST /api HTTP/1.1\r\nHost: chess.com\r\nX-Pad: a",
            ),
            (hex_spec.as_str(), "hex", "", "SSH-2.0-OpenSSH_9.6\r\n"),
        ];
        for (spec, how, name, prefix) in cases {
            let o = parse(spec).unwrap();
            let (plan, ok) = build_decoy_plan(&data, &o);
            assert!(ok, "{spec}: {}", plan.why);
            assert_eq!(plan.how, how, "{spec}");
            assert_eq!(plan.why, "", "{spec}");
            assert_eq!(plan.real.len(), plan.decoy.len(), "{spec}");
            let mut stream = plan.real.clone();
            stream.extend_from_slice(&plan.tail);
            assert_eq!(reassemble(&stream), reassemble(&data), "{spec}");
            let mut seen = plan.decoy.clone();
            seen.extend_from_slice(&plan.tail);
            if !name.is_empty() {
                assert!(name_of(&seen).ends_with(name), "{spec}");
            }
            assert!(seen.starts_with(prefix.as_bytes()), "{spec}");
            if how == "swap" || how == "hello" {
                well_formed(&plan.decoy);
            }
            if how == "hello" {
                let sid = hello_session_id(&plan.decoy);
                assert!(sid.is_some());
                assert_ne!(sid, hello_session_id(&data));
            }
        }
        assert!(
            !build_decoy_plan(
                b"GET / HTTP/1.1\r\n\r\n",
                &Options {
                    method: DecoyMethod::Swap,
                    decoy: "a.com".to_owned(),
                    ..Options::default()
                }
            )
            .1
        );
    }

    #[test]
    fn plan_fallbacks() {
        let h = hello("blocked-site.example.org");
        let long = format!("{}.example.com", "a".repeat(60));
        let too_long_len = h.len();
        let hello_too_long: HelloCallback = Arc::new(move |_, _| Some(vec![0u8; too_long_len]));
        let hello_none: HelloCallback = Arc::new(|_, _| None);
        type Case = (
            &'static str,
            Vec<u8>,
            Options,
            &'static str,
            &'static str,
            bool,
        );
        let cases: Vec<Case> = vec![
            (
                "hello callback too long",
                h.clone(),
                Options { decoy: "a.com".into(), hello: Some(hello_too_long), ..Options::default() },
                "hello",
                "",
                true,
            ),
            (
                "hello callback gives none",
                h.clone(),
                Options { decoy: "a.com".into(), hello: Some(hello_none), ..Options::default() },
                "hello",
                "",
                true,
            ),
            (
                "hello not whole",
                h[..h.len() - 1].to_vec(),
                Options { decoy: "a.com".into(), ..Options::default() },
                "",
                "hello: the ClientHello is not whole in the write, or not longer than the decoy; swap: the ClientHello is not one whole record",
                false,
            ),
            (
                "swap with a name the session ID can't absorb",
                h.clone(),
                Options { method: DecoyMethod::Swap, decoy: long.clone(), ..Options::default() },
                "",
                "swap: the session ID is too short for the longer name",
                false,
            ),
            (
                "hex as long as the hello",
                h.clone(),
                Options { method: DecoyMethod::Hex, raw: vec![0u8; h.len()], ..Options::default() },
                "",
                "the hex decoy is not shorter than the ClientHello",
                false,
            ),
        ];
        for (name, data, o, how, why, ok) in cases {
            let (plan, got_ok) = build_decoy_plan(&data, &o);
            assert_eq!(got_ok, ok, "{name}");
            assert_eq!(plan.how, how, "{name}");
            assert_eq!(plan.why, why, "{name}");
            assert_eq!(plan.real.len(), plan.decoy.len(), "{name}");
        }
    }

    #[test]
    fn swap_plan_sends_a_whole_decoy_then_a_record() {
        let h = hello("blocked-site.example.org");
        let (plan, _) = build_decoy_plan(
            &h,
            &Options {
                method: DecoyMethod::Swap,
                decoy: "ok.example.com".into(),
                ..Options::default()
            },
        );
        assert_eq!(plan.how, "swap");
        assert_eq!(plan.decoy.len(), plan.real.len());
        assert!(plan.tail.len() > TLS_RECORD_HEADER);
        assert_eq!(plan.tail[0], TLS_HANDSHAKE_RECORD);
        well_formed(&plan.decoy);
        assert_eq!(name_of(&plan.decoy), "ok.example.com");
    }

    #[test]
    fn decoy_hello_is_fresh_per_connection() {
        let a = fresh_hello("fresh.example.com").unwrap();
        let b = fresh_hello("fresh.example.com").unwrap();
        well_formed(&a);
        well_formed(&b);
        assert_eq!(name_of(&a), "fresh.example.com");
        assert_eq!(a.len(), b.len());
        let differ = a.iter().zip(&b).filter(|(x, y)| x != y).count();
        assert!(
            (60..=96).contains(&differ),
            "{differ} bytes differ between two decoys"
        );
        assert_ne!(hello_session_id(&a), hello_session_id(&b));
        assert!(hello_session_id(&a).is_some());
    }

    #[test]
    fn hex_client_hello_is_fresh_per_connection() {
        let real = hello("real.example.org");
        let small = hello("a.com");
        let hex: String = small.iter().map(|b| format!("{b:02x}")).collect();
        let o = parse(&format!("hex.auto.{hex}")).unwrap();
        let a = build_decoy_plan(&real, &o).0;
        let b = build_decoy_plan(&real, &o).0;
        assert_eq!(o.fresh.len(), 3);
        assert_ne!(a.decoy, b.decoy);
        let (Some(sid_a), Some(sid_b)) = (hello_session_id(&a.decoy), hello_session_id(&b.decoy))
        else {
            panic!("hex decoy has no session id");
        };
        assert_ne!(sid_a, sid_b);
        assert_eq!(name_of(&a.decoy), "a.com");
        for cut in 0..small.len() {
            let _ = fresh_spans(&small[..cut]);
        }
    }

    #[test]
    fn second_hello_at_matches_go() {
        let h = hello("blocked-site.example.org");
        let ccs = [0x14u8, 3, 3, 0, 1, 1];
        let mut with_ccs = ccs.to_vec();
        with_ccs.extend_from_slice(&h);
        let mut ccs_then_data = ccs.to_vec();
        ccs_then_data.extend_from_slice(&[0x17, 3, 3, 0, 2, 1, 2]);
        let cases: [(&[u8], i32); 6] = [
            (&h, 0),
            (&with_ccs, 6),
            (&ccs, -1),
            (&ccs_then_data, -1),
            (&[0x16, 3, 3, 0, 4, 0x10, 0, 0, 0], -1),
            (&[], -1),
        ];
        for (p, want) in cases {
            assert_eq!(second_hello_at(p), want);
        }
        assert!(is_change_cipher_spec(&ccs));
        assert!(!is_change_cipher_spec(&h));
    }

    #[test]
    fn request_decoy_length() {
        let name = format!("{}com", "a.".repeat(125));
        for n in 1..=REQUEST_DECOY_BYTES {
            assert_eq!(request_decoy("POST", "/api", &name, n).len(), n);
        }
    }

    #[test]
    fn split_name_cuts_across_two_records() {
        let h = hello("blocked-site.example.org");
        let split = split_name(&h).unwrap();
        let needle = b"blocked-site.example.org";
        assert!(!split.windows(needle.len()).any(|window| window == needle));
        assert_eq!(reassemble(&split), h[TLS_RECORD_HEADER..]);
        assert!(split_name(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[test]
    fn foreign_address() {
        let own = || {
            Some(vec![
                "104.18.137.67".parse::<IpAddr>().unwrap(),
                "2606:4700::6812:8943".parse::<IpAddr>().unwrap(),
            ])
        };
        assert!(!foreign_address_lookup(
            "104.18.137.67".parse().unwrap(),
            own
        ));
        assert!(!foreign_address_lookup(
            "2606:4700::6812:8943".parse().unwrap(),
            own
        ));
        assert!(foreign_address_lookup("104.19.54.88".parse().unwrap(), own));
        assert!(!foreign_address_lookup(
            "104.19.54.88".parse().unwrap(),
            || None
        ));
        assert!(!foreign_address_lookup(
            "104.19.54.88".parse().unwrap(),
            || Some(vec![])
        ));
    }
}
