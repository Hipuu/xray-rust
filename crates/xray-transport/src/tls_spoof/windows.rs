//! Port of the Go fork's `tlsspoof/raw_windows.go` (Windows amd64/x86):
//! one outbound WinDivert handle stages a fake before the real ClientHello,
//! optionally waits for the duplicate ACK with a sniffing inbound handle.

use super::engine::{ConfirmConfig, FallbackMode, RawSpoofer};
use super::packet::{
    build_spoof_frame, ip_header_info_from_packet, match_inbound_dup_ack, parse_tcp_options,
    parse_tcp_packet,
};
use super::SpoofMethod;
use crate::{windivert, TcpSocketInfo};

use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex};

use windows_sys::Win32::Foundation::{ERROR_NO_DATA, ERROR_OPERATION_ABORTED};

const CLOSE_GRACE_MARGIN: std::time::Duration = std::time::Duration::from_secs(1);

struct RunState {
    done: bool,
    error: Option<String>,
    fake: Option<Vec<u8>>,
}

struct Shared {
    state: Mutex<RunState>,
    cv: Condvar,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, RunState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn record_err(&self, error: String) {
        self.lock().error = Some(error);
    }
}

struct WindowsSpoofer {
    confirm: ConfirmConfig,
    divert: Arc<windivert::Handle>,
    shared: Arc<Shared>,
    thread: Option<std::thread::JoinHandle<()>>,
    close_once: std::sync::atomic::AtomicBool,
}

impl Drop for WindowsSpoofer {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl WindowsSpoofer {
    fn wait_done(&self, grace: std::time::Duration) -> bool {
        let mut st = self.shared.lock();
        if st.done {
            return true;
        }
        let deadline = std::time::Instant::now() + grace;
        loop {
            let now = std::time::Instant::now();
            if now >= deadline {
                return st.done;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(st, deadline - now)
                .unwrap_or_else(|error| error.into_inner());
            st = guard;
            if st.done {
                return true;
            }
        }
    }
}

impl RawSpoofer for WindowsSpoofer {
    fn inject(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut st = self.shared.lock();
        while st.fake.is_some() && !st.done {
            st = self
                .shared
                .cv
                .wait(st)
                .unwrap_or_else(|error| error.into_inner());
        }
        if st.done {
            return Err(st
                .error
                .clone()
                .unwrap_or_else(|| "tls_spoof: spoofer closed before Inject".to_owned()));
        }
        st.fake = Some(payload.to_vec());
        self.shared.cv.notify_all();
        Ok(())
    }

    fn close(&mut self) -> Result<(), String> {
        if !self
            .close_once
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let mut grace = CLOSE_GRACE_MARGIN;
            if self.confirm.enabled {
                grace += self.confirm.timeout;
            }
            if !self.wait_done(grace) {
                // Force Recv() to return by closing the divert handle.
                let _ = self.divert.close();
                self.wait_done(std::time::Duration::from_secs(60));
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
        let error = self.shared.lock().error.clone();
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

fn parse_packet_error() -> String {
    "windivert received malformed packet matching spoof filter".to_owned()
}

fn run(
    handle: &windivert::Handle,
    method: SpoofMethod,
    src: SocketAddr,
    dst: SocketAddr,
    confirm: ConfirmConfig,
    shared: Arc<Shared>,
) {
    let mut buf = vec![0u8; windivert::MTU_MAX];
    loop {
        let (n, addr) = match handle.recv(&mut buf) {
            Ok(value) => value,
            Err(error) => {
                if error.code == Some(ERROR_OPERATION_ABORTED) || error.code == Some(ERROR_NO_DATA)
                {
                    return;
                }
                shared.record_err(error.to_string());
                return;
            }
        };
        let pkt = &buf[..n];
        let is_v6 = addr.ipv6();
        let Some(parsed) = parse_tcp_packet(pkt, is_v6) else {
            // Our filter is OutboundTCP(src, dst); a non-TCP or truncated match
            // means driver state is suspect. Re-inject so the kernel still sees
            // the byte stream, then abort.
            if let Err(send_err) = handle.send(pkt, &addr) {
                shared.record_err(send_err.to_string());
                return;
            }
            shared.record_err(parse_packet_error());
            return;
        };
        if parsed.payload_len == 0 {
            // Handshake ACK, keepalive, FIN - pass through unchanged.
            if let Err(error) = handle.send(pkt, &addr) {
                shared.record_err(error.to_string());
                return;
            }
            continue;
        }
        // Non-empty outbound TCP payload = the real ClientHello.
        let fake = {
            let mut st = shared.lock();
            let fake = st.fake.take();
            if fake.is_some() {
                shared.cv.notify_all();
            }
            fake
        };
        let Some(fake) = fake else {
            // Inject() not yet called - pass through and keep observing.
            if let Err(error) = handle.send(pkt, &addr) {
                shared.record_err(error.to_string());
                return;
            }
            continue;
        };
        let mut timestamp = 0u32;
        let (ts_val, has_ts) = parse_tcp_options(&parsed.options);
        if has_ts {
            timestamp = ts_val;
        }
        // fake goes on wire first so give it realID-1, otherwise ids go backwards
        let ip_info = ip_header_info_from_packet(pkt, is_v6);
        let frame = match build_spoof_frame(
            method,
            src,
            dst,
            parsed.seq,
            parsed.ack,
            timestamp,
            ip_info,
            Some(&parsed.options),
            &fake,
        ) {
            Ok(frame) => frame,
            Err(error) => {
                shared.record_err(error);
                return;
            }
        };
        let mut fake_addr = addr;
        // buildSpoofFrame emits ready-to-wire bytes. Force both checksum bits so
        // the driver keeps our bytes intact (wrong-checksum must stay corrupt).
        fake_addr.set_ip_checksum(true);
        fake_addr.set_tcp_checksum(true);
        if let Err(error) = handle.send(&frame, &fake_addr) {
            shared.record_err(error.to_string());
            return;
        }
        // hold real packet until server acks the fake (wrong-sequence only)
        if confirm.enabled {
            if let Err(error) = wait_dup_ack(src, dst, is_v6, parsed.ack, parsed.seq, confirm) {
                shared.record_err(error);
                return;
            }
        }
        if let Err(error) = handle.send(pkt, &addr) {
            shared.record_err(error.to_string());
            return;
        }
        return; // single-shot reorder complete
    }
}

/// `waitDupAck` uses a second handle in sniff mode, the outbound one is busy
/// in `run()` and sniff lets the ack still reach the kernel.
fn wait_dup_ack(
    src: SocketAddr,
    dst: SocketAddr,
    is_v6: bool,
    expected_seq: u32,
    expected_ack: u32,
    confirm: ConfirmConfig,
) -> Result<(), String> {
    let filter = match windivert::Filter::inbound_tcp(src, dst) {
        Ok(filter) => filter,
        Err(error) => return Err(error.to_string()),
    };
    let inbound = match windivert::open(&filter, windivert::LAYER_NETWORK, 0, windivert::FLAG_SNIFF)
    {
        Ok(handle) => Arc::new(handle),
        // best effort, idk if this ever fails in practice
        Err(_) => return Ok(()),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let h2 = Arc::clone(&inbound);
    let thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; windivert::MTU_MAX];
        loop {
            let (n, _addr) = match h2.recv(&mut buf) {
                Ok(value) => value,
                Err(_) => return, // handle closed or aborted
            };
            if match_inbound_dup_ack(&buf[..n], is_v6, expected_seq, expected_ack) {
                let _ = tx.send(());
                return;
            }
        }
    });
    let outcome = match rx.recv_timeout(confirm.timeout) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = inbound.close();
            let _ = thread.join();
            return match confirm.fallback {
                FallbackMode::Close => {
                    Err("tls_spoof: fake-drop confirmation timed out".to_owned())
                }
                FallbackMode::Delay => {
                    std::thread::sleep(confirm.delay);
                    Ok(())
                }
                FallbackMode::Passthrough => Ok(()),
            };
        }
    };
    let _ = inbound.close();
    let _ = thread.join();
    outcome
}

pub(crate) fn new_raw_spoofer(
    info: Option<TcpSocketInfo>,
    method: SpoofMethod,
    confirm: ConfirmConfig,
    _ttl: u8,
) -> Result<Box<dyn RawSpoofer>, String> {
    if method == SpoofMethod::LowTtl {
        return Err("tls_spoof: low-ttl is not supported on Windows".to_owned());
    }
    let info = info.ok_or_else(|| "tls_spoof: underlying conn is not a TCP socket".to_owned())?;
    let (src, dst) = super::packet::normalized_endpoints(info.local, info.remote)?;
    let filter = windivert::Filter::outbound_tcp(src, dst).map_err(|error| error.to_string())?;
    let handle = windivert::open(&filter, windivert::LAYER_NETWORK, 0, 0)
        .map_err(|error| error.to_string())?;
    let divert = Arc::new(handle);
    let shared = Arc::new(Shared {
        state: Mutex::new(RunState {
            done: false,
            error: None,
            fake: None,
        }),
        cv: Condvar::new(),
    });
    let run_handle = Arc::clone(&divert);
    let run_shared = Arc::clone(&shared);
    let thread = std::thread::spawn(move || {
        run(
            &run_handle,
            method,
            src,
            dst,
            confirm,
            Arc::clone(&run_shared),
        );
        let _ = run_handle.close();
        let mut st = run_shared.lock();
        st.done = true;
        run_shared.cv.notify_all();
    });
    Ok(Box::new(WindowsSpoofer {
        confirm,
        divert,
        shared,
        thread: Some(thread),
        close_once: std::sync::atomic::AtomicBool::new(false),
    }))
}
