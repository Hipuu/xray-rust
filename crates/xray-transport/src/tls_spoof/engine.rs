//! Port of the Go fork's `tlsspoof/spoof.go`: the generic spoofing stream
//! state machine over a platform `RawSpoofer`.

use super::packet::{build_fake_client_hello, is_client_hello_record};
use super::{SpoofMethod, SpoofOptions, DEFAULT_LOW_TTL};
use crate::{BoxedTransportStream, SocketProtector, TcpSocketInfo, TransportStream};

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FallbackMode {
    Passthrough,
    Delay,
    Close,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ConfirmConfig {
    pub(crate) enabled: bool,
    pub(crate) timeout: Duration,
    pub(crate) fallback: FallbackMode,
    pub(crate) delay: Duration,
}

pub(crate) const DEFAULT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const DEFAULT_CONFIRM_DELAY: Duration = Duration::from_millis(50);

pub(crate) fn default_confirm_config(method: SpoofMethod) -> ConfirmConfig {
    ConfirmConfig {
        enabled: method == SpoofMethod::WrongSequence,
        timeout: DEFAULT_CONFIRM_TIMEOUT,
        fallback: FallbackMode::Passthrough,
        delay: DEFAULT_CONFIRM_DELAY,
    }
}

pub(crate) trait RawSpoofer: Send {
    fn inject(&mut self, payload: &[u8]) -> Result<(), String>;

    /// `None`: this spoofer is not a dropConfirmer (Windows confirms inside
    /// its run loop). `Some(Ok((confirmed, supported)))` otherwise.
    fn confirm_drop(&mut self, _timeout: Duration) -> Option<Result<(bool, bool), String>> {
        None
    }

    fn close(&mut self) -> Result<(), String> {
        Ok(())
    }
}

type Respoof = Arc<dyn Fn() -> Result<Box<dyn RawSpoofer>, String> + Send + Sync>;

fn wrap_permission_error(error: String) -> String {
    if !error.contains("Operation not permitted") && !error.contains("Permission denied") {
        return error;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        format!(
            "{error}\n  Hint: run as root, or grant capabilities:\n  sudo setcap cap_net_raw,cap_net_admin+ep /path/to/xray"
        )
    }
    #[cfg(target_os = "macos")]
    {
        format!("{error}\n  Hint: TLS spoofing requires root on macOS. Run with: sudo ./xray")
    }
    #[cfg(target_os = "freebsd")]
    {
        format!("{error}\n  Hint: TLS spoofing requires root on FreeBSD. Run with: sudo ./xray")
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )))]
    {
        error
    }
}

#[allow(unreachable_code)]
pub(crate) fn new_raw_spoofer(
    info: Option<TcpSocketInfo>,
    method: SpoofMethod,
    confirm: ConfirmConfig,
    ttl: u8,
) -> Result<Box<dyn RawSpoofer>, String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return super::linux::new_raw_spoofer(info, method, confirm, ttl)
        .map_err(wrap_permission_error);
    #[cfg(target_os = "windows")]
    return super::windows::new_raw_spoofer(info, method, confirm, ttl)
        .map_err(wrap_permission_error);
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    return super::bsd::new_raw_spoofer(info, method, confirm, ttl).map_err(wrap_permission_error);
    #[allow(unreachable_code)]
    Err("tls_spoof: unsupported platform".to_owned())
}

pub(crate) struct Engine {
    spoofer: Box<dyn RawSpoofer>,
    fake_hello: Vec<u8>,
    injection_count: u32,
    max_injections: u32,
    confirm: ConfirmConfig,
    fake_sni: String,
    respoof: Option<Respoof>,
    report: Option<crate::decoy::SpoofReport>,
    reported: bool,
}

impl Engine {
    fn new(
        spoofer: Box<dyn RawSpoofer>,
        fake_hello: Vec<u8>,
        fake_sni: String,
        max_injections: u32,
        confirm: ConfirmConfig,
        respoof: Option<Respoof>,
        report: Option<crate::decoy::SpoofReport>,
    ) -> Self {
        Self {
            spoofer,
            fake_hello,
            injection_count: 0,
            max_injections: max_injections.max(1),
            confirm,
            fake_sni,
            respoof,
            report,
            reported: false,
        }
    }

    fn confirm_fake_dropped(&mut self) -> Result<(), String> {
        if !self.confirm.enabled {
            return Ok(());
        }
        let Some(result) = self.spoofer.confirm_drop(self.confirm.timeout) else {
            return Ok(());
        };
        let (confirmed, supported) =
            result.map_err(|error| format!("tls_spoof: confirm fake drop: {error}"))?;
        if confirmed {
            return Ok(());
        }
        if !supported {
            // can't confirm here, small delay is better than abort imo
            std::thread::sleep(self.confirm.delay);
            return Ok(());
        }
        match self.confirm.fallback {
            FallbackMode::Close => Err("tls_spoof: fake-drop confirmation timed out".to_owned()),
            FallbackMode::Delay => {
                std::thread::sleep(self.confirm.delay);
                Ok(())
            }
            FallbackMode::Passthrough => Ok(()),
        }
    }

    fn rearm(&mut self) -> Result<(), String> {
        let Some(respoof) = self.respoof.clone() else {
            return Err("tls_spoof: re-arm for new handshake: no respoof".to_owned());
        };
        let spoofer =
            respoof().map_err(|error| format!("tls_spoof: re-arm for new handshake: {error}"))?;
        if let Ok(hello) = build_fake_client_hello(&self.fake_sni) {
            self.fake_hello = hello;
        }
        let mut old = std::mem::replace(&mut self.spoofer, spoofer);
        let _ = old.close();
        self.injection_count = 0;
        Ok(())
    }

    /// Advances the spoofing state machine before one real write of `first`
    /// (the first non-empty buffer of the write). Mirrors the Go
    /// `tlsspoof.Conn.Write`.
    fn before_write(&mut self, first: &[u8]) -> Result<(), String> {
        if self.injection_count >= self.max_injections {
            if self.respoof.is_none() || !is_client_hello_record(first) {
                return Ok(());
            }
            // A new handshake started on this connection: spoof it again.
            self.rearm()?;
        }
        self.spoofer
            .inject(&self.fake_hello)
            .map_err(|error| format!("tls_spoof: inject: {error}"))?;
        self.injection_count += 1;
        if let Err(error) = self.confirm_fake_dropped() {
            let _ = self.spoofer.close();
            return Err(error);
        }
        Ok(())
    }

    fn after_real_write(&mut self) -> Result<(), String> {
        if self.injection_count >= self.max_injections {
            self.spoofer
                .close()
                .map_err(|error| format!("tls_spoof: close spoofer: {error}"))?;
        }
        Ok(())
    }

    fn on_read(&mut self, bytes: &[u8]) {
        if bytes.is_empty() || self.reported {
            return;
        }
        if let Some(report) = &self.report {
            self.reported = true;
            report(&self.fake_hello, bytes);
        }
    }

    fn close(&mut self) -> Result<(), String> {
        self.spoofer.close()
    }

    fn close_ignored(&mut self) {
        let _ = self.spoofer.close();
    }
}

pub(crate) struct SpoofStream {
    inner: BoxedTransportStream,
    state: Option<Engine>,
    write_started: bool,
}

impl SpoofStream {
    fn begin_write(&mut self, first: &[u8]) -> io::Result<()> {
        if self.write_started {
            return Ok(());
        }
        if let Some(state) = self.state.as_mut() {
            state.before_write(first).map_err(io::Error::other)?;
        }
        self.write_started = true;
        Ok(())
    }

    fn finish_write(&mut self) -> io::Result<()> {
        self.write_started = false;
        if let Some(state) = self.state.as_mut() {
            state.after_real_write().map_err(io::Error::other)?;
        }
        Ok(())
    }
}

impl Drop for SpoofStream {
    fn drop(&mut self) {
        if let Some(state) = self.state.as_mut() {
            state.close_ignored();
        }
    }
}

impl AsyncRead for SpoofStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut *this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    let bytes = buf.filled()[before..].to_vec();
                    if let Some(state) = this.state.as_mut() {
                        state.on_read(&bytes);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for SpoofStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.begin_write(buf) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut *this.inner).poll_write(cx, buf);
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let close_result = this.finish_write();
                match (result, close_result) {
                    (Err(error), _) => Poll::Ready(Err(error)),
                    (Ok(_), Err(error)) => Poll::Ready(Err(error)),
                    (Ok(n), Ok(())) => Poll::Ready(Ok(n)),
                }
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let first: &[u8] = bufs
            .iter()
            .map(|buf| &buf[..])
            .find(|buf| !buf.is_empty())
            .unwrap_or(&[]);
        if let Err(error) = this.begin_write(first) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs);
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let close_result = this.finish_write();
                match (result, close_result) {
                    (Err(error), _) => Poll::Ready(Err(error)),
                    (Ok(_), Err(error)) => Poll::Ready(Err(error)),
                    (Ok(n), Ok(())) => Poll::Ready(Ok(n)),
                }
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut *this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let close_result = match this.state.as_mut() {
            Some(state) => state.close(),
            None => Ok(()),
        };
        let inner_result = Pin::new(&mut *this.inner).poll_shutdown(cx);
        match (inner_result, close_result) {
            (Poll::Ready(Ok(())), Err(error)) => Poll::Ready(Err(io::Error::other(error))),
            (other, _) => other,
        }
    }
}

impl TransportStream for SpoofStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = output.filled().len();
        match Pin::new(&mut *this.inner).poll_read_direct(cx, output) {
            Poll::Ready(Ok(())) => {
                if output.filled().len() > before {
                    let bytes = output.filled()[before..].to_vec();
                    if let Some(state) = this.state.as_mut() {
                        state.on_read(&bytes);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Err(error) = this.begin_write(input) {
            return Poll::Ready(Err(error));
        }
        let result = Pin::new(&mut *this.inner).poll_write_direct(cx, input);
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let close_result = this.finish_write();
                match (result, close_result) {
                    (Err(error), _) => Poll::Ready(Err(error)),
                    (Ok(_), Err(error)) => Poll::Ready(Err(error)),
                    (Ok(n), Ok(())) => Poll::Ready(Ok(n)),
                }
            }
        }
    }
}

pub(crate) fn wrap(
    stream: BoxedTransportStream,
    options: SpoofOptions,
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, String> {
    let info = stream.tcp_socket_info();
    let confirm = default_confirm_config(options.method);
    let mut ttl = options.ttl;
    let mut report: Option<crate::decoy::SpoofReport> = None;
    if options.method == SpoofMethod::LowTtl && ttl == 0 {
        if let Some(info) = info {
            let (measured, callback) = crate::decoy::auto_low_ttl(info, protector);
            ttl = measured;
            report = callback;
        }
        if ttl == 0 {
            ttl = DEFAULT_LOW_TTL;
        }
    }
    let mut spoofer = new_raw_spoofer(info, options.method, confirm, ttl)?;
    let fake_hello = match build_fake_client_hello(&options.fake_sni) {
        Ok(hello) => hello,
        Err(error) => {
            let _ = spoofer.close();
            return Err(error);
        }
    };
    let max_injections = if options.count == 0 { 1 } else { options.count };
    let method = options.method;
    let fake_sni = options.fake_sni;
    let respoof: Respoof = Arc::new(move || {
        new_raw_spoofer(info, method, confirm, ttl).map_err(wrap_permission_error)
    });
    let engine = Engine::new(
        spoofer,
        fake_hello,
        fake_sni,
        max_injections,
        confirm,
        Some(respoof),
        report,
    );
    Ok(Box::new(SpoofStream {
        inner: stream,
        state: Some(engine),
        write_started: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeSpoofer {
        injected: u32,
        closed: bool,
    }

    impl RawSpoofer for FakeSpoofer {
        fn inject(&mut self, _payload: &[u8]) -> Result<(), String> {
            self.injected += 1;
            Ok(())
        }
        fn close(&mut self) -> Result<(), String> {
            self.closed = true;
            Ok(())
        }
    }

    struct ConfirmingFakeSpoofer {
        inner: FakeSpoofer,
        confirmed: bool,
        supported: bool,
        confirm_err: Option<String>,
        calls: u32,
    }

    impl RawSpoofer for ConfirmingFakeSpoofer {
        fn inject(&mut self, payload: &[u8]) -> Result<(), String> {
            self.inner.inject(payload)
        }
        fn confirm_drop(&mut self, _timeout: Duration) -> Option<Result<(bool, bool), String>> {
            self.calls += 1;
            if let Some(error) = &self.confirm_err {
                return Some(Err(error.clone()));
            }
            Some(Ok((self.confirmed, self.supported)))
        }
        fn close(&mut self) -> Result<(), String> {
            self.inner.close()
        }
    }

    fn hello() -> Vec<u8> {
        // record header (handshake, TLS 1.0, len) + handshake type 0x01 (ClientHello)
        vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00]
    }

    fn engine(spoofer: Box<dyn RawSpoofer>, confirm: ConfirmConfig) -> Engine {
        Engine::new(
            spoofer,
            hello(),
            "fake.example.com".to_owned(),
            1,
            confirm,
            None,
            None,
        )
    }

    fn confirm_config(fallback: FallbackMode) -> ConfirmConfig {
        ConfirmConfig {
            enabled: true,
            timeout: Duration::from_secs(1),
            fallback,
            delay: Duration::from_millis(10),
        }
    }

    #[test]
    fn write_confirmed_injects_once_and_closes() {
        let mut e = engine(
            Box::new(ConfirmingFakeSpoofer {
                inner: FakeSpoofer {
                    injected: 0,
                    closed: false,
                },
                confirmed: true,
                supported: true,
                confirm_err: None,
                calls: 0,
            }),
            confirm_config(FallbackMode::Close),
        );
        e.before_write(b"real-clienthello").unwrap();
        e.after_real_write().unwrap();
        assert_eq!(e.injection_count, 1);
    }

    #[test]
    fn fallback_modes_match_go() {
        // close: error, connection not used (stream never gets the write)
        let mut e = engine(
            Box::new(ConfirmingFakeSpoofer {
                inner: FakeSpoofer {
                    injected: 0,
                    closed: false,
                },
                confirmed: false,
                supported: true,
                confirm_err: None,
                calls: 0,
            }),
            confirm_config(FallbackMode::Close),
        );
        assert_eq!(
            e.before_write(b"real").unwrap_err(),
            "tls_spoof: fake-drop confirmation timed out"
        );

        // delay sleeps, passthrough does not sleep
        for (fallback, should_sleep) in [
            (FallbackMode::Delay, true),
            (FallbackMode::Passthrough, false),
        ] {
            let mut e = engine(
                Box::new(ConfirmingFakeSpoofer {
                    inner: FakeSpoofer {
                        injected: 0,
                        closed: false,
                    },
                    confirmed: false,
                    supported: true,
                    confirm_err: None,
                    calls: 0,
                }),
                ConfirmConfig {
                    enabled: true,
                    timeout: Duration::from_millis(1),
                    fallback,
                    delay: Duration::from_millis(30),
                },
            );
            let start = std::time::Instant::now();
            e.before_write(b"real").unwrap();
            let elapsed = start.elapsed();
            if should_sleep {
                assert!(elapsed >= Duration::from_millis(30), "elapsed {elapsed:?}");
            } else {
                assert!(elapsed < Duration::from_millis(30), "elapsed {elapsed:?}");
            }
        }

        // unsupported delays even with close fallback
        let mut e = engine(
            Box::new(ConfirmingFakeSpoofer {
                inner: FakeSpoofer {
                    injected: 0,
                    closed: false,
                },
                confirmed: false,
                supported: false,
                confirm_err: None,
                calls: 0,
            }),
            ConfirmConfig {
                enabled: true,
                timeout: Duration::from_millis(1),
                fallback: FallbackMode::Close,
                delay: Duration::from_millis(30),
            },
        );
        let start = std::time::Instant::now();
        e.before_write(b"real").unwrap();
        assert!(start.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn confirmation_disabled_or_absent_does_nothing() {
        let mut e = engine(
            Box::new(ConfirmingFakeSpoofer {
                inner: FakeSpoofer {
                    injected: 0,
                    closed: false,
                },
                confirmed: false,
                supported: true,
                confirm_err: None,
                calls: 0,
            }),
            ConfirmConfig {
                enabled: false,
                timeout: Duration::from_secs(1),
                fallback: FallbackMode::Close,
                delay: Duration::from_secs(1),
            },
        );
        e.before_write(b"real").unwrap();

        let mut e = engine(
            Box::new(FakeSpoofer {
                injected: 0,
                closed: false,
            }),
            confirm_config(FallbackMode::Close),
        );
        e.before_write(b"real").unwrap();

        let mut e = engine(
            Box::new(ConfirmingFakeSpoofer {
                inner: FakeSpoofer {
                    injected: 0,
                    closed: false,
                },
                confirmed: false,
                supported: true,
                confirm_err: Some("boom".to_owned()),
                calls: 0,
            }),
            confirm_config(FallbackMode::Passthrough),
        );
        assert!(e.before_write(b"real").unwrap_err().contains("boom"));
    }

    #[test]
    fn respoof_on_new_client_hello_and_error_propagates() {
        let mut e = engine(
            Box::new(FakeSpoofer {
                injected: 0,
                closed: false,
            }),
            ConfirmConfig {
                enabled: false,
                timeout: Duration::from_secs(1),
                fallback: FallbackMode::Passthrough,
                delay: Duration::from_millis(1),
            },
        );
        let calls = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let calls2 = Arc::clone(&calls);
        e.respoof = Some(Arc::new(move || {
            calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(FakeSpoofer {
                injected: 0,
                closed: false,
            }))
        }));
        let hello = hello();
        e.before_write(&hello).unwrap();
        e.after_real_write().unwrap();
        assert_eq!(e.injection_count, 1);
        // non-handshake data passes through without re-arming
        e.before_write(b"app-data").unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(e.injection_count, 1);
        // a second ClientHello is spoofed again
        e.before_write(&hello).unwrap();
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(e.injection_count, 1);

        e.respoof = Some(Arc::new(|| Err("no raw socket".to_owned())));
        let error = e.before_write(&hello).unwrap_err();
        assert!(error.contains("no raw socket"), "{error}");
    }
}
