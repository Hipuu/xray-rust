//! Magic V2Ray fork SNI spoofing (`tlsSettings.spoof`, `spoofMethod`,
//! `spoofCount`, `spoofTTL`), ported from the Go fork's `tlsspoof` package
//! (`transport/internet/tls/tlsspoof` and `tls/decoy222.go`).
//!
//! Before the real TLS handshake, a fake ClientHello naming `spoof` is sent
//! as a raw TCP packet built to look like part of the connection: the
//! `wrong-*` methods corrupt it so the server drops it, while `low-ttl` sends
//! a valid packet with a small IP TTL so middleboxes close to the device see
//! the decoy SNI but the packet expires before the server. `decoy222` needs no
//! root and goes through `crate::decoy`.
//!
//! Platforms: Linux/Android use raw sockets with `TCP_REPAIR`; Windows
//! amd64/x86 uses WinDivert (no `low-ttl`); macOS/FreeBSD use raw sockets and
//! the kernel's TCP sequence state (no `wrong-timestamp`, no auto TTL).

use std::io;
use std::sync::Arc;

use crate::{BoxedTransportStream, SocketProtector, TlsSpoofConfig, TransportError};

/// `tls_spoof` errors are dial-time TLS errors, as in the Go fork where
/// `WrapWithSpoof` returns them to the transport dialer.
fn spoof_error(message: String) -> TransportError {
    TransportError::Tls(io::Error::other(message))
}

const METHOD_WRONG_SEQUENCE: &str = "wrong-sequence";
const METHOD_WRONG_CHECKSUM: &str = "wrong-checksum";
const METHOD_WRONG_ACKNOWLEDGMENT: &str = "wrong-ack";
const METHOD_WRONG_MD5_SIGNATURE: &str = "wrong-md5";
const METHOD_WRONG_TIMESTAMP: &str = "wrong-timestamp";
const METHOD_LOW_TTL: &str = "low-ttl";
const METHOD_DECOY222: &str = "decoy222";

/// What `low-ttl` falls back to when no TTL is configured and the hop count
/// cannot be measured (the Go fork's `DefaultLowTTL`).
pub(crate) const DEFAULT_LOW_TTL: u8 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SpoofMethod {
    WrongSequence,
    WrongChecksum,
    WrongAck,
    WrongMd5Sig,
    WrongTimestamp,
    LowTtl,
    Decoy222,
}

#[derive(Clone, Debug)]
pub(crate) struct SpoofOptions {
    pub(crate) fake_sni: String,
    pub(crate) method: SpoofMethod,
    pub(crate) count: u32,
    /// 0 means "not set": `low-ttl` measures it and `decoy222` uses auto drop.
    pub(crate) ttl: u8,
}

fn parse_method(method: &str) -> Result<SpoofMethod, String> {
    Ok(match method {
        "" | METHOD_WRONG_SEQUENCE => SpoofMethod::WrongSequence,
        METHOD_WRONG_CHECKSUM => SpoofMethod::WrongChecksum,
        METHOD_WRONG_ACKNOWLEDGMENT => SpoofMethod::WrongAck,
        METHOD_WRONG_MD5_SIGNATURE => SpoofMethod::WrongMd5Sig,
        METHOD_WRONG_TIMESTAMP => SpoofMethod::WrongTimestamp,
        METHOD_LOW_TTL => SpoofMethod::LowTtl,
        METHOD_DECOY222 => SpoofMethod::Decoy222,
        other => return Err(format!("tls_spoof: unknown method: {other}")),
    })
}

/// Validates `spoofTTL` as the Go fork's `ParseTTL` does.
fn parse_ttl(method: SpoofMethod, ttl: i32) -> Result<u8, String> {
    if !(0..=255).contains(&ttl) {
        return Err(format!(
            "tls_spoof: spoofTTL must be between 1 and 255, got {ttl}"
        ));
    }
    if method == SpoofMethod::Decoy222 {
        return Ok(ttl as u8); // 0: measure the hop count automatically
    }
    if method != SpoofMethod::LowTtl {
        if ttl != 0 {
            return Err(
                "tls_spoof: spoofTTL is only used by the low-ttl and decoy222 methods".to_owned(),
            );
        }
        return Ok(0);
    }
    Ok(ttl as u8)
}

/// The Go fork's `PlatformSupported`: Linux/Android, Windows amd64/x86,
/// macOS and FreeBSD.
pub(crate) fn platform_supported() -> bool {
    cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd"
    )) || cfg!(all(
        target_os = "windows",
        any(target_arch = "x86_64", target_arch = "x86")
    ))
}

/// The Go fork's `ParseOptions` + `WrapWithSpoof` validation. `Ok(None)`
/// means spoofing is disabled.
pub(crate) fn validate_options(
    spoof: &TlsSpoofConfig,
    server_name: &str,
) -> Result<Option<SpoofOptions>, String> {
    let spoof_sni = spoof.spoof.as_str();
    if spoof_sni.is_empty() {
        if !spoof.method.is_empty() {
            return Err("tls_spoof: spoof_method requires spoof".to_owned());
        }
        return Ok(None);
    }
    if spoof_sni.parse::<std::net::IpAddr>().is_ok() {
        return Err("tls_spoof: IP-literal server names are not allowed".to_owned());
    }
    if !platform_supported() {
        return Err("tls_spoof is not supported on this platform".to_owned());
    }
    let method = parse_method(&spoof.method)?;
    if server_name.is_empty() {
        return Err("tls_spoof: requires a TLS server name (SNI)".to_owned());
    }
    if server_name.parse::<std::net::IpAddr>().is_ok() {
        return Err("tls_spoof: cannot spoof when server name is an IP literal".to_owned());
    }
    if spoof_sni.eq_ignore_ascii_case(server_name) {
        return Err("tls_spoof: spoof must differ from server_name".to_owned());
    }
    let ttl = parse_ttl(method, spoof.ttl)?;
    let count = if spoof.count > 0 {
        spoof.count as u32
    } else {
        1
    };
    Ok(Some(SpoofOptions {
        fake_sni: spoof_sni.to_owned(),
        method,
        count,
        ttl,
    }))
}

/// Wraps `stream` with TLS spoofing when `spoof` enables it.
pub(crate) fn wrap_with_spoof(
    stream: BoxedTransportStream,
    spoof: &TlsSpoofConfig,
    server_name: &str,
    protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, TransportError> {
    let Some(options) = validate_options(spoof, server_name).map_err(spoof_error)? else {
        return Ok(stream);
    };
    if options.method == SpoofMethod::Decoy222 {
        let drop = if options.ttl == 0 {
            "auto".to_owned()
        } else {
            options.ttl.to_string()
        };
        let spec = format!("hello.{drop}.{}", options.fake_sni);
        let Some(decoy_options) = crate::decoy::parse(&spec) else {
            return Err(spoof_error(format!(
                "tls_spoof: decoy222 can't use spoof name {}",
                options.fake_sni
            )));
        };
        return crate::decoy::wrap(stream, decoy_options, protector).map_err(spoof_error);
    }
    engine::wrap(stream, options, protector).map_err(spoof_error)
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod bsd;
mod engine;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
mod packet;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "freebsd"
)))]
mod unsupported;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(test)]
mod tests {
    use super::*;

    fn config(spoof: &str, method: &str, count: i32, ttl: i32) -> TlsSpoofConfig {
        TlsSpoofConfig {
            spoof: spoof.to_owned(),
            method: method.to_owned(),
            count,
            ttl,
        }
    }

    #[test]
    fn empty_spoof_disables_spoofing_but_a_method_alone_is_an_error() {
        assert!(validate_options(&TlsSpoofConfig::default(), "example.com")
            .unwrap()
            .is_none());
        let error = validate_options(&config("", "low-ttl", 0, 0), "example.com").unwrap_err();
        assert_eq!(error, "tls_spoof: spoof_method requires spoof");
    }

    #[test]
    fn validates_like_the_go_fork() {
        let ok = validate_options(
            &config("www.speedtest.net", "low-ttl", 1, 5),
            "test.example.com",
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.method, SpoofMethod::LowTtl);
        assert_eq!(ok.count, 1);
        assert_eq!(ok.ttl, 5);
        assert_eq!(ok.fake_sni, "www.speedtest.net");

        // Default method is wrong-sequence; count <= 0 means one injection.
        let ok = validate_options(&config("decoy.example", "", 0, 0), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.method, SpoofMethod::WrongSequence);
        assert_eq!(ok.count, 1);

        // low-ttl with no TTL keeps 0; AutoLowTTL measures it at wrap time.
        let ok = validate_options(&config("decoy.example", "low-ttl", 2, 0), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.ttl, 0);

        // decoy222 accepts 0 (auto) or an explicit TTL.
        let ok = validate_options(&config("decoy.example", "decoy222", 0, 5), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.method, SpoofMethod::Decoy222);
        assert_eq!(ok.ttl, 5);
        let ok = validate_options(&config("decoy.example", "decoy222", 0, 0), "real.example")
            .unwrap()
            .unwrap();
        assert_eq!(ok.ttl, 0);

        assert_eq!(
            validate_options(&config("1.2.3.4", "", 0, 0), "real.example").unwrap_err(),
            "tls_spoof: IP-literal server names are not allowed"
        );
        assert!(
            validate_options(&config("decoy.example", "bogus", 0, 0), "real.example")
                .unwrap_err()
                .contains("unknown method: bogus")
        );
        assert_eq!(
            validate_options(&config("decoy.example", "", 0, 0), "").unwrap_err(),
            "tls_spoof: requires a TLS server name (SNI)"
        );
        assert_eq!(
            validate_options(&config("decoy.example", "", 0, 0), "127.0.0.1").unwrap_err(),
            "tls_spoof: cannot spoof when server name is an IP literal"
        );
        assert_eq!(
            validate_options(&config("Decoy.Example", "", 0, 0), "decoy.example").unwrap_err(),
            "tls_spoof: spoof must differ from server_name"
        );
        assert!(
            validate_options(&config("decoy.example", "", 0, 256), "real.example")
                .unwrap_err()
                .contains("spoofTTL must be between 1 and 255")
        );
        assert!(
            validate_options(&config("decoy.example", "wrong-ack", 0, 5), "real.example")
                .unwrap_err()
                .contains("spoofTTL is only used by the low-ttl and decoy222 methods")
        );
    }

    #[test]
    fn decoy222_rejects_a_bad_spoof_name() {
        if !platform_supported() {
            return;
        }
        let error =
            validate_options(&config("bad..name", "decoy222", 0, 0), "real.example").unwrap();
        assert!(error.is_some());
        let (client, _server) = tokio::io::duplex(64);
        let stream: BoxedTransportStream = Box::new(client);
        let err = wrap_with_spoof(
            stream,
            &config("bad..name", "decoy222", 0, 0),
            "real.example",
            None,
        )
        .err()
        .expect("bad spoof name must fail")
        .to_string();
        assert!(
            err.ends_with("tls_spoof: decoy222 can't use spoof name bad..name"),
            "{err}"
        );
    }

    #[test]
    fn decoy222_needs_the_tcp_connection_itself() {
        if !platform_supported() {
            return;
        }
        let (client, _server) = tokio::io::duplex(64);
        let stream: BoxedTransportStream = Box::new(client);
        let err = wrap_with_spoof(
            stream,
            &config("allowed.example.com", "decoy222", 0, 0),
            "real.example.com",
            None,
        )
        .err()
        .expect("non-TCP stream must fail")
        .to_string();
        let expected = if cfg!(any(
            target_os = "linux",
            target_os = "android",
            target_os = "windows"
        )) {
            "Decoy222 needs the TCP connection itself"
        } else {
            "Decoy222 works only on Linux, Android and Windows"
        };
        assert!(err.ends_with(expected), "{err}");
    }

    #[cfg(all(target_os = "windows", test))]
    #[test]
    #[ignore = "network and WinDivert Administrator test against 1.1.1.1:443"]
    fn windows_raw_spoof_and_decoy222_reach_a_real_tls_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for method in [
                "wrong-sequence",
                "wrong-checksum",
                "wrong-ack",
                "wrong-md5",
                "wrong-timestamp",
                "decoy222",
            ] {
                let sent_before = crate::decoy::count_of(crate::decoy::Count::Sent);
                let addr: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
                let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let stream = wrap_with_spoof(
                    Box::new(stream),
                    &config("allowed.example.com", method, 1, 0),
                    "cloudflare.com",
                    None,
                )
                .unwrap_or_else(|error| panic!("{method}: wrap: {error}"));
                let mut stream = stream;
                let hello = packet::build_fake_client_hello("cloudflare.com").unwrap();
                stream
                    .write_all(&hello)
                    .await
                    .unwrap_or_else(|error| panic!("{method}: write: {error}"));
                if method == "decoy222" {
                    assert!(
                        crate::decoy::count_of(crate::decoy::Count::Sent) > sent_before,
                        "decoy222 must send a decoy"
                    );
                }
                let mut buf = [0u8; 64];
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(8), stream.read(&mut buf))
                        .await
                        .unwrap_or_else(|_| panic!("{method}: read timed out"))
                        .unwrap_or_else(|error| panic!("{method}: read: {error}"));
                assert!(n > 0, "{method}: expected server bytes");
            }
        });
    }
}
