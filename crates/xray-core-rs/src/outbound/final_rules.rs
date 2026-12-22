//! Freedom's `finalRules`, applied as Xray-core v26.10.31's freedom applies
//! them: the first rule that applies to an address decides, and a blocked
//! connection is held open, discarding what the client sends, until the client
//! is done or the rule's block delay passes.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use xray_config::{deciding_final_rule, FreedomFinalRule, FreedomRuleAction, Network};
use xray_routing::{Target, TargetAddr};
use xray_transport::{DnsResolver, TransportError, TransportStream};

/// Xray-core's block delay when a rule sets none, in seconds.
const DEFAULT_BLOCK_DELAY_SECS: (u32, u32) = (30, 90);

/// The rule that blocks one of `addresses`: Xray-core blocks the whole
/// connection when the rule deciding any one of them blocks.
pub(crate) fn blocking_rule(
    rules: &[FreedomFinalRule],
    network: Network,
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Option<&FreedomFinalRule> {
    addresses.into_iter().find_map(|address| {
        deciding_final_rule(rules, network, address.ip(), address.port())
            .filter(|rule| rule.action == FreedomRuleAction::Block)
    })
}

/// Whether the rule deciding `address` blocks it.
pub(crate) fn blocks(rules: &[FreedomFinalRule], network: Network, address: SocketAddr) -> bool {
    blocking_rule(rules, network, [address]).is_some()
}

/// Resolves a freedom UDP destination to the address its datagrams go to.
/// With `rules`, the second value holds every address the destination has,
/// since Xray-core checks them all before it dials; otherwise it is empty.
pub(crate) async fn resolve_udp_destination(
    target: &Target,
    resolver: &dyn DnsResolver,
    rules: &[FreedomFinalRule],
) -> Result<(SocketAddr, Vec<SocketAddr>), TransportError> {
    let checked = !rules.is_empty();
    match &target.addr {
        TargetAddr::Ip(ip) => {
            let address = SocketAddr::new(*ip, target.port);
            Ok((address, if checked { vec![address] } else { Vec::new() }))
        }
        TargetAddr::Domain(domain) if checked => {
            let addresses = resolver
                .resolve_all(domain, target.port)
                .await?
                .socket_addrs()
                .to_vec();
            let first = addresses
                .first()
                .copied()
                .ok_or_else(|| TransportError::NoResolvedAddress(domain.clone(), target.port))?;
            Ok((first, addresses))
        }
        TargetAddr::Domain(domain) => {
            Ok((resolver.resolve(domain, target.port).await?, Vec::new()))
        }
    }
}

/// How long `rule` holds a blocked connection: whole seconds drawn uniformly
/// from its range.
pub(crate) fn block_delay(rule: &FreedomFinalRule) -> Duration {
    let (min, max) = rule.block_delay.map_or(DEFAULT_BLOCK_DELAY_SECS, |delay| {
        (delay.min_secs, delay.max_secs)
    });
    Duration::from_secs(rand::thread_rng().gen_range(min..=max).into())
}

/// A TCP connection a rule blocked, standing in for the outbound stream.
///
/// A rule `reply` is written to the client first; one second after the last
/// byte is handed over the connection closes, as Xray-core's freedom
/// blackhole sleeps one second after writing the reply so it reaches the
/// client before both directions are interrupted. Writes are discarded.
/// Reads end once the client half-closes, and fail when the block delay
/// passes, which closes the whole connection as Xray-core interrupts both
/// directions then.
pub(crate) struct BlockedStream {
    delay: Duration,
    reply: Vec<u8>,
    reply_offset: usize,
    /// Fires one second after the last reply byte was handed to the client.
    reply_close: Option<Pin<Box<Sleep>>>,
    /// Fires when the block delay passes; armed after the reply phase (or at
    /// construction when the rule has no reply).
    delay_sleep: Option<Pin<Box<Sleep>>>,
    client_done: bool,
    reader: Option<Waker>,
}

impl BlockedStream {
    pub(crate) fn new(delay: Duration, reply: Vec<u8>) -> Self {
        let delay_sleep = if reply.is_empty() {
            Some(Box::pin(tokio::time::sleep_until(deadline_after(delay))))
        } else {
            None
        };
        Self {
            delay,
            reply,
            reply_offset: 0,
            reply_close: None,
            delay_sleep,
            client_done: false,
            reader: None,
        }
    }

    fn arm_delay(&mut self) {
        self.delay_sleep = Some(Box::pin(tokio::time::sleep_until(deadline_after(
            self.delay,
        ))));
    }
}

fn deadline_after(after: Duration) -> Instant {
    Instant::now().checked_add(after).unwrap_or_else(far_future)
}

/// tokio's own fallback for a deadline it cannot represent.
fn far_future() -> Instant {
    Instant::now() + Duration::from_secs(86_400 * 365 * 30)
}

impl AsyncRead for BlockedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.client_done {
            return Poll::Ready(Ok(()));
        }
        if this.reply_offset < this.reply.len() {
            let remaining = &this.reply[this.reply_offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.reply_offset += take;
            if this.reply_offset == this.reply.len() {
                this.reply_close = Some(Box::pin(tokio::time::sleep_until(deadline_after(
                    Duration::from_secs(1),
                ))));
            }
            return Poll::Ready(Ok(()));
        }
        if let Some(sleep) = this.reply_close.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                this.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            this.reply_close = None;
            this.arm_delay();
        }
        if let Some(sleep) = this.delay_sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "blocked by a freedom firewall rule",
                )));
            }
        }
        this.reader = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for BlockedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.client_done = true;
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl TransportStream for BlockedStream {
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

#[cfg(test)]
mod tests;
