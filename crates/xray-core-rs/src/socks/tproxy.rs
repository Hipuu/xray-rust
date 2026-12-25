//! Linux TPROXY adapter; all application routing/relaying uses the shared handlers.
use super::*;

#[derive(Clone)]
pub(crate) struct Context {
    pub inbound_tag: Option<String>,
    pub config: Arc<CoreConfig>,
    pub router: Arc<OutboundRouter>,
    pub dns: RuntimeDnsResolvers,
    pub dialer: Arc<TransportDialer>,
    pub sniffing: Option<InboundSniffingConfig>,
    pub policy: EffectivePolicy,
    pub logger: RuntimeLogger,
    pub registry: Arc<ConnectionRegistry>,
}
// Android runs the same Linux TPROXY sockets (IP_TRANSPARENT, SO_MARK,
// IP_RECVORIGDSTADDR), as the Go fork's tproxy listener does on `android`.
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use linux::{bind, serve};

pub(crate) struct Bound {
    pub addr: SocketAddr,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    tcp: Option<TcpListener>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    udp: Option<UdpSocket>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    mark: u32,
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) fn bind(
    _: &xray_config::InboundConfig,
    _: xray_config::TproxySettings,
) -> Result<Bound, crate::CoreError> {
    Err(crate::CoreError::UnsupportedTproxyPlatform)
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) async fn serve(_: Bound, context: Context, _: watch::Receiver<bool>) {
    // bind always rejects this platform before any runtime task is started.
    let Context {
        inbound_tag,
        config,
        router,
        dns,
        dialer,
        sniffing,
        policy,
        logger,
        registry,
    } = context;
    drop((
        inbound_tag,
        config,
        router,
        dns,
        dialer,
        sniffing,
        policy,
        logger,
        registry,
    ));
}
