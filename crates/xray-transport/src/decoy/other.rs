use super::*;

pub(super) fn wrap(
    _stream: BoxedTransportStream,
    _options: Options,
    _protector: Option<Arc<dyn SocketProtector>>,
) -> Result<BoxedTransportStream, String> {
    Err("Decoy222 works only on Linux, Android and Windows".to_owned())
}
