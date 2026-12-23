use super::engine::{ConfirmConfig, RawSpoofer};
use super::SpoofMethod;
use crate::TcpSocketInfo;

pub(crate) fn new_raw_spoofer(
    _info: Option<TcpSocketInfo>,
    _method: SpoofMethod,
    _confirm: ConfirmConfig,
    _ttl: u8,
) -> Result<Box<dyn RawSpoofer>, String> {
    Err("tls_spoof: unsupported platform".to_owned())
}
