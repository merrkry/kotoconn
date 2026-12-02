use crate::Endpoint;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct Socks5OutboundConfig {
    pub server: Endpoint,
}
