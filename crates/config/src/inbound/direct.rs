use std::net::SocketAddr;

use crate::Endpoint;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct DirectInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: SocketAddr,
    pub target: Endpoint,
}
