#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct HttpInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
}
