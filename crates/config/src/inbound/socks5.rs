#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct Socks5InboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
}
