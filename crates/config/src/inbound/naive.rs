use crate::SecretString;

/// TLS HTTP/2 Naive listener.
#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct NaiveInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
    pub username: String,
    pub password: SecretString,
    pub tls: crate::TlsServerConfig,
}
