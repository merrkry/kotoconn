use crate::SecretString;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct Hysteria2InboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
    pub password: SecretString,
    pub tls: crate::TlsServerConfig,
    pub obfs_password: Option<SecretString>,
}
