use crate::{SecretString, TlsServerConfig};
use std::net::SocketAddr;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct AnyTlsInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: SocketAddr,
    pub password: SecretString,
    pub tls: TlsServerConfig,
    pub padding_scheme: Option<String>,
}
