use crate::{Redacted, redacted_option};
use std::fmt;

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct Hysteria2InboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
    pub password: String,
    pub tls: crate::TlsServerConfig,
    pub obfs_password: Option<String>,
}

impl fmt::Debug for Hysteria2InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2InboundConfig")
            .field("listen", &self.listen)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .field("obfs_password", &redacted_option(&self.obfs_password))
            .finish()
    }
}
