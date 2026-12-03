use crate::Redacted;
use std::fmt;

/// TLS HTTP/2 Naive listener.
#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct NaiveInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
    pub username: String,
    pub password: String,
    pub tls: crate::TlsServerConfig,
}

impl fmt::Debug for NaiveInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NaiveInboundConfig")
            .field("listen", &self.listen)
            .field("username", &self.username)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .finish()
    }
}
