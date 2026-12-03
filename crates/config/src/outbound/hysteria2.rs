use crate::{Redacted, redacted_option};
use std::fmt;

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct Hysteria2OutboundConfig {
    pub server: crate::Endpoint,
    pub password: String,
    /// Optional TLS client overrides. Defaults to Mozilla roots and the server
    /// address; `certificate` adds trust anchors alongside Mozilla roots.
    pub tls: Option<crate::TlsClientConfig>,
    pub obfs_password: Option<String>,
}

impl fmt::Debug for Hysteria2OutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2OutboundConfig")
            .field("server", &self.server)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .field("obfs_password", &redacted_option(&self.obfs_password))
            .finish()
    }
}
