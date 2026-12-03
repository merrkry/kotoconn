use crate::Redacted;
use std::fmt;

/// Naive CONNECT tunnels. QUIC changes the carrier requirement to UDP; the
/// exposed transport is still TCP.
#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct NaiveOutboundConfig {
    pub server: crate::Endpoint,
    pub username: String,
    pub password: String,
    /// Optional TLS client overrides. Defaults to system roots and the server
    /// address; `certificate` replaces the default system roots.
    pub tls: Option<crate::TlsClientConfig>,
    pub quic: Option<bool>,
}

impl fmt::Debug for NaiveOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NaiveOutboundConfig")
            .field("server", &self.server)
            .field("username", &self.username)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .field("quic", &self.quic)
            .finish()
    }
}
