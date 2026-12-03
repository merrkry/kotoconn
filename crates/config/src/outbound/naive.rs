use crate::SecretString;

/// Naive CONNECT tunnels. QUIC changes the carrier requirement to UDP; the
/// exposed transport is still TCP.
#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct NaiveOutboundConfig {
    pub server: crate::Endpoint,
    pub username: String,
    pub password: SecretString,
    /// Optional TLS client overrides. Defaults to system roots and the server
    /// address; `certificate` replaces the default system roots.
    pub tls: Option<crate::TlsClientConfig>,
    pub quic: Option<bool>,
}
