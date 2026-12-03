use crate::SecretString;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct Hysteria2OutboundConfig {
    pub server: crate::Endpoint,
    pub password: SecretString,
    /// Optional TLS client overrides. Defaults to Mozilla roots and the server
    /// address; `certificate` adds trust anchors alongside Mozilla roots.
    pub tls: Option<crate::TlsClientConfig>,
    pub obfs_password: Option<SecretString>,
}
