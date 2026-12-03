use crate::{Endpoint, SecretString, TlsClientConfig};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct AnyTlsOutboundConfig {
    pub server: Endpoint,
    pub password: SecretString,
    /// Optional TLS client overrides. Defaults to Mozilla roots and the server
    /// address; `certificate` adds trust anchors alongside Mozilla roots.
    pub tls: Option<TlsClientConfig>,
    #[ts(optional, type = "Temporal.DurationLike")]
    pub idle_session_timeout: Option<Duration>,
}
