use crate::{Endpoint, Redacted, TlsClientConfig};
use std::{fmt, time::Duration};

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct AnyTlsOutboundConfig {
    pub server: Endpoint,
    pub password: String,
    /// Optional TLS client overrides. Defaults to Mozilla roots and the server
    /// address; `certificate` adds trust anchors alongside Mozilla roots.
    pub tls: Option<TlsClientConfig>,
    #[ts(optional, type = "Temporal.DurationLike")]
    pub idle_session_timeout: Option<Duration>,
}

impl fmt::Debug for AnyTlsOutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsOutboundConfig")
            .field("server", &self.server)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .field("idle_session_timeout", &self.idle_session_timeout)
            .finish()
    }
}
