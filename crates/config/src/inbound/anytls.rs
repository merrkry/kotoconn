use crate::{Redacted, TlsServerConfig};
use std::{fmt, net::SocketAddr};

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct AnyTlsInboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: SocketAddr,
    pub password: String,
    pub tls: TlsServerConfig,
    pub padding_scheme: Option<String>,
}

impl fmt::Debug for AnyTlsInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsInboundConfig")
            .field("listen", &self.listen)
            .field("password", &Redacted)
            .field("tls", &self.tls)
            .field("padding_scheme", &self.padding_scheme)
            .finish()
    }
}
