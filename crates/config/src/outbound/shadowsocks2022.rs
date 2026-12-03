use crate::Redacted;
use std::fmt;

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct Shadowsocks2022OutboundConfig {
    pub server: crate::Endpoint,
    pub password: String,
}

impl fmt::Debug for Shadowsocks2022OutboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadowsocks2022OutboundConfig")
            .field("server", &self.server)
            .field("password", &Redacted)
            .finish()
    }
}
