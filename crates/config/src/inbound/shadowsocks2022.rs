use crate::Redacted;
use std::fmt;

#[derive(Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct Shadowsocks2022InboundConfig {
    #[ts(type = "SocketAddr")]
    pub listen: std::net::SocketAddr,
    pub password: String,
}

impl fmt::Debug for Shadowsocks2022InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shadowsocks2022InboundConfig")
            .field("listen", &self.listen)
            .field("password", &Redacted)
            .finish()
    }
}
