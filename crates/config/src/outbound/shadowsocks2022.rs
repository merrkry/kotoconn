use crate::SecretString;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct Shadowsocks2022OutboundConfig {
    pub server: crate::Endpoint,
    pub password: SecretString,
}
