#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct HttpOutboundConfig {
    pub server: crate::Endpoint,
}
