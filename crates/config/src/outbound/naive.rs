/// Naive CONNECT tunnels. QUIC changes the carrier requirement to UDP; the
/// exposed transport is still TCP. Certificates are PEM trust anchors.
#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct NaiveOutboundConfig {
    pub server: crate::Endpoint,
    pub username: String,
    pub password: String,
    pub server_name: Option<String>,
    pub certificate: Option<String>,
    pub quic: Option<bool>,
}
