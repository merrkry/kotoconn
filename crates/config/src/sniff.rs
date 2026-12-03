use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct SniffConfig {
    #[ts(type = "Temporal.DurationLike")]
    pub timeout: Duration,
    /// Protocols to inspect. Omit to inspect all supported protocols.
    #[ts(optional, type = "readonly SniffProtocol[]")]
    pub protocols: Option<Vec<SniffProtocol>>,
}

impl SniffConfig {
    pub fn enables(&self, protocol: SniffProtocol) -> bool {
        self.protocols
            .as_ref()
            .is_none_or(|protocols| protocols.contains(&protocol))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "lowercase")]
pub enum SniffProtocol {
    Http,
    Tls,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct SniffResult {
    pub protocol: SniffProtocol,
    #[ts(type = "string | undefined")]
    pub domain: Option<String>,
}
