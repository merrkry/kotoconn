use std::{net::SocketAddr, num::NonZeroU64, time::Duration};

use crate::{DnsPolicy, InboundId, OutboundId, TransportProtocol};

pub use hickory_proto::op::{DnsRequest, DnsResponse};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ts_rs::TS)]
#[ts(rename = "DnsServiceRef")]
#[ts(
    type = "Resource & { equals(other: DnsServiceRef): boolean; readonly __brand: unique symbol }"
)]
pub struct DnsServiceId(pub NonZeroU64);

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct DnsUpstreamConfig {
    pub protocol: TransportProtocol,
    #[ts(type = "SocketAddr")]
    pub server: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct DnsServiceConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    #[ts(optional)]
    pub label: Option<String>,
    pub upstream: DnsUpstreamConfig,
    pub outbound: OutboundId,
    /// Zero disables the service's TTL cache.
    pub cache_capacity: u32,
    #[ts(type = "Temporal.DurationLike")]
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct DnsListenerConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    #[ts(optional)]
    pub label: Option<String>,
    #[ts(type = "SocketAddr")]
    pub listen: SocketAddr,
    pub protocols: Vec<TransportProtocol>,
    #[ts(type = "DnsPolicy")]
    pub answer: DnsPolicy,
}

#[derive(Debug, Clone, Copy)]
pub struct DnsRequestInfo {
    pub inbound: InboundId,
    pub source: SocketAddr,
    pub protocol: TransportProtocol,
}

// A handler exception is an execution error, not Drop.
#[derive(Debug, Clone, ts_rs::TS)]
#[ts(rename = "DnsResult")]
#[ts(type = "{ readonly __brand: unique symbol }")]
pub enum DnsHandlerResult {
    Response(DnsResponse),
    Drop,
}
