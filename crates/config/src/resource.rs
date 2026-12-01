use std::num::NonZeroU64;

use crate::{
    DnsListenerConfig, DnsServiceConfig, DnsServiceId, InboundConfig, InboundId, OutboundConfig,
    OutboundId,
};

/// Identifies one resource of any kind. IDs are never reused, so a reference to a
/// released resource cannot reach one created later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceId(pub NonZeroU64);

impl From<OutboundId> for ResourceId {
    fn from(id: OutboundId) -> Self {
        Self(id.0)
    }
}

impl From<InboundId> for ResourceId {
    fn from(id: InboundId) -> Self {
        Self(id.0)
    }
}

impl From<DnsServiceId> for ResourceId {
    fn from(id: DnsServiceId) -> Self {
        Self(id.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceConfig {
    Inbound(InboundConfig),
    Outbound(OutboundConfig),
    DnsService(DnsServiceConfig),
    DnsListener(DnsListenerConfig),
}

impl ResourceConfig {
    pub fn label(&self) -> Option<&str> {
        match self {
            Self::Inbound(config) => config.label.as_deref(),
            Self::Outbound(config) => config.label.as_deref(),
            Self::DnsService(config) => config.label.as_deref(),
            Self::DnsListener(config) => config.label.as_deref(),
        }
    }
}
