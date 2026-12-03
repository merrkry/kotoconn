use std::{net::SocketAddr, num::NonZeroU64, time::Duration};

use crate::{DnsPolicy, InboundId, OutboundId, TransportProtocol};

pub use hickory_proto::op::DnsRequest;
use hickory_proto::{
    ProtoError,
    op::{Message, MessageType},
};

/// Parsed DNS response message without retaining a duplicate serialized wire buffer.
#[derive(Debug, Clone)]
pub struct DnsResponse(Message);

impl DnsResponse {
    pub fn from_message(message: Message) -> Result<Self, ProtoError> {
        if message.metadata.message_type != MessageType::Response {
            return Err(ProtoError::NotAResponse);
        }
        Ok(Self(message))
    }

    pub fn from_buffer(buffer: impl AsRef<[u8]>) -> Result<Self, ProtoError> {
        Self::from_message(Message::from_vec(buffer.as_ref())?)
    }

    pub fn into_message(self) -> Message {
        self.0
    }
}

impl std::ops::Deref for DnsResponse {
    type Target = Message;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for DnsResponse {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ts_rs::TS)]
#[ts(rename = "DnsServiceRef", type = "DnsServiceRef")]
pub struct DnsServiceId(pub NonZeroU64);

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(tag = "protocol", rename_all = "lowercase")]
pub enum DnsUpstreamConfig {
    Udp {
        #[ts(type = "SocketAddr")]
        server: SocketAddr,
    },
    Tcp {
        #[ts(type = "SocketAddr")]
        server: SocketAddr,
    },
}

impl DnsUpstreamConfig {
    pub fn protocol(&self) -> TransportProtocol {
        match self {
            Self::Udp { .. } => TransportProtocol::Udp,
            Self::Tcp { .. } => TransportProtocol::Tcp,
        }
    }

    pub fn server(&self) -> SocketAddr {
        match self {
            Self::Udp { server } | Self::Tcp { server } => *server,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct DnsServiceConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    pub label: Option<String>,
    pub upstream: DnsUpstreamConfig,
    pub outbound: OutboundId,
    /// Zero disables the service's TTL cache.
    pub cache_capacity: u32,
    #[ts(type = "Temporal.DurationLike")]
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct DnsListenerConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    pub label: Option<String>,
    #[ts(type = "SocketAddr")]
    pub listen: SocketAddr,
    #[ts(type = "readonly TransportProtocol[]")]
    pub protocols: Vec<TransportProtocol>,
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
#[ts(rename = "DnsResult", type = "DnsResult")]
pub enum DnsHandlerResult {
    Response(DnsResponse),
    Drop,
}
