mod anytls;
mod direct;
mod http;
mod hysteria2;
mod naive;
mod shadowsocks2022;
mod socks5;

use crate::ResolvePolicy;
use std::num::NonZeroU64;

pub use anytls::AnyTlsOutboundConfig;
pub use direct::DirectOutboundConfig;
pub use http::HttpOutboundConfig;
pub use hysteria2::Hysteria2OutboundConfig;
pub use naive::NaiveOutboundConfig;
pub use shadowsocks2022::Shadowsocks2022OutboundConfig;
pub use socks5::Socks5OutboundConfig;

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ts_rs::TS)]
#[ts(rename = "Outbound", type = "Outbound")]
pub struct OutboundId(pub NonZeroU64);

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct OutboundConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    pub label: Option<String>,
    pub via: OutboundVia,
    /// Required when the outbound's server is a domain name and its carrier needs IPs.
    pub resolve_server: Option<ResolvePolicy>,
    pub protocol: OutboundProtocol,
}

/// How an outbound reaches the network or its proxy server.
#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(type = "Outbound | HostNetwork")]
pub enum OutboundVia {
    Outbound(OutboundId),
    Host(HostNetworkConfig),
}

/// Options applied to every socket the host network opens for one outbound.
/// Both are Linux socket options; other platforms reject them.
#[derive(Debug, Clone, Default, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct HostNetworkConfig {
    /// Socket mark (`SO_MARK`) for policy routing and firewall rules.
    pub mark: Option<u32>,
    /// Network interface the sockets are bound to (`SO_BINDTODEVICE`).
    pub interface: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(type = "OutboundProtocol")]
pub enum OutboundProtocol {
    Hysteria2(Hysteria2OutboundConfig),
    AnyTls(AnyTlsOutboundConfig),
    Shadowsocks2022(Shadowsocks2022OutboundConfig),
    Http(HttpOutboundConfig),
    Naive(NaiveOutboundConfig),
    Direct(DirectOutboundConfig),
    Socks5(Socks5OutboundConfig),
}

impl OutboundProtocol {
    pub fn server(&self) -> Option<&crate::Endpoint> {
        match self {
            Self::Hysteria2(options) => Some(&options.server),
            Self::AnyTls(options) => Some(&options.server),
            Self::Shadowsocks2022(options) => Some(&options.server),
            Self::Http(options) => Some(&options.server),
            Self::Naive(options) => Some(&options.server),
            Self::Socks5(options) => Some(&options.server),
            Self::Direct(_) => None,
        }
    }
}
