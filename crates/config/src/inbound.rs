mod direct;
mod http;
mod hysteria2;
mod naive;
mod shadowsocks2022;
mod socks5;
mod tun;

use std::{num::NonZeroU64, time::Duration};

use crate::RoutePolicy;

pub use direct::DirectInboundConfig;
pub use http::HttpInboundConfig;
pub use hysteria2::Hysteria2InboundConfig;
pub use naive::NaiveInboundConfig;
pub use shadowsocks2022::Shadowsocks2022InboundConfig;
pub use socks5::Socks5InboundConfig;
pub use tun::{TunAddress, TunInboundConfig};

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ts_rs::TS)]
#[ts(rename = "Inbound")]
#[ts(type = "Resource & { equals(other: Inbound): boolean; readonly __brand: unique symbol }")]
pub struct InboundId(pub NonZeroU64);

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
pub struct InboundConfig {
    /// Non-unique human-readable label for logs and diagnostics.
    #[ts(optional)]
    pub label: Option<String>,
    #[ts(type = "RoutePolicy")]
    pub route: RoutePolicy,
    #[ts(optional)]
    pub sniff: Option<crate::SniffConfig>,
    #[ts(type = "Temporal.DurationLike")]
    pub udp_idle_timeout: Duration,
    pub implementation: InboundImpl,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(type = "{ readonly __brand: unique symbol }")]
pub enum InboundImpl {
    Hysteria2(Hysteria2InboundConfig),
    AnyTls(crate::AnyTlsInboundConfig),
    Shadowsocks2022(Shadowsocks2022InboundConfig),
    Socks5(Socks5InboundConfig),
    Http(HttpInboundConfig),
    Naive(NaiveInboundConfig),
    Direct(DirectInboundConfig),
    Tun(TunInboundConfig),
}
