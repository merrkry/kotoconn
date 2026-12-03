//! Plain JS option and data object bindings for `kotoconn-config` types and script-only options.

use crate::convert::{Bytes, FromJs, Result, invalid, js_object, js_string_enum, within};
use crate::native::HostNetwork;
use kotoconn_config as config;
use napi::{Env, bindgen_prelude::Unknown};
use std::time::Duration;
use ts_rs::TS;

macro_rules! js_string_enums {
    ($($name:path { $($variant:ident = $text:literal),* $(,)? }),* $(,)?) => {
        $(js_string_enum!($name { $($variant = $text),* });)*

        pub(crate) fn string_enum_declarations(cfg: &ts_rs::Config) -> Vec<String> {
            vec![$(<$name as ts_rs::TS>::decl(cfg)),*]
        }

        #[cfg(test)]
        pub(crate) fn string_enum_specs(
            cfg: &ts_rs::Config,
        ) -> Vec<(&'static [&'static str], String)> {
            vec![$(
                (
                    <$name as $crate::convert::JsStringEnumSpec>::js_variants(),
                    <$name as $crate::convert::JsStringEnumSpec>::ts_decl(cfg),
                )
            ),*]
        }
    };
}

js_string_enums! {
    config::SniffProtocol {
        Http = "http",
        Tls = "tls",
        Quic = "quic",
    },
    config::TransportProtocol {
        Tcp = "tcp",
        Udp = "udp",
    },
}

impl<'env> FromJs<'env> for config::OutboundVia {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        const _: fn(&config::OutboundVia) = |via| match via {
            config::OutboundVia::Outbound(_) | config::OutboundVia::Host(_) => {}
        };
        if let Ok(outbound) = config::OutboundId::from_js(env, value) {
            return Ok(Self::Outbound(outbound));
        }
        HostNetwork::from_js(env, value)
            .map(|network| Self::Host(network.0))
            .map_err(|_| invalid("expected an outbound or host network"))
    }
}

impl<'env> FromJs<'env> for config::DnsUpstreamConfig {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        const _: fn(&config::DnsUpstreamConfig) = |upstream| match upstream {
            config::DnsUpstreamConfig::Udp { server: _ }
            | config::DnsUpstreamConfig::Tcp { server: _ } => {}
        };
        let object = crate::convert::object(value)?;
        let protocol: String = crate::convert::property(env, &object, "protocol")?;
        match protocol.as_str() {
            "udp" => Ok(Self::Udp {
                server: crate::convert::property(env, &object, "server")?,
            }),
            "tcp" => Ok(Self::Tcp {
                server: crate::convert::property(env, &object, "server")?,
            }),
            _ => Err(within("protocol", invalid("expected one of: udp tcp"))),
        }
    }
}

macro_rules! js_objects {
    ($(($($mode:ident),+; $name:path { $($field:ident),* $(,)? })),* $(,)?) => {
        $(js_object!($($mode),+; $name { $($field),* });)*

        pub(crate) fn object_declarations(cfg: &ts_rs::Config) -> Vec<String> {
            vec![$(<$name as ts_rs::TS>::decl(cfg)),*]
        }

        #[cfg(test)]
        pub(crate) fn object_specs() -> Vec<(&'static str, bool, Vec<String>, String)> {
            let cfg = ts_rs::Config::default();
            vec![$(
                (
                    stringify!($name),
                    js_objects!(@input_only $($mode),+),
                    vec![$($crate::convert::camel_case(stringify!($field))),*],
                    <$name as ts_rs::TS>::decl(&cfg),
                )
            ),*]
        }
    };
    (@input_only from) => { true };
    (@input_only $($other:ident),+) => { false };
}

/// TypeScript shape of `std::net::SocketAddr` in JS objects (`{ address, port }`).
#[derive(TS)]
#[ts(rename_all = "camelCase")]
pub(crate) struct SocketAddr {
    #[ts(type = "IpAddr")]
    pub address: config::IpAddr,
    pub port: u16,
}

impl From<std::net::SocketAddr> for SocketAddr {
    fn from(addr: std::net::SocketAddr) -> Self {
        Self {
            address: addr.ip(),
            port: addr.port(),
        }
    }
}

impl From<SocketAddr> for std::net::SocketAddr {
    fn from(addr: SocketAddr) -> Self {
        Self::new(addr.address, addr.port)
    }
}

/// Options for draining a resource.
#[derive(TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub(crate) struct DrainOptions {
    /// Accepted work that has not finished by then is aborted.
    #[ts(optional, type = "Temporal.DurationLike")]
    pub timeout: Option<Duration>,
}

/// A health check through an outbound: connect to `target`, send `request` and read
/// `length` response bytes, 1 unless given. Latency is measured at the first byte.
#[derive(TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub(crate) struct ProbeOptions {
    pub target: config::Endpoint,
    #[ts(optional, type = "Uint8Array")]
    pub request: Option<Bytes>,
    pub length: Option<u16>,
    #[ts(type = "Temporal.DurationLike")]
    pub timeout: Duration,
}

#[derive(TS)]
#[ts(rename_all = "camelCase")]
pub(crate) struct ProbeResult {
    /// Elapsed time from the start of the probe to the first response bytes.
    #[ts(type = "Temporal.Duration")]
    pub latency: Duration,
    #[ts(type = "Uint8Array")]
    pub response: Bytes,
}

js_objects! {
    (into; config::SessionInfo { inbound, source, protocol, destination, sniff }),
    (into; config::SniffResult { protocol, domain }),
    (from, into; SocketAddr { address, port }),
    (into; ProbeResult { latency, response }),
    (from; DrainOptions { timeout }),
    (from; ProbeOptions { target, request, length, timeout }),
    (from; config::SniffConfig { timeout, protocols }),
    (from; config::OutboundConfig { label, via, resolve_server, protocol }),
    (from; config::HostNetworkConfig { mark, interface }),
    (from; config::InboundConfig { label, route, sniff, udp_idle_timeout, implementation }),
    (from; config::DnsServiceConfig { label, upstream, outbound, cache_capacity, timeout }),
    (from; config::DnsListenerConfig { label, listen, protocols, answer }),
    (from; config::DirectInboundConfig { listen, target }),
    (from; config::TunAddress { address, prefix }),
    (from; config::TunInboundConfig { name, mtu, addresses }),
    (from; config::Socks5OutboundConfig { server }),
    (from; config::HttpInboundConfig { listen }),
    (from; config::Socks5InboundConfig { listen }),
    (from; config::Shadowsocks2022InboundConfig { listen, password }),
    (from; config::HttpOutboundConfig { server }),
    (from; config::Shadowsocks2022OutboundConfig { server, password }),
    (from; config::Hysteria2InboundConfig { listen, password, tls, obfs_password }),
    (from; config::Hysteria2OutboundConfig { server, password, tls, obfs_password }),
    (from; config::TlsClientConfig { server_name, certificate }),
    (from; config::TlsServerConfig { certificate, private_key }),
    (from; config::AnyTlsInboundConfig { listen, password, tls, padding_scheme }),
    (from; config::AnyTlsOutboundConfig { server, password, tls, idle_session_timeout }),
    (from; config::NaiveOutboundConfig { server, username, password, tls, quic }),
    (from; config::NaiveInboundConfig { listen, username, password, tls }),
}
