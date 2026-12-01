//! JS option structs. StructuralConvert checks correspondence with the config crate.

use crate::convert::{FromJs, Result, invalid, js_object, js_string_enum};
use crate::host::{DnsPolicy, Host, ResolvePolicy, RoutePolicy};
use crate::native::*;
use kotoconn_config as config;
use napi::{Env, bindgen_prelude::Unknown};
use structural_convert::StructuralConvert;
use ts_rs::TS;

#[derive(TS, StructuralConvert)]
#[convert(from(config::SessionInfo), into(config::SessionInfo))]
#[ts(as = "config::SessionInfo")]
pub(crate) struct SessionInfo {
    pub inbound: Inbound,
    pub source: SocketAddr,
    pub protocol: TransportProtocol,
    pub destination: Endpoint,
    pub sniff: Option<SniffResult>,
}

js_object!(from, into; SessionInfo { inbound, source, protocol, destination, sniff });

#[derive(TS, StructuralConvert)]
#[convert(from(config::SniffResult), into(config::SniffResult))]
#[ts(as = "config::SniffResult")]
pub(crate) struct SniffResult {
    pub protocol: SniffProtocol,
    pub domain: Option<String>,
}

js_object!(from, into; SniffResult { protocol, domain });

#[derive(TS, StructuralConvert)]
#[convert(from(config::SniffConfig), into(config::SniffConfig))]
#[ts(as = "config::SniffConfig")]
pub(crate) struct SniffConfig {
    pub timeout: DurationLike,
}

js_object!(from; SniffConfig { timeout });

js_string_enum! {
    #[derive(TS, StructuralConvert)]
    #[convert(from(config::SniffProtocol), into(config::SniffProtocol))]
    #[ts(as = "config::SniffProtocol")]
    pub(crate) enum SniffProtocol {
        Http = "http",
        Tls = "tls",
        Quic = "quic",
    }
}

js_string_enum! {
    #[derive(TS, StructuralConvert)]
    #[convert(from(config::TransportProtocol), into(config::TransportProtocol))]
    #[ts(as = "config::TransportProtocol")]
    pub(crate) enum TransportProtocol {
        Tcp = "tcp",
        Udp = "udp",
    }
}

#[derive(TS)]
#[ts(as = "config::OutboundConfig")]
pub(crate) struct OutboundConfig {
    pub label: Option<String>,
    pub via: OutboundVia,
    pub resolve_server: Option<ResolvePolicy>,
    pub protocol: OutboundProtocol,
}

js_object!(from; OutboundConfig { label, via, resolve_server, protocol });

impl OutboundConfig {
    pub fn register(self, host: &Host) -> Result<config::OutboundConfig> {
        Ok(config::OutboundConfig {
            label: self.label,
            via: self.via.into(),
            resolve_server: self
                .resolve_server
                .map(|handler| host.register(handler.callback))
                .transpose()?,
            protocol: self.protocol.into(),
        })
    }
}

impl FromJs for OutboundVia {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        if let Ok(outbound) = Outbound::from_js(env, value) {
            return Ok(Self::Outbound(outbound));
        }
        HostNetwork::from_js(env, value)
            .map(Self::Host)
            .map_err(|_| invalid("expected an outbound or host network"))
    }
}

#[derive(TS, StructuralConvert)]
#[convert(from(config::OutboundVia), into(config::OutboundVia))]
#[ts(as = "config::OutboundVia")]
pub(crate) enum OutboundVia {
    Outbound(Outbound),
    Host(HostNetwork),
}

#[derive(TS, StructuralConvert)]
#[convert(from(config::HostNetworkConfig), into(config::HostNetworkConfig))]
#[ts(as = "config::HostNetworkConfig")]
pub(crate) struct HostNetworkConfig {
    pub mark: Option<Mark>,
    pub interface: Option<String>,
}

js_object!(from; HostNetworkConfig { mark, interface });

#[derive(TS)]
#[ts(as = "config::InboundConfig")]
pub(crate) struct InboundConfig {
    pub label: Option<String>,
    pub route: RoutePolicy,
    pub sniff: Option<SniffConfig>,
    pub udp_idle_timeout: DurationLike,
    pub implementation: InboundImpl,
}

js_object!(from; InboundConfig { label, route, sniff, udp_idle_timeout, implementation });

impl InboundConfig {
    pub fn register(self, host: &Host) -> Result<config::InboundConfig> {
        Ok(config::InboundConfig {
            label: self.label,
            route: host.register(self.route.callback)?,
            sniff: self.sniff.map(Into::into),
            udp_idle_timeout: self.udp_idle_timeout.into(),
            implementation: self.implementation.into(),
        })
    }
}

#[derive(TS, StructuralConvert)]
#[convert(from(config::DnsUpstreamConfig), into(config::DnsUpstreamConfig))]
#[ts(as = "config::DnsUpstreamConfig")]
pub(crate) struct DnsUpstreamConfig {
    pub protocol: TransportProtocol,
    pub server: SocketAddr,
}

js_object!(from; DnsUpstreamConfig { protocol, server });

#[derive(TS)]
#[ts(as = "config::DnsServiceConfig")]
pub(crate) struct DnsServiceConfig {
    pub label: Option<String>,
    pub upstream: DnsUpstreamConfig,
    pub outbound: Outbound,
    pub cache_capacity: Capacity,
    pub timeout: DurationLike,
}

js_object!(from; DnsServiceConfig { label, upstream, outbound, cache_capacity, timeout });

impl From<DnsServiceConfig> for config::DnsServiceConfig {
    fn from(value: DnsServiceConfig) -> Self {
        Self {
            label: value.label,
            upstream: value.upstream.into(),
            outbound: value.outbound.value,
            cache_capacity: value.cache_capacity.0,
            timeout: value.timeout.0,
        }
    }
}

#[derive(TS)]
#[ts(as = "config::DnsListenerConfig")]
pub(crate) struct DnsListenerConfig {
    pub label: Option<String>,
    pub listen: SocketAddr,
    pub protocols: Vec<TransportProtocol>,
    pub answer: DnsPolicy,
}

js_object!(from; DnsListenerConfig { label, listen, protocols, answer });

impl DnsListenerConfig {
    pub fn register(self, host: &Host) -> Result<config::DnsListenerConfig> {
        Ok(config::DnsListenerConfig {
            label: self.label,
            listen: self.listen.into(),
            protocols: self.protocols.into_iter().map(Into::into).collect(),
            answer: host.register(self.answer.callback)?,
        })
    }
}

#[derive(TS, StructuralConvert)]
#[convert(from(config::DirectInboundConfig), into(config::DirectInboundConfig))]
#[ts(as = "config::DirectInboundConfig")]
pub(crate) struct DirectInboundConfig {
    pub listen: SocketAddr,
    pub target: Endpoint,
}

js_object!(from; DirectInboundConfig { listen, target });

#[derive(TS, StructuralConvert)]
#[convert(from(config::TunAddress), into(config::TunAddress))]
#[ts(as = "config::TunAddress")]
pub(crate) struct TunAddress {
    pub address: IpAddr,
    pub prefix: Byte,
}

js_object!(from; TunAddress { address, prefix });

#[derive(TS, StructuralConvert)]
#[convert(from(config::TunInboundConfig), into(config::TunInboundConfig))]
#[ts(as = "config::TunInboundConfig")]
pub(crate) struct TunInboundConfig {
    pub name: String,
    pub mtu: Mtu,
    pub addresses: Vec<TunAddress>,
}

js_object!(from; TunInboundConfig { name, mtu, addresses });

#[derive(TS, StructuralConvert)]
#[convert(from(config::DirectOutboundConfig), into(config::DirectOutboundConfig))]
#[ts(as = "config::DirectOutboundConfig")]
pub(crate) struct DirectOutboundConfig {}

js_object!(from; DirectOutboundConfig {});

#[derive(TS, StructuralConvert)]
#[convert(from(config::Socks5OutboundConfig), into(config::Socks5OutboundConfig))]
#[ts(as = "config::Socks5OutboundConfig")]
pub(crate) struct Socks5OutboundConfig {
    pub server: Endpoint,
}

js_object!(from; Socks5OutboundConfig { server });

#[derive(TS)]
pub(crate) struct SocketAddr {
    pub address: IpAddr,
    pub port: Port,
}

js_object!(from, into; SocketAddr { address, port });

impl From<SocketAddr> for std::net::SocketAddr {
    fn from(value: SocketAddr) -> Self {
        Self::new(value.address.value, value.port.0)
    }
}

impl From<std::net::SocketAddr> for SocketAddr {
    fn from(value: std::net::SocketAddr) -> Self {
        Self {
            address: value.ip().into(),
            port: value.port().into(),
        }
    }
}

#[derive(TS, StructuralConvert)]
#[convert(from(config::HttpInboundConfig), into(config::HttpInboundConfig))]
#[ts(as = "config::HttpInboundConfig")]
pub(crate) struct HttpInboundConfig {
    pub listen: SocketAddr,
}

js_object!(from; HttpInboundConfig { listen });

#[derive(TS, StructuralConvert)]
#[convert(from(config::Socks5InboundConfig), into(config::Socks5InboundConfig))]
#[ts(as = "config::Socks5InboundConfig")]
pub(crate) struct Socks5InboundConfig {
    pub listen: SocketAddr,
}

js_object!(from; Socks5InboundConfig { listen });

#[derive(TS, StructuralConvert)]
#[convert(
    from(config::Shadowsocks2022InboundConfig),
    into(config::Shadowsocks2022InboundConfig)
)]
#[ts(as = "config::Shadowsocks2022InboundConfig")]
pub(crate) struct Shadowsocks2022InboundConfig {
    pub listen: SocketAddr,
    pub password: String,
}

js_object!(from; Shadowsocks2022InboundConfig { listen, password });

#[derive(TS, StructuralConvert)]
#[convert(from(config::HttpOutboundConfig), into(config::HttpOutboundConfig))]
#[ts(as = "config::HttpOutboundConfig")]
pub(crate) struct HttpOutboundConfig {
    pub server: Endpoint,
}

js_object!(from; HttpOutboundConfig { server });

#[derive(TS, StructuralConvert)]
#[convert(
    from(config::Shadowsocks2022OutboundConfig),
    into(config::Shadowsocks2022OutboundConfig)
)]
#[ts(as = "config::Shadowsocks2022OutboundConfig")]
pub(crate) struct Shadowsocks2022OutboundConfig {
    pub server: Endpoint,
    pub password: String,
}

js_object!(from; Shadowsocks2022OutboundConfig { server, password });

#[derive(TS, StructuralConvert)]
#[convert(
    from(config::Hysteria2InboundConfig),
    into(config::Hysteria2InboundConfig)
)]
#[ts(as = "config::Hysteria2InboundConfig")]
pub(crate) struct Hysteria2InboundConfig {
    pub listen: SocketAddr,
    pub password: String,
    /// PEM certificate chain, leaf first.
    pub certificate: String,
    /// PEM private key matching the leaf certificate.
    pub private_key: String,
    pub obfs_password: Option<String>,
}

js_object!(from; Hysteria2InboundConfig { listen, password, certificate, private_key, obfs_password });

#[derive(TS, StructuralConvert)]
#[convert(
    from(config::Hysteria2OutboundConfig),
    into(config::Hysteria2OutboundConfig)
)]
#[ts(as = "config::Hysteria2OutboundConfig")]
pub(crate) struct Hysteria2OutboundConfig {
    pub server: Endpoint,
    pub password: String,
    /// TLS server name; defaults to the configured server's domain or IP.
    pub server_name: Option<String>,
    /// Additional trusted PEM CA certificates. Public roots remain enabled.
    pub ca_certificate: Option<String>,
    pub obfs_password: Option<String>,
}

js_object!(from; Hysteria2OutboundConfig { server, password, server_name, ca_certificate, obfs_password });

#[derive(TS, StructuralConvert)]
#[convert(from(config::TlsClientConfig), into(config::TlsClientConfig))]
#[ts(as = "config::TlsClientConfig")]
pub(crate) struct TlsClientConfig {
    pub server_name: Option<String>,
    pub certificate: Option<String>,
}

js_object!(from; TlsClientConfig { server_name, certificate });

#[derive(TS, StructuralConvert)]
#[convert(from(config::TlsServerConfig), into(config::TlsServerConfig))]
#[ts(as = "config::TlsServerConfig")]
pub(crate) struct TlsServerConfig {
    pub certificate: String,
    pub private_key: String,
}

js_object!(from; TlsServerConfig { certificate, private_key });

#[derive(TS, StructuralConvert)]
#[convert(from(config::AnyTlsInboundConfig), into(config::AnyTlsInboundConfig))]
#[ts(as = "config::AnyTlsInboundConfig")]
pub(crate) struct AnyTlsInboundConfig {
    pub listen: SocketAddr,
    pub password: String,
    pub tls: TlsServerConfig,
    pub padding_scheme: Option<String>,
}

js_object!(from; AnyTlsInboundConfig { listen, password, tls, padding_scheme });

#[derive(TS, StructuralConvert)]
#[convert(from(config::AnyTlsOutboundConfig), into(config::AnyTlsOutboundConfig))]
#[ts(as = "config::AnyTlsOutboundConfig")]
pub(crate) struct AnyTlsOutboundConfig {
    pub server: Endpoint,
    pub password: String,
    pub tls: TlsClientConfig,
    pub idle_session_timeout: Option<DurationLike>,
}

js_object!(from; AnyTlsOutboundConfig { server, password, tls, idle_session_timeout });

#[derive(TS, StructuralConvert)]
#[convert(from(config::NaiveOutboundConfig), into(config::NaiveOutboundConfig))]
#[ts(as = "config::NaiveOutboundConfig")]
pub(crate) struct NaiveOutboundConfig {
    pub server: Endpoint,
    pub username: String,
    pub password: String,
    pub server_name: Option<String>,
    pub certificate: Option<String>,
    pub quic: Option<bool>,
}

js_object!(from; NaiveOutboundConfig { server, username, password, server_name, certificate, quic });

#[derive(TS, StructuralConvert)]
#[convert(from(config::NaiveInboundConfig), into(config::NaiveInboundConfig))]
#[ts(as = "config::NaiveInboundConfig")]
pub(crate) struct NaiveInboundConfig {
    pub listen: SocketAddr,
    pub username: String,
    pub password: String,
    pub certificate: String,
    pub private_key: String,
}

js_object!(from; NaiveInboundConfig { listen, username, password, certificate, private_key });
