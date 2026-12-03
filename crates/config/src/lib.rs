mod dns;
mod endpoint;
mod handler;
mod inbound;
mod outbound;
mod probe;
mod resource;
mod route;
mod session_info;
mod sniff;
mod tls;

pub use dns::{
    DnsHandlerResult, DnsListenerConfig, DnsRequest, DnsRequestInfo, DnsResponse, DnsServiceConfig,
    DnsServiceId, DnsUpstreamConfig,
};
pub use endpoint::Endpoint;
pub use handler::{DnsPolicy, Handler, ResolvePolicy, RoutePolicy};
pub use inbound::{
    AnyTlsInboundConfig, DirectInboundConfig, HttpInboundConfig, Hysteria2InboundConfig,
    InboundConfig, InboundId, InboundImpl, NaiveInboundConfig, Shadowsocks2022InboundConfig,
    Socks5InboundConfig, TunAddress, TunInboundConfig,
};
pub use outbound::{
    AnyTlsOutboundConfig, DirectOutboundConfig, HostNetworkConfig, HttpOutboundConfig,
    Hysteria2OutboundConfig, NaiveOutboundConfig, OutboundConfig, OutboundId, OutboundProtocol,
    OutboundVia, Shadowsocks2022OutboundConfig, Socks5OutboundConfig,
};
pub use probe::{Probe, ProbeResult};
pub use resource::{ResourceConfig, ResourceId};
pub use route::RouteDecision;
pub use session_info::{SessionInfo, TransportProtocol};
pub use sniff::{SniffConfig, SniffProtocol, SniffResult};
pub use std::net::IpAddr;
pub use tls::{TlsClientConfig, TlsServerConfig};

pub(crate) struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

pub(crate) fn redacted_option(value: &Option<String>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn debug_redacts_secrets_across_all_configs() {
        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let server = Endpoint::Ip {
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 443,
        };
        let tls = TlsServerConfig {
            certificate: "PUBLIC-CERT".into(),
            private_key: "SUPER-SECRET-KEY".into(),
        };

        let samples = [
            format!("{tls:?}"),
            format!(
                "{:?}",
                AnyTlsInboundConfig {
                    listen,
                    password: "ANYTLS-IN-SECRET".into(),
                    tls: tls.clone(),
                    padding_scheme: None,
                }
            ),
            format!(
                "{:?}",
                Hysteria2InboundConfig {
                    listen,
                    password: "HY2-IN-SECRET".into(),
                    tls: tls.clone(),
                    obfs_password: Some("HY2-IN-OBFS".into()),
                }
            ),
            format!(
                "{:?}",
                NaiveInboundConfig {
                    listen,
                    username: "alice".into(),
                    password: "NAIVE-IN-SECRET".into(),
                    tls: tls.clone(),
                }
            ),
            format!(
                "{:?}",
                Shadowsocks2022InboundConfig {
                    listen,
                    password: "SS-IN-SECRET".into(),
                }
            ),
            format!(
                "{:?}",
                AnyTlsOutboundConfig {
                    server: server.clone(),
                    password: "ANYTLS-OUT-SECRET".into(),
                    tls: None,
                    idle_session_timeout: None,
                }
            ),
            format!(
                "{:?}",
                Hysteria2OutboundConfig {
                    server: server.clone(),
                    password: "HY2-OUT-SECRET".into(),
                    tls: None,
                    obfs_password: Some("HY2-OUT-OBFS".into()),
                }
            ),
            format!(
                "{:?}",
                NaiveOutboundConfig {
                    server: server.clone(),
                    username: "bob".into(),
                    password: "NAIVE-OUT-SECRET".into(),
                    tls: None,
                    quic: None,
                }
            ),
            format!(
                "{:?}",
                Shadowsocks2022OutboundConfig {
                    server,
                    password: "SS-OUT-SECRET".into(),
                }
            ),
        ];

        let secrets = [
            "SUPER-SECRET-KEY",
            "ANYTLS-IN-SECRET",
            "HY2-IN-SECRET",
            "HY2-IN-OBFS",
            "NAIVE-IN-SECRET",
            "SS-IN-SECRET",
            "ANYTLS-OUT-SECRET",
            "HY2-OUT-SECRET",
            "HY2-OUT-OBFS",
            "NAIVE-OUT-SECRET",
            "SS-OUT-SECRET",
        ];
        for rendered in &samples {
            assert!(rendered.contains("<redacted>"), "{rendered}");
            for secret in secrets {
                assert!(!rendered.contains(secret), "leaked {secret} in {rendered}");
            }
        }
    }
}
