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

/// A string whose `Debug` output is always `<redacted>`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for SecretString {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<SecretString> for String {
    fn from(value: SecretString) -> Self {
        value.0
    }
}

impl ts_rs::TS for SecretString {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "string".into()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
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
