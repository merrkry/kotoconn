//! Strict `host:port` authority parsing and formatting for proxy endpoints.
use crate::Endpoint;
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Whether `host` is a valid DNS-style hostname without whitespace, control
/// characters, or delimiters. Allows underscores for internal service names and
/// a single optional trailing dot.
pub fn is_valid_hostname(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    trimmed.split('.').all(is_valid_label)
}

fn is_valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let valid_edge = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    if !valid_edge(bytes[0]) || !valid_edge(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn parse_port(raw: &str) -> Result<u16> {
    ensure!(
        !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid authority port"
    );
    let port: u16 = raw
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid authority port"))?;
    ensure!(port != 0, "authority requires a nonzero port");
    Ok(port)
}

/// Parse a strict `host:port` (or `[ipv6]:port`) authority into an `Endpoint`.
/// Rejects userinfo, port 0, control characters, whitespace, malformed IPv6
/// brackets, and invalid hostnames.
pub fn parse(raw: &str) -> Result<Endpoint> {
    ensure!(
        !raw.is_empty()
            && !raw
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            && !raw.contains('@'),
        "invalid authority"
    );

    if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            bail!("unclosed IPv6 bracket in authority");
        };
        let Some(port_str) = after.strip_prefix(':') else {
            bail!("missing port after IPv6 authority");
        };
        let address: Ipv6Addr = host
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid IPv6 literal in authority"))?;
        let port = parse_port(port_str)?;
        return Ok(Endpoint::Ip {
            address: IpAddr::V6(address),
            port,
        });
    }

    ensure!(
        !raw.contains('[') && !raw.contains(']'),
        "unexpected bracket in authority"
    );
    let Some((host, port_str)) = raw.rsplit_once(':') else {
        bail!("missing port in authority");
    };
    ensure!(
        !host.contains(':'),
        "IPv6 address in authority must be bracketed"
    );
    let port = parse_port(port_str)?;

    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(Endpoint::Ip {
            address: IpAddr::V4(address),
            port,
        });
    }

    ensure!(is_valid_hostname(host), "invalid authority hostname");
    Ok(Endpoint::Domain {
        name: host.to_owned(),
        port,
    })
}

/// Format an `Endpoint` as a strict `host:port` (or `[ipv6]:port`) authority.
pub fn format(endpoint: &Endpoint) -> Result<String> {
    ensure!(endpoint.port() != 0, "authority requires a nonzero port");
    match endpoint {
        Endpoint::Ip { address, port } => Ok(SocketAddr::new(*address, *port).to_string()),
        Endpoint::Domain { name, port } => {
            ensure!(is_valid_hostname(name), "invalid authority hostname");
            Ok(format!("{name}:{port}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_domains() {
        assert_eq!(
            parse("127.0.0.1:443").unwrap(),
            Endpoint::Ip {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 443,
            }
        );
        assert_eq!(
            parse("[::1]:8443").unwrap(),
            Endpoint::Ip {
                address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: 8443,
            }
        );
        assert_eq!(
            parse("api.example.com:443").unwrap(),
            Endpoint::Domain {
                name: "api.example.com".into(),
                port: 443,
            }
        );
        assert_eq!(
            parse("_service.example.com.:53").unwrap(),
            Endpoint::Domain {
                name: "_service.example.com.".into(),
                port: 53,
            }
        );
    }

    #[test]
    fn rejects_invalid_authorities() {
        let invalid = [
            "",
            "example.com",
            "example.com:0",
            "127.0.0.1:0",
            "[::1]:0",
            "example.com:+443",
            "example.com:-1",
            "example.com:70000",
            "user@example.com:443",
            "user:pass@example.com:443",
            "example.com:443 ",
            " example.com:443",
            "example.com\r\nHost:evil:443",
            "example.com\0:443",
            "::1:443",
            "[::1:443",
            "[::1]443",
            "[127.0.0.1]:443",
            "[example.com]:443",
            "[::1%eth0]:443",
            "ex[ample.com:443",
            ".example.com:443",
            "example..com:443",
            "-example.com:443",
            "example-.com:443",
            ".:443",
            "example.com/path:443",
        ];
        for raw in invalid {
            assert!(parse(raw).is_err(), "expected rejection for {raw:?}");
        }
        let long_label = format!("{}.com:443", "a".repeat(64));
        assert!(parse(&long_label).is_err());
        let long_host = format!("{}:443", vec!["a".repeat(60); 5].join("."));
        assert!(parse(&long_host).is_err());
    }

    #[test]
    fn formats_valid_endpoints_and_rejects_invalid_ones() {
        assert_eq!(
            format(&Endpoint::Ip {
                address: IpAddr::V6(Ipv6Addr::LOCALHOST),
                port: 443,
            })
            .unwrap(),
            "[::1]:443"
        );
        assert_eq!(
            format(&Endpoint::Domain {
                name: "example.com".into(),
                port: 443,
            })
            .unwrap(),
            "example.com:443"
        );
        assert!(
            format(&Endpoint::Domain {
                name: "example.com".into(),
                port: 0,
            })
            .is_err()
        );
        assert!(
            format(&Endpoint::Domain {
                name: "bad\r\nHost: evil".into(),
                port: 443,
            })
            .is_err()
        );
        assert!(
            format(&Endpoint::Domain {
                name: "::1".into(),
                port: 443,
            })
            .is_err()
        );
    }
}
