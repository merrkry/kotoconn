//! SOCKS5 CONNECT and UDP ASSOCIATE. Association framing stays in this crate.
mod client;
mod server;

use anyhow::{Result, bail, ensure};
pub use client::Client;
use fast_socks5::util::target_addr::TargetAddr;
use kotoconn_protocol::{Endpoint, Packet, target};
pub use server::Server;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn address(value: Endpoint) -> TargetAddr {
    match value {
        Endpoint::Ip { address, port } => TargetAddr::Ip(SocketAddr::new(address, port)),
        Endpoint::Domain { name, port } => TargetAddr::Domain(name, port),
    }
}

fn from_address(value: TargetAddr) -> Endpoint {
    match value {
        TargetAddr::Ip(value) => target(value),
        TargetAddr::Domain(name, port) => Endpoint::Domain { name, port },
    }
}

fn encode(packet: Packet) -> Result<Vec<u8>> {
    let header_len = match &packet.target {
        Endpoint::Ip {
            address: IpAddr::V4(_),
            ..
        } => 4 + 4 + 2,
        Endpoint::Ip {
            address: IpAddr::V6(_),
            ..
        } => 4 + 16 + 2,
        Endpoint::Domain { name, .. } => {
            ensure!(
                !name.is_empty() && name.len() <= usize::from(u8::MAX),
                "invalid SOCKS domain length"
            );
            4 + 1 + name.len() + 2
        }
    };
    let total = header_len + packet.payload.len();
    ensure!(total <= 65507, "SOCKS datagram too large");
    let mut wire = Vec::with_capacity(total);
    wire.extend_from_slice(&[0, 0, 0]);
    match packet.target {
        Endpoint::Ip {
            address: IpAddr::V4(ip),
            port,
        } => {
            wire.push(1);
            wire.extend_from_slice(&ip.octets());
            wire.extend_from_slice(&port.to_be_bytes());
        }
        Endpoint::Ip {
            address: IpAddr::V6(ip),
            port,
        } => {
            wire.push(4);
            wire.extend_from_slice(&ip.octets());
            wire.extend_from_slice(&port.to_be_bytes());
        }
        Endpoint::Domain { name, port } => {
            wire.push(3);
            wire.push(name.len() as u8);
            wire.extend_from_slice(name.as_bytes());
            wire.extend_from_slice(&port.to_be_bytes());
        }
    }
    wire.extend_from_slice(&packet.payload);
    Ok(wire)
}

fn decode_header(wire: &[u8]) -> Result<(Endpoint, usize)> {
    ensure!(
        wire.len() >= 4 && wire[..2] == [0, 0],
        "invalid SOCKS UDP reserved field"
    );
    // RFC 1928 allows implementations without fragmentation to discard FRAG != 0.
    ensure!(wire[2] == 0, "SOCKS UDP fragmentation is not supported");
    match wire[3] {
        1 => {
            ensure!(wire.len() >= 10, "short SOCKS IPv4 UDP header");
            let ip = Ipv4Addr::new(wire[4], wire[5], wire[6], wire[7]);
            let port = u16::from_be_bytes([wire[8], wire[9]]);
            Ok((
                Endpoint::Ip {
                    address: IpAddr::V4(ip),
                    port,
                },
                10,
            ))
        }
        4 => {
            ensure!(wire.len() >= 22, "short SOCKS IPv6 UDP header");
            // SAFETY: wire.len() >= 22 was checked above.
            let octets: [u8; 16] = wire[4..20].try_into().expect("16-byte IPv6 address");
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([wire[20], wire[21]]);
            Ok((
                Endpoint::Ip {
                    address: IpAddr::V6(ip),
                    port,
                },
                22,
            ))
        }
        3 => {
            ensure!(wire.len() >= 5, "short SOCKS domain UDP header");
            let len = usize::from(wire[4]);
            let end = 5 + len + 2;
            ensure!(
                len > 0 && wire.len() >= end,
                "short SOCKS domain UDP header"
            );
            let name = std::str::from_utf8(&wire[5..5 + len])?.to_owned();
            let port = u16::from_be_bytes([wire[5 + len], wire[6 + len]]);
            Ok((Endpoint::Domain { name, port }, end))
        }
        _ => bail!("invalid SOCKS UDP address type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_encode_decode_round_trips_all_address_types() {
        for target in [
            Endpoint::Ip {
                address: "127.0.0.1".parse().unwrap(),
                port: 53,
            },
            Endpoint::Ip {
                address: "::1".parse().unwrap(),
                port: 443,
            },
            Endpoint::Domain {
                name: "example.com".into(),
                port: 8080,
            },
        ] {
            let wire = encode(Packet {
                target: target.clone(),
                payload: b"hello".as_slice().into(),
            })
            .unwrap();
            let (decoded, offset) = decode_header(&wire).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(&wire[offset..], b"hello");
        }
        assert!(decode_header(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_err());
        assert!(decode_header(&[0, 1, 0, 1, 127, 0, 0, 1, 0, 53]).is_err());
    }
}
