//! SOCKS5 CONNECT and UDP ASSOCIATE. Association framing stays in this crate.
mod client;
mod server;

use anyhow::{Result, ensure};
pub use client::Client;
use fast_socks5::util::target_addr::TargetAddr;
use kotoconn_protocol::{Endpoint, Packet, socks5_addr, target};
pub use server::Server;
use std::net::SocketAddr;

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

fn encode_into(packet: &Packet, scratch: &mut Vec<u8>) -> Result<()> {
    let header_len = 3 + socks5_addr::encoded_len(&packet.target)?;
    let total = header_len + packet.payload.len();
    ensure!(total <= 65507, "SOCKS datagram too large");
    scratch.clear();
    scratch.reserve(total);
    scratch.extend_from_slice(&[0, 0, 0]);
    socks5_addr::encode(&packet.target, scratch)?;
    scratch.extend_from_slice(&packet.payload);
    Ok(())
}

fn decode_header(wire: &[u8]) -> Result<(Endpoint, usize)> {
    ensure!(
        wire.len() >= 4 && wire[..2] == [0, 0],
        "invalid SOCKS UDP reserved field"
    );
    // RFC 1928 allows implementations without fragmentation to discard FRAG != 0.
    ensure!(wire[2] == 0, "SOCKS UDP fragmentation is not supported");
    let (endpoint, addr_len) = socks5_addr::decode(&wire[3..])?;
    Ok((endpoint, 3 + addr_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_encode_decode_round_trips_all_address_types() {
        let mut wire = Vec::new();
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
            encode_into(
                &Packet {
                    target: target.clone(),
                    payload: b"hello".as_slice().into(),
                },
                &mut wire,
            )
            .unwrap();
            let (decoded, offset) = decode_header(&wire).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(&wire[offset..], b"hello");
        }
        assert!(decode_header(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_err());
        assert!(decode_header(&[0, 1, 0, 1, 127, 0, 0, 1, 0, 53]).is_err());
    }
}
