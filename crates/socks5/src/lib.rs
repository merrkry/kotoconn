//! SOCKS5 CONNECT and UDP ASSOCIATE (RFC 1928, no-auth). Association framing stays in this crate.
mod client;
mod server;

use anyhow::{Result, bail, ensure};
use bytes::Bytes;
pub use client::Client;
use kotoconn_protocol::{Endpoint, Packet, pool, socks5_addr};
pub use server::Server;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_NO_ACCEPTABLE: u8 = 0xff;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const REP_SUCCEEDED: u8 = 0x00;
const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

async fn client_request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    command: u8,
    target: &Endpoint,
) -> Result<Endpoint> {
    stream.write_all(&[VERSION, 1, AUTH_NONE]).await?;
    stream.flush().await?;

    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    ensure!(method[0] == VERSION, "invalid SOCKS5 version {}", method[0]);
    ensure!(
        method[1] == AUTH_NONE,
        "SOCKS5 server rejected no-auth method ({})",
        method[1]
    );

    let mut request = Vec::with_capacity(3 + socks5_addr::encoded_len(target)?);
    request.extend_from_slice(&[VERSION, command, 0x00]);
    socks5_addr::encode(target, &mut request)?;
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut reply = [0u8; 3];
    stream.read_exact(&mut reply).await?;
    ensure!(
        reply[0] == VERSION,
        "invalid SOCKS5 reply version {}",
        reply[0]
    );
    ensure!(
        reply[1] == REP_SUCCEEDED,
        "SOCKS5 request rejected with code {}",
        reply[1]
    );
    ensure!(
        reply[2] == 0x00,
        "invalid SOCKS5 reserved byte {}",
        reply[2]
    );
    socks5_addr::read(stream).await
}

async fn write_reply(
    stream: &mut (impl AsyncWrite + Unpin),
    reply: u8,
    bind: &Endpoint,
) -> Result<()> {
    let mut wire = Vec::with_capacity(3 + socks5_addr::encoded_len(bind)?);
    wire.extend_from_slice(&[VERSION, reply, 0x00]);
    socks5_addr::encode(bind, &mut wire)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(())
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

fn encode_pooled(packet: &Packet, pool: &pool::Pool) -> Result<Bytes> {
    let addr_len = socks5_addr::encoded_len(&packet.target)?;
    let header_len = 3 + addr_len;
    let total = header_len + packet.payload.len();
    ensure!(total <= 65507, "SOCKS datagram too large");
    let mut header = Vec::with_capacity(header_len);
    header.extend_from_slice(&[0, 0, 0]);
    socks5_addr::encode(&packet.target, &mut header)?;
    Ok(pool.fill(total, |out| {
        out[..header_len].copy_from_slice(&header);
        out[header_len..].copy_from_slice(&packet.payload);
    }))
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
        let pool = pool::Pool::default();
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
            let packet = Packet {
                target: target.clone(),
                payload: b"hello".as_slice().into(),
            };
            encode_into(&packet, &mut wire).unwrap();
            let pooled = encode_pooled(&packet, &pool).unwrap();
            assert_eq!(&pooled[..], &wire[..]);
            let (decoded, offset) = decode_header(&wire).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(&wire[offset..], b"hello");
        }
        assert!(decode_header(&[0, 0, 1, 1, 127, 0, 0, 1, 0, 53]).is_err());
        assert!(decode_header(&[0, 1, 0, 1, 127, 0, 0, 1, 0, 53]).is_err());
    }
}
