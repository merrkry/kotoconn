//! RFC 1928 section 5 SOCKS5 address codec.
use crate::Endpoint;
use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const IPV4: u8 = 1;
pub const DOMAIN: u8 = 3;
pub const IPV6: u8 = 4;

pub fn encoded_len(target: &Endpoint) -> Result<usize> {
    match target {
        Endpoint::Ip {
            address: IpAddr::V4(_),
            ..
        } => Ok(1 + 4 + 2),
        Endpoint::Ip {
            address: IpAddr::V6(_),
            ..
        } => Ok(1 + 16 + 2),
        Endpoint::Domain { name, .. } => {
            ensure!(
                !name.is_empty() && name.len() <= usize::from(u8::MAX),
                "invalid SOCKS5 domain length"
            );
            Ok(1 + 1 + name.len() + 2)
        }
    }
}

pub fn encode(target: &Endpoint, out: &mut Vec<u8>) -> Result<()> {
    match target {
        Endpoint::Ip {
            address: IpAddr::V4(ip),
            port,
        } => {
            out.push(IPV4);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Endpoint::Ip {
            address: IpAddr::V6(ip),
            port,
        } => {
            out.push(IPV6);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&port.to_be_bytes());
        }
        Endpoint::Domain { name, port } => {
            ensure!(
                !name.is_empty() && name.len() <= usize::from(u8::MAX),
                "invalid SOCKS5 domain length"
            );
            out.push(DOMAIN);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

pub fn encode_vec(target: &Endpoint) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded_len(target)?);
    encode(target, &mut out)?;
    Ok(out)
}

pub fn decode(wire: &[u8]) -> Result<(Endpoint, usize)> {
    let Some(&family) = wire.first() else {
        bail!("short SOCKS5 address header");
    };
    match family {
        IPV4 => {
            ensure!(wire.len() >= 7, "short SOCKS5 IPv4 address");
            let ip = Ipv4Addr::new(wire[1], wire[2], wire[3], wire[4]);
            let port = u16::from_be_bytes([wire[5], wire[6]]);
            Ok((
                Endpoint::Ip {
                    address: IpAddr::V4(ip),
                    port,
                },
                7,
            ))
        }
        IPV6 => {
            ensure!(wire.len() >= 19, "short SOCKS5 IPv6 address");
            // SAFETY: wire.len() >= 19 was verified above, so wire[1..17] is 16 bytes.
            let octets: [u8; 16] = wire[1..17].try_into().expect("16-byte IPv6 address");
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([wire[17], wire[18]]);
            Ok((
                Endpoint::Ip {
                    address: IpAddr::V6(ip),
                    port,
                },
                19,
            ))
        }
        DOMAIN => {
            ensure!(wire.len() >= 2, "short SOCKS5 domain address");
            let len = usize::from(wire[1]);
            let end = 2 + len + 2;
            ensure!(len > 0 && wire.len() >= end, "short SOCKS5 domain address");
            let name = std::str::from_utf8(&wire[2..2 + len])?.to_owned();
            let port = u16::from_be_bytes([wire[2 + len], wire[3 + len]]);
            Ok((Endpoint::Domain { name, port }, end))
        }
        _ => bail!("invalid SOCKS5 address type {family}"),
    }
}

pub async fn read(io: &mut (impl AsyncRead + Unpin)) -> Result<Endpoint> {
    let family = io.read_u8().await?;
    read_with_family(io, family).await
}

pub async fn read_with_family(io: &mut (impl AsyncRead + Unpin), family: u8) -> Result<Endpoint> {
    match family {
        IPV4 => {
            let mut raw = [0u8; 6];
            io.read_exact(&mut raw).await?;
            Ok(Endpoint::Ip {
                address: IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
                port: u16::from_be_bytes([raw[4], raw[5]]),
            })
        }
        IPV6 => {
            let mut raw = [0u8; 18];
            io.read_exact(&mut raw).await?;
            // SAFETY: raw has fixed length 18, so raw[..16] is always 16 bytes.
            let octets: [u8; 16] = raw[..16].try_into().expect("16-byte IPv6 address");
            Ok(Endpoint::Ip {
                address: IpAddr::V6(Ipv6Addr::from(octets)),
                port: u16::from_be_bytes([raw[16], raw[17]]),
            })
        }
        DOMAIN => {
            let len = usize::from(io.read_u8().await?);
            ensure!(len > 0, "empty destination domain");
            let mut raw = vec![0u8; len + 2];
            io.read_exact(&mut raw).await?;
            let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
            raw.truncate(len);
            let name = String::from_utf8(raw)?;
            Ok(Endpoint::Domain { name, port })
        }
        _ => bail!("invalid SOCKS5 address type {family}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_slice_and_async_reader_for_all_address_types() {
        for target in [
            Endpoint::Ip {
                address: "198.51.100.7".parse().unwrap(),
                port: 53,
            },
            Endpoint::Ip {
                address: "2001:db8::1".parse().unwrap(),
                port: 443,
            },
            Endpoint::Domain {
                name: "example.com".into(),
                port: 8443,
            },
        ] {
            let wire = encode_vec(&target).unwrap();
            assert_eq!(wire.len(), encoded_len(&target).unwrap());
            let (decoded, consumed) = decode(&wire).unwrap();
            assert_eq!(decoded, target);
            assert_eq!(consumed, wire.len());

            let mut cursor = std::io::Cursor::new(&wire);
            assert_eq!(read(&mut cursor).await.unwrap(), target);
        }
    }

    #[tokio::test]
    async fn rejects_invalid_domains_truncated_inputs_and_unknown_families() {
        assert!(
            encode_vec(&Endpoint::Domain {
                name: String::new(),
                port: 80,
            })
            .is_err()
        );
        assert!(
            encode_vec(&Endpoint::Domain {
                name: "a".repeat(256),
                port: 80,
            })
            .is_err()
        );
        assert!(decode(&[]).is_err());
        assert!(decode(&[IPV4, 1, 2, 3]).is_err());
        assert!(decode(&[IPV6, 0, 0, 0, 0, 0]).is_err());
        assert!(decode(&[DOMAIN, 0, 0, 80]).is_err());
        assert!(decode(&[DOMAIN, 3, b'a', b'b', 0, 80]).is_err());
        assert!(decode(&[DOMAIN, 2, 0xff, 0xfe, 0, 80]).is_err());
        assert!(decode(&[2, 0, 0]).is_err());

        let mut bad_domain = std::io::Cursor::new([DOMAIN, 0, 0, 80]);
        assert!(read(&mut bad_domain).await.is_err());
        let mut bad_family = std::io::Cursor::new([9, 0, 0]);
        assert!(read(&mut bad_family).await.is_err());
    }
}
