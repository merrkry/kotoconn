use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use kotoconn_protocol::{
    BoxStream, Datagram, Endpoint, Packet, Scope, packet_pair, pool::Pool, socks5_addr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};

const SENTINEL: &str = "sp.v2.udp-over-tcp.arpa";
const TX_FLUSH_THRESHOLD: usize = 16 * 1024;

pub(crate) fn sentinel() -> Endpoint {
    Endpoint::Domain {
        name: SENTINEL.into(),
        port: 0,
    }
}

pub(crate) fn is_sentinel(target: &Endpoint) -> bool {
    matches!(target, Endpoint::Domain { name, .. } if name == SENTINEL)
}

pub(crate) fn request(destination: &Endpoint) -> Result<Vec<u8>> {
    let mut request = vec![1];
    socks5_addr::encode(destination, &mut request)?;
    Ok(request)
}

pub(crate) async fn read_request(stream: &mut BoxStream) -> Result<Option<Endpoint>> {
    let mode = stream.read_u8().await?;
    ensure!(mode <= 1, "invalid UoT mode");
    let destination = socks5_addr::read(stream).await?;
    Ok((mode == 1).then_some(destination))
}

pub(crate) fn start(
    stream: BoxStream,
    destination: Option<Endpoint>,
    scope: Scope,
) -> Result<Datagram> {
    let (mut user, driver) = packet_pair(scope.clone());
    user.single_target = destination.clone();
    scope.spawn(async move {
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        let mut driver = driver;
        let read = async {
            let pool = Pool::shared();
            loop {
                let Some(packet) = read_packet(&mut reader, destination.as_ref(), &pool).await?
                else {
                    return Ok(());
                };
                // An association has no per-packet acknowledgement; preserve the
                // runtime's drop-on-overflow policy without blocking other flows.
                let _ = driver.tx.try_send(packet);
            }
        };
        let write = async {
            let mut buffer = Vec::new();
            let mut batch = Vec::with_capacity(32);
            loop {
                let count = driver.rx.recv_many(&mut batch, 32).await;
                if count == 0 {
                    return Ok(());
                }
                for packet in batch.drain(..) {
                    if destination
                        .as_ref()
                        .is_some_and(|target| *target != packet.target)
                    {
                        tracing::warn!("UoT packet target differs from connected destination");
                        continue;
                    }
                    let before = buffer.len();
                    if let Err(error) = encode_packet(&packet, destination.is_some(), &mut buffer) {
                        buffer.truncate(before);
                        tracing::warn!(%error, "dropping unrepresentable UoT datagram");
                        continue;
                    }
                    if buffer.len() >= TX_FLUSH_THRESHOLD {
                        writer.write_all(&buffer).await?;
                        buffer.clear();
                    }
                }
                if !buffer.is_empty() {
                    writer.write_all(&buffer).await?;
                    buffer.clear();
                }
            }
        };
        tokio::select! {
            result = read => result,
            result = write => result,
        }
    })?;
    Ok(user)
}

async fn read_packet(
    reader: &mut (impl AsyncRead + Unpin),
    connected: Option<&Endpoint>,
    pool: &Pool,
) -> Result<Option<Packet>> {
    let mut first = [0u8; 1];
    let n = reader.read(&mut first).await?;
    if n == 0 {
        return Ok(None);
    }
    let (target, length) = if let Some(destination) = connected {
        let low = reader.read_u8().await?;
        let length = usize::from(u16::from_be_bytes([first[0], low]));
        (destination.clone(), length)
    } else {
        // UoT datagrams use 0/1/2 for IPv4/IPv6/domain. Reuse the SOCKS codec
        // for the rest of the address; the initial request uses ordinary SOCKS.
        let family = match first[0] {
            0 => socks5_addr::IPV4,
            1 => socks5_addr::IPV6,
            2 => socks5_addr::DOMAIN,
            _ => bail!("invalid UoT address family"),
        };
        let target = socks5_addr::read_with_family(reader, family).await?;
        let length = usize::from(reader.read_u16().await?);
        (target, length)
    };
    let payload = if length == 0 {
        Bytes::new()
    } else {
        let mut lease = pool.acquire(length);
        reader.read_exact(&mut lease.as_mut()[..length]).await?;
        lease.freeze(length)
    };
    Ok(Some(Packet { target, payload }))
}

fn encode_packet(packet: &Packet, connected: bool, buffer: &mut Vec<u8>) -> Result<()> {
    let length = u16::try_from(packet.payload.len())?;
    if !connected {
        let start = buffer.len();
        socks5_addr::encode(&packet.target, buffer)?;
        // SAFETY: socks5_addr::encode always writes the address family byte first.
        debug_assert!(buffer.len() > start);
        buffer[start] = match buffer[start] {
            socks5_addr::IPV4 => 0,
            socks5_addr::IPV6 => 1,
            socks5_addr::DOMAIN => 2,
            _ => bail!("invalid SOCKS address family"),
        };
    }
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(&packet.payload);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_packet_returns_none_on_clean_eof_at_boundary() {
        let pool = Pool::default();
        let target = Endpoint::Ip {
            address: "127.0.0.1".parse().unwrap(),
            port: 53,
        };
        let mut wire = Vec::new();
        encode_packet(
            &Packet {
                target: target.clone(),
                payload: Bytes::from_static(b"hi"),
            },
            true,
            &mut wire,
        )
        .unwrap();
        let mut cursor = std::io::Cursor::new(wire);
        let first = read_packet(&mut cursor, Some(&target), &pool)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first.payload[..], b"hi");
        assert!(
            read_packet(&mut cursor, Some(&target), &pool)
                .await
                .unwrap()
                .is_none()
        );
    }
}
