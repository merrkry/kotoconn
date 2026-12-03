use crate::wire;
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use kotoconn_protocol::{BoxStream, Datagram, Endpoint, Packet, Scope, packet_pair, pool::Pool};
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
    request.extend(wire::address(destination)?);
    Ok(request)
}

pub(crate) async fn read_request(stream: &mut BoxStream) -> Result<Option<Endpoint>> {
    let mode = stream.read_u8().await?;
    ensure!(mode <= 1, "invalid UoT mode");
    let destination = wire::read_target(stream).await?;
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
                let packet = read_packet(&mut reader, destination.as_ref(), &pool).await?;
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
                    encode_packet(&packet, destination.is_some(), &mut buffer)?;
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
) -> Result<Packet> {
    let target = if let Some(destination) = connected {
        destination.clone()
    } else {
        // UoT datagrams use 0/1/2 for IPv4/IPv6/domain. Reuse the SOCKS codec
        // for the rest of the address; the initial request uses ordinary SOCKS.
        let family = match reader.read_u8().await? {
            0 => 1,
            1 => 4,
            2 => 3,
            _ => bail!("invalid UoT address family"),
        };
        wire::read_target_family(reader, family).await?
    };
    let length = usize::from(reader.read_u16().await?);
    let payload = if length == 0 {
        Bytes::new()
    } else {
        let mut lease = pool.acquire(length);
        reader.read_exact(&mut lease.as_mut()[..length]).await?;
        lease.freeze(length)
    };
    Ok(Packet { target, payload })
}

fn encode_packet(packet: &Packet, connected: bool, buffer: &mut Vec<u8>) -> Result<()> {
    let length = u16::try_from(packet.payload.len())?;
    if !connected {
        let start = buffer.len();
        kotoconn_protocol::socks5_addr::encode(&packet.target, buffer)?;
        // SAFETY: socks5_addr::encode always writes the address family byte first.
        debug_assert!(buffer.len() > start);
        buffer[start] = match buffer[start] {
            kotoconn_protocol::socks5_addr::IPV4 => 0,
            kotoconn_protocol::socks5_addr::IPV6 => 1,
            kotoconn_protocol::socks5_addr::DOMAIN => 2,
            _ => bail!("invalid SOCKS address family"),
        };
    }
    buffer.extend_from_slice(&length.to_be_bytes());
    buffer.extend_from_slice(&packet.payload);
    Ok(())
}
