use anyhow::{Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use kotoconn_protocol::{Endpoint, Packet, authority, pool::Pool};
use rand::{RngExt, distr::Alphanumeric};
use std::{collections::HashMap, net::SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const TCP_REQUEST: u64 = 0x401;
pub const MAX_ADDRESS: usize = 2048;
const MAX_VARINT: u64 = (1 << 62) - 1;
const MAX_PADDING: usize = 4096;
const MAX_PAYLOAD: usize = 65507;
const MAX_PENDING: usize = 64;
const MAX_BUFFERED: usize = 256 * 1024;

pub fn padding() -> String {
    let mut rng = rand::rng();
    let length = rng.random_range(64..=512);
    (&mut rng)
        .sample_iter(Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

pub fn address(target: &Endpoint) -> Result<String> {
    let value = authority::format(target)?;
    ensure!(value.len() <= MAX_ADDRESS, "Hysteria address too long");
    Ok(value)
}

pub fn parse_address(value: &str) -> Result<Endpoint> {
    ensure!(value.len() <= MAX_ADDRESS, "Hysteria address too long");
    authority::parse(value)
}

/// Encode a QUIC variable-length integer (RFC 9000 section 16).
pub fn encode_varint(value: u64, out: &mut [u8; 8]) -> Result<usize> {
    if value < (1 << 6) {
        out[0] = value as u8;
        Ok(1)
    } else if value < (1 << 14) {
        out[..2].copy_from_slice(&(value as u16 | 0x4000).to_be_bytes());
        Ok(2)
    } else if value < (1 << 30) {
        out[..4].copy_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
        Ok(4)
    } else if value <= MAX_VARINT {
        out.copy_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
        Ok(8)
    } else {
        bail!("QUIC varint overflow");
    }
}

/// Decode a QUIC variable-length integer (RFC 9000 section 16), accepting non-minimal encodings.
pub fn decode_varint(input: &mut impl Buf) -> Result<u64> {
    ensure!(input.has_remaining(), "short QUIC varint");
    let first = input.chunk()[0];
    let length = 1usize << (first >> 6);
    ensure!(input.remaining() >= length, "truncated QUIC varint");
    let mut raw = [0u8; 8];
    input.copy_to_slice(&mut raw[8 - length..]);
    raw[8 - length] &= 0x3f;
    Ok(u64::from_be_bytes(raw))
}

pub fn put_varint(out: &mut Vec<u8>, value: u64) -> Result<()> {
    let mut buf = [0u8; 8];
    let len = encode_varint(value, &mut buf)?;
    out.extend_from_slice(&buf[..len]);
    Ok(())
}

pub async fn read_varint(input: &mut (impl AsyncRead + Unpin)) -> Result<u64> {
    let mut buffer = [0; 8];
    input.read_exact(&mut buffer[..1]).await?;
    let length = 1 << (buffer[0] >> 6);
    input.read_exact(&mut buffer[1..length]).await?;
    decode_varint(&mut &buffer[..length])
}

async fn read_field(input: &mut (impl AsyncRead + Unpin), max: usize) -> Result<Vec<u8>> {
    let length = read_varint(input).await?;
    ensure!(length <= max as u64, "oversized Hysteria field");
    let mut bytes = vec![0; length as usize];
    input.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn discard_field(input: &mut (impl AsyncRead + Unpin), max: usize) -> Result<()> {
    let mut remaining = read_varint(input).await?;
    ensure!(remaining <= max as u64, "oversized Hysteria field");
    let mut discard = [0u8; 512];
    while remaining > 0 {
        let chunk = (remaining as usize).min(discard.len());
        input.read_exact(&mut discard[..chunk]).await?;
        remaining -= chunk as u64;
    }
    Ok(())
}

fn put_field(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    put_varint(out, value.len() as u64)?;
    out.extend_from_slice(value);
    Ok(())
}

pub async fn request(output: &mut (impl AsyncWrite + Unpin), target: &Endpoint) -> Result<()> {
    let mut bytes = Vec::new();
    put_varint(&mut bytes, TCP_REQUEST)?;
    put_field(&mut bytes, address(target)?.as_bytes())?;
    put_field(&mut bytes, padding().as_bytes())?;
    output.write_all(&bytes).await?;
    Ok(())
}

/// The stream classifier has already consumed the TCPRequest ID.
pub async fn read_request(input: &mut (impl AsyncRead + Unpin)) -> Result<Endpoint> {
    let bytes = read_field(input, MAX_ADDRESS).await?;
    let target = parse_address(std::str::from_utf8(&bytes)?)?;
    discard_field(input, MAX_PADDING).await?;
    Ok(target)
}

pub async fn response(output: &mut (impl AsyncWrite + Unpin)) -> Result<()> {
    let mut bytes = vec![0];
    put_field(&mut bytes, b"")?;
    put_field(&mut bytes, padding().as_bytes())?;
    output.write_all(&bytes).await?;
    Ok(())
}

pub async fn read_response(input: &mut (impl AsyncRead + Unpin)) -> Result<()> {
    let status = input.read_u8().await?;
    let message = read_field(input, MAX_ADDRESS).await?;
    discard_field(input, MAX_PADDING).await?;
    ensure!(
        status == 0,
        "Hysteria TCP rejected: {}",
        String::from_utf8_lossy(&message)
    );
    Ok(())
}

#[derive(Debug)]
pub struct Fragment {
    pub session: u32,
    packet: u16,
    index: u8,
    count: u8,
    target: Endpoint,
    payload: Bytes,
}

impl Fragment {
    pub fn decode(mut bytes: Bytes) -> Result<Self> {
        ensure!(bytes.remaining() >= 9, "short Hysteria datagram");
        let session = bytes.get_u32();
        let packet = bytes.get_u16();
        let index = bytes.get_u8();
        let count = bytes.get_u8();
        ensure!(
            count > 0 && (count == 1 || index < count),
            "invalid Hysteria fragment index"
        );
        let length = decode_varint(&mut bytes)?;
        ensure!(
            length <= MAX_ADDRESS as u64 && length <= bytes.remaining() as u64,
            "invalid Hysteria address length"
        );
        let target = parse_address(std::str::from_utf8(&bytes.split_to(length as usize))?)?;
        ensure!(bytes.len() <= MAX_PAYLOAD, "oversized Hysteria datagram");
        Ok(Self {
            session,
            packet,
            index,
            count,
            target,
            payload: bytes,
        })
    }
}

pub fn for_each_fragment(
    session: u32,
    packet: u16,
    value: &Packet,
    mtu: usize,
    pool: &Pool,
    mut emit: impl FnMut(Bytes),
) -> Result<()> {
    use std::io::Write as _;

    ensure!(value.payload.len() <= MAX_PAYLOAD, "oversized UDP payload");
    let mut addr_stack = [0u8; 64];
    let addr_owned;
    let addr_bytes: &[u8] = match &value.target {
        Endpoint::Ip { address, port } => {
            ensure!(*port != 0, "authority requires a nonzero port");
            let mut cursor = std::io::Cursor::new(&mut addr_stack[..]);
            write!(cursor, "{}", SocketAddr::new(*address, *port))?;
            let len = cursor.position() as usize;
            &addr_stack[..len]
        }
        Endpoint::Domain { .. } => {
            addr_owned = authority::format(&value.target)?;
            addr_owned.as_bytes()
        }
    };
    ensure!(addr_bytes.len() <= MAX_ADDRESS, "Hysteria address too long");

    let mut varint_buf = [0u8; 8];
    let varint_len = encode_varint(addr_bytes.len() as u64, &mut varint_buf)?;
    let header_len = 8 + varint_len + addr_bytes.len();
    ensure!(
        mtu > header_len,
        "QUIC datagram cannot fit Hysteria address"
    );
    let capacity = mtu - header_len;
    let count = value.payload.len().div_ceil(capacity).max(1);
    ensure!(count <= u8::MAX as usize, "too many Hysteria fragments");

    let write_header = |buf: &mut [u8], index: u8| {
        buf[0..4].copy_from_slice(&session.to_be_bytes());
        buf[4..6].copy_from_slice(&packet.to_be_bytes());
        buf[6] = index;
        buf[7] = count as u8;
        buf[8..8 + varint_len].copy_from_slice(&varint_buf[..varint_len]);
        buf[8 + varint_len..header_len].copy_from_slice(addr_bytes);
    };

    if count == 1 {
        let total = header_len + value.payload.len();
        debug_assert!(total <= mtu);
        let bytes = pool.fill(total, |buf| {
            write_header(buf, 0);
            buf[header_len..].copy_from_slice(&value.payload);
        });
        emit(bytes);
        return Ok(());
    }

    for index in 0..count {
        let start = index * capacity;
        let end = (start + capacity).min(value.payload.len());
        let total = header_len + (end - start);
        debug_assert!(total <= mtu);
        let bytes = pool.fill(total, |buf| {
            write_header(buf, index as u8);
            buf[header_len..].copy_from_slice(&value.payload[start..end]);
        });
        emit(bytes);
    }
    Ok(())
}

struct Pending {
    target: Endpoint,
    fragments: Vec<Option<Bytes>>,
    bytes: usize,
    received: usize,
    created: tokio::time::Instant,
}

/// Bounded per connection. Incomplete packets are evicted under pressure, with no
/// retransmission or scheduling-dependent expiry needed for correctness.
#[derive(Default)]
pub struct Reassembly {
    pending: HashMap<(u32, u16), Pending>,
    order: std::collections::VecDeque<(u32, u16)>,
    bytes: usize,
}

impl Reassembly {
    fn remove(&mut self, key: &(u32, u16)) -> Option<Pending> {
        let pending = self.pending.remove(key)?;
        debug_assert!(self.bytes >= pending.bytes);
        self.bytes -= pending.bytes;
        self.order.retain(|item| item != key);
        Some(pending)
    }

    pub fn receive(&mut self, part: Fragment) -> Result<Option<(u32, Packet)>> {
        // Fragment retention is an external-network deadline. Packet IDs can wrap,
        // so an old incomplete packet must not survive indefinitely across reuse.
        let now = tokio::time::Instant::now();
        while let Some(key) = self.order.front().copied() {
            if self.pending.get(&key).is_some_and(|value| {
                now.duration_since(value.created) < std::time::Duration::from_secs(10)
            }) {
                break;
            }
            self.remove(&key);
        }
        if part.count == 1 {
            return Ok(Some((
                part.session,
                Packet {
                    target: part.target,
                    payload: part.payload,
                },
            )));
        }
        let key = (part.session, part.packet);
        if let Some(previous) = self.pending.get(&key) {
            if previous.target != part.target || previous.fragments.len() != part.count as usize {
                self.remove(&key);
                bail!("inconsistent Hysteria fragments");
            }
            // Ignore duplicate fragments before running eviction so duplicates
            // cannot evict other pending datagrams.
            if previous
                .fragments
                .get(part.index as usize)
                .is_some_and(Option::is_some)
            {
                return Ok(None);
            }
            if previous.bytes + part.payload.len() > MAX_PAYLOAD {
                self.remove(&key);
                bail!("oversized reassembled Hysteria datagram");
            }
        }

        while self.bytes + part.payload.len() > MAX_BUFFERED
            || (!self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING)
        {
            // Never evict the entry we are actively adding a fragment to.
            let Some(oldest) = self
                .order
                .iter()
                .copied()
                .find(|candidate| *candidate != key)
            else {
                break;
            };
            self.remove(&oldest);
        }

        let pending = self.pending.entry(key).or_insert_with(|| {
            self.order.push_back(key);
            Pending {
                target: part.target,
                fragments: vec![None; part.count as usize],
                bytes: 0,
                received: 0,
                created: now,
            }
        });
        #[expect(
            clippy::expect_used,
            reason = "decode checked index < count and existing entry count was verified above"
        )]
        let slot = pending
            .fragments
            .get_mut(part.index as usize)
            .expect("validated fragment index");
        if slot.is_some() {
            return Ok(None);
        }
        pending.bytes += part.payload.len();
        pending.received += 1;
        self.bytes += part.payload.len();
        *slot = Some(part.payload);
        if pending.bytes > MAX_PAYLOAD {
            self.remove(&key);
            bail!("oversized reassembled Hysteria datagram");
        }
        if pending.received != pending.fragments.len() {
            return Ok(None);
        }

        #[expect(
            clippy::expect_used,
            reason = "this task inserted or found key above and has exclusive access"
        )]
        let complete = self.remove(&key).expect("complete packet");
        let mut payload = BytesMut::with_capacity(complete.bytes);
        for fragment in complete.fragments {
            #[expect(
                clippy::expect_used,
                reason = "received counts only previously empty slots so all slots are Some"
            )]
            payload.extend_from_slice(&fragment.expect("complete fragment"));
        }
        Ok(Some((
            key.0,
            Packet {
                target: complete.target,
                payload: payload.freeze(),
            },
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragments(session: u32, packet: u16, value: &Packet, mtu: usize) -> Result<Vec<Bytes>> {
        let pool = Pool::shared();
        let mut out = Vec::new();
        for_each_fragment(session, packet, value, mtu, &pool, |bytes| out.push(bytes))?;
        Ok(out)
    }

    #[tokio::test]
    async fn framing_accepts_nonminimal_varints_and_preserves_payload() {
        let destination = parse_address("[::1]:443").unwrap();
        let mut encoded = Vec::new();
        request(&mut encoded, &destination).await.unwrap();
        encoded.extend_from_slice(b"payload");
        let mut input = encoded.as_slice();
        assert_eq!(read_varint(&mut input).await.unwrap(), TCP_REQUEST);
        assert_eq!(read_request(&mut input).await.unwrap(), destination);
        assert_eq!(input, b"payload");
        assert_eq!(
            read_varint(&mut &b"\xc0\0\0\0\0\0\x04\x01"[..])
                .await
                .unwrap(),
            TCP_REQUEST
        );
        assert!(
            read_request(&mut &b"\xff\xff\xff\xff\xff\xff\xff\xff"[..])
                .await
                .is_err()
        );
    }

    #[test]
    fn datagrams_reassemble_out_of_order_with_duplicates_and_empty_payloads() {
        for payload in [Bytes::new(), Bytes::from(vec![7; 60000])] {
            let packet = Packet {
                target: parse_address("example.org:53").unwrap(),
                payload,
            };
            let encoded = fragments(42, 9, &packet, 1200).unwrap();
            let mut receiver = Reassembly::default();
            let mut result = None;
            for bytes in encoded.iter().rev() {
                result = receiver
                    .receive(Fragment::decode(bytes.clone()).unwrap())
                    .unwrap()
                    .or(result);
                if encoded.len() > 1 && result.is_none() {
                    assert!(
                        receiver
                            .receive(Fragment::decode(bytes.clone()).unwrap())
                            .unwrap()
                            .is_none()
                    );
                }
            }
            let (session, decoded) = result.unwrap();
            assert_eq!(session, 42);
            assert_eq!(decoded.target, packet.target);
            assert_eq!(decoded.payload, packet.payload);
            assert_eq!(receiver.bytes, 0);
        }
    }

    #[test]
    fn malformed_and_incomplete_datagrams_are_bounded() {
        for length in 0..12 {
            assert!(Fragment::decode(Bytes::from(vec![0; length])).is_err());
        }
        let packet = Packet {
            target: parse_address("127.0.0.1:53").unwrap(),
            payload: Bytes::from(vec![1; 4000]),
        };
        let mut receiver = Reassembly::default();
        for id in 0..1024 {
            let encoded = fragments(1, id, &packet, 1200).unwrap();
            assert!(
                receiver
                    .receive(Fragment::decode(encoded[0].clone()).unwrap())
                    .unwrap()
                    .is_none()
            );
        }
        assert!(receiver.pending.len() <= MAX_PENDING);
        assert!(receiver.order.len() <= MAX_PENDING);
        assert!(receiver.bytes <= MAX_BUFFERED);
        let mut invalid = fragments(1, 1023, &packet, 1200).unwrap()[1].to_vec();
        invalid[7] += 1;
        assert!(
            receiver
                .receive(Fragment::decode(invalid.into()).unwrap())
                .is_err()
        );
    }

    #[test]
    fn reassembly_ignores_duplicates_without_evicting_and_never_self_evicts() {
        let target = parse_address("127.0.0.1:53").unwrap();
        let big = Packet {
            target: target.clone(),
            payload: Bytes::from(vec![0xaa; 60_000]),
        };
        let parts = fragments(7, 1, &big, 1200).unwrap();
        assert!(parts.len() > 2);

        let mut receiver = Reassembly::default();
        // Seed `key = (7, 1)` as the oldest entry in `order`, then fill buffer near `MAX_BUFFERED`
        // with other sessions.
        for part in &parts[..parts.len() - 1] {
            assert!(
                receiver
                    .receive(Fragment::decode(part.clone()).unwrap())
                    .unwrap()
                    .is_none()
            );
        }
        let last_len = Fragment::decode(parts.last().unwrap().clone())
            .unwrap()
            .payload
            .len();
        let filler = Packet {
            target: target.clone(),
            payload: Bytes::from(vec![0xbb; 60_000]),
        };
        let mut other_id = 2u16;
        'fill: loop {
            let other = fragments(7, other_id, &filler, 1200).unwrap();
            other_id += 1;
            for part in &other[..other.len() - 1] {
                let decoded = Fragment::decode(part.clone()).unwrap();
                if receiver.bytes + decoded.payload.len() > MAX_BUFFERED {
                    break 'fill;
                }
                let _ = receiver.receive(decoded).unwrap();
            }
        }
        assert!(receiver.bytes + last_len > MAX_BUFFERED);
        assert!(receiver.pending.contains_key(&(7, 1)));
        let pending_before = receiver.pending.len();
        // A duplicate of fragment 0 must not evict anything.
        assert!(
            receiver
                .receive(Fragment::decode(parts[0].clone()).unwrap())
                .unwrap()
                .is_none()
        );
        assert_eq!(receiver.pending.len(), pending_before);

        // Receiving the final fragment of `(7, 1)` must evict newer entries rather than itself.
        let (session, completed) = receiver
            .receive(Fragment::decode(parts.last().unwrap().clone()).unwrap())
            .unwrap()
            .expect("oldest packet must reassemble without self-eviction");
        assert_eq!(session, 7);
        assert_eq!(completed.payload, big.payload);
    }
}
