use blake2::{Blake2b, Digest, digest::consts::U32};
use fearless_simd::{Level, Simd, dispatch, prelude::*};
use kotoconn_protocol::{Datagram, Endpoint, Packet, Scope, from_server, pool::Pool, queue};
use parking_lot::Mutex;
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
};

/// A connected virtual UDP socket. The carrier owns address resolution and I/O.
/// A full carrier queue drops a datagram, just like a full kernel UDP send queue;
/// Quinn remains responsible for congestion feedback and reliable retransmission.
pub struct CarrierSocket {
    tx: Mutex<Option<queue::Sender<Packet>>>,
    rx: Mutex<queue::Receiver<Packet>>,
    _close: kotoconn_protocol::CloseScope,
    sent: Arc<tokio::sync::Notify>,
    retiring: AtomicBool,
    sent_count: AtomicU64,
    scope: Scope,
    pool: Pool,
    server: Endpoint,
    peer: SocketAddr,
}

impl CarrierSocket {
    pub fn new(transport: Datagram, server: Endpoint) -> Self {
        let peer = match &server {
            Endpoint::Ip { address, port } => SocketAddr::new(*address, *port),
            // Quinn identifies its peer by socket address only. A domain server
            // stays a domain for the carrier; Quinn sees a reserved stand-in
            // (RFC 5737) that never leaves this socket.
            Endpoint::Domain { port, .. } => {
                SocketAddr::new(std::net::Ipv4Addr::new(192, 0, 2, 1).into(), *port)
            }
        };

        let parts = transport.into_parts();
        Self {
            tx: Mutex::new(Some(parts.tx)),
            rx: Mutex::new(parts.rx),
            _close: parts.close,
            sent: Arc::new(tokio::sync::Notify::new()),
            retiring: AtomicBool::new(false),
            sent_count: AtomicU64::new(0),
            scope: parts.scope,
            pool: Pool::shared(),
            server,
            peer,
        }
    }

    /// The address Quinn uses for the server.
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn begin_retire(&self) -> Arc<tokio::sync::Notify> {
        self.retiring.store(true, Ordering::Release);
        self.sent.clone()
    }

    pub fn sent_count(&self) -> u64 {
        self.sent_count.load(Ordering::Acquire)
    }

    /// Drop the outbound sender without aborting the carrier scope so queued
    /// packets (such as QUIC CONNECTION_CLOSE) flush before teardown.
    pub fn close_tx(&self) {
        self.tx.lock().take();
    }
}

impl fmt::Debug for CarrierSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CarrierSocket")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for CarrierSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer || transmit.segment_size.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported virtual UDP destination or segmentation",
            ));
        }
        if self.scope.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let sent = {
            let guard = self.tx.lock();
            let Some(tx) = guard.as_ref() else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            match tx.try_send(Packet {
                target: self.server.clone(),
                payload: self.pool.copy(transmit.contents),
            }) {
                Ok(()) => true,
                Err(queue::Error::Full) => false,
                Err(queue::Error::Closed) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        };
        if sent {
            self.sent_count.fetch_add(1, Ordering::Release);
            if self.retiring.load(Ordering::Acquire) {
                self.sent.notify_waiters();
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock();
        let limit = bufs.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut filled = 0;
        for _ in 0..32 {
            let packet = if filled == 0 {
                match ready!(rx.poll_recv(cx)) {
                    Some(packet) => packet,
                    None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                }
            } else {
                match rx.try_recv() {
                    Ok(packet) => packet,
                    Err(_) => return Poll::Ready(Ok(filled)),
                }
            };
            if !from_server(&self.server, &packet.target)
                || packet.payload.len() > bufs[filled].len()
            {
                continue;
            }
            let length = packet.payload.len();
            bufs[filled][..length].copy_from_slice(&packet.payload);
            meta[filled] = RecvMeta {
                addr: self.peer,
                len: length,
                stride: length,
                ecn: None,
                dst_ip: None,
            };
            filled += 1;
            if filled == limit {
                return Poll::Ready(Ok(filled));
            }
        }
        if filled > 0 {
            return Poll::Ready(Ok(filled));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        // Connector does not expose its native bind address. Quinn uses this virtual
        // address only for address-family selection; packets retain the real peer.
        Ok(SocketAddr::new(
            if self.peer.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            },
            0,
        ))
    }
}

/// Salamander wraps QUIC datagrams; BLAKE2b is supplied by RustCrypto and XOR
/// masking uses runtime SIMD dispatch.
#[derive(Debug)]
pub struct Salamander {
    inner: Arc<dyn AsyncUdpSocket>,
    password: Vec<u8>,
    level: Level,
    send_buffer: Mutex<Vec<u8>>,
    receive_buffer: Mutex<Vec<u8>>,
}

impl Salamander {
    pub fn wrap(inner: Arc<dyn AsyncUdpSocket>, password: Option<&str>) -> Arc<dyn AsyncUdpSocket> {
        match password {
            Some(password) => Arc::new(Self::new(inner, password.as_bytes())),
            None => inner,
        }
    }

    fn new(inner: Arc<dyn AsyncUdpSocket>, password: &[u8]) -> Self {
        Self {
            inner,
            password: password.to_vec(),
            level: Level::new(),
            send_buffer: Mutex::new(Vec::new()),
            receive_buffer: Mutex::new(Vec::new()),
        }
    }

    fn digest(&self, salt: &[u8]) -> [u8; 32] {
        let mut hash = Blake2b::<U32>::new();
        hash.update(&self.password);
        hash.update(salt);
        hash.finalize().into()
    }
}

fn xor_copy(level: Level, dst: &mut [u8], src: &[u8], mask: &[u8; 32]) {
    debug_assert_eq!(dst.len(), src.len());
    if src.len() < 32 {
        xor_copy_tail(dst, src, mask);
        return;
    }
    dispatch!(level, simd => xor_copy_simd(simd, dst, src, mask));
}

fn xor_copy_simd<S: Simd>(simd: S, dst: &mut [u8], src: &[u8], mask: &[u8; 32]) {
    simd.vectorize(
        #[inline(always)]
        || match S::u8s::LEN {
            64 => {
                let mut tiled = [0u8; 64];
                tiled[..32].copy_from_slice(mask);
                tiled[32..].copy_from_slice(mask);
                let key = S::u8s::from_slice(simd, &tiled);
                let (dst_chunks, dst_rem) = dst.as_chunks_mut::<64>();
                let (src_chunks, src_rem) = src.as_chunks::<64>();
                for (d, s) in dst_chunks.iter_mut().zip(src_chunks) {
                    (S::u8s::from_slice(simd, s) ^ key).store_slice(d);
                }
                xor_copy_tail(dst_rem, src_rem, mask);
            }
            32 => {
                let key = S::u8s::from_slice(simd, mask);
                let (dst_chunks, dst_rem) = dst.as_chunks_mut::<32>();
                let (src_chunks, src_rem) = src.as_chunks::<32>();
                for (d, s) in dst_chunks.iter_mut().zip(src_chunks) {
                    (S::u8s::from_slice(simd, s) ^ key).store_slice(d);
                }
                xor_copy_tail(dst_rem, src_rem, mask);
            }
            16 => {
                let key0 = S::u8s::from_slice(simd, &mask[..16]);
                let key1 = S::u8s::from_slice(simd, &mask[16..]);
                let (dst_chunks, dst_rem) = dst.as_chunks_mut::<32>();
                let (src_chunks, src_rem) = src.as_chunks::<32>();
                for (d, s) in dst_chunks.iter_mut().zip(src_chunks) {
                    let (d0, d1) = d.split_at_mut(16);
                    let (s0, s1) = s.split_at(16);
                    (S::u8s::from_slice(simd, s0) ^ key0).store_slice(d0);
                    (S::u8s::from_slice(simd, s1) ^ key1).store_slice(d1);
                }
                xor_copy_tail(dst_rem, src_rem, mask);
            }
            _ => xor_copy_tail(dst, src, mask),
        },
    );
}

#[inline(always)]
fn xor_copy_tail(dst: &mut [u8], src: &[u8], mask: &[u8; 32]) {
    for (index, (out, &byte)) in dst.iter_mut().zip(src).enumerate() {
        *out = byte ^ mask[index & 31];
    }
}

impl AsyncUdpSocket for Salamander {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        debug_assert!(transmit.segment_size.is_none());
        let salt: [u8; 8] = rand::random();
        let mask = self.digest(&salt);
        let mut bytes = self.send_buffer.lock();
        let total = transmit.contents.len() + 8;
        if bytes.len() < total {
            bytes.resize(total, 0);
        }
        bytes[..8].copy_from_slice(&salt);
        xor_copy(self.level, &mut bytes[8..total], transmit.contents, &mask);
        self.inner.try_send(&Transmit {
            contents: &bytes[..total],
            segment_size: None,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        const MAX_BATCH: usize = 32;
        let limit = bufs.len().min(meta.len()).min(MAX_BATCH);
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        // GRO is disabled at the wrapper boundary. Larger per-slot scratch keeps
        // the salt from truncating a maximum-sized QUIC datagram.
        let max_buf = bufs[..limit].iter().map(|buf| buf.len()).max().unwrap_or(0);
        let slot_len = max_buf + 8;
        let needed = slot_len * limit;
        let mut buffer = self.receive_buffer.lock();
        if buffer.len() < needed {
            buffer.resize(needed, 0);
        }
        let mut metadata = [RecvMeta::default(); MAX_BATCH];
        for _ in 0..32 {
            let count = {
                let mut scratch_slices: [IoSliceMut<'_>; MAX_BATCH] =
                    std::array::from_fn(|_| IoSliceMut::new(&mut []));
                for (dst, chunk) in scratch_slices[..limit]
                    .iter_mut()
                    .zip(buffer[..needed].chunks_exact_mut(slot_len))
                {
                    *dst = IoSliceMut::new(chunk);
                }
                ready!(self.inner.poll_recv(
                    cx,
                    &mut scratch_slices[..limit],
                    &mut metadata[..limit]
                ))?
            };
            if count == 0 {
                continue;
            }
            let mut written = 0;
            for (slot_index, info) in metadata[..count.min(limit)].iter().copied().enumerate() {
                // A GRO aggregate cannot be represented by one deobfuscated packet.
                // Disable GRO on the native socket when constructing this wrapper.
                if info.len < 8 || info.len > slot_len || info.stride < info.len {
                    continue;
                }
                let raw = &buffer[slot_index * slot_len..slot_index * slot_len + info.len];
                let (salt, payload) = raw.split_at(8);
                if payload.len() > bufs[written].len() {
                    continue;
                }
                let mask = self.digest(salt);
                xor_copy(
                    self.level,
                    &mut bufs[written][..payload.len()],
                    payload,
                    &mask,
                );
                meta[written] = RecvMeta {
                    len: payload.len(),
                    stride: payload.len(),
                    ..info
                };
                written += 1;
            }
            if written > 0 {
                return Poll::Ready(Ok(written));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_matches_blake2b_256_vector() {
        let (transport, _peer) = kotoconn_protocol::packet_pair(kotoconn_protocol::Scope::new());
        let socket = Salamander::new(
            Arc::new(CarrierSocket::new(
                transport,
                kotoconn_protocol::target("127.0.0.1:443".parse().unwrap()),
            )),
            b"password",
        );
        let mask = socket.digest(b"12345678");
        let mut payload = [0; 32];
        xor_copy(socket.level, &mut payload, &[0; 32], &mask);
        // Python hashlib.blake2b(b"password12345678", digest_size=32).
        assert_eq!(
            payload,
            [
                197, 90, 225, 129, 19, 195, 33, 34, 35, 16, 153, 70, 35, 109, 78, 144, 55, 146, 88,
                207, 10, 97, 201, 97, 20, 120, 18, 38, 105, 109, 106, 208
            ]
        );

        // Verify repeating mask across vector boundaries and unaligned tails.
        for length in [0, 1, 15, 16, 31, 32, 33, 63, 64, 65, 95, 96, 129, 1200] {
            let input: Vec<u8> = (0..length).map(|index| (index * 37) as u8).collect();
            let mut output = vec![0; length];
            xor_copy(socket.level, &mut output, &input, &mask);
            let expected: Vec<u8> = input
                .iter()
                .enumerate()
                .map(|(index, &byte)| byte ^ mask[index % 32])
                .collect();
            assert_eq!(output, expected, "length={length}");
        }
    }

    #[tokio::test]
    async fn salamander_reuses_receive_storage_across_packets_and_pending_polls() {
        let scope = kotoconn_protocol::Scope::new();
        let (transport, mut peer) = kotoconn_protocol::packet_pair(scope);
        let address = "127.0.0.1:443".parse().unwrap();
        let socket = Salamander::new(
            Arc::new(CarrierSocket::new(
                transport,
                kotoconn_protocol::target(address),
            )),
            b"password",
        );
        let mut output = [0; 1200];
        let mut meta = [RecvMeta::default()];
        let mut receive = Box::pin(std::future::poll_fn(|cx| {
            socket.poll_recv(cx, &mut [IoSliceMut::new(&mut output)], &mut meta)
        }));
        assert!(futures_util::poll!(&mut receive).is_pending());
        let allocation = socket.receive_buffer.lock().as_ptr() as usize;
        assert!(futures_util::poll!(&mut receive).is_pending());
        assert_eq!(socket.receive_buffer.lock().as_ptr() as usize, allocation);
        drop(receive);

        for length in [1200, 0, 64, 1200] {
            let payload = vec![42; length];
            socket
                .try_send(&Transmit {
                    destination: address,
                    ecn: None,
                    contents: &payload,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
            let encoded = peer.rx.recv().await.unwrap();
            assert_eq!(encoded.payload.len(), length + 8);
            peer.tx.send(encoded).await.unwrap();

            let count = std::future::poll_fn(|cx| {
                socket.poll_recv(cx, &mut [IoSliceMut::new(&mut output)], &mut meta)
            })
            .await
            .unwrap();
            assert_eq!(count, 1);
            assert_eq!(meta[0].len, length);
            assert_eq!(&output[..length], payload);
            assert_eq!(socket.receive_buffer.lock().as_ptr() as usize, allocation);
        }
    }

    #[tokio::test]
    async fn salamander_poll_recv_deobfuscates_batches() {
        let scope = kotoconn_protocol::Scope::new();
        let (transport, mut peer) = kotoconn_protocol::packet_pair(scope);
        let address = "127.0.0.1:443".parse().unwrap();
        let socket = Salamander::new(
            Arc::new(CarrierSocket::new(
                transport,
                kotoconn_protocol::target(address),
            )),
            b"password",
        );

        let payloads = [b"first".as_slice(), b"second-packet", b""];
        for payload in payloads {
            socket
                .try_send(&Transmit {
                    destination: address,
                    ecn: None,
                    contents: payload,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap();
            let encoded = peer.rx.recv().await.unwrap();
            peer.tx.send(encoded).await.unwrap();
        }

        let mut b0 = [0u8; 64];
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let mut meta = [RecvMeta::default(); 3];
        let count = std::future::poll_fn(|cx| {
            let mut slices = [
                IoSliceMut::new(&mut b0),
                IoSliceMut::new(&mut b1),
                IoSliceMut::new(&mut b2),
            ];
            socket.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(&b0[..meta[0].len], payloads[0]);
        assert_eq!(&b1[..meta[1].len], payloads[1]);
        assert_eq!(&b2[..meta[2].len], payloads[2]);
    }
}

/// Tokio's portable single-datagram API does not enable GRO or GSO, so Salamander
/// sees exactly one salt per receive. QUIC still supplies all transport behavior.
#[derive(Debug)]
pub struct NativeSocket(pub Arc<tokio::net::UdpSocket>);

#[derive(Debug)]
struct NativePoller(Arc<tokio::net::UdpSocket>);

impl UdpPoller for NativePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for NativeSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(NativePoller(self.0.clone()))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        debug_assert!(transmit.segment_size.is_none());
        self.0
            .try_send_to(transmit.contents, transmit.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        for _ in 0..8 {
            let mut out = tokio::io::ReadBuf::new(&mut bufs[0]);
            match ready!(self.0.poll_recv_from(cx, &mut out)) {
                Ok(addr) => {
                    let len = out.filled().len();
                    meta[0] = RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(error) if kotoconn_protocol::is_transient_udp_recv_error(&error) => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}
