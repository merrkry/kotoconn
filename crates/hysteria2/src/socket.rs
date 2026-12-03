use blake2::{Blake2b, Digest, digest::consts::U32};
use fearless_simd::{Level, Simd, dispatch, prelude::*};
use kotoconn_protocol::{Datagram, Endpoint, Packet, Scope, from_server, pool::Pool, queue};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

/// A connected virtual UDP socket. The carrier owns address resolution and I/O.
/// A full carrier queue drops a datagram, just like a full kernel UDP send queue;
/// Quinn remains responsible for congestion feedback and reliable retransmission.
pub struct CarrierSocket {
    tx: queue::Sender<Packet>,
    transport: Mutex<Datagram>,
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

        let tx = transport.tx.clone();
        let scope = transport.scope.clone();
        Self {
            tx,
            transport: Mutex::new(transport),
            scope,
            pool: Pool::shared(),
            server,
            peer,
        }
    }

    /// The address Quinn uses for the server.
    pub fn peer(&self) -> SocketAddr {
        self.peer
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
        match self.tx.try_send(Packet {
            target: self.server.clone(),
            payload: self.pool.copy(transmit.contents),
        }) {
            Ok(()) | Err(queue::Error::Full) => Ok(()),
            Err(queue::Error::Closed) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut transport = self
            .transport
            .lock()
            .map_err(|_| io::Error::other("carrier socket poisoned"))?;
        let limit = bufs.len().min(meta.len());
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        let mut filled = 0;
        for _ in 0..32 {
            let packet = if filled == 0 {
                match ready!(transport.rx.poll_recv(cx)) {
                    Some(packet) => packet,
                    None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                }
            } else {
                match transport.rx.try_recv() {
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
        let mut bytes = self
            .send_buffer
            .lock()
            .map_err(|_| io::Error::other("Salamander send buffer poisoned"))?;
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
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // GRO is disabled at the wrapper boundary. A larger scratch buffer keeps
        // the salt from truncating a maximum-sized QUIC datagram.
        let mut buffer = self
            .receive_buffer
            .lock()
            .map_err(|_| io::Error::other("Salamander receive buffer poisoned"))?;
        buffer.resize(bufs[0].len() + 8, 0);
        let mut metadata = [RecvMeta::default()];
        for _ in 0..32 {
            let count = ready!(self.inner.poll_recv(
                cx,
                &mut [IoSliceMut::new(&mut buffer)],
                &mut metadata
            ))?;
            if count == 0 {
                continue;
            }
            let info = metadata[0];
            // A GRO aggregate cannot be represented by one deobfuscated packet.
            // Disable GRO on the native socket when constructing this wrapper.
            if info.len < 8 || info.len > buffer.len() || info.stride < info.len {
                continue;
            }
            let (salt, payload) = buffer[..info.len].split_at(8);
            let mask = self.digest(salt);
            xor_copy(self.level, &mut bufs[0][..payload.len()], payload, &mask);
            meta[0] = RecvMeta {
                len: payload.len(),
                stride: payload.len(),
                ..info
            };
            return Poll::Ready(Ok(1));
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
        let allocation = socket.receive_buffer.lock().unwrap().as_ptr() as usize;
        assert!(futures_util::poll!(&mut receive).is_pending());
        assert_eq!(
            socket.receive_buffer.lock().unwrap().as_ptr() as usize,
            allocation
        );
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
            assert_eq!(
                socket.receive_buffer.lock().unwrap().as_ptr() as usize,
                allocation
            );
        }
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
        let mut out = tokio::io::ReadBuf::new(&mut bufs[0]);
        let addr = ready!(self.0.poll_recv_from(cx, &mut out))?;
        let len = out.filled().len();
        meta[0] = RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}
