use crate::{
    transmit::Transmit,
    udp,
    worker::{self, Shared},
};
use ahash::RandomState;
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use bytes::Bytes;
use kotoconn_protocol::{ServerContext, queue};
use std::{
    future::poll_fn,
    io,
    num::NonZeroU16,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// A queue has one receive owner. Implementations preserve packet boundaries
/// and register the supplied waker on Pending.
pub trait PacketReceive: Send {
    /// Transfer a frame's backing storage, preserving offload metadata when available.
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>>;
}

#[derive(Default)]
pub struct ReceiveBuffer {
    pub(crate) pool: crate::pool::Pool,
    pub(crate) lease: Option<kotoconn_protocol::pool::Lease>,
}

impl ReceiveBuffer {
    pub(crate) fn with_pool(pool: crate::pool::Pool) -> Self {
        Self { pool, lease: None }
    }

    pub(crate) fn clear(&mut self) {
        self.lease = None;
    }

    pub(crate) fn publish_range(&mut self, range: std::ops::Range<usize>) -> (Bytes, usize) {
        #[expect(
            clippy::expect_used,
            reason = "receive paths install lease before publishing a completed receive"
        )]
        let lease = self.lease.take().expect("receive lease");
        debug_assert!(range.start <= range.end && range.end <= lease.as_ref().len());

        // Keep private scratch for short frames; only large frames take it.
        // Non-GSO MTU leases require filling over half the backing pool class
        // so mid-size packets do not inflate downstream queue memory beyond ~2x
        // their payload length.
        let payload_len = range.end - range.start;
        let allocation_size = lease.capacity();
        let compact = if allocation_size > 65536 {
            payload_len < allocation_size / 4
        } else {
            payload_len <= allocation_size / 2
        };
        if compact {
            let bytes = self.pool.copy(&lease.as_ref()[range]);
            self.lease = Some(lease);
            let compacted_size = if payload_len == 0 {
                0
            } else {
                payload_len.max(256).next_power_of_two()
            };
            (bytes, compacted_size)
        } else {
            let bytes = lease.freeze(range.end);
            let bytes = if range.start == 0 {
                bytes
            } else {
                bytes.slice(range.start..range.end)
            };
            (bytes, allocation_size)
        }
    }
}

/// Offload assertions are accepted only from the device implementation. Ordinary
/// packet readers leave both metadata fields unset and receive full validation.
pub struct Received {
    pub bytes: Bytes,
    /// Retained backing allocation, including capacity outside this view.
    /// PacketReceive implementations must report it for fragment admission.
    pub allocation_size: usize,
    pub checksum_verified: bool,
    /// UDP L4 segmentation, never IP fragmentation. Each slice is one datagram.
    pub udp_segment_size: Option<NonZeroU16>,
    pub(crate) ip: Option<crate::packet::IpMeta>,
}

impl Received {
    pub fn new(bytes: Bytes, allocation_size: usize) -> Self {
        Self {
            bytes,
            allocation_size,
            checksum_verified: false,
            udp_segment_size: None,
            ip: None,
        }
    }
}

/// Precomputed header geometry for TCP checksum and GSO offload so the Linux
/// transmitter does not re-parse emitted IP/TCP headers per frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TcpOffload {
    pub ip_header_len: u8,
    pub tcp_header_len: u8,
    pub is_ipv6: bool,
    pub segment_size: Option<NonZeroU16>,
}

/// A queue has one transmit owner, independent of its receive owner.
pub trait PacketSend: Send {
    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>>;

    /// Whether this writer accepts TCP packets with partial checksums
    /// (pseudo-header sum in the TCP checksum field).
    fn tcp_checksum(&self) -> bool {
        false
    }

    /// Whether this writer accepts TCP aggregates with partial checksums.
    fn tcp_gso(&self) -> bool {
        false
    }

    /// Whether this writer accepts single UDP datagrams with partial checksums.
    fn udp_checksum(&self) -> bool {
        false
    }

    fn udp_gso(&self) -> bool {
        false
    }

    /// Write complete UDP datagrams as one frame (uniform segments with an
    /// optional shorter final segment). A single datagram uses checksum offload
    /// only. Oversized datagrams still require fragmentation.
    fn send_udp_segments(
        &mut self,
        _header: &[u8],
        _payload: &[Bytes],
        _segment_size: u16,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    /// Write one TCP packet with partial checksum offload, optionally segmented
    /// by the device when `offload.segment_size` is `Some`.
    /// Only called when `tcp_checksum` (or `tcp_gso` for segmented frames) returned true.
    fn send_tcp_segments(
        &mut self,
        _header: &[u8],
        _payload: &[Bytes],
        _offload: TcpOffload,
    ) -> impl Future<Output = io::Result<()>> + Send {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    /// Write one complete IP packet split across a header and payload slices
    /// without intermediate concatenation when the device supports vectored I/O.
    fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> impl Future<Output = io::Result<()>> + Send {
        async move {
            let total = header.len()
                + payload
                    .iter()
                    .map(|part| part.as_ref().len())
                    .sum::<usize>();
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(header);
            for part in payload {
                packet.extend_from_slice(part.as_ref());
            }
            let len = poll_fn(|cx| self.poll_send(cx, &packet)).await?;
            if len != packet.len() {
                return Err(io::Error::other("partial TUN packet write"));
            }
            Ok(())
        }
    }
}

struct ConnectionGuard(kotoconn_protocol::Scope);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        // Dropping run must also cancel connections when its future is aborted.
        self.0.close();
    }
}

struct WorkerRuntimes(Vec<tokio::runtime::Runtime>);

impl Drop for WorkerRuntimes {
    fn drop(&mut self) {
        // run joins or aborts the queue tasks before returning. Background
        // shutdown also makes dropping an aborted endpoint safe inside Tokio.
        for runtime in self.0.drain(..) {
            runtime.shutdown_background();
        }
    }
}

/// Own queue workers until TCP drains or cancellation stops device I/O.
/// Queue membership stays fixed so established flow ownership cannot migrate.
pub async fn run<R: PacketReceive + 'static, W: PacketSend + 'static>(
    queues: Vec<(R, W)>,
    mtu: usize,
    context: ServerContext,
) -> Result<()> {
    run_workers(
        queues.into_iter().map(|queue| move || Ok(queue)).collect(),
        mtu,
        context,
        false,
    )
    .await
}

/// Open each queue inside its owning runtime so its readiness driver and native
/// connections stay on that worker. Portable callers can use the current runtime.
pub(crate) async fn run_workers<R, W, Q>(
    queues: Vec<Q>,
    mtu: usize,
    mut context: ServerContext,
    dedicated: bool,
) -> Result<()>
where
    R: PacketReceive + 'static,
    W: PacketSend + 'static,
    Q: FnOnce() -> io::Result<(R, W)> + Send + 'static,
{
    ensure!(
        (1280..=65535).contains(&mtu),
        "TUN MTU must be between 1280 and 65535"
    );
    ensure!(
        !context.udp_idle_timeout.is_zero(),
        "UDP idle timeout must be positive"
    );
    ensure!(!queues.is_empty(), "TUN needs at least one queue");
    // Local failure cancels this endpoint's connections, without closing other inbounds.
    context.scope = context.scope.child();
    let _connections = ConnectionGuard(context.scope.clone());
    // Match `reassembly::DEFAULT_BYTES` so multi-fragment datagrams spread
    // across RX queues do not overflow a peer inbox during its TX batch.
    let (inboxes, receivers): (Vec<_>, Vec<_>) = (0..queues.len())
        .map(|_| queue::channel(crate::reassembly::DEFAULT_BYTES, worker::Forwarded::size))
        .unzip();
    let (drained, mut drains) = mpsc::unbounded_channel();
    let reassembly = crate::packet::ReassemblyLimits::default();
    let shared = Arc::new(Shared {
        drained,
        hash: RandomState::new(),
        inboxes,
        fragments: crate::fragments::Routes::new(queues.len(), reassembly.clone()),
        reassembly,
        limits: worker::FlowLimits::for_workers(queues.len()),
        stop: CancellationToken::new(),
    });
    // Each writer owns its packet storage; only atomic fragment IDs are shared.
    let encoder = udp::Encoder::new(mtu);
    let mut workers: JoinSet<Result<()>> = JoinSet::new();
    let mut runtimes = WorkerRuntimes(Vec::new());
    let count = queues.len();
    for (id, (open, inbox)) in queues.into_iter().zip(receivers).enumerate() {
        let (output, packets) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let state = shared.clone();
        let context = context.clone();
        let encoder = encoder.clone();
        let work = async move {
            let (read, write) = open().with_context(|| format!("open TUN queue {id}"))?;
            let gso = write.tcp_gso();
            let checksum_offload = write.tcp_checksum() || gso;
            // RX and TX progress independently, but share one queue's task and wakeup.
            // Other queues run in parallel; a pending writer does not stop this receiver.
            tokio::try_join!(
                async {
                    worker::dispatch(
                        id,
                        read,
                        inbox,
                        state,
                        crate::tcp::Link {
                            mtu,
                            gso,
                            checksum_offload,
                        },
                        context,
                        output,
                    )
                    .await
                    .with_context(|| format!("TUN receive queue {id}"))
                },
                async {
                    transmit(id, write, packets, encoder)
                        .await
                        .with_context(|| format!("TUN transmit queue {id}"))
                },
            )?;
            Ok(())
        }
        .in_current_span();
        if dedicated {
            // A runtime owns this long-lived thread. Keeping it out of the
            // caller's blocking pool leaves that pool available for DNS and I/O.
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .thread_name(format!("tun-queue-{id}"))
                .enable_all()
                .build()?;
            workers.spawn_on(work, runtime.handle());
            runtimes.0.push(runtime);
        } else {
            workers.spawn(work);
        }
    }

    let result = async {
        // A worker reports only after observing stop and removing every TCP
        // connection. No finite connection permit set is needed for graceful drain.
        let mut remaining = count;
        while remaining > 0 {
            tokio::select! {
                biased;
                _ = context.scope.cancelled() => return Ok(()),
                Some(_) = drains.recv() => remaining -= 1,
                _ = shared.fragments.expire() => {},
                result = workers.join_next() => {
                    result.ok_or_else(|| anyhow!("TUN has no workers"))??.context("TUN worker failed")?;
                    bail!("TUN worker stopped before shutdown");
                },
            }
        }
        shared.stop.cancel();
        loop {
            // Forced shutdown also interrupts blocked transmitters during graceful drain.
            let result = tokio::select! {
                biased;
                _ = context.scope.cancelled() => return Ok(()),
                result = workers.join_next() => result,
            };
            match result {
                Some(result) => result??,
                None => break,
            }
        }
        Ok(())
    }.await;

    shared.stop.cancel();
    context.scope.close();
    workers.abort_all();
    while workers.join_next().await.is_some() {}
    context.scope.wait().await;
    drop(runtimes);
    result
}

async fn flush_packets<W: PacketSend>(
    device: &mut W,
    packets: &mut Vec<Bytes>,
    sent_packets: &mut u64,
    sent_bytes: &mut u64,
) -> io::Result<()> {
    if packets.is_empty() {
        return Ok(());
    }
    for (index, packet) in packets.iter().enumerate() {
        let len = poll_fn(|cx| device.poll_send(cx, packet)).await?;
        if len != packet.len() {
            return Err(io::Error::other("partial TUN packet write"));
        }
        if (index + 1).is_multiple_of(64) {
            tokio::task::yield_now().await;
        }
    }
    *sent_packets += packets.len() as u64;
    *sent_bytes += packets.iter().map(|p| p.len() as u64).sum::<u64>();
    packets.clear();
    Ok(())
}

async fn transmit<W: PacketSend>(
    id: usize,
    mut device: W,
    mut input: queue::Receiver<Transmit>,
    encoder: udp::Encoder,
) -> Result<()> {
    let mut items = Vec::with_capacity(64);
    let mut packets = Vec::with_capacity(64);
    let mut parts = Vec::with_capacity(64);
    let mut sent_packets = 0u64;
    let mut sent_bytes = 0u64;

    while input.recv_many(&mut items, 64).await != 0 {
        let batch_len = items.len();
        for item in items.drain(..) {
            match item {
                Transmit::Packet(packet) => packets.push(packet),
                Transmit::PacketVectors { packet, payload } => {
                    flush_packets(
                        &mut device,
                        &mut packets,
                        &mut sent_packets,
                        &mut sent_bytes,
                    )
                    .await?;
                    device.send_packet_vectors(&packet, &payload).await?;
                    sent_packets += 1;
                    sent_bytes +=
                        packet.len() as u64 + payload.iter().map(|p| p.len() as u64).sum::<u64>();
                }
                Transmit::TcpOffload {
                    packet,
                    payload,
                    offload,
                } => {
                    flush_packets(
                        &mut device,
                        &mut packets,
                        &mut sent_packets,
                        &mut sent_bytes,
                    )
                    .await?;
                    device.send_tcp_segments(&packet, &payload, offload).await?;
                    sent_packets += 1;
                    sent_bytes +=
                        packet.len() as u64 + payload.iter().map(|p| p.len() as u64).sum::<u64>();
                }
                Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                } => {
                    let udp_gso = device.udp_gso();
                    let udp_checksum = device.udp_checksum() || udp_gso;
                    let max_total = if source.is_ipv4() { 65507 } else { 65527 };
                    let mut pending = payload.into_iter().peekable();
                    let mut frames_since_yield = 0usize;
                    while let Some(payload) = pending.next() {
                        let size = payload.len();
                        if udp_checksum
                            && size != 0
                            && encoder.can_offload(source, destination, size)
                        {
                            debug_assert!(parts.is_empty());
                            let mut total = size;
                            parts.push(payload);
                            if udp_gso {
                                while parts.len() < 64 {
                                    let Some(next) = pending.peek() else {
                                        break;
                                    };
                                    let next_len = next.len();
                                    if next_len == 0
                                        || next_len > size
                                        || total + next_len > max_total
                                    {
                                        break;
                                    }
                                    #[expect(
                                        clippy::expect_used,
                                        reason = "peek found a payload in this local iterator"
                                    )]
                                    parts.push(pending.next().expect("peeked UDP payload"));
                                    total += next_len;
                                    // Linux UDP_SEGMENT allows at most one shorter trailing datagram.
                                    if next_len < size {
                                        break;
                                    }
                                }
                            }
                            // SAFETY: The first size was validated and aggregation stops
                            // before exceeding the address-family UDP payload limit.
                            #[expect(
                                clippy::expect_used,
                                reason = "batch loop stops before exceeding the address-family UDP payload limit"
                            )]
                            let header = encoder
                                .header(source, destination, size, total)
                                .expect("validated UDP aggregate");
                            let head = header.as_slice();
                            flush_packets(
                                &mut device,
                                &mut packets,
                                &mut sent_packets,
                                &mut sent_bytes,
                            )
                            .await?;
                            device.send_udp_segments(head, &parts, size as u16).await?;
                            sent_packets += parts.len() as u64;
                            sent_bytes += (head.len() * parts.len() + total) as u64;
                            parts.clear();
                            continue;
                        }
                        if let Some(frames) = encoder.frames(source, destination, &payload) {
                            flush_packets(
                                &mut device,
                                &mut packets,
                                &mut sent_packets,
                                &mut sent_bytes,
                            )
                            .await?;
                            for (header, body) in frames {
                                let head = header.as_slice();
                                device.send_packet_vectors(head, &[body]).await?;
                                sent_packets += 1;
                                sent_bytes += (head.len() + body.len()) as u64;
                                frames_since_yield += 1;
                                if frames_since_yield >= 64 {
                                    tokio::task::yield_now().await;
                                    frames_since_yield = 0;
                                }
                            }
                        }
                    }
                }
            }
        }
        flush_packets(
            &mut device,
            &mut packets,
            &mut sent_packets,
            &mut sent_bytes,
        )
        .await?;
        if batch_len == 64 {
            tokio::task::yield_now().await;
        }
    }
    tracing::debug!(
        queue = id,
        sent_packets,
        sent_bytes,
        "TUN transmit worker stopped"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Decoder;
    use tokio::time::Instant;

    struct Sink(mpsc::Sender<Vec<u8>>);
    impl PacketSend for Sink {
        fn poll_send(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.0.try_send(bytes.to_vec()).unwrap();
            Poll::Ready(Ok(bytes.len()))
        }
    }

    #[tokio::test]
    async fn udp_replies_share_packetization_and_preserve_complete_datagrams() {
        let source: std::net::SocketAddr = "198.51.100.1:443".parse().unwrap();
        let destination = "192.0.2.2:12345".parse().unwrap();
        let (output0, packets0) = queue::channel(1, Transmit::size);
        let (output1, packets1) = queue::channel(1, Transmit::size);
        let (sink, mut received) = mpsc::channel(16);
        let encoder = udp::Encoder::new(1280);
        let writer0 = transmit(0, Sink(sink.clone()), packets0, encoder.clone());
        let writer1 = transmit(1, Sink(sink), packets1, encoder);
        let producer = async {
            for (port, output) in [(443, output0), (8443, output1)] {
                let source = std::net::SocketAddr::new(source.ip(), port);
                output
                    .send(Transmit::Datagrams {
                        source,
                        destination,
                        payload: vec![
                            Bytes::new(),
                            vec![7; 2500].into(),
                            vec![3; 17].into(),
                            vec![9; 2500].into(),
                        ],
                    })
                    .await
                    .unwrap();
            }
        };
        let (result0, result1, _) = tokio::join!(writer0, writer1, producer);
        result0.unwrap();
        result1.unwrap();
        let mut ids = std::collections::HashSet::new();
        let mut decoder = Decoder::default();
        let mut complete = Vec::new();
        while let Ok(packet) = received.try_recv() {
            let header = smoltcp::wire::Ipv4Packet::new_checked(&packet).unwrap();
            if header.frag_offset() == 0 && header.more_frags() {
                assert!(ids.insert(header.ident()));
            }
            if let Some(packet) = decoder.decode(&packet, Instant::now()) {
                complete.push(packet.into_owned());
            }
        }
        assert_eq!(complete.len(), 8);
        for port in [443, 8443] {
            let payloads: Vec<_> = complete
                .iter()
                .map(|packet| packet.udp().unwrap())
                .filter(|(flow, _)| flow.source.port() == port)
                .map(|(_, payload)| payload.to_vec())
                .collect();
            assert_eq!(
                payloads,
                [vec![], vec![7; 2500], vec![3; 17], vec![9; 2500]]
            );
        }
    }

    #[tokio::test]
    async fn run_rejects_zero_udp_idle_timeout() {
        struct PendingRecv;
        impl PacketReceive for PendingRecv {
            fn poll_frame(
                &mut self,
                _: &mut Context<'_>,
                _: &mut ReceiveBuffer,
            ) -> Poll<io::Result<Received>> {
                Poll::Pending
            }
        }

        let (tx, _rx) = mpsc::channel(1);
        let mut context = crate::parallel_tests::context();
        context.udp_idle_timeout = std::time::Duration::ZERO;
        assert!(
            run(vec![(PendingRecv, Sink(tx))], 1500, context)
                .await
                .is_err()
        );
    }

    #[test]
    fn receive_buffer_publish_range_reports_virtio_class_and_compacts_payload_only() {
        let mut buffer = ReceiveBuffer::default();
        // VirtIO receive buffer length (65575 + 10) maps to the 65600 pool class.
        let lease = buffer.pool.acquire(65585);
        assert_eq!(lease.capacity(), 65600);
        buffer.lease = Some(lease);
        // Compaction copies only the payload range without the 10-byte virtio header.
        let (compact, size) = buffer.publish_range(10..1034);
        assert_eq!(compact.len(), 1024);
        assert_eq!(size, 1024);
        assert!(buffer.lease.is_some());

        // Large payload freezes the lease and reports its actual 65600 backing class.
        let (frozen, size) = buffer.publish_range(10..30010);
        assert_eq!(frozen.len(), 30000);
        assert_eq!(size, 65600);
        assert!(buffer.lease.is_none());
    }

    #[tokio::test]
    async fn udp_offload_supports_single_checksum_and_shorter_gso_tail() {
        struct OffloadSink {
            gso: bool,
            calls: mpsc::UnboundedSender<(usize, Vec<usize>, u16)>,
        }
        impl PacketSend for OffloadSink {
            fn poll_send(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(bytes.len()))
            }
            fn udp_checksum(&self) -> bool {
                true
            }
            fn udp_gso(&self) -> bool {
                self.gso
            }
            async fn send_udp_segments(
                &mut self,
                header: &[u8],
                payload: &[Bytes],
                segment_size: u16,
            ) -> io::Result<()> {
                let lens = payload.iter().map(Bytes::len).collect();
                self.calls.send((header.len(), lens, segment_size)).unwrap();
                Ok(())
            }
        }

        let source: std::net::SocketAddr = "198.51.100.1:443".parse().unwrap();
        let destination: std::net::SocketAddr = "192.0.2.2:12345".parse().unwrap();
        let encoder = udp::Encoder::new(1500);

        // Checksum-only mode offloads single datagrams without aggregating.
        let (output, rx) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let (tx_calls, mut calls) = mpsc::unbounded_channel();
        let writer = transmit(
            0,
            OffloadSink {
                gso: false,
                calls: tx_calls,
            },
            rx,
            encoder.clone(),
        );
        output
            .send(Transmit::Datagrams {
                source,
                destination,
                payload: vec![vec![1; 200].into(), vec![2; 200].into()],
            })
            .await
            .unwrap();
        drop(output);
        writer.await.unwrap();
        assert_eq!(calls.try_recv().unwrap(), (28, vec![200], 200));
        assert_eq!(calls.try_recv().unwrap(), (28, vec![200], 200));
        assert!(calls.try_recv().is_err());

        // GSO mode batches uniform segments plus one shorter trailing datagram.
        let (output, rx) = queue::channel(queue::INITIAL_BYTES, Transmit::size);
        let (tx_calls, mut calls) = mpsc::unbounded_channel();
        let writer = transmit(
            0,
            OffloadSink {
                gso: true,
                calls: tx_calls,
            },
            rx,
            encoder,
        );
        output
            .send(Transmit::Datagrams {
                source,
                destination,
                payload: vec![
                    vec![1; 1000].into(),
                    vec![2; 1000].into(),
                    vec![3; 400].into(),
                    vec![4; 1000].into(),
                ],
            })
            .await
            .unwrap();
        drop(output);
        writer.await.unwrap();
        assert_eq!(calls.try_recv().unwrap(), (28, vec![1000, 1000, 400], 1000));
        assert_eq!(calls.try_recv().unwrap(), (28, vec![1000], 1000));
        assert!(calls.try_recv().is_err());
    }
}
