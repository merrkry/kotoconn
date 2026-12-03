mod tcp;
#[cfg(test)]
mod tests;
mod udp;

use crate::{
    PacketReceive,
    packet::{self, Decoder, FlowId, FlowKey, Packet, ReassemblyLimits, RouteKey},
    tcp as tun_tcp,
    transmit::Transmit,
};
use ahash::{AHashMap as HashMap, RandomState};
use anyhow::Result;
use kotoconn_protocol::{ServerContext, queue};
use smoltcp::wire::IpProtocol;
use std::{collections::BTreeMap, future::poll_fn, sync::Arc};
use tcp::TcpEntry;
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;
use udp::UdpEntry;

pub(crate) const DEFAULT_MAX_TCP_FLOWS: usize = 65_536;
pub(crate) const DEFAULT_MAX_HALF_OPEN_TCP: usize = 4_096;
pub(crate) const DEFAULT_MAX_UDP_FLOWS: usize = 65_536;

/// Per-worker admission ceilings for active and half-open transport state.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FlowLimits {
    pub max_tcp_flows: usize,
    pub max_half_open_tcp: usize,
    pub max_udp_flows: usize,
}

impl FlowLimits {
    pub fn for_workers(workers: usize) -> Self {
        debug_assert!(workers > 0);
        let workers = workers.max(1);
        Self {
            max_tcp_flows: DEFAULT_MAX_TCP_FLOWS.div_ceil(workers),
            max_half_open_tcp: DEFAULT_MAX_HALF_OPEN_TCP.div_ceil(workers),
            max_udp_flows: DEFAULT_MAX_UDP_FLOWS.div_ceil(workers),
        }
    }
}

pub(crate) struct Shared {
    pub drained: mpsc::UnboundedSender<usize>,
    pub hash: RandomState,
    pub inboxes: Vec<queue::Sender<Forwarded>>,
    pub reassembly: ReassemblyLimits,
    pub fragments: crate::fragments::Routes,
    pub limits: FlowLimits,
    pub stop: CancellationToken,
}

impl Shared {
    pub fn owner(&self, key: RouteKey) -> usize {
        // SAFETY: run rejects an empty queue set and never changes worker membership.
        debug_assert!(!self.inboxes.is_empty());
        (self.hash.hash_one(key) as usize) % self.inboxes.len()
    }
}

pub(crate) struct Forwarded {
    packet: ForwardedPacket,
}

impl Forwarded {
    pub(crate) fn size(&self) -> usize {
        match &self.packet {
            ForwardedPacket::Frame(frame) => frame.allocation_size,
            ForwardedPacket::Reassembled(packet) => packet.storage_size(),
            ForwardedPacket::Fragments(delivery) => delivery.size(),
        }
    }
}

enum ForwardedPacket {
    Frame(crate::Received),
    Reassembled(Packet<'static>),
    Fragments(crate::fragments::Delivery),
}

struct Statistics {
    queue: usize,
    received_packets: u64,
    received_bytes: u64,
    forwarded_packets: u64,
    processed_packets: u64,
    capacity_drops: u64,
    forwarding_drops: u64,
}

impl Drop for Statistics {
    fn drop(&mut self) {
        tracing::debug!(
            queue = self.queue,
            received_packets = self.received_packets,
            received_bytes = self.received_bytes,
            forwarded_packets = self.forwarded_packets,
            processed_packets = self.processed_packets,
            capacity_drops = self.capacity_drops,
            forwarding_drops = self.forwarding_drops,
            "TUN receive worker stopped"
        );
    }
}

struct Worker {
    id: usize,
    link: tun_tcp::Link,
    context: ServerContext,
    shared: Arc<Shared>,
    limits: FlowLimits,
    tcp: HashMap<FlowKey, TcpEntry>,
    half_open_tcp: usize,
    udp: HashMap<FlowKey, UdpEntry>,
    done: mpsc::UnboundedSender<(FlowKey, u64)>,
    output: queue::Sender<Transmit>,
    ready: mpsc::UnboundedSender<FlowId>,
    transfers: mpsc::UnboundedSender<crate::udp_direct::Transfer>,
    timers: BTreeMap<(Instant, u64), FlowKey>,
    blocked: BTreeMap<u64, (FlowId, usize)>,
    blocked_seq: u64,
    pool: crate::pool::Pool,
    arena: crate::storage::PacketArena,
    generation: u64,
    stopping: bool,
    stats: Statistics,
}

impl Worker {
    fn next_generation(&mut self) -> u64 {
        // SAFETY: IDs must never repeat while old completions may still be
        // queued. Exhaustion must fail even in release.
        debug_assert_ne!(
            self.generation,
            u64::MAX,
            "TUN connection generation exhausted"
        );
        self.generation = self
            .generation
            .checked_add(1)
            .expect("TUN connection generation exhausted");
        self.generation
    }

    fn next_blocked_seq(&mut self) -> u64 {
        self.blocked_seq = self.blocked_seq.wrapping_add(1).max(1);
        self.blocked_seq
    }

    fn clear_blocked(&mut self, seq: u64) {
        if seq != 0 {
            self.blocked.remove(&seq);
        }
    }

    fn next_blocked(&self) -> Option<(FlowId, usize)> {
        self.blocked.first_key_value().map(|(_, &entry)| entry)
    }

    fn pop_blocked(&mut self) -> Option<FlowId> {
        let (_, (id, _)) = self.blocked.pop_first()?;
        match id {
            FlowId::Tcp(flow, generation) => {
                if let Some(entry) = self
                    .tcp
                    .get_mut(&flow)
                    .filter(|e| e.generation == generation)
                {
                    entry.blocked = 0;
                }
            }
            FlowId::Udp(flow, generation) => {
                if let Some(entry) = self
                    .udp
                    .get_mut(&flow)
                    .filter(|e| e.generation == generation)
                {
                    entry.blocked = 0;
                }
            }
        }
        Some(id)
    }

    fn begin_stopping(&mut self) {
        self.stopping = true;
        for (_, entry) in self.udp.drain() {
            if entry.blocked != 0 {
                self.blocked.remove(&entry.blocked);
            }
        }
        for entry in self.tcp.values() {
            entry.connection.wake();
        }
        self.pool.trim();
    }

    fn drive(&mut self, id: FlowId, now: Instant) {
        match id {
            FlowId::Udp(flow, generation) => self.drive_udp(flow, generation),
            FlowId::Tcp(flow, generation) => self.drive_tcp(flow, generation, now),
        }
    }

    fn forwarded(
        &mut self,
        forwarded: Forwarded,
        decoder: &mut Decoder,
        now: Instant,
    ) -> Result<()> {
        match forwarded.packet {
            ForwardedPacket::Frame(frame) => {
                if let Some(packet) = decoder.decode(&frame.bytes, now) {
                    self.packet(packet, Some(&frame), now)?;
                }
            }
            ForwardedPacket::Reassembled(packet) => self.packet(packet, None, now)?,
            ForwardedPacket::Fragments(delivery) => self.fragments(delivery, decoder, now)?,
        }
        Ok(())
    }

    fn frame(&mut self, frame: crate::Received, decoder: &mut Decoder, now: Instant) -> Result<()> {
        let bytes = &frame.bytes;
        self.stats.received_packets += 1;
        self.stats.received_bytes += bytes.len() as u64;
        let Some(parsed) = packet::parse(bytes) else {
            return Ok(());
        };
        let Some(key) = parsed.route() else {
            return Ok(());
        };
        let owner = self.shared.owner(key);
        if let RouteKey::Fragment(key) = key {
            let first_owner = parsed.first_route().map(|key| self.shared.owner(key));
            let admit_new = parsed.is_supported_transport();
            if let Some(delivery) =
                self.shared
                    .fragments
                    .route(owner, key, first_owner, admit_new, frame, now)
            {
                if delivery.owner == self.id {
                    self.fragments(delivery, decoder, now)?;
                } else {
                    let Ok(entry) =
                        self.shared.inboxes[delivery.owner].try_reserve(delivery.size())
                    else {
                        self.stats.forwarding_drops += 1;
                        return Ok(());
                    };
                    self.stats.forwarded_packets += 1 + delivery
                        .pending
                        .as_ref()
                        .map_or(0, |pending| pending.frames.len() as u64);
                    entry.send(Forwarded {
                        packet: ForwardedPacket::Fragments(delivery),
                    });
                }
            }
            return Ok(());
        }

        if owner != self.id {
            self.forward_raw(frame, owner);
        } else if let Some(packet) = parsed.decode(decoder, now) {
            self.packet(packet, Some(&frame), now)?;
        }
        Ok(())
    }

    fn fragments(
        &mut self,
        mut delivery: crate::fragments::Delivery,
        decoder: &mut Decoder,
        now: Instant,
    ) -> Result<()> {
        debug_assert_eq!(delivery.owner, self.id);
        if let Some(pending) = &mut delivery.pending {
            for frame in pending.frames.drain(..) {
                self.fragment(frame, &delivery.binding, decoder, now)?;
            }
        }
        // Release pending storage before admitting the offset-zero fragment.
        drop(delivery.pending);
        self.fragment(delivery.frame, &delivery.binding, decoder, now)
    }

    fn fragment(
        &mut self,
        frame: crate::Received,
        binding: &Arc<crate::fragments::Binding>,
        decoder: &mut Decoder,
        now: Instant,
    ) -> Result<()> {
        let packet = decoder.decode_fragment(&frame.bytes, now, binding);
        self.shared.fragments.settle(binding, decoder, now);
        if let Some(packet) = packet {
            self.packet(packet, None, now)?;
        }
        Ok(())
    }

    fn forward_raw(&mut self, frame: crate::Received, owner: usize) {
        // SAFETY: owner comes from Shared::owner, and receive buffers hold at most 65575 bytes.
        debug_assert!(owner < self.shared.inboxes.len());
        debug_assert!(frame.bytes.len() <= 65575);
        let Ok(entry) = self.shared.inboxes[owner].try_reserve(frame.allocation_size) else {
            self.stats.forwarding_drops += 1;
            return;
        };
        entry.send(Forwarded {
            packet: ForwardedPacket::Frame(frame),
        });
        self.stats.forwarded_packets += 1;
    }

    fn forward_packet(&mut self, packet: Packet<'_>, owner: usize) {
        // SAFETY: owner comes from Shared::owner; Decoder bounds normalized IP lengths.
        debug_assert!(owner < self.shared.inboxes.len());
        debug_assert!(packet.ip.buffer_len() <= 65575);
        let Ok(entry) = self.shared.inboxes[owner].try_reserve(packet.storage_size()) else {
            self.stats.forwarding_drops += 1;
            return;
        };
        let packet = packet.into_owned();
        entry.send(Forwarded {
            packet: ForwardedPacket::Reassembled(packet),
        });
        self.stats.forwarded_packets += 1;
    }

    fn packet(
        &mut self,
        packet: Packet<'_>,
        frame: Option<&crate::Received>,
        now: Instant,
    ) -> Result<()> {
        let verified =
            frame.is_some_and(|frame| frame.checksum_verified) && packet.owned_bytes().is_none();
        let processed = match packet.ip.next_header() {
            IpProtocol::Tcp => self.handle_tcp(packet, frame, verified, now)?,
            IpProtocol::Udp if !self.stopping => self.handle_udp(packet, frame, verified)?,
            _ => true,
        };
        if processed {
            self.stats.processed_packets += 1;
        }
        Ok(())
    }
}

enum Input {
    Forwarded(Forwarded),
    Read(crate::Received),
}

pub(crate) async fn dispatch<R: PacketReceive>(
    id: usize,
    mut device: R,
    mut inbox: queue::Receiver<Forwarded>,
    shared: Arc<Shared>,
    link: tun_tcp::Link,
    context: ServerContext,
    output: queue::Sender<Transmit>,
) -> Result<()> {
    let (done, mut completed) = mpsc::unbounded_channel();
    let mut pressure = shared.reassembly.pressure();
    let (ready, mut runnable) = mpsc::unbounded_channel();
    let (transfers, mut transfer_events) = mpsc::unbounded_channel();
    let pool = crate::pool::Pool::default();
    let limits = shared.limits;
    let mut worker = Worker {
        id,
        link,
        context,
        shared: shared.clone(),
        limits,
        tcp: HashMap::new(),
        half_open_tcp: 0,
        udp: HashMap::new(),
        done,
        output,
        ready,
        transfers,
        timers: BTreeMap::new(),
        blocked: BTreeMap::new(),
        blocked_seq: 0,
        pool: pool.clone(),
        arena: crate::storage::PacketArena::with_pool(pool),
        generation: 0,
        stopping: false,
        stats: Statistics {
            queue: id,
            received_packets: 0,
            received_bytes: 0,
            forwarded_packets: 0,
            processed_packets: 0,
            capacity_drops: 0,
            forwarding_drops: 0,
        },
    };
    let mut decoder = Decoder::new(shared.reassembly.clone());
    let mut buffer = crate::ReceiveBuffer::default();
    let mut turns = 0;
    let mut reported_drained = false;

    let writable = worker.output.clone();
    let expiry_sleep = tokio::time::sleep_until(Instant::now());
    let tcp_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(expiry_sleep, tcp_sleep);
    let mut armed_expiry: Option<Instant> = None;
    let mut armed_tcp: Option<Instant> = None;

    loop {
        if worker.stopping && worker.tcp.is_empty() && !reported_drained {
            let _ = shared.drained.send(id);
            reported_drained = true;
        }
        turns += 1;
        if turns >= 64 {
            tokio::task::yield_now().await;
            turns = 0;
        }
        let expiry = decoder.deadline();
        if expiry != armed_expiry {
            armed_expiry = expiry;
            if let Some(at) = expiry {
                expiry_sleep.as_mut().reset(at);
            }
        }
        let tcp_deadline = worker.timers.first_key_value().map(|(&(at, _), _)| at);
        if tcp_deadline != armed_tcp {
            armed_tcp = tcp_deadline;
            if let Some(at) = tcp_deadline {
                tcp_sleep.as_mut().reset(at);
            }
        }
        let blocked = worker.next_blocked();
        let event = tokio::select! {
            _ = shared.stop.cancelled() => return Ok(()),
            Ok(()) = pressure.changed() => {
                let now = Instant::now();
                // Prefer orphan storage, then recover enough room for a fresh
                // ingress batch instead of thrashing at the allocation limit.
                for _ in 0..32 {
                    if !shared.reassembly.needs_headroom(now) { break; }
                    if shared.fragments.discard_oldest_pending(id) { continue; }
                    let Some(binding) = decoder.discard_oldest() else { break; };
                    shared.fragments.settle(&binding, &decoder, now);
                }
                continue;
            },
            _ = worker.context.stopping.cancelled(), if !worker.stopping => {
                worker.begin_stopping();
                continue;
            },
            Some((flow, generation)) = completed.recv() => {
                if worker.udp.get(&flow).is_some_and(|e| e.generation == generation) {
                    worker.remove_udp(&flow);
                }
                continue;
            },
            () = &mut expiry_sleep, if armed_expiry.is_some() => {
                armed_expiry = None;
                decoder.expire(Instant::now());
                continue;
            },
            Some(transfer) = transfer_events.recv() => {
                if let Some(entry) = worker.udp.get_mut(&transfer.flow).filter(|entry| entry.generation == transfer.generation && !entry.scope.is_closed()) {
                    entry.direct = Some(crate::udp_direct::Direct::new(transfer, worker.ready.clone()));
                    entry.packets = None;
                }
                continue;
            },
            Some(id) = runnable.recv() => {
                let now = Instant::now();
                worker.drive(id, now);
                // One UDP readiness event can consume a full batch. Let the
                // independent writer drain it before another batch monopolizes
                // this executor; ordinary TCP readiness drains up to 32 items.
                if matches!(id, FlowId::Udp(_, _)) {
                    tokio::task::yield_now().await;
                } else {
                    for _ in 0..31 {
                        let Ok(next) = runnable.try_recv() else {
                            break;
                        };
                        worker.drive(next, now);
                        turns += 1;
                        if matches!(next, FlowId::Udp(_, _)) {
                            tokio::task::yield_now().await;
                            break;
                        }
                    }
                }
                continue;
            },
            () = &mut tcp_sleep, if armed_tcp.is_some() => {
                armed_tcp = None;
                if let Some(((at, generation), flow)) = worker.timers.pop_first() {
                    let now = Instant::now();
                    debug_assert!(at <= now);
                    worker.drive(FlowId::Tcp(flow, generation), now);
                }
                continue;
            },
            permit = writable.reserve(blocked.map_or(0, |(_, bytes)| bytes)), if blocked.is_some() => {
                drop(permit?);
                if let Some(id) = worker.pop_blocked() {
                    worker.drive(id, Instant::now());
                }
                continue;
            },
            event = async {
                // Neither forwarded traffic nor a busy kernel queue gets priority.
                tokio::select! {
                    Some(forwarded) = inbox.recv() => Ok(Input::Forwarded(forwarded)),
                    len = poll_fn(|cx| device.poll_frame(cx, &mut buffer)) => len.map(Input::Read),
                }
            } => event?,
        };

        let now = Instant::now();
        match event {
            Input::Forwarded(forwarded) => {
                worker.forwarded(forwarded, &mut decoder, now)?;
                // Use the same batch budget as kernel ingress. Processing one
                // forwarded frame against 32 local frames can starve reassembly.
                for _ in 0..31 {
                    let Ok(forwarded) = inbox.try_recv() else {
                        break;
                    };
                    worker.forwarded(forwarded, &mut decoder, now)?;
                    turns += 1;
                }
            }
            Input::Read(frame) => {
                worker.frame(frame, &mut decoder, now)?;
                // Drain only frames already readable. Native UDP can then submit
                // a batch instead of scheduling one socket send per input frame.
                for _ in 0..31 {
                    let next =
                        poll_fn(|cx| std::task::Poll::Ready(device.poll_frame(cx, &mut buffer)))
                            .await;
                    match next {
                        std::task::Poll::Ready(frame) => {
                            worker.frame(frame?, &mut decoder, now)?;
                            turns += 1;
                        }
                        std::task::Poll::Pending => break,
                    }
                }
            }
        }
    }
}
