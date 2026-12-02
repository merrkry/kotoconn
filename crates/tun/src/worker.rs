use crate::{
    PacketReceive,
    packet::{self, Decoder, FlowId, FlowKey, Packet, ReassemblyLimits, RouteKey},
    tcp,
    transmit::Transmit,
    udp,
};
use ahash::{AHashMap as HashMap, RandomState};
use anyhow::Result;
#[cfg(test)]
use bytes::Bytes;
use kotoconn_protocol::{self as p, Scope, ServerContext, queue};
use smoltcp::wire::{IpProtocol, TcpControl};
use std::{collections::BTreeMap, future::poll_fn, sync::Arc};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

pub(crate) struct Shared {
    pub drained: mpsc::UnboundedSender<usize>,
    pub hash: RandomState,
    pub inboxes: Vec<queue::Sender<Forwarded>>,
    pub reassembly: ReassemblyLimits,
    pub fragments: crate::fragments::Routes,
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

struct TcpEntry {
    connection: tcp::Connection,
    generation: u64,
    deadline: Option<Instant>,
    blocked: u64,
    _tracking: p::WorkGuard,
}

struct UdpEntry {
    packets: Option<queue::Sender<p::Packet>>,
    scope: Scope,
    generation: u64,
    direct: Option<crate::udp_direct::Direct>,
    blocked: u64,
}

impl Drop for UdpEntry {
    fn drop(&mut self) {
        self.scope.close();
    }
}

struct Completion {
    tx: mpsc::UnboundedSender<(FlowKey, u64)>,
    flow: FlowKey,
    generation: u64,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.tx.send((self.flow, self.generation));
    }
}

struct Worker {
    id: usize,
    link: tcp::Link,
    context: ServerContext,
    shared: Arc<Shared>,
    tcp: HashMap<FlowKey, TcpEntry>,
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

    fn drive(&mut self, id: FlowId, now: Instant) {
        match id {
            FlowId::Udp(flow, generation) => {
                let Some(entry) = self
                    .udp
                    .get_mut(&flow)
                    .filter(|entry| entry.generation == generation)
                else {
                    return;
                };
                if entry.direct.is_none() {
                    return;
                }
                let old_blocked = std::mem::take(&mut entry.blocked);
                self.clear_blocked(old_blocked);
                // SAFETY: `entry` and `entry.direct` were checked above.
                let entry = self.udp.get_mut(&flow).expect("live UDP entry");
                let progress = if entry.scope.is_closed() {
                    crate::udp_direct::Progress::Closed
                } else {
                    entry
                        .direct
                        .as_mut()
                        .expect("direct UDP")
                        .poll(&self.output)
                };
                match progress {
                    crate::udp_direct::Progress::Idle => {}
                    crate::udp_direct::Progress::Blocked(bytes) => {
                        let seq = self.next_blocked_seq();
                        // SAFETY: `entry` was just looked up and not removed.
                        self.udp.get_mut(&flow).expect("live UDP entry").blocked = seq;
                        self.blocked.insert(seq, (id, bytes));
                    }
                    crate::udp_direct::Progress::Closed => {
                        self.udp.remove(&flow);
                    }
                }
            }
            FlowId::Tcp(flow, generation) => {
                let Some(entry) = self
                    .tcp
                    .get_mut(&flow)
                    .filter(|e| e.generation == generation)
                else {
                    return;
                };
                if let Some(at) = entry.deadline.take() {
                    self.timers.remove(&(at, generation));
                }
                // Ingress or application readiness can supersede an output wait.
                // Remove its single blocked record immediately in O(log B).
                let old_blocked = std::mem::take(&mut entry.blocked);
                self.clear_blocked(old_blocked);

                // SAFETY: `entry` was just looked up and not removed.
                let entry = self.tcp.get_mut(&flow).expect("live TCP entry");
                entry.connection.begin_turn();
                match entry
                    .connection
                    .poll(now, self.stopping, &self.output, &mut self.arena)
                {
                    tcp::Progress::Idle(deadline) => {
                        entry.deadline = deadline;
                        if let Some(at) = deadline {
                            self.timers.insert((at, generation), flow);
                        }
                    }
                    tcp::Progress::Again => entry.connection.wake(),
                    tcp::Progress::Blocked(bytes) => {
                        let seq = self.next_blocked_seq();
                        // SAFETY: `entry` was just looked up and not removed.
                        self.tcp.get_mut(&flow).expect("live TCP entry").blocked = seq;
                        self.blocked.insert(seq, (id, bytes));
                    }
                    tcp::Progress::Closed => {
                        self.tcp.remove(&flow);
                    }
                }
            }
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
        if !decoder.retains(binding) && !binding.is_conflicted() {
            self.shared.fragments.finish(binding);
        }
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
        let backing = packet
            .owned_bytes()
            .or_else(|| frame.map(|frame| &frame.bytes));
        match packet.ip.next_header() {
            IpProtocol::Tcp => {
                let Some((flow, repr)) = packet.tcp_with_checksum(verified) else {
                    return Ok(());
                };
                let owner = self
                    .shared
                    .owner(RouteKey::Flow(u8::from(IpProtocol::Tcp), flow));
                if owner != self.id {
                    self.forward_packet(packet, owner);
                    return Ok(());
                }

                let mut initial_sequence = None;
                if !self.stopping
                    && repr.control == TcpControl::Syn
                    && repr.ack_number.is_none()
                    && let Some(entry) = self.tcp.get(&flow).filter(|e| e.connection.is_time_wait())
                {
                    // FIN and the next SYN can arrive in the same receive batch.
                    // Publish the old EOF before deciding whether it can retire.
                    self.drive(FlowId::Tcp(flow, entry.generation), now);
                    initial_sequence = self
                        .tcp
                        .get(&flow)
                        .and_then(|entry| entry.connection.reuse_sequence(&packet.ip, &repr));
                    if initial_sequence.is_some()
                        && let Some(entry) = self.tcp.remove(&flow)
                    {
                        if let Some(at) = entry.deadline {
                            self.timers.remove(&(at, entry.generation));
                        }
                        self.clear_blocked(entry.blocked);
                    }
                }

                if !self.tcp.contains_key(&flow) {
                    if repr.control != TcpControl::Syn || repr.ack_number.is_some() || self.stopping
                    {
                        let _ = tcp::reject(&mut self.arena, &self.output, &packet.ip, &repr);
                        return Ok(());
                    }

                    // SAFETY: IDs must never repeat while old completions may
                    // still be queued. Exhaustion must fail even in release.
                    debug_assert_ne!(
                        self.generation,
                        u64::MAX,
                        "TUN connection generation exhausted"
                    );
                    self.generation = self
                        .generation
                        .checked_add(1)
                        .expect("TUN connection generation exhausted");
                    let (mut connection, accepted) = tcp::Connection::new(
                        flow,
                        self.link,
                        self.ready.clone(),
                        self.generation,
                        self.pool.clone(),
                    )?;
                    if let Some(sequence) = initial_sequence {
                        connection.set_initial_sequence(sequence);
                    }
                    let session = self.context.scope.child();
                    let tracking = session.track()?;
                    let handler = self.context.handler.clone();
                    let admission_scope = session.clone();
                    session.spawn(async move {
                        let stream = accepted.await?;
                        handler
                            .tcp(
                                flow.source,
                                p::target(flow.destination),
                                Box::pin(stream),
                                admission_scope,
                            )
                            .await
                    })?;
                    self.tcp.insert(
                        flow,
                        TcpEntry {
                            connection,
                            generation: self.generation,
                            deadline: None,
                            blocked: 0,
                            _tracking: tracking,
                        },
                    );
                }

                // SAFETY: The flow was admitted above and only this worker mutates the map.
                self.tcp
                    .get_mut(&flow)
                    .expect("admitted TCP flow missing")
                    .connection
                    .input_owned(
                        &packet,
                        &repr,
                        backing.cloned(),
                        now,
                        &self.output,
                        &mut self.arena,
                    );
            }
            IpProtocol::Udp if !self.stopping => {
                let Some((flow, payload)) = packet.udp_with_checksum(verified) else {
                    return Ok(());
                };
                let owner = self
                    .shared
                    .owner(RouteKey::Flow(u8::from(IpProtocol::Udp), flow));
                if owner != self.id {
                    self.forward_packet(packet, owner);
                    return Ok(());
                }

                if self.udp.get(&flow).is_some_and(|e| e.scope.is_closed())
                    && let Some(entry) = self.udp.remove(&flow)
                {
                    self.clear_blocked(entry.blocked);
                }

                if !self.udp.contains_key(&flow) {
                    // SAFETY: IDs must never repeat while old completions may
                    // still be queued. Exhaustion must fail even in release.
                    debug_assert_ne!(
                        self.generation,
                        u64::MAX,
                        "TUN connection generation exhausted"
                    );
                    self.generation = self
                        .generation
                        .checked_add(1)
                        .expect("TUN connection generation exhausted");
                    let scope = self.context.scope.child();
                    let lifetime = p::UdpSession::new(scope.clone(), self.context.udp_idle_timeout);
                    let activity = lifetime.activity();
                    let (mut association, mut driver) = p::packet_pair(scope.clone());
                    association.session_activity = Some(activity.clone());
                    association.single_target = Some(p::target(flow.destination));
                    association.worker = Some(Arc::new(crate::udp_direct::Handoff {
                        flow,
                        generation: self.generation,
                        sender: self.transfers.clone(),
                        scope: scope.clone(),
                    }));
                    let packets = driver.tx.clone();
                    let replies = driver.take_receiver();
                    // The worker task owns association shutdown. Retain only the
                    // reply receiver so native handoff can free the ingress queue.
                    driver.disarm();
                    drop(driver);
                    let handler = self.context.handler.clone();
                    let output = self.output.clone();
                    let completion = Completion {
                        tx: self.done.clone(),
                        flow,
                        generation: self.generation,
                    };
                    let stopping = self.context.stopping.clone();
                    let reply_activity = activity.clone();
                    scope.spawn(async move {
                        let _completion = completion;
                        let replies = udp_replies(flow, replies, output, reply_activity);
                        lifetime
                            .run(async {
                                tokio::select! {
                                    _ = stopping.cancelled() => Ok(()),
                                    result = handler.udp(flow.source, association) => result,
                                    result = replies => result,
                                }
                            })
                            .await
                    })?;

                    self.udp.insert(
                        flow,
                        UdpEntry {
                            packets: Some(packets),
                            direct: None,
                            blocked: 0,
                            scope,
                            generation: self.generation,
                        },
                    );
                }

                // SAFETY: The flow was found or inserted above. Only
                // dispatch mutates this map; tasks only send completions.
                debug_assert!(self.udp.contains_key(&flow));
                let entry = self.udp.get_mut(&flow).expect("admitted UDP flow");
                let segment = frame
                    .and_then(|frame| frame.udp_segment_size)
                    .map(usize::from)
                    .unwrap_or(payload.len().max(1));
                // Empty UDP payloads are still one complete datagram.
                let mut parts = payload.chunks(segment).peekable();
                let mut first = true;
                while first || parts.peek().is_some() {
                    first = false;
                    let payload = parts.next().unwrap_or(&[]);
                    if let Some(direct) = &mut entry.direct {
                        let payload = backing
                            .and_then(|source| crate::storage::view(source, payload))
                            .unwrap_or_else(|| self.pool.copy(payload));
                        if !direct.enqueue(p::Packet {
                            target: p::target(flow.destination),
                            payload,
                        }) {
                            self.stats.capacity_drops += 1;
                        }
                        continue;
                    }
                    // SAFETY: Only this worker installs direct I/O and removes
                    // its old queue. The direct branch above handles that state.
                    let packets = entry.packets.as_ref().expect("queued UDP transport");
                    let Ok(permit) = packets.try_reserve(payload.len()) else {
                        self.stats.capacity_drops += 1;
                        return Ok(());
                    };
                    let payload = backing
                        .and_then(|source| crate::storage::view(source, payload))
                        .unwrap_or_else(|| self.pool.copy(payload));
                    permit.send(p::Packet {
                        target: p::target(flow.destination),
                        payload,
                    });
                }
            }
            _ => {}
        }
        self.stats.processed_packets += 1;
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
    link: tcp::Link,
    context: ServerContext,
    output: queue::Sender<Transmit>,
) -> Result<()> {
    let (done, mut completed) = mpsc::unbounded_channel();
    let mut pressure = shared.reassembly.pressure();
    let (ready, mut runnable) = mpsc::unbounded_channel();
    let (transfers, mut transfer_events) = mpsc::unbounded_channel();
    let pool = crate::pool::Pool::default();
    let mut worker = Worker {
        id,
        link,
        context,
        shared: shared.clone(),
        tcp: HashMap::new(),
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
                    if !binding.is_conflicted() {
                        shared.fragments.finish(&binding);
                    }
                }
                continue;
            },
            _ = worker.context.stopping.cancelled(), if !worker.stopping => {
                worker.stopping = true;
                for (_, entry) in worker.udp.drain() {
                    if entry.blocked != 0 {
                        worker.blocked.remove(&entry.blocked);
                    }
                }
                for entry in worker.tcp.values() {
                    entry.connection.wake();
                }
                worker.pool.trim();
                continue;
            },
            Some((flow, generation)) = completed.recv() => {
                if worker.udp.get(&flow).is_some_and(|e| e.generation == generation)
                    && let Some(entry) = worker.udp.remove(&flow)
                {
                    worker.clear_blocked(entry.blocked);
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

async fn udp_replies(
    flow: FlowKey,
    mut replies: queue::Receiver<p::Packet>,
    output: queue::Sender<Transmit>,
    activity: p::Activity,
) -> Result<()> {
    let mut batch = Vec::new();
    while replies.recv_many(&mut batch, 32).await != 0 {
        let mut pending = batch.drain(..).peekable();
        while let Some(packet) = pending.next() {
            let Ok(source) = p::socket_addr(&packet.target) else {
                continue;
            };
            let Some((source, destination)) = udp::reply_flow(flow, source) else {
                continue;
            };
            let mut bytes = packet.payload.len() + 48;
            let mut payload = vec![packet.payload];
            while let Some(next) = pending.peek() {
                if next.target != packet.target || bytes + next.payload.len() + 48 > 65536 {
                    break;
                }
                bytes += next.payload.len() + 48;
                // SAFETY: peek found this packet in the local receive batch.
                payload.push(pending.next().expect("peeked UDP reply").payload);
            }
            // Only this association waits for output capacity; shared ingress
            // keeps receiving other connections while the whole batch is pending.
            output
                .send(Transmit::Datagrams {
                    source,
                    destination,
                    payload,
                })
                .await?;
            activity.record();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::*;

    #[tokio::test(start_paused = true)]
    async fn partial_udp_reply_batch_refreshes_idle_before_capacity_wait() {
        let scope = Scope::new();
        let lifetime = p::UdpSession::new(scope.clone(), std::time::Duration::from_secs(10));
        let activity = lifetime.activity();
        let flow = FlowKey {
            source: "192.0.2.2:12345".parse().unwrap(),
            destination: "198.51.100.1:443".parse().unwrap(),
        };
        let (input, replies) =
            queue::channel(queue::INITIAL_BYTES, |p: &p::Packet| p.payload.len());
        for port in [443, 444] {
            input
                .send(p::Packet {
                    target: p::target(std::net::SocketAddr::new(flow.destination.ip(), port)),
                    payload: Bytes::from_static(b"x"),
                })
                .await
                .unwrap();
        }
        // One reply fits. The next target starts a separate batch and waits.
        let (output, mut transmitted) = queue::channel(49, Transmit::size);
        let mut running = Box::pin(lifetime.run(udp_replies(flow, replies, output, activity)));
        tokio::time::advance(std::time::Duration::from_secs(9)).await;
        assert!(futures_util::poll!(running.as_mut()).is_pending());

        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(futures_util::poll!(running.as_mut()).is_pending());
        tokio::time::advance(std::time::Duration::from_secs(9)).await;
        running.await.unwrap();
        assert!(scope.is_closed());

        let Transmit::Datagrams {
            source, payload, ..
        } = transmitted.try_recv().unwrap()
        else {
            panic!("expected the forwarded reply");
        };
        assert_eq!(source.port(), 443);
        assert_eq!(payload, vec![Bytes::from_static(b"x")]);
        assert!(matches!(transmitted.try_recv(), Err(queue::Error::Closed)));
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_blocked_handshake_replaces_its_wait_and_releases_it_on_close() {
        let context = crate::parallel_tests::context();
        let (output, mut packets) = queue::channel(512, Transmit::size);
        output
            .try_reserve(512)
            .unwrap()
            .send(Transmit::Packet(Bytes::from(vec![0; 256])));
        let (ready, _runnable) = mpsc::unbounded_channel();
        let (done, _completed) = mpsc::unbounded_channel();
        let (drained, _draining) = mpsc::unbounded_channel();
        let pool = crate::pool::Pool::default();
        let link = tcp::Link {
            mtu: 1280,
            gso: false,
        };
        let flow = FlowKey {
            source: "192.0.2.2:12345".parse().unwrap(),
            destination: "198.51.100.1:443".parse().unwrap(),
        };
        let (mut connection, accepted) =
            tcp::Connection::new(flow, link, ready.clone(), 1, pool.clone()).unwrap();
        let mut arena = crate::storage::PacketArena::with_pool(pool.clone());
        let syn = TcpRepr {
            src_port: flow.source.port(),
            dst_port: flow.destination.port(),
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(100),
            ack_number: None,
            window_len: 65535,
            window_scale: Some(7),
            max_seg_size: Some(1220),
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        let ip = IpRepr::new(
            flow.source.ip().into(),
            flow.destination.ip().into(),
            IpProtocol::Tcp,
            syn.buffer_len(),
            64,
        );
        connection.input(&ip, &syn, Instant::now(), &output, &mut arena);
        let entry = TcpEntry {
            connection,
            generation: 1,
            deadline: None,
            blocked: 0,
            _tracking: context.scope.track().unwrap(),
        };
        let mut worker = Worker {
            id: 0,
            link,
            context,
            shared: Arc::new(Shared {
                drained,
                hash: RandomState::new(),
                inboxes: vec![],
                reassembly: ReassemblyLimits::default(),
                fragments: crate::fragments::Routes::new(1, ReassemblyLimits::default()),
                stop: CancellationToken::new(),
            }),
            tcp: HashMap::from([(flow, entry)]),
            udp: HashMap::new(),
            done,
            output,
            ready,
            transfers: mpsc::unbounded_channel().0,
            timers: BTreeMap::new(),
            blocked: BTreeMap::new(),
            blocked_seq: 0,
            pool,
            arena,
            generation: 1,
            stopping: false,
            stats: Statistics {
                queue: 0,
                received_packets: 0,
                received_bytes: 0,
                forwarded_packets: 0,
                processed_packets: 0,
                capacity_drops: 0,
                forwarding_drops: 0,
            },
        };

        let now = Instant::now();
        worker.drive(FlowId::Tcp(flow, 1), now);
        let syn_cost = worker.next_blocked().unwrap().1;
        assert_eq!(worker.blocked.len(), 1);

        // Cancellation supersedes the pending SYN-ACK with a smaller reset.
        // The output queue remains full while another readiness event runs TCP.
        drop(accepted);
        worker.drive(FlowId::Tcp(flow, 1), now);
        assert_eq!(worker.blocked.len(), 1);
        assert!(worker.next_blocked().unwrap().1 < syn_cost);

        packets.try_recv().unwrap();
        worker.drive(FlowId::Tcp(flow, 1), now);
        assert!(worker.tcp.is_empty());
        assert!(worker.blocked.is_empty());
        let Transmit::Packet(bytes) = packets.try_recv().unwrap() else {
            panic!()
        };
        let packet = Decoder::default()
            .decode(&bytes, Instant::now())
            .unwrap()
            .into_owned();
        assert_eq!(packet.tcp().unwrap().1.control, TcpControl::Rst);
    }
}
