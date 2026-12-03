//! Bind IP datagrams to their transport worker when the offset-zero fragment arrives.
//! Earlier fragments retain their receive blocks under the shared reassembly budget.
use crate::{
    Received,
    packet::{FragmentKey, REASSEMBLY_LIFETIME},
    reassembly::{Lease, Limits},
};
use ahash::AHashMap as HashMap;
use std::{
    mem::size_of,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{sync::Notify, time::Instant};

const MAX_PENDING_FRAGMENTS: usize = 128;
const MAX_ENTRIES_PER_SHARD: usize = 1024;
const MAX_IPV6_IDENTITIES_PER_SHARD: usize = 1024;

pub(crate) struct Binding {
    pub key: FragmentKey,
    pub expires: Instant,
    shard: usize,
    active: AtomicBool,
    /// Set when an IPv6 fragment identity is poisoned (e.g. overlapping or
    /// conflicting transport headers, including ICMPv6), regardless of worker
    /// delivery order.
    rejected: AtomicBool,
    _lease: Lease,
}

impl Binding {
    pub fn active(&self, now: Instant) -> bool {
        now < self.expires && self.active.load(Ordering::Acquire)
    }

    pub fn reject(&self) -> bool {
        !self.rejected.swap(true, Ordering::AcqRel)
    }

    pub fn is_rejected(&self) -> bool {
        self.rejected.load(Ordering::Acquire)
    }
}

pub(crate) struct Pending {
    pub frames: Vec<Received>,
    retained: usize,
    // This lease follows the batch through forwarding and decoder consumption.
    lease: Lease,
}

impl Pending {
    fn push(&mut self, frame: Received, now: Instant) -> bool {
        debug_assert!(frame.allocation_size >= frame.bytes.len());
        if self.frames.len() >= MAX_PENDING_FRAGMENTS {
            return false;
        }
        let retained = self.retained + frame.allocation_size;
        if self.frames.len() == self.frames.capacity() {
            let exact = self.frames.len() + 1;
            let step = if self.frames.capacity() == 0 {
                4
            } else {
                (self.frames.capacity() * 2).min(MAX_PENDING_FRAGMENTS)
            };
            let target = if step > exact
                && self
                    .lease
                    .try_resize(retained + step * size_of::<Received>(), now)
            {
                step
            } else if self
                .lease
                .resize(retained + exact * size_of::<Received>(), now)
            {
                exact
            } else {
                return false;
            };
            self.frames.reserve_exact(target - self.frames.len());
            if self.frames.capacity() > target
                && !self.lease.resize(
                    retained + self.frames.capacity() * size_of::<Received>(),
                    now,
                )
            {
                return false;
            }
        } else if !self.lease.resize(
            retained + self.frames.capacity() * size_of::<Received>(),
            now,
        ) {
            return false;
        }
        self.retained = retained;
        self.frames.push(frame);
        true
    }

    fn size(&self) -> usize {
        self.retained + self.frames.capacity() * size_of::<Received>()
    }
}

pub(crate) struct Delivery {
    pub owner: usize,
    pub binding: Arc<Binding>,
    pub frame: Received,
    pub pending: Option<Pending>,
}

impl Delivery {
    pub fn size(&self) -> usize {
        self.frame.allocation_size + self.pending.as_ref().map_or(0, Pending::size)
    }
}

struct Entry {
    binding: Arc<Binding>,
    owner: Option<usize>,
    pending: Option<Pending>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // Queued fragments must not resurrect this datagram after completion,
        // expiry or admission failure, even if its fragment ID is reused.
        self.binding.active.store(false, Ordering::Release);
    }
}

const ENTRY_BYTES: usize =
    size_of::<(FragmentKey, Entry)>() + size_of::<Binding>() + 2 * size_of::<usize>();

#[derive(Default)]
struct Shard {
    entries: HashMap<FragmentKey, Entry>,
    /// Number of active IPv6 entries in `entries`. Together with `rejected`,
    /// total IPv6 fragment identities per shard are bounded by
    /// `max_ipv6_identities`, so poisoning converts an active entry into a
    /// compact rejection in place and never evicts live RFC 5722 rejections
    /// before their original expiry.
    active_ipv6: usize,
    next_expiry: Option<Instant>,
    rejected: HashMap<FragmentKey, Instant>,
    next_rejected_expiry: Option<Instant>,
}

impl Shard {
    fn insert_entry(&mut self, key: FragmentKey, entry: Entry) {
        let replaced = self.entries.insert(key, entry);
        debug_assert!(replaced.is_none());
        if key.is_ipv6() {
            self.active_ipv6 += 1;
        }
    }

    fn remove_entry(&mut self, key: &FragmentKey) -> Option<Entry> {
        let entry = self.entries.remove(key)?;
        if key.is_ipv6() {
            debug_assert!(self.active_ipv6 > 0);
            self.active_ipv6 -= 1;
        }
        if self.entries.is_empty() {
            self.next_expiry = None;
        }
        Some(entry)
    }

    fn is_rejected(&mut self, key: &FragmentKey, now: Instant) -> bool {
        let Some(&expires) = self.rejected.get(key) else {
            return false;
        };
        if expires <= now {
            self.expire(now);
            return false;
        }
        true
    }

    fn record_rejected(&mut self, key: FragmentKey, expires: Instant, now: Instant) -> bool {
        if !key.is_ipv6() || expires <= now || self.rejected.contains_key(&key) {
            return false;
        }
        self.rejected.insert(key, expires);
        let earlier = self.next_rejected_expiry.is_none_or(|at| expires < at);
        if earlier {
            self.next_rejected_expiry = Some(expires);
        }
        earlier
    }

    fn next_deadline(&self) -> Option<Instant> {
        let active = if self.entries.is_empty() {
            None
        } else {
            self.next_expiry
        };
        let rejected = if self.rejected.is_empty() {
            None
        } else {
            self.next_rejected_expiry
        };
        match (active, rejected) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|at| at <= now) {
            self.entries.retain(|key, entry| {
                let keep = entry.binding.expires > now;
                if !keep && key.is_ipv6() {
                    debug_assert!(self.active_ipv6 > 0);
                    self.active_ipv6 -= 1;
                }
                keep
            });
            self.next_expiry = self
                .entries
                .values()
                .map(|entry| entry.binding.expires)
                .min();
        }
        if self.next_rejected_expiry.is_some_and(|at| at <= now) {
            self.rejected.retain(|_, &mut expires| expires > now);
            self.next_rejected_expiry = self.rejected.values().copied().min();
        }
    }
}

pub(crate) struct Routes {
    shards: Vec<Mutex<Shard>>,
    limits: Limits,
    max_entries: usize,
    max_ipv6_identities: usize,
    changed: Notify,
}

impl Routes {
    pub fn new(count: usize, limits: Limits) -> Self {
        Self::with_caps(
            count,
            limits,
            MAX_ENTRIES_PER_SHARD,
            MAX_IPV6_IDENTITIES_PER_SHARD,
        )
    }

    pub(crate) fn with_caps(
        count: usize,
        limits: Limits,
        max_entries: usize,
        max_ipv6_identities: usize,
    ) -> Self {
        debug_assert!(count > 0);
        Self {
            shards: (0..count).map(|_| Mutex::new(Shard::default())).collect(),
            limits,
            max_entries,
            max_ipv6_identities,
            changed: Notify::new(),
        }
    }

    fn lock(&self, shard: usize) -> MutexGuard<'_, Shard> {
        debug_assert!(shard < self.shards.len());
        #[expect(
            clippy::expect_used,
            reason = "only internal routing/accounting runs under this shard lock; poisoning is fatal"
        )]
        self.shards[shard]
            .lock()
            .expect("fragment routing poisoned")
    }

    /// Determining the owner and taking pending chunks share one lock. Later
    /// fragments may overtake this delivery; the local decoder accepts disorder.
    /// Unsupported protocols pass `admit_new = false` so they never open orphan
    /// entries, while still delivering conflicts to existing IPv6 identities.
    pub fn route(
        &self,
        shard: usize,
        key: FragmentKey,
        first_owner: Option<usize>,
        admit_new: bool,
        frame: Received,
        now: Instant,
    ) -> Option<Delivery> {
        let mut state = self.lock(shard);
        state.expire(now);

        if key.is_ipv6() && state.is_rejected(&key, now) {
            return None;
        }

        if !state.entries.contains_key(&key) {
            if !admit_new || state.entries.len() >= self.max_entries {
                return None;
            }
            if key.is_ipv6() && state.active_ipv6 + state.rejected.len() >= self.max_ipv6_identities
            {
                return None;
            }
            let lease = self.limits.reserve(ENTRY_BYTES, now)?;
            let expires = now + REASSEMBLY_LIFETIME;
            state.insert_entry(
                key,
                Entry {
                    binding: Arc::new(Binding {
                        key,
                        expires,
                        shard,
                        active: AtomicBool::new(true),
                        rejected: AtomicBool::new(false),
                        _lease: lease,
                    }),
                    owner: None,
                    pending: None,
                },
            );
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            if state.next_expiry.is_none_or(|at| expires < at) {
                state.next_expiry = Some(expires);
                // Notify stores a permit if the endpoint has not started waiting.
                self.changed.notify_one();
            }
        }

        if !admit_new {
            // An unsupported-protocol fragment (ICMPv6) shares this IPv6 identity
            // with an admitted TCP/UDP entry: drop the active entry and its lease
            // immediately, convert its reserved slot into a compact rejection,
            // and notify the owner if partial state already exists.
            #[expect(
                clippy::expect_used,
                reason = "missing-key branch above returns early when !admit_new"
            )]
            let entry = state.remove_entry(&key).expect("fragment route entry");
            let newly_rejected = entry.binding.reject();
            if state.record_rejected(key, entry.binding.expires, now) {
                self.changed.notify_one();
            }
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            return newly_rejected
                .then_some(entry.owner)
                .flatten()
                .map(|owner| Delivery {
                    owner,
                    binding: entry.binding.clone(),
                    frame: Received::new(bytes::Bytes::new(), 0),
                    pending: None,
                });
        }

        #[expect(
            clippy::expect_used,
            reason = "key was found or inserted above under the same shard lock"
        )]
        if state
            .entries
            .get(&key)
            .expect("fragment route entry")
            .binding
            .is_rejected()
        {
            #[expect(
                clippy::expect_used,
                reason = "entry presence was checked immediately above under the same lock"
            )]
            let entry = state.remove_entry(&key).expect("fragment route entry");
            if state.record_rejected(key, entry.binding.expires, now) {
                self.changed.notify_one();
            }
            debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
            return None;
        }

        #[expect(
            clippy::expect_used,
            reason = "entry remains present under the same shard lock"
        )]
        let entry = state.entries.get_mut(&key).expect("fragment route entry");
        if entry.owner.is_none() {
            entry.owner = first_owner;
        }
        if let Some(owner) = entry.owner {
            return Some(Delivery {
                owner,
                binding: entry.binding.clone(),
                frame,
                pending: entry.pending.take(),
            });
        }

        let pending = match entry.pending.as_mut() {
            Some(pending) => pending,
            None => entry.pending.insert(Pending {
                frames: Vec::new(),
                retained: 0,
                lease: self.limits.reserve(0, now)?,
            }),
        };
        if !pending.push(frame, now) {
            state.remove_entry(&key);
        }
        None
    }

    /// Reconcile a binding's route entry after decoder processing or eviction:
    /// move rejected IPv6 identities into the compact rejection table, or remove
    /// entries no longer retained by `decoder`.
    pub fn settle(&self, binding: &Arc<Binding>, decoder: &crate::packet::Decoder, now: Instant) {
        if binding.is_rejected() {
            self.reject(binding, now);
        } else if !decoder.retains(binding) {
            self.finish(binding);
        }
    }

    fn finish(&self, binding: &Arc<Binding>) {
        let mut state = self.lock(binding.shard);
        if state
            .entries
            .get(&binding.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.binding, binding))
        {
            state.remove_entry(&binding.key);
        }
    }

    /// Retire an active binding into the compact RFC 5722 rejection table,
    /// converting its reserved IPv6 slot in place and releasing its lease.
    fn reject(&self, binding: &Arc<Binding>, now: Instant) {
        let mut state = self.lock(binding.shard);
        state.expire(now);
        binding.reject();
        let removed = state
            .entries
            .get(&binding.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.binding, binding))
            && state.remove_entry(&binding.key).is_some();
        if removed && state.record_rejected(binding.key, binding.expires, now) {
            self.changed.notify_one();
        }
        debug_assert!(state.active_ipv6 + state.rejected.len() <= self.max_ipv6_identities);
    }

    /// Orphans have no decoder owner yet. Reclaim their oldest retained batch
    /// separately when the shared budget signals pressure.
    pub fn discard_oldest_pending(&self, shard: usize) -> bool {
        let mut state = self.lock(shard);
        let key = state
            .entries
            .iter()
            .filter(|(_, entry)| entry.pending.is_some())
            .min_by_key(|(_, entry)| entry.binding.expires)
            .map(|(key, _)| *key);
        if let Some(key) = key {
            state.remove_entry(&key);
            true
        } else {
            false
        }
    }

    /// Polled by the endpoint supervisor so orphan fragments expire even when
    /// every receive worker is idle. No periodic scan or extra runtime is needed.
    pub async fn expire(&self) {
        loop {
            let next = self
                .shards
                .iter()
                .enumerate()
                .filter_map(|(index, _)| self.lock(index).next_deadline())
                .min();
            tokio::select! {
                _ = self.changed.notified() => {},
                _ = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let now = Instant::now();
                    for index in 0..self.shards.len() {
                        self.lock(index).expire(now);
                    }
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::{self, Decoder, Packet, RouteKey},
        tests::{flow, segment},
        udp,
    };
    use bytes::Bytes;
    use smoltcp::wire::*;
    use std::{sync::Barrier, time::Duration};

    fn received(bytes: impl Into<Bytes>) -> Received {
        let bytes = bytes.into();
        let len = bytes.len();
        Received::new(bytes, len)
    }

    fn frames(ipv6: bool, tcp: bool) -> Vec<Bytes> {
        let flow = flow(ipv6);
        if !tcp {
            return udp::Encoder::new(1280)
                .encode(flow.source, flow.destination, &[7; 2500])
                .unwrap();
        }
        let packet = segment(flow, 100, None, TcpControl::Syn, &[7; 2500]).bytes;
        let header = if ipv6 { 40 } else { 20 };
        let parts: Vec<_> = packet[header..].chunks(1024).collect();
        parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                let mut bytes = packet[..header].to_vec();
                if ipv6 {
                    bytes.extend_from_slice(&[6, 0]);
                    bytes.extend_from_slice(
                        &(((index * 1024) | usize::from(index + 1 < parts.len())) as u16)
                            .to_be_bytes(),
                    );
                    bytes.extend_from_slice(&42u32.to_be_bytes());
                    bytes.extend_from_slice(part);
                    let mut ip = Ipv6Packet::new_unchecked(&mut bytes);
                    ip.set_next_header(IpProtocol::Ipv6Frag);
                    ip.set_payload_len((8 + part.len()) as u16);
                } else {
                    bytes.extend_from_slice(part);
                    let mut ip = Ipv4Packet::new_unchecked(&mut bytes);
                    ip.set_total_len((header + part.len()) as u16);
                    ip.set_ident(42);
                    ip.set_dont_frag(false);
                    ip.set_more_frags(index + 1 < parts.len());
                    ip.set_frag_offset((index * 1024) as u16);
                    ip.fill_checksum();
                }
                Bytes::from(bytes)
            })
            .collect()
    }

    fn route(routes: &Routes, frame: Received, now: Instant) -> Option<Delivery> {
        let parsed = packet::parse(&frame.bytes).unwrap();
        let RouteKey::Fragment(key) = parsed.route().unwrap() else {
            panic!("fragment required")
        };
        let owner = parsed.first_route().map(|_| 1);
        routes.route(0, key, owner, parsed.is_supported_transport(), frame, now)
    }

    fn decode(
        routes: &Routes,
        decoder: &mut Decoder,
        mut delivery: Delivery,
        now: Instant,
    ) -> Vec<Packet<'static>> {
        assert_eq!(delivery.owner, 1);
        let mut result = Vec::new();
        let mut consume = |frame: Received| {
            if let Some(packet) = decoder.decode_fragment(&frame.bytes, now, &delivery.binding) {
                result.push(packet.into_owned());
            }
            routes.settle(&delivery.binding, decoder, now);
        };
        if let Some(pending) = &mut delivery.pending {
            for frame in pending.frames.drain(..) {
                consume(frame);
            }
        }
        drop(delivery.pending);
        consume(delivery.frame);
        result
    }

    #[test]
    fn first_fragment_binds_tcp_and_udp_with_concurrent_out_of_order_arrivals() {
        for ipv6 in [false, true] {
            for tcp in [false, true] {
                for _ in 0..16 {
                    let limits = Limits::default();
                    let routes = Routes::new(2, limits.clone());
                    let frames = frames(ipv6, tcp);
                    let barrier = Barrier::new(frames.len());
                    let now = Instant::now();
                    let deliveries = std::thread::scope(|scope| {
                        let handles: Vec<_> = frames
                            .into_iter()
                            .map(|frame| {
                                let (routes, barrier) = (&routes, &barrier);
                                scope.spawn(move || {
                                    barrier.wait();
                                    route(routes, received(frame.to_vec()), now)
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .filter_map(|thread| thread.join().unwrap())
                            .collect::<Vec<_>>()
                    });
                    let mut decoder = Decoder::new(limits);
                    let packets: Vec<_> = deliveries
                        .into_iter()
                        .rev()
                        .flat_map(|delivery| decode(&routes, &mut decoder, delivery, now))
                        .collect();
                    assert_eq!(packets.len(), 1);
                    if tcp {
                        let (actual, repr) = packets[0].tcp().unwrap();
                        assert_eq!(actual, flow(ipv6));
                        assert_eq!(repr.control, TcpControl::Syn);
                        assert_eq!(repr.payload, [7; 2500]);
                    } else {
                        assert_eq!(packets[0].udp().unwrap(), (flow(ipv6), &[7; 2500][..]));
                    }
                }
            }
        }
    }

    #[test]
    fn orphan_chunks_move_without_copy_and_reassembly_keeps_the_original_deadline() {
        let limits = Limits::default();
        let routes = Routes::new(2, limits.clone());
        let frames = frames(true, false);
        let now = Instant::now();
        let tail = received(frames[2].to_vec());
        let pointer = tail.bytes.as_ptr();
        assert!(route(&routes, tail, now).is_none());
        let delivery = route(
            &routes,
            received(frames[0].to_vec()),
            now + Duration::from_secs(59),
        )
        .unwrap();
        assert_eq!(
            delivery.pending.as_ref().unwrap().frames[0].bytes.as_ptr(),
            pointer
        );
        assert_eq!(delivery.binding.expires, now + REASSEMBLY_LIFETIME);
        let mut decoder = Decoder::new(limits);
        assert!(
            decode(
                &routes,
                &mut decoder,
                delivery,
                now + Duration::from_secs(59)
            )
            .is_empty()
        );
        assert_eq!(decoder.deadline(), Some(now + REASSEMBLY_LIFETIME));
        decoder.expire(now + REASSEMBLY_LIFETIME);
        assert_eq!(decoder.deadline(), None);
        // An ID reused after expiry cannot complete with the old tail.
        let delivery = route(
            &routes,
            received(frames[0].to_vec()),
            now + REASSEMBLY_LIFETIME,
        )
        .unwrap();
        assert!(decode(&routes, &mut decoder, delivery, now + REASSEMBLY_LIFETIME).is_empty());
        let delivery = route(
            &routes,
            received(frames[1].to_vec()),
            now + REASSEMBLY_LIFETIME,
        )
        .unwrap();
        assert!(decode(&routes, &mut decoder, delivery, now + REASSEMBLY_LIFETIME).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_admission_charges_storage_and_releases_on_expiry_or_pressure() {
        for reclaim in [false, true] {
            let allowance = 4096;
            let limits = Limits::new(allowance);
            let routes = Routes::new(2, limits.clone());
            let frames = frames(false, false);
            let now = Instant::now();
            // A short view can retain a much larger allocation.
            let mut block = vec![0; allowance];
            block[..frames[1].len()].copy_from_slice(&frames[1]);
            let frame = Received::new(Bytes::from(block).slice(..frames[1].len()), allowance);
            assert!(route(&routes, frame, now).is_none());
            assert!(limits.reserve(allowance, now).is_some());

            assert!(route(&routes, received(frames[1].to_vec()), now).is_none());
            assert!(limits.reserve(allowance, now).is_none());
            if reclaim {
                for shard in 0..2 {
                    routes.discard_oldest_pending(shard);
                }
                assert_eq!(Instant::now(), now);
            } else {
                routes.expire().await;
                assert_eq!(Instant::now(), now + REASSEMBLY_LIFETIME);
            }
            assert!(limits.reserve(allowance, Instant::now()).is_some());
        }
    }

    #[test]
    fn queued_old_fragments_cannot_poison_a_reused_id() {
        let limits = Limits::default();
        let routes = Routes::new(2, limits.clone());
        let mut decoder = Decoder::new(limits);
        let frames = frames(true, false);
        let now = Instant::now();
        let first = route(&routes, received(frames[0].to_vec()), now).unwrap();
        let stale = route(&routes, received(frames[0].to_vec()), now).unwrap();
        assert!(decode(&routes, &mut decoder, first, now).is_empty());
        let mut packets = Vec::new();
        for frame in &frames[1..] {
            let delivery = route(&routes, received(frame.to_vec()), now).unwrap();
            packets.extend(decode(&routes, &mut decoder, delivery, now));
        }
        assert_eq!(packets.len(), 1);
        let first = route(&routes, received(frames[0].to_vec()), now).unwrap();
        assert!(!Arc::ptr_eq(&stale.binding, &first.binding));
        assert!(decode(&routes, &mut decoder, first, now).is_empty());
        assert!(decode(&routes, &mut decoder, stale, now).is_empty());
        let mut packets = Vec::new();
        for frame in &frames[1..] {
            let delivery = route(&routes, received(frame.to_vec()), now).unwrap();
            packets.extend(decode(&routes, &mut decoder, delivery, now));
        }
        assert_eq!(packets.len(), 1);
    }

    #[test]
    fn conflicting_ipv6_first_headers_share_one_poisoned_binding() {
        let limits = Limits::default();
        let routes = Routes::new(2, limits.clone());
        let mut decoder = Decoder::new(limits);
        let frames = frames(true, false);
        let now = Instant::now();
        let first = route(&routes, received(frames[0].to_vec()), now).unwrap();
        let binding = first.binding.clone();
        assert!(decode(&routes, &mut decoder, first, now).is_empty());
        let mut conflicting = frames[0].to_vec();
        conflicting[40] = 6;
        let parsed = packet::parse(&conflicting).unwrap();
        let RouteKey::Fragment(key) = parsed.route().unwrap() else {
            panic!("fragment required")
        };
        let conflicting = routes
            .route(
                0,
                key,
                Some(0),
                parsed.is_supported_transport(),
                received(conflicting),
                now,
            )
            .unwrap();
        assert_eq!(conflicting.owner, 1);
        assert!(Arc::ptr_eq(&binding, &conflicting.binding));
        assert!(decode(&routes, &mut decoder, conflicting, now).is_empty());
        assert!(binding.is_rejected());
        assert!(!decoder.retains(&binding));
        for frame in &frames[1..] {
            assert!(
                route(&routes, received(frame.to_vec()), now).is_none(),
                "rejected IPv6 identity must drop subsequent fragments at routing"
            );
        }
        assert!(
            route(
                &routes,
                received(frames[0].to_vec()),
                now + Duration::from_secs(59)
            )
            .is_none()
        );
        // After the original 60s lifetime expires, the fragment ID is reusable.
        let reused = route(
            &routes,
            received(frames[0].to_vec()),
            now + REASSEMBLY_LIFETIME,
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&binding, &reused.binding));
    }

    #[tokio::test(start_paused = true)]
    async fn new_orphan_after_clean_completion_wakes_expire_and_releases_storage() {
        let allowance = 4096;
        let limits = Limits::new(allowance);
        let routes = Routes::new(1, limits.clone());
        let mut decoder = Decoder::new(limits.clone());
        let first_set = frames(false, false);
        let now = Instant::now();

        // Complete a full datagram cleanly at t = 0, emptying the shard.
        let mut completed = Vec::new();
        for frame in &first_set {
            if let Some(delivery) = route(&routes, received(frame.to_vec()), now) {
                completed.extend(decode(&routes, &mut decoder, delivery, now));
            }
        }
        assert_eq!(completed.len(), 1);
        assert!(limits.reserve(allowance, now).is_some());

        // Poll `expire()` once so it observes an empty shard and waits on `changed`.
        let mut expiring = Box::pin(routes.expire());
        assert!(futures_util::poll!(expiring.as_mut()).is_pending());

        // Before the old 60s deadline elapses, a new orphan fragment arrives.
        tokio::time::advance(Duration::from_secs(1)).await;
        let orphan_at = Instant::now();
        let second_set = frames(false, false);
        assert!(route(&routes, received(second_set[1].to_vec()), orphan_at).is_none());
        assert!(limits.reserve(allowance, orphan_at).is_none());

        // `Routes::expire()` must wake on the new orphan's deadline and evict it.
        tokio::time::timeout(REASSEMBLY_LIFETIME + Duration::from_secs(5), expiring)
            .await
            .expect("Routes::expire stalled on stale next_expiry");
        assert_eq!(Instant::now(), orphan_at + REASSEMBLY_LIFETIME);
        assert!(limits.reserve(allowance, Instant::now()).is_some());
    }
}
