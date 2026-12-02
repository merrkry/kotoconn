//! Shared accounting for incomplete IP datagrams. Successful assemblies teach
//! the working set; expiry and malformed traffic cannot inflate its allowance.
use kotoconn_protocol::queue::{Capacity, INITIAL_BYTES};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use tokio::{sync::watch, time::Instant};

#[derive(Clone)]
pub(crate) struct Limits(Arc<Shared>);

struct Shared {
    base: Instant,
    used: AtomicUsize,
    target: AtomicUsize,
    next_refresh_ns: AtomicU64,
    capacity: Mutex<Capacity>,
    pressure: watch::Sender<()>,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(4 * INITIAL_BYTES)
    }
}

impl Limits {
    pub fn new(initial: usize) -> Self {
        let capacity = Capacity::new(initial);
        let base = capacity.epoch();
        let next_refresh_ns = Self::offset_ns(base, capacity.next_update());
        Self(Arc::new(Shared {
            base,
            used: AtomicUsize::new(0),
            target: AtomicUsize::new(initial),
            next_refresh_ns: AtomicU64::new(next_refresh_ns),
            capacity: Mutex::new(capacity),
            pressure: watch::channel(()).0,
        }))
    }

    pub fn pressure(&self) -> watch::Receiver<()> {
        self.0.pressure.subscribe()
    }

    pub fn needs_headroom(&self, now: Instant) -> bool {
        let target = self.refresh_target(now);
        self.0.used.load(Ordering::Acquire) > target - target / 4
    }

    fn lock(&self) -> MutexGuard<'_, Capacity> {
        // SAFETY: Only accounting operations run under this lock. Poisoning
        // makes the shared ownership totals unreliable and must stop processing.
        self.0
            .capacity
            .lock()
            .expect("reassembly accounting poisoned")
    }

    fn offset_ns(base: Instant, at: Instant) -> u64 {
        at.saturating_duration_since(base)
            .as_nanos()
            .min(u64::MAX as u128) as u64
    }

    fn sync_target(&self, capacity: &mut Capacity, now: Instant) -> usize {
        let target = capacity.target(now);
        let next_ns = Self::offset_ns(self.0.base, capacity.next_update());
        self.0.target.store(target, Ordering::Release);
        self.0.next_refresh_ns.store(next_ns, Ordering::Release);
        target
    }

    fn current_target(&self, now: Instant) -> usize {
        if Self::offset_ns(self.0.base, now) < self.0.next_refresh_ns.load(Ordering::Acquire) {
            self.0.target.load(Ordering::Acquire)
        } else {
            self.refresh_target(now)
        }
    }

    fn refresh_target(&self, now: Instant) -> usize {
        let mut capacity = self.lock();
        self.sync_target(&mut capacity, now)
    }

    fn try_reserve_delta(&self, delta: usize, limit: usize) -> bool {
        let mut current = self.0.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return false;
            };
            if next > limit {
                return false;
            }
            match self.0.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub fn reserve(&self, bytes: usize, now: Instant) -> Option<Lease> {
        let mut lease = Lease {
            limits: self.clone(),
            bytes: 0,
        };
        lease.resize(bytes, now).then_some(lease)
    }
}

pub(crate) struct Lease {
    limits: Limits,
    bytes: usize,
}

impl Lease {
    /// Opportunistically grow the reservation only while total usage stays in
    /// the lower half of the current allowance, so optional preallocation never
    /// crowds out actual arriving fragments or triggers pressure.
    pub fn try_resize_hint(&mut self, bytes: usize, now: Instant) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        let delta = bytes - self.bytes;
        let limit = self.limits.current_target(now) / 2;
        if self.limits.try_reserve_delta(delta, limit) {
            self.bytes = bytes;
            true
        } else {
            false
        }
    }

    pub fn resize(&mut self, bytes: usize, now: Instant) -> bool {
        if bytes == self.bytes {
            return true;
        }
        if bytes < self.bytes {
            let release = self.bytes - bytes;
            let previous = self.limits.0.used.fetch_sub(release, Ordering::AcqRel);
            debug_assert!(previous >= release);
            self.bytes = bytes;
            return true;
        }

        let delta = bytes - self.bytes;
        let target = self.limits.current_target(now);
        if self.limits.try_reserve_delta(delta, target) {
            self.bytes = bytes;
            return true;
        }

        let refreshed = self.limits.refresh_target(now);
        if refreshed > target && self.limits.try_reserve_delta(delta, refreshed) {
            self.bytes = bytes;
            return true;
        }

        // Wake even idle owners. Their incomplete datagrams must not hold
        // the shared allowance until timeout while other workers drop input.
        self.limits.0.pressure.send_replace(());
        false
    }

    pub fn complete(&self, bytes: usize, now: Instant) {
        debug_assert!(bytes <= self.bytes);
        let mut capacity = self.limits.lock();
        capacity.complete(bytes.min(self.bytes), now);
        self.limits.sync_target(&mut capacity, now);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.bytes != 0 {
            let previous = self.limits.0.used.fetch_sub(self.bytes, Ordering::AcqRel);
            debug_assert!(previous >= self.bytes);
        }
    }
}
