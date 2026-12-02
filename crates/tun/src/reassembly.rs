//! Shared accounting for incomplete IP datagrams. Successful assemblies teach
//! the working set; expiry and malformed traffic cannot inflate its allowance.
use kotoconn_protocol::queue::{Capacity, INITIAL_BYTES};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{sync::watch, time::Instant};

#[derive(Clone)]
pub(crate) struct Limits(Arc<Shared>);

struct Shared {
    used: AtomicUsize,
    target: AtomicUsize,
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
        Self(Arc::new(Shared {
            used: AtomicUsize::new(0),
            target: AtomicUsize::new(initial),
            capacity: Mutex::new(Capacity::new(initial)),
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

    fn refresh_target(&self, now: Instant) -> usize {
        let target = self.lock().target(now);
        self.0.target.store(target, Ordering::Release);
        target
    }

    fn try_reserve_delta(&self, delta: usize, target: usize) -> bool {
        let mut current = self.0.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(delta) else {
                return false;
            };
            if next > target {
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
    /// Opportunistically grow the reservation against the cached allowance
    /// without locking or signaling pressure when the hint does not fit.
    pub fn try_resize_hint(&mut self, bytes: usize) -> bool {
        if bytes <= self.bytes {
            return true;
        }
        let delta = bytes - self.bytes;
        let target = self.limits.0.target.load(Ordering::Acquire);
        if self.limits.try_reserve_delta(delta, target) {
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
        let cached = self.limits.0.target.load(Ordering::Acquire);
        if self.limits.try_reserve_delta(delta, cached) {
            self.bytes = bytes;
            return true;
        }

        let target = self.limits.refresh_target(now);
        if self.limits.try_reserve_delta(delta, target) {
            self.bytes = bytes;
            return true;
        }

        // Wake even idle owners. Their incomplete datagrams must not hold
        // the shared allowance until timeout while other workers drop input.
        self.limits.0.pressure.send_replace(());
        false
    }

    pub fn complete(&self, now: Instant) {
        let mut capacity = self.limits.lock();
        capacity.complete(self.bytes, now);
        let target = capacity.target(now);
        self.limits.0.target.store(target, Ordering::Release);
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
