//! Shared accounting for incomplete IP datagrams. Successful assemblies teach
//! the working set; expiry and malformed traffic cannot inflate its allowance.
use kotoconn_protocol::queue::{Capacity, FEEDBACK_INTERVAL, INITIAL_BYTES};
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use tokio::{sync::watch, time::Instant};

const FEEDBACK_INTERVAL_NS: u64 = FEEDBACK_INTERVAL.as_nanos() as u64;

#[derive(Clone)]
pub(crate) struct Limits(Arc<Shared>);

struct Shared {
    base: Instant,
    used: AtomicUsize,
    target: AtomicUsize,
    next_refresh_ns: AtomicU64,
    state: Mutex<State>,
    pressure: watch::Sender<()>,
}

struct State {
    capacity: Capacity,
    epoch_ns: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(4 * INITIAL_BYTES)
    }
}

impl Limits {
    pub fn new(initial: usize) -> Self {
        let base = Instant::now();
        Self(Arc::new(Shared {
            base,
            used: AtomicUsize::new(0),
            target: AtomicUsize::new(initial),
            next_refresh_ns: AtomicU64::new(FEEDBACK_INTERVAL_NS),
            state: Mutex::new(State {
                capacity: Capacity::new(initial),
                epoch_ns: 0,
            }),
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

    fn lock(&self) -> MutexGuard<'_, State> {
        // SAFETY: Only accounting operations run under this lock. Poisoning
        // makes the shared ownership totals unreliable and must stop processing.
        self.0.state.lock().expect("reassembly accounting poisoned")
    }

    fn elapsed_ns(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.0.base)
            .as_nanos()
            .min(u64::MAX as u128) as u64
    }

    fn sync_target(&self, state: &mut State, now: Instant) -> usize {
        let target = state.capacity.target(now);
        let now_ns = self.elapsed_ns(now);
        if now_ns.saturating_sub(state.epoch_ns) >= FEEDBACK_INTERVAL_NS {
            state.epoch_ns = now_ns;
        }
        self.0.target.store(target, Ordering::Release);
        self.0.next_refresh_ns.store(
            state.epoch_ns.saturating_add(FEEDBACK_INTERVAL_NS),
            Ordering::Release,
        );
        target
    }

    fn current_target(&self, now: Instant) -> usize {
        if self.elapsed_ns(now) < self.0.next_refresh_ns.load(Ordering::Acquire) {
            self.0.target.load(Ordering::Acquire)
        } else {
            self.refresh_target(now)
        }
    }

    fn refresh_target(&self, now: Instant) -> usize {
        let mut state = self.lock();
        self.sync_target(&mut state, now)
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

    pub fn complete(&self, now: Instant) {
        let mut state = self.limits.lock();
        state.capacity.complete(self.bytes, now);
        self.limits.sync_target(&mut state, now);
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
