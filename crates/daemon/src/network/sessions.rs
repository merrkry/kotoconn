use kotoconn_protocol::{Endpoint, Scope, TransportProtocol};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub u64);

#[derive(Clone, Debug)]
pub struct SessionHandle {
    pub id: SessionId,
    pub destination: Endpoint,
    pub protocol: TransportProtocol,
    control: Scope,
}

impl SessionHandle {
    pub fn close(&self) {
        self.control.close();
    }

    pub async fn wait(&self) {
        self.control.wait().await;
    }
}

struct SessionsInner {
    next: AtomicU64,
    sessions: Mutex<HashMap<SessionId, SessionHandle>>,
}

impl SessionsInner {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionId, SessionHandle>> {
        // Each operation performs a single insert, remove, or snapshot clone, so the
        // map stays consistent even if a thread panicked elsewhere.
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone)]
pub(crate) struct Sessions {
    inner: Arc<SessionsInner>,
}

pub(crate) struct Registration {
    pub(crate) id: SessionId,
    inner: Arc<SessionsInner>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.inner.lock().remove(&self.id);
    }
}

impl Sessions {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SessionsInner {
                next: AtomicU64::new(1),
                sessions: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub(crate) fn register(
        &self,
        destination: Endpoint,
        protocol: TransportProtocol,
        control: Scope,
    ) -> Registration {
        let id = SessionId(self.inner.next.fetch_add(1, Ordering::Relaxed));
        let handle = SessionHandle {
            id,
            destination,
            protocol,
            control,
        };
        let previous = self.inner.lock().insert(id, handle);
        debug_assert!(previous.is_none(), "session IDs are unique");
        Registration {
            id,
            inner: self.inner.clone(),
        }
    }

    pub fn list(&self) -> Vec<SessionHandle> {
        self.inner.lock().values().cloned().collect()
    }
}
