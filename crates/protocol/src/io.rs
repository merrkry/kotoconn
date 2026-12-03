use crate::{Activity, BoxPacketIo, CloseScope, Endpoint, Scope, queue};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use std::{io, pin::Pin, sync::Arc};

pub use crate::chunk::{
    ChunkBuffer, ChunkReader, PeerStoppedReading, Stream, copy_bidirectional, prefix, ready,
};
pub use crate::scoped::stream_task;

pub type BoxStream = Pin<Box<dyn Stream>>;

#[derive(Debug, Clone)]
pub struct Packet {
    pub target: Endpoint,
    /// Shared ownership lets ingress retain resource accounting through routing queues.
    pub payload: Bytes,
}

/// Each message is one complete datagram. No framing, mux or retransmission here.
/// Ingress on a shared socket uses try_send: a full session queue drops that packet.
pub struct Datagram {
    pub tx: queue::Sender<Packet>,
    pub rx: queue::Receiver<Packet>,
    pub scope: Scope,
    /// A connected association has one destination, so routing can own its ingress directly.
    pub single_target: Option<Endpoint>,
    /// Set only when the inbound owns this single-target session's idle deadline.
    /// Routing and forwarding share this record instead of creating another timer.
    pub session_activity: Option<Activity>,
    pub worker: Option<Arc<dyn DatagramWorker>>,
    close: CloseScope,
}

/// Owned fields of a [`Datagram`] extracted without allocating a replacement queue.
pub struct DatagramParts {
    pub tx: queue::Sender<Packet>,
    pub rx: queue::Receiver<Packet>,
    pub scope: Scope,
    pub single_target: Option<Endpoint>,
    pub session_activity: Option<Activity>,
    pub worker: Option<Arc<dyn DatagramWorker>>,
    pub close: CloseScope,
}

/// A flow owner receives the selected transport only after policy routing.
pub trait DatagramWorker: Send + Sync {
    fn transfer(
        &self,
        io: BoxPacketIo,
        incoming: queue::Receiver<Packet>,
        activity: Activity,
    ) -> BoxFuture<'static, io::Result<()>>;
}

// Keep an explicit Drop impl so Rust 2021+ disjoint closure/async-block capture
// always moves the entire `Datagram` (including `close`) rather than dropping
// `close` early when a block only references `tx` and `rx`.
impl Drop for Datagram {
    fn drop(&mut self) {}
}

impl Datagram {
    /// Disassemble this datagram without allocating a throwaway queue.
    /// Dropping `parts.close` closes `parts.scope` unless disarmed.
    pub fn into_parts(self) -> DatagramParts {
        // Compile-time check that every `Datagram` field is transferred below.
        let _ = |d: &Datagram| {
            let Datagram {
                tx: _,
                rx: _,
                scope: _,
                single_target: _,
                session_activity: _,
                worker: _,
                close: _,
            } = d;
        };
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `ManuallyDrop` prevents `Datagram::drop` and its field drops
        // from running. Every field is read once and no operation can panic.
        unsafe {
            DatagramParts {
                tx: std::ptr::read(&this.tx),
                rx: std::ptr::read(&this.rx),
                scope: std::ptr::read(&this.scope),
                single_target: std::ptr::read(&this.single_target),
                session_activity: std::ptr::read(&this.session_activity),
                worker: std::ptr::read(&this.worker),
                close: std::ptr::read(&this.close),
            }
        }
    }
}

pub fn packet_pair(scope: Scope) -> (Datagram, Datagram) {
    let (a_tx, b_rx) = queue::channel(queue::INITIAL_BYTES, |packet: &Packet| packet.payload.len());
    let (b_tx, a_rx) = queue::channel(queue::INITIAL_BYTES, |packet: &Packet| packet.payload.len());

    (
        Datagram {
            tx: a_tx,
            rx: a_rx,
            close: scope.clone().close_on_drop(),
            scope: scope.clone(),
            single_target: None,
            session_activity: None,
            worker: None,
        },
        Datagram {
            tx: b_tx,
            rx: b_rx,
            close: scope.clone().close_on_drop(),
            scope,
            single_target: None,
            session_activity: None,
            worker: None,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn datagram_async_move_retains_close_guard_and_into_parts_transfers_it() {
        let scope = Scope::new();
        let (mut user, _driver) = packet_pair(scope.clone());
        let future = async move {
            let _ = &mut user.rx;
        };
        // Disjoint capture must still move the whole Datagram so `scope` stays open.
        assert!(!scope.is_closed());
        future.await;
        assert!(scope.is_closed());

        let scope = Scope::new();
        let (user, driver) = packet_pair(scope.clone());
        let parts = driver.into_parts();
        parts.close.disarm();
        assert!(!scope.is_closed());
        drop(parts.rx);
        drop(parts.tx);
        assert!(!scope.is_closed());
        drop(user);
        assert!(scope.is_closed());
    }
}
