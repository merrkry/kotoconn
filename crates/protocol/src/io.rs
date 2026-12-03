use crate::{Activity, BoxPacketIo, Endpoint, Scope, queue};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use std::{io, pin::Pin, sync::Arc};

pub use crate::chunk::{ChunkBuffer, PeerStoppedReading, Stream, copy_bidirectional, prefix};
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
    close_on_drop: bool,
}

impl Drop for Datagram {
    fn drop(&mut self) {
        if self.close_on_drop {
            self.scope.close();
        }
    }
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

impl Datagram {
    /// The driver relinquishes its close guard only after transferring ownership.
    pub fn disarm(&mut self) {
        self.close_on_drop = false;
    }

    pub fn take_receiver(&mut self) -> queue::Receiver<Packet> {
        let (sender, receiver) =
            queue::channel(queue::INITIAL_BYTES, |packet: &Packet| packet.payload.len());
        drop(sender);
        std::mem::replace(&mut self.rx, receiver)
    }
}

pub fn packet_pair(scope: Scope) -> (Datagram, Datagram) {
    let (a_tx, b_rx) = queue::channel(queue::INITIAL_BYTES, |packet: &Packet| packet.payload.len());
    let (b_tx, a_rx) = queue::channel(queue::INITIAL_BYTES, |packet: &Packet| packet.payload.len());

    (
        Datagram {
            tx: a_tx,
            rx: a_rx,
            scope: scope.clone(),
            single_target: None,
            session_activity: None,
            worker: None,
            close_on_drop: true,
        },
        Datagram {
            tx: b_tx,
            rx: b_rx,
            scope,
            single_target: None,
            session_activity: None,
            worker: None,
            close_on_drop: true,
        },
    )
}
