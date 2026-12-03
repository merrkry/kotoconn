mod client;
mod server;
#[cfg(test)]
mod tests;
mod writer;

pub(crate) use client::{Handle, Idle};
pub(crate) use server::Incoming;

use crate::{
    frame::{Frame, FrameReader, Sid},
    padding::PaddingScheme,
    stream::{Closed, LogicalStream, Received, Status},
};
use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use client::ClientRole;
use kotoconn_protocol::{Scope, WorkGuard};
use server::{ServerDeadline, ServerRole};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub(super) const PROTOCOL_VERSION: u32 = 2;
pub(super) const MAX_STREAMS: usize = 128;

/// Received bytes queued for a session's streams, before their readers take them.
pub(super) const RECEIVE_BYTES: usize = 4 * 1024 * 1024;

/// Frames queued for the TLS writer; each holds at most one stream chunk.
pub(super) const WRITE_QUEUE: usize = 64;

/// One batch of unpadded frames coalesces into a single vectored TLS write.
pub(super) const WRITE_BATCH: usize = 16;

/// Bounded session-control queue. Draining at most `CONTROL_QUEUE` items per
/// batch after pulling up to `WRITE_BATCH` data/FIN items guarantees both:
/// - control traffic cannot starve stream data or FINs, and
/// - any `SynAck` queued before a stream's `Push` still precedes it in the batch.
pub(super) const CONTROL_QUEUE: usize = WRITE_BATCH / 2;

pub(super) const MAX_WRITE_BATCH: usize = WRITE_BATCH + CONTROL_QUEUE;

/// Each write is one counted packet for padding. Streams enqueue their own
/// data, so a stream's frames keep their order relative to its SYN and FIN.
pub(crate) enum Write {
    Push {
        sid: Sid,
        data: Bytes,
    },
    Control(Bytes),
    /// Completes after every earlier write reached the transport.
    Flushed(oneshot::Sender<()>),
}

pub(super) struct Entry {
    pub incoming: mpsc::UnboundedSender<Received>,
    pub status: Arc<Status>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.status.close(None);
    }
}

/// A PSH that arrived while receive credit was exhausted. The protocol has no
/// per-stream flow control, so like the reference session, reading pauses
/// until a consumer frees credit; only that pause applies backpressure to the
/// peer. Local opens and closes keep running meanwhile.
pub(super) struct Blocked {
    pub sid: Sid,
    pub data: Bytes,
}

impl Blocked {
    /// Message overhead counts too, so tiny PSH frames cannot turn the byte
    /// budget into an unbounded message count.
    fn cost(&self) -> u32 {
        let cost = self.data.len() + std::mem::size_of::<Received>();
        debug_assert!(cost <= RECEIVE_BYTES);
        #[expect(
            clippy::expect_used,
            reason = "frame payload is at most 65535 bytes, well below u32::MAX"
        )]
        u32::try_from(cost).expect("receive cost fits u32")
    }
}

pub(super) struct State {
    pub entries: HashMap<Sid, Entry>,
    pub receive_credit: Arc<Semaphore>,
    pub blocked: Option<Blocked>,
    pub last_sid: u32,
    pub closed: mpsc::UnboundedReceiver<Closed>,
    pub close_sender: mpsc::UnboundedSender<Closed>,
    pub control: mpsc::Sender<Write>,
    pub writes: mpsc::Sender<Write>,
    /// Session-level control frames waiting for space in `control`. While
    /// nonempty, `Session::run` pauses reading peer frames so control floods
    /// under TLS backpressure cannot deadlock the run loop.
    pub pending_control: VecDeque<Write>,
    /// Ordered FIN and flush barriers waiting for space in `writes`, so a full
    /// stream data queue cannot block the receive loop and cause deadlock.
    pub pending_writes: VecDeque<Write>,
}

impl Drop for State {
    fn drop(&mut self) {
        for entry in self.entries.values() {
            entry.status.close(Some("AnyTLS session closed".into()));
        }
    }
}

impl State {
    pub(super) fn stream(&mut self, sid: Sid, work: Option<WorkGuard>) -> LogicalStream {
        debug_assert!(!self.entries.contains_key(&sid));
        let (incoming, receive) = mpsc::unbounded_channel();
        let status = Arc::new(Status::default());
        let stream = LogicalStream::new(
            sid,
            receive,
            self.writes.clone(),
            self.close_sender.clone(),
            status.clone(),
            work,
        );
        self.entries.insert(sid, Entry { incoming, status });
        stream
    }

    pub(super) fn encode_control(frames: &[Frame]) -> Bytes {
        let mut bytes = BytesMut::new();
        for frame in frames {
            frame.encode(&mut bytes);
        }
        bytes.freeze()
    }

    /// Queue a session-level control write without blocking the receive loop.
    pub(super) fn queue_control_write(&mut self, item: Write) -> Result<()> {
        if self.pending_control.is_empty() {
            match self.control.try_send(item) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(item)) => {
                    self.pending_control.push_back(item);
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    bail!("AnyTLS writer closed");
                }
            }
        }
        self.pending_control.push_back(item);
        Ok(())
    }

    /// Session-level control frames use a dedicated channel so a full stream
    /// data queue cannot block acknowledgements or heartbeats.
    pub(super) fn queue_control(&mut self, frames: &[Frame]) -> Result<()> {
        self.queue_control_write(Write::Control(Self::encode_control(frames)))
    }

    /// Queue a write behind earlier stream data without blocking the receive loop.
    pub(super) fn queue_ordered(&mut self, item: Write) -> Result<()> {
        if self.pending_writes.is_empty() {
            match self.writes.try_send(item) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(item)) => {
                    self.pending_writes.push_back(item);
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    bail!("AnyTLS writer closed");
                }
            }
        }
        self.pending_writes.push_back(item);
        Ok(())
    }

    /// `flushed` completes once the FIN and every frame queued before it
    /// reached the transport, without holding up this session's other streams.
    /// Returns `true` if a live stream entry was removed and closed.
    pub(super) fn close(
        &mut self,
        sid: Sid,
        error: Option<String>,
        flushed: Option<oneshot::Sender<()>>,
    ) -> Result<bool> {
        if self
            .blocked
            .as_ref()
            .is_some_and(|blocked| blocked.sid == sid)
        {
            self.blocked = None;
        }
        let Some(entry) = self.entries.remove(&sid) else {
            // The peer closed it first; nothing of this stream remains to send.
            if let Some(flushed) = flushed {
                let _ = flushed.send(());
            }
            return Ok(false);
        };
        entry.status.close(error);
        drop(entry);
        self.queue_ordered(Write::Control(Self::encode_control(&[Frame::Fin(sid)])))?;
        if let Some(flushed) = flushed {
            self.queue_ordered(Write::Flushed(flushed))?;
        }
        Ok(true)
    }

    async fn flushed(&self) -> Result<()> {
        let (flushed, complete) = oneshot::channel();
        let closed = || anyhow::anyhow!("AnyTLS writer closed");
        self.writes
            .send(Write::Flushed(flushed))
            .await
            .map_err(|_| closed())?;
        complete.await.map_err(|_| closed())
    }

    fn push(&mut self, sid: Sid, data: Bytes) {
        if data.is_empty() || !self.entries.contains_key(&sid) {
            return;
        }
        let blocked = Blocked { sid, data };
        match self
            .receive_credit
            .clone()
            .try_acquire_many_owned(blocked.cost())
        {
            Ok(credit) => self.queue(blocked, credit),
            Err(_) => self.blocked = Some(blocked),
        }
    }

    pub(super) fn deliver(&mut self, credit: OwnedSemaphorePermit) {
        #[expect(
            clippy::expect_used,
            reason = "credit is acquired only while blocked is Some and only this loop clears it"
        )]
        let blocked = self.blocked.take().expect("blocked frame");
        self.queue(blocked, credit);
    }

    fn queue(&self, Blocked { sid, data }: Blocked, credit: OwnedSemaphorePermit) {
        // The stream may have closed while its frame waited for credit.
        if let Some(entry) = self.entries.get(&sid) {
            let _ = entry.incoming.send(Received {
                bytes: data,
                credit,
            });
        }
    }
}

enum Role {
    Client(ClientRole),
    Server(ServerRole),
}

pub(crate) struct Session {
    state: State,
    role: Role,
}

impl Session {
    pub fn client<T>(
        io: T,
        scope: &Scope,
        padding: watch::Sender<PaddingScheme>,
        idle: Idle,
    ) -> Result<Arc<Handle>>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, opens) = mpsc::channel(1);
        let shaping = padding.subscribe();
        let role = Role::Client(ClientRole::new(padding, idle, opens));
        let closed = Self::start(io, scope, role, Some(shaping))?;
        Ok(Arc::new(Handle::new(sender, closed, scope.clone())))
    }

    pub fn server<T>(
        io: T,
        scope: &Scope,
        padding: PaddingScheme,
        incoming: Incoming,
        stopping: CancellationToken,
        handshake_timeout: Duration,
    ) -> Result<CancellationToken>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let role = Role::Server(ServerRole::new(
            padding,
            incoming,
            stopping,
            handshake_timeout,
        ));
        Self::start(io, scope, role, None)
    }

    /// Only clients shape their writes; the reference server sends unpadded.
    fn start<T>(
        io: T,
        scope: &Scope,
        role: Role,
        shaping: Option<watch::Receiver<PaddingScheme>>,
    ) -> Result<CancellationToken>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (close_sender, closed) = mpsc::unbounded_channel();
        let (control, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let (writes, pending) = mpsc::channel(WRITE_QUEUE);
        let mut session = Self {
            state: State {
                entries: HashMap::new(),
                receive_credit: Arc::new(Semaphore::new(RECEIVE_BYTES)),
                blocked: None,
                last_sid: 0,
                closed,
                close_sender,
                control,
                writes,
                pending_control: VecDeque::new(),
                pending_writes: VecDeque::new(),
            },
            role,
        };

        let (reader, writer) = tokio::io::split(io);
        let done = CancellationToken::new();
        let guard = done.clone().drop_guard();
        scope.spawn(async move {
            let _guard = guard;
            let writing = writer::write(writer, control_rx, pending, shaping);
            tokio::pin!(writing);
            tokio::select! {
                result = session.run(FrameReader::new(reader)) => result?,
                result = &mut writing => return result,
            }
            // A graceful end still sends every frame queued before it.
            tokio::select! {
                result = session.state.flushed() => result,
                result = &mut writing => result,
            }
        })?;
        Ok(done)
    }

    /// Ends gracefully once no stream remains after a server drain starts or a
    /// client's pool releases the session.
    async fn run<R: AsyncRead + Unpin>(&mut self, mut frames: FrameReader<R>) -> Result<()> {
        let stopping = match &self.role {
            Role::Server(server) => server.stopping(),
            Role::Client(_) => CancellationToken::new(),
        };
        let mut ending = false;
        let timer = tokio::time::sleep_until(Instant::now());
        tokio::pin!(timer);
        let mut armed_deadline: Option<Instant> = None;
        loop {
            if ending
                && self.state.entries.is_empty()
                && self.state.pending_writes.is_empty()
                && self.state.pending_control.is_empty()
            {
                return Ok(());
            }

            let deadline = match &self.role {
                Role::Client(client) => client.unacknowledged().map(|(_, at)| at),
                Role::Server(server) => server.deadline(&self.state).map(|d| d.at()),
            };
            if deadline != armed_deadline {
                armed_deadline = deadline;
                if let Some(at) = deadline {
                    timer.as_mut().reset(at);
                }
            }

            tokio::select! {
                _ = stopping.cancelled(), if !ending => ending = true,
                permit = self.state.control.clone().reserve_owned(), if !self.state.pending_control.is_empty() => {
                    let permit = permit.map_err(|_| anyhow::anyhow!("AnyTLS writer closed"))?;
                    #[expect(
                        clippy::expect_used,
                        reason = "select guard ensures pending_control is nonempty"
                    )]
                    let item = self.state.pending_control.pop_front().expect("pending session control");
                    permit.send(item);
                }
                permit = self.state.writes.clone().reserve_owned(), if !self.state.pending_writes.is_empty() => {
                    let permit = permit.map_err(|_| anyhow::anyhow!("AnyTLS writer closed"))?;
                    #[expect(
                        clippy::expect_used,
                        reason = "select guard ensures pending_writes is nonempty"
                    )]
                    let item = self.state.pending_writes.pop_front().expect("pending session write");
                    permit.send(item);
                    if self.state.pending_writes.is_empty()
                        && let Role::Client(client) = &mut self.role
                    {
                        client.publish_pending(&mut self.state);
                    }
                }
                frame = frames.next(), if self.state.blocked.is_none() && self.state.pending_control.is_empty() => {
                    let frame = frame?.ok_or_else(|| anyhow::anyhow!("AnyTLS peer disconnected"))?;
                    self.received(frame).await?;
                }
                credit = blocked_credit(&self.state.receive_credit, &self.state.blocked) => {
                    self.state.deliver(credit);
                }
                () = &mut timer, if armed_deadline.is_some() => {
                    armed_deadline = None;
                    match &self.role {
                        Role::Client(client) => {
                            if let Some((sid, _)) = client.unacknowledged() {
                                let error = "AnyTLS server did not acknowledge the stream";
                                if let Some(entry) = self.state.entries.get(&sid) {
                                    entry.status.close(Some(error.into()));
                                }
                                bail!(error);
                            }
                        }
                        Role::Server(server) => match server.deadline(&self.state) {
                            Some(ServerDeadline::Settings(_)) => {
                                bail!("AnyTLS client did not send settings in time");
                            }
                            Some(ServerDeadline::Idle(_)) => {
                                return Ok(());
                            }
                            None => {}
                        },
                    }
                }
                open = next_open(&mut self.role), if !ending && self.state.pending_writes.is_empty() && !matches!(&self.role, Role::Client(c) if c.has_pending_open()) => match open {
                    Some((client, open)) => client.open(&mut self.state, open)?,
                    None => ending = true,
                },
                Some(closed) = self.state.closed.recv() => {
                    self.close(closed.sid, None, closed.complete)?;
                }
            }
        }
    }

    fn close(
        &mut self,
        sid: Sid,
        error: Option<String>,
        flushed: Option<oneshot::Sender<()>>,
    ) -> Result<()> {
        if self.state.close(sid, error, flushed)? {
            match &mut self.role {
                Role::Client(client) => client.notify_idle(&self.state),
                Role::Server(server) => server.touch_idle(&self.state),
            }
        }
        Ok(())
    }

    async fn received(&mut self, frame: Frame) -> Result<()> {
        match frame {
            Frame::Push(sid, data) => self.state.push(sid, data),
            Frame::Fin(sid) => {
                // FIN closes both directions. Retain already queued bytes for
                // the reader, suppress writes, and never echo the peer's FIN.
                if self.state.entries.remove(&sid).is_some() {
                    match &mut self.role {
                        Role::Client(client) => client.notify_idle(&self.state),
                        Role::Server(server) => server.touch_idle(&self.state),
                    }
                }
            }
            Frame::Alert(message) => {
                bail!("AnyTLS alert: {}", String::from_utf8_lossy(&message));
            }
            Frame::HeartRequest => {
                if let Role::Server(server) = &mut self.role {
                    server.touch_idle(&self.state);
                }
                self.state.queue_control(&[Frame::HeartResponse])?;
            }
            Frame::Waste | Frame::HeartResponse | Frame::Unknown(_) => {}
            frame => match &mut self.role {
                Role::Client(client) => client.received(&mut self.state, frame)?,
                Role::Server(server) => server.received(&mut self.state, frame).await?,
            },
        }
        Ok(())
    }
}

/// Pending unless a frame waits for credit.
pub(super) async fn blocked_credit(
    semaphore: &Arc<Semaphore>,
    blocked: &Option<Blocked>,
) -> OwnedSemaphorePermit {
    let Some(blocked) = blocked else {
        return std::future::pending().await;
    };
    #[expect(
        clippy::expect_used,
        reason = "the session never closes its own receive credit semaphore"
    )]
    semaphore
        .clone()
        .acquire_many_owned(blocked.cost())
        .await
        .expect("receive credit semaphore closed")
}

async fn next_open(role: &mut Role) -> Option<(&mut client::ClientRole, client::Open)> {
    match role {
        Role::Client(client) => client.next_open().await.map(|open| (client, open)),
        Role::Server(_) => std::future::pending().await,
    }
}
