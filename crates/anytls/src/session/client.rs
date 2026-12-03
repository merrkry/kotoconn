use super::{PROTOCOL_VERSION, State, Write};
use crate::{
    frame::{Frame, Sid},
    padding::PaddingScheme,
    stream::LogicalStream,
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use kotoconn_protocol::{BoxStream, Scope, WorkGuard};
use tokio::{
    sync::{mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub(crate) type Idle = Box<dyn Fn() + Send + Sync>;

pub(super) struct Open {
    pub address: Bytes,
    pub work: WorkGuard,
    pub complete: oneshot::Sender<Result<LogicalStream>>,
}

pub(crate) struct Handle {
    pub(super) sender: mpsc::Sender<Open>,
    pub closed: CancellationToken,
    pub(super) scope: Scope,
}

impl Handle {
    pub(super) fn new(sender: mpsc::Sender<Open>, closed: CancellationToken, scope: Scope) -> Self {
        Self {
            sender,
            closed,
            scope,
        }
    }

    /// Returns once SYN is queued, as the reference client does. A rejecting
    /// SYNACK closes the stream with its error.
    pub async fn open(&self, address: Bytes, work: WorkGuard) -> Result<BoxStream> {
        // Before publication there is no logical stream whose Drop can return
        // this reserved session to the pool. Cancel it if enqueue is cancelled.
        struct Opening(Option<Scope>);

        impl Drop for Opening {
            fn drop(&mut self) {
                if let Some(scope) = &self.0 {
                    scope.close();
                }
            }
        }

        let mut opening = Opening(Some(self.scope.clone()));
        let (complete, receive) = oneshot::channel();
        self.sender
            .send(Open {
                address,
                work,
                complete,
            })
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS session closed"))?;
        opening.0 = None;

        Ok(Box::pin(receive.await??))
    }
}

pub(super) struct ClientRole {
    /// Shared with later sessions of the same client, as the protocol requires.
    padding: watch::Sender<PaddingScheme>,
    idle: Idle,
    started: bool,
    opens: mpsc::Receiver<Open>,
    /// The client's stream still waiting for SYNACK. A server that leaves it
    /// unanswered has stalled, so the session returns to the pool only once
    /// SYNACK arrives, which also keeps a single stream awaiting it. While a
    /// stuck writer holds up the run loop, its write timeout ends the session.
    unacknowledged: Option<(Sid, Instant)>,
}

impl ClientRole {
    pub(super) fn new(
        padding: watch::Sender<PaddingScheme>,
        idle: Idle,
        opens: mpsc::Receiver<Open>,
    ) -> Self {
        Self {
            padding,
            idle,
            started: false,
            opens,
            unacknowledged: None,
        }
    }

    pub(super) fn unacknowledged(&self) -> Option<(Sid, Instant)> {
        self.unacknowledged
    }

    pub(super) async fn next_open(&mut self) -> Option<Open> {
        self.opens.recv().await
    }

    pub(super) fn notify_idle(&self, state: &State) {
        if state.entries.is_empty() && self.unacknowledged.is_none() {
            (self.idle)();
        }
    }

    pub(super) async fn open(&mut self, state: &mut State, open: Open) -> Result<()> {
        ensure!(state.entries.is_empty(), "AnyTLS session is busy");
        debug_assert!(self.unacknowledged.is_none(), "pooled before SYNACK");
        debug_assert!(state.pending_writes.is_empty());

        let mut frames = Vec::with_capacity(3);
        if !self.started {
            let settings = format!(
                "v={PROTOCOL_VERSION}\nclient=kotoconn/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                self.padding.borrow().md5()
            );
            frames.push(Frame::Settings(settings.into()));
            self.started = true;
        }
        state.last_sid = state
            .last_sid
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("AnyTLS stream IDs exhausted"))?;
        // SAFETY: checked_add above succeeded from a value of at least zero.
        let sid = Sid::new(state.last_sid).expect("nonzero stream ID");
        frames.push(Frame::Syn(sid));
        frames.push(Frame::Push(sid, open.address));
        self.unacknowledged = Some((sid, Instant::now() + crate::HANDSHAKE_TIMEOUT));

        // Settings, SYN and the target address form the first counted packet.
        state
            .writes
            .send(Write::Control(State::encode_control(&frames)))
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS writer closed"))?;
        let stream = state.stream(sid, Some(open.work));
        // A cancelled opener drops its stream, queuing normal cleanup.
        let _ = open.complete.send(Ok(stream));
        Ok(())
    }

    pub(super) fn received(&mut self, state: &mut State, frame: Frame) -> Result<()> {
        match frame {
            Frame::SynAck(sid, error) => {
                // A rejection after a local close has no stream left to fail;
                // closing already ended both directions.
                if !error.is_empty() {
                    let error = String::from_utf8_lossy(&error).into_owned();
                    if state.close(sid, Some(error), None)? {
                        self.notify_idle(state);
                    }
                }
                if self
                    .unacknowledged
                    .is_some_and(|(waiting, _)| waiting == sid)
                {
                    self.unacknowledged = None;
                    self.notify_idle(state);
                }
            }
            Frame::UpdatePaddingScheme(raw) => match PaddingScheme::parse(&raw) {
                // Later records of this session and every later session use it.
                Ok(scheme) => {
                    self.padding.send_replace(scheme);
                }
                Err(error) => tracing::warn!(%error, "ignoring invalid AnyTLS padding update"),
            },
            // Version 2 is required of servers, so their settings change nothing.
            Frame::ServerSettings(_) => {}
            frame => tracing::debug!(?frame, "ignoring AnyTLS server-bound frame"),
        }
        Ok(())
    }
}

pub(super) async fn acknowledgement_deadline(unacknowledged: Option<(Sid, Instant)>) -> Sid {
    let Some((sid, deadline)) = unacknowledged else {
        return std::future::pending().await;
    };
    tokio::time::sleep_until(deadline).await;
    sid
}
