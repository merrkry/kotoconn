use super::{MAX_STREAMS, PROTOCOL_VERSION, State, Write};
use crate::{
    frame::{self, Frame},
    padding::PaddingScheme,
};
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use kotoconn_protocol::BoxStream;
use std::time::Duration;
use tokio::{sync::oneshot, time::Instant};
use tokio_util::sync::CancellationToken;

/// Close idle server sessions that have no open streams after this duration so
/// abandoned authenticated TLS connections cannot accumulate indefinitely.
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(180);

pub(crate) type Incoming = Box<dyn Fn(BoxStream) -> Result<()> + Send + Sync>;

pub(super) enum ServerDeadline {
    Settings(Instant),
    Idle(Instant),
}

impl ServerDeadline {
    pub(super) fn at(&self) -> Instant {
        match *self {
            Self::Settings(at) | Self::Idle(at) => at,
        }
    }
}

pub(super) struct ServerRole {
    padding: PaddingScheme,
    incoming: Incoming,
    settings: bool,
    settings_deadline: Option<Instant>,
    idle_since: Option<Instant>,
    stopping: CancellationToken,
}

impl ServerRole {
    pub(super) fn new(
        padding: PaddingScheme,
        incoming: Incoming,
        stopping: CancellationToken,
        handshake_timeout: Duration,
    ) -> Self {
        Self {
            padding,
            incoming,
            settings: false,
            settings_deadline: Some(Instant::now() + handshake_timeout),
            idle_since: None,
            stopping,
        }
    }

    #[cfg(test)]
    pub(super) fn with_settings_settled(
        padding: PaddingScheme,
        incoming: Incoming,
        stopping: CancellationToken,
    ) -> Self {
        Self {
            padding,
            incoming,
            settings: true,
            settings_deadline: None,
            idle_since: Some(Instant::now()),
            stopping,
        }
    }

    pub(super) fn stopping(&self) -> CancellationToken {
        self.stopping.clone()
    }

    pub(super) fn touch_idle(&mut self, state: &State) {
        if self.settings && state.entries.is_empty() {
            self.idle_since = Some(Instant::now());
        } else {
            self.idle_since = None;
        }
    }

    pub(super) fn deadline(&self, state: &State) -> Option<ServerDeadline> {
        if let Some(at) = self.settings_deadline {
            return Some(ServerDeadline::Settings(at));
        }
        if state.entries.is_empty() {
            return self
                .idle_since
                .map(|since| ServerDeadline::Idle(since + IDLE_SESSION_TIMEOUT));
        }
        None
    }

    async fn alert(state: &mut State, message: &'static str) -> Result<()> {
        state.queue_control(&[Frame::Alert(Bytes::from_static(message.as_bytes()))])?;
        // The writer ends with the session; a lost alert must not hide the cause.
        let (flushed, complete) = oneshot::channel();
        state.queue_control_write(Write::Flushed(flushed))?;
        while let Some(item) = state.pending_control.pop_front() {
            if state.control.send(item).await.is_err() {
                break;
            }
        }
        let _ = complete.await;
        bail!("AnyTLS peer rejected: {message}");
    }

    pub(super) async fn received(&mut self, state: &mut State, frame: Frame) -> Result<()> {
        let draining = self.stopping.is_cancelled();
        match frame {
            Frame::Settings(_) if self.settings => {
                Self::alert(state, "duplicate client settings").await
            }
            Frame::Settings(payload) => {
                let version = frame::setting(&payload, "v").and_then(|v| v.parse::<u32>().ok());
                if version.is_none_or(|version| version < PROTOCOL_VERSION) {
                    return Self::alert(state, "client protocol version 2 is required").await;
                }

                let mut replies = Vec::with_capacity(2);
                if frame::setting(&payload, "padding-md5") != Some(self.padding.md5()) {
                    replies.push(Frame::UpdatePaddingScheme(self.padding.raw().clone()));
                }
                replies.push(Frame::ServerSettings(Bytes::from_static(b"v=2")));
                self.settings = true;
                self.settings_deadline = None;
                self.touch_idle(state);
                state.queue_control(&replies)
            }
            Frame::Syn(_) if !self.settings => {
                Self::alert(state, "client did not send its settings").await
            }
            Frame::Syn(sid) => {
                ensure!(
                    sid.get() > state.last_sid,
                    "AnyTLS stream IDs must increase"
                );
                state.last_sid = sid.get();
                if draining {
                    let error = Bytes::from_static(b"server stopping");
                    return state.queue_control(&[Frame::SynAck(sid, error), Frame::Fin(sid)]);
                }
                if state.entries.len() >= MAX_STREAMS {
                    let error = Bytes::from_static(b"stream limit reached");
                    return state.queue_control(&[Frame::SynAck(sid, error), Frame::Fin(sid)]);
                }

                // Acknowledge on admission; routing failures close the stream.
                let stream = state.stream(sid, None);
                self.idle_since = None;
                state.queue_control(&[Frame::SynAck(sid, Bytes::new())])?;
                (self.incoming)(Box::pin(stream))
            }
            frame => {
                tracing::debug!(?frame, "ignoring AnyTLS client-bound frame");
                Ok(())
            }
        }
    }
}
