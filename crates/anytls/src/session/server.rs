use super::{MAX_STREAMS, PROTOCOL_VERSION, State, Write};
use crate::{
    frame::{self, Frame},
    padding::PaddingScheme,
};
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use kotoconn_protocol::BoxStream;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

pub(crate) type Incoming = Box<dyn Fn(BoxStream) -> Result<()> + Send + Sync>;

pub(super) struct ServerRole {
    padding: PaddingScheme,
    incoming: Incoming,
    settings: bool,
    stopping: CancellationToken,
}

impl ServerRole {
    pub(super) fn new(
        padding: PaddingScheme,
        incoming: Incoming,
        stopping: CancellationToken,
    ) -> Self {
        Self {
            padding,
            incoming,
            settings: false,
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
            stopping,
        }
    }

    pub(super) fn stopping(&self) -> CancellationToken {
        self.stopping.clone()
    }

    async fn alert(state: &State, message: &'static str) -> Result<()> {
        state
            .send_control(&[Frame::Alert(Bytes::from_static(message.as_bytes()))])
            .await?;
        // The writer ends with the session; a lost alert must not hide the cause.
        let (flushed, complete) = oneshot::channel();
        if state.control.send(Write::Flushed(flushed)).await.is_ok() {
            let _ = complete.await;
        }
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
                state.send_control(&replies).await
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
                    return state
                        .send_control(&[Frame::SynAck(sid, error), Frame::Fin(sid)])
                        .await;
                }
                if state.entries.len() >= MAX_STREAMS {
                    let error = Bytes::from_static(b"stream limit reached");
                    return state
                        .send_control(&[Frame::SynAck(sid, error), Frame::Fin(sid)])
                        .await;
                }

                // Acknowledge on admission; routing failures close the stream.
                let stream = state.stream(sid, None);
                state
                    .send_control(&[Frame::SynAck(sid, Bytes::new())])
                    .await?;
                (self.incoming)(Box::pin(stream))
            }
            frame => {
                tracing::debug!(?frame, "ignoring AnyTLS client-bound frame");
                Ok(())
            }
        }
    }
}
