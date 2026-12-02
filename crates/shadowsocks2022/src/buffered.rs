use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Keep the crypto writer's input unchanged across pending writes.
///
/// shadowsocks 1.25.0 buffers an encrypted frame but reports the current input
/// length when that frame finishes. Tokio's copy can grow that input meanwhile.
/// Retain the original input until the write completes, without delaying writes
/// until flush. A retry may append bytes, but must preserve the pending prefix.
///
/// Upstream issue: <https://github.com/shadowsocks/shadowsocks-rust/issues/2175>.
pub(super) struct Buffered<S> {
    stream: S,
    pending: Vec<u8>,
}

impl<S> Buffered<S> {
    pub(super) fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Buffered<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, output)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Buffered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending.is_empty() && data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.pending.is_empty() {
            if !data.starts_with(&this.pending) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks write retry changed its pending prefix",
                )));
            }
            return match Pin::new(&mut this.stream).poll_write(cx, &this.pending) {
                Poll::Pending => Poll::Pending,
                result => {
                    this.pending.clear();
                    result
                }
            };
        }

        // Stay below the crypto library's maximum plaintext frame size,
        // and bound the allocation needed only when a write is pending.
        let input = &data[..data.len().min(8192)];
        match Pin::new(&mut this.stream).poll_write(cx, input) {
            Poll::Pending => {
                this.pending.extend_from_slice(input);
                Poll::Pending
            }
            result => result,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> kotoconn_protocol::Stream for Buffered<S> {}
