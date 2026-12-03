use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_CHUNK: usize = 16 * 1024;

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

    fn clear_pending(&mut self) {
        self.pending.clear();
        if self.pending.capacity() > MAX_CHUNK {
            self.pending.shrink_to(MAX_CHUNK);
        }
    }
}

impl<S: AsyncWrite + Unpin> Buffered<S> {
    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let written = ready!(Pin::new(&mut self.stream).poll_write(cx, &self.pending))?;
            debug_assert_eq!(written, self.pending.len());
            self.clear_pending();
        }
        Poll::Ready(Ok(()))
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
                    this.clear_pending();
                    result
                }
            };
        }

        // Stay below the crypto library's maximum plaintext frame size,
        // and bound the allocation needed only when a write is pending.
        let input = &data[..data.len().min(MAX_CHUNK)];
        match Pin::new(&mut this.stream).poll_write(cx, input) {
            Poll::Pending => {
                this.pending.extend_from_slice(input);
                Poll::Pending
            }
            result => result,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_pending(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> kotoconn_protocol::Stream for Buffered<S> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;
    use tokio::io::AsyncWriteExt;

    struct ScriptedWriter {
        pending_once: bool,
        written: Vec<u8>,
        flushed: bool,
        shutdown: bool,
    }

    impl AsyncRead for ScriptedWriter {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for ScriptedWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending_once {
                self.pending_once = false;
                return Poll::Pending;
            }
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.shutdown = true;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn flush_and_shutdown_drain_pending_bytes() {
        let mut buffered = Buffered::new(ScriptedWriter {
            pending_once: true,
            written: Vec::new(),
            flushed: false,
            shutdown: false,
        });
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(
            Pin::new(&mut buffered)
                .poll_write(&mut cx, b"hello")
                .is_pending()
        );
        assert_eq!(buffered.pending, b"hello");

        buffered.flush().await.unwrap();
        assert!(buffered.pending.is_empty());
        assert_eq!(buffered.stream.written, b"hello");
        assert!(buffered.stream.flushed);

        buffered.stream.pending_once = true;
        assert!(
            Pin::new(&mut buffered)
                .poll_write(&mut cx, b"bye")
                .is_pending()
        );
        buffered.shutdown().await.unwrap();
        assert!(buffered.pending.is_empty());
        assert_eq!(buffered.stream.written, b"hellobye");
        assert!(buffered.stream.shutdown);
    }
}
