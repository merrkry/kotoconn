use crate::{frame::Sid, session::Write};
use bytes::Bytes;
use kotoconn_protocol::{
    ChunkBuffer, ChunkReader, PeerStoppedReading, Stream, WorkGuard, pool::Pool,
};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
};
use tokio_util::sync::{CancellationToken, PollSender, WaitForCancellationFutureOwned};

pub(crate) const CHUNK: usize = 16 * 1024;

pub(crate) struct Received {
    pub bytes: Bytes,
    pub credit: OwnedSemaphorePermit,
}

/// Asks the session to remove a stream and send FIN unless the peer closed it.
pub(crate) struct Closed {
    pub sid: Sid,
    pub _work: Option<WorkGuard>,
    /// Completes once the FIN reached the transport; dropped if the session
    /// ends first.
    pub complete: Option<oneshot::Sender<()>>,
}

#[derive(Default)]
pub(crate) struct Status {
    pub closed: CancellationToken,
    pub error: OnceLock<String>,
}

impl Status {
    pub fn close(&self, error: Option<String>) {
        if let Some(error) = error {
            let _ = self.error.set(error);
        }
        self.closed.cancel();
    }

    fn error(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            self.error
                .get()
                .cloned()
                .unwrap_or_else(|| "AnyTLS stream closed".into()),
        )
    }
}

pub(crate) struct LogicalStream {
    sid: Sid,
    incoming: mpsc::UnboundedReceiver<Received>,
    reader: ChunkReader,
    credit: Option<OwnedSemaphorePermit>,
    outgoing: PollSender<Write>,
    closing: mpsc::UnboundedSender<Closed>,
    work: Option<WorkGuard>,
    status: Arc<Status>,
    closed: Pin<Box<WaitForCancellationFutureOwned>>,
    pool: Pool,
    shutdown: bool,
    shutdown_completed: bool,
    closing_complete: Option<oneshot::Receiver<()>>,
}

impl LogicalStream {
    pub fn new(
        sid: Sid,
        incoming: mpsc::UnboundedReceiver<Received>,
        outgoing: mpsc::Sender<Write>,
        closing: mpsc::UnboundedSender<Closed>,
        status: Arc<Status>,
        work: Option<WorkGuard>,
    ) -> Self {
        Self {
            sid,
            incoming,
            reader: ChunkReader::new(),
            credit: None,
            outgoing: PollSender::new(outgoing),
            closing,
            work,
            closed: Box::pin(status.closed.clone().cancelled_owned()),
            status,
            pool: Pool::shared(),
            shutdown: false,
            shutdown_completed: false,
            closing_complete: None,
        }
    }

    fn poll_next_chunk(
        incoming: &mut mpsc::UnboundedReceiver<Received>,
        credit: &mut Option<OwnedSemaphorePermit>,
        status: &Status,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Bytes>>> {
        *credit = None;
        match ready!(incoming.poll_recv(cx)) {
            Some(Received { bytes, credit: c }) => {
                *credit = Some(c);
                Poll::Ready(Ok(Some(bytes)))
            }
            None if status.error.get().is_some() => Poll::Ready(Err(status.error())),
            None => Poll::Ready(Ok(None)),
        }
    }

    fn poll_reserve(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.shutdown {
                return Poll::Ready(Err(self.status.error()));
            }
            if self.status.closed.is_cancelled() {
                return Poll::Ready(Err(match self.status.error.get() {
                    Some(_) => self.status.error(),
                    None => PeerStoppedReading::error(),
                }));
            }
            if let Poll::Ready(reserved) = self.outgoing.poll_reserve(cx) {
                reserved.map_err(|_| self.status.error())?;
                return Poll::Ready(Ok(()));
            }
            // A FIN must reach a writer waiting for queue space as well.
            ready!(self.closed.as_mut().poll(cx));
        }
    }

    /// Requires a slot from `poll_reserve`.
    fn send(&mut self, data: Bytes) -> io::Result<()> {
        let write = Write::Push {
            sid: self.sid,
            data,
        };
        self.outgoing
            .send_item(write)
            .map_err(|_| self.status.error())
    }
}

impl Drop for LogicalStream {
    fn drop(&mut self) {
        if self.shutdown_completed {
            return;
        }
        // At most a shutdown and a drop notice exist per admitted stream, so
        // this channel stays bounded independently of data backpressure.
        let _ = self.closing.send(Closed {
            sid: self.sid,
            _work: self.work.take(),
            complete: None,
        });
    }
}

impl AsyncRead for LogicalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let incoming = &mut this.incoming;
        let credit = &mut this.credit;
        let status = &this.status;
        ready!(this.reader.poll_read(cx, out, |cx| {
            Self::poll_next_chunk(incoming, credit, status, cx)
        }))?;
        if !this.reader.has_pending() {
            this.credit = None;
        }
        Poll::Ready(Ok(()))
    }
}

/// Writes queue PSH frames behind this stream's earlier frames. The peer's FIN
/// closes both directions: later writes fail with [`PeerStoppedReading`],
/// while bytes that arrived before the FIN stay readable.
impl AsyncWrite for LogicalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_reserve(cx))?;
        let length = bytes.len().min(CHUNK);
        let data = self.pool.copy(&bytes[..length]);
        self.send(data)?;
        Poll::Ready(Ok(length))
    }

    /// Like a TCP send buffer: accepted writes already belong to the session
    /// writer, which flushes whenever it drains its queue. Failing to send them
    /// surfaces on later writes and on shutdown.
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// AnyTLS has no half-close: FIN ends both directions, so replies, and a
    /// SYNACK rejection, arriving after it have no stream left to reach. The
    /// reference client closes its stream the same way when its upload ends.
    /// Completes once FIN and every earlier write reached the transport, or
    /// the peer closed the stream first.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.shutdown = true;
            self.outgoing.abort_send();
            if !self.status.closed.is_cancelled() {
                let (complete, completed) = oneshot::channel();
                let closed = Closed {
                    sid: self.sid,
                    _work: None,
                    complete: Some(complete),
                };
                self.closing.send(closed).map_err(|_| self.status.error())?;
                self.closing_complete = Some(completed);
            }
        }
        if let Some(completed) = &mut self.closing_complete {
            let sent = ready!(Pin::new(completed).poll(cx));
            self.closing_complete = None;
            sent.map_err(|_| self.status.error())?;
        }
        self.shutdown_completed = true;
        // A session failure or a rejected handshake leaves an error behind.
        match self.status.error.get() {
            Some(_) => Poll::Ready(Err(self.status.error())),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl Stream for LogicalStream {
    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let this = self.get_mut();
        let incoming = &mut this.incoming;
        let credit = &mut this.credit;
        let status = &this.status;
        this.reader
            .poll_read_chunk(cx, |cx| Self::poll_next_chunk(incoming, credit, status, cx))
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        let this = self.get_mut();
        this.reader.consume_chunk(bytes);
        if !this.reader.has_pending() {
            // Dropping the permit returns its credit to the session reader.
            this.credit = None;
        }
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_reserve(cx))?;
        let data = bytes.split_to(bytes.len().min(CHUNK));
        let length = data.len();
        self.send(data)?;
        Poll::Ready(Ok(length))
    }
}
