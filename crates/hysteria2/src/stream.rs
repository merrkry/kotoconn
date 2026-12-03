//! I/O adaptation only. h3-quinn retains HTTP/3's Quinn stream implementation.
use bytes::Bytes;
use h3::quic::{self, BidiStream, RecvStream, SendStream, SendStreamUnframed};
use kotoconn_protocol::{ChunkReader, PeerStoppedReading};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type Error = quic::StreamErrorIncoming;

fn map_h3_write_error(error: Error) -> io::Error {
    match error {
        quic::StreamErrorIncoming::StreamTerminated { .. } => PeerStoppedReading::error(),
        other => io::Error::other(other),
    }
}

fn map_quinn_write_error(error: quinn::WriteError) -> io::Error {
    match error {
        quinn::WriteError::Stopped(_) => PeerStoppedReading::error(),
        other => other.into(),
    }
}

fn map_quinn_io_error(error: io::Error) -> io::Error {
    if error
        .get_ref()
        .and_then(|e| e.downcast_ref::<quinn::WriteError>())
        .is_some_and(|e| matches!(e, quinn::WriteError::Stopped(_)))
    {
        return PeerStoppedReading::error();
    }
    error
}

pub struct Receive {
    reader: ChunkReader,
    inner: h3_quinn::RecvStream,
}

impl RecvStream for Receive {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Error>> {
        debug_assert!(!self.reader.is_lent());
        if self.reader.has_pending() {
            return Poll::Ready(Ok(Some(self.reader.take_pending())));
        }
        self.inner.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.inner.stop_sending(code);
    }

    fn recv_id(&self) -> quic::StreamId {
        self.inner.recv_id()
    }
}

pub struct Stream {
    send: h3_quinn::SendStream<Bytes>,
    pub recv: Receive,
}

impl Stream {
    pub fn new(stream: h3_quinn::BidiStream<Bytes>) -> Self {
        let (send, inner) = stream.split();
        Self {
            send,
            recv: Receive {
                reader: ChunkReader::new(),
                inner,
            },
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let inner = &mut this.recv.inner;
        ready!(this.recv.reader.poll_read(cx, out, |cx| {
            inner.poll_data(cx).map_err(io::Error::other)
        }))?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.send
            .poll_send(cx, &mut bytes)
            .map_err(map_h3_write_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_ready(cx).map_err(map_h3_write_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send.poll_finish(cx).map_err(map_h3_write_error)
    }
}

impl kotoconn_protocol::Stream for Stream {
    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buffer: &mut kotoconn_protocol::ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let this = self.get_mut();
        let inner = &mut this.recv.inner;
        this.recv
            .reader
            .poll_read_chunk(cx, |cx| inner.poll_data(cx).map_err(io::Error::other))
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        self.get_mut().recv.reader.consume_chunk(bytes);
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.poll_send(cx, bytes).map_err(map_h3_write_error)
    }
}

impl RecvStream for Stream {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, Error>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code);
    }

    fn recv_id(&self) -> quic::StreamId {
        self.recv.recv_id()
    }
}

impl SendStream<Bytes> for Stream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.send.poll_ready(cx)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code);
    }

    fn send_data<T: Into<quic::WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), Error> {
        self.send.send_data(data)
    }

    fn send_id(&self) -> quic::StreamId {
        self.send.send_id()
    }
}

impl BidiStream<Bytes> for Stream {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = Receive;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

/// Direct Quinn bidirectional stream for client TCP tunnels, avoiding a
/// throwaway `h3_quinn::Connection` wrapper on every opened stream.
pub struct ClientStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    owner: Option<Box<dyn Send + Sync>>,
}

impl ClientStream {
    pub fn retain(&mut self, owner: Box<dyn Send + Sync>) {
        debug_assert!(self.owner.is_none());
        self.owner = Some(owner);
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, out)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, bytes)
            .map_err(map_quinn_write_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(map_quinn_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(map_quinn_io_error)
    }
}

impl kotoconn_protocol::Stream for ClientStream {}

pub async fn open(connection: &quinn::Connection) -> anyhow::Result<ClientStream> {
    let (send, recv) = connection.open_bi().await?;
    Ok(ClientStream {
        send,
        recv,
        owner: None,
    })
}

/// Read only the first frame type. Preserve every byte for ordinary HTTP/3.
pub async fn classify(mut stream: Stream) -> anyhow::Result<(bool, Stream)> {
    use tokio::io::AsyncReadExt;
    let mut prefix = [0; 8];
    stream.read_exact(&mut prefix[..1]).await?;
    let length = 1 << (prefix[0] >> 6);
    stream.read_exact(&mut prefix[1..length]).await?;
    let frame = crate::wire::decode_varint(&mut &prefix[..length])?;
    let tcp = frame == crate::wire::TCP_REQUEST;
    if !tcp {
        let pending = stream.recv.reader.take_pending();
        let mut restored = Vec::with_capacity(length + pending.len());
        restored.extend_from_slice(&prefix[..length]);
        restored.extend_from_slice(&pending);
        stream.recv.reader.set_pending(restored.into());
    }
    Ok((tcp, stream))
}
