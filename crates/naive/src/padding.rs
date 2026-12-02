use bytes::{Buf, Bytes, BytesMut};
use kotoconn_protocol::{ChunkBuffer, Stream};
use rand::Rng;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::io::poll_read_buf;

const FIRST_PADDINGS: u8 = 8;
const MAX_PAYLOAD: usize = u16::MAX as usize;

/// The header's presence negotiates padding independently for every tunnel.
pub(crate) fn header(response: bool) -> String {
    const ALPHABET: &[u8] = b"!#$()+<>?@[]^`{}";
    let mut rng = rand::rng();
    let length = if response {
        rng.random_range(30..62)
    } else {
        rng.random_range(16..32)
    };
    (0..length)
        .map(|index| {
            if index < 16 {
                ALPHABET[rng.random_range(0..ALPHABET.len())] as char
            } else {
                '~'
            }
        })
        .collect()
}

pub(crate) struct Padding<T> {
    io: T,
    read_remaining: u8,
    read_buf: BytesMut,
    read_payload: Bytes,
    read_lent: usize,
    write_remaining: u8,
    write_buf: BytesMut,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Padding<T> {
    pub(crate) fn new(io: T, enabled: bool) -> Self {
        let remaining = if enabled { FIRST_PADDINGS } else { 0 };
        Self {
            io,
            read_remaining: remaining,
            read_buf: BytesMut::new(),
            read_payload: Bytes::new(),
            read_lent: 0,
            write_remaining: remaining,
            write_buf: BytesMut::new(),
        }
    }

    fn decode_buffered(&mut self) -> Option<Bytes> {
        while !self.read_buf.is_empty() {
            if self.read_remaining == 0 {
                let tail = std::mem::take(&mut self.read_buf).freeze();
                return Some(tail);
            }
            if self.read_buf.len() < 3 {
                return None;
            }
            let payload = u16::from_be_bytes([self.read_buf[0], self.read_buf[1]]) as usize;
            let padding = self.read_buf[2] as usize;
            let total = 3 + payload + padding;
            if self.read_buf.len() < total {
                self.read_buf.reserve(total - self.read_buf.len());
                return None;
            }
            self.read_buf.advance(3);
            let bytes = self.read_buf.split_to(payload).freeze();
            self.read_buf.advance(padding);
            self.read_remaining -= 1;
            if self.read_remaining == 0 && self.read_buf.is_empty() {
                self.read_buf = BytesMut::new();
            }
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
        None
    }

    fn poll_next_payload(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        loop {
            if let Some(bytes) = self.decode_buffered() {
                return Poll::Ready(Ok(Some(bytes)));
            }
            if self.read_remaining == 0 {
                return Poll::Ready(Ok(None));
            }
            if self.read_buf.capacity() - self.read_buf.len() < 4096 {
                self.read_buf.reserve(4096);
            }
            let read = ready!(poll_read_buf(
                Pin::new(&mut self.io),
                cx,
                &mut self.read_buf
            ))?;
            if read == 0 {
                if self.read_buf.is_empty() {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated Naive padded frame",
                )));
            }
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, &self.write_buf))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.write_buf.advance(written);
        }
        if self.write_remaining == 0 && self.write_buf.capacity() > 0 {
            self.write_buf = BytesMut::new();
        }
        Poll::Ready(Ok(()))
    }

    fn encode_frame(&mut self, bytes: &[u8]) {
        debug_assert!(self.write_remaining > 0);
        debug_assert!(!bytes.is_empty() && bytes.len() <= MAX_PAYLOAD);
        let padding = rand::rng().random_range(0..=255_u8);
        self.write_buf
            .reserve(3 + bytes.len() + usize::from(padding));
        self.write_buf
            .extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        self.write_buf.extend_from_slice(&[padding]);
        self.write_buf.extend_from_slice(bytes);
        self.write_buf
            .resize(self.write_buf.len() + usize::from(padding), 0);
        self.write_remaining -= 1;
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Padding<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        debug_assert_eq!(self.read_lent, 0);
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !self.read_payload.is_empty() {
            let n = out.remaining().min(self.read_payload.len());
            out.put_slice(&self.read_payload.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.read_remaining == 0 && self.read_buf.is_empty() {
            return Pin::new(&mut self.io).poll_read(cx, out);
        }
        let Some(bytes) = ready!(self.poll_next_payload(cx))? else {
            if self.read_remaining == 0 && self.read_buf.is_empty() {
                return Pin::new(&mut self.io).poll_read(cx, out);
            }
            return Poll::Ready(Ok(()));
        };
        let n = out.remaining().min(bytes.len());
        out.put_slice(&bytes[..n]);
        if n < bytes.len() {
            self.read_payload = bytes.slice(n..);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Padding<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write(cx))?;
        if self.write_remaining == 0 {
            return Pin::new(&mut self.io).poll_write(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = bytes.len().min(MAX_PAYLOAD);
        self.encode_frame(&bytes[..n]);
        if let Poll::Ready(result) = self.poll_drain_write(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl<T: Stream + Unpin> Stream for Padding<T> {
    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        debug_assert_eq!(self.read_lent, 0);
        if !self.read_payload.is_empty() {
            self.read_lent = self.read_payload.len();
            return Poll::Ready(Ok(self.read_payload.clone()));
        }
        if self.read_remaining == 0 && self.read_buf.is_empty() {
            return Pin::new(&mut self.io).poll_read_chunk(cx, buffer);
        }
        let Some(bytes) = ready!(self.poll_next_payload(cx))? else {
            if self.read_remaining == 0 && self.read_buf.is_empty() {
                return Pin::new(&mut self.io).poll_read_chunk(cx, buffer);
            }
            return Poll::Ready(Ok(Bytes::new()));
        };
        self.read_payload = bytes;
        self.read_lent = self.read_payload.len();
        Poll::Ready(Ok(self.read_payload.clone()))
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        if self.read_lent > 0 {
            debug_assert!(bytes <= self.read_lent);
            self.read_lent -= bytes;
            self.read_payload.advance(bytes);
        } else {
            Pin::new(&mut self.io).consume_chunk(bytes);
        }
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write(cx))?;
        if self.write_remaining == 0 {
            return Pin::new(&mut self.io).poll_write_chunk(cx, bytes);
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = bytes.len().min(MAX_PAYLOAD);
        let chunk = bytes.split_to(n);
        self.encode_frame(&chunk);
        if let Poll::Ready(result) = self.poll_drain_write(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn fragmented_padding_empty_frames_and_raw_transition() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let mut padded = Padding::new(reader, true);
        let send = tokio::spawn(async move {
            for frame in 0..FIRST_PADDINGS {
                let payload: &[u8] = if frame % 2 == 0 { b"" } else { b"abc" };
                let wire = [
                    vec![0, payload.len() as u8, 2],
                    payload.to_vec(),
                    vec![0, 0],
                ]
                .concat();
                writer.write_all(&wire).await.unwrap();
            }
            writer.write_all(b"unframed ninth chunk").await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut out = Vec::new();
        padded.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abcabcabcabcunframed ninth chunk");
        assert_eq!(padded.read_remaining, 0);
        assert!(padded.read_buf.is_empty());
        send.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_truncated_frames_but_accepts_eof_between_frames() {
        for bytes in [&[0][..], &[0, 1], &[0, 1, 0], &[0, 1, 2, 42, 0]] {
            let (mut writer, reader) = tokio::io::duplex(16);
            writer.write_all(bytes).await.unwrap();
            drop(writer);
            let mut padded = Padding::new(reader, true);
            let mut out = Vec::new();
            assert!(padded.read_to_end(&mut out).await.is_err());
        }
        let (writer, reader) = tokio::io::duplex(16);
        drop(writer);
        let mut padded = Padding::new(reader, true);
        let mut out = Vec::new();
        assert_eq!(padded.read_to_end(&mut out).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn tiny_buffers_preserve_large_writes_and_half_close() {
        let (a, b) = tokio::io::duplex(7);
        let mut a = Padding::new(a, true);
        let mut b = Padding::new(b, true);
        let payload = vec![123; 200_000];
        let sending = async {
            a.write_all(&payload).await.unwrap();
            a.shutdown().await.unwrap();
            let mut response = Vec::new();
            a.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"after FIN");
        };
        let receiving = async {
            let mut received = Vec::new();
            b.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            b.write_all(b"after FIN").await.unwrap();
            b.shutdown().await.unwrap();
        };
        tokio::join!(sending, receiving);
    }
}
