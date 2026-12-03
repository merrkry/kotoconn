use crate::{
    authorization,
    padding::{self, Padding},
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use h2::{RecvStream, SendStream};
use http::{Method, Response, StatusCode};
use kotoconn_config::NaiveInboundConfig;
use kotoconn_protocol::{
    self as p, BoundServer, BoxStream, ChunkReader, ServerContext, accept_handshake_with,
    authority, tls,
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type Connection = h2::server::Connection<tokio_rustls::server::TlsStream<BoxStream>, Bytes>;

async fn handshake(
    tls: TlsAcceptor,
    io: BoxStream,
    stopping: &CancellationToken,
    timeout: std::time::Duration,
) -> Result<Option<Connection>> {
    let handshake = async {
        let tls = tls.accept(io).await?;
        ensure!(
            tls.get_ref().1.alpn_protocol() == Some(b"h2"),
            "Naive requires HTTP/2 ALPN"
        );

        Ok::<_, anyhow::Error>(
            h2::server::Builder::new()
                .max_concurrent_streams(1024)
                .max_header_list_size(16 * 1024)
                .initial_window_size(8 * 1024 * 1024)
                .initial_connection_window_size(32 * 1024 * 1024)
                .handshake(tls)
                .await?,
        )
    };

    // Bound TLS and HTTP/2 peer I/O, and release unadmitted connections as soon
    // as the listener stops instead of retaining them through the drain period.
    accept_handshake_with(stopping, timeout, handshake).await
}

pub struct Server {
    tls: TlsAcceptor,
    authorization: String,
}

impl Server {
    pub fn new(options: &NaiveInboundConfig) -> Result<Self> {
        let tls = tls::server_config(
            &options.tls.certificate,
            &options.tls.private_key,
            None,
            &[b"h2"],
        )?;

        Ok(Self {
            tls: TlsAcceptor::from(Arc::new(tls)),
            authorization: authorization(&options.username, &options.password)?,
        })
    }
}

impl p::Server for Server {
    fn bind(
        &self,
        address: SocketAddr,
        context: ServerContext,
    ) -> BoxFuture<'_, Result<BoundServer>> {
        Box::pin(async move {
            let listener = TcpListener::bind(address).await?;
            let local_addr = listener.local_addr()?;
            let tls = self.tls.clone();
            let authorization = self.authorization.clone();

            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    let handler = context.handler.clone();
                    let stopping = context.stopping.clone();
                    let handshake_timeout = context.handshake_timeout;
                    p::accept_loop(listener, context, move |io, peer, _, scope| {
                        let tls = tls.clone();
                        let authorization = authorization.clone();
                        let handler = handler.clone();
                        let stopping = stopping.clone();

                        async move {
                            let _close = scope.clone().close_on_drop();
                            let Some(mut connection) =
                                handshake(tls, io, &stopping, handshake_timeout).await?
                            else {
                                return Ok(());
                            };

                            let mut draining = false;
                            loop {
                                let request = tokio::select! {
                                    biased;
                                    _ = stopping.cancelled(), if !draining => {
                                        connection.graceful_shutdown();
                                        draining = true;
                                        continue;
                                    }
                                    request = connection.accept() => request,
                                };
                                let Some(request) = request else {
                                    break;
                                };
                                let (request, mut response) = request?;
                                if draining {
                                    response.send_reset(h2::Reason::REFUSED_STREAM);
                                    continue;
                                }
                                let authenticated = request
                                    .headers()
                                    .get(http::header::PROXY_AUTHORIZATION)
                                    .is_some_and(|value| {
                                        bool::from(value.as_bytes().ct_eq(authorization.as_bytes()))
                                    });
                                if !authenticated {
                                    if let Err(error) = response.send_response(
                                        Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(())?,
                                        true,
                                    ) {
                                        tracing::debug!(
                                            %error,
                                            "Naive H2 stream closed before auth rejection"
                                        );
                                    }
                                    continue;
                                }

                                let destination = request
                                    .uri()
                                    .authority()
                                    .filter(|_| request.method() == Method::CONNECT)
                                    .and_then(|value| authority::parse(value.as_str()).ok());
                                let Some(destination) = destination else {
                                    if let Err(error) = response.send_response(
                                        Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .body(())?,
                                        true,
                                    ) {
                                        tracing::debug!(
                                            %error,
                                            "Naive H2 stream closed before bad-request reply"
                                        );
                                    }
                                    continue;
                                };
                                let padded = request.headers().contains_key("padding");
                                let mut reply = Response::builder().status(StatusCode::OK);
                                if padded {
                                    reply = reply.header("padding", padding::header(true));
                                }
                                // Admission precedes routing, as with the other inbound adapters.
                                let send = match response.send_response(reply.body(())?, false) {
                                    Ok(send) => send,
                                    Err(error) => {
                                        tracing::debug!(
                                            %error,
                                            "Naive H2 stream closed before CONNECT reply"
                                        );
                                        continue;
                                    }
                                };
                                let io = Padding::new(H2Io::new(request.into_body(), send), padded);
                                let session = scope.child();
                                let handler = handler.clone();
                                let work_scope = session.clone();
                                session.spawn(async move {
                                    handler
                                        .tcp(peer, destination, Box::pin(io), work_scope)
                                        .await
                                })?;
                            }
                            Ok(())
                        }
                    })
                    .await
                }),
            })
        })
    }
}

struct H2Io {
    recv: RecvStream,
    send: SendStream<Bytes>,
    reader: ChunkReader,
    eof: bool,
    shutdown: bool,
}

impl H2Io {
    fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            reader: ChunkReader::new(),
            eof: false,
            shutdown: false,
        }
    }

    fn poll_next_chunk(
        recv: &mut RecvStream,
        eof: &mut bool,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<Bytes>>> {
        if *eof {
            return Poll::Ready(Ok(None));
        }
        match ready!(recv.poll_data(cx)) {
            Some(Ok(bytes)) => Poll::Ready(Ok(Some(bytes))),
            Some(Err(error)) => Poll::Ready(Err(io::Error::other(error))),
            None => {
                *eof = true;
                Poll::Ready(Ok(None))
            }
        }
    }
    fn poll_reserve_write(
        &mut self,
        cx: &mut Context<'_>,
        wanted: usize,
    ) -> Poll<io::Result<usize>> {
        if self.shutdown {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if wanted == 0 {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(wanted);
        while self.send.capacity() == 0 {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        Poll::Ready(Ok(wanted.min(self.send.capacity())))
    }
}

impl AsyncRead for H2Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let recv = &mut this.recv;
        let eof = &mut this.eof;
        let n = ready!(
            this.reader
                .poll_read(cx, out, |cx| { Self::poll_next_chunk(recv, eof, cx) })
        )?;
        if n > 0 {
            this.recv
                .flow_control()
                .release_capacity(n)
                .map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wanted = bytes.len().min(64 * 1024);
        let n = ready!(self.poll_reserve_write(cx, wanted))?;
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        self.send
            .send_data(Bytes::copy_from_slice(&bytes[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown {
            self.send
                .send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            self.shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl p::Stream for H2Io {
    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buffer: &mut p::ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let this = self.get_mut();
        let recv = &mut this.recv;
        let eof = &mut this.eof;
        this.reader
            .poll_read_chunk(cx, |cx| Self::poll_next_chunk(recv, eof, cx))
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        let this = self.get_mut();
        this.reader.consume_chunk(bytes);
        if bytes > 0 {
            let _ = this.recv.flow_control().release_capacity(bytes);
        }
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.poll_reserve_write(cx, bytes.len()))?;
        if n == 0 {
            return Poll::Ready(Ok(0));
        }
        let chunk = bytes.split_to(n);
        self.send
            .send_data(chunk, false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
}

impl Drop for H2Io {
    fn drop(&mut self) {
        if !self.eof || !self.shutdown {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::TlsConnector;

    fn tls_pair() -> (TlsAcceptor, TlsConnector) {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server = Server::new(&NaiveInboundConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            username: "user".into(),
            password: "secret".into(),
            tls: kotoconn_config::TlsServerConfig {
                certificate: certificate.cert.pem(),
                private_key: certificate.signing_key.serialize_pem().into(),
            },
        })
        .unwrap();
        let client = tls::client_config(Some(&certificate.cert.pem()), None, &[b"h2"]).unwrap();

        (server.tls, TlsConnector::from(Arc::new(client)))
    }

    #[tokio::test]
    async fn stopping_cancels_tls_and_http2_handshakes() {
        let (server, client) = tls_pair();
        for complete_tls in [false, true] {
            let (io, peer) = tokio::io::duplex(65536);
            let stopping = CancellationToken::new();
            let opening = handshake(
                server.clone(),
                Box::pin(io),
                &stopping,
                p::HANDSHAKE_TIMEOUT,
            );
            tokio::pin!(opening);

            let _peer = if complete_tls {
                // Completing TLS proves the server has accepted the connection.
                // Retain the peer without sending the HTTP/2 preface.
                Some(tokio::select! {
                    result = client.connect("localhost".try_into().unwrap(), peer) => result.unwrap(),
                    _ = &mut opening => panic!("HTTP/2 preface has not been sent"),
                })
            } else {
                assert!(futures_util::poll!(&mut opening).is_pending());
                stopping.cancel();
                assert!(opening.await.unwrap().is_none());
                continue;
            };
            assert!(futures_util::poll!(&mut opening).is_pending());

            stopping.cancel();
            assert!(opening.await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn h2io_writes_large_chunks_without_16k_cap_and_isolates_stream_resets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (a, b) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(256 * 1024)
                .initial_connection_window_size(256 * 1024)
                .handshake::<_, Bytes>(a)
                .await
                .unwrap();
            let (req, mut resp) = conn.accept().await.unwrap().unwrap();
            let send = resp
                .send_response(
                    Response::builder().status(StatusCode::OK).body(()).unwrap(),
                    false,
                )
                .unwrap();
            let mut io = H2Io::new(req.into_body(), send);
            let drive = tokio::spawn(async move {
                while let Some(res) = conn.accept().await {
                    let (_req, mut resp) = res.unwrap();
                    let _ = resp.send_response(
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(())
                            .unwrap(),
                        true,
                    );
                }
            });
            let mut payload = Bytes::from(vec![0xabu8; 48 * 1024]);
            let written = std::future::poll_fn(|cx| {
                p::Stream::poll_write_chunk(Pin::new(&mut io), cx, &mut payload)
            })
            .await
            .unwrap();
            assert_eq!(written, 48 * 1024);
            assert!(payload.is_empty());
            io.shutdown().await.unwrap();
            let mut back = Vec::new();
            io.read_to_end(&mut back).await.unwrap();
            assert_eq!(back, b"ok");
            drive.abort();
        });

        let (mut client, h2_conn) = h2::client::Builder::new()
            .initial_window_size(256 * 1024)
            .initial_connection_window_size(256 * 1024)
            .handshake::<_, Bytes>(b)
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri("example.com:443")
            .body(())
            .unwrap();
        let (resp_fut, mut send_stream) = client.send_request(req, false).unwrap();

        // Reset a second stream before response arrives; the primary stream must survive.
        let req2 = http::Request::builder()
            .method(Method::GET)
            .uri("https://example.com/")
            .body(())
            .unwrap();
        let (resp2_fut, mut send2) = client.send_request(req2, true).unwrap();
        send2.send_reset(h2::Reason::CANCEL);
        drop(resp2_fut);

        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            received.extend_from_slice(&chunk);
        }
        assert_eq!(received.len(), 48 * 1024);
        assert!(received.iter().all(|&b| b == 0xab));
        send_stream
            .send_data(Bytes::from_static(b"ok"), true)
            .unwrap();

        server_task.await.unwrap();
        conn_task.abort();
    }
}
