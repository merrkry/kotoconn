//! HTTP/1 CONNECT adapter. HTTP has no datagram carrier capability.
use anyhow::{Result, bail, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub struct Client {
    pub endpoint: ServerEndpoint,
    pub carrier: Arc<dyn Connector>,
}

impl p::OutboundAdapter for Client {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            tcp: self.carrier.capabilities().tcp,
            udp: false,
            domain_targets: true,
        }
    }

    fn tcp(&self, target: Endpoint, scope: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        Box::pin(async move {
            let carrier = self.carrier.capabilities();
            carrier.require(Capabilities::TCP)?;
            let authority = p::authority::format(&target)?;

            let mut stream = self
                .carrier
                .tcp_scoped(self.endpoint.target(carrier).await?, scope.clone())
                .await?;
            let trailing = with_handshake_timeout(async {
                stream
                    .write_all(
                        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
                            .as_bytes(),
                    )
                    .await?;
                stream.flush().await?;

                let (head, trailing) = read_header(&mut stream).await?;
                let code = response_code(&head)?;
                ensure!((200..300).contains(&code), "CONNECT rejected: {code}");
                Ok(trailing)
            })
            .await?;
            Ok(p::prefix(trailing, stream))
        })
    }

    fn udp(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<Datagram>> {
        Box::pin(async { bail!("HTTP CONNECT does not support UDP") })
    }
}

pub struct Server;

impl p::Server for Server {
    fn bind(
        &self,
        address: SocketAddr,
        context: ServerContext,
    ) -> BoxFuture<'_, Result<BoundServer>> {
        Box::pin(async move {
            let listener = TcpListener::bind(address).await?;
            let local_addr = listener.local_addr()?;

            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    let handler = context.handler.clone();
                    let stopping = context.stopping.clone();
                    let handshake_timeout = context.handshake_timeout;

                    accept_loop(listener, context, move |stream, peer, _, scope| {
                        let handler = handler.clone();
                        let stopping = stopping.clone();

                        async move {
                            let Some((destination, stream)) = accept_handshake_with(
                                &stopping,
                                handshake_timeout,
                                handshake(stream),
                            )
                            .await?
                            else {
                                return Ok(());
                            };

                            handler.tcp(peer, destination, stream, scope).await
                        }
                    })
                    .await
                }),
            })
        })
    }
}

async fn handshake(mut stream: BoxStream) -> Result<(Endpoint, BoxStream)> {
    let (request, trailing) = read_header(&mut stream).await?;

    let destination = match destination(&request) {
        Ok(destination) => destination,
        Err(error) => {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            stream.flush().await?;
            return Err(error);
        }
    };

    // This acknowledges admission to Kotoconn, independently of routing.
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    stream.flush().await?;

    Ok((destination, p::prefix(trailing, stream)))
}

fn parse_with_fallback<'a, T>(
    header: &'a [u8],
    parse: impl for<'b> Fn(
        &'a [u8],
        &'b mut [httparse::Header<'a>],
    ) -> std::result::Result<Result<T>, httparse::Error>,
) -> Result<T> {
    let mut small = [httparse::EMPTY_HEADER; 64];
    match parse(header, &mut small) {
        Ok(result) => result,
        Err(httparse::Error::TooManyHeaders) => {
            let mut large = [httparse::EMPTY_HEADER; 256];
            parse(header, &mut large)?
        }
        Err(error) => Err(error.into()),
    }
}

fn response_code(header: &[u8]) -> Result<u16> {
    parse_with_fallback(header, |header, headers| {
        let mut response = httparse::Response::new(headers);
        match response.parse(header)? {
            httparse::Status::Complete(n) if n == header.len() => Ok(response
                .code
                .ok_or_else(|| anyhow::anyhow!("missing CONNECT response status"))),
            _ => Ok(Err(anyhow::anyhow!(
                "incomplete or malformed CONNECT response"
            ))),
        }
    })
}

fn destination(header: &[u8]) -> Result<Endpoint> {
    parse_with_fallback(header, |header, headers| {
        let mut request = httparse::Request::new(headers);
        match request.parse(header)? {
            httparse::Status::Complete(n) if n == header.len() => {
                if request.method != Some("CONNECT") {
                    return Ok(Err(anyhow::anyhow!("only HTTP CONNECT is supported")));
                }
                Ok(request
                    .path
                    .ok_or_else(|| anyhow::anyhow!("missing authority"))
                    .and_then(p::authority::parse))
            }
            _ => Ok(Err(anyhow::anyhow!("incomplete or malformed HTTP request"))),
        }
    })
}

async fn read_header(stream: &mut (impl AsyncRead + Unpin)) -> Result<(Bytes, Bytes)> {
    const MAX_HEADER: usize = 16 * 1024;
    let mut buf = BytesMut::with_capacity(4096);
    while buf.len() < MAX_HEADER {
        let prev_len = buf.len();
        if buf.capacity() == prev_len {
            buf.reserve((MAX_HEADER - prev_len).min(4096));
        }
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            bail!("unexpected EOF while reading HTTP header");
        }
        let search_start = prev_len.saturating_sub(3);
        if let Some(pos) = buf[search_start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = search_start + pos + 4;
            ensure!(end <= MAX_HEADER, "HTTP header exceeds 16 KiB");
            let head = buf.split_to(end).freeze();
            return Ok((head, buf.freeze()));
        }
    }
    bail!("HTTP header exceeds 16 KiB")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    #[test]
    fn parses_requests_and_responses_with_more_than_64_headers() {
        let mut req = String::from("CONNECT example.com:443 HTTP/1.1\r\n");
        let mut resp = String::from("HTTP/1.1 200 Connection Established\r\n");
        for i in 0..80 {
            req.push_str(&format!("X-H-{i}: v\r\n"));
            resp.push_str(&format!("X-H-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        resp.push_str("\r\n");
        assert_eq!(
            destination(req.as_bytes()).unwrap(),
            Endpoint::Domain {
                name: "example.com".into(),
                port: 443,
            }
        );
        assert_eq!(response_code(resp.as_bytes()).unwrap(), 200);
    }

    #[tokio::test]
    async fn header_scans_across_chunks_and_preserves_trailing_body() {
        let (mut writer, mut reader) = tokio::io::duplex(7);
        let send = tokio::spawn(async move {
            writer
                .write_all(
                    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\ntrailing",
                )
                .await
                .unwrap();
        });
        let (head, trailing) = read_header(&mut reader).await.unwrap();
        assert_eq!(
            &head[..],
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
        let mut rest = trailing.to_vec();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"trailing");
        send.await.unwrap();
    }

    #[test]
    fn rejects_bare_lf_smuggled_headers() {
        let smuggled_req = b"CONNECT a.example:443 HTTP/1.1\n\nGET /evil HTTP/1.1\r\n\r\n";
        assert!(destination(smuggled_req).is_err());
        let smuggled_resp = b"HTTP/1.1 200 OK\n\nSMUGGLED\r\n\r\n";
        assert!(response_code(smuggled_resp).is_err());
    }

    #[tokio::test]
    async fn client_and_server_round_trip_with_pipelined_payload() {
        struct EchoTcp;
        impl InboundHandler for EchoTcp {
            fn tcp(
                &self,
                _: SocketAddr,
                destination: Endpoint,
                mut stream: BoxStream,
                _: Scope,
            ) -> BoxFuture<'_, Result<()>> {
                Box::pin(async move {
                    assert_eq!(
                        destination,
                        Endpoint::Domain {
                            name: "example.com".into(),
                            port: 443,
                        }
                    );
                    let mut buf = [0u8; 64];
                    let n = stream.read(&mut buf).await?;
                    stream.write_all(&buf[..n]).await?;
                    stream.shutdown().await?;
                    Ok(())
                })
            }
            fn udp(&self, _: SocketAddr, _: Datagram) -> BoxFuture<'_, Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }
        struct DirectCarrier {
            scope: Scope,
        }
        impl Connector for DirectCarrier {
            fn scope(&self) -> &Scope {
                &self.scope
            }
            fn capabilities(&self) -> Capabilities {
                Capabilities::TCP
            }
            fn tcp_scoped(&self, target: Endpoint, _: Scope) -> BoxFuture<'_, Result<BoxStream>> {
                Box::pin(async move {
                    let addr = socket_addr(&target)?;
                    Ok(Box::pin(TcpStream::connect(addr).await?) as BoxStream)
                })
            }
            fn udp_scoped(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<Datagram>> {
                Box::pin(async { bail!("no udp") })
            }
        }
        struct UnusedResolver;
        impl Resolver for UnusedResolver {
            fn resolve(&self, _: String) -> BoxFuture<'_, Result<Vec<std::net::IpAddr>>> {
                Box::pin(async { Ok(vec![]) })
            }
        }

        let scope = Scope::new();
        let stopping = CancellationToken::new();
        let bound = p::Server::bind(
            &Server,
            "127.0.0.1:0".parse().unwrap(),
            ServerContext {
                handler: Arc::new(EchoTcp),
                scope: scope.clone(),
                stopping: stopping.clone(),
                udp_idle_timeout: Duration::from_secs(30),
                handshake_timeout: HANDSHAKE_TIMEOUT,
            },
        )
        .await
        .unwrap();
        let addr = bound.local_addr;
        let run = tokio::spawn(bound.run);

        let client = Client {
            endpoint: ServerEndpoint {
                address: target(addr),
                resolver: Arc::new(UnusedResolver),
            },
            carrier: Arc::new(DirectCarrier {
                scope: scope.clone(),
            }),
        };
        let mut tunnel = p::OutboundAdapter::tcp(
            &client,
            Endpoint::Domain {
                name: "example.com".into(),
                port: 443,
            },
            scope.child(),
        )
        .await
        .unwrap();
        tunnel.write_all(b"hello http connect").await.unwrap();
        let mut out = Vec::new();
        tunnel.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello http connect");

        stopping.cancel();
        run.await.unwrap().unwrap();
        scope.wait().await;
    }

    #[tokio::test]
    async fn idle_handshake_aborts_immediately_on_drain() {
        struct NoopHandler;
        impl InboundHandler for NoopHandler {
            fn tcp(
                &self,
                _: SocketAddr,
                _: Endpoint,
                _: BoxStream,
                _: Scope,
            ) -> BoxFuture<'_, Result<()>> {
                Box::pin(async { Ok(()) })
            }
            fn udp(&self, _: SocketAddr, _: Datagram) -> BoxFuture<'_, Result<()>> {
                Box::pin(async { Ok(()) })
            }
        }

        let scope = Scope::new();
        let stopping = CancellationToken::new();
        let bound = p::Server::bind(
            &Server,
            "127.0.0.1:0".parse().unwrap(),
            ServerContext {
                handler: Arc::new(NoopHandler),
                scope: scope.clone(),
                stopping: stopping.clone(),
                udp_idle_timeout: Duration::from_secs(30),
                handshake_timeout: HANDSHAKE_TIMEOUT,
            },
        )
        .await
        .unwrap();
        let addr = bound.local_addr;
        let run = tokio::spawn(bound.run);

        let _idle = TcpStream::connect(addr).await.unwrap();
        tokio::task::yield_now().await;
        stopping.cancel();

        tokio::time::timeout(Duration::from_secs(2), async {
            run.await.unwrap().unwrap();
            scope.wait().await;
        })
        .await
        .expect("idle pre-handshake connection should abort promptly on drain");
    }
}
