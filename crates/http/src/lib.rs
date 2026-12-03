//! HTTP/1 CONNECT adapter. HTTP has no datagram carrier capability.
use anyhow::{Result, bail, ensure};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::{net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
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

            let mut stream = BufReader::new(
                self.carrier
                    .tcp_scoped(self.endpoint.target(carrier).await?, scope.clone())
                    .await?,
            );
            with_handshake_timeout(async {
                stream
                    .write_all(
                        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")
                            .as_bytes(),
                    )
                    .await?;
                stream.flush().await?;

                let header = header(&mut stream).await?;
                let code = response_code(&header)?;
                ensure!((200..300).contains(&code), "CONNECT rejected: {code}");
                Ok(())
            })
            .await?;
            Ok(p::prefix(
                stream.buffer().to_vec().into(),
                stream.into_inner(),
            ))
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

async fn handshake(stream: BoxStream) -> Result<(Endpoint, BoxStream)> {
    let mut stream = BufReader::new(stream);
    let request = header(&mut stream).await?;

    let destination = match destination(&request) {
        Ok(destination) => destination,
        Err(error) => {
            stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Err(error);
        }
    };

    // This acknowledges admission to Kotoconn, independently of routing.
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    stream.flush().await?;

    let stream = p::prefix(stream.buffer().to_vec().into(), stream.into_inner());
    Ok((destination, stream))
}

fn response_code(header: &[u8]) -> Result<u16> {
    fn parse_with<const N: usize>(
        header: &[u8],
    ) -> std::result::Result<Result<u16>, httparse::Error> {
        let mut headers = [httparse::EMPTY_HEADER; N];
        let mut response = httparse::Response::new(&mut headers);
        if !response.parse(header)?.is_complete() {
            return Ok(Err(anyhow::anyhow!("incomplete CONNECT response")));
        }
        Ok(response
            .code
            .ok_or_else(|| anyhow::anyhow!("missing CONNECT response status")))
    }

    match parse_with::<64>(header) {
        Ok(result) => result,
        Err(httparse::Error::TooManyHeaders) => parse_with::<256>(header)?,
        Err(error) => Err(error.into()),
    }
}

fn destination(header: &[u8]) -> Result<Endpoint> {
    fn parse_with<const N: usize>(
        header: &[u8],
    ) -> std::result::Result<Result<Endpoint>, httparse::Error> {
        let mut headers = [httparse::EMPTY_HEADER; N];
        let mut request = httparse::Request::new(&mut headers);
        if !request.parse(header)?.is_complete() {
            return Ok(Err(anyhow::anyhow!("incomplete HTTP request")));
        }
        if request.method != Some("CONNECT") {
            return Ok(Err(anyhow::anyhow!("only HTTP CONNECT is supported")));
        }
        Ok(request
            .path
            .ok_or_else(|| anyhow::anyhow!("missing authority"))
            .and_then(p::authority::parse))
    }

    match parse_with::<64>(header) {
        Ok(result) => result,
        Err(httparse::Error::TooManyHeaders) => parse_with::<256>(header)?,
        Err(error) => Err(error.into()),
    }
}

async fn header(stream: &mut (impl AsyncBufRead + Unpin)) -> Result<Vec<u8>> {
    const MAX_HEADER: usize = 16 * 1024;
    let mut result = Vec::new();
    while result.len() < MAX_HEADER {
        let available = stream.fill_buf().await?;
        if available.is_empty() {
            bail!("unexpected EOF while reading HTTP header");
        }
        let prev_len = result.len();
        let take = available.len().min(MAX_HEADER - prev_len);
        result.extend_from_slice(&available[..take]);
        let search_start = prev_len.saturating_sub(3);
        if let Some(pos) = result[search_start..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = search_start + pos + 4;
            let consumed = end - prev_len;
            result.truncate(end);
            stream.consume(consumed);
            return Ok(result);
        }
        stream.consume(take);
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
        let (mut writer, reader) = tokio::io::duplex(7);
        let send = tokio::spawn(async move {
            writer
                .write_all(
                    b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\ntrailing",
                )
                .await
                .unwrap();
        });
        let mut reader = BufReader::with_capacity(5, reader);
        let head = header(&mut reader).await.unwrap();
        assert_eq!(
            head,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
        );
        let mut rest = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut rest)
            .await
            .unwrap();
        assert_eq!(rest, b"trailing");
        send.await.unwrap();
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
