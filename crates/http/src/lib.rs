//! HTTP/1 CONNECT adapter. HTTP has no datagram carrier capability.
use anyhow::{Result, bail, ensure};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    time::timeout,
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
            let authority = authority(&target)?;

            let mut stream = BufReader::new(
                self.carrier
                    .tcp_scoped(self.endpoint.target(carrier).await?, scope.clone())
                    .await?,
            );
            stream
                .write_all(
                    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
                )
                .await?;
            stream.flush().await?;

            let header = header(&mut stream).await?;
            let mut headers = [httparse::EMPTY_HEADER; 64];
            let mut response = httparse::Response::new(&mut headers);
            ensure!(
                response.parse(&header)?.is_complete(),
                "incomplete CONNECT response"
            );
            ensure!(
                response.code.is_some_and(|code| (200..300).contains(&code)),
                "CONNECT rejected: {:?}",
                response.code
            );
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

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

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

                    accept_loop(listener, context, move |stream, peer, _, scope| {
                        let handler = handler.clone();

                        async move {
                            let (destination, stream) =
                                timeout(HANDSHAKE_TIMEOUT, handshake(stream)).await??;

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

fn authority(target: &Endpoint) -> Result<String> {
    let text = match target {
        Endpoint::Ip { address, port } => SocketAddr::new(*address, *port).to_string(),
        Endpoint::Domain { name, port } => format!("{name}:{port}"),
    };
    parse_authority(&text)?;
    Ok(text)
}

fn parse_authority(raw: &str) -> Result<Endpoint> {
    ensure!(!raw.contains('@'), "invalid authority");
    if let Ok(address) = raw.parse::<SocketAddr>() {
        ensure!(address.port() != 0, "CONNECT requires a nonzero port");
        return Ok(p::target(address));
    }
    let value = raw.parse::<http::uri::Authority>()?;
    ensure!(!value.host().is_empty(), "invalid authority");
    Ok(Endpoint::Domain {
        name: value.host().into(),
        port: value
            .port_u16()
            .filter(|port| *port != 0)
            .ok_or_else(|| anyhow::anyhow!("CONNECT requires a nonzero port"))?,
    })
}

fn destination(header: &[u8]) -> Result<Endpoint> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    ensure!(
        request.parse(header)?.is_complete(),
        "incomplete HTTP request"
    );

    ensure!(
        request.method == Some("CONNECT"),
        "only HTTP CONNECT is supported"
    );
    parse_authority(
        request
            .path
            .ok_or_else(|| anyhow::anyhow!("missing authority"))?,
    )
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

    #[test]
    fn parse_authority_rejects_userinfo_and_zero_port() {
        assert!(parse_authority("user@example.com:443").is_err());
        assert!(parse_authority("user:pass@example.com:443").is_err());
        assert!(parse_authority("example.com:0").is_err());
        assert!(parse_authority("127.0.0.1:0").is_err());
        assert!(parse_authority("[::1]:0").is_err());
        assert_eq!(
            parse_authority("example.com:443").unwrap(),
            Endpoint::Domain {
                name: "example.com".into(),
                port: 443,
            }
        );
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
}
