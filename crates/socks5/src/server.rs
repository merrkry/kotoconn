use super::*;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

async fn receive_packet(
    socket: &UdpSocket,
    buffer: &mut [u8],
    pool: &pool::Pool,
    peer: SocketAddr,
    expected: Option<SocketAddr>,
) -> Result<(SocketAddr, Packet)> {
    let peer_ip = peer.ip().to_canonical();
    loop {
        let (n, source) = match socket.recv_from(buffer).await {
            Ok(received) => received,
            Err(error) if is_transient_udp_recv_error(&error) => continue,
            Err(error) => return Err(error.into()),
        };
        let canonical = canonical_addr(source);
        if canonical.ip() != peer_ip
            || expected.is_some_and(|client| canonical_addr(client) != canonical)
        {
            continue;
        }

        if let Ok((target, offset)) = decode_header(&buffer[..n]) {
            return Ok((
                source,
                Packet {
                    target,
                    payload: pool.copy(&buffer[offset..n]),
                },
            ));
        }
    }
}

enum Handshake {
    Tcp {
        destination: Endpoint,
        stream: BoxStream,
    },
    Udp {
        socket: UdpSocket,
        control: BoxStream,
        advertised: Option<SocketAddr>,
    },
    Unsupported,
}

async fn handshake(
    mut stream: BoxStream,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<Handshake> {
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(
        greeting[0] == VERSION,
        "invalid SOCKS5 greeting version {}",
        greeting[0]
    );
    let nmethods = usize::from(greeting[1]);
    ensure!(nmethods > 0, "SOCKS5 greeting offered no auth methods");
    let mut methods = [0u8; 255];
    stream.read_exact(&mut methods[..nmethods]).await?;
    if !methods[..nmethods].contains(&AUTH_NONE) {
        let _ = stream.write_all(&[VERSION, AUTH_NO_ACCEPTABLE]).await;
        let _ = stream.flush().await;
        bail!("SOCKS5 client did not offer no-auth");
    }
    stream.write_all(&[VERSION, AUTH_NONE]).await?;
    stream.flush().await?;

    let mut header = [0u8; 3];
    stream.read_exact(&mut header).await?;
    ensure!(
        header[0] == VERSION,
        "invalid SOCKS5 request version {}",
        header[0]
    );
    ensure!(
        header[2] == 0x00,
        "invalid SOCKS5 request reserved byte {}",
        header[2]
    );
    let destination = socks5_addr::read(&mut stream).await?;
    let local = canonical_addr(local);
    let peer = canonical_addr(peer);

    match header[1] {
        CMD_CONNECT => {
            write_reply(&mut stream, REP_SUCCEEDED, &p::target(local)).await?;
            Ok(Handshake::Tcp {
                destination,
                stream,
            })
        }
        CMD_UDP_ASSOCIATE => {
            let socket = UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?;
            let bound = canonical_addr(socket.local_addr()?);
            write_reply(&mut stream, REP_SUCCEEDED, &p::target(bound)).await?;
            // The advertised client endpoint can be unknown. Pin the first
            // valid packet's port, while always requiring the TCP peer IP.
            let advertised = match destination {
                Endpoint::Ip { port, .. } if port != 0 => Some(SocketAddr::new(peer.ip(), port)),
                _ => None,
            };
            Ok(Handshake::Udp {
                socket,
                control: stream,
                advertised,
            })
        }
        _ => {
            write_reply(
                &mut stream,
                REP_COMMAND_NOT_SUPPORTED,
                &p::target(SocketAddr::from(([0, 0, 0, 0], 0))),
            )
            .await?;
            Ok(Handshake::Unsupported)
        }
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

                    accept_loop(listener, context, move |stream, peer, local, scope| {
                        let handler = handler.clone();
                        let stopping = stopping.clone();

                        async move {
                            let Some(outcome) = accept_handshake_with(
                                &stopping,
                                handshake_timeout,
                                handshake(stream, peer, local),
                            )
                            .await?
                            else {
                                return Ok(());
                            };

                            match outcome {
                                Handshake::Tcp {
                                    destination,
                                    stream,
                                } => handler.tcp(peer, destination, stream, scope).await,
                                Handshake::Udp {
                                    socket,
                                    mut control,
                                    advertised,
                                } => {
                                    let mut buffer = vec![0; 65536];
                                    let mut scratch = Vec::new();
                                    let pool = pool::Pool::shared();
                                    let mut byte = [0];

                                    let (client, packet) = tokio::select! {
                                        biased;
                                        _ = stopping.cancelled() => return Ok(()),
                                        _ = control.read(&mut byte) => return Ok(()),
                                        received = receive_packet(&socket, &mut buffer, &pool, peer, advertised) => received?,
                                    };

                                    let (association, mut driver) = packet_pair(scope.child());
                                    driver.tx.send(packet).await?;
                                    let work = handler.udp(client, association);
                                    tokio::pin!(work);

                                    let mut batch = Vec::with_capacity(32);
                                    loop {
                                        tokio::select! {
                                            _ = control.read(&mut byte) => return Ok(()),
                                            result = &mut work => return result,
                                            received = receive_packet(&socket, &mut buffer, &pool, peer, Some(client)) => {
                                                let (_, packet) = received?;
                                                let _ = driver.tx.try_send(packet);
                                            }
                                            count = driver.rx.recv_many(&mut batch, 32) => {
                                                if count == 0 {
                                                    return Ok(());
                                                }

                                                for response in batch.drain(..) {
                                                    if encode_into(&response, &mut scratch).is_ok()
                                                        && let Err(error) = socket.send_to(&scratch, client).await
                                                    {
                                                        tracing::warn!(error = %format_args!("{error:#}"), "SOCKS UDP reply");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Handshake::Unsupported => Ok(()),
                            }
                        }
                    })
                    .await
                }),
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    struct EchoUdp;

    impl InboundHandler for EchoUdp {
        fn tcp(
            &self,
            _: SocketAddr,
            _: Endpoint,
            mut stream: BoxStream,
            _: Scope,
        ) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await?;
                stream.write_all(&buf[..n]).await?;
                stream.shutdown().await?;
                Ok(())
            })
        }

        fn udp(&self, _: SocketAddr, mut packets: Datagram) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                while let Some(packet) = packets.rx.recv().await {
                    packets.tx.send(packet).await?;
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn admitted_udp_drains_while_idle_handshake_aborts_on_stopping() {
        let scope = Scope::new();
        let stopping = CancellationToken::new();
        let bound = p::Server::bind(
            &Server,
            "127.0.0.1:0".parse().unwrap(),
            ServerContext {
                handler: Arc::new(EchoUdp),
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

        // Open an idle pre-handshake connection and an active UDP association.
        let _idle = TcpStream::connect(addr).await.unwrap();
        let mut control_tcp = TcpStream::connect(addr).await.unwrap();
        let relay = match client_request(
            &mut control_tcp,
            CMD_UDP_ASSOCIATE,
            &p::target(SocketAddr::from(([0, 0, 0, 0], 0))),
        )
        .await
        .unwrap()
        {
            Endpoint::Ip { address, port } => SocketAddr::new(address, port),
            Endpoint::Domain { .. } => unreachable!(),
        };
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = Endpoint::Domain {
            name: "example.com".into(),
            port: 53,
        };
        let mut wire = Vec::new();
        encode_into(
            &Packet {
                target: dest.clone(),
                payload: b"first".as_slice().into(),
            },
            &mut wire,
        )
        .unwrap();
        udp.send_to(&wire, relay).await.unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_, offset) = decode_header(&buf[..n]).unwrap();
        assert_eq!(&buf[offset..n], b"first");

        // Trigger drain: active UDP association must keep working.
        stopping.cancel();
        encode_into(
            &Packet {
                target: dest,
                payload: b"after-drain".as_slice().into(),
            },
            &mut wire,
        )
        .unwrap();
        udp.send_to(&wire, relay).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (_, offset) = decode_header(&buf[..n]).unwrap();
        assert_eq!(&buf[offset..n], b"after-drain");

        // Closing the control TCP socket finishes the draining UDP association and idle handshake is already gone.
        drop(control_tcp);
        tokio::time::timeout(Duration::from_secs(5), async {
            run.await.unwrap().unwrap();
            scope.wait().await;
        })
        .await
        .expect("server should finish draining promptly after control socket closes");
    }

    #[tokio::test]
    async fn client_and_server_round_trip_tcp_and_reject_zero_udp_port() {
        struct LocalCarrier {
            scope: Scope,
        }
        impl Connector for LocalCarrier {
            fn scope(&self) -> &Scope {
                &self.scope
            }
            fn capabilities(&self) -> Capabilities {
                Capabilities::BOTH
            }
            fn tcp_scoped(&self, target: Endpoint, _: Scope) -> BoxFuture<'_, Result<BoxStream>> {
                Box::pin(async move {
                    let addr = socket_addr(&target)?;
                    Ok(Box::pin(TcpStream::connect(addr).await?) as BoxStream)
                })
            }
            fn udp_scoped(
                &self,
                target: Endpoint,
                scope: Scope,
            ) -> BoxFuture<'_, Result<Datagram>> {
                Box::pin(async move {
                    let addr = socket_addr(&target)?;
                    let socket = UdpSocket::bind(if addr.is_ipv4() {
                        "127.0.0.1:0"
                    } else {
                        "[::1]:0"
                    })
                    .await?;
                    let (user, mut driver) = packet_pair(scope.clone());
                    scope.spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                res = socket.recv_from(&mut buf) => {
                                    let (n, from) = res?;
                                    let _ = driver.tx.try_send(Packet {
                                        target: p::target(from),
                                        payload: Bytes::copy_from_slice(&buf[..n]),
                                    });
                                }
                                pkt = driver.rx.recv() => {
                                    let Some(pkt) = pkt else { return Ok(()); };
                                    socket.send_to(&pkt.payload, socket_addr(&pkt.target)?).await?;
                                }
                            }
                        }
                    })?;
                    Ok(user)
                })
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
                handler: Arc::new(EchoUdp),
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
                address: p::target(addr),
                resolver: Arc::new(UnusedResolver),
            },
            carrier: Arc::new(LocalCarrier {
                scope: scope.clone(),
            }),
        };

        // TCP round-trip
        let mut tcp = p::OutboundAdapter::tcp(
            &client,
            Endpoint::Domain {
                name: "example.com".into(),
                port: 443,
            },
            scope.child(),
        )
        .await
        .unwrap();
        tcp.write_all(b"socks5 tcp").await.unwrap();
        let mut out = Vec::new();
        tcp.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"socks5 tcp");

        // UDP round-trip
        let udp_scope = scope.child();
        let mut assoc = p::OutboundAdapter::udp(
            &client,
            Endpoint::Domain {
                name: "example.com".into(),
                port: 53,
            },
            udp_scope.clone(),
        )
        .await
        .unwrap();
        let dest = Endpoint::Domain {
            name: "dns.example".into(),
            port: 53,
        };
        assoc
            .tx
            .send(Packet {
                target: dest.clone(),
                payload: Bytes::from_static(b"socks5 udp"),
            })
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), assoc.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.target, dest);
        assert_eq!(&reply.payload[..], b"socks5 udp");
        udp_scope.close();
        drop(assoc);

        stopping.cancel();
        run.await.unwrap().unwrap();
        scope.wait().await;

        // Zero UDP relay port returned by server must be rejected.
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_server = tokio::spawn(async move {
            let (mut sock, _) = bad_listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            sock.write_all(&[VERSION, AUTH_NONE]).await.unwrap();
            let mut req = [0u8; 10];
            sock.read_exact(&mut req).await.unwrap();
            sock.write_all(&[VERSION, REP_SUCCEEDED, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        });
        let bad_client = Client {
            endpoint: ServerEndpoint {
                address: p::target(bad_addr),
                resolver: Arc::new(UnusedResolver),
            },
            carrier: Arc::new(LocalCarrier {
                scope: scope.clone(),
            }),
        };
        assert!(
            p::OutboundAdapter::udp(
                &bad_client,
                p::target(SocketAddr::from(([127, 0, 0, 1], 53))),
                Scope::new(),
            )
            .await
            .is_err()
        );
        bad_server.await.unwrap();
    }
}
