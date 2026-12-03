use super::*;
use fast_socks5::{ReplyError, Socks5Command, server::Socks5ServerProtocol};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
};

async fn receive_packet(
    socket: &UdpSocket,
    buffer: &mut [u8],
    pool: &pool::Pool,
    peer: SocketAddr,
    expected: Option<SocketAddr>,
) -> Result<(SocketAddr, Packet)> {
    loop {
        let (n, source) = match socket.recv_from(buffer).await {
            Ok(received) => received,
            Err(error) if is_transient_udp_recv_error(&error) => continue,
            Err(error) => return Err(error.into()),
        };
        if source.ip() != peer.ip() || expected.is_some_and(|client| client != source) {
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

async fn handshake(stream: BoxStream, peer: SocketAddr, local: SocketAddr) -> Result<Handshake> {
    let (protocol, command, destination) = Socks5ServerProtocol::accept_no_auth(stream)
        .await?
        .read_command()
        .await?;

    match command {
        Socks5Command::TCPConnect => {
            let stream = protocol.reply_success(local).await?;
            Ok(Handshake::Tcp {
                destination: from_address(destination),
                stream,
            })
        }
        Socks5Command::UDPAssociate => {
            let socket = UdpSocket::bind(SocketAddr::new(local.ip(), 0)).await?;
            let control = protocol.reply_success(socket.local_addr()?).await?;
            // The advertised client endpoint can be unknown. Pin the first
            // valid packet's port, while always requiring the TCP peer IP.
            let advertised = match destination {
                TargetAddr::Ip(addr) if addr.port() != 0 => {
                    Some(SocketAddr::new(peer.ip(), addr.port()))
                }
                _ => None,
            };
            Ok(Handshake::Udp {
                socket,
                control,
                advertised,
            })
        }
        _ => {
            protocol
                .reply_error(&ReplyError::CommandNotSupported)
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
                                            biased;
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
    use fast_socks5::client::Socks5Stream;
    use std::{sync::Arc, time::Duration};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    struct EchoUdp;

    impl InboundHandler for EchoUdp {
        fn tcp(
            &self,
            _: SocketAddr,
            _: Endpoint,
            _: BoxStream,
            _: Scope,
        ) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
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
        let control_tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = Socks5Stream::use_stream(control_tcp, None, Default::default())
            .await
            .unwrap();
        let relay = match client
            .request(
                Socks5Command::UDPAssociate,
                address(p::target(SocketAddr::from(([0, 0, 0, 0], 0)))),
            )
            .await
            .unwrap()
        {
            TargetAddr::Ip(addr) => addr,
            TargetAddr::Domain(_, _) => unreachable!(),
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
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), async {
            run.await.unwrap().unwrap();
            scope.wait().await;
        })
        .await
        .expect("server should finish draining promptly after control socket closes");
    }
}
