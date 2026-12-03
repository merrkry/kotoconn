use super::*;
use fast_socks5::{ReplyError, Socks5Command, server::Socks5ServerProtocol};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::time::Duration;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UdpSocket},
    time::{Instant, timeout_at},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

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
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue;
            }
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

                    accept_loop(listener, context, move |stream, peer, local, scope| {
                        let handler = handler.clone();
                        let stopping = stopping.clone();

                        async move {
                            let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                            let (protocol, command, destination) = timeout_at(deadline, async {
                                Socks5ServerProtocol::accept_no_auth(stream)
                                    .await?
                                    .read_command()
                                    .await
                            })
                            .await??;

                            match command {
                                Socks5Command::TCPConnect => {
                                    let stream =
                                        timeout_at(deadline, protocol.reply_success(local)).await??;

                                    handler.tcp(peer, from_address(destination), stream, scope).await
                                }
                                Socks5Command::UDPAssociate => {
                                    let socket = timeout_at(
                                        deadline,
                                        UdpSocket::bind(SocketAddr::new(local.ip(), 0)),
                                    )
                                    .await??;
                                    let mut control =
                                        timeout_at(deadline, protocol.reply_success(socket.local_addr()?))
                                            .await??;

                                    let mut buffer = vec![0; 65536];
                                    let pool = pool::Pool::shared();
                                    let mut byte = [0];

                                    // The advertised client endpoint can be unknown. Pin the first
                                    // valid packet's port, while always requiring the TCP peer IP.
                                    let advertised = match destination {
                                        fast_socks5::util::target_addr::TargetAddr::Ip(addr)
                                            if addr.port() != 0 =>
                                        {
                                            Some(SocketAddr::new(peer.ip(), addr.port()))
                                        }
                                        _ => None,
                                    };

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
                                            _ = stopping.cancelled() => return Ok(()),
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
                                                    if let Ok(wire) = encode(response)
                                                        && let Err(error) = socket.send_to(&wire, client).await
                                                    {
                                                        tracing::warn!(error = %format_args!("{error:#}"), "SOCKS UDP reply");
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                _ => {
                                    timeout_at(
                                        deadline,
                                        protocol.reply_error(&ReplyError::CommandNotSupported),
                                    )
                                    .await??;
                                    Ok(())
                                }
                            }
                        }
                    })
                    .await
                }),
            })
        })
    }
}
