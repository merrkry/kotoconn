use super::*;
use bytes::BytesMut;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, table::ExpiringTable, *};
use shadowsocks::relay::{
    tcprelay::proxy_stream::ProxyServerStream,
    udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload},
};
use shadowsocks_service::net::packet_window::PacketWindowFilter;
use std::{sync::Arc, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{Instant, timeout},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Server {
    crypto: Arc<Crypto>,
}

impl Server {
    pub fn new(password: &str) -> Result<Self> {
        Ok(Self {
            crypto: Arc::new(Crypto::new(password, ServerType::Server)?),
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
            let (local_addr, listener, socket) = bind_tcp_udp(address, true, true).await?;
            // SAFETY: bind_tcp_udp was called with both tcp=true and udp=true.
            let listener = listener.expect("bound TCP listener");
            let socket = socket.expect("bound UDP socket");
            let crypto = self.crypto.clone();
            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    let tcp_context = context.clone();
                    let tcp_crypto = crypto.clone();
                    let tcp = async move {
                        let handler = tcp_context.handler.clone();
                        accept_loop(listener, tcp_context, move |stream, peer, _, scope| {
                            let crypto = tcp_crypto.clone();
                            let handler = handler.clone();
                            async move {
                                let mut stream = ProxyServerStream::from_stream(
                                    crypto.context.clone(),
                                    stream,
                                    METHOD,
                                    crypto.config.key(),
                                );
                                let destination =
                                    timeout(HANDSHAKE_TIMEOUT, stream.handshake()).await??;
                                let stream = super::buffered::Buffered::new(stream);

                                handler
                                    .tcp(peer, from_address(destination), Box::pin(stream), scope)
                                    .await
                            }
                        })
                        .await
                    };
                    tokio::try_join!(tcp, udp(socket, context, crypto))?;
                    Ok(())
                }),
            })
        })
    }
}

struct Association {
    peer: SocketAddr,
    server: u64,
    packet: u64,
    window: PacketWindowFilter,
    tx: kotoconn_protocol::queue::Sender<Packet>,
    scope: Scope,
}

impl Drop for Association {
    fn drop(&mut self) {
        self.scope.close();
    }
}

async fn udp(socket: UdpSocket, context: ServerContext, crypto: Arc<Crypto>) -> Result<()> {
    let mut associations = ExpiringTable::<u64, Association>::default();
    let (responses, mut replies) =
        queue::channel(queue::INITIAL_BYTES, |(_, packet): &(u64, Packet)| {
            packet.payload.len()
        });
    let mut buffer = vec![0; 65536];
    let pool = pool::Pool::shared();
    let mut reply_batch = Vec::with_capacity(32);
    let mut wire = BytesMut::new();

    // Replay state must outlive short application sessions across the wire's
    // timestamp acceptance window. Application idle expiry remains in the daemon.
    let retention = context.udp_idle_timeout.max(Duration::from_secs(60));
    loop {
        let expiry = associations.next_expiry(retention);
        tokio::select! {
            biased;
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            _ = async { match expiry { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => {
                associations.expire(retention, Instant::now());
            }
            received = socket.recv_from(&mut buffer) => {
                let (n, peer) = match received {
                    Ok(received) => received,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                };
                let Ok((n, destination, Some(ctrl))) =
                    decrypt_client_payload(
                        &crypto.context,
                        METHOD,
                        crypto.config.key(),
                        &mut buffer[..n],
                        None,
                    )
                else {
                    continue;
                };

                let id = ctrl.client_session_id;
                let now = Instant::now();

                if !associations.contains_key(&id) {
                    if associations.len() >= 4096 {
                        associations.expire(retention, now);
                    }
                    if associations.len() >= 4096 || ctrl.packet_id >= PACKET_LIMIT {
                        continue;
                    }

                    let scope = context.scope.child();
                    let (connection, mut driver) = packet_pair(scope.clone());
                    let tx = driver.tx.clone();
                    let handler = context.handler.clone();
                    let responses = responses.clone();

                    if scope
                        .spawn(async move {
                            let work = handler.udp(peer, connection);
                            tokio::pin!(work);

                            let mut batch = Vec::with_capacity(32);
                            loop {
                                tokio::select! {
                                    result = &mut work => return result,
                                    count = driver.rx.recv_many(&mut batch, 32) => {
                                        if count == 0 { return Ok(()); }
                                        for response in batch.drain(..) {
                                            let _ = responses.try_send((id, response));
                                        }
                                    }
                                }
                            }
                        })
                        .is_err()
                    {
                        return Ok(());
                    }

                    associations.insert(
                        id,
                        Association {
                            peer,
                            server: rand::random(),
                            packet: 0,
                            window: PacketWindowFilter::new(),
                            tx,
                            scope,
                        },
                        now,
                    );
                }

                // SAFETY: This task found or inserted the association above.
                let association = associations.get_mut(&id).expect("inserted association");
                if !association
                    .window
                    .validate_packet_id(ctrl.packet_id, PACKET_LIMIT)
                {
                    continue;
                }

                // Authenticated packets permit source address migration.
                association.peer = peer;
                let _ = association.tx.try_send(Packet {
                    target: from_address(destination),
                    payload: pool.copy(&buffer[..n]),
                });
                associations.touch(&id, now);
            }
            count = replies.recv_many(&mut reply_batch, 32) => {
                if count == 0 { return Ok(()); }
                for (id, packet) in reply_batch.drain(..) {
                    let Some(association) = associations.get_mut(&id) else {
                        continue;
                    };
                    association.packet += 1;
                    if association.packet >= PACKET_LIMIT {
                        associations.remove(&id);
                        continue;
                    }
                    let peer = association.peer;
                    let server = association.server;
                    let packet_id = association.packet;

                    wire.clear();
                    encrypt_server_payload(
                        &crypto.context,
                        METHOD,
                        crypto.config.key(),
                        &address(packet.target),
                        &control(id, server, packet_id),
                        &packet.payload,
                        &mut wire,
                    );

                    if wire.len() <= 65507
                        && let Err(error) = socket.send_to(&wire, peer).await
                    {
                        tracing::warn!(error = %format_args!("{error:#}"), "Shadowsocks UDP reply");
                    }

                    associations.touch(&id, Instant::now());
                }
            }
        }
    }
}
