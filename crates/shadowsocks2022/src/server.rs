use super::{window::PacketWindowFilter, *};
use bytes::BytesMut;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, table::ExpiringTable, *};
use shadowsocks::relay::{
    tcprelay::proxy_stream::ProxyServerStream,
    udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload},
};
use std::{sync::Arc, time::Duration};
use tokio::{net::UdpSocket, sync::mpsc, time::Instant};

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
            #[expect(
                clippy::expect_used,
                reason = "bind_tcp_udp was called with tcp=true and udp=true"
            )]
            let (listener, socket) = (
                listener.expect("bound TCP listener"),
                socket.expect("bound UDP socket"),
            );
            let crypto = self.crypto.clone();
            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    let tcp_context = context.clone();
                    let tcp_crypto = crypto.clone();
                    let tcp = async move {
                        let handler = tcp_context.handler.clone();
                        let stopping = tcp_context.stopping.clone();
                        let handshake_timeout = tcp_context.handshake_timeout;
                        accept_loop(listener, tcp_context, move |stream, peer, _, scope| {
                            let crypto = tcp_crypto.clone();
                            let handler = handler.clone();
                            let stopping = stopping.clone();
                            async move {
                                let mut stream = ProxyServerStream::from_stream(
                                    crypto.context.clone(),
                                    stream,
                                    METHOD,
                                    crypto.config.key(),
                                );
                                let Some(destination) =
                                    accept_handshake_with(&stopping, handshake_timeout, async {
                                        stream.handshake().await.map_err(anyhow::Error::from)
                                    })
                                    .await?
                                else {
                                    return Ok(());
                                };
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

struct ActiveSession {
    tx: kotoconn_protocol::queue::Sender<Packet>,
    scope: Scope,
    generation: u64,
}

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.scope.close();
    }
}

struct Association {
    peer: SocketAddr,
    server: u64,
    packet: u64,
    window: PacketWindowFilter,
    session: Option<ActiveSession>,
}

enum ReplyEvent {
    Packet {
        id: u64,
        generation: u64,
        packet: Packet,
    },
    Completed {
        id: u64,
        generation: u64,
    },
}

struct Completion {
    id: u64,
    generation: u64,
    sender: Option<mpsc::UnboundedSender<(u64, u64)>>,
}

impl Completion {
    fn disarm(&mut self) {
        self.sender = None;
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send((self.id, self.generation));
        }
    }
}

fn spawn_session(
    id: u64,
    peer: SocketAddr,
    generation: &mut u64,
    context: &ServerContext,
    responses: &queue::Sender<ReplyEvent>,
    completed: &mpsc::UnboundedSender<(u64, u64)>,
) -> Option<ActiveSession> {
    let next_gen = generation.checked_add(1)?;
    *generation = next_gen;

    let scope = context.scope.child();
    let (connection, mut driver) = packet_pair(scope.clone());
    let tx = driver.tx.clone();
    let handler = context.handler.clone();
    let responses = responses.clone();
    let mut completion = Completion {
        id,
        generation: next_gen,
        sender: Some(completed.clone()),
    };

    if scope
        .spawn(async move {
            let work = handler.udp(peer, connection);
            tokio::pin!(work);

            let mut batch = Vec::with_capacity(32);
            loop {
                tokio::select! {
                    result = &mut work => {
                        while let Ok(packet) = driver.rx.try_recv() {
                            if responses
                                .send(ReplyEvent::Packet {
                                    id,
                                    generation: next_gen,
                                    packet,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        // Enqueue completion on the same FIFO channel so every
                        // queued reply is sent before this generation retires.
                        let _ = responses
                            .send(ReplyEvent::Completed {
                                id,
                                generation: next_gen,
                            })
                            .await;
                        completion.disarm();
                        return result;
                    }
                    count = driver.rx.recv_many(&mut batch, 32) => {
                        if count == 0 {
                            let result = work.await;
                            let _ = responses
                                .send(ReplyEvent::Completed {
                                    id,
                                    generation: next_gen,
                                })
                                .await;
                            completion.disarm();
                            return result;
                        }
                        for packet in batch.drain(..) {
                            if responses
                                .send(ReplyEvent::Packet {
                                    id,
                                    generation: next_gen,
                                    packet,
                                })
                                .await
                                .is_err()
                            {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        })
        .is_err()
    {
        return None;
    }

    Some(ActiveSession {
        tx,
        scope,
        generation: next_gen,
    })
}

async fn udp(socket: UdpSocket, context: ServerContext, crypto: Arc<Crypto>) -> Result<()> {
    let mut associations = ExpiringTable::<u64, Association>::default();
    let (responses, mut replies) =
        queue::channel(queue::INITIAL_BYTES, |event: &ReplyEvent| match event {
            ReplyEvent::Packet { packet, .. } => packet.payload.len(),
            ReplyEvent::Completed { .. } => 0,
        });
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut generation = 0u64;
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
            // Connectionless UDP has no peer close signal; waiting for udp_idle_timeout
            // would stall graceful shutdown past the daemon deadline (matching TUN UDP).
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            count = replies.recv_many(&mut reply_batch, 32) => {
                if count == 0 { return Ok(()); }
                let now = Instant::now();
                for event in reply_batch.drain(..) {
                    match event {
                        ReplyEvent::Completed { id, generation: done_gen } => {
                            if let Some(association) = associations.get_mut(&id)
                                && association
                                    .session
                                    .as_ref()
                                    .is_some_and(|session| session.generation == done_gen)
                            {
                                association.session = None;
                            }
                        }
                        ReplyEvent::Packet {
                            id,
                            generation: reply_gen,
                            packet,
                        } => {
                            if packet.payload.len() > 65507 {
                                continue;
                            }
                            let Ok(target) = address(packet.target) else {
                                continue;
                            };
                            let Some(association) = associations.get_mut(&id) else {
                                continue;
                            };
                            if !association
                                .session
                                .as_ref()
                                .is_some_and(|session| session.generation == reply_gen)
                            {
                                continue;
                            }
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
                                &target,
                                &control(id, server, packet_id),
                                &packet.payload,
                                &mut wire,
                            );

                            if wire.len() <= 65507 {
                                match socket.send_to(&wire, peer).await {
                                    Ok(_) => {
                                        associations.touch(&id, now);
                                    }
                                    Err(error) => {
                                        tracing::warn!(
                                            error = %format_args!("{error:#}"),
                                            "Shadowsocks UDP reply"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Some((id, done_gen)) = completions.recv() => {
                if let Some(association) = associations.get_mut(&id)
                    && association
                        .session
                        .as_ref()
                        .is_some_and(|session| session.generation == done_gen)
                {
                    association.session = None;
                }
            }
            _ = async { match expiry { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => {
                associations.expire(retention, Instant::now());
            }
            received = socket.recv_from(&mut buffer) => {
                let (n, peer) = match received {
                    Ok(received) => received,
                    Err(error) if is_transient_udp_recv_error(&error) => continue,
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

                    let mut window = PacketWindowFilter::new();
                    if !window.validate_packet_id(ctrl.packet_id, PACKET_LIMIT) {
                        continue;
                    }

                    let Some(session) = spawn_session(
                        id,
                        peer,
                        &mut generation,
                        &context,
                        &responses,
                        &completed,
                    ) else {
                        return Ok(());
                    };

                    let _ = session.tx.try_send(Packet {
                        target: from_address(destination),
                        payload: pool.copy(&buffer[..n]),
                    });

                    associations.insert(
                        id,
                        Association {
                            peer,
                            server: rand::random(),
                            packet: 0,
                            window,
                            session: Some(session),
                        },
                        now,
                    );
                    continue;
                }

                #[expect(
                    clippy::expect_used,
                    reason = "contains_key(&id) was verified above"
                )]
                let association = associations.get_mut(&id).expect("existing association");
                let needs_session = association
                    .session
                    .as_ref()
                    .is_none_or(|session| session.scope.is_closed());
                if !association
                    .window
                    .validate_packet_id(ctrl.packet_id, PACKET_LIMIT)
                {
                    continue;
                }

                // Authenticated packets permit source address migration.
                association.peer = peer;

                if needs_session {
                    association.session = None;
                    let Some(session) = spawn_session(
                        id,
                        peer,
                        &mut generation,
                        &context,
                        &responses,
                        &completed,
                    ) else {
                        return Ok(());
                    };
                    association.session = Some(session);
                }

                let mut destination = Some(destination);
                #[expect(
                    clippy::expect_used,
                    reason = "association.session was ensured Some above and destination is consumed once"
                )]
                let first = match association
                    .session
                    .as_ref()
                    .expect("active association session")
                    .tx
                    .try_reserve(n)
                {
                    Ok(permit) => {
                        permit.send(Packet {
                            target: from_address(destination.take().expect("destination")),
                            payload: pool.copy(&buffer[..n]),
                        });
                        Ok(())
                    }
                    Err(error) => Err(error),
                };
                let delivered = match first {
                    Ok(()) => true,
                    Err(queue::Error::Full) => false,
                    Err(queue::Error::Closed) => {
                        association.session = None;
                        let Some(session) = spawn_session(
                            id,
                            peer,
                            &mut generation,
                            &context,
                            &responses,
                            &completed,
                        ) else {
                            return Ok(());
                        };
                        let ok = match session.tx.try_reserve(n) {
                            Ok(permit) => {
                                #[expect(
                                    clippy::expect_used,
                                    reason = "first returned Err so destination is still Some"
                                )]
                                permit.send(Packet {
                                    target: from_address(destination.take().expect("destination")),
                                    payload: pool.copy(&buffer[..n]),
                                });
                                true
                            }
                            Err(_) => false,
                        };
                        association.session = Some(session);
                        ok
                    }
                };
                if delivered {
                    associations.touch(&id, now);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::relay::udprelay::crypto_io::{decrypt_server_payload, encrypt_client_payload};
    use tokio::net::TcpStream;
    use tokio_util::sync::CancellationToken;

    const PASSWORD: &str = "AAECAwQFBgcICQoLDA0ODw==";

    struct ScriptedUdp {
        admitted: mpsc::UnboundedSender<SocketAddr>,
    }

    impl InboundHandler for ScriptedUdp {
        fn tcp(
            &self,
            _: SocketAddr,
            _: Endpoint,
            _: BoxStream,
            _: Scope,
        ) -> BoxFuture<'_, Result<()>> {
            Box::pin(async { Ok(()) })
        }

        fn udp(&self, source: SocketAddr, mut packets: Datagram) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let _ = self.admitted.send(source);
                while let Some(packet) = packets.rx.recv().await {
                    let close_after = packet.payload.as_ref() == b"bye";
                    packets.tx.send(packet).await?;
                    if close_after {
                        break;
                    }
                }
                Ok(())
            })
        }
    }

    fn encrypt_req(crypto: &Crypto, client_id: u64, packet_id: u64, payload: &[u8]) -> BytesMut {
        let mut wire = BytesMut::new();
        encrypt_client_payload(
            &crypto.context,
            METHOD,
            crypto.config.key(),
            &address(Endpoint::Domain {
                name: "example.com".into(),
                port: 53,
            })
            .unwrap(),
            &control(client_id, 0, packet_id),
            &[],
            payload,
            &mut wire,
        );
        wire
    }

    fn decrypt_resp(crypto: &Crypto, data: &[u8]) -> (Vec<u8>, UdpSocketControlData) {
        let mut buf = data.to_vec();
        let (n, _, ctrl) =
            decrypt_server_payload(&crypto.context, METHOD, crypto.config.key(), &mut buf).unwrap();
        buf.truncate(n);
        (buf, ctrl.unwrap())
    }

    #[tokio::test]
    async fn udp_replaces_dead_session_preserving_replay_window_and_stops_on_drain() {
        let (admitted_tx, mut admitted_rx) = mpsc::unbounded_channel();
        let scope = Scope::new();
        let stopping = CancellationToken::new();
        let server = Server::new(PASSWORD).unwrap();
        let bound = p::Server::bind(
            &server,
            "127.0.0.1:0".parse().unwrap(),
            ServerContext {
                handler: Arc::new(ScriptedUdp {
                    admitted: admitted_tx,
                }),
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

        let client_crypto = Crypto::new(PASSWORD, ServerType::Local).unwrap();
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _idle_tcp = TcpStream::connect(addr).await.unwrap();

        // First packet ends the first handler.udp session after echoing.
        let req1 = encrypt_req(&client_crypto, 100, 1, b"bye");
        sock_a.send_to(&req1, addr).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (plain1, ctrl1) = decrypt_resp(&client_crypto, &buf[..n]);
        assert_eq!(plain1, b"bye");
        assert_eq!(ctrl1.packet_id, 1);
        assert_eq!(admitted_rx.recv().await, Some(sock_a.local_addr().unwrap()));

        // Replay of packet_id 1 must still be rejected even after handler.udp exited.
        sock_a.send_to(&req1, addr).await.unwrap();

        // Packet 2 on the same association must replace the dead session and preserve server session + counter.
        let req2 = encrypt_req(&client_crypto, 100, 2, b"reborn");
        sock_a.send_to(&req2, addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let (plain2, ctrl2) = decrypt_resp(&client_crypto, &buf[..n]);
        assert_eq!(plain2, b"reborn");
        assert_eq!(ctrl2.server_session_id, ctrl1.server_session_id);
        assert_eq!(ctrl2.packet_id, 2);
        assert_eq!(admitted_rx.recv().await, Some(sock_a.local_addr().unwrap()));

        // On drain, idle TCP handshakes abort and connectionless UDP exits promptly without waiting 30s.
        stopping.cancel();
        tokio::time::timeout(Duration::from_secs(5), async {
            run.await.unwrap().unwrap();
            scope.wait().await;
        })
        .await
        .expect("server should finish draining promptly");
    }
}
