use super::{window::PacketWindowFilter, *};
use anyhow::ensure;
use bytes::BytesMut;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use shadowsocks::relay::udprelay::crypto_io::{decrypt_server_payload, encrypt_client_payload};
use std::sync::Arc;

const MAX_SERVER_WINDOWS: usize = 64;

struct ServerWindows {
    // Most recently used server session ID stays at index 0.
    entries: Vec<(u64, PacketWindowFilter)>,
}

impl ServerWindows {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn validate(&mut self, server_session_id: u64, packet_id: u64) -> bool {
        if let Some(index) = self
            .entries
            .iter()
            .position(|(id, _)| *id == server_session_id)
        {
            if index != 0 {
                self.entries[..=index].rotate_right(1);
            }
            return self.entries[0]
                .1
                .validate_packet_id(packet_id, PACKET_LIMIT);
        }
        let mut window = PacketWindowFilter::new();
        if !window.validate_packet_id(packet_id, PACKET_LIMIT) {
            return false;
        }
        if self.entries.len() >= MAX_SERVER_WINDOWS {
            self.entries.pop();
        }
        self.entries.insert(0, (server_session_id, window));
        true
    }
}

pub struct Client {
    endpoint: ServerEndpoint,
    carrier: Arc<dyn Connector>,
    crypto: Arc<Crypto>,
}

impl Client {
    pub fn new(
        endpoint: ServerEndpoint,
        carrier: Arc<dyn Connector>,
        password: &str,
    ) -> Result<Self> {
        Ok(Self {
            endpoint,
            carrier,
            crypto: Arc::new(Crypto::new(password, ServerType::Local)?),
        })
    }
}

impl p::OutboundAdapter for Client {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            domain_targets: true,
            ..self.carrier.capabilities()
        }
    }

    fn tcp(&self, target: Endpoint, scope: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        Box::pin(async move {
            let carrier = self.carrier.capabilities();
            carrier.require(Capabilities::TCP)?;
            let stream = self
                .carrier
                .tcp_scoped(self.endpoint.target(carrier).await?, scope.clone())
                .await?;
            super::tcp::connect(stream, target, &self.crypto).await
        })
    }

    fn udp(&self, _: Endpoint, scope: Scope) -> BoxFuture<'_, Result<Datagram>> {
        Box::pin(async move {
            let carrier = self.carrier.capabilities();
            carrier.require(Capabilities::UDP)?;
            let endpoint = self.endpoint.target(carrier).await?;
            let mut transport = self
                .carrier
                .udp_scoped(endpoint.clone(), scope.clone())
                .await?;
            let crypto = self.crypto.clone();
            let (user, mut driver) = packet_pair(scope.clone());
            scope.spawn(async move {
                let client_id = rand::random();
                let mut packet_id = 0;
                let mut windows = ServerWindows::new();

                let mut received_batch = Vec::with_capacity(32);
                let mut outgoing_batch = Vec::with_capacity(32);
                let mut decrypt_buf = Vec::new();
                let mut wire = BytesMut::new();
                let pool = pool::Pool::shared();
                loop {
                    tokio::select! {
                        count = transport.rx.recv_many(&mut received_batch, 32) => {
                            if count == 0 { return Ok(()); };
                            for received in received_batch.drain(..) {
                                if !from_server(&endpoint, &received.target) {
                                    continue;
                                }
                                decrypt_buf.clear();
                                decrypt_buf.extend_from_slice(&received.payload);
                                let Ok((n, destination, Some(ctrl))) = decrypt_server_payload(
                                    &crypto.context,
                                    METHOD,
                                    crypto.config.key(),
                                    &mut decrypt_buf,
                                ) else {
                                    continue;
                                };

                                if ctrl.client_session_id != client_id {
                                    continue;
                                }

                                if !windows.validate(ctrl.server_session_id, ctrl.packet_id) {
                                    continue;
                                }

                                let _ = driver.tx.try_send(Packet {
                                    target: from_address(destination),
                                    payload: pool.copy(&decrypt_buf[..n]),
                                });
                            }
                        }
                        count = driver.rx.recv_many(&mut outgoing_batch, 32) => {
                            if count == 0 { return Ok(()); };
                            for packet in outgoing_batch.drain(..) {
                                if packet.payload.len() > 65507 {
                                    continue;
                                }
                                let Ok(target) = address(packet.target) else {
                                    continue;
                                };
                                packet_id += 1;
                                ensure!(packet_id < PACKET_LIMIT, "Shadowsocks packet counter exhausted");

                                wire.clear();
                                encrypt_client_payload(
                                    &crypto.context,
                                    METHOD,
                                    crypto.config.key(),
                                    &target,
                                    &control(client_id, 0, packet_id),
                                    &[],
                                    &packet.payload,
                                    &mut wire,
                                );

                                if wire.len() > 65507 {
                                    continue;
                                }

                                let result = transport.tx.try_send(Packet {
                                    target: endpoint.clone(),
                                    payload: pool.copy(&wire),
                                });
                                if matches!(
                                    result,
                                    Err(kotoconn_protocol::queue::Error::Closed)
                                ) {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            })?;
            Ok(user)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_windows_evicts_oldest_instead_of_locking_out_new_sessions() {
        let mut windows = ServerWindows::new();
        for session in 0..(MAX_SERVER_WINDOWS as u64 * 2) {
            assert!(windows.validate(session, 1));
            assert!(!windows.validate(session, 1));
        }
        assert_eq!(windows.entries.len(), MAX_SERVER_WINDOWS);
        // Most recent sessions stay tracked and still reject replays.
        assert!(!windows.validate((MAX_SERVER_WINDOWS as u64 * 2) - 1, 1));
        assert!(windows.validate((MAX_SERVER_WINDOWS as u64 * 2) - 1, 2));
    }

    #[tokio::test]
    async fn client_and_server_round_trip_udp() {
        use std::time::Duration;
        use tokio::net::UdpSocket;
        use tokio_util::sync::CancellationToken;

        const PASSWORD: &str = "AAECAwQFBgcICQoLDA0ODw==";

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
        struct UdpCarrier {
            scope: Scope,
        }
        impl Connector for UdpCarrier {
            fn scope(&self) -> &Scope {
                &self.scope
            }
            fn capabilities(&self) -> Capabilities {
                Capabilities::UDP
            }
            fn tcp_scoped(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<BoxStream>> {
                Box::pin(async { anyhow::bail!("no tcp") })
            }
            fn udp_scoped(
                &self,
                target: Endpoint,
                scope: Scope,
            ) -> BoxFuture<'_, Result<Datagram>> {
                Box::pin(async move {
                    let addr = socket_addr(&target)?;
                    let socket = UdpSocket::bind("127.0.0.1:0").await?;
                    let (user, mut driver) = packet_pair(scope.clone());
                    scope.spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                res = socket.recv_from(&mut buf) => {
                                    let (n, from) = res?;
                                    let _ = driver.tx.try_send(Packet {
                                        target: p::target(from),
                                        payload: bytes::Bytes::copy_from_slice(&buf[..n]),
                                    });
                                }
                                pkt = driver.rx.recv() => {
                                    let Some(pkt) = pkt else { return Ok(()); };
                                    socket.send_to(&pkt.payload, addr).await?;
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
        let server = crate::Server::new(PASSWORD).unwrap();
        let bound = p::Server::bind(
            &server,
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

        let client = Client::new(
            ServerEndpoint {
                address: target(addr),
                resolver: Arc::new(UnusedResolver),
            },
            Arc::new(UdpCarrier {
                scope: scope.clone(),
            }),
            PASSWORD,
        )
        .unwrap();
        let udp_scope = scope.child();
        let mut assoc = p::OutboundAdapter::udp(
            &client,
            Endpoint::Domain {
                name: "dns.example".into(),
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
                payload: bytes::Bytes::from_static(b"ss2022 udp"),
            })
            .await
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), assoc.rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.target, dest);
        assert_eq!(&reply.payload[..], b"ss2022 udp");

        udp_scope.close();
        drop(assoc);
        stopping.cancel();
        run.await.unwrap().unwrap();
        scope.wait().await;
    }
}
