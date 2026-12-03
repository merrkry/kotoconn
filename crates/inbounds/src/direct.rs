use anyhow::Result;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::{collections::HashMap, net::SocketAddr};
use tokio::{net::UdpSocket, sync::mpsc};

pub struct Server(pub Endpoint);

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
            let target = self.0.clone();

            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    let tcp_context = context.clone();
                    let tcp_target = target.clone();

                    let tcp = async move {
                        let handler = tcp_context.handler.clone();
                        accept_loop(listener, tcp_context, move |stream, peer, _, scope| {
                            let handler = handler.clone();
                            let target = tcp_target.clone();
                            async move { handler.tcp(peer, target, stream, scope).await }
                        })
                        .await
                    };
                    tokio::try_join!(tcp, udp(socket, target, context))?;
                    Ok(())
                }),
            })
        })
    }
}

struct SessionEntry {
    tx: kotoconn_protocol::queue::Sender<Packet>,
    scope: Scope,
    activity: Activity,
    generation: u64,
}

impl Drop for SessionEntry {
    fn drop(&mut self) {
        self.scope.close();
    }
}

struct Completion {
    peer: SocketAddr,
    generation: u64,
    sender: mpsc::UnboundedSender<(SocketAddr, u64)>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.sender.send((self.peer, self.generation));
    }
}

async fn udp(socket: UdpSocket, target: Endpoint, context: ServerContext) -> Result<()> {
    let mut peers = HashMap::<SocketAddr, SessionEntry>::new();
    let (responses, mut replies) = queue::channel(
        queue::INITIAL_BYTES,
        |(_, _, packet): &(SocketAddr, u64, Packet)| packet.payload.len(),
    );
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut generation = 0u64;
    let mut buffer = vec![0; 65536];
    let mut reply_batch = Vec::with_capacity(32);
    let pool = pool::Pool::shared();

    loop {
        tokio::select! {
            biased;
            // Connectionless UDP has no peer close signal; waiting for udp_idle_timeout
            // would stall graceful shutdown past the daemon deadline (matching TUN UDP).
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            count = replies.recv_many(&mut reply_batch, 32) => {
                if count == 0 {
                    return Ok(());
                }
                for (peer, generation, packet) in reply_batch.drain(..) {
                    let Some(association) = peers.get(&peer)
                        .filter(|entry| entry.generation == generation)
                    else { continue; };

                    match socket.send_to(&packet.payload, peer).await {
                        Ok(_) => association.activity.record(),
                        Err(error) => {
                            tracing::warn!(error = %format_args!("{error:#}"), "direct UDP reply");
                        }
                    }
                }
            }
            Some((peer, generation)) = completions.recv() => {
                if peers.get(&peer).is_some_and(|entry| entry.generation == generation) {
                    peers.remove(&peer);
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (n, peer) = match received {
                    Ok(received) => received,
                    Err(error) if is_transient_udp_recv_error(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                if peers.get(&peer).is_some_and(|entry| entry.scope.is_closed()) {
                    peers.remove(&peer);
                }

                if !peers.contains_key(&peer) {
                    if peers.len() >= 4096 {
                        continue;
                    }

                    generation = generation.checked_add(1)
                        .ok_or_else(|| anyhow::anyhow!("direct UDP generation exhausted"))?;
                    let scope = context.scope.child();
                    let lifetime = UdpSession::new(scope.clone(), context.udp_idle_timeout);
                    let activity = lifetime.activity();
                    let (mut association, mut driver) = packet_pair(scope.clone());
                    association.single_target = Some(target.clone());
                    association.session_activity = Some(activity.clone());
                    let tx = driver.tx.clone();
                    let handler = context.handler.clone();
                    let responses = responses.clone();
                    let completion = Completion { peer, generation, sender: completed.clone() };

                    if scope
                        .spawn(async move {
                            let _completion = completion;
                            lifetime
                                .run(async {
                                    let work = handler.udp(peer, association);
                                    tokio::pin!(work);

                                    loop {
                                        tokio::select! {
                                            result = &mut work => {
                                                while let Ok(reply) = driver.rx.try_recv() {
                                                    let _ = responses.try_send((peer, generation, reply));
                                                }
                                                return result;
                                            }
                                            reply = driver.rx.recv() => {
                                                let Some(reply) = reply else {
                                                    return work.await;
                                                };
                                                let _ = responses.try_send((peer, generation, reply));
                                            }
                                        }
                                    }
                                })
                                .await
                        })
                        .is_err()
                    {
                        return Ok(());
                    }

                    peers.insert(peer, SessionEntry { tx, scope, activity, generation });
                }

                debug_assert!(peers.contains_key(&peer));
                #[expect(
                    clippy::expect_used,
                    reason = "this loop is the sole map owner and found or inserted this peer above"
                )]
                let association = peers.get(&peer).expect("admitted direct UDP session");
                let _ = association.tx.try_send(Packet {
                    target: target.clone(),
                    payload: pool.copy(&buffer[..n]),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};
    use tokio_util::sync::CancellationToken;

    struct EchoUdp {
        admitted: mpsc::UnboundedSender<SocketAddr>,
    }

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

        fn udp(&self, source: SocketAddr, mut packets: Datagram) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let _ = self.admitted.send(source);
                while let Some(packet) = packets.rx.recv().await {
                    let done = packet.payload.as_ref() == b"bye";
                    packets.tx.send(packet).await?;
                    if done {
                        break;
                    }
                }
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn connectionless_udp_stops_promptly_on_drain() {
        let (admitted_tx, mut admitted_rx) = mpsc::unbounded_channel();
        let scope = Scope::new();
        let stopping = CancellationToken::new();
        let context = ServerContext {
            handler: Arc::new(EchoUdp {
                admitted: admitted_tx,
            }),
            scope: scope.clone(),
            stopping: stopping.clone(),
            udp_idle_timeout: Duration::from_secs(30),
            handshake_timeout: kotoconn_protocol::HANDSHAKE_TIMEOUT,
        };

        let target_ep = Endpoint::Domain {
            name: "example.com".into(),
            port: 53,
        };
        let bound = p::Server::bind(&Server(target_ep), "127.0.0.1:0".parse().unwrap(), context)
            .await
            .unwrap();
        let addr = bound.local_addr;
        let server_task = tokio::spawn(bound.run);

        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer_a.send_to(b"hello", addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), peer_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(admitted_rx.recv().await, Some(peer_a.local_addr().unwrap()));

        // Connectionless UDP must exit promptly on stopping rather than waiting out the 30s idle timeout.
        stopping.cancel();
        tokio::time::timeout(Duration::from_secs(5), async {
            server_task.await.unwrap().unwrap();
            scope.wait().await;
        })
        .await
        .expect("direct UDP inbound should stop promptly on drain");
    }
}
