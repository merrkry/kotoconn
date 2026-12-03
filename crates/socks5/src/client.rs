use super::*;
use anyhow::bail;
use fast_socks5::{Socks5Command, client::Socks5Stream};
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, *};
use std::sync::Arc;
use tokio::io::AsyncReadExt;

pub struct Client {
    pub endpoint: ServerEndpoint,
    pub carrier: Arc<dyn Connector>,
}

impl p::OutboundAdapter for Client {
    fn capabilities(&self) -> Capabilities {
        let lower = self.carrier.capabilities();
        Capabilities {
            tcp: lower.tcp,
            udp: lower.tcp && lower.udp,
            domain_targets: true,
        }
    }

    fn tcp(&self, destination: Endpoint, scope: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        Box::pin(async move {
            let carrier = self.carrier.capabilities();
            carrier.require(Capabilities::TCP)?;
            let stream = self
                .carrier
                .tcp_scoped(self.endpoint.target(carrier).await?, scope.clone())
                .await?;
            with_handshake_timeout(async {
                let mut protocol =
                    Socks5Stream::use_stream(stream, None, Default::default()).await?;
                protocol
                    .request(Socks5Command::TCPConnect, address(destination))
                    .await?;
                Ok(protocol.get_socket())
            })
            .await
        })
    }

    fn udp(&self, _: Endpoint, scope: Scope) -> BoxFuture<'_, Result<Datagram>> {
        Box::pin(async move {
            let carrier = self.carrier.capabilities();
            carrier.require(Capabilities::BOTH)?;
            let endpoint = self.endpoint.target(carrier).await?;
            let stream = self
                .carrier
                .tcp_scoped(endpoint.clone(), scope.clone())
                .await?;
            let (protocol, relay) = with_handshake_timeout(async {
                let mut protocol =
                    Socks5Stream::use_stream(stream, None, Default::default()).await?;
                let relay = protocol
                    .request(
                        Socks5Command::UDPAssociate,
                        address(p::target(SocketAddr::from(([0, 0, 0, 0], 0)))),
                    )
                    .await?;
                Ok((protocol, relay))
            })
            .await?;
            // An unspecified relay address means the server's own address.
            let relay = match from_address(relay) {
                Endpoint::Ip { address, port } if address.is_unspecified() => match endpoint {
                    Endpoint::Ip { address, .. } => Endpoint::Ip { address, port },
                    Endpoint::Domain { ref name, .. } => Endpoint::Domain {
                        name: name.clone(),
                        port,
                    },
                },
                other => other,
            };
            // Both sockets use exactly the same carrier. No direct-I/O fallback.
            let mut transport = self
                .carrier
                .udp_scoped(relay.clone(), scope.clone())
                .await?;
            let mut control = protocol.get_socket();
            let (user, mut driver) = packet_pair(scope.clone());

            scope.spawn(async move {
                let mut byte = [0];
                let mut scratch = Vec::new();
                let pool = pool::Pool::shared();

                let mut received_batch = Vec::with_capacity(32);
                let mut outgoing_batch = Vec::with_capacity(32);
                loop {
                    tokio::select! {
                        biased;
                        _ = control.read(&mut byte) => return Ok(()),
                        count = transport.rx.recv_many(&mut received_batch, 32) => {
                            if count == 0 { bail!("SOCKS UDP carrier closed"); };
                            for received in received_batch.drain(..) {
                                if !from_server(&relay, &received.target) {
                                    continue;
                                }
                                if let Ok((target, offset)) = decode_header(&received.payload) {
                                    let _ = driver.tx.try_send(Packet {
                                        target,
                                        payload: received.payload.slice(offset..),
                                    });
                                }
                            }
                        }
                        count = driver.rx.recv_many(&mut outgoing_batch, 32) => {
                            if count == 0 { return Ok(()); };
                            for packet in outgoing_batch.drain(..) {
                                match encode_into(&packet, &mut scratch) {
                                    Ok(()) => {
                                        let result = transport.tx.try_send(Packet {
                                            target: relay.clone(),
                                            payload: pool.copy(&scratch),
                                        });
                                        if matches!(
                                            result,
                                            Err(kotoconn_protocol::queue::Error::Closed)
                                        ) {
                                            return Ok(());
                                        }
                                    }
                                    Err(error) => tracing::warn!(error = %format_args!("{error:#}"), "SOCKS UDP drop"),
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
