use super::*;
use std::collections::HashMap;
use tokio::sync::{Semaphore, mpsc};

const SESSION_LIMIT: usize = 1024;
const MAX_UDP_DNS_CONCURRENCY: usize = 1024;

struct Entry {
    tx: kotoconn_protocol::queue::Sender<Packet>,
    scope: Scope,
    generation: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.scope.close();
    }
}

struct Completion {
    target: Endpoint,
    generation: u64,
    sender: mpsc::UnboundedSender<(Endpoint, u64)>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.sender.send((self.target.clone(), self.generation));
    }
}

pub(super) fn association(
    handler: SessionHandler,
    source: SocketAddr,
    packets: Datagram,
) -> BoxFuture<'static, Result<()>> {
    debug_assert!(packets.session_activity.is_none() || packets.single_target.is_some());

    if packets.single_target.is_some() {
        let parts = packets.into_parts();
        #[expect(clippy::expect_used, reason = "checked is_some() immediately above")]
        let target = parts.single_target.expect("single target checked");
        let span = tracing::info_span!(
            "session",
            protocol = "udp",
            destination = ?target,
            session_id = tracing::field::Empty
        );
        // Select the driver before constructing its future. Otherwise every TUN
        // association retains the larger multi-target dispatch state while idle.
        Box::pin(
            async move {
                let _close = parts.close;
                let flow = SessionInfo {
                    inbound: handler.inbound,
                    source,
                    protocol: TransportProtocol::Udp,
                    destination: target,
                    sniff: None,
                };

                let has_outer_session = parts.session_activity.is_some();
                let result = parts
                    .scope
                    .run(session(
                        handler,
                        flow,
                        parts.rx,
                        parts.tx,
                        parts.scope.clone(),
                        parts.worker,
                        parts.session_activity,
                    ))
                    .await;
                // When the caller owns an outer `UdpSession`, propagate the error so it
                // logs it once; otherwise `session()` already logged via its own `UdpSession`.
                if has_outer_session { result } else { Ok(()) }
            }
            .instrument(span),
        )
    } else {
        Box::pin(route_packets(handler, source, packets))
    }
}

async fn route_packets(
    handler: SessionHandler,
    source: SocketAddr,
    mut packets: Datagram,
) -> Result<()> {
    let mut sessions = HashMap::<Endpoint, Entry>::new();
    let (completed, mut completions) = mpsc::unbounded_channel();
    let mut generation = 0u64;
    let mut session_limit_drops = 0u64;

    let mut batch = Vec::with_capacity(32);
    loop {
        tokio::select! {
            biased;
            _ = packets.scope.cancelled() => return Ok(()),
            Some((target, generation)) = completions.recv() => {
                if sessions
                    .get(&target)
                    .is_some_and(|entry| entry.generation == generation)
                {
                    sessions.remove(&target);
                }
            }
            count = packets.rx.recv_many(&mut batch, 32) => {
                if count == 0 {
                    return Ok(());
                }

                for packet in batch.drain(..) {
                    if let Some(entry) = sessions.get(&packet.target)
                        && !entry.scope.is_closed()
                    {
                        let _ = entry.tx.try_send(packet);
                        continue;
                    }

                    let target = packet.target.clone();
                    sessions.remove(&target);

                    if sessions.len() >= SESSION_LIMIT {
                        session_limit_drops = session_limit_drops.saturating_add(1);
                        // Report the first drop and keep log volume bounded as drops accumulate.
                        if session_limit_drops.is_power_of_two() {
                            tracing::debug!(
                                inbound_id = handler.inbound.0.get(),
                                %source,
                                limit = SESSION_LIMIT,
                                dropped_packets = session_limit_drops,
                                "UDP association dropped packets at its session limit"
                            );
                        }
                        continue;
                    }

                    generation = generation
                        .checked_add(1)
                        .context("UDP session generation exhausted")?;
                    let scope = packets.scope.child();
                    let (tx, rx) = p::queue::channel(
                        p::queue::INITIAL_BYTES,
                        |packet: &Packet| packet.payload.len(),
                    );
                    let instance = handler.clone();
                    let replies = packets.tx.clone();
                    let completion = Completion {
                        target: target.clone(),
                        generation,
                        sender: completed.clone(),
                    };
                    let flow = SessionInfo {
                        inbound: handler.inbound,
                        source,
                        protocol: TransportProtocol::Udp,
                        destination: target.clone(),
                        sniff: None,
                    };
                    let control = scope.clone();

                    let span = tracing::info_span!(
                        "session",
                        protocol = "udp",
                        destination = ?target,
                        session_id = tracing::field::Empty
                    );
                    scope.spawn(
                        async move {
                            let _completion = completion;
                            let _ = session(
                                instance,
                                flow,
                                rx,
                                replies,
                                control,
                                None,
                                None,
                            )
                            .await;
                            tracing::debug!("session finished");

                            Ok(())
                        }
                        .instrument(span),
                    )?;

                    let _ = tx.try_send(packet);
                    sessions.insert(
                        target,
                        Entry {
                            tx,
                            scope,
                            generation,
                        },
                    );
                }
            }
        }
    }
}

async fn session(
    handler: SessionHandler,
    mut flow: SessionInfo,
    mut incoming: kotoconn_protocol::queue::Receiver<Packet>,
    replies: kotoconn_protocol::queue::Sender<Packet>,
    scope: Scope,
    worker: Option<Arc<dyn p::DatagramWorker>>,
    shared_activity: Option<p::Activity>,
) -> Result<()> {
    debug_assert_eq!(flow.protocol, TransportProtocol::Udp);
    debug_assert!(flow.sniff.is_none());

    let destination = flow.destination.clone();
    let source = flow.source;
    let (lifetime, activity) = match shared_activity {
        Some(activity) => (None, activity),
        None => {
            let lifetime = p::UdpSession::new(scope.clone(), handler.idle);
            let activity = lifetime.activity();
            (Some(lifetime), activity)
        }
    };

    // Keep the relay state in one allocation instead of embedding it in each
    // enclosing cancellation and idle-timeout future.
    let work = Box::pin(async {
        let registration =
            handler
                .sessions
                .register(destination.clone(), TransportProtocol::Udp, scope.clone());
        tracing::Span::current().record("session_id", registration.id.0);
        tracing::debug!("session started");

        flow.sniff = if let Some(config) = &handler.sniff {
            Box::pin(kotoconn_inbounds::sniff::udp(&mut incoming, config, &scope)).await
        } else {
            None
        };

        let decision = handler.policy.route(&handler.routing, flow).await?;

        let outbound = match decision {
            RouteDecision::ForwardUdp { outbound } => outbound,
            // Rejection is a policy outcome, not a session failure.
            RouteDecision::Reject => {
                tracing::debug!("UDP session rejected");
                return Ok(());
            }
            RouteDecision::Dns { answer: dns } => {
                tracing::debug!("UDP session answered by a DNS handler");
                let responder = Arc::new(handler.responder(dns));
                let concurrency = Arc::new(Semaphore::new(MAX_UDP_DNS_CONCURRENCY));
                let queries = scope.child();
                let mut batch = Vec::with_capacity(32);

                loop {
                    let count = tokio::select! {
                        biased;
                        _ = handler.stopping.cancelled() => break,
                        count = incoming.recv_many(&mut batch, 32) => count,
                    };
                    if count == 0 {
                        break;
                    }
                    for packet in batch.drain(..) {
                        activity.record();
                        let Ok(permit) = concurrency.clone().try_acquire_owned() else {
                            tracing::debug!("UDP DNS concurrency limit reached; dropping query");
                            continue;
                        };
                        let responder = responder.clone();
                        let (replies, activity) = (replies.clone(), activity.clone());
                        let target = destination.clone();

                        // Queries are answered concurrently, as an upstream server would.
                        queries.spawn(async move {
                            let _permit = permit;
                            let response = responder
                                .respond(packet.payload.to_vec(), source, TransportProtocol::Udp)
                                .await;
                            if let Some(response) = response
                                && replies
                                    .try_send(Packet {
                                        target,
                                        payload: response.into(),
                                    })
                                    .is_ok()
                            {
                                activity.record();
                            }
                            Ok(())
                        })?;
                    }
                }
                queries.wait().await;
                return Ok(());
            }
            // SAFETY: Policy::route rejects TCP decisions for UDP flows.
            RouteDecision::ForwardTcp { .. } => unreachable!("TCP decision for a UDP flow"),
        };

        tracing::debug!(outbound_id = outbound.0.get(), "UDP route selected");

        let client = handler.outbound(outbound)?;

        client
            .control(TransportProtocol::Udp)
            .run(async {
                if let Some(worker) = &worker
                    && let Some(native) = client
                        .udp_native_scoped(destination.clone(), scope.clone())
                        .await?
                {
                    worker
                        .transfer(native.io, incoming, activity.clone())
                        .await?;
                    return Ok(());
                }
                let mut outgoing = client.udp_scoped(destination, scope.clone()).await?;
                let forward = async {
                    let mut batch = Vec::with_capacity(32);
                    while incoming.recv_many(&mut batch, 32).await != 0 {
                        let mut forwarded = false;
                        for packet in batch.drain(..) {
                            match outgoing.tx.try_reserve(packet.payload.len()) {
                                Ok(permit) => {
                                    permit.send(packet);
                                    forwarded = true;
                                }
                                Err(p::queue::Error::Full) => {
                                    if forwarded {
                                        activity.record();
                                    }
                                    outgoing.tx.send(packet).await?;
                                    forwarded = true;
                                }
                                Err(error) => return Err(error.into()),
                            }
                        }
                        if forwarded {
                            activity.record();
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                };

                let backward = async {
                    let mut batch = Vec::with_capacity(32);
                    while outgoing.rx.recv_many(&mut batch, 32).await != 0 {
                        let mut forwarded = false;
                        for packet in batch.drain(..) {
                            forwarded |= replies.try_send(packet).is_ok();
                        }
                        if forwarded {
                            activity.record();
                        }
                    }
                    Ok::<(), anyhow::Error>(())
                };
                tokio::select! { result = forward => result, result = backward => result }
            })
            .await
    });
    match lifetime {
        Some(lifetime) => lifetime.run(work).await,
        None => work.await,
    }
}
