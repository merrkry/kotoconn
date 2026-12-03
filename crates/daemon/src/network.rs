//! Native protocol execution. Each session progresses independently of supervision.
pub(crate) mod dns;
pub(crate) mod sessions;
mod udp;

use crate::{Policy, resources::Manager};
use anyhow::{Context, Result};
use futures_util::future::BoxFuture;
use kotoconn_config::*;
use kotoconn_protocol::{self as p, *};
pub use sessions::{SessionHandle, SessionId};
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};
use tracing::Instrument;

pub(crate) struct PolicyResolver {
    pub policy: Policy,
    pub handler: ResolvePolicy,
}

impl Resolver for PolicyResolver {
    fn resolve(&self, name: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        Box::pin(async move { Ok(self.policy.resolve(&self.handler, name).await?) })
    }
}

pub(crate) struct NoResolver;

impl Resolver for NoResolver {
    fn resolve(&self, name: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        Box::pin(async move { anyhow::bail!("no resolveServer configured for {name}") })
    }
}

#[derive(Clone)]
pub(crate) struct SessionHandler {
    pub inbound: InboundId,
    pub policy: Policy,
    pub manager: Weak<Manager>,
    pub routing: RoutePolicy,
    pub sessions: sessions::Sessions,
    pub idle: std::time::Duration,
    pub sniff: Option<SniffConfig>,
    /// The inbound's admission, which also ends DNS conversations it answers itself.
    pub stopping: tokio_util::sync::CancellationToken,
}

impl SessionHandler {
    pub(super) fn responder(&self, handler: DnsPolicy) -> kotoconn_dns::Responder {
        let handler = dns::Handler {
            policy: self.policy.clone(),
            handler,
        };
        kotoconn_dns::Responder::new(self.inbound, Arc::new(handler))
    }

    fn outbound(&self, id: OutboundId) -> Result<Arc<kotoconn_outbounds::Outbound>> {
        self.manager
            .upgrade()
            .context("the daemon has stopped")?
            .outbound(id)
    }
}

impl p::InboundHandler for SessionHandler {
    fn tcp(
        &self,
        source: SocketAddr,
        destination: Endpoint,
        mut stream: BoxStream,
        scope: Scope,
    ) -> BoxFuture<'_, Result<()>> {
        let span = tracing::info_span!(
            "session",
            protocol = "tcp",
            ?destination,
            session_id = tracing::field::Empty
        );
        Box::pin(
            async move {
                let registration = self.sessions.register(
                    destination.clone(),
                    TransportProtocol::Tcp,
                    scope.clone(),
                );
                tracing::Span::current().record("session_id", registration.id.0);
                tracing::debug!("session started");

                let result = scope
                    .run(async {
                        let sniff = if let Some(config) = &self.sniff {
                            let (inspected, result) =
                                Box::pin(kotoconn_inbounds::sniff::tcp(stream, config, &scope))
                                    .await?;
                            stream = inspected;
                            result
                        } else {
                            None
                        };

                        let decision = self
                            .policy
                            .route(
                                &self.routing,
                                SessionInfo {
                                    inbound: self.inbound,
                                    source,
                                    protocol: TransportProtocol::Tcp,
                                    destination,
                                    sniff,
                                },
                            )
                            .await?;
                        let (outbound, target) = match decision {
                            RouteDecision::ForwardTcp { outbound, to } => (outbound, to),
                            // Rejection is a policy outcome, not a session failure.
                            RouteDecision::Reject => {
                                tracing::debug!("TCP session rejected");
                                return Ok(());
                            }
                            RouteDecision::Dns { answer: handler } => {
                                tracing::debug!("TCP session answered by a DNS handler");
                                let responder = self.responder(handler);
                                return kotoconn_dns::serve_stream(
                                    &mut stream,
                                    source,
                                    &responder,
                                    &self.stopping,
                                )
                                .await;
                            }
                            // SAFETY: Policy::route rejects UDP decisions for TCP flows.
                            RouteDecision::ForwardUdp { .. } => {
                                unreachable!("UDP decision for a TCP flow")
                            }
                        };
                        tracing::debug!(
                            outbound_id = outbound.0.get(),
                            ?target,
                            "TCP route selected"
                        );

                        let client = self.outbound(outbound)?;
                        let control = client.control(TransportProtocol::Tcp);

                        control
                            .run(async {
                                let outbound = client.tcp_scoped(target, scope.clone()).await?;
                                let (sent_bytes, received_bytes) =
                                    p::relay(&mut stream, outbound).await?;
                                tracing::debug!(sent_bytes, received_bytes, "TCP relay completed");
                                Ok(())
                            })
                            .await
                    })
                    .await;
                if let Err(error) = &result
                    && !scope.is_closed()
                {
                    tracing::warn!(error = %format_args!("{error:#}"), "TCP session failed");
                }
                tracing::debug!("session finished");
                // The failure has already been logged here; returning Ok prevents
                // `Scope::spawn` from emitting a duplicate connection warning.
                Ok(())
            }
            .instrument(span),
        )
    }

    fn udp(&self, source: SocketAddr, packets: Datagram) -> BoxFuture<'_, Result<()>> {
        udp::association(self.clone(), source, packets)
    }
}
