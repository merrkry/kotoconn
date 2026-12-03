use crate::{cache::ResponseCache, runtime::Runtime};
use anyhow::{Context, Result, ensure};
use futures_util::StreamExt;
use hickory_net::{
    NetError,
    proto::op::{DnsRequest, DnsResponse, MessageType, OpCode},
    proto::rr::RecordType,
    tcp::TcpClientStream,
    udp::UdpClientStream,
    xfer::{DnsExchange, DnsHandle},
};
use kotoconn_config::{DnsServiceConfig, TransportProtocol};
use kotoconn_protocol::{CloseScope, Connector, Scope, target};
use std::sync::Arc;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct Connection {
    generation: u64,
    handle: DnsExchange<Runtime>,
    finished: CancellationToken,
    _scope: Arc<CloseScope>,
}

#[derive(Clone)]
enum DialState {
    Pending,
    Ready(Connection),
    Failed(String),
}

enum Slot {
    Empty,
    Connecting {
        generation: u64,
        result: watch::Receiver<DialState>,
    },
    Ready(Connection),
}

pub struct Service {
    config: DnsServiceConfig,
    runtime: Runtime,
    /// Single-flight pooled TCP connection. UDP exchanges bind a fresh carrier
    /// association per query (matching Hickory's per-query UDP socket lifecycle).
    tcp_connection: Arc<Mutex<Slot>>,
    generation: std::sync::atomic::AtomicU64,
    cache: Option<ResponseCache>,
    /// Whether truncated UDP responses are retried over TCP through the same carrier.
    tcp_fallback: bool,
}

impl Service {
    pub fn new(
        config: DnsServiceConfig,
        carrier: Arc<dyn Connector>,
        scope: Scope,
    ) -> Result<Self> {
        ensure!(!config.timeout.is_zero(), "DNS timeout must be positive");
        ensure!(
            config.upstream.server.port() != 0,
            "DNS upstream port must be positive"
        );
        let capabilities = carrier.capabilities();
        let server = target(config.upstream.server);
        capabilities.require_for(config.upstream.protocol, &server)?;
        // Without TCP, a truncated answer reaches the client, which can retry over TCP itself.
        let tcp_fallback = config.upstream.protocol == TransportProtocol::Udp
            && capabilities
                .require_for(TransportProtocol::Tcp, &server)
                .is_ok();

        let cache = (config.cache_capacity > 0).then(|| ResponseCache::new(config.cache_capacity));
        Ok(Self {
            config,
            runtime: Runtime {
                carrier,
                scope,
                finished: CancellationToken::new(),
            },
            tcp_connection: Arc::new(Mutex::new(Slot::Empty)),
            generation: std::sync::atomic::AtomicU64::new(0),
            cache,
            tcp_fallback,
        })
    }

    pub async fn query(&self, request: DnsRequest) -> Result<DnsResponse> {
        ensure!(
            request.metadata.message_type == MessageType::Query
                && request.metadata.op_code == OpCode::Query
                && request.queries.len() == 1,
            "DNS service requires one ordinary question"
        );
        ensure!(
            request.signature.is_none(),
            "authenticated DNS forwarding is unsupported"
        );
        ensure!(
            !matches!(
                request.queries[0].query_type,
                RecordType::AXFR | RecordType::IXFR
            ),
            "DNS zone transfers are unsupported"
        );

        let key = self
            .cache
            .as_ref()
            .and_then(|_| ResponseCache::key(&request));
        if let (Some(cache), Some(key)) = (&self.cache, &key)
            && let Some(response) = cache.get(key, &request)
        {
            return Ok(response);
        }

        let deadline = tokio::time::Instant::now()
            .checked_add(self.config.timeout)
            .context("DNS timeout is out of range")?;
        let mut response = self
            .exchange(request.clone(), self.config.upstream.protocol, deadline)
            .await?;
        if response.metadata.truncation && self.tcp_fallback {
            response = self
                .exchange(request.clone(), TransportProtocol::Tcp, deadline)
                .await?;
        }
        ensure!(
            response.metadata.message_type == MessageType::Response
                && response.queries == request.queries,
            "DNS upstream response does not match the question"
        );
        response.metadata.id = request.metadata.id;
        response.queries = request.queries.clone();
        // Rebuild the encoded buffer after restoring the caller's ID and question.
        let response = DnsResponse::from_message(response.into_message())?;

        if let (Some(cache), Some(key)) = (&self.cache, key) {
            cache.insert(key, &response);
        }
        Ok(response)
    }

    async fn exchange(
        &self,
        request: DnsRequest,
        protocol: TransportProtocol,
        deadline: tokio::time::Instant,
    ) -> Result<DnsResponse> {
        if protocol == TransportProtocol::Udp {
            let conn_scope = self.runtime.scope.child();
            let _close_scope = conn_scope.clone().close_on_drop();
            let runtime = Runtime {
                carrier: self.runtime.carrier.clone(),
                scope: conn_scope,
                finished: CancellationToken::new(),
            };
            let exchange = UdpClientStream::builder(self.config.upstream.server, runtime)
                .with_timeout(Some(self.config.timeout))
                .exchange();
            return match tokio::time::timeout_at(deadline, exchange.send(request).next()).await {
                Ok(Some(result)) => result.map_err(anyhow::Error::from),
                Ok(None) => Err(anyhow::Error::from(NetError::from(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "DNS upstream closed without a response",
                )))),
                Err(_) => Err(anyhow::Error::from(NetError::Timeout)),
            };
        }

        let mut reconnected = false;
        loop {
            let (connection, reused) = self.acquire_tcp(deadline).await?;

            let result = match tokio::time::timeout_at(
                deadline,
                connection.handle.send(request.clone()).next(),
            )
            .await
            {
                Ok(Some(result)) => result,
                Ok(None) => Err(NetError::from(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "DNS upstream closed without a response",
                ))),
                Err(_) => Err(NetError::Timeout),
            };
            if let Err(error) = &result {
                let broken = error.is_connection_closed() || connection.finished.is_cancelled();
                // Evict the pooled TCP connection on any error (including timeout) so
                // a half-open or stalled TCP stream cannot poison subsequent queries.
                let mut cached = self.tcp_connection.lock().await;
                if matches!(
                    &*cached,
                    Slot::Ready(current) if current.generation == connection.generation
                ) {
                    *cached = Slot::Empty;
                }
                // A server may close an idle pooled TCP connection. Reconnect once
                // for that failure; deadlines and DNS error responses are not retried.
                if reused && !reconnected && broken {
                    reconnected = true;
                    continue;
                }
            }
            return result.map_err(anyhow::Error::from);
        }
    }

    async fn acquire_tcp(&self, deadline: tokio::time::Instant) -> Result<(Connection, bool)> {
        let mut waiter = {
            let mut cached = self.tcp_connection.lock().await;
            if matches!(
                &*cached,
                Slot::Ready(connection) if connection.finished.is_cancelled()
            ) {
                *cached = Slot::Empty;
            }
            match &*cached {
                Slot::Ready(existing) => return Ok((existing.clone(), true)),
                Slot::Connecting { result, .. } => result.clone(),
                Slot::Empty => {
                    let generation = self
                        .generation
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let (tx, rx) = watch::channel(DialState::Pending);
                    *cached = Slot::Connecting {
                        generation,
                        result: rx.clone(),
                    };
                    let slot = self.tcp_connection.clone();
                    let server = self.config.upstream.server;
                    let timeout = self.config.timeout;
                    let carrier = self.runtime.carrier.clone();
                    let parent_scope = self.runtime.scope.clone();
                    let spawn_result = self.runtime.scope.spawn(async move {
                        let conn_scope = parent_scope.child();
                        let close_scope = Arc::new(conn_scope.clone().close_on_drop());
                        let runtime = Runtime {
                            carrier,
                            scope: conn_scope,
                            finished: CancellationToken::new(),
                        };
                        // Configure Hickory with the full service timeout; each
                        // caller bounds its own wait with `timeout_at(deadline)`.
                        let created = TcpClientStream::exchange(
                            server,
                            None,
                            timeout,
                            // Multiplexing is limited by the DNS transaction-ID space.
                            Some(usize::from(u16::MAX) + 1),
                            runtime.clone(),
                        )
                        .await;
                        let outcome = match created {
                            Ok(handle) => {
                                let connection = Connection {
                                    generation,
                                    handle,
                                    finished: runtime.finished,
                                    _scope: close_scope,
                                };
                                let mut cached = slot.lock().await;
                                if matches!(
                                    &*cached,
                                    Slot::Connecting { generation: g, .. } if *g == generation
                                ) {
                                    *cached = Slot::Ready(connection.clone());
                                }
                                DialState::Ready(connection)
                            }
                            Err(error) => {
                                let mut cached = slot.lock().await;
                                if matches!(
                                    &*cached,
                                    Slot::Connecting { generation: g, .. } if *g == generation
                                ) {
                                    *cached = Slot::Empty;
                                }
                                DialState::Failed(error.to_string())
                            }
                        };
                        let _ = tx.send(outcome);
                        Ok(())
                    });
                    if let Err(error) = spawn_result {
                        *cached = Slot::Empty;
                        return Err(error);
                    }
                    rx
                }
            }
        };

        let state = tokio::time::timeout_at(deadline, async {
            loop {
                {
                    let current = waiter.borrow_and_update();
                    if !matches!(*current, DialState::Pending) {
                        return Ok::<_, anyhow::Error>(current.clone());
                    }
                }
                if waiter.changed().await.is_err() {
                    anyhow::bail!("DNS upstream dial canceled");
                }
            }
        })
        .await
        .context("DNS upstream deadline exceeded")??;

        match state {
            DialState::Ready(connection) => Ok((connection, false)),
            DialState::Failed(message) => anyhow::bail!("{message}"),
            // SAFETY: The loop above returns only once `DialState` leaves `Pending`.
            DialState::Pending => unreachable!("dial state settled"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::future::BoxFuture;
    use hickory_net::proto::{
        op::{Message, Query},
        rr::{Name, RData, Record, rdata::A},
    };
    use kotoconn_config::DnsUpstreamConfig;
    use kotoconn_protocol::{BoxStream, Capabilities, Datagram, Endpoint};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct CountingTcpConnector {
        scope: Scope,
        dials: Arc<AtomicUsize>,
        started: CancellationToken,
        release: CancellationToken,
    }

    impl Connector for CountingTcpConnector {
        fn capabilities(&self) -> Capabilities {
            Capabilities::TCP
        }

        fn scope(&self) -> &Scope {
            &self.scope
        }

        fn tcp_scoped(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<BoxStream>> {
            let dials = self.dials.clone();
            let started = self.started.clone();
            let release = self.release.clone();
            Box::pin(async move {
                dials.fetch_add(1, Ordering::AcqRel);
                started.cancel();
                release.cancelled().await;
                let (client, mut server) = tokio::io::duplex(4096);
                self.scope.spawn(async move {
                    while let Ok(len) = server.read_u16().await {
                        let mut buf = vec![0; usize::from(len)];
                        server.read_exact(&mut buf).await?;
                        let req = Message::from_vec(&buf)?;
                        let mut resp = Message::response(req.metadata.id, OpCode::Query);
                        resp.queries = req.queries;
                        resp.answers.push(Record::from_rdata(
                            Name::from_ascii("example.").unwrap(),
                            60,
                            RData::A(A([192, 0, 2, 1].into())),
                        ));
                        let encoded = resp.to_vec()?;
                        server.write_u16(u16::try_from(encoded.len())?).await?;
                        server.write_all(&encoded).await?;
                        server.flush().await?;
                    }
                    Ok(())
                })?;
                Ok(Box::pin(client) as BoxStream)
            })
        }

        fn udp_scoped(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<Datagram>> {
            Box::pin(async { anyhow::bail!("UDP disabled") })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_queries_share_single_tcp_dial() -> Result<()> {
        let scope = Scope::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let started = CancellationToken::new();
        let release = CancellationToken::new();
        let carrier = Arc::new(CountingTcpConnector {
            scope: scope.clone(),
            dials: dials.clone(),
            started: started.clone(),
            release: release.clone(),
        });
        let service = Arc::new(Service::new(
            DnsServiceConfig {
                label: None,
                upstream: DnsUpstreamConfig {
                    protocol: TransportProtocol::Tcp,
                    server: "127.0.0.1:53".parse()?,
                },
                outbound: kotoconn_config::OutboundId(std::num::NonZeroU64::MIN),
                timeout: Duration::from_secs(5),
                cache_capacity: 0,
            },
            carrier,
            scope.clone(),
        )?);

        let mut query = Message::query();
        query.queries.push(Query::query(
            Name::from_ascii("example.").unwrap(),
            RecordType::A,
        ));
        let futures: Vec<_> = (1..=8)
            .map(|id| {
                let service = service.clone();
                let mut req = query.clone();
                req.metadata.id = id;
                async move { service.query(DnsRequest::from(req)).await }
            })
            .collect();
        let mut all = Box::pin(futures_util::future::join_all(futures));
        // One poll registers all 8 queries in `acquire_tcp` while the single
        // spawned dial task waits on `release`.
        assert!(futures_util::poll!(&mut all).is_pending());
        started.cancelled().await;
        release.cancel();
        for result in all.await {
            let response = result?;
            assert_eq!(response.answers.len(), 1);
        }
        assert_eq!(dials.load(Ordering::Acquire), 1);
        scope.close();
        scope.wait().await;
        Ok(())
    }
}
