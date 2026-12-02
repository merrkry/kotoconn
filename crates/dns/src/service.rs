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
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct Connection {
    generation: u64,
    handle: DnsExchange<Runtime>,
    finished: CancellationToken,
    _scope: Arc<CloseScope>,
}

pub struct Service {
    config: DnsServiceConfig,
    runtime: Runtime,
    connections: [Mutex<Option<Connection>>; 2],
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
            connections: [Mutex::new(None), Mutex::new(None)],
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
        let slot = match protocol {
            TransportProtocol::Tcp => 0,
            TransportProtocol::Udp => 1,
        };
        let mut reconnected = false;
        loop {
            let (connection, reused) = {
                let mut cached = self.connections[slot].lock().await;
                if cached
                    .as_ref()
                    .is_some_and(|connection| connection.finished.is_cancelled())
                {
                    *cached = None;
                }
                if let Some(existing) = cached.as_ref() {
                    (existing.clone(), true)
                } else {
                    drop(cached);
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        anyhow::bail!("DNS upstream deadline exceeded");
                    }
                    let conn_scope = self.runtime.scope.child();
                    let close_scope = Arc::new(conn_scope.clone().close_on_drop());
                    let runtime = Runtime {
                        carrier: self.runtime.carrier.clone(),
                        scope: conn_scope,
                        finished: CancellationToken::new(),
                    };
                    let created = tokio::time::timeout_at(deadline, async {
                        match protocol {
                            TransportProtocol::Tcp => {
                                TcpClientStream::exchange(
                                    self.config.upstream.server,
                                    None,
                                    remaining,
                                    // Multiplexing is limited by the DNS transaction-ID space.
                                    Some(usize::from(u16::MAX) + 1),
                                    runtime.clone(),
                                )
                                .await
                            }
                            TransportProtocol::Udp => Ok(UdpClientStream::builder(
                                self.config.upstream.server,
                                runtime.clone(),
                            )
                            .with_timeout(Some(self.config.timeout))
                            .exchange()),
                        }
                    })
                    .await
                    .context("DNS upstream deadline exceeded")??;

                    let generation = self
                        .generation
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let fresh = Connection {
                        generation,
                        handle: created,
                        finished: runtime.finished,
                        _scope: close_scope,
                    };
                    let mut cached = self.connections[slot].lock().await;
                    if cached
                        .as_ref()
                        .is_some_and(|connection| !connection.finished.is_cancelled())
                    {
                        // Another concurrent query finished dialing first; use it and
                        // let `fresh._scope` close the redundant transport.
                        // SAFETY: The guard above confirmed `cached` is `Some`.
                        (cached.as_ref().expect("live DNS connection").clone(), true)
                    } else {
                        *cached = Some(fresh.clone());
                        (fresh, false)
                    }
                }
            };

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
                if broken {
                    let mut cached = self.connections[slot].lock().await;
                    if cached
                        .as_ref()
                        .is_some_and(|current| current.generation == connection.generation)
                    {
                        *cached = None;
                    }
                }
                // A server may close an idle pooled TCP connection. Reconnect once
                // for that failure; deadlines and DNS error responses are not retried.
                if reused && !reconnected && protocol == TransportProtocol::Tcp && broken {
                    reconnected = true;
                    continue;
                }
            }
            return result.map_err(anyhow::Error::from);
        }
    }
}
