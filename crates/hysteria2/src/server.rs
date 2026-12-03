use crate::{
    http3,
    runtime::{CloseConnection, ScopedRuntime},
    socket::{NativeSocket, Salamander},
    tls, udp, wire,
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use kotoconn_config::Hysteria2InboundConfig;
use kotoconn_protocol::{self as p, BoundServer, ServerContext};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{Semaphore, mpsc};

const MAX_CONNECTIONS: usize = 1024;
const TCP_ADMISSION_BUFFER: usize = 256;

pub struct Server {
    tls: quinn::ServerConfig,
    password: String,
    obfs: Option<String>,
}

impl Server {
    pub fn new(options: &Hysteria2InboundConfig) -> Result<Self> {
        Ok(Self {
            tls: tls::server(options)?,
            password: options.password.as_str().to_owned(),
            obfs: options.obfs_password.as_deref().map(str::to_owned),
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
            let endpoint_scope = context.scope.child();
            let lifetime = Arc::new(endpoint_scope.clone().close_on_drop());
            let (local_addr, endpoint) = if let Some(obfs) = self.obfs.as_deref() {
                let socket = Arc::new(tokio::net::UdpSocket::bind(address).await?);
                let local_addr = socket.local_addr()?;
                let socket = Salamander::wrap(Arc::new(NativeSocket(socket)), Some(obfs));
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    Default::default(),
                    Some(self.tls.clone()),
                    socket,
                    Arc::new(ScopedRuntime(endpoint_scope)),
                )?;
                (local_addr, endpoint)
            } else {
                // Without Salamander, let Quinn wrap the OS socket directly so
                // quinn-udp enables recvmmsg, sendmmsg, GSO, GRO, and ECN.
                let socket = std::net::UdpSocket::bind(address)?;
                let local_addr = socket.local_addr()?;
                let endpoint = quinn::Endpoint::new(
                    Default::default(),
                    Some(self.tls.clone()),
                    socket,
                    Arc::new(ScopedRuntime(endpoint_scope)),
                )?;
                (local_addr, endpoint)
            };
            let password = self.password.clone();
            let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));

            Ok(BoundServer {
                local_addr,
                run: Box::pin(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = context.stopping.cancelled() => {
                                endpoint.set_server_config(None);
                                return Ok(());
                            }
                            _ = context.scope.cancelled() => return Ok(()),
                            incoming = endpoint.accept() => {
                                let Some(incoming) = incoming else { return Ok(()); };
                                let Ok(permit) = limit.clone().try_acquire_owned() else {
                                    incoming.refuse();
                                    continue;
                                };
                                let mut context = context.clone();
                                context.scope = context.scope.child();
                                let scope = context.scope.clone();
                                let password = password.clone();
                                let endpoint = endpoint.clone();
                                let lifetime = lifetime.clone();

                                scope.spawn(async move {
                                    let _permit = permit;
                                    let _scope = context.scope.clone().close_on_drop();
                                    let _endpoint = endpoint;
                                    let _lifetime = lifetime;

                                    let connection = tokio::select! {
                                        biased;
                                        _ = context.stopping.cancelled() => return Ok(()),
                                        result = tokio::time::timeout(context.handshake_timeout, incoming) => result??,
                                    };
                                    let _close = CloseConnection(connection.clone());

                                    serve(connection, context, password).await
                                })?;
                            }
                        }
                    }
                }),
            })
        })
    }
}

async fn serve(
    connection: quinn::Connection,
    context: ServerContext,
    password: String,
) -> Result<()> {
    let authenticated = Arc::new(AtomicBool::new(false));
    let (tcp, mut incoming) = mpsc::channel(TCP_ADMISSION_BUFFER);
    let adapter = http3::Connection::new(
        connection.clone(),
        tcp,
        authenticated.clone(),
        context.handshake_timeout,
    );
    let mut http = h3::server::builder()
        .max_field_section_size(16384)
        .build::<_, Bytes>(adapter)
        .await?;

    let tcp_scope = context.scope.child();
    let udp_scope = context.scope.child();
    let mut udp_context = context.clone();
    udp_context.scope = udp_scope.clone();
    let udp_connection = connection.clone();
    let udp_authenticated = authenticated.clone();
    udp_scope
        .spawn(async move { udp::server(udp_connection, udp_context, udp_authenticated).await })?;
    let deadline = tokio::time::sleep(context.handshake_timeout);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            _ = context.stopping.cancelled() => {
                drop(incoming);
                // Keep polling h3 while draining so newly opened bidi streams
                // receive an immediate reset instead of stalling until idle
                // timeout, without sending HTTP/3 GOAWAY that would close the
                // shared QUIC connection under active proxy streams.
                let drain = async {
                    tokio::join!(tcp_scope.wait(), udp_scope.wait());
                };
                tokio::pin!(drain);
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut drain => return Ok(()),
                        request = http.accept() => {
                            if matches!(request, Ok(None) | Err(_)) {
                                drain.await;
                                return Ok(());
                            }
                        }
                    }
                }
            }
            _ = &mut deadline, if !authenticated.load(Ordering::Acquire) => {
                ensure!(authenticated.load(Ordering::Acquire), "Hysteria authentication timed out");
            }
            stream = incoming.recv() => {
                let Some(mut stream) = stream else { return Ok(()); };
                let handler = context.handler.clone();
                let stopping = context.stopping.clone();
                let scope = tcp_scope.child();
                let connection_scope = scope.clone();
                let peer = connection.remote_address();

                scope.spawn(async move {
                    let _close = connection_scope.clone().close_on_drop();
                    let Some(target) = p::accept_handshake_with(
                        &stopping,
                        context.handshake_timeout,
                        async {
                        let target = wire::read_request(&mut stream).await?;
                        wire::response(&mut stream).await?;
                        Ok(target)
                    })
                    .await?
                    else {
                        return Ok(());
                    };

                    handler.tcp(peer, target, Box::pin(stream), connection_scope).await
                })?;
            }
            request = http.accept() => {
                let Some(request) = request? else { return Ok(()); };
                let authenticated = authenticated.clone();
                let password = password.clone();
                let handshake_timeout = context.handshake_timeout;
                context.scope.spawn(async move {
                    tokio::time::timeout(handshake_timeout, async move {
                        let (request, mut response) = request.resolve_request().await?;
                        let valid = request.method() == http::Method::POST
                            && request.uri().host() == Some("hysteria")
                            && request.uri().path() == "/auth"
                            && request.headers().get("Hysteria-Auth").is_some_and(|value| credentials_match(value.as_bytes(), password.as_bytes()));

                        let reply = if valid {
                            authenticated.store(true, Ordering::Release);
                            http::Response::builder().status(233)
                                .header("Hysteria-UDP", "true")
                                .header("Hysteria-CC-RX", "auto")
                                .header("Hysteria-Padding", wire::padding())
                                .body(())?
                        } else {
                            // Ordinary web-server behavior for probes and bad credentials.
                            http::Response::builder().status(404).header("content-length", "0").body(())?
                        };

                        response.send_response(reply).await?;
                        response.finish().await?;
                        Ok::<_, anyhow::Error>(())
                    }).await?
                })?;
            }
        }
    }
}

fn credentials_match(actual: &[u8], expected: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(actual.ct_eq(expected))
}
