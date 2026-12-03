use crate::{
    runtime::{CloseConnection, ScopedRuntime},
    socket::{CarrierSocket, Salamander},
    stream, tls, udp, wire,
};
use anyhow::{Result, ensure};
use bytes::Bytes;
use futures_util::future::BoxFuture;
use kotoconn_config::Hysteria2OutboundConfig;
use kotoconn_protocol::{
    self as p, BoxStream, Capabilities, CloseScope, Connector, Datagram, Endpoint, Scope,
    ServerEndpoint,
};
use parking_lot::Mutex;
use std::{future::Future, pin::Pin, sync::Arc, task::Poll, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type Request = oneshot::Sender<Result<Lease>>;

pub struct Client {
    scope: Scope,
    settings: Arc<Settings>,
    requests: Mutex<Option<mpsc::Sender<Request>>>,
    draining: CancellationToken,
    idle_timeout: Duration,
}

struct Lease {
    session: Arc<Session>,
    // Fields drop in declaration order: release the Arc before notifying its owner.
    _released: Released,
}

struct Released {
    generation: u64,
    tx: mpsc::UnboundedSender<u64>,
}

impl Drop for Released {
    fn drop(&mut self) {
        let _ = self.tx.send(self.generation);
    }
}

struct Settings {
    endpoint: ServerEndpoint,
    carrier: Arc<dyn Connector>,
    tls: quinn::ClientConfig,
    server_name: String,
    password: String,
    obfs: Option<String>,
}

struct Session {
    connection: quinn::Connection,
    udp: Option<mpsc::Sender<udp::Registration>>,
    carrier_socket: Arc<CarrierSocket>,
    carrier_scope: Scope,
    _endpoint: quinn::Endpoint,
    _close_connection: CloseConnection,
    _close_scope: CloseScope,
}

async fn retire_session(session: Arc<Session>) {
    if session.connection.close_reason().is_none() {
        let sent = session.carrier_socket.begin_retire();
        let before_tx = session.carrier_socket.sent_count();
        let before_close = session.connection.stats().frame_tx.connection_close;
        session.connection.close(0u32.into(), b"");
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            loop {
                let notified = sent.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                // Wait until Quinn both generated CONNECTION_CLOSE and pushed it
                // into CarrierSocket's outbound queue before closing tx.
                if session.connection.stats().frame_tx.connection_close > before_close
                    && session.carrier_socket.sent_count() > before_tx
                {
                    break;
                }
                notified.await;
            }
        })
        .await;
    }
    session.carrier_socket.close_tx();
    let _ = tokio::time::timeout(Duration::from_millis(100), session.carrier_scope.wait()).await;
    drop(session);
}

fn close_requests(requests: &mut mpsc::Receiver<Request>) {
    requests.close();
    while let Ok(reply) = requests.try_recv() {
        drop(reply);
    }
}

impl Client {
    pub fn new(
        endpoint: ServerEndpoint,
        carrier: Arc<dyn Connector>,
        options: &Hysteria2OutboundConfig,
    ) -> Result<Self> {
        carrier.capabilities().require(Capabilities::UDP)?;
        let tls = tls::client(options)?;
        let server_name = p::tls::server_name(
            options
                .tls
                .as_ref()
                .and_then(|tls| tls.server_name.as_deref()),
            &endpoint.address,
        )?
        .to_str()
        .into_owned();
        let scope = carrier.scope().child();
        Ok(Self {
            scope,
            requests: Mutex::new(None),
            draining: CancellationToken::new(),
            idle_timeout: IDLE_TIMEOUT,
            settings: Arc::new(Settings {
                endpoint,
                carrier,
                tls,
                server_name,
                password: options.password.as_str().to_owned(),
                obfs: options.obfs_password.as_deref().map(str::to_owned),
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn set_idle_timeout(&mut self, timeout: Duration) {
        self.idle_timeout = timeout;
    }

    async fn session(&self, caller: &Scope) -> Result<Lease> {
        caller
            .run(async {
                loop {
                    let requests = {
                        let mut slot = self.requests.lock();
                        if slot.as_ref().is_none_or(|sender| sender.is_closed()) {
                            let (sender, receive) = mpsc::channel(64);
                            let settings = self.settings.clone();
                            let scope = self.scope.clone();
                            let draining = self.draining.clone();
                            let idle_timeout = self.idle_timeout;
                            self.scope.spawn(async move {
                                manage(settings, receive, scope, draining, idle_timeout).await
                            })?;
                            *slot = Some(sender);
                        }
                        // SAFETY: The slot was initialized above under this same lock.
                        slot.as_ref().expect("Hysteria manager").clone()
                    };
                    let (reply, receive) = oneshot::channel();
                    if requests.send(reply).await.is_err() {
                        continue;
                    }
                    match receive.await {
                        Ok(result) => return result,
                        // An idle manager can retire while this request is enqueued.
                        // Retry against a new owner; no proxy stream has been opened.
                        Err(_) if !self.scope.is_closed() => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
            })
            .await
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.scope.close();
    }
}

impl p::OutboundAdapter for Client {
    fn drain(&self) {
        self.draining.cancel();
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            domain_targets: true,
            ..Capabilities::BOTH
        }
    }

    fn tcp(&self, target: Endpoint, scope: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        Box::pin(async move {
            let lease = self.session(&scope).await?;
            scope
                .run(async {
                    let session = &lease.session;
                    let mut stream = p::with_handshake_timeout(async {
                        let mut stream = stream::open(&session.connection).await?;
                        wire::request(&mut stream, &target).await?;
                        wire::read_response(&mut stream).await?;
                        Ok::<_, anyhow::Error>(stream)
                    })
                    .await?;
                    stream.retain(Box::new(lease));
                    Ok::<_, anyhow::Error>(Box::pin(stream) as BoxStream)
                })
                .await
        })
    }

    fn udp(&self, _: Endpoint, scope: Scope) -> BoxFuture<'_, Result<Datagram>> {
        Box::pin(async move {
            let lease = self.session(&scope).await?;
            let registrations = lease
                .session
                .udp
                .clone()
                .ok_or_else(|| anyhow::anyhow!("Hysteria server disabled UDP"))?;
            scope
                .run(udp::register(
                    &registrations,
                    scope.clone(),
                    Box::new(lease),
                ))
                .await
        })
    }
}

type ConnectFuture = Pin<Box<dyn Future<Output = Result<Session>> + Send>>;

enum State {
    Disconnected,
    Connecting {
        connecting: ConnectFuture,
        waiters: Vec<Request>,
    },
    Active {
        session: Arc<Session>,
        generation: u64,
        leases: usize,
    },
    Idle {
        session: Arc<Session>,
        generation: u64,
        deadline: Instant,
    },
}

fn start_connect(settings: &Arc<Settings>, scope: &Scope, first: Request) -> State {
    let settings = settings.clone();
    let session_scope = scope.child();
    let connecting: ConnectFuture =
        Box::pin(async move { p::with_handshake_timeout(connect(&settings, session_scope)).await });
    State::Connecting {
        connecting,
        waiters: vec![first],
    }
}

async fn all_waiters_closed(waiters: &mut [Request]) {
    std::future::poll_fn(|cx| {
        let mut any_open = false;
        for waiter in waiters.iter_mut() {
            if waiter.poll_closed(cx).is_pending() {
                any_open = true;
            }
        }
        if any_open {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

async fn manage(
    settings: Arc<Settings>,
    mut requests: mpsc::Receiver<Request>,
    scope: Scope,
    draining: CancellationToken,
    idle_timeout: Duration,
) -> Result<()> {
    let (released, mut releases) = mpsc::unbounded_channel();
    let mut generation = 0u64;
    let mut state = State::Disconnected;

    loop {
        state = match state {
            State::Disconnected => {
                let Some(reply) = requests.recv().await else {
                    return Ok(());
                };
                if reply.is_closed() {
                    if draining.is_cancelled() {
                        return Ok(());
                    }
                    State::Disconnected
                } else {
                    start_connect(&settings, &scope, reply)
                }
            }
            State::Connecting {
                mut connecting,
                mut waiters,
            } => {
                enum Event {
                    Request(Option<Request>),
                    AllClosed,
                    Connected(Result<Session>),
                    StaleRelease,
                }
                let event = tokio::select! {
                    biased;
                    result = &mut connecting => Event::Connected(result),
                    request = requests.recv() => Event::Request(request),
                    _ = all_waiters_closed(&mut waiters) => Event::AllClosed,
                    Some(_) = releases.recv() => Event::StaleRelease,
                };
                match event {
                    Event::Request(Some(reply)) => {
                        if !reply.is_closed() {
                            waiters.push(reply);
                        }
                        State::Connecting {
                            connecting,
                            waiters,
                        }
                    }
                    Event::Request(None) => {
                        // Client dropped; scope closes concurrently.
                        return Ok(());
                    }
                    Event::AllClosed => {
                        waiters.clear();
                        while let Ok(reply) = requests.try_recv() {
                            if !reply.is_closed() {
                                waiters.push(reply);
                            }
                        }
                        if waiters.is_empty() {
                            drop(connecting);
                            return Ok(());
                        }
                        State::Connecting {
                            connecting,
                            waiters,
                        }
                    }
                    Event::StaleRelease => State::Connecting {
                        connecting,
                        waiters,
                    },
                    Event::Connected(Ok(session)) => {
                        while let Ok(reply) = requests.try_recv() {
                            waiters.push(reply);
                        }
                        let session = Arc::new(session);
                        generation += 1;
                        let mut leases = 0usize;
                        for waiter in waiters {
                            if waiter.is_closed() {
                                continue;
                            }
                            let lease = Lease {
                                session: session.clone(),
                                _released: Released {
                                    generation,
                                    tx: released.clone(),
                                },
                            };
                            leases += 1;
                            let _ = waiter.send(Ok(lease));
                        }
                        if leases > 0 {
                            State::Active {
                                session,
                                generation,
                                leases,
                            }
                        } else if draining.is_cancelled()
                            || session.connection.close_reason().is_some()
                        {
                            close_requests(&mut requests);
                            retire_session(session).await;
                            return Ok(());
                        } else {
                            State::Idle {
                                session,
                                generation,
                                deadline: Instant::now() + idle_timeout,
                            }
                        }
                    }
                    Event::Connected(Err(error)) => {
                        requests.close();
                        while let Ok(reply) = requests.try_recv() {
                            waiters.push(reply);
                        }
                        let message = format!("{error:#}");
                        let mut open: Vec<_> =
                            waiters.into_iter().filter(|w| !w.is_closed()).collect();
                        if let Some(last) = open.pop() {
                            for waiter in open {
                                let _ = waiter.send(Err(anyhow::anyhow!("{message}")));
                            }
                            let _ = last.send(Err(error));
                        }
                        return Ok(());
                    }
                }
            }
            State::Active {
                session,
                generation: active_gen,
                mut leases,
            } => {
                tokio::select! {
                    biased;
                    reply = requests.recv() => {
                        let Some(reply) = reply else { return Ok(()); };
                        if reply.is_closed() {
                            State::Active { session, generation: active_gen, leases }
                        } else if session.connection.close_reason().is_some() {
                            start_connect(&settings, &scope, reply)
                        } else {
                            let lease = Lease {
                                session: session.clone(),
                                _released: Released {
                                    generation: active_gen,
                                    tx: released.clone(),
                                },
                            };
                            leases += 1;
                            let _ = reply.send(Ok(lease));
                            State::Active { session, generation: active_gen, leases }
                        }
                    }
                    Some(rel_gen) = releases.recv() => {
                        if rel_gen == active_gen {
                            debug_assert!(leases > 0);
                            leases -= 1;
                        }
                        if leases > 0 {
                            State::Active { session, generation: active_gen, leases }
                        } else if draining.is_cancelled() || session.connection.close_reason().is_some() {
                            close_requests(&mut requests);
                            retire_session(session).await;
                            return Ok(());
                        } else {
                            State::Idle {
                                session,
                                generation: active_gen,
                                deadline: Instant::now() + idle_timeout,
                            }
                        }
                    }
                }
            }
            State::Idle {
                session,
                generation: idle_gen,
                deadline,
            } => {
                tokio::select! {
                    biased;
                    _ = draining.cancelled() => {
                        close_requests(&mut requests);
                        retire_session(session).await;
                        return Ok(());
                    }
                    reply = requests.recv() => {
                        let Some(reply) = reply else {
                            retire_session(session).await;
                            return Ok(());
                        };
                        if reply.is_closed() {
                            State::Idle { session, generation: idle_gen, deadline }
                        } else if session.connection.close_reason().is_some() {
                            start_connect(&settings, &scope, reply)
                        } else {
                            let lease = Lease {
                                session: session.clone(),
                                _released: Released {
                                    generation: idle_gen,
                                    tx: released.clone(),
                                },
                            };
                            let _ = reply.send(Ok(lease));
                            State::Active { session, generation: idle_gen, leases: 1 }
                        }
                    }
                    _ = session.connection.closed() => return Ok(()),
                    _ = tokio::time::sleep_until(deadline) => {
                        close_requests(&mut requests);
                        retire_session(session).await;
                        return Ok(());
                    }
                    Some(_) = releases.recv() => {
                        State::Idle { session, generation: idle_gen, deadline }
                    }
                }
            }
        };
    }
}

async fn connect(settings: &Settings, scope: Scope) -> Result<Session> {
    let close_scope = scope.clone().close_on_drop();
    let server = settings
        .endpoint
        .target(settings.carrier.capabilities())
        .await?;
    let carrier_scope = scope.child();
    let transport = settings
        .carrier
        .udp_scoped(server.clone(), carrier_scope.clone())
        .await?;
    let carrier_socket = Arc::new(CarrierSocket::new(transport, server));
    let peer = carrier_socket.peer();
    let socket = Salamander::wrap(carrier_socket.clone(), settings.obfs.as_deref());
    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        Default::default(),
        None,
        socket,
        Arc::new(ScopedRuntime(scope.clone())),
    )?;
    endpoint.set_default_client_config(settings.tls.clone());
    let connection = endpoint.connect(peer, &settings.server_name)?.await?;
    let close_connection = CloseConnection(connection.clone());
    let (mut driver, mut sender) =
        h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
    let close = connection.clone();
    let keep_sender = sender.clone();
    scope.spawn(async move {
        let _sender = keep_sender;
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        close.close(0u32.into(), b"HTTP/3 closed");
        Ok(())
    })?;
    let request = http::Request::post("https://hysteria/auth")
        .header("Hysteria-Auth", &settings.password)
        .header("Hysteria-CC-RX", "0")
        .header("Hysteria-Padding", wire::padding())
        .body(())?;
    let auth = sender.send_request(request).await?;
    let response = authentication_response(auth).await?;
    let udp_enabled = response
        .headers()
        .get("Hysteria-UDP")
        .is_some_and(|value| value == "true");
    let udp = if udp_enabled {
        ensure!(
            connection.max_datagram_size().is_some(),
            "Hysteria server advertised UDP without QUIC datagrams"
        );
        let (registrations, receive) = mpsc::channel(64);
        let connection = connection.clone();
        let owner = scope.clone();
        scope.spawn(async move {
            let _close = owner.close_on_drop();
            udp::client(connection, receive).await
        })?;
        Some(registrations)
    } else {
        None
    };
    // Keep h3's request sender alive in its driver so dropping authentication does
    // not send GOAWAY on the QUIC connection shared with proxy streams.
    Ok(Session {
        connection,
        udp,
        carrier_socket,
        carrier_scope,
        _endpoint: endpoint,
        _close_connection: close_connection,
        _close_scope: close_scope,
    })
}

pub(crate) async fn authentication_response(
    mut auth: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<http::Response<()>> {
    match auth.finish().await {
        Ok(()) => {}
        // RFC 9114 section 4.1 permits an early response followed by
        // STOP_SENDING(H3_NO_ERROR). h3 can observe it while writing GREASE
        // during finish. The response still determines authentication success.
        Err(h3::error::StreamError::RemoteTerminate { code, .. })
            if code == h3::error::Code::H3_NO_ERROR => {}
        Err(error) => return Err(error.into()),
    }

    let response = auth.recv_response().await?;
    ensure!(
        response.status().as_u16() == 233,
        "Hysteria authentication failed: {}",
        response.status()
    );
    Ok(response)
}
