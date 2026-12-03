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
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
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

struct Released(mpsc::Sender<()>);

impl Drop for Released {
    fn drop(&mut self) {
        let _ = self.0.try_send(());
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
    _endpoint: quinn::Endpoint,
    _close_connection: CloseConnection,
    _close_scope: CloseScope,
}

impl Client {
    pub fn new(
        endpoint: ServerEndpoint,
        carrier: Arc<dyn Connector>,
        options: &Hysteria2OutboundConfig,
    ) -> Result<Self> {
        carrier.capabilities().require(Capabilities::UDP)?;
        let tls = tls::client(options)?;
        let server_name = options
            .tls
            .as_ref()
            .and_then(|tls| tls.server_name.clone())
            .unwrap_or_else(|| match &endpoint.address {
                Endpoint::Domain { name, .. } => name.clone(),
                Endpoint::Ip { address, .. } => address.to_string(),
            });
        rustls::pki_types::ServerName::try_from(server_name.as_str())?;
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
                password: options.password.clone(),
                obfs: options.obfs_password.clone(),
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
                        let mut slot = self
                            .requests
                            .lock()
                            .map_err(|_| anyhow::anyhow!("Hysteria client poisoned"))?;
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
                    let mut stream = tokio::time::timeout(tls::IO_TIMEOUT, async {
                        let mut stream = stream::open(&session.connection).await?;
                        wire::request(&mut stream, &target).await?;
                        wire::read_response(&mut stream).await?;
                        // Keep the session alive until the stream is handed to its caller.
                        tokio::io::AsyncWriteExt::flush(&mut stream).await?;
                        Ok::<_, anyhow::Error>(stream)
                    })
                    .await??;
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

async fn session_closed(session: &Option<Arc<Session>>) {
    match session {
        Some(session) => {
            let _ = session.connection.closed().await;
        }
        None => std::future::pending().await,
    }
}

fn check_idle(
    session: &Option<Arc<Session>>,
    draining: &CancellationToken,
    idle: &mut bool,
    mut idle_sleep: std::pin::Pin<&mut tokio::time::Sleep>,
    idle_timeout: Duration,
) -> bool {
    if session
        .as_ref()
        .is_some_and(|value| Arc::strong_count(value) > 1)
    {
        return false;
    }
    if draining.is_cancelled()
        || session
            .as_ref()
            .is_none_or(|value| value.connection.close_reason().is_some())
    {
        return true;
    }
    if !*idle {
        debug_assert!(
            session
                .as_ref()
                .is_some_and(|value| Arc::strong_count(value) == 1)
        );
        *idle = true;
        idle_sleep.as_mut().reset(Instant::now() + idle_timeout);
    }
    false
}

async fn manage(
    settings: Arc<Settings>,
    mut requests: mpsc::Receiver<Request>,
    scope: Scope,
    draining: CancellationToken,
    idle_timeout: Duration,
) -> Result<()> {
    let mut session: Option<Arc<Session>> = None;
    let (released, mut releases) = mpsc::channel(1);
    let mut idle = false;
    let idle_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(idle_sleep);
    loop {
        let mut reply = tokio::select! {
            biased;
            _ = draining.cancelled(), if idle => return Ok(()),
            reply = requests.recv() => {
                let Some(reply) = reply else { return Ok(()); };
                reply
            }
            _ = releases.recv() => {
                if check_idle(&session, &draining, &mut idle, idle_sleep.as_mut(), idle_timeout) {
                    return Ok(());
                }
                continue;
            }
            _ = session_closed(&session), if idle => return Ok(()),
            () = &mut idle_sleep, if idle => return Ok(()),
        };
        if reply.is_closed() {
            if check_idle(
                &session,
                &draining,
                &mut idle,
                idle_sleep.as_mut(),
                idle_timeout,
            ) {
                return Ok(());
            }
            continue;
        }
        idle = false;
        if session
            .as_ref()
            .is_some_and(|value| value.connection.close_reason().is_some())
        {
            session = None;
        }
        if session.is_none() {
            let connected = tokio::select! {
                _ = reply.closed() => return Ok(()),
                result = tokio::time::timeout(tls::IO_TIMEOUT, connect(&settings, scope.child())) => result,
            };
            match connected
                .map_err(anyhow::Error::from)
                .and_then(|result| result)
            {
                Ok(value) => session = Some(Arc::new(value)),
                Err(error) => {
                    let _ = reply.send(Err(error));
                    return Ok(());
                }
            }
        }
        // SAFETY: A connection error returns above; otherwise session is populated.
        let lease = Lease {
            session: session.as_ref().expect("connected session").clone(),
            _released: Released(released.clone()),
        };
        let _ = reply.send(Ok(lease));
    }
}

async fn connect(settings: &Settings, scope: Scope) -> Result<Session> {
    let close_scope = scope.clone().close_on_drop();
    let server = settings
        .endpoint
        .target(settings.carrier.capabilities())
        .await?;
    let transport = settings
        .carrier
        .udp_scoped(server.clone(), scope.clone())
        .await?;
    let carrier_socket = CarrierSocket::new(transport, server);
    let peer = carrier_socket.peer();
    let socket = Salamander::wrap(Arc::new(carrier_socket), settings.obfs.as_deref());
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
