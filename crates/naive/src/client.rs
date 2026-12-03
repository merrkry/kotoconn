use crate::{authorization, native, padding, transport};
use anyhow::{Result, bail, ensure};
use cronet::{Engine, EngineParams, Header};
use futures_util::future::BoxFuture;
use kotoconn_config::NaiveOutboundConfig;
use kotoconn_protocol::{
    self as p, BoxStream, Capabilities, Connector, Datagram, Endpoint, Scope, ServerEndpoint,
    authority, pem, tls,
};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::OnceCell;

/// Keeps `cronet::Engine::drop` off Tokio async worker threads and tracked
/// under the pool scope until `Cronet_Engine_Shutdown` finishes.
pub(crate) struct EngineHandle {
    engine: Option<Engine>,
    guard: Option<p::WorkGuard>,
    runtime: tokio::runtime::Handle,
}

impl EngineHandle {
    fn new(engine: Engine, runtime: tokio::runtime::Handle, guard: p::WorkGuard) -> Self {
        Self {
            engine: Some(engine),
            guard: Some(guard),
            runtime,
        }
    }

    pub(crate) fn engine(&self) -> &Engine {
        #[expect(
            clippy::expect_used,
            reason = "engine is only taken in Drop or drop_now when uniquely owned"
        )]
        self.engine.as_ref().expect("live Cronet engine")
    }

    pub(crate) fn close_all_connections(&self) {
        self.engine().close_all_connections();
    }

    /// Synchronously drop the underlying Cronet engine on the current blocking
    /// thread if this is the final strong reference.
    fn drop_now(handle: Arc<Self>) {
        if let Ok(mut owned) = Arc::try_unwrap(handle) {
            drop(owned.engine.take());
            drop(owned.guard.take());
        }
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        let Some(engine) = self.engine.take() else {
            return;
        };
        let guard = self.guard.take();
        // `Cronet_Engine_Shutdown` blocks joining Cronet's network thread.
        // Offload teardown when dropped from a Tokio runtime thread while
        // retaining the scope `WorkGuard` until shutdown completes.
        if tokio::runtime::Handle::try_current().is_ok() {
            self.runtime.spawn_blocking(move || {
                drop(engine);
                drop(guard);
            });
        } else {
            drop(engine);
            drop(guard);
        }
    }
}

#[derive(Default)]
struct DrainState {
    active: usize,
    draining: bool,
    closing: bool,
    engine: Option<(Weak<EngineHandle>, tokio::runtime::Handle)>,
}

#[derive(Default)]
pub(crate) struct StreamTracker {
    state: Mutex<DrainState>,
    notify: tokio::sync::Notify,
}

impl StreamTracker {
    fn maybe_schedule_close(self: &Arc<Self>, state: &mut DrainState) {
        if !state.draining || state.active != 0 || state.closing {
            return;
        }
        let Some((engine, runtime)) = state
            .engine
            .as_ref()
            .and_then(|(weak, runtime)| weak.upgrade().map(|e| (e, runtime.clone())))
        else {
            return;
        };
        state.closing = true;
        let tracker = self.clone();
        runtime.spawn_blocking(move || {
            struct Finish(Arc<StreamTracker>);
            impl Drop for Finish {
                fn drop(&mut self) {
                    let mut state = self
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.closing = false;
                    self.0.notify.notify_waiters();
                }
            }
            let _finish = Finish(tracker);
            engine.close_all_connections();
        });
    }

    fn set_engine(self: &Arc<Self>, engine: &Arc<EngineHandle>, runtime: tokio::runtime::Handle) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.engine = Some((Arc::downgrade(engine), runtime));
        self.maybe_schedule_close(&mut state);
    }

    async fn acquire(self: &Arc<Self>) -> StreamLease {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !state.closing {
                    state.active += 1;
                    return StreamLease {
                        tracker: self.clone(),
                    };
                }
            }
            notified.await;
        }
    }

    fn drain(self: &Arc<Self>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.draining = true;
        self.maybe_schedule_close(&mut state);
    }
}

pub(crate) struct StreamLease {
    tracker: Arc<StreamTracker>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let mut state = self
            .tracker
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        debug_assert!(state.active > 0);
        state.active = state.active.saturating_sub(1);
        self.tracker.maybe_schedule_close(&mut state);
    }
}

pub struct Client {
    carrier: Arc<dyn Connector>,
    endpoint: ServerEndpoint,
    pool: Scope,
    engine: OnceCell<Weak<EngineHandle>>,
    tracker: Arc<StreamTracker>,
    host: String,
    url: String,
    authorization: String,
    certificate: Option<String>,
    quic: bool,
}

impl Client {
    pub fn new(
        options: NaiveOutboundConfig,
        endpoint: ServerEndpoint,
        carrier: Arc<dyn Connector>,
        pool: Scope,
    ) -> Result<Self> {
        ensure!(
            options.server.port() != 0,
            "Naive proxy requires a nonzero port"
        );
        let tls_config = options.tls.unwrap_or_default();
        let host = tls::server_name(tls_config.server_name.as_deref(), &options.server)?
            .to_str()
            .into_owned();
        if let Some(certificate) = &tls_config.certificate {
            ensure!(!certificate.contains('\0'), "invalid Naive PEM certificate");
            pem::certificates(certificate)?;
        }
        let url_host = match host.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => format!("[{host}]"),
            _ => host.clone(),
        };
        let url = format!("https://{url_host}:{}", options.server.port());

        Ok(Self {
            carrier,
            endpoint,
            pool,
            engine: OnceCell::new(),
            tracker: Arc::new(StreamTracker::default()),
            host,
            url,
            authorization: authorization(&options.username, &options.password)?,
            certificate: tls_config.certificate,
            quic: options.quic.unwrap_or(false),
        })
    }

    fn required(&self) -> Capabilities {
        if self.quic {
            Capabilities::UDP
        } else {
            Capabilities::TCP
        }
    }

    async fn engine(&self, caller: &Scope) -> Result<Arc<EngineHandle>> {
        let engine = self
            .engine
            .get_or_try_init(|| async {
                let mut hooks = transport::hooks(
                    self.carrier.clone(),
                    self.endpoint.clone(),
                    self.pool.clone(),
                    self.quic,
                    &self.host,
                );
                if let Some(certificate) = &self.certificate {
                    hooks = hooks.trusted_root_certificates(certificate.clone());
                }
                let host = self.host.clone();
                let quic = self.quic;
                let runtime = tokio::runtime::Handle::current();
                let starting = self.pool.child().tracked_by(caller).track()?;
                let raw_engine = tokio::task::spawn_blocking(move || -> Result<Engine> {
                    let _starting = starting;
                    let mut params = EngineParams::new();
                    params
                        .enable_check_result(true)
                        .enable_http2(!quic)
                        .enable_quic(quic);
                    params.host_resolver_rules(&transport::resolver_rules(&host))?;
                    params.use_dns_https_svcb(false)?;
                    params.socket_pool_limits(2048, 2048, 2040)?;
                    if quic {
                        params.quic_options("", 6 * 1024 * 1024, 15 * 1024 * 1024)?;
                    } else {
                        params.http2_windows(128 * 1024 * 1024, 64 * 1024 * 1024)?;
                    }
                    Ok(Engine::start_with_network_hooks(&params, hooks)?)
                })
                .await??;

                let pool = self.pool.clone();
                let (task_guard, engine_guard) = match (pool.track(), pool.track()) {
                    (Ok(task_guard), Ok(engine_guard)) => (task_guard, engine_guard),
                    (Err(error), _) | (_, Err(error)) => {
                        let _ = tokio::task::spawn_blocking(move || drop(raw_engine)).await;
                        return Err(error);
                    }
                };
                let engine = Arc::new(EngineHandle::new(raw_engine, runtime.clone(), engine_guard));
                self.tracker.set_engine(&engine, runtime);
                let reference = Arc::downgrade(&engine);
                tokio::spawn(async move {
                    let _task_guard = task_guard;
                    pool.cancelled().await;
                    let _ = tokio::task::spawn_blocking(move || {
                        engine.close_all_connections();
                        EngineHandle::drop_now(engine);
                    })
                    .await;
                });
                Ok::<_, anyhow::Error>(reference)
            })
            .await?;
        engine
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("Naive client closed"))
    }
}

impl p::OutboundAdapter for Client {
    fn drain(&self) {
        self.tracker.drain();
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            tcp: self.carrier.capabilities().require(self.required()).is_ok(),
            udp: false,
            domain_targets: true,
        }
    }

    fn tcp(&self, target: Endpoint, scope: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        Box::pin(async move {
            self.carrier.capabilities().require(self.required())?;
            ensure!(!self.pool.is_closed(), "Naive client closed");
            let destination = authority::format(&target)?;
            scope
                .run(async {
                    let lease = self.tracker.acquire().await;
                    let engine = self.engine(&scope).await?;
                    let mut headers = vec![
                        Header {
                            name: "-connect-authority".into(),
                            value: destination,
                        },
                        Header {
                            name: "padding".into(),
                            value: padding::header(false),
                        },
                        Header {
                            name: "proxy-authorization".into(),
                            value: self.authorization.clone(),
                        },
                    ];
                    if self.quic {
                        headers.push(Header {
                            name: "-force-quic".into(),
                            value: "true".into(),
                        });
                    }
                    native::connect(engine, self.url.clone(), headers, scope.clone(), lease).await
                })
                .await
        })
    }

    fn udp(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<Datagram>> {
        Box::pin(async { bail!("Naive CONNECT does not support UDP payloads") })
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.pool.close();
    }
}
