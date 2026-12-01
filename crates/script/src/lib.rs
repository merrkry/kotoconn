//! The policy runtime: an embedded Node.js environment and its native bindings.

mod api;
mod convert;
mod data;
mod dns;
mod environment;
mod executor;
mod handler;
mod host;
mod log;
mod native;
mod types;

use convert::{FromJs, IntoJs};
use executor::Executor;
use host::Host;
use kotoconn_config::*;
use napi::{Env, bindgen_prelude::Unknown};
use std::{
    future::Future,
    num::NonZeroU64,
    path::Path,
    pin::Pin,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{oneshot, watch};

pub type NativeFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// The native resource manager. It exists before the entry module runs, so policy
/// can create and close resources at any time.
pub trait Resources: Send + Sync + 'static {
    /// Validate references and start the resource. Errors reject the creation.
    fn create(&self, config: ResourceConfig) -> NativeFuture<Result<ResourceId, String>>;

    /// Abort the resource. Closing a closed resource does nothing.
    fn close(&self, id: ResourceId) -> Result<(), String>;

    /// Stop admission and abort remaining work after `timeout`, if given.
    fn drain(&self, id: ResourceId, timeout: Option<std::time::Duration>) -> Result<(), String>;

    /// Completes once the resource has closed and released its native state.
    fn released(&self, id: ResourceId) -> NativeFuture<()>;

    /// Non-unique label for a live resource, if one was configured.
    fn label(&self, _id: ResourceId) -> Option<String> {
        None
    }

    /// Ends early when the outbound closes or drains.
    fn probe(
        &self,
        outbound: OutboundId,
        probe: Probe,
    ) -> NativeFuture<Result<ProbeResult, String>>;

    fn dns_query(
        &self,
        service: DnsServiceId,
        request: DnsRequest,
    ) -> NativeFuture<Result<DnsResponse, String>>;
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct Error(String);

impl From<napi::Error> for Error {
    fn from(error: napi::Error) -> Self {
        Self(error.reason)
    }
}

/// A policy running in its own Node.js environment on a dedicated thread. Calls
/// may come from any thread and run concurrently. Dropping the handle stops the
/// environment.
pub struct Script {
    executor: watch::Receiver<Option<Executor>>,
    ready: watch::Receiver<Option<Result<(), Error>>>,
    done: watch::Receiver<Option<Result<(), Error>>>,
    finished: watch::Receiver<Option<Result<(), Error>>>,
    stop: Arc<kotoconn_node::Stop>,
    stopping: Arc<AtomicBool>,
}

impl Script {
    /// Starts the environment and runs the entry module's default export, a file that
    /// may import other files, packages and Node.js built-in modules. Native work
    /// started by the policy runs on the current Tokio runtime.
    pub fn start(entry: &Path, resources: Arc<dyn Resources>) -> Result<Self, Error> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|error| Error(format!("policy needs a Tokio runtime: {error}")))?;
        let entry = entry
            .canonicalize()
            .map_err(|error| Error(format!("{}: {error}", entry.display())))?;

        let stop = Arc::new(kotoconn_node::Stop::new());
        let stopping = Arc::new(AtomicBool::new(false));
        let started = environment::spawn(environment::Launch {
            entry,
            resources,
            runtime,
            stop: stop.clone(),
            stopping: stopping.clone(),
        })?;

        Ok(Self {
            executor: started.executor,
            ready: started.ready,
            done: started.done,
            finished: started.finished,
            stop,
            stopping,
        })
    }

    /// Completes once the entry function calls `daemon.ready()` or `daemon.serve()`.
    /// Failing or returning before then, or an unhandled rejection or uncaught exception
    /// before readiness, fails startup. Handler calls may run meanwhile.
    pub async fn ready(&self) -> Result<(), Error> {
        settled(&self.ready).await
    }

    /// Completes once the entry function settles. Fails if it rejects during normal
    /// execution (outside shutdown).
    pub async fn done(&self) -> Result<(), Error> {
        settled(&self.done).await
    }

    pub async fn route(
        &self,
        handler: &RoutePolicy,
        flow: SessionInfo,
    ) -> Result<RouteDecision, Error> {
        let protocol = flow.protocol;
        let decision: native::Decision = self
            .call_handler(handler.id(), move |env| {
                let mut session = data::SessionInfo::from(flow);
                session.inbound.label = Host::get(env)?
                    .resources
                    .label(session.inbound.value.into());
                session.into_js(env)
            })
            .await?;

        match (&decision.value, protocol) {
            (RouteDecision::ForwardTcp { .. }, TransportProtocol::Udp) => Err(Error(
                "UDP routing must use route_udp; target override is not supported".into(),
            )),
            (RouteDecision::ForwardUdp { .. }, TransportProtocol::Tcp) => {
                Err(Error("TCP routing must use route".into()))
            }
            _ => Ok(decision.value),
        }
    }

    pub async fn resolve(&self, handler: &ResolvePolicy, name: &str) -> Result<Vec<IpAddr>, Error> {
        let name = name.to_owned();
        let addresses: Vec<native::IpAddr> = self
            .call_handler(handler.id(), move |env| name.into_js(env))
            .await?;
        Ok(addresses.into_iter().map(|address| address.value).collect())
    }

    pub async fn dns(
        &self,
        handler: &DnsPolicy,
        request: DnsRequest,
        info: Option<DnsRequestInfo>,
    ) -> Result<DnsHandlerResult, Error> {
        let result: native::DnsResult = self
            .call_handler(handler.id(), move |env| {
                dns::Request {
                    value: request,
                    info,
                }
                .into_js(env)
            })
            .await?;
        Ok(result.value)
    }

    /// Starts policy shutdown: aborts `daemon.signal` (resolving `daemon.stopped`) and
    /// waits for the entry function to finish unwinding. Handler calls may run concurrently.
    pub async fn shutdown(&self) -> Result<(), Error> {
        self.call(|env, host, reply| {
            host.shutdown(
                env,
                Box::new(move |_, result| {
                    let _ = reply.send(result.map(drop).map_err(Error));
                }),
            );
        })
        .await
    }

    /// Stops the environment, even while JavaScript runs. Pending calls fail.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        self.stop.request();
    }

    /// Completes once the environment has stopped and released its JavaScript state.
    /// Fails when it stopped without `stop`, for example through `process.exit()`.
    pub async fn finished(&self) -> Result<(), Error> {
        settled(&self.finished).await
    }

    async fn call_handler<T: FromJs + Send + 'static>(
        &self,
        handler: NonZeroU64,
        input: impl for<'env> FnOnce(&'env Env) -> convert::Result<Unknown<'env>> + Send + 'static,
    ) -> Result<T, Error> {
        self.call(move |env, host, reply| {
            let input = match input(env) {
                Ok(input) => input,
                Err(error) => {
                    let _ = reply.send(Err(error.into()));
                    return;
                }
            };
            host.call_handler(
                env,
                handler,
                input,
                Box::new(move |env, result| {
                    let output = result
                        .map_err(Error)
                        .and_then(|value| T::from_js(env, value).map_err(Error::from));
                    let _ = reply.send(output);
                }),
            );
        })
        .await
    }

    /// Runs `job` on the JavaScript thread and waits for its reply.
    async fn call<T: Send + 'static>(
        &self,
        job: impl FnOnce(&Env, Rc<Host>, oneshot::Sender<Result<T, Error>>) + Send + 'static,
    ) -> Result<T, Error> {
        let stopped = || Error("policy environment has stopped".into());
        let executor = self
            .executor
            .clone()
            .wait_for(Option::is_some)
            .await
            .map_err(|_| stopped())?
            .clone()
            .ok_or_else(stopped)?;

        let (reply, result) = oneshot::channel();
        executor.spawn(move |env| match Host::get(env) {
            Ok(host) => job(env, host, reply),
            Err(error) => {
                let _ = reply.send(Err(error.into()));
            }
        });
        // Node.js discards jobs still queued when the environment stops without
        // dropping them, so their reply channels never close.
        tokio::select! {
            result = result => result.map_err(|_| stopped())?,
            _ = settled(&self.finished) => Err(stopped()),
        }
    }
}

/// Waits for a result that the environment thread always sets before it exits.
async fn settled(result: &watch::Receiver<Option<Result<(), Error>>>) -> Result<(), Error> {
    let mut result = result.clone();
    let result = result
        .wait_for(Option::is_some)
        .await
        .map_err(|_| Error("policy thread exited without a result".into()))?;
    // SAFETY: `wait_for` returns a value that its predicate accepted.
    result.clone().expect("the result was checked")
}

impl Drop for Script {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Generated declarations for the exact native API installed by this crate.
pub fn typescript_declarations() -> String {
    types::declarations()
}
