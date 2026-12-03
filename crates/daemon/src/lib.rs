//! Daemon lifecycle and thread-safe access to one policy runtime.

use kotoconn_config::*;
pub use kotoconn_inbounds::InboundAddress;
use kotoconn_script::Script;
use resources::{Manager, Tier};
use std::{
    collections::HashMap,
    future::Future,
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    runtime::{Handle, RuntimeFlavor},
    sync::watch,
};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};
use tracing::Instrument;

mod network;
mod resources;
pub use network::{SessionHandle, SessionId};

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("network: {0}")]
    Network(String),
    #[error("configuration: {0}")]
    Config(String),
    #[error("policy service is closed")]
    Closed,
    #[error("shutdown deadline exceeded")]
    TimedOut,
    #[error("policy: {0}")]
    Script(String),
    #[error("policy runtime: {0}")]
    Runtime(String),
}

impl From<kotoconn_script::Error> for Error {
    fn from(error: kotoconn_script::Error) -> Self {
        Self::Script(error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    Drained,
    TimedOut,
}

/// Cloneable shared reference. Only owned Rust values cross the JS thread boundary.
/// A call holds its handler reference, so the handler stays registered meanwhile.
#[derive(Clone)]
pub struct Policy {
    script: Arc<OnceLock<Script>>,
    /// Calls in flight; closed once admission stops.
    calls: TaskTracker,
    stopping: CancellationToken,
}

impl Policy {
    #[tracing::instrument(skip_all, fields(handler_id = handler.id().get()), err)]
    pub async fn route(
        &self,
        handler: &RoutePolicy,
        flow: SessionInfo,
    ) -> Result<RouteDecision, Error> {
        self.call(|script| script.route(handler, flow)).await
    }

    #[tracing::instrument(skip_all, fields(handler_id = handler.id().get(), %name), err)]
    pub async fn resolve(
        &self,
        handler: &ResolvePolicy,
        name: String,
    ) -> Result<Vec<IpAddr>, Error> {
        self.call(|script| script.resolve(handler, &name)).await
    }

    #[tracing::instrument(skip_all, fields(handler_id = handler.id().get()), err)]
    pub async fn dns(
        &self,
        handler: &DnsPolicy,
        request: DnsRequest,
        info: Option<DnsRequestInfo>,
    ) -> Result<DnsHandlerResult, Error> {
        self.call(|script| script.dns(handler, request, info)).await
    }

    async fn call<'a, T, F>(&'a self, call: impl FnOnce(&'a Script) -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, kotoconn_script::Error>>,
    {
        // Counted before checking admission: shutdown closes admission first and then
        // waits for the calls counted so far.
        let _call = self.calls.token();
        if self.stopping.is_cancelled() {
            return Err(Error::Closed);
        }
        let script = self.script.get().ok_or(Error::Closed)?;
        tracing::debug!("dispatching policy call");
        call(script).await.map_err(Error::from)
    }
}

/// Owns the policy runtime and the resources policy creates. Keep this alive while
/// native components use its Policy. Explicit shutdown drains calls and resources;
/// dropping the owner requests immediate cancellation.
pub struct Daemon {
    policy: Policy,
    runner: Runner,
    resources: Arc<Manager>,
    readiness: watch::Receiver<Option<Result<(), Error>>>,
}

// Shutdown phases: `shutdown` starts the deadline and unwinds the policy entry function
// while admission stays open; the serve task then cancels `stopping`, which closes
// admission and drains entry points and policy calls, after which `calls` lets the
// resources that serve them drain; `force` aborts whatever is left.
struct Runner {
    shutdown: CancellationToken,
    stopping: CancellationToken,
    force: CancellationToken,
    finished: watch::Receiver<Option<Result<Shutdown, Error>>>,
    /// Cancelled once every resource has been released after shutdown.
    released: CancellationToken,
    /// Resources reach the script through the policy, so dropping the daemon
    /// alone would not drop and stop it.
    script: Arc<OnceLock<Script>>,
    _deadline: AbortOnDropHandle<()>,
}

impl Daemon {
    /// Start a TypeScript or JavaScript policy file. It may import other files,
    /// packages and Node.js built-in modules. Must run inside a Tokio multi-thread
    /// runtime.
    pub async fn start(path: impl AsRef<Path>, shutdown_timeout: Duration) -> Result<Self, Error> {
        // Keep `path` (e.g. a temporary file guard) alive until startup finishes loading it.
        let daemon = Self::launch(path.as_ref(), shutdown_timeout)?;
        daemon.wait_ready().await?;
        Ok(daemon)
    }

    /// Start loading a policy and return its owner before `daemon.ready()` settles.
    /// Use `wait_ready` to observe startup and `stop` to request shutdown during it.
    /// Must run inside a Tokio multi-thread runtime.
    pub fn launch(path: impl AsRef<Path>, shutdown_timeout: Duration) -> Result<Self, Error> {
        let runtime = Handle::try_current().map_err(|error| Error::Runtime(error.to_string()))?;

        if runtime.runtime_flavor() != RuntimeFlavor::MultiThread {
            return Err(Error::Runtime(
                "a Tokio multi-thread runtime is required".into(),
            ));
        }

        let shutdown = CancellationToken::new();
        let stopping = CancellationToken::new();
        let force = CancellationToken::new();
        let calls = CancellationToken::new();
        let released = CancellationToken::new();
        let (ready, readiness) = watch::channel(None);
        let (finished, completion) = watch::channel(None);

        let policy = Policy {
            script: Arc::default(),
            calls: TaskTracker::new(),
            stopping: stopping.clone(),
        };
        let resources = Manager::new(policy.clone(), shutdown.clone());

        let path = path.as_ref();
        let script = Script::start(path, resources.clone())
            .map_err(|error| Error::Config(format!("{}: {error}", path.display())))?;
        let _ = policy.script.set(script);

        let deadline = tokio::spawn({
            let shutdown = shutdown.clone();
            let force = force.clone();
            async move {
                shutdown.cancelled().await;
                tokio::time::sleep(shutdown_timeout).await;
                force.cancel();
            }
        });

        // Detached, so that dropping the owner still aborts every resource.
        tokio::spawn(
            drain(
                resources.clone(),
                stopping.clone(),
                calls.clone(),
                force.clone(),
                released.clone(),
            )
            .in_current_span(),
        );

        // The guard also stops startup if its caller drops the start future.
        let runner = Runner {
            shutdown: shutdown.clone(),
            stopping: stopping.clone(),
            force: force.clone(),
            finished: completion,
            released,
            script: policy.script.clone(),
            _deadline: AbortOnDropHandle::new(deadline),
        };

        let tokens = Tokens {
            shutdown,
            stopping,
            force,
            calls,
        };
        let serving = policy.clone();
        tokio::spawn(
            async move {
                let result = serve(&serving, ready, &tokens).await;
                if result.is_err() {
                    tokens.stopping.cancel();
                    tokens.force.cancel();
                }
                #[expect(
                    clippy::expect_used,
                    reason = "launch set the script before spawning this task"
                )]
                let script = serving.script.get().expect("the script is set");
                script.stop();
                // The environment drops all JS state before completion is reported.
                let stopped = script.finished().await.map_err(Error::from);
                let final_result = result.and_then(|shutdown| stopped.map(|()| shutdown));
                if final_result.is_err() {
                    tokens.stopping.cancel();
                    tokens.force.cancel();
                }
                let _ = finished.send(Some(final_result));
            }
            .in_current_span(),
        );

        Ok(Self {
            policy,
            runner,
            resources,
            readiness,
        })
    }

    /// Wait for the policy entry function to signal readiness via `daemon.ready()` or
    /// `daemon.serve()`. On startup failure, wait for shutdown before returning the error.
    pub async fn wait_ready(&self) -> Result<(), Error> {
        let mut readiness = self.readiness.clone();
        let result = readiness
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|result| result.clone());

        match result {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => {
                if let Err(shutdown) = self.wait().await {
                    tracing::warn!(error = %shutdown, "shutdown after a startup failure");
                }
                Err(error)
            }
            None => match self.wait().await? {
                Shutdown::Drained => Err(Error::Closed),
                Shutdown::TimedOut => Err(Error::TimedOut),
            },
        }
    }

    /// Actual bound socket addresses of open inbounds and DNS listeners, including
    /// OS-assigned ports.
    pub fn listen_addresses(&self) -> HashMap<InboundId, std::net::SocketAddr> {
        self.resources
            .inbound_addresses()
            .into_iter()
            .filter_map(|(id, address)| match address {
                InboundAddress::Socket(address) => Some((id, address)),
                InboundAddress::Tun(_) => None,
            })
            .collect()
    }

    /// Bound socket addresses and TUN interface names, indexed by inbound.
    pub fn inbound_addresses(&self) -> HashMap<InboundId, InboundAddress> {
        self.resources.inbound_addresses()
    }

    /// Configurations of the resources that have not been released, by creation order.
    pub fn resources(&self) -> Vec<(ResourceId, ResourceConfig)> {
        self.resources.resources()
    }

    pub async fn sessions(&self) -> anyhow::Result<Vec<SessionHandle>> {
        Ok(self.resources.sessions.list())
    }

    pub fn outbound_control(
        &self,
        id: OutboundId,
        protocol: TransportProtocol,
    ) -> Option<kotoconn_protocol::Scope> {
        self.resources.outbound_control(id, protocol)
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Request shutdown without waiting for it. Policy unwinds first while admission
    /// stays open; admission then stops and accepted work drains.
    pub fn stop(&self) {
        self.runner.shutdown.cancel();
    }

    /// Idempotent; cancellation of this future does not cancel the shutdown request.
    pub async fn shutdown(&self) -> Result<Shutdown, Error> {
        self.stop();
        self.wait().await
    }

    /// Also reports policy and inbound failures before a shutdown request.
    pub async fn wait(&self) -> Result<Shutdown, Error> {
        // Resources drain while the policy finishes its outstanding handler calls.
        // An inbound failure has already started the shutdown, so only a failed
        // policy aborts the resources.
        let policy = async {
            let result = self.runner.wait().await;
            if result.is_err() {
                self.runner.stopping.cancel();
                self.runner.force.cancel();
            }
            result
        };
        let (policy, ()) = tokio::join!(policy, self.runner.released.cancelled());

        let network = match self.resources.failure() {
            Some(error) => Err(Error::Network(error)),
            None if self.runner.force.is_cancelled() => Ok(Shutdown::TimedOut),
            None => Ok(Shutdown::Drained),
        };

        let (policy, network) = (policy?, network?);
        Ok(
            if policy == Shutdown::TimedOut || network == Shutdown::TimedOut {
                Shutdown::TimedOut
            } else {
                Shutdown::Drained
            },
        )
    }
}

impl Runner {
    async fn wait(&self) -> Result<Shutdown, Error> {
        let mut finished = self.finished.clone();
        let result = finished
            .wait_for(|result| result.is_some())
            .await
            .map_err(|_| Error::Runtime("policy task exited without a result".into()))?;
        #[expect(
            clippy::expect_used,
            reason = "wait_for returned a value accepted by is_some"
        )]
        result.as_ref().expect("completion was checked").clone()
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.stopping.cancel();
        self.force.cancel();
        if let Some(script) = self.script.get() {
            script.stop();
        }
    }
}

/// Drains resources in dependency order once admission stops: entry points first,
/// then, once they are released and no policy call remains, the resources that
/// served them. The shutdown deadline aborts the rest.
async fn drain(
    resources: Arc<Manager>,
    stopping: CancellationToken,
    calls: CancellationToken,
    force: CancellationToken,
    released: CancellationToken,
) {
    let ordered = async {
        stopping.cancelled().await;
        tracing::debug!("draining resources");
        tokio::join!(
            resources.drain_and_release_tier(Tier::EntryPoint),
            calls.cancelled(),
        );
        resources.drain_and_release_tier(Tier::Service).await;
    };

    tokio::select! {
        biased;
        _ = force.cancelled() => {
            resources.abort();
            tokio::join!(
                resources.released_tier(Tier::EntryPoint),
                resources.released_tier(Tier::Service),
            );
        }
        _ = ordered => {}
    }
    released.cancel();
}

struct Tokens {
    shutdown: CancellationToken,
    stopping: CancellationToken,
    force: CancellationToken,
    /// Cancelled once no policy call can start or remains.
    calls: CancellationToken,
}

async fn serve(
    policy: &Policy,
    ready: watch::Sender<Option<Result<(), Error>>>,
    tokens: &Tokens,
) -> Result<Shutdown, Error> {
    let Tokens {
        shutdown,
        stopping,
        force,
        calls: drained,
    } = tokens;
    // Resources that serve policy calls drain once no call can start or remains.
    let _drained = drained.clone().drop_guard();
    #[expect(
        clippy::expect_used,
        reason = "launch set the script before spawning serve"
    )]
    let script = policy.script.get().expect("the script is set");

    // Policy startup settles when `daemon.ready()` / `daemon.serve()` runs, or when
    // the entry function fails or exits before signaling readiness.
    let startup = async {
        let result = script.ready().await.map_err(Error::from);
        if let Err(error) = &result {
            tracing::debug!(%error, "policy startup failed");
            shutdown.cancel();
        }
        let _ = ready.send(Some(result));
    };

    // Policy unwinds while calls are still served, so `await using` cleanups can
    // rely on policy handlers and decide what to drain before the daemon drains the rest.
    let stopped = async {
        let exited = tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::debug!("shutting down policy");
                script.shutdown().await.map_err(Error::from)
            }
            done = script.done() => {
                // Policy returned or failed on its own; start the shutdown deadline
                // so draining remaining native resources stays bounded.
                shutdown.cancel();
                done.map_err(Error::from)
            }
        };
        stopping.cancel();
        policy.calls.close();
        policy.calls.wait().await;
        exited
    };

    // Shutdown can arrive before the entry function calls `daemon.ready()` or `daemon.serve()`.
    let serving = async {
        tokio::pin!(startup, stopped);
        let mut starting = true;
        loop {
            tokio::select! {
                biased;
                () = &mut startup, if starting => starting = false,
                exited = &mut stopped => {
                    if starting {
                        // Drain a startup result that settled concurrently with exit before
                        // falling back to the exit error, so wait_ready never loses it.
                        let _ = futures_util::poll!(&mut startup);
                        ready.send_if_modified(|slot| {
                            if slot.is_some() {
                                return false;
                            }
                            *slot = Some(match &exited {
                                Err(error) => Err(error.clone()),
                                Ok(()) => Err(Error::Closed),
                            });
                            true
                        });
                    }
                    return exited;
                }
            }
        }
    };

    let result = tokio::select! {
        biased;
        _ = force.cancelled() => {
            // Calls after the deadline would wait for an environment that is stopping.
            stopping.cancel();
            Ok(Shutdown::TimedOut)
        }
        result = serving => result.map(|()| Shutdown::Drained),
        result = script.finished() => Err(match result {
            Ok(()) => Error::Closed,
            Err(error) => error.into(),
        }),
    };
    let readiness_error = match &result {
        Err(error) => Some(error.clone()),
        Ok(Shutdown::TimedOut) => Some(Error::TimedOut),
        Ok(Shutdown::Drained) => None,
    };
    if let Some(error) = readiness_error {
        ready.send_if_modified(|slot| {
            if slot.is_some() {
                return false;
            }
            *slot = Some(Err(error));
            true
        });
    }
    result
}
