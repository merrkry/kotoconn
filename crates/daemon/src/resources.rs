//! The native resource manager: creation, references between resources and lifetimes.

use crate::{
    Policy,
    network::{self, PolicyResolver, SessionHandler, sessions::Sessions},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{FutureExt, future::BoxFuture};
use kotoconn_config::*;
use kotoconn_inbounds::InboundAddress;
use kotoconn_outbounds::{Outbound, System};
use kotoconn_protocol::{Connector, HANDSHAKE_TIMEOUT, Scope, ServerContext};
use parking_lot::{Mutex, MutexGuard};
use std::{
    any::Any,
    collections::HashMap,
    panic::AssertUnwindSafe,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Notify, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

/// Resources that daemon shutdown drains first. The others serve them, and drain
/// once these have been released and policy calls have finished.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tier {
    EntryPoint,
    Service,
}

pub(crate) struct Manager {
    policy: Policy,
    /// Parent of every resource scope; closing it aborts all resources.
    root: Scope,
    pub sessions: Sessions,
    next: AtomicU64,
    registry: Mutex<Registry>,
    /// Woken when a resource is released or loses its last dependent.
    released_notify: Notify,
    /// The first inbound failure, which also starts daemon shutdown.
    failure: Arc<OnceLock<String>>,
    shutdown: CancellationToken,
    this: Weak<Manager>,
}

struct Registry {
    /// Cleared once daemon shutdown starts draining; later creations fail.
    accepting: bool,
    entries: HashMap<ResourceId, Entry>,
}

struct Entry {
    tier: Tier,
    /// `None` once released, while the native state is destroyed; waiters still
    /// find the entry until that finishes.
    live: Option<Live>,
    lifetime: Arc<Lifetime>,
    /// Resources this one was created on, such as an outbound's carrier.
    uses: Vec<ResourceId>,
    /// Unreleased resources created on this one; it cannot end while any remain.
    users: usize,
}

struct Live {
    config: ResourceConfig,
    native: Native,
}

enum Native {
    Inbound(InboundAddress),
    Outbound(Arc<Outbound>),
    DnsService(Arc<DnsService>),
}

pub(crate) struct DnsService {
    service: kotoconn_dns::Service,
    /// Tracks queries in flight, which a drain lets finish.
    queries: Scope,
}

/// Abort or drain state shared by a resource's supervisor and its controls.
struct Lifetime {
    scope: Scope,
    /// Cancelled when close or drain starts; the resource then admits no new work.
    admission: CancellationToken,
    abort: CancellationToken,
    /// Fixed by the drain that starts termination.
    deadline: watch::Sender<Option<Instant>>,
    released: CancellationToken,
}

/// A resource that is ready to start once registered.
struct Built {
    native: Native,
    lifetime: Arc<Lifetime>,
    uses: Vec<ResourceId>,
    /// Completes when the resource has no accepted work left to drain.
    idle: BoxFuture<'static, ()>,
    /// Releases resources that outlive accepted work, such as idle connection pools.
    on_drain: Option<Box<dyn FnOnce() + Send>>,
    /// Work that runs in the resource scope, such as an inbound's accept loop.
    run: Option<BoxFuture<'static, Result<()>>>,
}

/// References held while a resource is created on them, so they cannot end meanwhile.
struct Reservation<'a> {
    manager: &'a Manager,
    ids: Vec<ResourceId>,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if !self.ids.is_empty() {
            let mut registry = self.manager.registry();
            for id in self.ids.drain(..) {
                self.manager.release_user(&mut registry, id);
            }
        }
    }
}

impl Lifetime {
    fn new(scope: Scope) -> Arc<Self> {
        Arc::new(Self {
            scope,
            admission: CancellationToken::new(),
            abort: CancellationToken::new(),
            deadline: watch::Sender::new(None),
            released: CancellationToken::new(),
        })
    }

    fn is_open(&self) -> bool {
        !self.admission.is_cancelled()
    }
}

impl Manager {
    pub fn new(policy: Policy, shutdown: CancellationToken) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            policy,
            root: Scope::new(),
            sessions: Sessions::new(),
            next: AtomicU64::new(0),
            registry: Mutex::new(Registry {
                accepting: true,
                entries: HashMap::new(),
            }),
            released_notify: Notify::new(),
            failure: Arc::new(OnceLock::new()),
            shutdown,
            this: this.clone(),
        })
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock()
    }

    pub fn failure(&self) -> Option<String> {
        self.failure.get().cloned()
    }

    /// Abort every resource, including ones still being created.
    pub fn abort(&self) {
        let mut registry = self.registry();
        registry.accepting = false;
        self.root.close();
    }

    /// An open outbound for new work.
    pub fn outbound(&self, id: OutboundId) -> Result<Arc<Outbound>> {
        self.open_outbound(id).map(|(outbound, _)| outbound)
    }

    fn open_outbound(&self, id: OutboundId) -> Result<(Arc<Outbound>, Arc<Lifetime>)> {
        let registry = self.registry();
        let entry = registry.entries.get(&id.into());
        match entry.and_then(|entry| Some((&entry.live.as_ref()?.native, &entry.lifetime))) {
            Some((Native::Outbound(outbound), lifetime)) if lifetime.is_open() => {
                Ok((outbound.clone(), lifetime.clone()))
            }
            Some((Native::Outbound(_), _)) | None => bail!("outbound is closed"),
            Some(_) => bail!("resource is not an outbound"),
        }
    }

    pub fn outbound_control(&self, id: OutboundId, protocol: TransportProtocol) -> Option<Scope> {
        match self.registry().native(id.into())? {
            (Native::Outbound(outbound), _) => Some(outbound.control(protocol)),
            _ => None,
        }
    }

    /// Configurations of resources that have not been released.
    pub fn resources(&self) -> Vec<(ResourceId, ResourceConfig)> {
        let mut resources: Vec<_> = self
            .registry()
            .entries
            .iter()
            .filter_map(|(id, entry)| Some((*id, entry.live.as_ref()?.config.clone())))
            .collect();
        resources.sort_by_key(|(id, _)| id.0);
        resources
    }

    pub fn inbound_addresses(&self) -> HashMap<InboundId, InboundAddress> {
        self.registry()
            .entries
            .iter()
            .filter_map(|(id, entry)| match &entry.live.as_ref()?.native {
                Native::Inbound(address) => Some((InboundId(id.0), address.clone())),
                _ => None,
            })
            .collect()
    }

    async fn create(self: &Arc<Self>, config: ResourceConfig) -> Result<ResourceId> {
        ensure!(self.registry().accepting, "the daemon is shutting down");

        let id = self
            .next
            .fetch_add(1, Ordering::Relaxed)
            .checked_add(1)
            .and_then(std::num::NonZeroU64::new)
            .map(ResourceId)
            .context("resource IDs exhausted")?;

        let mut reservation = Reservation {
            manager: self,
            ids: Vec::new(),
        };
        let built = match &config {
            ResourceConfig::Inbound(config) => self.inbound(InboundId(id.0), config).await?,
            ResourceConfig::Outbound(config) => self.build_outbound(config, &mut reservation)?,
            ResourceConfig::DnsService(config) => self.dns_service(config, &mut reservation)?,
            ResourceConfig::DnsListener(config) => {
                self.dns_listener(InboundId(id.0), config).await?
            }
        };
        debug_assert_eq!(built.uses, reservation.ids);

        let lifetime = built.lifetime.clone();
        let mut registry = self.registry();
        if !registry.accepting {
            lifetime.scope.close();
            bail!("the daemon is shutting down");
        }
        // Spawn resource work while holding `registry` so concurrent shutdown/abort
        // cannot let `supervise` observe an empty scope and close it before `run` starts.
        if let Some(run) = built.run {
            self.run(id, &lifetime.scope, run)?;
        }
        // The reservation becomes the entry's use of the resources it was created on.
        reservation.ids.clear();
        let label = config.label().map(str::to_owned);
        registry.entries.insert(
            id,
            Entry {
                tier: built.native.tier(),
                live: Some(Live {
                    config,
                    native: built.native,
                }),
                lifetime: lifetime.clone(),
                uses: built.uses,
                users: 0,
            },
        );
        drop(registry);

        // The supervisor releases every registered entry, including one whose
        // scope closed before its work could start.
        tokio::spawn(
            self.clone()
                .supervise(id, lifetime.clone(), built.idle, built.on_drain)
                .in_current_span(),
        );
        tracing::debug!(
            resource_id = id.0.get(),
            label = label.as_deref(),
            "resource created"
        );
        Ok(id)
    }

    /// Reserves an open resource of the expected kind to create another on it.
    fn reserve<T>(
        &self,
        reservation: &mut Reservation<'_>,
        id: ResourceId,
        select: impl FnOnce(&Native) -> Option<T>,
    ) -> Result<T> {
        let mut registry = self.registry();
        let entry = registry
            .entries
            .get_mut(&id)
            .filter(|entry| entry.lifetime.is_open())
            .context("referenced resource is closed")?;
        let live = entry
            .live
            .as_ref()
            .context("referenced resource is closed")?;
        let selected = select(&live.native).context("referenced resource has the wrong kind")?;

        entry.users += 1;
        reservation.ids.push(id);
        Ok(selected)
    }

    fn release_user(&self, registry: &mut Registry, id: ResourceId) {
        if let Some(entry) = registry.entries.get_mut(&id) {
            debug_assert!(entry.users > 0, "each use is released once");
            entry.users = entry.users.saturating_sub(1);
            if entry.users == 0 {
                self.released_notify.notify_waiters();
            }
        }
    }

    async fn inbound(&self, id: InboundId, config: &InboundConfig) -> Result<Built> {
        ensure!(
            !config.udp_idle_timeout.is_zero(),
            "UDP idle timeout must be positive"
        );
        Instant::now()
            .checked_add(config.udp_idle_timeout)
            .context("UDP idle timeout is out of range")?;
        if let Some(sniff) = &config.sniff {
            ensure!(!sniff.timeout.is_zero(), "sniff timeout must be positive");
            Instant::now()
                .checked_add(sniff.timeout)
                .context("sniff timeout is out of range")?;
        }

        let lifetime = Lifetime::new(self.root.child());
        let handler = Arc::new(SessionHandler {
            inbound: id,
            policy: self.policy.clone(),
            manager: self.this.clone(),
            routing: config.route.clone(),
            sessions: self.sessions.clone(),
            idle: config.udp_idle_timeout,
            sniff: config.sniff.clone(),
            stopping: lifetime.admission.clone(),
        });

        let bound = kotoconn_inbounds::bind(
            config.implementation.clone(),
            ServerContext {
                handler,
                scope: lifetime.scope.clone(),
                stopping: lifetime.admission.clone(),
                udp_idle_timeout: config.udp_idle_timeout,
                handshake_timeout: HANDSHAKE_TIMEOUT,
            },
        )
        .await?;
        tracing::info!(
            inbound_id = id.0.get(),
            label = config.label.as_deref(),
            address = ?bound.address,
            "inbound bound"
        );

        let scope = lifetime.scope.clone();
        Ok(Built {
            native: Native::Inbound(bound.address),
            lifetime,
            uses: Vec::new(),
            idle: Box::pin(async move { scope.wait().await }),
            on_drain: None,
            run: Some(bound.run),
        })
    }

    async fn dns_listener(&self, id: InboundId, config: &DnsListenerConfig) -> Result<Built> {
        let lifetime = Lifetime::new(self.root.child());
        let handler = Arc::new(network::dns::Handler {
            policy: self.policy.clone(),
            handler: config.answer.clone(),
        });

        let bound = kotoconn_dns::bind(
            id,
            config,
            handler,
            lifetime.admission.clone(),
            lifetime.scope.clone(),
        )
        .await?;
        tracing::info!(
            inbound_id = id.0.get(),
            label = config.label.as_deref(),
            address = %bound.address,
            "DNS listener bound"
        );

        let scope = lifetime.scope.clone();
        Ok(Built {
            native: Native::Inbound(InboundAddress::Socket(bound.address)),
            lifetime,
            uses: Vec::new(),
            idle: Box::pin(async move { scope.wait().await }),
            on_drain: None,
            run: Some(bound.run),
        })
    }

    fn build_outbound(
        &self,
        config: &OutboundConfig,
        reservation: &mut Reservation<'_>,
    ) -> Result<Built> {
        // Each host network outbound has its own carrier for its socket options.
        let (carrier, scope): (Arc<dyn Connector>, _) = match &config.via {
            OutboundVia::Outbound(carrier) => {
                let outbound =
                    self.reserve(reservation, (*carrier).into(), |native| match native {
                        Native::Outbound(outbound) => Some(outbound.clone()),
                        _ => None,
                    })?;
                (outbound, None)
            }
            OutboundVia::Host(options) => {
                let scope = self.root.child();
                (
                    Arc::new(System::new(scope.clone(), options.clone())?),
                    Some(scope),
                )
            }
        };

        let needs_resolver = matches!(config.protocol.server(), Some(Endpoint::Domain { .. }))
            && !carrier.capabilities().domain_targets;
        let resolver: Arc<dyn kotoconn_protocol::Resolver> = match &config.resolve_server {
            Some(handler) => Arc::new(PolicyResolver {
                policy: self.policy.clone(),
                handler: handler.clone(),
            }),
            None if needs_resolver => {
                if let Some(scope) = scope {
                    scope.close();
                }
                bail!("resolveServer is required when the outbound server is a domain");
            }
            None => Arc::new(network::NoResolver),
        };
        let outbound = Outbound::new(config.protocol.clone(), carrier, resolver);
        let outbound = match outbound {
            Ok(outbound) => Arc::new(outbound),
            Err(error) => {
                if let Some(scope) = scope {
                    scope.close();
                }
                return Err(error);
            }
        };

        // A host network outbound also owns its carrier's sockets.
        let lifetime = Lifetime::new(scope.unwrap_or_else(|| outbound.scope().clone()));
        let (idle, drain) = (outbound.clone(), outbound.clone());
        Ok(Built {
            native: Native::Outbound(outbound),
            lifetime,
            uses: reservation.ids.clone(),
            idle: Box::pin(async move { idle.connections_closed().await }),
            on_drain: Some(Box::new(move || drain.drain())),
            run: None,
        })
    }

    fn dns_service(
        &self,
        config: &DnsServiceConfig,
        reservation: &mut Reservation<'_>,
    ) -> Result<Built> {
        let outbound =
            self.reserve(reservation, config.outbound.into(), |native| match native {
                Native::Outbound(outbound) => Some(outbound.clone()),
                _ => None,
            })?;

        let lifetime = Lifetime::new(self.root.child());
        let service = kotoconn_dns::Service::new(config.clone(), outbound, lifetime.scope.clone());
        let service = match service {
            Ok(service) => Arc::new(DnsService {
                service,
                queries: lifetime.scope.child(),
            }),
            Err(error) => {
                lifetime.scope.close();
                return Err(error);
            }
        };

        let queries = service.queries.clone();
        Ok(Built {
            native: Native::DnsService(service),
            lifetime,
            uses: reservation.ids.clone(),
            idle: Box::pin(async move { queries.wait().await }),
            on_drain: None,
            run: None,
        })
    }

    async fn dns_query(&self, id: DnsServiceId, request: DnsRequest) -> Result<DnsResponse> {
        let service = match self.registry().native(id.into()) {
            Some((Native::DnsService(service), true)) => service.clone(),
            Some((Native::DnsService(_), false)) | None => bail!("DNS service is closed"),
            Some(_) => bail!("resource is not a DNS service"),
        };

        let _query = service.queries.track()?;
        service.queries.run(service.service.query(request)).await
    }

    /// Connects through an open outbound. Closing or draining the outbound ends the probe.
    async fn probe(&self, id: OutboundId, probe: Probe) -> Result<ProbeResult> {
        let (outbound, lifetime) = self.open_outbound(id)?;

        ensure!(probe.length > 0, "a probe reads at least one response byte");
        ensure!(!probe.timeout.is_zero(), "probe timeout must be positive");
        let started = Instant::now();
        let deadline = started
            .checked_add(probe.timeout)
            .context("probe timeout is out of range")?;
        let exchange = async {
            let mut stream = outbound.tcp_scoped(probe.target, Scope::new()).await?;
            kotoconn_protocol::ready(&mut stream).await?;
            if !probe.request.is_empty() {
                stream.write_all(&probe.request).await?;
                stream.flush().await?;
            }

            let mut response = vec![0; probe.length];
            let mut length = stream.read(&mut response).await?;
            ensure!(length > 0, "connection closed before a response");
            let latency = started.elapsed();

            while length < response.len() {
                match stream.read(&mut response[length..]).await? {
                    0 => break,
                    read => length += read,
                }
            }
            response.truncate(length);
            Ok(ProbeResult { latency, response })
        };

        tokio::select! {
            biased;
            _ = lifetime.admission.cancelled() => bail!("outbound is closed"),
            result = tokio::time::timeout_at(deadline, exchange) => {
                result.context("probe timed out")?
            }
        }
    }

    /// Runs `work` in the resource scope. A failure starts daemon shutdown.
    fn run(
        &self,
        id: ResourceId,
        scope: &Scope,
        work: BoxFuture<'static, Result<()>>,
    ) -> Result<()> {
        let failure = self.failure.clone();
        let shutdown = self.shutdown.clone();
        let span = tracing::info_span!("inbound", inbound_id = id.0.get());

        span.in_scope(|| {
            scope.spawn(async move {
                // A panic ends the inbound like an error instead of silently stopping it.
                let result = match AssertUnwindSafe(work).catch_unwind().await {
                    Ok(result) => result,
                    Err(panic) => Err(anyhow::anyhow!(
                        "inbound panicked: {}",
                        panic_message(&*panic)
                    )),
                };

                if let Err(error) = &result {
                    tracing::error!(error = %format_args!("{error:#}"), "inbound failed; shutting down");
                    let _ = failure.set(format!("{error:#}"));
                    // A full shutdown unwinds the policy entry function, which may need to
                    // undo host configuration that depended on this inbound.
                    shutdown.cancel();
                }
                // Fatal errors are already recorded and logged above; avoid a second
                // warning from `Scope::spawn`.
                Ok(())
            })
        })
    }

    async fn supervise(
        self: Arc<Self>,
        id: ResourceId,
        lifetime: Arc<Lifetime>,
        idle: BoxFuture<'static, ()>,
        on_drain: Option<Box<dyn FnOnce() + Send>>,
    ) {
        // Closing the root scope aborts every resource without a drain.
        tokio::select! {
            _ = lifetime.admission.cancelled() => {}
            _ = lifetime.scope.cancelled() => {}
        }
        if let Some(on_drain) = on_drain {
            on_drain();
        }

        let mut deadline = lifetime.deadline.subscribe();
        let expired = async {
            let deadline = *deadline
                .wait_for(Option::is_some)
                .await
                .unwrap_or_else(|_| {
                    // SAFETY: `lifetime` is held by this supervisor task across `wait_for`,
                    // so its `deadline` sender cannot be dropped.
                    unreachable!("the lifetime owns the deadline")
                });
            #[expect(
                clippy::expect_used,
                reason = "wait_for returned a value accepted by Option::is_some"
            )]
            tokio::time::sleep_until(deadline.expect("deadline is set")).await;
        };
        tokio::select! {
            _ = lifetime.abort.cancelled() => {}
            _ = lifetime.scope.cancelled() => {}
            _ = expired => tracing::debug!(resource_id = id.0.get(), "drain deadline expired"),
            _ = idle => {}
        }

        lifetime.scope.close();
        lifetime.scope.wait().await;

        // Native state, including handler references, is destroyed before waiters resume.
        let live = self
            .registry()
            .entries
            .get_mut(&id)
            .and_then(|entry| entry.live.take());
        debug_assert!(live.is_some(), "only the supervisor releases its entry");
        drop(live);

        {
            let mut registry = self.registry();
            if let Some(entry) = registry.entries.remove(&id) {
                for used in entry.uses {
                    self.release_user(&mut registry, used);
                }
            }
        }
        self.released_notify.notify_waiters();
        lifetime.released.cancel();
        tracing::debug!(resource_id = id.0.get(), "resource released");
    }

    /// Starts termination. Policy cannot end a resource while unreleased dependents use it.
    fn terminate(&self, id: ResourceId, ending: Ending) -> Result<()> {
        let mut registry = self.registry();
        let Some(entry) = registry.entries.get(&id) else {
            return Ok(());
        };
        if entry.users > 0 {
            let open = registry
                .entries
                .values()
                .filter(|other| other.lifetime.is_open() && other.uses.contains(&id))
                .count();
            if open > 0 {
                bail!("resource is used by {open} open resources; close them first");
            }
            bail!(
                "resource is used by {} draining resources; wait for them to release first",
                entry.users
            );
        }
        Self::end(&mut registry, id, ending);
        Ok(())
    }

    /// A later abort can cut a drain short; a later drain changes nothing.
    fn end(registry: &mut Registry, id: ResourceId, ending: Ending) {
        let Some(entry) = registry.entries.get(&id) else {
            return;
        };
        let lifetime = entry.lifetime.clone();

        if lifetime.is_open() {
            if let Ending::Drain(Some(deadline)) = ending {
                lifetime.deadline.send_replace(Some(deadline));
            }
            lifetime.admission.cancel();
        }
        if let Ending::Abort = ending {
            lifetime.abort.cancel();
        }
    }

    /// Stops creation and drains every resource of `tier` in reverse dependency order,
    /// completing once every resource of `tier` has been released.
    pub async fn drain_and_release_tier(&self, tier: Tier) {
        loop {
            let notified = self.released_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let remaining = {
                let mut registry = self.registry();
                registry.accepting = false;
                let mut remaining = 0usize;
                let mut ready = Vec::new();
                for (&id, entry) in &registry.entries {
                    if entry.tier != tier {
                        continue;
                    }
                    remaining += 1;
                    if entry.users == 0 && entry.lifetime.is_open() {
                        ready.push(id);
                    }
                }
                for id in ready {
                    Self::end(&mut registry, id, Ending::Drain(None));
                }
                remaining
            };

            if remaining == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Completes once every resource of `tier` has been released.
    pub async fn released_tier(&self, tier: Tier) {
        let released: Vec<_> = self
            .registry()
            .entries
            .values()
            .filter(|entry| entry.tier == tier)
            .map(|entry| entry.lifetime.released.clone())
            .collect();

        for released in released {
            released.cancelled().await;
        }
    }

    fn released(&self, id: ResourceId) -> BoxFuture<'static, ()> {
        let released = self
            .registry()
            .entries
            .get(&id)
            .map(|entry| entry.lifetime.released.clone());

        Box::pin(async move {
            if let Some(released) = released {
                released.cancelled().await;
            }
        })
    }
}

enum Ending {
    Abort,
    /// Without a deadline, only an abort ends the drain early.
    Drain(Option<Instant>),
}

impl Native {
    fn tier(&self) -> Tier {
        match self {
            Native::Inbound(_) => Tier::EntryPoint,
            Native::Outbound(_) | Native::DnsService(_) => Tier::Service,
        }
    }
}

impl Registry {
    /// The native state of a resource that has not been released, and whether it is open.
    fn native(&self, id: ResourceId) -> Option<(&Native, bool)> {
        let entry = self.entries.get(&id)?;
        Some((&entry.live.as_ref()?.native, entry.lifetime.is_open()))
    }
}

impl kotoconn_script::Resources for Manager {
    fn create(
        &self,
        config: ResourceConfig,
    ) -> kotoconn_script::NativeFuture<std::result::Result<ResourceId, String>> {
        #[expect(
            clippy::expect_used,
            reason = "policy runtime holds this manager through an Arc"
        )]
        let this = self.this.upgrade().expect("manager is shared");
        Box::pin(
            async move {
                this.create(config)
                    .await
                    .map_err(|error| format!("{error:#}"))
            }
            .in_current_span(),
        )
    }

    fn close(&self, id: ResourceId) -> std::result::Result<(), String> {
        self.terminate(id, Ending::Abort)
            .map_err(|error| format!("{error:#}"))
    }

    fn drain(&self, id: ResourceId, timeout: Option<Duration>) -> std::result::Result<(), String> {
        let deadline = timeout
            .map(|timeout| {
                Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| "drain timeout is out of range".to_owned())
            })
            .transpose()?;
        self.terminate(id, Ending::Drain(deadline))
            .map_err(|error| format!("{error:#}"))
    }

    fn released(&self, id: ResourceId) -> kotoconn_script::NativeFuture<()> {
        Manager::released(self, id)
    }

    fn label(&self, id: ResourceId) -> Option<String> {
        self.registry()
            .entries
            .get(&id)
            .and_then(|entry| entry.live.as_ref()?.config.label())
            .map(str::to_owned)
    }

    fn probe(
        &self,
        outbound: OutboundId,
        probe: Probe,
    ) -> kotoconn_script::NativeFuture<std::result::Result<ProbeResult, String>> {
        #[expect(
            clippy::expect_used,
            reason = "policy runtime holds this manager through an Arc"
        )]
        let this = self.this.upgrade().expect("manager is shared");
        Box::pin(async move {
            this.probe(outbound, probe)
                .await
                .map_err(|error| format!("{error:#}"))
        })
    }

    fn dns_query(
        &self,
        service: DnsServiceId,
        request: DnsRequest,
    ) -> kotoconn_script::NativeFuture<std::result::Result<DnsResponse, String>> {
        #[expect(
            clippy::expect_used,
            reason = "policy runtime holds this manager through an Arc"
        )]
        let this = self.this.upgrade().expect("manager is shared");
        Box::pin(async move {
            this.dns_query(service, request)
                .await
                .map_err(|error| format!("{error:#}"))
        })
    }
}

fn panic_message(panic: &(dyn Any + Send)) -> &str {
    if let Some(message) = panic.downcast_ref::<&str>() {
        message
    } else if let Some(message) = panic.downcast_ref::<String>() {
        message
    } else {
        "unknown payload"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> Arc<Manager> {
        let policy = Policy {
            script: Arc::default(),
            calls: tokio_util::task::TaskTracker::new(),
            stopping: CancellationToken::new(),
        };
        Manager::new(policy, CancellationToken::new())
    }

    /// Blocks its destructor until the test lets it finish.
    struct Dropping {
        entered: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for Dropping {
        fn drop(&mut self) {
            self.entered.take().unwrap().send(()).unwrap();
            self.release.recv().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_includes_the_destruction_of_native_state() {
        let manager = manager();
        let (entered, dropping) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let registration = Arc::new(Mutex::new(Dropping {
            entered: Some(entered),
            release: released,
        }));
        let id = manager
            .create(ResourceConfig::Outbound(OutboundConfig {
                label: None,
                via: OutboundVia::Host(Default::default()),
                protocol: OutboundProtocol::Direct(DirectOutboundConfig {}),
                resolve_server: Some(ResolvePolicy::new(std::num::NonZeroU64::MIN, registration)),
            }))
            .await
            .unwrap();

        manager.terminate(id, Ending::Abort).unwrap();
        dropping.await.unwrap();
        let returned_before_destruction = tokio::select! {
            biased;
            _ = manager.released(id) => true,
            _ = std::future::ready(()) => false,
        };
        release.send(()).unwrap();
        assert!(
            !returned_before_destruction,
            "wait completed while the resource still owned its handler registration"
        );
    }

    #[tokio::test]
    async fn creation_after_an_abort_registers_nothing() {
        let manager = manager();
        manager.abort();

        let config = ResourceConfig::Inbound(InboundConfig {
            label: None,
            implementation: InboundImpl::Socks5(Socks5InboundConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
            }),
            route: RoutePolicy::new(std::num::NonZeroU64::MIN, Arc::new(())),
            udp_idle_timeout: Duration::from_secs(1),
            sniff: None,
        });
        assert!(manager.create(config).await.is_err());
        assert!(manager.resources().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_rejected_while_dependent_drains_and_service_tier_drains_in_dependency_order() {
        let manager = manager();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = kotoconn_protocol::target(listener.local_addr().unwrap());

        let carrier = manager
            .create(ResourceConfig::Outbound(OutboundConfig {
                label: Some("carrier".into()),
                via: OutboundVia::Host(Default::default()),
                protocol: OutboundProtocol::Direct(DirectOutboundConfig {}),
                resolve_server: None,
            }))
            .await
            .unwrap();
        let upper = manager
            .create(ResourceConfig::Outbound(OutboundConfig {
                label: Some("upper".into()),
                via: OutboundVia::Outbound(OutboundId(carrier.0)),
                protocol: OutboundProtocol::Direct(DirectOutboundConfig {}),
                resolve_server: None,
            }))
            .await
            .unwrap();

        let upper_outbound = manager.outbound(OutboundId(upper.0)).unwrap();
        let mut active = upper_outbound
            .tcp_scoped(target, Scope::new())
            .await
            .unwrap();
        let (_accepted, _) = listener.accept().await.unwrap();
        kotoconn_protocol::ready(&mut active).await.unwrap();

        // While `upper` is draining, `carrier` still serves its active stream and cannot close.
        manager.terminate(upper, Ending::Drain(None)).unwrap();
        let err = manager.terminate(carrier, Ending::Abort).unwrap_err();
        assert!(err.to_string().contains("draining resources"), "{err}");

        // `drain_and_release_tier(Tier::Service)` keeps `carrier` open until `upper` releases.
        let draining = manager.drain_and_release_tier(Tier::Service);
        tokio::pin!(draining);
        assert!(futures_util::poll!(draining.as_mut()).is_pending());
        assert!(manager.outbound(OutboundId(carrier.0)).is_ok());

        drop(active);
        draining.await;
        assert!(manager.resources().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn probe_rejects_zero_timeout_and_surfaces_connect_error() {
        let manager = manager();
        let outbound = manager
            .create(ResourceConfig::Outbound(OutboundConfig {
                label: None,
                via: OutboundVia::Host(Default::default()),
                protocol: OutboundProtocol::Direct(DirectOutboundConfig {}),
                resolve_server: None,
            }))
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let zero = manager
            .probe(
                OutboundId(outbound.0),
                Probe {
                    target: kotoconn_protocol::target(closed_addr),
                    request: Vec::new(),
                    length: 1,
                    timeout: Duration::ZERO,
                },
            )
            .await
            .unwrap_err();
        assert!(
            zero.to_string().contains("probe timeout must be positive"),
            "{zero}"
        );

        let refused = manager
            .probe(
                OutboundId(outbound.0),
                Probe {
                    target: kotoconn_protocol::target(closed_addr),
                    request: b"ping".to_vec(),
                    length: 4,
                    timeout: Duration::from_secs(5),
                },
            )
            .await
            .unwrap_err();
        assert!(
            !refused
                .to_string()
                .contains("connection closed before a response"),
            "connect error was masked as EOF: {refused}"
        );
    }
}
