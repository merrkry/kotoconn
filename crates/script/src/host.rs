//! The per-environment state behind the `kotoconn` object.

use crate::Resources;
use crate::api::{Started, Void, api};
use crate::convert::{IntoJs, Result, Undefined, invalid};
use crate::executor::{Deferred, Executor};
use crate::handler::{Callback, Handler, Hook};
use crate::log::LogLevel;
use crate::{data::*, dns::*, native::*};
use kotoconn_config as config;
use napi::{
    Env,
    bindgen_prelude::{FnArgs, Unknown},
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    future::Future,
    num::NonZeroU64,
    rc::Rc,
    sync::Arc,
    time::Duration,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::Instrument;

pub(crate) type RoutePolicy = Handler<SessionInfo, Decision>;

pub(crate) type ResolvePolicy = Handler<String, Vec<IpAddr>>;

pub(crate) type DnsPolicy = Handler<Request, DnsResult>;

/// Receives the settled result of a call through `Host::invoke`: the value, or a
/// description of what the call threw or rejected with.
pub(crate) type Settled = Box<dyn FnOnce(&Env, std::result::Result<Unknown<'_>, String>)>;

/// Functions of the bootstrap script that native code calls.
pub(crate) struct Bootstrap {
    /// `(function, input, call)`: calls `function(input)` and reports its settled
    /// result to `settle(call, ...)`.
    pub invoke: Callback,
    /// Starts shutdown and runs the shutdown hooks; resolves once they have run.
    pub shutdown: Callback,
    /// Resolves once the unhandled errors seen so far have been reported.
    pub finish: Callback,
}

/// Lives on the environment's JavaScript thread for as long as the environment.
pub(crate) struct Host {
    pub resources: Arc<dyn Resources>,
    runtime: tokio::runtime::Handle,
    pub executor: Executor,
    bootstrap: Bootstrap,
    /// Cancels native work when the environment stops.
    _tasks: DropGuard,
    tasks: CancellationToken,
    /// Functions that native references keep registered.
    handlers: RefCell<HashMap<NonZeroU64, Callback>>,
    next_handler: Cell<u64>,
    /// Calls waiting for `settle`.
    calls: RefCell<HashMap<u64, Settled>>,
    next_call: Cell<u64>,
    creations: Cell<usize>,
    /// Called once no creation is pending.
    settled: RefCell<Vec<Callback>>,
    /// Shutdown hooks in registration order; `None` once they have all run.
    shutdown_hooks: RefCell<Option<Vec<Callback>>>,
    /// Programs started by `exec` that have not exited, by process group.
    programs: RefCell<HashSet<i32>>,
}

impl Drop for Host {
    /// Programs still running when the environment stops die with it.
    fn drop(&mut self) {
        for group in self.programs.take() {
            kill_group(group);
        }
    }
}

/// Keeps a handler registered until the last native reference drops.
struct Registration {
    id: NonZeroU64,
    executor: Executor,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let id = self.id;
        self.executor.spawn(move |env| {
            if let Ok(host) = Host::get(env) {
                let removed = host.handlers.borrow_mut().remove(&id);
                debug_assert!(removed.is_some(), "each handler is released once");
            }
        });
    }
}

impl Host {
    pub fn new(
        resources: Arc<dyn Resources>,
        runtime: tokio::runtime::Handle,
        executor: Executor,
        bootstrap: Bootstrap,
    ) -> Self {
        let tasks = CancellationToken::new();
        Self {
            resources,
            runtime,
            executor,
            bootstrap,
            _tasks: tasks.clone().drop_guard(),
            tasks,
            handlers: RefCell::default(),
            next_handler: Cell::new(0),
            calls: RefCell::default(),
            next_call: Cell::new(0),
            creations: Cell::new(0),
            settled: RefCell::default(),
            shutdown_hooks: RefCell::new(Some(Vec::new())),
            programs: RefCell::default(),
        }
    }

    /// The host of the environment that `env` belongs to.
    pub fn get(env: &Env) -> Result<Rc<Self>> {
        env.get_instance_data::<Rc<Self>>()?
            .map(|host| host.clone())
            .ok_or_else(|| invalid("kotoconn is only available on the policy's main thread"))
    }

    /// Registers a function for native calls until the returned reference and all
    /// its clones drop.
    pub fn register<K>(&self, callback: Callback) -> Result<config::Handler<K>> {
        let id = self
            .next_handler
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or_else(|| invalid("too many handlers"))?;
        self.next_handler.set(id.get());
        self.handlers.borrow_mut().insert(id, callback);

        let registration = Registration {
            id,
            executor: self.executor.clone(),
        };
        Ok(config::Handler::new(id, Arc::new(registration)))
    }

    /// Calls a registered handler. Native callers hold a reference for the whole
    /// call, so a called handler is still registered.
    pub fn call_handler(&self, env: &Env, id: NonZeroU64, input: Unknown<'_>, done: Settled) {
        let handlers = self.handlers.borrow();
        let Some(handler) = handlers.get(&id) else {
            drop(handlers);
            return done(env, Err("handler is no longer registered".into()));
        };
        let function = handler.unknown(env);
        drop(handlers);

        match function {
            Ok(function) => self.invoke(env, function, input, done),
            Err(error) => done(env, Err(error.reason)),
        }
    }

    /// Runs shutdown: pending and later sleeps reject, then shutdown hooks run.
    pub fn shutdown(&self, env: &Env, done: Settled) {
        self.call_bootstrap(env, &self.bootstrap.shutdown, done);
    }

    /// Reports the unhandled errors seen so far.
    pub fn finish(&self, env: &Env, done: Settled) {
        self.call_bootstrap(env, &self.bootstrap.finish, done);
    }

    fn call_bootstrap(&self, env: &Env, function: &Callback, done: Settled) {
        match function
            .unknown(env)
            .and_then(|function| Ok((function, Undefined.into_js(env)?)))
        {
            Ok((function, input)) => self.invoke(env, function, input, done),
            Err(error) => done(env, Err(error.reason)),
        }
    }

    fn invoke(&self, env: &Env, function: Unknown<'_>, input: Unknown<'_>, done: Settled) {
        let call = self.next_call.get() + 1;
        self.next_call.set(call);
        self.calls.borrow_mut().insert(call, done);

        let invoked = self
            .bootstrap
            .invoke
            .function::<FnArgs<(Unknown, Unknown, f64)>, Unknown>(env)
            .and_then(|invoke| invoke.call(FnArgs::from((function, input, call as f64))));
        if let Err(error) = invoked
            && let Some(done) = self.calls.borrow_mut().remove(&call)
        {
            done(env, Err(error.reason));
        }
    }

    /// Delivers the result of a call started by `invoke`.
    pub fn settle(&self, env: &Env, call: u64, result: std::result::Result<Unknown<'_>, String>) {
        let done = self.calls.borrow_mut().remove(&call);
        debug_assert!(done.is_some(), "each call settles once");
        if let Some(done) = done {
            done(env, result);
        }
    }

    /// Runs native work on Tokio and returns a promise for its converted result.
    /// The work is cancelled when the environment stops.
    pub fn spawn<T, J>(
        &self,
        env: &Env,
        work: impl Future<Output = std::result::Result<T, String>> + Send + 'static,
        convert: impl FnOnce(&Env, std::result::Result<T, String>) -> Result<J> + Send + 'static,
    ) -> Result<Started<J>>
    where
        T: Send + 'static,
        J: IntoJs,
    {
        let (deferred, promise) = Deferred::new(env)?;
        let executor = self.executor.clone();
        let tasks = self.tasks.clone();
        self.runtime.spawn(
            async move {
                let output = tokio::select! {
                    biased;
                    _ = tasks.cancelled() => return,
                    output = work => output,
                };
                executor.spawn(move |env| deferred.settle(env, convert(env, output)));
            }
            .in_current_span(),
        );
        Ok(Started::new(promise))
    }

    /// Starts creation immediately, so startup counts it before the promise is awaited.
    fn create<T: IntoJs + 'static>(
        &self,
        env: &Env,
        config: config::ResourceConfig,
        reference: fn(config::ResourceId) -> T,
    ) -> Result<Started<T>> {
        self.creations.set(self.creations.get() + 1);
        self.spawn(env, self.resources.create(config), move |env, created| {
            if let Ok(host) = Host::get(env) {
                host.creation_settled(env);
            }
            created.map(reference).map_err(invalid)
        })
    }

    fn creation_settled(&self, env: &Env) {
        let pending = self.creations.get();
        debug_assert!(pending > 0, "each creation is counted once");
        self.creations.set(pending - 1);
        if pending > 1 {
            return;
        }

        for callback in self.settled.take() {
            let called = callback
                .function::<(), Unknown>(env)
                .and_then(|function| function.call(()));
            if let Err(error) = called {
                tracing::error!(error = %error.reason, "startup callback failed");
            }
        }
    }

    pub fn creations_pending(&self) -> usize {
        self.creations.get()
    }

    /// Calls `callback` once no creation is pending.
    pub fn on_creations_settled(&self, env: &Env, callback: Callback) -> Result<()> {
        if self.creations.get() > 0 {
            self.settled.borrow_mut().push(callback);
            return Ok(());
        }
        callback.function::<(), Unknown>(env)?.call(())?;
        Ok(())
    }

    /// Takes the most recently registered hook that has not run yet. Once none
    /// remain, later registrations fail instead of being silently skipped.
    pub fn next_shutdown_hook<'env>(&self, env: &'env Env) -> Result<Unknown<'env>> {
        let mut hooks = self.shutdown_hooks.borrow_mut();
        let Some(next) = hooks.as_mut().and_then(Vec::pop) else {
            *hooks = None;
            return Undefined.into_js(env);
        };
        drop(hooks);
        next.unknown(env)
    }
}

impl Host {
    /// Tracks a program that leads its own process group until it exits.
    pub fn program_started(&self, group: i32) {
        self.programs.borrow_mut().insert(group);
    }

    /// Once reaped, its process ID can name another group, so stop tracking it.
    pub fn program_exited(&self, group: i32) {
        self.programs.borrow_mut().remove(&group);
    }

    /// Kills the group of a program that has not exited.
    pub fn kill_program(&self, group: i32) {
        if self.programs.borrow().contains(&group) {
            kill_group(group);
        }
    }
}

#[cfg(unix)]
fn kill_group(group: i32) {
    use rustix::process::{Pid, Signal, kill_process_group};
    if let Some(group) = Pid::from_raw(group) {
        // A group that has already ended has nothing left to kill.
        let _ = kill_process_group(group, Signal::KILL);
    }
}

#[cfg(not(unix))]
fn kill_group(_: i32) {}

fn matches_domain_suffix(name: &str, suffix: &str, include_self: bool) -> Result<bool> {
    if name.is_empty() || suffix.is_empty() {
        return Err(invalid("domain and suffix must not be empty"));
    }

    let name = name
        .parse::<hickory_proto::rr::Name>()
        .map_err(|e| invalid(format!("invalid domain: {e}")))?;
    let suffix = suffix
        .parse::<hickory_proto::rr::Name>()
        .map_err(|e| invalid(format!("invalid domain suffix: {e}")))?;

    let matches_suffix = suffix.zone_of(&name);
    let has_extra_label = name.iter().count() > suffix.iter().count();

    Ok(matches_suffix && (include_self || has_extra_label))
}

api! {
    Kotoconn {
        fn ip(host, env, text: String) -> IpAddr {
            text.parse::<config::IpAddr>()
                .map(Into::into)
                .map_err(|e| invalid(format!("invalid IP address: {e}")))
        }

        fn cidr(host, env, text: String) -> Cidr {
            text.parse::<ipnet::IpNet>()
                .map(Into::into)
                .map_err(|e| invalid(format!("invalid CIDR: {e}")))
        }

        fn domain_suffix(host, env, name: String, suffix: String) -> bool {
            matches_domain_suffix(&name, &suffix, true)
        }

        fn is_subdomain(host, env, name: String, parent: String) -> bool {
            matches_domain_suffix(&name, &parent, false)
        }

        fn timeout(host, env, milliseconds: Milliseconds) -> Timeout {
            Ok(Duration::from_millis(milliseconds.0.into()).into())
        }

        fn domain(host, env, name: String, port: Port) -> Endpoint {
            Ok(config::Endpoint::Domain { name, port: port.0 }.into())
        }

        fn ip_endpoint(host, env, address: IpAddr, port: Port) -> Endpoint {
            Ok(config::Endpoint::Ip {
                address: address.value,
                port: port.0,
            }
            .into())
        }

        fn route(host, env, outbound: Outbound, to: Endpoint) -> Decision {
            Ok(config::RouteDecision::ForwardTcp {
                outbound: outbound.value,
                to: to.value,
            }
            .into())
        }

        fn route_udp(host, env, outbound: Outbound) -> Decision {
            Ok(config::RouteDecision::ForwardUdp { outbound: outbound.value }.into())
        }

        fn route_dns(host, env, answer: DnsPolicy) -> Decision {
            Ok(config::RouteDecision::Dns {
                answer: host.register(answer.callback)?,
            }
            .into())
        }

        fn reject(host, env) -> Decision {
            Ok(config::RouteDecision::Reject.into())
        }

        fn respond(host, env, response: Response) -> DnsResult {
            Ok(config::DnsHandlerResult::Response(response.value).into())
        }

        fn drop(host, env) -> DnsResult {
            Ok(config::DnsHandlerResult::Drop.into())
        }

        fn hysteria2_inbound(host, env, options: Hysteria2InboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Hysteria2(options.into()).into())
        }

        fn hysteria2_outbound(host, env, options: Hysteria2OutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Hysteria2(options.into()).into())
        }

        fn http_inbound(host, env, options: HttpInboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Http(options.into()).into())
        }

        fn anytls_inbound(host, env, options: AnyTlsInboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::AnyTls(options.into()).into())
        }

        fn anytls_outbound(host, env, options: AnyTlsOutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::AnyTls(options.into()).into())
        }

        fn socks5_inbound(host, env, options: Socks5InboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Socks5(options.into()).into())
        }

        fn shadowsocks2022_inbound(host, env, options: Shadowsocks2022InboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Shadowsocks2022(options.into()).into())
        }

        fn http_outbound(host, env, options: HttpOutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Http(options.into()).into())
        }

        fn naive_inbound(host, env, options: NaiveInboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Naive(options.into()).into())
        }

        fn naive_outbound(host, env, options: NaiveOutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Naive(options.into()).into())
        }

        fn shadowsocks2022_outbound(host, env, options: Shadowsocks2022OutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Shadowsocks2022(options.into()).into())
        }

        fn direct_inbound(host, env, options: DirectInboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Direct(options.into()).into())
        }

        fn tun_inbound(host, env, options: TunInboundConfig) -> InboundImpl {
            Ok(config::InboundImpl::Tun(options.into()).into())
        }

        fn direct_outbound(host, env, options: DirectOutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Direct(options.into()).into())
        }

        fn socks5_outbound(host, env, options: Socks5OutboundConfig) -> OutboundProtocol {
            Ok(config::OutboundProtocol::Socks5(options.into()).into())
        }

        fn host_network(host, env, options: HostNetworkConfig) -> HostNetwork {
            Ok(config::HostNetworkConfig::from(options).into())
        }

        fn dns_response(host, env, bytes: Bytes) -> Response {
            config::DnsResponse::from_buffer(bytes.0)
                .map(Into::into)
                .map_err(|e| invalid(e.to_string()))
        }

        fn dns_request(host, env, name: String, record_type: RecordType) -> Request {
            crate::dns::request(&name, record_type).map(Into::into)
        }

        fn request_bytes(host, env, request: Request) -> Bytes {
            request.value.to_vec().map(Bytes).map_err(|e| invalid(e.to_string()))
        }

        fn response_bytes(host, env, response: Response) -> Bytes {
            response.value.to_vec().map(Bytes).map_err(|e| invalid(e.to_string()))
        }

        fn outbound(host, env, options: OutboundConfig) -> Started<Outbound> {
            let config = config::ResourceConfig::Outbound(options.register(host)?);
            host.create(env, config, |id| config::OutboundId(id.0).into())
        }

        fn inbound(host, env, options: InboundConfig) -> Started<Inbound> {
            let config = config::ResourceConfig::Inbound(options.register(host)?);
            host.create(env, config, |id| config::InboundId(id.0).into())
        }

        fn dns_service(host, env, options: DnsServiceConfig) -> Started<DnsServiceRef> {
            let config = config::ResourceConfig::DnsService(options.into());
            host.create(env, config, |id| config::DnsServiceId(id.0).into())
        }

        fn dns_listener(host, env, options: DnsListenerConfig) -> Started<Inbound> {
            let config = config::ResourceConfig::DnsListener(options.register(host)?);
            host.create(env, config, |id| config::InboundId(id.0).into())
        }

        fn dns_query(host, env, service: DnsServiceRef, request: Request) -> Started<Response> {
            let query = host.resources.dns_query(service.value, request.value);
            host.spawn(env, query, |_, response| response.map(Response::from).map_err(invalid))
        }

        fn probe(host, env, outbound: Outbound, options: ProbeOptions) -> Started<ProbeResult> {
            let probe = config::Probe {
                target: options.target.value,
                request: options.request.map(|request| request.0).unwrap_or_default(),
                length: options.length.map_or(1, |length| usize::from(length.0)),
                timeout: options.timeout.value,
            };
            let probing = host.resources.probe(outbound.value, probe);
            host.spawn(env, probing, |_, result| {
                let result = result.map_err(invalid)?;
                Ok(ProbeResult {
                    latency: result.latency.as_secs_f64() * 1000.0,
                    response: Bytes(result.response),
                })
            })
        }

        fn log(host, env, level: LogLevel, message: String) -> Void {
            crate::log::log(level, &message);
            Ok(Void)
        }

        fn on_shutdown(host, env, handler: Hook) -> Void {
            host.shutdown_hooks
                .borrow_mut()
                .as_mut()
                .ok_or_else(|| invalid("shutdown hooks have already run"))?
                .push(handler.0);

            Ok(Void)
        }
    }
}

/// `shutdown_signal` is set by the bootstrap rather than listed above.
pub(crate) const SHUTDOWN_SIGNAL: &str = "shutdown_signal";

pub(crate) fn shutdown_signal_declaration() -> String {
    format!(
        "export interface Kotoconn {{ /** Aborted once shutdown starts, before shutdown hooks run. */ readonly {SHUTDOWN_SIGNAL}: AbortSignal; }}\n"
    )
}
