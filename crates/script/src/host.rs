//! The per-environment state behind `@kotoconn/bindings` and `Daemon`.

use crate::Resources;
use crate::api::{Started, Void, api};
use crate::convert::{FromJs, IntoJs, Result, Undefined, invalid};
use crate::executor::{Deferred, Executor};
use crate::handler::{Callback, Handler};
use crate::log::LogLevel;
use crate::{data::*, dns::*, native::*};
use kotoconn_config as config;
use napi::{
    Env, ValueType,
    bindgen_prelude::{FnArgs, Unknown},
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    future::Future,
    num::NonZeroU64,
    rc::Rc,
    sync::Arc,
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
    /// Starts shutdown: aborts `daemon.signal` and waits for the policy function to return.
    pub shutdown: Callback,
    /// Validates a `Temporal.DurationLike` and returns either an error string or
    /// `[days, hours, minutes, seconds, milliseconds, microseconds, nanoseconds]`.
    pub parse_duration: Callback,
    /// Builds a `Temporal.Duration` from `(seconds, milliseconds, microseconds, nanoseconds)`.
    pub make_duration: Callback,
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

    /// Runs shutdown: aborts `daemon.signal` and waits for the entry function to finish unwinding.
    pub fn shutdown(&self, env: &Env, done: Settled) {
        match self
            .bootstrap
            .shutdown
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

    /// Converts a `Temporal.DurationLike` to a non-negative `std::time::Duration`.
    pub fn parse_duration(&self, env: &Env, value: Unknown<'_>) -> Result<std::time::Duration> {
        const FACTORS: [u128; 7] = [
            86_400_000_000_000,
            3_600_000_000_000,
            60_000_000_000,
            1_000_000_000,
            1_000_000,
            1_000,
            1,
        ];
        let result = self
            .bootstrap
            .parse_duration
            .function::<Unknown, Unknown>(env)?
            .call(value)?;
        if result.get_type()? == ValueType::String {
            return Err(invalid(String::from_js(env, result)?));
        }

        let parts = Vec::<f64>::from_js(env, result)?;
        let [days, hours, minutes, seconds, millis, micros, nanos] = parts.as_slice() else {
            return Err(invalid("unexpected duration components"));
        };
        let mut total_nanos: u128 = 0;
        for (&part, factor) in [days, hours, minutes, seconds, millis, micros, nanos]
            .into_iter()
            .zip(FACTORS)
        {
            if !part.is_finite() || part.fract() != 0.0 || part < 0.0 || part > u64::MAX as f64 {
                return Err(invalid("duration out of range"));
            }
            let term = (part as u128)
                .checked_mul(factor)
                .ok_or_else(|| invalid("duration out of range"))?;
            total_nanos = total_nanos
                .checked_add(term)
                .ok_or_else(|| invalid("duration out of range"))?;
        }
        let secs = u64::try_from(total_nanos / 1_000_000_000)
            .map_err(|_| invalid("duration out of range"))?;
        let subsec_nanos = (total_nanos % 1_000_000_000) as u32;
        Ok(std::time::Duration::new(secs, subsec_nanos))
    }

    /// Creates a `Temporal.Duration` representing `value`.
    pub fn make_duration<'env>(
        &self,
        env: &'env Env,
        value: std::time::Duration,
    ) -> Result<Unknown<'env>> {
        let secs = value.as_secs();
        let subsec = value.subsec_nanos();
        let millis = subsec / 1_000_000;
        let micros = (subsec / 1_000) % 1_000;
        let nanos = subsec % 1_000;
        self.bootstrap
            .make_duration
            .function::<FnArgs<(f64, u32, u32, u32)>, Unknown>(env)?
            .call(FnArgs::from((secs as f64, millis, micros, nanos)))
    }

    fn create<T: IntoJs + 'static>(
        &self,
        env: &Env,
        config: config::ResourceConfig,
        reference: impl FnOnce(config::ResourceId, Option<String>) -> T + Send + 'static,
    ) -> Result<Started<T>> {
        let label = config.label().map(str::to_owned);
        self.spawn(env, self.resources.create(config), move |_, created| {
            created.map(|id| reference(id, label)).map_err(invalid)
        })
    }
}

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
    exports (install_exports, exports_declaration) {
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

        fn log(host, env, level: LogLevel, message: String) -> Void {
            crate::log::log(level, &message);
            Ok(Void)
        }
    }
}

api! {
    interface Daemon (install_daemon, daemon_declaration) {
        fn outbound(host, env, options: OutboundConfig) -> Started<Outbound> {
            let config = config::ResourceConfig::Outbound(options.register(host)?);
            host.create(env, config, |id, label| Outbound::new(config::OutboundId(id.0), label))
        }

        fn inbound(host, env, options: InboundConfig) -> Started<Inbound> {
            let config = config::ResourceConfig::Inbound(options.register(host)?);
            host.create(env, config, |id, label| Inbound::new(config::InboundId(id.0), label))
        }

        fn dns_service(host, env, options: DnsServiceConfig) -> Started<DnsServiceRef> {
            let config = config::ResourceConfig::DnsService(options.into());
            host.create(env, config, |id, label| DnsServiceRef::new(config::DnsServiceId(id.0), label))
        }

        fn dns_listener(host, env, options: DnsListenerConfig) -> Started<Inbound> {
            let config = config::ResourceConfig::DnsListener(options.register(host)?);
            host.create(env, config, |id, label| Inbound::new(config::InboundId(id.0), label))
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
                timeout: options.timeout.0,
            };
            let probing = host.resources.probe(outbound.value, probe);
            host.spawn(env, probing, |_, result| {
                let result = result.map_err(invalid)?;
                Ok(ProbeResult {
                    latency: Duration(result.latency),
                    response: Bytes(result.response),
                })
            })
        }
    }
}

/// Lifecycle members added to `Daemon` by the bootstrap script.
pub(crate) fn daemon_lifecycle_declaration() -> String {
    concat!(
        "export interface Daemon {\n",
        "  /** Aborted once daemon shutdown starts. */\n",
        "  readonly signal: AbortSignal;\n",
        "  /** Resolves once daemon shutdown starts. */\n",
        "  readonly stopped: Promise<void>;\n",
        "  /** Marks policy startup complete while keeping the policy function running. */\n",
        "  ready(): void;\n",
        "  /** Marks policy startup complete and waits until daemon shutdown starts. */\n",
        "  serve(): Promise<void>;\n",
        "}\n",
        "export type Policy = (daemon: Daemon) => void | Promise<void>;\n",
    )
    .into()
}
