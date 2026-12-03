//! The per-environment state behind `@kotoconn/bindings` and `Daemon`.

use crate::api::{Started, Void, api};
use crate::class::{check, take_pending_exception, wrap};
use crate::convert::{
    Bytes, FromJs, IntoJs, MAX_SAFE_INTEGER, Optional, Result, Undefined, invalid,
};
use crate::data::{ProbeOptions, ProbeResult};
use crate::dns::{RecordType, Request, Response};
use crate::executor::{Deferred, DeferredValue, Executor, Work};
use crate::handler::Callback;
use crate::log::LogLevel;
use crate::native::{
    Cidr, Classes, Decision, DnsPolicyFn, HostNetwork, IpAddr, JsDecision, ResourceHandle,
    ResourceIdKind,
};
use crate::{Error, Resources};
use kotoconn_config as config;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{FnArgs, Unknown},
    sys,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    future::Future,
    num::NonZeroU64,
    ptr,
    rc::Rc,
    sync::Arc,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::Instrument;

/// Receives the settled result of a call through `Host::invoke`: the value, or a
/// description of what the call threw or rejected with.
pub(crate) trait PendingCall {
    /// Returns true once the native waiter has dropped its receiver and no longer needs the result.
    fn is_closed(&self) -> bool;

    fn settle(self: Box<Self>, env: &Env, result: std::result::Result<Unknown<'_>, String>);
}

/// Functions of the bootstrap script that native code calls.
pub(crate) struct Bootstrap {
    /// `(thenable, then, call)`: awaits a thenable whose `.then` property was already read once
    /// and reports its settled result to `settle(call, ...)`.
    pub await_thenable: Callback,
    /// Starts shutdown: aborts `daemon.signal` and waits for the policy function to return.
    pub shutdown: Callback,
    /// Formats a JS value or error into a string without throwing.
    pub describe: Callback,
    /// Validates a `Temporal.DurationLike` and returns either an error string or
    /// `[days, hours, minutes, seconds, milliseconds, microseconds, nanoseconds]`.
    pub parse_duration: Callback,
    /// Builds a `Temporal.Duration` from `(seconds, milliseconds, microseconds, nanoseconds)`.
    pub make_duration: Callback,
    /// Associates a JS `Decision` instance with its DNS answer function in a private `WeakMap`.
    pub set_dns_answer: Callback,
    /// Reads the DNS answer function associated with a JS `Decision` instance.
    pub get_dns_answer: Callback,
}

/// Lives on the environment's JavaScript thread for as long as the environment.
pub(crate) struct Host {
    pub resources: Arc<dyn Resources>,
    pub classes: Classes,
    runtime: tokio::runtime::Handle,
    pub executor: Executor,
    bootstrap: Bootstrap,
    /// Cancels native work when the environment stops.
    _tasks: DropGuard,
    tasks: CancellationToken,
    /// Functions that native references keep registered.
    handlers: RefCell<HashMap<NonZeroU64, Callback>>,
    next_handler: Cell<u64>,
    /// Calls waiting for `settle` or `abandon`.
    calls: RefCell<HashMap<u64, Box<dyn PendingCall>>>,
    next_call: Cell<u64>,
    next_prune: Cell<usize>,
}

/// Keeps a handler registered until the last native reference drops.
struct Registration {
    id: NonZeroU64,
    executor: Executor,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.executor.spawn(Work::ReleaseHandler { id: self.id });
    }
}

impl Host {
    pub fn new(
        resources: Arc<dyn Resources>,
        classes: Classes,
        runtime: tokio::runtime::Handle,
        executor: Executor,
        bootstrap: Bootstrap,
    ) -> Self {
        let tasks = CancellationToken::new();
        Self {
            resources,
            classes,
            runtime,
            executor,
            bootstrap,
            _tasks: tasks.clone().drop_guard(),
            tasks,
            handlers: RefCell::default(),
            next_handler: Cell::new(0),
            calls: RefCell::default(),
            next_call: Cell::new(0),
            next_prune: Cell::new(64),
        }
    }

    /// The host of the environment that `env` belongs to.
    pub fn get(env: &Env) -> Result<Rc<Self>> {
        env.get_instance_data::<Rc<Self>>()?
            .map(|host| host.clone())
            .ok_or_else(|| invalid("kotoconn is only available on the policy's main thread"))
    }

    /// Borrows the environment's host without cloning `Rc<Host>`.
    ///
    /// Callers must not invoke JavaScript inside `f`, since re-entering `env.get_instance_data`
    /// while this borrow is live would alias the instance-data reference.
    pub fn with_sync<R>(env: &Env, f: impl FnOnce(&Self) -> Result<R>) -> Result<R> {
        let host = env
            .get_instance_data::<Rc<Self>>()?
            .ok_or_else(|| invalid("kotoconn is only available on the policy's main thread"))?;
        f(host)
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

    pub fn release_handler(&self, id: NonZeroU64) {
        let removed = self.handlers.borrow_mut().remove(&id);
        debug_assert!(removed.is_some(), "each handler is released once");
    }

    /// Formats a JS value or exception into a string without leaving a pending exception.
    pub fn describe(&self, env: &Env, value: Unknown<'_>) -> String {
        let described = self
            .bootstrap
            .describe
            .function::<Unknown, String>(env)
            .and_then(|describe| describe.call(value));
        match described {
            Ok(text) => text,
            Err(_) => {
                let _ = take_pending_exception(env);
                "<unprintable value>".to_owned()
            }
        }
    }

    /// Clears any pending JS exception on `env` and returns a `Script` error describing it,
    /// falling back to `error` when no JS exception was pending.
    pub fn clear_error(&self, env: &Env, error: napi::Error) -> Error {
        if let Some(exception) = take_pending_exception(env) {
            return Error(self.describe(env, exception));
        }
        Error::from(error)
    }

    fn clear_status(&self, env: &Env, status: sys::napi_status) -> Error {
        if let Some(exception) = take_pending_exception(env) {
            return Error(self.describe(env, exception));
        }
        match check(status) {
            Ok(()) => Error("Node-API call failed".into()),
            Err(error) => Error::from(error),
        }
    }

    fn discard_stray_exception(&self, env: &Env, context: &'static str) {
        if let Some(exception) = take_pending_exception(env) {
            let reason = self.describe(env, exception);
            tracing::error!(target: "policy", context, %reason, "cleared leaked JS exception");
        }
    }

    /// Calls a registered handler. Native callers hold a reference for the whole
    /// call, so a called handler is still registered.
    pub fn call_handler<C: PendingCall + 'static>(
        &self,
        env: &Env,
        id: NonZeroU64,
        input: Unknown<'_>,
        done: C,
    ) {
        let handlers = self.handlers.borrow();
        let Some(handler) = handlers.get(&id) else {
            drop(handlers);
            return Box::new(done).settle(env, Err("handler is no longer registered".into()));
        };
        let function = handler.unknown(env);
        drop(handlers);

        match function {
            Ok(function) => self.invoke(env, function, input, done),
            Err(error) => {
                let message = self.clear_error(env, error).to_string();
                Box::new(done).settle(env, Err(message));
            }
        }
    }

    /// Runs shutdown: aborts `daemon.signal` and waits for the entry function to finish unwinding.
    pub fn shutdown<C: PendingCall + 'static>(&self, env: &Env, done: C) {
        match self
            .bootstrap
            .shutdown
            .unknown(env)
            .and_then(|function| Ok((function, Undefined.into_js(env)?)))
        {
            Ok((function, input)) => self.invoke(env, function, input, done),
            Err(error) => {
                let message = self.clear_error(env, error).to_string();
                Box::new(done).settle(env, Err(message));
            }
        }
    }

    fn call_and_extract_then<'env>(
        &self,
        env: &'env Env,
        function: Unknown<'_>,
        input: Unknown<'_>,
    ) -> std::result::Result<(Unknown<'env>, Option<Unknown<'env>>), String> {
        let undefined = Undefined
            .into_js(env)
            .map_err(|error| self.clear_error(env, error).to_string())?;
        let arg = input.raw();
        let mut result_raw = ptr::null_mut();
        // SAFETY: `env` is active on this thread; `undefined`, `function`, and `arg` live in the
        // current handle scope; `result_raw` is a valid output slot.
        let status = unsafe {
            sys::napi_call_function(
                env.raw(),
                undefined.raw(),
                function.raw(),
                1,
                &arg,
                &mut result_raw,
            )
        };
        if status != sys::Status::napi_ok {
            return Err(self.clear_status(env, status).to_string());
        }
        // SAFETY: `napi_call_function` succeeded and returned `result_raw` in the current scope.
        let result = unsafe { Unknown::from_raw_unchecked(env.raw(), result_raw) };

        let result_type = result
            .get_type()
            .map_err(|error| self.clear_error(env, error).to_string())?;
        if !matches!(result_type, ValueType::Object | ValueType::Function) {
            return Ok((result, None));
        }

        let mut then_raw = ptr::null_mut();
        // SAFETY: `result` is an object or function in `env`; `"then"` is NUL-terminated.
        let status = unsafe {
            sys::napi_get_named_property(env.raw(), result.raw(), c"then".as_ptr(), &mut then_raw)
        };
        if status != sys::Status::napi_ok {
            return Err(self.clear_status(env, status).to_string());
        }
        // SAFETY: `napi_get_named_property` succeeded and returned `then_raw` in scope.
        let then = unsafe { Unknown::from_raw_unchecked(env.raw(), then_raw) };
        let then_type = then
            .get_type()
            .map_err(|error| self.clear_error(env, error).to_string())?;
        Ok((result, (then_type == ValueType::Function).then_some(then)))
    }

    fn invoke<C: PendingCall + 'static>(
        &self,
        env: &Env,
        function: Unknown<'_>,
        input: Unknown<'_>,
        done: C,
    ) {
        let (result, then) = match self.call_and_extract_then(env, function, input) {
            Ok(outcome) => outcome,
            Err(message) => {
                Box::new(done).settle(env, Err(message));
                self.discard_stray_exception(env, "invoke");
                return;
            }
        };

        // Fast path: non-thenable return values settle synchronously without touching
        // `Host.calls` or round-tripping through JS `awaitThenable` / `internal.settle`.
        let Some(then) = then else {
            Box::new(done).settle(env, Ok(result));
            self.discard_stray_exception(env, "invoke");
            return;
        };

        let call = self.next_call.get() + 1;
        self.next_call.set(call);
        {
            let mut calls = self.calls.borrow_mut();
            if calls.len() >= self.next_prune.get() {
                calls.retain(|_, pending| !pending.is_closed());
                self.next_prune.set((calls.len() * 2).max(64));
            }
            calls.insert(call, Box::new(done));
        }

        let awaited = self
            .bootstrap
            .await_thenable
            .function::<FnArgs<(Unknown, Unknown, f64)>, Unknown>(env)
            .and_then(|await_thenable| {
                await_thenable.call(FnArgs::from((result, then, call as f64)))
            });
        if let Err(error) = awaited {
            let message = self.clear_error(env, error).to_string();
            let done = self.calls.borrow_mut().remove(&call);
            if let Some(done) = done {
                done.settle(env, Err(message));
            }
        }
        self.discard_stray_exception(env, "invoke");
    }

    /// Delivers the result of a call started by `invoke`.
    pub fn settle(&self, env: &Env, call: u64, result: std::result::Result<Unknown<'_>, String>) {
        let done = self.calls.borrow_mut().remove(&call);
        if let Some(done) = done {
            done.settle(env, result);
        }
        self.discard_stray_exception(env, "settle");
    }

    /// Fails a pending call whose JS promise was garbage-collected without settling.
    pub fn abandon(&self, env: &Env, call: u64) {
        let done = self.calls.borrow_mut().remove(&call);
        if let Some(done) = done {
            done.settle(
                env,
                Err("policy handler returned a promise that never settled".into()),
            );
        }
        self.discard_stray_exception(env, "abandon");
    }

    /// Runs native work on Tokio and returns a promise for its converted result.
    /// The work is cancelled when the environment stops.
    pub fn spawn<'env, T, J>(
        &self,
        env: &'env Env,
        work: impl Future<Output = std::result::Result<T, String>> + Send + 'static,
        convert: impl FnOnce(std::result::Result<T, String>) -> Result<DeferredValue> + Send + 'static,
    ) -> Result<Started<'env, J>>
    where
        T: Send + 'static,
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
                executor.spawn(Work::Settle {
                    deferred,
                    result: convert(output),
                });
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
            if !part.is_finite() || part.fract() != 0.0 || part < 0.0 || part > MAX_SAFE_INTEGER {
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

    /// Associates `decision` with `answer` in the environment's private `WeakMap`.
    pub fn set_dns_decision(
        &self,
        env: &Env,
        decision: Unknown<'_>,
        answer: Unknown<'_>,
    ) -> Result<()> {
        let _ = self
            .bootstrap
            .set_dns_answer
            .function::<FnArgs<(Unknown, Unknown)>, Unknown>(env)?
            .call(FnArgs::from((decision, answer)))?;
        Ok(())
    }

    /// Reads the JS callback associated with a DNS `Decision` instance.
    pub fn get_dns_decision<'env>(
        &self,
        env: &'env Env,
        decision: Unknown<'_>,
    ) -> Result<Unknown<'env>> {
        self.bootstrap
            .get_dns_answer
            .function::<Unknown, Unknown>(env)?
            .call(decision)
    }

    fn create<'env, Id: ResourceIdKind>(
        &self,
        env: &'env Env,
        config: config::ResourceConfig,
    ) -> Result<Started<'env, ResourceHandle<Id>>> {
        let label = config.label().map(str::to_owned);
        self.spawn(env, self.resources.create(config), move |created| {
            created
                .map(|id| Id::from_resource_id(id).into_deferred(label))
                .map_err(invalid)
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
                .map(IpAddr)
                .map_err(|e| invalid(format!("invalid IP address: {e}")))
        }

        fn cidr(host, env, text: String) -> Cidr {
            text.parse::<ipnet::IpNet>()
                .map(Cidr)
                .map_err(|e| invalid(format!("invalid CIDR: {e}")))
        }

        fn domain_suffix(host, env, name: String, suffix: String) -> bool {
            matches_domain_suffix(&name, &suffix, true)
        }

        fn is_subdomain(host, env, name: String, parent: String) -> bool {
            matches_domain_suffix(&name, &parent, false)
        }

        fn domain(name: String, port: u16) -> config::Endpoint = config::Endpoint::Domain { name, port };
        fn ip_endpoint(address: IpAddr, port: u16) -> config::Endpoint = config::Endpoint::Ip { address: address.0, port };
        fn route(outbound: config::OutboundId, to: config::Endpoint) -> Decision = Decision::ForwardTcp { outbound, to };
        fn route_udp(outbound: config::OutboundId) -> Decision = Decision::ForwardUdp { outbound };

        fn route_dns(host, env, answer: DnsPolicyFn<'env>) -> JsDecision<'env> {
            let decision = wrap(env, Decision::Dns)?;
            host.set_dns_decision(env, decision, answer.0)?;
            Ok(JsDecision(decision))
        }

        fn reject() -> Decision = Decision::Reject;
        fn respond(response: Response) -> config::DnsHandlerResult = config::DnsHandlerResult::Response(response.0);
        fn drop() -> config::DnsHandlerResult = config::DnsHandlerResult::Drop;

        fn direct_inbound(options: config::DirectInboundConfig) -> config::InboundImpl = config::InboundImpl::Direct(options);
        fn tun_inbound(options: config::TunInboundConfig) -> config::InboundImpl = config::InboundImpl::Tun(options);
        fn http_inbound(options: config::HttpInboundConfig) -> config::InboundImpl = config::InboundImpl::Http(options);
        fn socks5_inbound(options: config::Socks5InboundConfig) -> config::InboundImpl = config::InboundImpl::Socks5(options);
        fn shadowsocks2022_inbound(options: config::Shadowsocks2022InboundConfig) -> config::InboundImpl = config::InboundImpl::Shadowsocks2022(options);
        fn hysteria2_inbound(options: config::Hysteria2InboundConfig) -> config::InboundImpl = config::InboundImpl::Hysteria2(options);
        fn anytls_inbound(options: config::AnyTlsInboundConfig) -> config::InboundImpl = config::InboundImpl::AnyTls(options);
        fn naive_inbound(options: config::NaiveInboundConfig) -> config::InboundImpl = config::InboundImpl::Naive(options);

        fn direct_outbound() -> config::OutboundProtocol = config::OutboundProtocol::Direct(config::DirectOutboundConfig {});
        fn http_outbound(options: config::HttpOutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::Http(options);
        fn socks5_outbound(options: config::Socks5OutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::Socks5(options);
        fn shadowsocks2022_outbound(options: config::Shadowsocks2022OutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::Shadowsocks2022(options);
        fn hysteria2_outbound(options: config::Hysteria2OutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::Hysteria2(options);
        fn anytls_outbound(options: config::AnyTlsOutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::AnyTls(options);
        fn naive_outbound(options: config::NaiveOutboundConfig) -> config::OutboundProtocol = config::OutboundProtocol::Naive(options);
        fn host_network(options: Optional<config::HostNetworkConfig>) -> HostNetwork = HostNetwork(options.0.unwrap_or_default());

        fn dns_response(host, env, bytes: Bytes) -> Response {
            config::DnsResponse::from_buffer(bytes.0)
                .map(Response)
                .map_err(|e| invalid(e.to_string()))
        }

        fn dns_request(host, env, name: String, record_type: RecordType) -> Request {
            crate::dns::request(&name, record_type).map(Request::from)
        }

        fn request_bytes(host, env, request: Request) -> Bytes {
            request.value.to_vec().map(Bytes).map_err(|e| invalid(e.to_string()))
        }

        fn response_bytes(host, env, response: Response) -> Bytes {
            response.0.to_vec().map(Bytes).map_err(|e| invalid(e.to_string()))
        }

        fn log(host, env, level: LogLevel, message: String) -> Void {
            crate::log::log(level, &message);
            Ok(Void)
        }
    }
}

api! {
    interface Daemon (install_daemon, daemon_declaration) {
        fn outbound(host, env, options: config::OutboundConfig) -> Started<'env, ResourceHandle<config::OutboundId>> {
            host.create(env, config::ResourceConfig::Outbound(options))
        }

        fn inbound(host, env, options: config::InboundConfig) -> Started<'env, ResourceHandle<config::InboundId>> {
            host.create(env, config::ResourceConfig::Inbound(options))
        }

        fn dns_service(host, env, options: config::DnsServiceConfig) -> Started<'env, ResourceHandle<config::DnsServiceId>> {
            host.create(env, config::ResourceConfig::DnsService(options))
        }

        fn dns_listener(host, env, options: config::DnsListenerConfig) -> Started<'env, ResourceHandle<config::InboundId>> {
            host.create(env, config::ResourceConfig::DnsListener(options))
        }

        fn dns_query(host, env, service: config::DnsServiceId, request: Request) -> Started<'env, Response> {
            let query = host.resources.dns_query(service, request.value);
            host.spawn(env, query, |response| {
                response
                    .map(|response| DeferredValue::DnsResponse(Box::new(Response(response))))
                    .map_err(invalid)
            })
        }

        fn probe(host, env, outbound: config::OutboundId, options: ProbeOptions) -> Started<'env, ProbeResult> {
            let probe = config::Probe {
                target: options.target,
                request: options.request.map(|request| request.0).unwrap_or_default(),
                length: options.length.map_or(1, usize::from),
                timeout: options.timeout,
            };
            let probing = host.resources.probe(outbound, probe);
            host.spawn(env, probing, |result| {
                let result = result.map_err(invalid)?;
                Ok(DeferredValue::Probe(ProbeResult {
                    latency: result.latency,
                    response: Bytes(result.response),
                }))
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
