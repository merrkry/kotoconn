//! Native work that crosses into the policy environment's JavaScript thread.

use crate::Error;
use crate::api::Void;
use crate::class::{check, is_exception_pending, take_pending_exception};
use crate::convert::{FromJs, IntoJs, Result};
use crate::data::ProbeResult;
use crate::dns::{Request, Response};
use crate::handler::PolicyBinding;
use crate::host::{Host, PendingCall};
use crate::native::ResourceHandle;
use kotoconn_config as config;
use napi::{
    Env, JsValue,
    bindgen_prelude::{Function, Unknown},
    sys,
    threadsafe_function::{ThreadsafeCallContext, ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use std::{marker::PhantomData, num::NonZeroU64, rc::Rc, sync::Arc};
use tokio::sync::oneshot;

/// Native async result carried back to the JS thread to settle a `Deferred`.
pub(crate) enum DeferredValue {
    Outbound {
        id: config::OutboundId,
        label: Option<String>,
    },
    Inbound {
        id: config::InboundId,
        label: Option<String>,
    },
    DnsService {
        id: config::DnsServiceId,
        label: Option<String>,
    },
    DnsResponse(Box<Response>),
    Probe(ProbeResult),
    Void,
}

impl<'env> IntoJs<'env> for DeferredValue {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        match self {
            Self::Outbound { id, label } => ResourceHandle::new(id, label).into_js(env),
            Self::Inbound { id, label } => ResourceHandle::new(id, label).into_js(env),
            Self::DnsService { id, label } => ResourceHandle::new(id, label).into_js(env),
            Self::DnsResponse(response) => (*response).into_js(env),
            Self::Probe(result) => result.into_js(env),
            Self::Void => Void.into_js(env),
        }
    }
}

/// Concrete work items executed on the policy environment's JavaScript thread.
pub(crate) enum Work {
    Route {
        id: NonZeroU64,
        flow: config::SessionInfo,
        reply: oneshot::Sender<std::result::Result<config::RouteDecision, Error>>,
    },
    Resolve {
        id: NonZeroU64,
        name: String,
        reply: oneshot::Sender<std::result::Result<Vec<config::IpAddr>, Error>>,
    },
    Dns {
        id: NonZeroU64,
        request: Box<Request>,
        reply: oneshot::Sender<std::result::Result<config::DnsHandlerResult, Error>>,
    },
    Shutdown {
        reply: oneshot::Sender<std::result::Result<(), Error>>,
    },
    ReleaseHandler {
        id: NonZeroU64,
    },
    Settle {
        deferred: Deferred,
        result: Result<DeferredValue>,
    },
}

struct Job {
    span: tracing::Span,
    work: Work,
}

/// Runs jobs on the JavaScript thread, in order. While any clone exists, the
/// environment's event loop stays alive. Jobs still queued when the environment
/// stops never run, and Node-API may leak them instead of dropping them.
#[derive(Clone)]
pub(crate) struct Executor(Arc<ThreadsafeFunction<Job, (), (), napi::Status, false>>);

impl Executor {
    pub fn new(env: &Env) -> Result<Self> {
        // A thread-safe function needs a function to call; the callback executes the job.
        let noop: Function<(), ()> = env.create_function_from_closure("run", |_| Ok(()))?;
        let function = noop
            .build_threadsafe_function::<Job>()
            .callee_handled::<false>()
            .build_callback(|context: ThreadsafeCallContext<Job>| {
                let Job { span, work } = context.value;
                let _entered = span.enter();
                execute(&context.env, work);
                Ok(())
            })?;
        Ok(Self(Arc::new(function)))
    }

    pub fn spawn(&self, work: Work) {
        // A closing environment drops the job, which also drops its reply channel.
        let _ = self.0.call(
            Job {
                span: tracing::Span::current(),
                work,
            },
            ThreadsafeFunctionCallMode::NonBlocking,
        );
    }
}

struct ShutdownCall(oneshot::Sender<std::result::Result<(), Error>>);

impl PendingCall for ShutdownCall {
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn settle(self: Box<Self>, _env: &Env, result: std::result::Result<Unknown<'_>, String>) {
        let _ = self.0.send(result.map(drop).map_err(Error));
    }
}

struct PolicyCall<P, Out, M> {
    host: Rc<Host>,
    reply: oneshot::Sender<std::result::Result<Out, Error>>,
    map: M,
    _policy: PhantomData<fn() -> P>,
}

impl<P, Out, M> PendingCall for PolicyCall<P, Out, M>
where
    P: PolicyBinding + 'static,
    Out: Send + 'static,
    M: FnOnce(P::Output) -> Out + 'static,
{
    fn is_closed(&self) -> bool {
        self.reply.is_closed()
    }

    fn settle(self: Box<Self>, env: &Env, result: std::result::Result<Unknown<'_>, String>) {
        let Self {
            host, reply, map, ..
        } = *self;
        if reply.is_closed() {
            return;
        }
        let output = result.map_err(Error).and_then(|value| {
            P::Output::from_js(env, value)
                .map(map)
                .map_err(|error| host.clear_error(env, error))
        });
        let _ = reply.send(output);
    }
}

fn execute(env: &Env, work: Work) {
    match work {
        Work::Route { id, flow, reply } => {
            run_policy::<config::RoutePolicy, _>(env, id, flow, reply, |decision| decision);
        }
        Work::Resolve { id, name, reply } => {
            run_policy::<config::ResolvePolicy, _>(env, id, name, reply, |ips| {
                ips.0.into_iter().map(|ip| ip.0).collect()
            });
        }
        Work::Dns { id, request, reply } => {
            run_policy::<config::DnsPolicy, _>(env, id, *request, reply, |result| result);
        }
        Work::Shutdown { reply } => match Host::get(env) {
            Ok(host) => host.shutdown(env, ShutdownCall(reply)),
            Err(error) => {
                let _ = reply.send(Err(error.into()));
            }
        },
        Work::ReleaseHandler { id } => {
            let _ = Host::with_sync(env, |host| {
                host.release_handler(id);
                Ok(())
            });
        }
        Work::Settle { deferred, result } => deferred.settle(env, result),
    }
}

fn run_policy<P, Out>(
    env: &Env,
    id: NonZeroU64,
    input: P::Input,
    reply: oneshot::Sender<std::result::Result<Out, Error>>,
    map: impl FnOnce(P::Output) -> Out + 'static,
) where
    P: PolicyBinding + 'static,
    Out: Send + 'static,
{
    if reply.is_closed() {
        return;
    }
    let host = match Host::get(env) {
        Ok(host) => host,
        Err(error) => {
            let _ = reply.send(Err(error.into()));
            return;
        }
    };
    let input = match input.into_js(env) {
        Ok(input) => input,
        Err(error) => {
            let _ = reply.send(Err(host.clear_error(env, error)));
            return;
        }
    };
    host.call_handler(
        env,
        id,
        input,
        PolicyCall::<P, Out, _> {
            host: host.clone(),
            reply,
            map,
            _policy: PhantomData,
        },
    );
}

/// A promise that native work settles later on the JavaScript thread.
pub(crate) struct Deferred {
    deferred: sys::napi_deferred,
    #[cfg(debug_assertions)]
    env: sys::napi_env,
}

// SAFETY: the handle is only an identifier off the JavaScript thread; `settle` takes
// the `Env` that only that thread has.
unsafe impl Send for Deferred {}

impl Deferred {
    pub fn new(env: &Env) -> Result<(Self, Unknown<'_>)> {
        let mut deferred = std::ptr::null_mut();
        let mut promise = std::ptr::null_mut();
        // SAFETY: `env` is the live environment of this thread and both outputs are valid.
        let status = unsafe { sys::napi_create_promise(env.raw(), &mut deferred, &mut promise) };
        check(status)?;
        // SAFETY: Node-API created `promise` in the current handle scope of `env`.
        let promise = unsafe { Unknown::from_raw_unchecked(env.raw(), promise) };
        Ok((
            Self {
                deferred,
                #[cfg(debug_assertions)]
                env: env.raw(),
            },
            promise,
        ))
    }

    /// Resolves with the value or rejects with the error. Settling frees the handle.
    /// Node-API refuses once the environment is stopping; the promise then stays pending.
    pub fn settle<'env, T: IntoJs<'env>>(self, env: &'env Env, result: Result<T>) {
        #[cfg(debug_assertions)]
        debug_assert_eq!(self.env, env.raw(), "Deferred settled on a different Env");

        let _ = match result.and_then(|value| value.into_js(env).map(|value| value.raw())) {
            Ok(value) => {
                debug_assert!(
                    !is_exception_pending(env),
                    "pending JS exception after IntoJs in Deferred::settle"
                );
                // SAFETY: `self.deferred` came from `napi_create_promise` in this environment
                // and is settled once, since `settle` consumes it.
                unsafe { sys::napi_resolve_deferred(env.raw(), self.deferred, value) }
            }
            Err(error) => {
                let js_error = if let Some(pending) = take_pending_exception(env) {
                    Some(pending.raw())
                } else {
                    env.create_error(error).ok().map(|e| e.raw())
                };
                match js_error {
                    // SAFETY: as above; any pending JS exception was cleared before rejecting.
                    Some(js_error) => unsafe {
                        sys::napi_reject_deferred(env.raw(), self.deferred, js_error)
                    },
                    None => sys::Status::napi_generic_failure,
                }
            }
        };
    }
}
