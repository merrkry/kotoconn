//! Native work that crosses into the policy environment's JavaScript thread.

use crate::convert::{IntoJs, Result};
use napi::{
    Env, JsValue,
    bindgen_prelude::{Function, Unknown},
    sys,
    threadsafe_function::{ThreadsafeCallContext, ThreadsafeFunction, ThreadsafeFunctionCallMode},
};
use std::sync::Arc;

type Job = Box<dyn FnOnce(&Env) + Send>;

/// Runs jobs on the JavaScript thread, in order. While any clone exists, the
/// environment's event loop stays alive. Jobs still queued when the environment
/// stops never run, and Node-API may leak them instead of dropping them.
#[derive(Clone)]
pub(crate) struct Executor(Arc<ThreadsafeFunction<Job, (), (), napi::Status, false>>);

impl Executor {
    pub fn new(env: &Env) -> Result<Self> {
        // A thread-safe function needs a function to call; the job does the work.
        let noop: Function<(), ()> = env.create_function_from_closure("run", |_| Ok(()))?;
        let function = noop
            .build_threadsafe_function::<Job>()
            .callee_handled::<false>()
            .build_callback(|context: ThreadsafeCallContext<Job>| {
                (context.value)(&context.env);
                Ok(())
            })?;
        Ok(Self(Arc::new(function)))
    }

    pub fn spawn(&self, job: impl FnOnce(&Env) + Send + 'static) {
        let span = tracing::Span::current();
        // A closing environment drops the job, which also drops its reply channel.
        let _ = self.0.call(
            Box::new(move |env| {
                let _entered = span.enter();
                job(env);
            }),
            ThreadsafeFunctionCallMode::NonBlocking,
        );
    }
}

/// A promise that native work settles later on the JavaScript thread.
pub(crate) struct Deferred(sys::napi_deferred);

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
        Ok((Self(deferred), promise))
    }

    /// Resolves with the value or rejects with the error. Settling frees the handle.
    /// Node-API refuses once the environment is stopping; the promise then stays pending.
    pub fn settle<T: IntoJs>(self, env: &Env, result: Result<T>) {
        let _ = match result.and_then(|value| value.into_js(env).map(|value| value.raw())) {
            // SAFETY: `self.0` came from `napi_create_promise` in this environment and
            // is settled once, since `settle` consumes it.
            Ok(value) => unsafe { sys::napi_resolve_deferred(env.raw(), self.0, value) },
            Err(error) => match env.create_error(error) {
                // SAFETY: as above.
                Ok(error) => unsafe { sys::napi_reject_deferred(env.raw(), self.0, error.raw()) },
                Err(_) => sys::Status::napi_generic_failure,
            },
        };
    }
}

fn check(status: sys::napi_status) -> Result<()> {
    match status {
        sys::Status::napi_ok => Ok(()),
        status => Err(napi::Error::new(
            napi::Status::from(status),
            "Node-API call failed",
        )),
    }
}
