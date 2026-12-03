//! The policy thread and the bootstrap script that prepares its environment.

use crate::class::panic_message;
use crate::convert::{FromJs, IntoJs, MAX_SAFE_INTEGER, Result, Undefined, invalid};
use crate::executor::Executor;
use crate::host::{Bootstrap, Host};
use crate::{Error, Resources};
use napi::{
    Env, JsValue,
    bindgen_prelude::{
        FromNapiValue, FunctionCallContext, JsObjectValue, Object, ToNapiValue, Unknown,
    },
    sys,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

const BOOTSTRAP: &str = include_str!("bootstrap.js");

include!(concat!(env!("OUT_DIR"), "/api_sources.rs"));

/// `@kotoconn/api` modules as JavaScript, transpiled once per process.
static API_MODULES: LazyLock<std::result::Result<HashMap<String, String>, String>> =
    LazyLock::new(|| {
        API_SOURCES
            .iter()
            .map(|(rel_path, source)| {
                let url = format!("kotoconn://api/{rel_path}");
                let code = kotoconn_typescript::transpile(&url, source)
                    .map_err(|error| error.to_string())?;
                Ok((url, code))
            })
            .collect()
    });

type Outcome = watch::Sender<Option<std::result::Result<(), Error>>>;

/// What an environment needs from its launcher once its bootstrap calls `start`.
struct Startup {
    resources: Arc<dyn Resources>,
    runtime: tokio::runtime::Handle,
    executor: watch::Sender<Option<Executor>>,
    ready: Outcome,
    done: Outcome,
}

thread_local! {
    /// Pending startup handoff installed on the policy thread while `kotoconn_node::run` runs.
    static STARTING: RefCell<Option<Startup>> = const { RefCell::new(None) };
}

struct StartupGuard;

impl StartupGuard {
    fn install(startup: Startup) -> Self {
        STARTING.with(|slot| {
            let previous = slot.borrow_mut().replace(startup);
            debug_assert!(
                previous.is_none(),
                "policy thread starts one environment at a time"
            );
        });
        Self
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        STARTING.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

pub(crate) struct Launch {
    pub entry: PathBuf,
    pub resources: Arc<dyn Resources>,
    pub runtime: tokio::runtime::Handle,
    pub stop: Arc<kotoconn_node::Stop>,
    /// Set once the environment is asked to stop, so its end is expected.
    pub stopping: Arc<AtomicBool>,
}

pub(crate) struct Started {
    pub executor: watch::Receiver<Option<Executor>>,
    pub ready: watch::Receiver<Option<std::result::Result<(), Error>>>,
    pub done: watch::Receiver<Option<std::result::Result<(), Error>>>,
    pub finished: watch::Receiver<Option<std::result::Result<(), Error>>>,
    pub stopped: CancellationToken,
}

pub(crate) fn spawn(launch: Launch) -> std::result::Result<Started, Error> {
    let (executor, executor_receiver) = watch::channel(None);
    let (ready, ready_receiver) = watch::channel(None);
    let (done, done_receiver) = watch::channel(None);
    let (finished, finished_receiver) = watch::channel(None);
    let stopped = CancellationToken::new();
    let thread_stopped = stopped.clone();
    let startup = Startup {
        resources: launch.resources,
        runtime: launch.runtime,
        executor,
        ready: ready.clone(),
        done: done.clone(),
    };

    let args = vec![
        "kotoconn".to_owned(),
        launch.entry.to_string_lossy().into_owned(),
    ];
    // The thread logs to the caller's subscriber, within the caller's span.
    let span = tracing::Span::current();
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let thread = std::thread::Builder::new()
        .name("kotoconn-policy".into())
        .spawn(move || {
            let _dispatch = tracing::dispatcher::set_default(&dispatch);
            let _span = span.enter();
            let _startup = StartupGuard::install(startup);

            let mut exit = None;
            let ran = kotoconn_node::run(&args, BOOTSTRAP, binding(), &launch.stop, |code| {
                exit = Some(code);
            });
            drop(_startup);

            let result = match (ran, exit) {
                (Err(error), _) => Err(Error(format!("policy environment: {error}"))),
                (Ok(_), Some(code)) => Err(Error(format!("policy called process.exit({code})"))),
                (Ok(_), None) if launch.stopping.load(Ordering::Acquire) => Ok(()),
                (Ok(code), None) => Err(Error(format!("policy event loop ended with code {code}"))),
            };
            ready.send_if_modified(|ready| {
                let unset = ready.is_none();
                if unset {
                    *ready = Some(Err(result
                        .clone()
                        .err()
                        .unwrap_or_else(|| Error("policy stopped during startup".into()))));
                }
                unset
            });
            done.send_if_modified(|done| {
                let unset = done.is_none();
                if unset {
                    *done = Some(result.clone());
                }
                unset
            });
            thread_stopped.cancel();
            finished.send_replace(Some(result));
        });

    if let Err(error) = thread {
        return Err(Error(format!("policy thread: {error}")));
    }
    Ok(Started {
        executor: executor_receiver,
        ready: ready_receiver,
        done: done_receiver,
        finished: finished_receiver,
        stopped,
    })
}

fn settle_outcome(outcome: &Outcome, failure: Option<String>) {
    outcome.send_if_modified(|slot| {
        let unset = slot.is_none();
        if unset {
            *slot = Some(failure.map_or(Ok(()), |failure| Err(Error(failure))));
        }
        unset
    });
}

fn binding() -> kotoconn_node::Binding {
    unsafe extern "C" fn register(env: *mut c_void, exports: *mut c_void) -> *mut c_void {
        let env = Env::from_raw(env.cast());
        let added = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Node.js calls this with the module's exports object in the current handle scope.
            let object = unsafe { Object::from_napi_value(env.raw(), exports.cast()) };
            object.and_then(|mut object| add(&env, &mut object, "start", start))
        }));
        match added {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = env.throw_error(&error.reason, None);
            }
            Err(payload) => {
                let _ = env.throw_error(
                    &format!(
                        "binding registration panicked: {}",
                        panic_message(&*payload)
                    ),
                    None,
                );
            }
        }
        exports
    }

    kotoconn_node::Binding {
        name: c"kotoconn",
        register,
        napi_version: 9,
    }
}

/// Called once by the bootstrap with the functions that native code calls.
/// Returns the `kotoconn` object and functions for the bootstrap.
fn start(env: &Env, context: &FunctionCallContext<'_>) -> Result<sys::napi_value> {
    let options: Unknown = context.get(0)?;
    let startup = STARTING
        .with(|slot| slot.borrow_mut().take())
        .ok_or_else(|| invalid("the environment has already started"))?;

    let options = crate::convert::object(options)?;
    let bootstrap = Bootstrap {
        await_thenable: crate::convert::property(env, &options, "awaitThenable")?,
        shutdown: crate::convert::property(env, &options, "shutdown")?,
        describe: crate::convert::property(env, &options, "describe")?,
        parse_duration: crate::convert::property(env, &options, "parseDuration")?,
        make_duration: crate::convert::property(env, &options, "makeDuration")?,
        set_dns_answer: crate::convert::property(env, &options, "setDnsAnswer")?,
        get_dns_answer: crate::convert::property(env, &options, "getDnsAnswer")?,
    };
    let executor = Executor::new(env)?;
    let (classes, resources) = crate::native::register_classes(env)?;
    let host = Rc::new(Host::new(
        startup.resources,
        classes,
        startup.runtime,
        executor.clone(),
        bootstrap,
    ));
    env.set_instance_data(host.clone(), (), |_| {})?;

    let mut exports = Object::new(env)?;
    crate::host::install_exports(env, &mut exports)?;

    let mut daemon = Object::new(env)?;
    crate::host::install_daemon(env, &mut daemon)?;

    let mut internal = Object::new(env)?;
    let _ = API_MODULES
        .as_ref()
        .map_err(|error| invalid(error.clone()))?;
    add(env, &mut internal, "loadApi", |env, context| {
        let url: String = crate::api::argument(env, context, 0, "url")?;
        let modules = API_MODULES
            .as_ref()
            .map_err(|error| invalid(error.clone()))?;
        let source = modules.get(&url).map(String::as_str);
        Ok(source.into_js(env)?.raw())
    })?;
    add(env, &mut internal, "transpile", |env, context| {
        let path: String = crate::api::argument(env, context, 0, "path")?;
        let source: String = crate::api::argument(env, context, 1, "source")?;
        let code = kotoconn_typescript::transpile(&path, &source)
            .map_err(|error| invalid(error.to_string()))?;
        Ok(code.into_js(env)?.raw())
    })?;

    let ready = startup.ready;
    add(env, &mut internal, "ready", move |env, context| {
        let failure: Option<String> = crate::api::argument(env, context, 0, "failure")?;
        settle_outcome(&ready, failure);
        Ok(Undefined.into_js(env)?.raw())
    })?;

    let done = startup.done;
    add(env, &mut internal, "done", move |env, context| {
        let failure: Option<String> = crate::api::argument(env, context, 0, "failure")?;
        settle_outcome(&done, failure);
        Ok(Undefined.into_js(env)?.raw())
    })?;

    add(env, &mut internal, "settle", |env, context| {
        let call = parse_call_id(env, context)?;
        let fulfilled: bool = crate::api::argument(env, context, 1, "fulfilled")?;
        let value = context.get::<Unknown>(2)?;
        let result = if fulfilled {
            Ok(value)
        } else {
            Err(String::from_js(env, value)?)
        };
        Host::get(env)?.settle(env, call, result);
        Ok(Undefined.into_js(env)?.raw())
    })?;

    add(env, &mut internal, "abandon", |env, context| {
        let call = parse_call_id(env, context)?;
        Host::get(env)?.abandon(env, call);
        Ok(Undefined.into_js(env)?.raw())
    })?;

    add(env, &mut internal, "report", |env, context| {
        let kind: String = crate::api::argument(env, context, 0, "kind")?;
        let reason: String = crate::api::argument(env, context, 1, "reason")?;
        match kind.as_str() {
            "rejection" => tracing::warn!(target: "policy", %reason, "unhandled promise rejection"),
            "exception" => tracing::error!(target: "policy", %reason, "uncaught exception"),
            _ => {
                tracing::error!(target: "policy", error = %reason, "policy failed while shutting down")
            }
        }
        Ok(Undefined.into_js(env)?.raw())
    })?;

    let mut started = Object::new(env)?;
    started.set_named_property("exports", exports)?;
    started.set_named_property("daemon", daemon)?;
    started.set_named_property("internal", internal)?;
    started.set_named_property("resources", resources)?;

    startup.executor.send_replace(Some(executor));
    Ok(started.into_unknown(env)?.raw())
}

fn parse_call_id(env: &Env, context: &FunctionCallContext<'_>) -> Result<u64> {
    let call: f64 = crate::api::argument(env, context, 0, "call")?;
    if !call.is_finite() || call.fract() != 0.0 || call < 0.0 || call > MAX_SAFE_INTEGER {
        return Err(invalid("call: integer out of range"));
    }
    Ok(call as u64)
}

fn add(
    env: &Env,
    object: &mut Object<'_>,
    name: &str,
    function: impl Fn(&Env, &FunctionCallContext<'_>) -> Result<sys::napi_value> + 'static,
) -> Result<()> {
    let function =
        env.create_function_from_closure::<(), sys::napi_value, _>(name, move |context| {
            let env: &Env = &*context.env;
            function(env, &context)
        })?;
    object.set_named_property(name, function)
}
