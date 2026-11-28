//! The policy thread and the bootstrap script that prepares its environment.

use crate::convert::{FromJs, IntoJs, Result, Undefined, invalid};
use crate::executor::Executor;
use crate::handler::Callback;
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
    collections::HashMap,
    ffi::c_void,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};
use tokio::sync::watch;

const BOOTSTRAP: &str = include_str!("bootstrap.js");

/// `@kotoconn/api` as JavaScript, transpiled once per process.
static API: LazyLock<std::result::Result<String, String>> = LazyLock::new(|| {
    kotoconn_typescript::transpile(
        "@kotoconn/api",
        include_str!("../../../packages/api/src/index.ts"),
    )
    .map_err(|error| error.to_string())
});

type Outcome = watch::Sender<Option<std::result::Result<(), Error>>>;

/// What an environment needs from its launcher once its bootstrap calls `start`.
struct Startup {
    resources: Arc<dyn Resources>,
    runtime: tokio::runtime::Handle,
    executor: watch::Sender<Option<Executor>>,
    ready: Outcome,
}

/// Environments that have not called `start` yet, by the ID in their arguments.
static STARTING: LazyLock<Mutex<HashMap<u64, Startup>>> = LazyLock::new(Default::default);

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
    pub finished: watch::Receiver<Option<std::result::Result<(), Error>>>,
}

pub(crate) fn spawn(launch: Launch) -> std::result::Result<Started, Error> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);

    let (executor, executor_receiver) = watch::channel(None);
    let (ready, ready_receiver) = watch::channel(None);
    let (finished, finished_receiver) = watch::channel(None);
    starting().insert(
        id,
        Startup {
            resources: launch.resources,
            runtime: launch.runtime,
            executor,
            ready: ready.clone(),
        },
    );

    let args = vec![
        "kotoconn".to_owned(),
        launch.entry.to_string_lossy().into_owned(),
        id.to_string(),
    ];
    // The thread logs to the caller's subscriber, within the caller's span.
    let span = tracing::Span::current();
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let thread = std::thread::Builder::new()
        .name("kotoconn-policy".into())
        .spawn(move || {
            let _dispatch = tracing::dispatcher::set_default(&dispatch);
            let _span = span.enter();

            let mut exit = None;
            let ran = kotoconn_node::run(&args, BOOTSTRAP, binding(), &launch.stop, |code| {
                exit = Some(code);
            });
            // An environment that failed before `start` leaves its entry behind.
            starting().remove(&id);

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
            finished.send_replace(Some(result));
        });

    if let Err(error) = thread {
        starting().remove(&id);
        return Err(Error(format!("policy thread: {error}")));
    }
    Ok(Started {
        executor: executor_receiver,
        ready: ready_receiver,
        finished: finished_receiver,
    })
}

fn starting() -> std::sync::MutexGuard<'static, HashMap<u64, Startup>> {
    // The map stays consistent: each operation is a single insert or removal.
    STARTING.lock().unwrap_or_else(PoisonError::into_inner)
}

fn binding() -> kotoconn_node::Binding {
    unsafe extern "C" fn register(env: *mut c_void, exports: *mut c_void) -> *mut c_void {
        // SAFETY: Node.js calls this with the environment and exports object of the
        // module it is loading, as `napi_register_module_v1` expects. It registers the
        // native classes.
        let exports =
            unsafe { napi::bindgen_prelude::napi_register_module_v1(env.cast(), exports.cast()) };
        let env = Env::from_raw(env.cast());
        // SAFETY: `exports` is the module's exports object in the current handle scope.
        let object = unsafe { Object::from_napi_value(env.raw(), exports) };
        let added = object.and_then(|mut object| add(&env, &mut object, "start", start));
        if let Err(error) = added {
            let _ = env.throw_error(&error.reason, None);
        }
        exports.cast()
    }

    kotoconn_node::Binding {
        name: c"kotoconn",
        register,
        napi_version: 9,
    }
}

/// Called once by the bootstrap with the ID from its arguments and the functions
/// that native code calls. Returns the `kotoconn` object and functions for the
/// bootstrap.
fn start(env: &Env, context: &FunctionCallContext<'_>) -> Result<sys::napi_value> {
    let id: String = crate::api::argument(context, 0, "id")?;
    let options: Unknown = context.get(1)?;
    let id = id
        .parse::<u64>()
        .map_err(|_| invalid("invalid environment ID"))?;
    let startup = starting()
        .remove(&id)
        .ok_or_else(|| invalid("the environment has already started"))?;

    let options = crate::convert::object(options)?;
    let bootstrap = Bootstrap {
        invoke: crate::convert::property(env, &options, "invoke")?,
        shutdown: crate::convert::property(env, &options, "shutdown")?,
        finish: crate::convert::property(env, &options, "finish")?,
    };
    let executor = Executor::new(env)?;
    let host = Rc::new(Host::new(
        startup.resources,
        startup.runtime,
        executor.clone(),
        bootstrap,
    ));
    env.set_instance_data(host.clone(), (), |_| {})?;

    let mut kotoconn = Object::new(env)?;
    crate::host::install(env, &mut kotoconn, &host)?;

    let mut internal = Object::new(env)?;
    let api = API.clone().map_err(invalid)?;
    internal.set_named_property("api", api.into_js(env)?)?;
    add(env, &mut internal, "transpile", |env, context| {
        let path: String = crate::api::argument(context, 0, "path")?;
        let source: String = crate::api::argument(context, 1, "source")?;
        let code = kotoconn_typescript::transpile(&path, &source)
            .map_err(|error| invalid(error.to_string()))?;
        Ok(code.into_js(env)?.raw())
    })?;

    let ready = startup.ready;
    add(env, &mut internal, "ready", move |env, context| {
        let failure: Option<String> = crate::api::argument(context, 0, "failure")?;
        ready.send_if_modified(|ready| {
            let unset = ready.is_none();
            if unset {
                *ready = Some(
                    failure
                        .clone()
                        .map_or(Ok(()), |failure| Err(Error(failure))),
                );
            }
            unset
        });
        Ok(Undefined.into_js(env)?.raw())
    })?;

    let settling = host.clone();
    add(env, &mut internal, "settle", move |env, context| {
        let call: f64 = crate::api::argument(context, 0, "call")?;
        let fulfilled: bool = crate::api::argument(context, 1, "fulfilled")?;
        let value = context.get::<Unknown>(2)?;
        let result = if fulfilled {
            Ok(value)
        } else {
            Err(String::from_js(env, value)?)
        };
        settling.settle(env, call as u64, result);
        Ok(Undefined.into_js(env)?.raw())
    })?;

    add(env, &mut internal, "report", |env, context| {
        let kind: String = crate::api::argument(context, 0, "kind")?;
        let reason: String = crate::api::argument(context, 1, "reason")?;
        match kind.as_str() {
            "rejection" => tracing::warn!(target: "policy", %reason, "unhandled promise rejection"),
            "exception" => tracing::error!(target: "policy", %reason, "uncaught exception"),
            _ => tracing::error!(error = %reason, "shutdown hook failed"),
        }
        Ok(Undefined.into_js(env)?.raw())
    })?;

    let counting = host.clone();
    add(env, &mut internal, "creations_pending", move |env, _| {
        Ok((counting.creations_pending() as f64).into_js(env)?.raw())
    })?;

    let waiting = host.clone();
    add(
        env,
        &mut internal,
        "on_creations_settled",
        move |env, context| {
            let callback: Callback = crate::api::argument(context, 0, "callback")?;
            waiting.on_creations_settled(env, callback)?;
            Ok(Undefined.into_js(env)?.raw())
        },
    )?;

    let hooks = host.clone();
    add(env, &mut internal, "next_shutdown_hook", move |env, _| {
        Ok(hooks.next_shutdown_hook(env)?.raw())
    })?;

    let mut processes = Object::new(env)?;
    for (name, action) in [
        ("started", Host::program_started as fn(&Host, i32)),
        ("exited", Host::program_exited),
        ("kill", Host::kill_program),
    ] {
        let host = host.clone();
        add(env, &mut processes, name, move |env, context| {
            // A program that failed to spawn has no process ID.
            let pid: Option<f64> = crate::api::argument(context, 0, "pid")?;
            if let Some(pid) =
                pid.filter(|pid| pid.fract() == 0.0 && *pid >= 1.0 && *pid <= f64::from(i32::MAX))
            {
                action(&host, pid as i32);
            }
            Ok(Undefined.into_js(env)?.raw())
        })?;
    }
    internal.set_named_property("processes", processes)?;

    let mut started = Object::new(env)?;
    started.set_named_property("kotoconn", kotoconn)?;
    started.set_named_property("internal", internal)?;

    startup.executor.send_replace(Some(executor));
    Ok(started.into_unknown(env)?.raw())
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
