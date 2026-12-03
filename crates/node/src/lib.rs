//! Runs Node.js environments in this process through the embedding shim in `embed.cc`.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr::NonNull,
};

/// Initializes a Node-API module for one environment and returns its exports.
pub type Register = unsafe extern "C" fn(env: *mut c_void, exports: *mut c_void) -> *mut c_void;

/// A Node-API module that environments load with `process._linkedBinding(name)`.
#[derive(Clone, Copy)]
pub struct Binding {
    pub name: &'static CStr,
    pub register: Register,
    pub napi_version: i32,
}

#[derive(Debug, thiserror::Error)]
#[error("{}", .0.join("; "))]
pub struct Error(Vec<String>);

mod ffi {
    use super::*;

    #[repr(C)]
    pub struct Stop {
        _private: [u8; 0],
    }

    pub type Message = extern "C" fn(message: *const c_char, data: *mut c_void);
    pub type Exit = extern "C" fn(code: c_int, data: *mut c_void);

    unsafe extern "C" {
        pub fn kotoconn_node_initialize(on_error: Message, data: *mut c_void) -> bool;
        pub fn kotoconn_node_stop_new() -> *mut Stop;
        pub fn kotoconn_node_stop_free(stop: *mut Stop);
        pub fn kotoconn_node_stop_request(stop: *mut Stop);
        pub fn kotoconn_node_run(
            argv: *const *const c_char,
            argc: usize,
            bootstrap: *const c_char,
            binding_name: *const c_char,
            binding: Register,
            napi_version: i32,
            stop: *mut Stop,
            on_exit: Exit,
            on_error: Message,
            data: *mut c_void,
        ) -> c_int;
    }
}

/// Stops one environment from any thread, including before it starts.
pub struct Stop(NonNull<ffi::Stop>);

// SAFETY: the shim guards the stop state with a mutex, and only `Drop` frees it.
unsafe impl Send for Stop {}
// SAFETY: as above; `request` takes the shim's mutex.
unsafe impl Sync for Stop {}

impl Stop {
    pub fn new() -> Self {
        // SAFETY: allocation has no preconditions.
        let stop = unsafe { ffi::kotoconn_node_stop_new() };
        #[expect(
            clippy::expect_used,
            reason = "kotoconn_node_stop_new allocates with operator new and aborts on OOM"
        )]
        Self(NonNull::new(stop).expect("the shim allocates with operator new"))
    }

    /// Stops the environment once it runs, even while JavaScript executes.
    pub fn request(&self) {
        // SAFETY: `self.0` lives until `Drop`.
        unsafe { ffi::kotoconn_node_stop_request(self.0.as_ptr()) }
    }
}

impl Default for Stop {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Stop {
    fn drop(&mut self) {
        // SAFETY: `run` borrows the handle, so no environment can use it any more.
        unsafe { ffi::kotoconn_node_stop_free(self.0.as_ptr()) }
    }
}

/// Initializes Node.js for this process. Later calls repeat the first result.
pub fn initialize() -> Result<(), Error> {
    let mut errors = Vec::new();
    // SAFETY: `collect` gets `errors` only during this call.
    let initialized = unsafe { ffi::kotoconn_node_initialize(collect, (&raw mut errors).cast()) };
    if initialized {
        Ok(())
    } else {
        Err(Error(errors))
    }
}

/// Runs one environment on the calling thread until its event loop ends or `stop`
/// is requested, and returns the loop's exit code. Each `Stop` handle can be passed
/// to `run` at most once. `args` becomes `process.argv`. `bootstrap` runs as the
/// main CommonJS script. `process.exit()` stops only this environment and reports
/// its code to `on_exit`.
pub fn run<F: FnMut(i32)>(
    args: &[String],
    bootstrap: &str,
    binding: Binding,
    stop: &Stop,
    on_exit: F,
) -> Result<i32, Error> {
    initialize()?;
    let string = |value: &str| CString::new(value).map_err(|error| Error(vec![error.to_string()]));
    let args = args
        .iter()
        .map(|arg| string(arg))
        .collect::<Result<Vec<_>, _>>()?;
    let argv: Vec<*const c_char> = args.iter().map(|arg| arg.as_ptr()).collect();
    let bootstrap = string(bootstrap)?;

    struct State<F> {
        on_exit: F,
        errors: Vec<String>,
        panic: Option<Box<dyn std::any::Any + Send>>,
    }

    extern "C" fn exited<F: FnMut(i32)>(code: c_int, data: *mut c_void) {
        // SAFETY: `data` points to the `State<F>` that outlives `kotoconn_node_run`.
        let state = unsafe { &mut *data.cast::<State<F>>() };
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (state.on_exit)(code)))
        {
            state.panic = Some(payload);
        }
    }

    extern "C" fn failed<F>(message: *const c_char, data: *mut c_void) {
        // SAFETY: `data` points to the `State<F>` that outlives `kotoconn_node_run`.
        let state = unsafe { &mut *data.cast::<State<F>>() };
        collect(message, (&raw mut state.errors).cast());
    }

    let mut state = State {
        on_exit,
        errors: Vec::new(),
        panic: None,
    };
    // SAFETY: the strings and `state` outlive the call, which runs the callbacks only on
    // this thread before it returns. `stop` stays borrowed meanwhile.
    let code = unsafe {
        ffi::kotoconn_node_run(
            argv.as_ptr(),
            argv.len(),
            bootstrap.as_ptr(),
            binding.name.as_ptr(),
            binding.register,
            binding.napi_version,
            stop.0.as_ptr(),
            exited::<F>,
            failed::<F>,
            (&raw mut state).cast(),
        )
    };

    if let Some(payload) = state.panic {
        std::panic::resume_unwind(payload);
    }

    if state.errors.is_empty() {
        Ok(code)
    } else {
        Err(Error(state.errors))
    }
}

extern "C" fn collect(message: *const c_char, data: *mut c_void) {
    // SAFETY: the shim passes a NUL-terminated message valid for this call, and the
    // caller passes its `Vec<String>`.
    let (message, errors) = unsafe { (CStr::from_ptr(message), &mut *data.cast::<Vec<String>>()) };
    errors.push(message.to_string_lossy().into_owned());
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn noop_binding(_env: *mut c_void, exports: *mut c_void) -> *mut c_void {
        exports
    }

    fn test_binding() -> Binding {
        Binding {
            name: c"kotoconn_test",
            register: noop_binding,
            napi_version: 9,
        }
    }

    #[test]
    fn bootstrap_exceptions_and_sync_process_exit_are_reported() {
        let args = vec!["kotoconn".to_owned()];

        let thrown = run(
            &args,
            "throw new Error('bootstrap boom');",
            test_binding(),
            &Stop::new(),
            |_| {},
        )
        .expect_err("throwing bootstrap should fail");
        assert!(thrown.to_string().contains("bootstrap boom"), "{thrown}");

        let syntax = run(&args, "const x = ;", test_binding(), &Stop::new(), |_| {})
            .expect_err("syntax error in bootstrap should fail");
        assert!(syntax.to_string().contains("SyntaxError"), "{syntax}");

        let unprintable = run(
            &args,
            "throw { toString() { throw new Error('inner'); } };",
            test_binding(),
            &Stop::new(),
            |_| {},
        )
        .expect_err("unprintable thrown value should fail");
        assert!(!unprintable.to_string().is_empty(), "{unprintable}");

        let mut exit_code = None;
        let exited = run(
            &args,
            "process.exit(7);",
            test_binding(),
            &Stop::new(),
            |code| exit_code = Some(code),
        );
        assert!(
            exited.is_ok(),
            "process.exit should not be an error: {exited:?}"
        );
        assert_eq!(exit_code, Some(7));

        let stop = Stop::new();
        stop.request();
        let stopped = run(
            &args,
            "throw new Error('should not run');",
            test_binding(),
            &stop,
            |_| panic!("unexpected process.exit"),
        );
        assert!(
            stopped.is_ok(),
            "pre-stopped run should not report error: {stopped:?}"
        );

        let reused = run(&args, "", test_binding(), &stop, |_| {})
            .expect_err("reusing a Stop handle should fail");
        assert!(reused.to_string().contains("already been used"), "{reused}");

        let panicked = std::panic::catch_unwind(|| {
            let _ = run(
                &args,
                "process.exit(9);",
                test_binding(),
                &Stop::new(),
                |code| panic!("exit callback boom {code}"),
            );
        });
        assert!(panicked.is_err(), "panic in on_exit should unwind cleanly");
    }
}
