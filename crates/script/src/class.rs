//! Per-environment native classes: Node-API registration, wrapping, and TypeScript
//! declarations from one member list.

use crate::convert::{Result, invalid};
use crate::host::Host;
use crate::native::Classes;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{FromNapiValue, Function, FunctionRef, ToNapiValue, Unknown},
    sys,
};
use std::{
    any::Any,
    ffi::{CString, c_void},
    mem::MaybeUninit,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
};

/// Deterministic 128-bit FNV-1a type tag for a native class name.
pub(crate) const fn type_tag(name: &str) -> sys::napi_type_tag {
    const OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let bytes = name.as_bytes();
    let mut hash = OFFSET;
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u128;
        hash = hash.wrapping_mul(PRIME);
        index += 1;
    }
    sys::napi_type_tag {
        lower: hash as u64,
        upper: (hash >> 64) as u64,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PropertyKind {
    Getter,
    Method,
}

pub(crate) struct PropertySpec {
    pub js_name: String,
    pub kind: PropertyKind,
    pub callback: unsafe extern "C" fn(sys::napi_env, sys::napi_callback_info) -> sys::napi_value,
}

pub(crate) trait NativeClass: 'static {
    const NAME: &'static str;
    const TAG: sys::napi_type_tag;

    fn properties() -> Vec<PropertySpec>;

    fn ts_declaration(cfg: &ts_rs::Config) -> String;
}

pub(crate) trait RegisteredClass: NativeClass {
    fn constructor(classes: &Classes) -> &FunctionRef<(), ()>;
}

pub(crate) struct FunctionSpec {
    pub js_name: String,
    pub callback: unsafe extern "C" fn(sys::napi_env, sys::napi_callback_info) -> sys::napi_value,
}

/// Defines enumerable function properties on `object` without allocating per-function JS closures.
pub(crate) fn define_functions(
    env: &Env,
    object: &mut napi::bindgen_prelude::Object<'_>,
    specs: &[FunctionSpec],
) -> Result<()> {
    let names = specs
        .iter()
        .map(|spec| CString::new(spec.js_name.as_str()).map_err(|_| invalid("invalid property")))
        .collect::<Result<Vec<_>>>()?;
    let descriptors = specs
        .iter()
        .zip(&names)
        .map(|(spec, name)| sys::napi_property_descriptor {
            utf8name: name.as_ptr(),
            name: ptr::null_mut(),
            method: Some(spec.callback),
            getter: None,
            setter: None,
            value: ptr::null_mut(),
            attributes: sys::PropertyAttributes::writable
                | sys::PropertyAttributes::enumerable
                | sys::PropertyAttributes::configurable,
            data: ptr::null_mut(),
        })
        .collect::<Vec<_>>();

    // SAFETY: `env` and `object` are live on this thread; `names` and `descriptors` live
    // for the entire `napi_define_properties` call.
    check(unsafe {
        sys::napi_define_properties(
            env.raw(),
            object.raw(),
            descriptors.len(),
            descriptors.as_ptr(),
        )
    })
}

/// Dispatches a Node-API standalone function callback, converting errors into JS exceptions.
///
/// # Safety
/// Must be called from a Node-API callback with its live `raw_env` and `info`.
pub(crate) unsafe fn invoke_function<const N: usize>(
    raw_env: sys::napi_env,
    info: sys::napi_callback_info,
    body: impl for<'env> FnOnce(&'env Env, &[Unknown<'env>]) -> Result<Unknown<'env>>,
) -> sys::napi_value {
    let env = Env::from_raw(raw_env);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut argc = N;
        let mut argv = [ptr::null_mut(); N];
        // SAFETY: caller passes live `raw_env` and `info`; `argv` has capacity `N`.
        check(unsafe {
            sys::napi_get_cb_info(
                raw_env,
                info,
                &mut argc,
                if N == 0 {
                    ptr::null_mut()
                } else {
                    argv.as_mut_ptr()
                },
                ptr::null_mut(),
                ptr::null_mut(),
            )
        })?;
        let argc = argc.min(N);
        let mut args = [MaybeUninit::<Unknown<'_>>::uninit(); N];
        for (slot, &raw) in args[..argc].iter_mut().zip(&argv[..argc]) {
            // SAFETY: `napi_get_cb_info` populated `argv[..argc]` with live values in `env`.
            slot.write(unsafe { Unknown::from_raw_unchecked(raw_env, raw) });
        }
        // SAFETY: the loop above initialized every element of `args[..argc]`.
        let args = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<Unknown<'_>>(), argc) };
        body(&env, args).map(|v| v.raw())
    }));
    match result {
        Ok(Ok(raw)) => raw,
        Ok(Err(error)) => throw(&env, error),
        Err(payload) => throw(
            &env,
            napi::Error::new(
                napi::Status::GenericFailure,
                format!("native callback panicked: {}", panic_message(&*payload)),
            ),
        ),
    }
}

/// Defines `T`'s class in `env` and returns its persistent constructor reference and
/// constructor value in the current handle scope.
pub(crate) fn define_class<'env, T: NativeClass>(
    env: &'env Env,
) -> Result<(FunctionRef<(), ()>, Unknown<'env>)> {
    let class_name = CString::new(T::NAME).map_err(|_| invalid("invalid class name"))?;
    let properties = T::properties();
    let names = properties
        .iter()
        .map(|prop| CString::new(prop.js_name.as_str()).map_err(|_| invalid("invalid property")))
        .collect::<Result<Vec<_>>>()?;
    let descriptors = properties
        .iter()
        .zip(&names)
        .map(|(prop, name)| {
            let (getter, method, attributes) = match prop.kind {
                PropertyKind::Getter => (
                    Some(prop.callback),
                    None,
                    sys::PropertyAttributes::configurable,
                ),
                PropertyKind::Method => (
                    None,
                    Some(prop.callback),
                    sys::PropertyAttributes::writable | sys::PropertyAttributes::configurable,
                ),
            };
            sys::napi_property_descriptor {
                utf8name: name.as_ptr(),
                name: ptr::null_mut(),
                method,
                getter,
                setter: None,
                value: ptr::null_mut(),
                attributes,
                data: ptr::null_mut(),
            }
        })
        .collect::<Vec<_>>();

    let mut constructor = ptr::null_mut();
    // SAFETY: `env` is active on this thread; `class_name`, `names`, and `descriptors`
    // live for the entire `napi_define_class` call.
    check(unsafe {
        sys::napi_define_class(
            env.raw(),
            class_name.as_ptr(),
            T::NAME.len() as isize,
            Some(construct),
            ptr::null_mut(),
            descriptors.len(),
            descriptors.as_ptr(),
            &mut constructor,
        )
    })?;

    // SAFETY: `napi_define_class` returned a constructor function in the current handle scope.
    let value = unsafe { Unknown::from_raw_unchecked(env.raw(), constructor) };
    let reference = Function::<(), ()>::from_unknown(value)?.create_ref()?;

    // SAFETY: `constructor` is still live in the current handle scope.
    let ctor = unsafe { Unknown::from_raw_unchecked(env.raw(), constructor) };
    Ok((reference, ctor))
}

pub(crate) struct ConstructGuard<'a>(&'a std::cell::Cell<bool>);

impl<'a> ConstructGuard<'a> {
    pub fn enter(constructing: &'a std::cell::Cell<bool>) -> Self {
        constructing.set(true);
        Self(constructing)
    }
}

impl Drop for ConstructGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Wraps `value` into a fresh JS instance of native class `T`.
pub(crate) fn wrap<'env, T: RegisteredClass>(env: &'env Env, value: T) -> Result<Unknown<'env>> {
    let host = Host::get(env)?;
    let ctor = T::constructor(&host.classes).borrow_back(env)?;

    let mut instance = ptr::null_mut();
    let status = {
        let _guard = host.classes.begin_construct();
        // SAFETY: `ctor` is a live constructor function in `env` and `instance` is a valid out ptr.
        unsafe { sys::napi_new_instance(env.raw(), ctor.raw(), 0, ptr::null(), &mut instance) }
    };
    check(status)?;

    let boxed = Box::into_raw(Box::new(value));
    // SAFETY: `instance` is a freshly constructed JS object in `env`; `boxed` is heap-allocated
    // and freed by `finalize::<T>` once Node-API destroys the wrapper.
    let wrap_status = unsafe {
        sys::napi_wrap(
            env.raw(),
            instance,
            boxed.cast(),
            Some(finalize::<T>),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if wrap_status != sys::Status::napi_ok {
        // SAFETY: `napi_wrap` failed, so ownership of `boxed` never transferred to Node-API.
        drop(unsafe { Box::from_raw(boxed) });
        check(wrap_status)?;
    }

    // SAFETY: `instance` is a live object in `env` and `T::TAG` is a valid type tag.
    check(unsafe { sys::napi_type_tag_object(env.raw(), instance, &T::TAG) })?;

    // SAFETY: `instance` lives in the current handle scope of `env`.
    Ok(unsafe { Unknown::from_raw_unchecked(env.raw(), instance) })
}

/// Borrows the wrapped native value from `value` for the duration of `f`.
pub(crate) fn unwrap_with<T: NativeClass, R>(
    env: &Env,
    value: Unknown<'_>,
    f: impl FnOnce(&T) -> R,
) -> Result<R> {
    // SAFETY: `value` lives for this call in `env` and the borrowed `&T` does not escape `f`.
    let inner = unsafe { unwrap_ptr::<T>(env, value.raw())? };
    Ok(f(inner))
}

/// Clones the wrapped native value from `value`, rejecting any other JS value.
pub(crate) fn unwrap_clone<T: NativeClass + Clone>(env: &Env, value: Unknown<'_>) -> Result<T> {
    unwrap_with(env, value, Clone::clone)
}

/// Dispatches a Node-API getter or method callback for `T`, unwrapping `this`, converting
/// the return value, and throwing any error as a JS exception.
///
/// # Safety
/// Must be called from a Node-API callback with its live `raw_env` and `info`.
pub(crate) unsafe fn invoke<T: NativeClass, const N: usize>(
    raw_env: sys::napi_env,
    info: sys::napi_callback_info,
    body: impl for<'env> FnOnce(&T, &'env Env, &[Unknown<'env>]) -> Result<Unknown<'env>>,
) -> sys::napi_value {
    let env = Env::from_raw(raw_env);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut argc = N;
        let mut argv = [ptr::null_mut(); N];
        let mut this = ptr::null_mut();
        // SAFETY: caller passes live `raw_env` and `info`; `argv` has capacity `N`.
        check(unsafe {
            sys::napi_get_cb_info(
                raw_env,
                info,
                &mut argc,
                if N == 0 {
                    ptr::null_mut()
                } else {
                    argv.as_mut_ptr()
                },
                &mut this,
                ptr::null_mut(),
            )
        })?;
        // Node-API writes the actual passed argument count into `argc`, which may exceed `N`.
        let argc = argc.min(N);
        let mut args = [MaybeUninit::<Unknown<'_>>::uninit(); N];
        for (slot, &raw) in args[..argc].iter_mut().zip(&argv[..argc]) {
            // SAFETY: `napi_get_cb_info` populated `argv[..argc]` with live values in `env`.
            slot.write(unsafe { Unknown::from_raw_unchecked(raw_env, raw) });
        }
        // SAFETY: the loop above initialized every element of `args[..argc]`.
        let args = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<Unknown<'_>>(), argc) };
        // SAFETY: `this` stays rooted for this callback and `T` is never mutated through `&T`.
        let value = unsafe { unwrap_ptr::<T>(&env, this)? };
        body(value, &env, args).map(|v| v.raw())
    }));
    match result {
        Ok(Ok(raw)) => raw,
        Ok(Err(error)) => throw(&env, error),
        Err(payload) => throw(
            &env,
            napi::Error::new(
                napi::Status::GenericFailure,
                format!("native callback panicked: {}", panic_message(&*payload)),
            ),
        ),
    }
}

/// Converts positional argument `index` from a callback's `args`, treating missing arguments
/// as `undefined`.
pub(crate) fn cb_arg<'env, T: crate::convert::FromJs<'env>>(
    env: &'env Env,
    args: &[Unknown<'env>],
    index: usize,
    name: &str,
) -> Result<T> {
    let value = match args.get(index) {
        Some(&value) => value,
        None => ().into_unknown(env)?,
    };
    T::from_js(env, value)
        .map_err(|error| crate::convert::within(&crate::convert::camel_case(name), error))
}

pub(crate) fn format_jsdoc(lines: &[&str]) -> String {
    let trimmed: Vec<&str> = lines.iter().map(|line| line.trim()).collect();
    match trimmed.as_slice() {
        [] => String::new(),
        [single] => format!("/** {single} */\n  "),
        many => {
            let body = many
                .iter()
                .map(|line| format!("   * {line}"))
                .collect::<Vec<_>>()
                .join("\n");
            format!("/**\n{body}\n   */\n  ")
        }
    }
}

/// Unwraps the native `T` stored inside a tagged JS object.
///
/// # Safety
/// `raw` must be a valid `napi_value` in `env` that stays rooted for the returned
/// reference's lifetime, and no mutable reference to the wrapped `T` may exist during it.
unsafe fn unwrap_ptr<T: NativeClass>(env: &Env, raw: sys::napi_value) -> Result<&T> {
    let expected = || invalid(format!("expected {}", T::NAME));

    // SAFETY: `raw` is a valid value in `env`.
    let value = unsafe { Unknown::from_raw_unchecked(env.raw(), raw) };
    if value.get_type()? != ValueType::Object {
        return Err(expected());
    }

    let mut matched = false;
    // SAFETY: `raw` is verified to be an object in `env`; `T::TAG` and `matched` are valid.
    let status = unsafe { sys::napi_check_object_type_tag(env.raw(), raw, &T::TAG, &mut matched) };
    if status != sys::Status::napi_ok || !matched {
        return Err(expected());
    }

    let mut wrapped = ptr::null_mut();
    // SAFETY: `raw` is a tagged object of class `T` in `env`.
    let status = unsafe { sys::napi_unwrap(env.raw(), raw, &mut wrapped) };
    if status != sys::Status::napi_ok || wrapped.is_null() {
        return Err(expected());
    }

    // SAFETY: only objects wrapped with `Box<T>` in `wrap::<T>` carry `T::TAG`.
    Ok(unsafe { &*wrapped.cast::<T>() })
}

/// Returns whether a JavaScript exception is currently pending on `env`.
pub(crate) fn is_exception_pending(env: &Env) -> bool {
    let mut pending = false;
    // SAFETY: `env` is active on this thread and `pending` is a valid output slot.
    let status = unsafe { sys::napi_is_exception_pending(env.raw(), &mut pending) };
    status == sys::Status::napi_ok && pending
}

/// If a JavaScript exception is pending on `env`, clears and returns it.
pub(crate) fn take_pending_exception<'env>(env: &'env Env) -> Option<Unknown<'env>> {
    if !is_exception_pending(env) {
        return None;
    }
    let mut exception = ptr::null_mut();
    // SAFETY: `env` is active on this thread and has a pending exception.
    let status = unsafe { sys::napi_get_and_clear_last_exception(env.raw(), &mut exception) };
    if status != sys::Status::napi_ok || exception.is_null() {
        return None;
    }
    // SAFETY: `napi_get_and_clear_last_exception` returned a live value in the current handle scope.
    Some(unsafe { Unknown::from_raw_unchecked(env.raw(), exception) })
}

fn throw(env: &Env, error: napi::Error) -> sys::napi_value {
    if !is_exception_pending(env) {
        match env.create_error(error) {
            Ok(js_error) => {
                // SAFETY: `js_error` is a newly created Error object in `env`.
                let _ = unsafe { sys::napi_throw(env.raw(), js_error.raw()) };
            }
            Err(fallback) => {
                let _ = env.throw_error(&fallback.reason, None);
            }
        }
    }
    ptr::null_mut()
}

unsafe extern "C" fn construct(
    raw_env: sys::napi_env,
    info: sys::napi_callback_info,
) -> sys::napi_value {
    let env = Env::from_raw(raw_env);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut this = ptr::null_mut();
        // SAFETY: Node-API invokes `construct` with valid `raw_env` and `info`.
        let status = unsafe {
            sys::napi_get_cb_info(
                raw_env,
                info,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut this,
                ptr::null_mut(),
            )
        };
        if status != sys::Status::napi_ok {
            return Err(invalid("failed to construct native value"));
        }

        let allowed = Host::with_sync(&env, |host| Ok(host.classes.take_constructing()))?;
        if allowed {
            Ok(this)
        } else {
            Err(invalid("native values cannot be constructed directly"))
        }
    }));
    match result {
        Ok(Ok(this)) => this,
        Ok(Err(error)) => throw(&env, error),
        Err(payload) => throw(
            &env,
            napi::Error::new(
                napi::Status::GenericFailure,
                format!("native constructor panicked: {}", panic_message(&*payload)),
            ),
        ),
    }
}

unsafe extern "C" fn finalize<T>(_env: sys::napi_env, data: *mut c_void, _hint: *mut c_void) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `data` came from `Box::into_raw(Box::new(value))` in `wrap::<T>`.
        drop(unsafe { Box::from_raw(data.cast::<T>()) });
    }));
    if let Err(payload) = result {
        tracing::error!(
            class = std::any::type_name::<T>(),
            panic = %panic_message(&*payload),
            "native finalizer panicked"
        );
    }
}

pub(crate) fn check(status: sys::napi_status) -> Result<()> {
    match status {
        sys::Status::napi_ok => Ok(()),
        status => Err(napi::Error::new(
            napi::Status::from(status),
            "Node-API call failed",
        )),
    }
}

pub(crate) fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic payload".to_owned()
    }
}

/// Emits both Node-API `PropertySpec` entries and TypeScript member strings from one
/// getter/method list.
macro_rules! class_members {
    (@props $inner:ty; $($items:tt)*) => {{
        #[allow(
            clippy::allow_attributes,
            unused_mut,
            reason = "macro expands for classes with zero members"
        )]
        let mut props = Vec::new();
        $crate::class::class_members!(@push_props $inner, props; $($items)*);
        props
    }};

    (@ts $cfg:ident; $($items:tt)*) => {{
        #[allow(
            clippy::allow_attributes,
            unused_mut,
            reason = "macro expands for classes with zero members"
        )]
        let mut members: Vec<String> = Vec::new();
        $crate::class::class_members!(@push_ts $cfg, members; $($items)*);
        members
    }};

    (@push_props $inner:ty, $props:ident;) => {};

    (@push_props $inner:ty, $props:ident;
        $(#[doc = $doc:literal])*
        $(#[ts($ts_attr:ident)])?
        get $name:ident $(as $alias:ident)? ($this:ident, $env:ident) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {
        $crate::class::class_members!(
            @push_one $inner, $props, Getter,
            $name $(as $alias)? ($this, $env) -> $ret $body
        );
        $crate::class::class_members!(@push_props $inner, $props; $($rest)*);
    };

    (@push_props $inner:ty, $props:ident;
        $(#[doc = $doc:literal])*
        $(#[ts($ts_attr:ident)])?
        fn $name:ident $(as $alias:ident)? ($this:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {
        $crate::class::class_members!(
            @push_one $inner, $props, Method,
            $name $(as $alias)? ($this, $env $(, $arg: $ty)*) -> $ret $body
        );
        $crate::class::class_members!(@push_props $inner, $props; $($rest)*);
    };

    (@push_one $inner:ty, $props:ident, $kind:ident,
        $name:ident $(as $alias:ident)? ($this:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block
    ) => {{
        unsafe extern "C" fn callback(
            raw_env: napi::sys::napi_env,
            info: napi::sys::napi_callback_info,
        ) -> napi::sys::napi_value {
            fn dispatch<'env>(
                value: &$inner,
                env: &'env napi::Env,
                _args: &[napi::bindgen_prelude::Unknown<'env>],
            ) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'env>> {
                #[allow(
                    clippy::allow_attributes,
                    unused_variables,
                    clippy::needless_lifetimes,
                    reason = "macro expands for methods whose bodies vary in env/arg usage"
                )]
                fn run<'env>($this: &$inner, $env: &'env napi::Env $(, $arg: $ty)*) -> $crate::convert::Result<$ret> $body
                let mut _index = 0usize;
                $(
                    let $arg: $ty = $crate::class::cb_arg(env, _args, _index, stringify!($arg))?;
                    _index += 1;
                )*
                $crate::convert::IntoJs::into_js(run(value, env $(, $arg)*)?, env)
            }
            const ARGC: usize = 0 $(+ { let _ = stringify!($arg); 1 })*;
            // SAFETY: Node-API invokes `callback` with live `raw_env` and `info`.
            unsafe { $crate::class::invoke::<$inner, ARGC>(raw_env, info, dispatch) }
        }
        $props.push($crate::class::PropertySpec {
            js_name: $crate::class::class_members!(@js_name $name $(as $alias)?),
            kind: $crate::class::PropertyKind::$kind,
            callback,
        });
    }};

    (@push_ts $cfg:ident, $members:ident;) => {};

    (@push_ts $cfg:ident, $members:ident;
        $(#[doc = $doc:literal])* #[ts(skip)]
        get $name:ident $(as $alias:ident)? ($this:ident, $env:ident) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {
        $crate::class::class_members!(@push_ts $cfg, $members; $($rest)*);
    };

    (@push_ts $cfg:ident, $members:ident;
        $(#[doc = $doc:literal])*
        get $name:ident $(as $alias:ident)? ($this:ident, $env:ident) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {
        $members.push(format!(
            "{}readonly {}: {};",
            $crate::class::format_jsdoc(&[$($doc),*]),
            $crate::class::class_members!(@js_name $name $(as $alias)?),
            {
                #[allow(
                clippy::allow_attributes,
                clippy::extra_unused_lifetimes,
                reason = "type in macro expansion may or may not reference 'env"
            )]
                fn _ret<'env>(cfg: &ts_rs::Config) -> String {
                    <$ret as ts_rs::TS>::name(cfg)
                }
                _ret($cfg)
            },
        ));
        $crate::class::class_members!(@push_ts $cfg, $members; $($rest)*);
    };

    (@push_ts $cfg:ident, $members:ident;
        $(#[doc = $doc:literal])*
        fn $name:ident $(as $alias:ident)? ($this:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {{
        let args: Vec<String> = vec![$({
            #[allow(
                clippy::allow_attributes,
                clippy::extra_unused_lifetimes,
                reason = "type in macro expansion may or may not reference 'env"
            )]
            fn _param<'env>(name: &str, cfg: &ts_rs::Config) -> String {
                <$ty as $crate::convert::Param>::ts_param(name, cfg)
            }
            _param(stringify!($arg), $cfg)
        }),*];
        $members.push(format!(
            "{}{}({}): {};",
            $crate::class::format_jsdoc(&[$($doc),*]),
            $crate::class::class_members!(@js_name $name $(as $alias)?),
            args.join(", "),
            {
                #[allow(
                clippy::allow_attributes,
                clippy::extra_unused_lifetimes,
                reason = "type in macro expansion may or may not reference 'env"
            )]
                fn _ret<'env>(cfg: &ts_rs::Config) -> String {
                    <$ret as ts_rs::TS>::name(cfg)
                }
                _ret($cfg)
            },
        ));
        $crate::class::class_members!(@push_ts $cfg, $members; $($rest)*);
    }};

    (@js_name $name:ident as $alias:ident) => { stringify!($alias).to_owned() };
    (@js_name $name:ident) => { $crate::convert::camel_case(stringify!($name)) };
}

/// Defines a native class: its Node-API properties, `FromJs`/`IntoJs` conversions,
/// and TypeScript declaration from one list.
macro_rules! native_class {
    ($js_name:ident ($inner:ty)) => {
        $crate::class::native_class!($js_name($inner) {});
    };

    ($js_name:ident ($inner:ty) $(prefix = $prefix:literal)? { $($items:tt)* }) => {
        impl $crate::class::NativeClass for $inner {
            const NAME: &'static str = stringify!($js_name);
            const TAG: napi::sys::napi_type_tag = $crate::class::type_tag(stringify!($js_name));

            fn properties() -> Vec<$crate::class::PropertySpec> {
                $crate::class::class_members!(@props $inner; $($items)*)
            }

            #[allow(
                clippy::allow_attributes,
                unused_variables,
                reason = "macro expands for classes whose declaration ignores cfg"
            )]
            fn ts_declaration(cfg: &ts_rs::Config) -> String {
                let mut members = $crate::class::class_members!(@ts cfg; $($items)*);
                members.push("readonly __brand: unique symbol;".into());
                let prefix = concat!($($prefix)?);
                if members.len() == 1 && prefix.is_empty() {
                    format!("type {} = {{ readonly __brand: unique symbol }};", stringify!($js_name))
                } else {
                    format!("type {} = {prefix}{{\n  {}\n}};", stringify!($js_name), members.join("\n  "))
                }
            }
        }

        impl<'env> $crate::convert::FromJs<'env> for $inner {
            fn from_js(
                env: &'env napi::Env,
                value: napi::bindgen_prelude::Unknown<'env>,
            ) -> $crate::convert::Result<Self> {
                $crate::class::unwrap_clone::<$inner>(env, value)
            }
        }

        impl<'env> $crate::convert::IntoJs<'env> for $inner {
            fn into_js(
                self,
                env: &'env napi::Env,
            ) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'env>> {
                $crate::class::wrap::<$inner>(env, self)
            }
        }
    };
}

pub(crate) use {class_members, native_class};
