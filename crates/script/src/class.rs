//! Per-environment native classes: Node-API registration, wrapping, and TypeScript
//! declarations from one member list.

use crate::convert::{IntoJs, Result, invalid};
use crate::host::Host;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{FromNapiValue, Function, FunctionRef, ToNapiValue, Unknown},
    sys,
};
use std::{
    any::{Any, TypeId},
    cell::Cell,
    collections::HashMap,
    ffi::{CString, c_void},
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

pub(crate) trait NativeClass: Clone + 'static {
    const NAME: &'static str;
    const TAG: sys::napi_type_tag;

    fn properties() -> Vec<PropertySpec>;

    fn ts_declaration(cfg: &ts_rs::Config) -> String;
}

/// Registered class constructors for one Node.js environment.
pub(crate) struct Classes {
    constructors: HashMap<TypeId, FunctionRef<(), ()>>,
    constructing: Cell<bool>,
}

impl Classes {
    pub fn new() -> Self {
        Self {
            constructors: HashMap::new(),
            constructing: Cell::new(false),
        }
    }

    /// Defines `T`'s class in `env`, stores its constructor reference, and returns
    /// the constructor value in the current handle scope.
    pub fn define<'env, T: NativeClass>(&mut self, env: &'env Env) -> Result<Unknown<'env>> {
        let class_name = CString::new(T::NAME).map_err(|_| invalid("invalid class name"))?;
        let properties = T::properties();
        let names = properties
            .iter()
            .map(|prop| {
                CString::new(prop.js_name.as_str()).map_err(|_| invalid("invalid property"))
            })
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
        // live for the entire `napi_define_class` call; `constructor` is a valid output slot.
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
        self.constructors.insert(TypeId::of::<T>(), reference);

        // SAFETY: `constructor` is still live in the current handle scope.
        Ok(unsafe { Unknown::from_raw_unchecked(env.raw(), constructor) })
    }

    pub fn take_constructing(&self) -> bool {
        self.constructing.replace(false)
    }

    fn begin_construct(&self) -> ConstructGuard<'_> {
        self.constructing.set(true);
        ConstructGuard(&self.constructing)
    }
}

struct ConstructGuard<'a>(&'a Cell<bool>);

impl Drop for ConstructGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Wraps `value` into a fresh JS instance of native class `T`.
pub(crate) fn wrap<'env, T: NativeClass>(env: &'env Env, value: T) -> Result<Unknown<'env>> {
    let host = Host::get(env)?;
    let ctor = host
        .classes
        .constructors
        .get(&TypeId::of::<T>())
        .ok_or_else(|| invalid(format!("native class {} is not registered", T::NAME)))?
        .borrow_back(env)?;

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

/// Clones the wrapped native value from `value`, rejecting any other JS value.
pub(crate) fn unwrap_clone<T: NativeClass>(env: &Env, value: Unknown<'_>) -> Result<T> {
    // SAFETY: `value` lives for this call in `env` and we clone before returning.
    Ok(unsafe { unwrap_ptr::<T>(env, value.raw())? }.clone())
}

/// Dispatches a Node-API getter or method callback for `T`, unwrapping `this`, converting
/// the return value, and throwing any error as a JS exception.
///
/// # Safety
/// Must be called from a Node-API callback with its live `raw_env` and `info`.
pub(crate) unsafe fn invoke<T: NativeClass, const N: usize, R: IntoJs>(
    raw_env: sys::napi_env,
    info: sys::napi_callback_info,
    body: impl FnOnce(&T, &Env, usize, &[sys::napi_value; N]) -> Result<R>,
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
        // SAFETY: `this` stays rooted for this callback and `T` is never mutated through `&T`.
        let value = unsafe { unwrap_ptr::<T>(&env, this)? };
        body(value, &env, argc, &argv)?
            .into_js(&env)
            .map(|v| v.raw())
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

/// Converts positional argument `index` from a callback's `argv`, treating missing arguments
/// as `undefined`.
///
/// # Safety
/// Every element `argv[..argc.min(argv.len())]` must be a live `napi_value` in `env`.
pub(crate) unsafe fn cb_arg<T: crate::convert::FromJs>(
    env: &Env,
    argc: usize,
    argv: &[sys::napi_value],
    index: usize,
    name: &str,
) -> Result<T> {
    let value = if index < argc {
        // SAFETY: caller guarantees `argv[index]` is live in `env` for `index < argc`.
        unsafe { Unknown::from_raw_unchecked(env.raw(), argv[index]) }
    } else {
        ().into_unknown(env)?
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

fn throw(env: &Env, error: napi::Error) -> sys::napi_value {
    let mut pending = false;
    // SAFETY: `env` is active on this thread and `pending` is a valid output slot.
    let checked = unsafe { sys::napi_is_exception_pending(env.raw(), &mut pending) };
    if checked != sys::Status::napi_ok || !pending {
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

        match Host::get(&env) {
            Ok(host) if host.classes.take_constructing() => Ok(this),
            _ => Err(invalid("native values cannot be constructed directly")),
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
        #[allow(unused_mut)]
        let mut props = Vec::new();
        $crate::class::class_members!(@push_props $inner, props; $($items)*);
        props
    }};

    (@ts $cfg:ident; $($items:tt)*) => {{
        #[allow(unused_mut)]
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
            #[allow(unused_variables)]
            fn run($this: &$inner, $env: &napi::Env $(, $arg: $ty)*) -> $crate::convert::Result<$ret> $body
            const ARGC: usize = 0 $(+ { let _ = stringify!($arg); 1 })*;
            // SAFETY: Node-API invokes `callback` with live `raw_env` and `info`.
            unsafe {
                $crate::class::invoke::<$inner, ARGC, $ret>(raw_env, info, |value, env, _argc, _argv| {
                    let mut _index = 0usize;
                    $(
                        let $arg: $ty = $crate::class::cb_arg(env, _argc, _argv, _index, stringify!($arg))?;
                        _index += 1;
                    )*
                    run(value, env $(, $arg)*)
                })
            }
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
            <$ret as ts_rs::TS>::name($cfg),
        ));
        $crate::class::class_members!(@push_ts $cfg, $members; $($rest)*);
    };

    (@push_ts $cfg:ident, $members:ident;
        $(#[doc = $doc:literal])*
        fn $name:ident $(as $alias:ident)? ($this:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {{
        let args: Vec<String> = vec![$(
            <$ty as $crate::convert::Param>::ts_param(stringify!($arg), $cfg)
        ),*];
        $members.push(format!(
            "{}{}({}): {};",
            $crate::class::format_jsdoc(&[$($doc),*]),
            $crate::class::class_members!(@js_name $name $(as $alias)?),
            args.join(", "),
            <$ret as ts_rs::TS>::name($cfg),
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

            #[allow(unused_variables)]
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

        impl $crate::convert::FromJs for $inner {
            fn from_js(env: &napi::Env, value: napi::bindgen_prelude::Unknown<'_>) -> $crate::convert::Result<Self> {
                $crate::class::unwrap_clone::<$inner>(env, value)
            }
        }

        impl $crate::convert::IntoJs for $inner {
            fn into_js(self, env: &napi::Env) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'_>> {
                $crate::class::wrap::<$inner>(env, self)
            }
        }
    };
}

pub(crate) use {class_members, native_class};
