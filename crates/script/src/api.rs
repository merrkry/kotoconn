//! Declares the native API objects: JavaScript bindings and TypeScript declarations
//! from one list, with automatic `snake_case` to `camelCase` conversion so names and
//! signatures cannot drift apart.

use crate::convert::{FromJs, IntoJs, Result, camel_case, within};
use napi::{
    Env, JsValue,
    bindgen_prelude::{FunctionCallContext, ToNapiValue, Unknown},
    sys,
};
use std::marker::PhantomData;
use ts_rs::TS;

/// Each listed function receives the environment's host and `Env`, then its
/// arguments, converted in order. A missing argument converts from `undefined`.
/// `fn name(args) -> Ret = expr;` defines a pure function returning `Ok(expr)`.
macro_rules! api {
    (
        exports ($install:ident, $declaration:ident) {
            $($items:tt)*
        }
    ) => {
        crate::api::api_normalize!(@collect
            [exports ($install, $declaration)]
            []
            $($items)*
        );
    };
    (
        interface $interface:ident ($install:ident, $declaration:ident) {
            $($items:tt)*
        }
    ) => {
        crate::api::api_normalize!(@collect
            [interface $interface ($install, $declaration)]
            []
            $($items)*
        );
    };
}

macro_rules! api_normalize {
    (
        @collect [$($header:tt)+]
        [$($out:tt)*]
        fn $name:ident($host:ident, $env:ident $(, $arg:ident: $ty:ty)* $(,)?) -> $ret:ty $body:block
        $($rest:tt)*
    ) => {
        crate::api::api_normalize!(@collect
            [$($header)+]
            [$($out)* fn $name($host, $env $(, $arg: $ty)*) -> $ret $body]
            $($rest)*
        );
    };
    (
        @collect [$($header:tt)+]
        [$($out:tt)*]
        fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $ret:ty = $expr:expr;
        $($rest:tt)*
    ) => {
        crate::api::api_normalize!(@collect
            [$($header)+]
            [$($out)* fn $name(_host, _env $(, $arg: $ty)*) -> $ret { Ok($expr) }]
            $($rest)*
        );
    };
    (
        @collect [exports ($install:ident, $declaration:ident)]
        [$(fn $name:ident($host:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block)*]
    ) => {
        crate::api::api_install!($install {
            $(fn $name($host, $env $(, $arg: $ty)*) -> $ret $body)*
        });

        pub(crate) fn $declaration(cfg: &ts_rs::Config) -> String {
            let functions: Vec<String> = vec![$({
                let args: Vec<String> = vec![$(
                    <$ty as $crate::convert::Param>::ts_param(stringify!($arg), cfg)
                ),*];
                format!(
                    "export declare function {}({}): {};",
                    $crate::convert::camel_case(stringify!($name)),
                    args.join(", "),
                    <$ret as ts_rs::TS>::name(cfg),
                )
            }),*];

            format!("{}\n", functions.join("\n"))
        }
    };
    (
        @collect [interface $interface:ident ($install:ident, $declaration:ident)]
        [$(fn $name:ident($host:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block)*]
    ) => {
        crate::api::api_install!($install {
            $(fn $name($host, $env $(, $arg: $ty)*) -> $ret $body)*
        });

        pub(crate) fn $declaration(cfg: &ts_rs::Config) -> String {
            let methods: Vec<String> = vec![$({
                let args: Vec<String> = vec![$(
                    <$ty as $crate::convert::Param>::ts_param(stringify!($arg), cfg)
                ),*];
                format!(
                    "{}({}): {};",
                    $crate::convert::camel_case(stringify!($name)),
                    args.join(", "),
                    <$ret as ts_rs::TS>::name(cfg),
                )
            }),*];

            format!("export interface {} {{\n  {}\n}}\n", stringify!($interface), methods.join("\n  "))
        }
    };
}

macro_rules! api_install {
    (
        $install:ident {
            $(fn $name:ident($host:ident, $env:ident $(, $arg:ident: $ty:ty)*) -> $ret:ty $body:block)*
        }
    ) => {
        /// Adds the functions to `object`, bound to `host`.
        pub(crate) fn $install(
            env: &napi::Env,
            object: &mut napi::bindgen_prelude::Object<'_>,
            host: &std::rc::Rc<Host>,
        ) -> crate::convert::Result<()> {
            $({
                let host = host.clone();
                let js_name = $crate::convert::camel_case(stringify!($name));
                let function = env.create_function_from_closure::<(), napi::sys::napi_value, _>(
                    &js_name,
                    move |context| {
                        #[allow(unused_variables)]
                        fn $name($host: &Host, $env: &napi::Env $(, $arg: $ty)*) -> crate::convert::Result<$ret> $body

                        let mut _index = 0;
                        $(
                            let $arg: $ty = crate::api::argument(&context, _index, stringify!($arg))?;
                            _index += 1;
                        )*
                        let env: &napi::Env = &*context.env;
                        let result = $name(&host, env $(, $arg)*)?;
                        crate::api::returned(env, result)
                    },
                )?;
                napi::bindgen_prelude::JsObjectValue::set_named_property(object, &js_name, function)?;
            })*
            Ok(())
        }
    };
}

pub(crate) use api;
pub(crate) use api_install;
pub(crate) use api_normalize;

pub(crate) fn argument<T: FromJs>(
    context: &FunctionCallContext<'_>,
    index: usize,
    name: &str,
) -> Result<T> {
    let env: &Env = &*context.env;
    let value = if index < context.length() {
        context.get::<Unknown>(index)?
    } else {
        ().into_unknown(env)?
    };
    T::from_js(env, value).map_err(|error| within(&camel_case(name), error))
}

pub(crate) fn returned(env: &Env, value: impl IntoJs) -> Result<sys::napi_value> {
    Ok(value.into_js(env)?.raw())
}

/// The result of a method that returns no value.
pub(crate) struct Void;

impl TS for Void {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "void".into()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl IntoJs for Void {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        crate::convert::Undefined.into_js(env)
    }
}

/// A promise for native work that started when the method was called.
pub(crate) struct Started<T> {
    promise: sys::napi_value,
    marker: PhantomData<fn() -> T>,
}

impl<T> Started<T> {
    /// `promise` must belong to the current handle scope, and resolve to a `T`.
    pub fn new(promise: Unknown<'_>) -> Self {
        Self {
            promise: promise.raw(),
            marker: PhantomData,
        }
    }
}

impl<T: TS> TS for Started<T> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(cfg: &ts_rs::Config) -> String {
        format!("Promise<{}>", T::name(cfg))
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl<T> IntoJs for Started<T> {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        // SAFETY: `new` requires the promise to live in the current handle scope, which
        // outlives the native call that returns it.
        Ok(unsafe { Unknown::from_raw_unchecked(env.raw(), self.promise) })
    }
}
