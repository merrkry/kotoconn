//! Conversions between native policy values and JavaScript values.

use crate::handler::Callback;
use crate::host::Host;
use kotoconn_config as config;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{
        Array, FromNapiValue, JsObjectValue, Object, ToNapiValue, Uint8Array, Unknown,
    },
};
use std::time::Duration;
use ts_rs::TS;

pub(crate) type Result<T> = napi::Result<T>;

pub(crate) const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

/// The error that JavaScript sees for an invalid argument or result.
pub(crate) fn invalid(message: impl Into<String>) -> napi::Error {
    napi::Error::new(napi::Status::InvalidArg, message.into())
}

/// Adds where a conversion failed, such as a property name, to its error.
pub(crate) fn within(context: &str, error: napi::Error) -> napi::Error {
    napi::Error::new(error.status, format!("{context}: {}", error.reason))
}

/// Converts ASCII `snake_case` identifiers to `camelCase`.
/// Identifiers without underscores (such as `toString`) are returned unchanged.
pub(crate) fn camel_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut capitalize = false;
    for ch in name.chars() {
        if ch == '_' {
            capitalize = true;
        } else if capitalize {
            out.push(ch.to_ascii_uppercase());
            capitalize = false;
        } else {
            out.push(ch);
        }
    }
    out
}

pub(crate) trait FromJs<'env>: Sized {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self>;
}

pub(crate) trait IntoJs<'env> {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>>;
}

/// Formats one function or method parameter in TypeScript syntax.
pub(crate) trait Param {
    fn ts_param(name: &str, cfg: &ts_rs::Config) -> String;
}

impl<T: TS> Param for T {
    fn ts_param(name: &str, cfg: &ts_rs::Config) -> String {
        format!("{}: {}", camel_case(name), T::name(cfg))
    }
}

/// An optional trailing argument (`name?: T` in TypeScript).
pub(crate) struct Optional<T>(pub Option<T>);

impl<'env, T: FromJs<'env>> FromJs<'env> for Optional<T> {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        Option::<T>::from_js(env, value).map(Self)
    }
}

impl<T: TS> Param for Optional<T> {
    fn ts_param(name: &str, cfg: &ts_rs::Config) -> String {
        format!("{}?: {}", camel_case(name), T::name(cfg))
    }
}

/// An absent-or-present output value (`T | undefined` in TypeScript).
pub(crate) struct OrUndefined<T>(pub Option<T>);

impl<'env, T: IntoJs<'env>> IntoJs<'env> for OrUndefined<T> {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        self.0.into_js(env)
    }
}

impl<T: TS> TS for OrUndefined<T> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(cfg: &ts_rs::Config) -> String {
        format!("{} | undefined", T::name(cfg))
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

// Node-API checks these types without coercion.
macro_rules! through_napi {
    ($($from:ty),* ; $($into:ty),*) => {
        $(impl<'env> FromJs<'env> for $from {
            fn from_js(_: &'env Env, value: Unknown<'env>) -> Result<Self> {
                <$from as FromNapiValue>::from_unknown(value)
            }
        })*

        $(impl<'env> IntoJs<'env> for $into {
            fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
                ToNapiValue::into_unknown(self, env)
            }
        })*
    };
}

through_napi!(String, bool, f64; String, &str, bool, f64, u8, u16, u32, i32);

impl<'env> FromJs<'env> for config::SecretString {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        String::from_js(env, value).map(Self::from)
    }
}

// JavaScript numbers are doubles, so validate unsigned integers before narrowing.
macro_rules! unsigned_int {
    ($($ty:ty),* $(,)?) => {
        $(impl<'env> FromJs<'env> for $ty {
            fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
                let number =
                    f64::from_js(env, value).map_err(|_| invalid("expected a number"))?;
                if !number.is_finite()
                    || number.fract() != 0.0
                    || number < 0.0
                    || number > <$ty>::MAX as f64
                {
                    return Err(invalid("integer out of range"));
                }
                Ok(number as $ty)
            }
        })*
    };
}

unsigned_int!(u8, u16, u32);

/// The result of a function that returns no value.
pub(crate) struct Undefined;

impl<'env> IntoJs<'env> for Undefined {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        ().into_unknown(env)
    }
}

impl<'env> FromJs<'env> for Undefined {
    fn from_js(_: &'env Env, _: Unknown<'env>) -> Result<Self> {
        Ok(Self)
    }
}

/// `undefined` and `null` are absent.
impl<'env, T: FromJs<'env>> FromJs<'env> for Option<T> {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        match value.get_type()? {
            ValueType::Undefined | ValueType::Null => Ok(None),
            _ => T::from_js(env, value).map(Some),
        }
    }
}

/// Absent values are `undefined`.
impl<'env, T: IntoJs<'env>> IntoJs<'env> for Option<T> {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        match self {
            Some(value) => value.into_js(env),
            None => Undefined.into_js(env),
        }
    }
}

impl<'env, T: FromJs<'env>> FromJs<'env> for Vec<T> {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        if !value.is_array()? {
            return Err(invalid("expected an array"));
        }
        let array = Array::from_unknown(value)?;
        (0..array.len())
            .map(|index| {
                let element = array
                    .get::<Unknown<'env>>(index)?
                    .ok_or_else(|| invalid("hole"))?;
                T::from_js(env, element).map_err(|error| within(&format!("[{index}]"), error))
            })
            .collect()
    }
}

impl<'env, T: IntoJs<'env>> IntoJs<'env> for Vec<T> {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        let len = u32::try_from(self.len()).map_err(|_| invalid("array too large"))?;
        let mut array = env.create_array(len)?;
        for (index, value) in self.into_iter().enumerate() {
            array.set(index as u32, value.into_js(env)?)?;
        }
        array.into_unknown(env)
    }
}

/// Exchanged with JavaScript as an array and declared as `readonly T[]` in TypeScript.
pub(crate) struct ReadonlyVec<T>(pub Vec<T>);

impl<'env, T: FromJs<'env>> FromJs<'env> for ReadonlyVec<T> {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        Vec::<T>::from_js(env, value).map(Self)
    }
}

impl<'env, T: IntoJs<'env>> IntoJs<'env> for ReadonlyVec<T> {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        self.0.into_js(env)
    }
}

impl<T: TS> TS for ReadonlyVec<T> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(cfg: &ts_rs::Config) -> String {
        format!("readonly {}[]", T::name(cfg))
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

/// Binary data, exchanged with JS as a `Uint8Array`.
#[derive(TS)]
#[ts(rename = "Uint8Array", type = "Uint8Array")]
pub(crate) struct Bytes(pub Vec<u8>);

impl<'env> FromJs<'env> for Bytes {
    fn from_js(_: &'env Env, value: Unknown<'env>) -> Result<Self> {
        if !value.is_typedarray()? {
            return Err(invalid("expected a Uint8Array"));
        }
        let array =
            Uint8Array::from_unknown(value).map_err(|_| invalid("expected a Uint8Array"))?;
        Ok(Self(array.to_vec()))
    }
}

impl<'env> IntoJs<'env> for Bytes {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        Uint8Array::new(self.0).into_unknown(env)
    }
}

impl<'env> FromJs<'env> for Duration {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        Host::get(env)?.parse_duration(env, value)
    }
}

impl<'env> IntoJs<'env> for Duration {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        Host::get(env)?.make_duration(env, self)
    }
}

impl<'env> FromJs<'env> for std::net::SocketAddr {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        crate::data::SocketAddr::from_js(env, value).map(Self::from)
    }
}

impl<'env> IntoJs<'env> for std::net::SocketAddr {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        crate::data::SocketAddr::from(self).into_js(env)
    }
}

impl<'env, K> FromJs<'env> for config::Handler<K> {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        let callback = Callback::from_js(env, value)?;
        Host::with_sync(env, |host| host.register(callback))
    }
}

/// Reads a property of an options object; the error names the property.
pub(crate) fn property<'env, T: FromJs<'env>>(
    env: &'env Env,
    object: &Object<'env>,
    name: &str,
) -> Result<T> {
    let value = object
        .get_named_property::<Unknown<'env>>(name)
        .map_err(|error| within(name, error))?;
    T::from_js(env, value).map_err(|error| within(name, error))
}

/// Requires an object, which also rejects `null`, functions and primitives.
pub(crate) fn object<'env>(value: Unknown<'env>) -> Result<Object<'env>> {
    if value.get_type()? != ValueType::Object {
        return Err(invalid("expected an object"));
    }
    Object::from_unknown(value)
}

#[cfg(test)]
pub(crate) trait JsStringEnumSpec {
    fn js_variants() -> &'static [&'static str];
    fn ts_decl(cfg: &ts_rs::Config) -> String;
}

/// Implements conversions of a struct from (`from`) and to (`into`) a plain
/// JavaScript object with camelCase properties. The field list must be complete.
/// Decoding is structural: only the declared properties are read, matching
/// TypeScript interfaces and wrapper rest-spreads.
macro_rules! js_object {
    ($($mode:ident),+; $name:path { $($field:ident),* $(,)? }) => {
        $crate::convert::js_object!(@impls [$($mode)+] $name, { $($field),* });
    };

    (@impls [$mode:ident $($rest:ident)*] $name:path, { $($field:ident),* }) => {
        $crate::convert::js_object!(@$mode $name, { $($field),* });
        $crate::convert::js_object!(@impls [$($rest)*] $name, { $($field),* });
    };

    (@impls [] $name:path, { $($field:ident),* }) => {};

    (@from $name:path, { $($field:ident),* }) => {
        impl<'env> $crate::convert::FromJs<'env> for $name {
            #[allow(
                clippy::allow_attributes,
                unused_variables,
                reason = "macro expands for empty structs that do not read env or value"
            )]
            fn from_js(
                env: &'env napi::Env,
                value: napi::bindgen_prelude::Unknown<'env>,
            ) -> $crate::convert::Result<Self> {
                let object = $crate::convert::object(value)?;
                Ok(Self {
                    $(
                        $field: {
                            static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                            let key =
                                KEY.get_or_init(|| $crate::convert::camel_case(stringify!($field)));
                            $crate::convert::property(env, &object, key)?
                        }
                    ),*
                })
            }
        }
    };

    (@into $name:path, { $($field:ident),* }) => {
        impl<'env> $crate::convert::IntoJs<'env> for $name {
            fn into_js(
                self,
                env: &'env napi::Env,
            ) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'env>> {
                let Self { $($field),* } = self;
                #[allow(
                    clippy::allow_attributes,
                    unused_mut,
                    reason = "macro expands for empty structs that do not mutate object"
                )]
                let mut object = napi::bindgen_prelude::Object::new(env)?;
                $({
                    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                    let key = KEY.get_or_init(|| $crate::convert::camel_case(stringify!($field)));
                    napi::bindgen_prelude::JsObjectValue::set_named_property(
                        &mut object,
                        key,
                        $crate::convert::IntoJs::into_js($field, env)?,
                    )?;
                })*
                napi::bindgen_prelude::ToNapiValue::into_unknown(object, env)
            }
        }
    };
}

/// Binds a fieldless enum to fixed JS strings.
///
/// The first form defines a local enum and derives its `TS` union from the same string
/// literals; the second binds an existing enum (for example from `kotoconn-config`).
macro_rules! js_string_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident { $($variant:ident = $text:literal),* $(,)? }
    ) => {
        $(#[$meta])*
        $vis enum $name { $($variant),* }

        impl ts_rs::TS for $name {
            type WithoutGenerics = Self;
            type OptionInnerType = Self;

            fn name(_: &ts_rs::Config) -> String {
                stringify!($name).into()
            }

            fn inline(_: &ts_rs::Config) -> String {
                [$($text),*]
                    .into_iter()
                    .map(|text| format!("\"{text}\""))
                    .collect::<Vec<_>>()
                    .join(" | ")
            }

            fn decl(cfg: &ts_rs::Config) -> String {
                format!("type {} = {};", <Self as ts_rs::TS>::name(cfg), Self::inline(cfg))
            }

            fn decl_concrete(cfg: &ts_rs::Config) -> String {
                Self::decl(cfg)
            }
        }

        $crate::convert::js_string_enum!($name { $($variant = $text),* });
    };

    ($name:path { $($variant:ident = $text:literal),* $(,)? }) => {
        impl<'env> $crate::convert::FromJs<'env> for $name {
            fn from_js(
                env: &'env napi::Env,
                value: napi::bindgen_prelude::Unknown<'env>,
            ) -> $crate::convert::Result<Self> {
                let text = <String as $crate::convert::FromJs>::from_js(env, value)?;
                match text.as_str() {
                    $($text => Ok(Self::$variant),)*
                    _ => Err($crate::convert::invalid(concat!(
                        "expected one of:", $(" ", $text),*
                    ))),
                }
            }
        }

        impl<'env> $crate::convert::IntoJs<'env> for $name {
            fn into_js(
                self,
                env: &'env napi::Env,
            ) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'env>> {
                let text = match self { $(Self::$variant => $text),* };
                $crate::convert::IntoJs::into_js(text, env)
            }
        }

        #[cfg(test)]
        impl $crate::convert::JsStringEnumSpec for $name {
            fn js_variants() -> &'static [&'static str] {
                &[$($text),*]
            }

            fn ts_decl(cfg: &ts_rs::Config) -> String {
                <$name as ts_rs::TS>::decl(cfg)
            }
        }
    };
}

pub(crate) use {js_object, js_string_enum};
