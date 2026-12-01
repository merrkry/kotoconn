//! Conversions between native policy values and JavaScript values.

use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{Array, FromNapiValue, JsObjectValue, Object, ToNapiValue, Unknown},
};

pub(crate) type Result<T> = napi::Result<T>;

/// The error that JavaScript sees for an invalid argument or result.
pub(crate) fn invalid(message: impl Into<String>) -> napi::Error {
    napi::Error::new(napi::Status::InvalidArg, message.into())
}

/// Adds where a conversion failed, such as a property name, to its error.
pub(crate) fn within(context: &str, error: napi::Error) -> napi::Error {
    napi::Error::new(error.status, format!("{context}: {}", error.reason))
}

pub(crate) trait FromJs: Sized {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self>;
}

pub(crate) trait IntoJs {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>>;
}

// Node-API checks these types without coercion.
macro_rules! through_napi {
    ($($from:ty),* ; $($into:ty),*) => {
        $(impl FromJs for $from {
            fn from_js(_: &Env, value: Unknown<'_>) -> Result<Self> {
                <$from as FromNapiValue>::from_unknown(value)
            }
        })*

        $(impl IntoJs for $into {
            fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
                ToNapiValue::into_unknown(self, env)
            }
        })*
    };
}

through_napi!(String, bool, f64; String, &str, bool, f64, u8, u16, u32, i32);

/// The result of a function that returns no value.
pub(crate) struct Undefined;

impl IntoJs for Undefined {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        ().into_unknown(env)
    }
}

impl FromJs for Undefined {
    fn from_js(_: &Env, _: Unknown<'_>) -> Result<Self> {
        Ok(Self)
    }
}

/// `undefined` and `null` are absent.
impl<T: FromJs> FromJs for Option<T> {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        match value.get_type()? {
            ValueType::Undefined | ValueType::Null => Ok(None),
            _ => T::from_js(env, value).map(Some),
        }
    }
}

/// Absent values are `undefined`.
impl<T: IntoJs> IntoJs for Option<T> {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        match self {
            Some(value) => value.into_js(env),
            None => Undefined.into_js(env),
        }
    }
}

impl<T: FromJs> FromJs for Vec<T> {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        if !value.is_array()? {
            return Err(invalid("expected an array"));
        }
        let array = Array::from_unknown(value)?;
        (0..array.len())
            .map(|index| {
                let element = array
                    .get::<Unknown>(index)?
                    .ok_or_else(|| invalid("hole"))?;
                T::from_js(env, element).map_err(|error| within(&format!("[{index}]"), error))
            })
            .collect()
    }
}

impl<T: IntoJs> IntoJs for Vec<T> {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        let values = self
            .into_iter()
            .map(|value| value.into_js(env))
            .collect::<Result<Vec<_>>>()?;
        Array::from_vec(env, values)?.into_unknown(env)
    }
}

/// Reads a property of an options object; the error names the property.
pub(crate) fn property<T: FromJs>(env: &Env, object: &Object<'_>, name: &str) -> Result<T> {
    let value = object
        .get_named_property::<Unknown>(name)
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

/// Implements conversions of a struct from (`from`) and to (`into`) a plain
/// JavaScript object with one property per field. The field list must be complete.
macro_rules! js_object {
    ($($mode:ident),+; $name:ident { $($field:ident),* $(,)? }) => {
        $crate::convert::js_object!(@impls [$($mode)+] $name { $($field),* });
    };

    (@impls [$mode:ident $($rest:ident)*] $name:ident $fields:tt) => {
        $crate::convert::js_object!(@$mode $name $fields);
        $crate::convert::js_object!(@impls [$($rest)*] $name $fields);
    };

    (@impls [] $name:ident $fields:tt) => {};

    (@from $name:ident { $($field:ident),* }) => {
        impl $crate::convert::FromJs for $name {
            #[allow(unused_variables)]
            fn from_js(
                env: &napi::Env,
                value: napi::bindgen_prelude::Unknown<'_>,
            ) -> $crate::convert::Result<Self> {
                let object = $crate::convert::object(value)?;
                Ok(Self {
                    $($field: $crate::convert::property(env, &object, stringify!($field))?),*
                })
            }
        }
    };

    (@into $name:ident { $($field:ident),* }) => {
        impl $crate::convert::IntoJs for $name {
            fn into_js(
                self,
                env: &napi::Env,
            ) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'_>> {
                let Self { $($field),* } = self;
                #[allow(unused_mut)]
                let mut object = napi::bindgen_prelude::Object::new(env)?;
                $(napi::bindgen_prelude::JsObjectValue::set_named_property(
                    &mut object,
                    stringify!($field),
                    $crate::convert::IntoJs::into_js($field, env)?,
                )?;)*
                napi::bindgen_prelude::ToNapiValue::into_unknown(object, env)
            }
        }
    };
}

/// Declares a fieldless enum that converts from and to fixed strings.
macro_rules! js_string_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident { $($variant:ident = $text:literal),* $(,)? }
    ) => {
        $(#[$meta])*
        $vis enum $name { $($variant),* }

        impl $crate::convert::FromJs for $name {
            fn from_js(
                env: &napi::Env,
                value: napi::bindgen_prelude::Unknown<'_>,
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

        impl $crate::convert::IntoJs for $name {
            fn into_js(self, env: &napi::Env) -> $crate::convert::Result<napi::bindgen_prelude::Unknown<'_>> {
                let text = match self { $(Self::$variant => $text),* };
                $crate::convert::IntoJs::into_js(text, env)
            }
        }
    };
}

pub(crate) use {js_object, js_string_enum};
