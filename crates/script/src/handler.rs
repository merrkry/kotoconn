//! JavaScript functions that native code keeps and calls later.

use crate::convert::{FromJs, Result, invalid};
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{FromNapiValue, Function, FunctionRef, JsValuesTupleIntoVec, Unknown},
};
use std::marker::PhantomData;
use ts_rs::TS;

/// A function kept alive for later calls. Drop it on the JavaScript thread.
pub(crate) struct Callback(FunctionRef<(), ()>);

impl FromJs for Callback {
    fn from_js(_: &Env, value: Unknown<'_>) -> Result<Self> {
        if value.get_type()? != ValueType::Function {
            return Err(invalid("expected a function"));
        }
        let function = Function::<(), ()>::from_unknown(value)?;
        Ok(Self(function.create_ref()?))
    }
}

impl Callback {
    pub fn unknown<'env>(&self, env: &'env Env) -> Result<Unknown<'env>> {
        Ok(self.0.borrow_back(env)?.to_unknown())
    }

    /// The function with a call signature of the caller's choice.
    pub fn function<'env, Args: JsValuesTupleIntoVec, Return: FromNapiValue>(
        &self,
        env: &'env Env,
    ) -> Result<Function<'env, Args, Return>> {
        Function::from_unknown(self.unknown(env)?)
    }
}

/// A policy function that native code calls with `Input` and that returns `Output`,
/// directly or through a promise.
#[derive(TS)]
#[ts(
    type = "(input: Input) => Output | Promise<Output>",
    bound = "Input: TS, Output: TS"
)]
pub(crate) struct Handler<Input, Output> {
    pub callback: Callback,
    marker: PhantomData<fn(Input) -> Output>,
}

impl<Input, Output> FromJs for Handler<Input, Output> {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        Ok(Self {
            callback: Callback::from_js(env, value)?,
            marker: PhantomData,
        })
    }
}

/// A callback without input or result, such as a shutdown hook.
pub(crate) struct Hook(pub Callback);

// Named only inline, so declarations show the callback signature itself.
impl TS for Hook {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "() => void | Promise<void>".into()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl FromJs for Hook {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        Callback::from_js(env, value).map(Self)
    }
}
