//! JavaScript functions that native code keeps and calls later.

use crate::convert::{FromJs, IntoJs, Result, invalid};
use crate::dns;
use crate::native::IpAddr;
use kotoconn_config as config;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{FromNapiValue, Function, FunctionRef, JsValuesTupleIntoVec, Unknown},
};
use std::{marker::PhantomData, num::NonZeroU64};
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

/// TypeScript declaration helper for `Handler<Input, Output>`.
#[derive(TS)]
#[ts(
    type = "(input: Input) => Output | Promise<Output>",
    bound = "Input: TS, Output: TS"
)]
#[allow(dead_code)]
pub(crate) struct Handler<Input, Output>(PhantomData<fn(Input) -> Output>);

/// Binds a policy handler type to its JS argument and return types so runtime
/// dispatch and `.d.ts` generation share one signature.
pub(crate) trait PolicyBinding: TS {
    type Input: IntoJs + Send + TS + 'static;
    type Output: FromJs + Send + TS + 'static;

    fn handler_id(&self) -> NonZeroU64;

    fn ts_declaration(cfg: &ts_rs::Config) -> String {
        format!(
            "type {} = {};",
            Self::name(cfg),
            Handler::<Self::Input, Self::Output>::name(cfg),
        )
    }
}

macro_rules! policy_binding {
    ($policy:ty, $input:ty => $output:ty) => {
        impl PolicyBinding for $policy {
            type Input = $input;
            type Output = $output;

            fn handler_id(&self) -> NonZeroU64 {
                self.id()
            }
        }
    };
}

/// A JS array decoded into a `Vec<T>`, declared as `readonly T[]` in TypeScript.
pub(crate) struct ReadonlyVec<T>(pub Vec<T>);

impl<T: FromJs> FromJs for ReadonlyVec<T> {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        Vec::<T>::from_js(env, value).map(Self)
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

policy_binding!(config::RoutePolicy, config::SessionInfo => config::RouteDecision);
policy_binding!(config::ResolvePolicy, String => ReadonlyVec<IpAddr>);
policy_binding!(config::DnsPolicy, dns::Request => config::DnsHandlerResult);

pub(crate) fn policy_declarations(cfg: &ts_rs::Config) -> Vec<String> {
    vec![
        config::RoutePolicy::ts_declaration(cfg),
        config::ResolvePolicy::ts_declaration(cfg),
        config::DnsPolicy::ts_declaration(cfg),
        Handler::<(), ()>::decl(cfg),
    ]
}
