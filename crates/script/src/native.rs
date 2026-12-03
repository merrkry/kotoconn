//! Native values remain native; TypeScript cannot manufacture resource references.

use crate::api::{Started, Void};
use crate::class::{
    Classes, NativeClass, PropertySpec, class_members, native_class, type_tag, unwrap_clone, wrap,
};
use crate::convert::{FromJs, IntoJs, Optional, OrUndefined, Result, invalid};
use crate::data::DrainOptions;
use crate::dns::{Request, Response};
use crate::host::Host;
use kotoconn_config as config;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{Array, Unknown},
    sys,
};
use std::num::NonZeroU64;
use ts_rs::TS;

/// A native carrier representing the host network; distinct from `HostNetworkConfig` options.
#[derive(Clone, TS)]
#[ts(type = "HostNetwork")]
pub(crate) struct HostNetwork(pub config::HostNetworkConfig);

/// Native IP address view (`TS` name is `IpAddr`).
#[derive(Clone, Copy, TS)]
#[ts(type = "IpAddr")]
pub(crate) struct IpAddr(pub config::IpAddr);

impl FromJs for config::IpAddr {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        IpAddr::from_js(env, value).map(|ip| ip.0)
    }
}

impl IntoJs for config::IpAddr {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        IpAddr(self).into_js(env)
    }
}

/// Native CIDR view (`TS` name is `Cidr`).
#[derive(Clone, Copy, TS)]
#[ts(type = "Cidr")]
pub(crate) struct Cidr(pub ipnet::IpNet);

/// Native payload wrapped inside a JS `Decision` instance.
///
/// DNS decisions keep their JS answer callback in the environment's private `WeakMap`
/// until the `Decision` is returned from a route handler, avoiding a V8 <-> Rust
/// reference cycle if the callback closes over the `Decision`.
#[derive(Clone, TS)]
#[ts(type = "Decision")]
pub(crate) enum Decision {
    ForwardTcp {
        outbound: config::OutboundId,
        to: config::Endpoint,
    },
    ForwardUdp {
        outbound: config::OutboundId,
    },
    Dns,
    Reject,
}

/// A JS function argument validated as a `DnsPolicy` without registering it yet.
#[derive(TS)]
#[ts(rename = "DnsPolicy", type = "DnsPolicy")]
pub(crate) struct DnsPolicyFn(pub sys::napi_value);

impl FromJs for DnsPolicyFn {
    fn from_js(_: &Env, value: Unknown<'_>) -> Result<Self> {
        if value.get_type()? != ValueType::Function {
            return Err(invalid("expected a function"));
        }
        Ok(Self(value.raw()))
    }
}

/// A freshly wrapped JS `Decision` value in the current handle scope.
#[derive(TS)]
#[ts(rename = "Decision", type = "Decision")]
pub(crate) struct JsDecision(pub sys::napi_value);

impl IntoJs for JsDecision {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        // SAFETY: `self.0` was created in the current handle scope of `env`.
        Ok(unsafe { Unknown::from_raw_unchecked(env.raw(), self.0) })
    }
}

impl FromJs for config::RouteDecision {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        match unwrap_clone::<Decision>(env, value)? {
            Decision::ForwardTcp { outbound, to } => {
                Ok(config::RouteDecision::ForwardTcp { outbound, to })
            }
            Decision::ForwardUdp { outbound } => Ok(config::RouteDecision::ForwardUdp { outbound }),
            Decision::Dns => {
                let answer = Host::get(env)?.get_dns_decision(env, value)?;
                let answer = config::DnsPolicy::from_js(env, answer)?;
                Ok(config::RouteDecision::Dns { answer })
            }
            Decision::Reject => Ok(config::RouteDecision::Reject),
        }
    }
}

native_class!(InboundImpl(config::InboundImpl));
native_class!(OutboundProtocol(config::OutboundProtocol));
native_class!(HostNetwork(HostNetwork));
native_class!(Decision(Decision));
native_class!(DnsResult(config::DnsHandlerResult));

native_class! {
    IpAddr(IpAddr)
    prefix = "({ readonly version: 4 } | { readonly version: 6 }) & " {
        #[ts(skip)]
        get version(this, _env) -> u8 {
            Ok(if this.0.is_ipv4() { 4 } else { 6 })
        }

        fn equals(this, _env, other: IpAddr) -> bool {
            Ok(this.0 == other.0)
        }

        fn is_private(this, _env) -> bool {
            Ok(match this.0 {
                config::IpAddr::V4(address) => address.is_private(),
                config::IpAddr::V6(address) => address.is_unique_local(),
            })
        }

        fn is_loopback(this, _env) -> bool {
            Ok(this.0.is_loopback())
        }

        fn is_link_local(this, _env) -> bool {
            Ok(match this.0 {
                config::IpAddr::V4(address) => address.is_link_local(),
                config::IpAddr::V6(address) => address.is_unicast_link_local(),
            })
        }

        fn is_multicast(this, _env) -> bool {
            Ok(this.0.is_multicast())
        }

        fn is_unspecified(this, _env) -> bool {
            Ok(this.0.is_unspecified())
        }

        fn display as toString(this, _env) -> String {
            Ok(this.0.to_string())
        }
    }
}

native_class! {
    Cidr(Cidr) {
        fn contains(this, _env, address: IpAddr) -> bool {
            Ok(this.0.contains(&address.0))
        }

        fn display as toString(this, _env) -> String {
            Ok(this.0.to_string())
        }
    }
}

native_class! {
    Endpoint(config::Endpoint) {
        get port(this, _env) -> u16 {
            Ok(this.port())
        }

        get domain(this, _env) -> OrUndefined<String> {
            Ok(OrUndefined(match this {
                config::Endpoint::Domain { name, .. } => Some(name.clone()),
                config::Endpoint::Ip { .. } => None,
            }))
        }

        get ip(this, _env) -> OrUndefined<IpAddr> {
            Ok(OrUndefined(match this {
                config::Endpoint::Ip { address, .. } => Some(IpAddr(*address)),
                config::Endpoint::Domain { .. } => None,
            }))
        }
    }
}

/// Identifies one native resource handle type (`OutboundId`, `InboundId`, `DnsServiceId`).
pub(crate) trait ResourceIdKind: Copy + Eq + Into<config::ResourceId> + 'static {
    fn raw_id(self) -> NonZeroU64;
    fn from_resource_id(id: config::ResourceId) -> Self;
}

impl ResourceIdKind for config::OutboundId {
    fn raw_id(self) -> NonZeroU64 {
        self.0
    }

    fn from_resource_id(id: config::ResourceId) -> Self {
        Self(id.0)
    }
}

impl ResourceIdKind for config::InboundId {
    fn raw_id(self) -> NonZeroU64 {
        self.0
    }

    fn from_resource_id(id: config::ResourceId) -> Self {
        Self(id.0)
    }
}

impl ResourceIdKind for config::DnsServiceId {
    fn raw_id(self) -> NonZeroU64 {
        self.0
    }

    fn from_resource_id(id: config::ResourceId) -> Self {
        Self(id.0)
    }
}

/// Native state wrapped inside `Outbound`, `Inbound`, and `DnsServiceRef` JS objects.
#[derive(Clone)]
pub(crate) struct ResourceHandle<Id> {
    pub id: Id,
    pub label: Option<String>,
}

impl<Id> ResourceHandle<Id> {
    pub fn new(id: Id, label: Option<String>) -> Self {
        Self { id, label }
    }
}

impl<Id: TS> TS for ResourceHandle<Id> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(cfg: &ts_rs::Config) -> String {
        Id::name(cfg)
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

/// Passes the shared `Resource` member list to `class_members!` for both runtime
/// registration and `interface Resource` generation.
macro_rules! with_resource_members {
    ($mode:tt $($args:tt)*) => {
        class_members!($mode $($args)*;
            /// Unique numeric identifier for this resource.
            get id(this, _env) -> f64 {
                Ok(this.id.raw_id().get() as f64)
            }

            /// Non-unique human-readable label for logs and diagnostics.
            get label(this, _env) -> OrUndefined<String> {
                Ok(OrUndefined(this.label.clone()))
            }

            /// Stops admission and aborts in-flight work immediately.
            /// Throws while another open resource still depends on this one; close dependents first.
            fn close(this, env) -> Void {
                Host::get(env)?
                    .resources
                    .close(this.id.into())
                    .map_err(invalid)?;
                Ok(Void)
            }

            /// Stops admission and lets accepted work finish. Without `options.timeout`, accepted
            /// work runs until it completes on its own (bounded by the daemon's shutdown deadline).
            /// Throws while another open resource still depends on this one; close dependents first.
            fn drain(this, env, options: Optional<DrainOptions>) -> Void {
                let timeout = options.0.and_then(|options| options.timeout);
                Host::get(env)?
                    .resources
                    .drain(this.id.into(), timeout)
                    .map_err(invalid)?;
                Ok(Void)
            }

            /// Resolves once the native resource and all of its accepted work have been released.
            fn wait(this, env) -> Started<Void> {
                let host = Host::get(env)?;
                let released = host.resources.released(this.id.into());
                host.spawn(
                    env,
                    async move {
                        released.await;
                        Ok::<_, String>(())
                    },
                    |_, _| Ok(Void),
                )
            }
        )
    };
}

pub(crate) fn resource_declaration(cfg: &ts_rs::Config) -> String {
    let mut members = with_resource_members!(@ts cfg);
    members.push(
        "/**\n   * Calls `drain()` with no timeout and awaits `wait()`. Declare dependent resources after\n   * their dependencies so `await using` disposes them in reverse order.\n   */\n  [Symbol.asyncDispose](): Promise<void>;"
            .into(),
    );
    format!(
        "interface Resource extends AsyncDisposable {{\n  {}\n}}",
        members.join("\n  "),
    )
}

macro_rules! with_equals_member {
    ($id:ty; $($head:tt)+) => {
        class_members!($($head)+;
            fn equals(this, _env, other: $id) -> bool {
                Ok(this.id == other)
            }
        )
    };
}

macro_rules! resource_class {
    ($js_name:ident, $id:ty) => {
        impl NativeClass for ResourceHandle<$id> {
            const NAME: &'static str = stringify!($js_name);
            const TAG: sys::napi_type_tag = type_tag(stringify!($js_name));

            fn properties() -> Vec<PropertySpec> {
                let mut props = with_resource_members!(@props ResourceHandle<$id>);
                props.extend(with_equals_member!($id; @props ResourceHandle<$id>));
                props
            }

            fn ts_declaration(cfg: &ts_rs::Config) -> String {
                let mut members = with_equals_member!($id; @ts cfg);
                members.push("readonly __brand: unique symbol;".into());
                format!(
                    "type {} = Resource & {{ {} }};",
                    stringify!($js_name),
                    members.join(" "),
                )
            }
        }

        impl IntoJs for ResourceHandle<$id> {
            fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
                wrap(env, self)
            }
        }

        impl FromJs for $id {
            fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
                unwrap_clone::<ResourceHandle<$id>>(env, value).map(|handle| handle.id)
            }
        }

        impl IntoJs for $id {
            fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
                let label = Host::get(env)?.resources.label(self.into());
                wrap(env, ResourceHandle::new(self, label))
            }
        }
    };
}

resource_class!(Outbound, config::OutboundId);
resource_class!(Inbound, config::InboundId);
resource_class!(DnsServiceRef, config::DnsServiceId);

macro_rules! native_classes {
    (
        resources: [$($resource:ty),* $(,)?],
        others: [$($other:ty),* $(,)?],
    ) => {
        /// Registers all native classes in `env` and returns the constructors of the
        /// `Resource` classes so bootstrap can install `[Symbol.asyncDispose]`.
        pub(crate) fn register_classes<'env>(env: &'env Env) -> Result<(Classes, Array<'env>)> {
            let mut classes = Classes::new();
            let resources = vec![$(classes.define::<$resource>(env)?),*];
            $(classes.define::<$other>(env)?;)*
            Ok((classes, Array::from_vec(env, resources)?))
        }

        pub(crate) fn class_declarations(cfg: &ts_rs::Config) -> Vec<String> {
            vec![
                resource_declaration(cfg),
                $(<$resource as NativeClass>::ts_declaration(cfg),)*
                $(<$other as NativeClass>::ts_declaration(cfg),)*
            ]
        }

        #[cfg(test)]
        pub(crate) fn class_tags() -> Vec<(&'static str, sys::napi_type_tag)> {
            vec![
                $((<$resource as NativeClass>::NAME, <$resource as NativeClass>::TAG),)*
                $((<$other as NativeClass>::NAME, <$other as NativeClass>::TAG),)*
            ]
        }
    };
}

native_classes! {
    resources: [
        ResourceHandle<config::OutboundId>,
        ResourceHandle<config::InboundId>,
        ResourceHandle<config::DnsServiceId>,
    ],
    others: [
        IpAddr,
        Cidr,
        config::Endpoint,
        Request,
        Response,
        Decision,
        config::DnsHandlerResult,
        config::InboundImpl,
        config::OutboundProtocol,
        HostNetwork,
    ],
}
