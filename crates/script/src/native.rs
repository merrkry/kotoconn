//! Native values remain native; TypeScript cannot manufacture resource references.

use crate::api::{Started, Void};
use crate::class::{
    ConstructGuard, NativeClass, PropertySpec, RegisteredClass, class_members, define_class,
    native_class, type_tag, unwrap_with, wrap,
};
use crate::convert::{FromJs, IntoJs, Optional, OrUndefined, Result, invalid};
use crate::data::DrainOptions;
use crate::dns::{Request, Response};
use crate::executor::DeferredValue;
use crate::host::Host;
use kotoconn_config as config;
use napi::{
    Env, ValueType,
    bindgen_prelude::{Array, FunctionRef, Unknown},
    sys,
};
use std::{
    cell::{Cell, OnceCell},
    num::NonZeroU64,
};
use ts_rs::TS;

/// A native carrier representing the host network; distinct from `HostNetworkConfig` options.
#[derive(Clone, TS)]
#[ts(type = "HostNetwork")]
pub(crate) struct HostNetwork(pub config::HostNetworkConfig);

/// Native IP address view (`TS` name is `IpAddr`).
#[derive(Clone, Copy, TS)]
#[ts(type = "IpAddr")]
pub(crate) struct IpAddr(pub config::IpAddr);

impl<'env> FromJs<'env> for config::IpAddr {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        IpAddr::from_js(env, value).map(|ip| ip.0)
    }
}

impl<'env> IntoJs<'env> for config::IpAddr {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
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
pub(crate) struct DnsPolicyFn<'env>(pub Unknown<'env>);

impl TS for DnsPolicyFn<'_> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "DnsPolicy".into()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl<'env> FromJs<'env> for DnsPolicyFn<'env> {
    fn from_js(_: &'env Env, value: Unknown<'env>) -> Result<Self> {
        if value.get_type()? != ValueType::Function {
            return Err(invalid("expected a function"));
        }
        Ok(Self(value))
    }
}

/// A freshly wrapped JS `Decision` value in the current handle scope.
pub(crate) struct JsDecision<'env>(pub Unknown<'env>);

impl TS for JsDecision<'_> {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;

    fn name(_: &ts_rs::Config) -> String {
        "Decision".into()
    }

    fn inline(cfg: &ts_rs::Config) -> String {
        Self::name(cfg)
    }
}

impl<'env> IntoJs<'env> for JsDecision<'env> {
    fn into_js(self, _env: &'env Env) -> Result<Unknown<'env>> {
        Ok(self.0)
    }
}

impl<'env> FromJs<'env> for config::RouteDecision {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        let decision = unwrap_with::<Decision, _>(env, value, |decision| match decision {
            Decision::ForwardTcp { outbound, to } => Some(config::RouteDecision::ForwardTcp {
                outbound: *outbound,
                to: to.clone(),
            }),
            Decision::ForwardUdp { outbound } => Some(config::RouteDecision::ForwardUdp {
                outbound: *outbound,
            }),
            Decision::Reject => Some(config::RouteDecision::Reject),
            Decision::Dns => None,
        })?;
        match decision {
            Some(decision) => Ok(decision),
            None => {
                let answer = Host::get(env)?.get_dns_decision(env, value)?;
                let answer = config::DnsPolicy::from_js(env, answer)?;
                Ok(config::RouteDecision::Dns { answer })
            }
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
    SessionInfo(config::SessionInfo) {
        get inbound(this, _env) -> config::InboundId {
            Ok(this.inbound)
        }

        get source(this, _env) -> crate::data::SocketAddr {
            Ok(this.source.into())
        }

        get protocol(this, _env) -> config::TransportProtocol {
            Ok(this.protocol)
        }

        get destination(this, _env) -> config::Endpoint {
            Ok(this.destination.clone())
        }

        get sniff(this, _env) -> OrUndefined<config::SniffResult> {
            Ok(OrUndefined(this.sniff.clone()))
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
    fn into_deferred(self, label: Option<String>) -> DeferredValue;
}

/// Native state wrapped inside `Outbound`, `Inbound`, and `DnsServiceRef` JS objects.
pub(crate) struct ResourceHandle<Id> {
    pub id: Id,
    label: OnceCell<Option<String>>,
}

impl<Id> ResourceHandle<Id> {
    pub fn new(id: Id, label: Option<String>) -> Self {
        Self {
            id,
            label: OnceCell::from(label),
        }
    }

    pub fn lazy(id: Id) -> Self {
        Self {
            id,
            label: OnceCell::new(),
        }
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
            get label(this, env) -> OrUndefined<String> {
                let label = match this.label.get() {
                    Some(label) => label.clone(),
                    None => {
                        let resolved = Host::with_sync(env, |host| Ok(host.resources.label(this.id.into())))?;
                        let _ = this.label.set(resolved.clone());
                        resolved
                    }
                };
                Ok(OrUndefined(label))
            }

            /// Stops admission and aborts in-flight work immediately.
            /// Throws while another open resource still depends on this one; close dependents first.
            fn close(this, env) -> Void {
                Host::with_sync(env, |host| {
                    host.resources.close(this.id.into()).map_err(invalid)
                })?;
                Ok(Void)
            }

            /// Stops admission and lets accepted work finish. Without `options.timeout`, accepted
            /// work runs until it completes on its own (bounded by the daemon's shutdown deadline).
            /// Throws while another open resource still depends on this one; close dependents first.
            fn drain(this, env, options: Optional<DrainOptions>) -> Void {
                let timeout = options.0.and_then(|options| options.timeout);
                Host::with_sync(env, |host| {
                    host.resources
                        .drain(this.id.into(), timeout)
                        .map_err(invalid)
                })?;
                Ok(Void)
            }

            /// Resolves once the native resource and all of its accepted work have been released.
            fn wait(this, env) -> Started<'env, Void> {
                let host = Host::get(env)?;
                let released = host.resources.released(this.id.into());
                host.spawn(
                    env,
                    async move {
                        released.await;
                        Ok::<_, String>(())
                    },
                    |_| Ok(DeferredValue::Void),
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
    ($js_name:ident, $id:ty, $deferred:ident) => {
        impl ResourceIdKind for $id {
            fn raw_id(self) -> NonZeroU64 {
                self.0
            }

            fn from_resource_id(id: config::ResourceId) -> Self {
                Self(id.0)
            }

            fn into_deferred(self, label: Option<String>) -> DeferredValue {
                DeferredValue::$deferred { id: self, label }
            }
        }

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

        impl<'env> IntoJs<'env> for ResourceHandle<$id> {
            fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
                wrap(env, self)
            }
        }

        impl<'env> FromJs<'env> for $id {
            fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
                unwrap_with::<ResourceHandle<$id>, _>(env, value, |handle| handle.id)
            }
        }

        impl<'env> IntoJs<'env> for $id {
            fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
                wrap(env, ResourceHandle::lazy(self))
            }
        }
    };
}

resource_class!(Outbound, config::OutboundId, Outbound);
resource_class!(Inbound, config::InboundId, Inbound);
resource_class!(DnsServiceRef, config::DnsServiceId, DnsService);

macro_rules! native_classes {
    (
        resources: [$($r_field:ident: $resource:ty),* $(,)?],
        others: [$($o_field:ident: $other:ty),* $(,)?],
    ) => {
        /// Registered class constructors for one Node.js environment.
        pub(crate) struct Classes {
            $($r_field: FunctionRef<(), ()>,)*
            $($o_field: FunctionRef<(), ()>,)*
            constructing: Cell<bool>,
        }

        impl Classes {
            pub fn begin_construct(&self) -> ConstructGuard<'_> {
                ConstructGuard::enter(&self.constructing)
            }

            pub fn take_constructing(&self) -> bool {
                self.constructing.replace(false)
            }
        }

        $(
            impl RegisteredClass for $resource {
                fn constructor(classes: &Classes) -> &FunctionRef<(), ()> {
                    &classes.$r_field
                }
            }
        )*

        $(
            impl RegisteredClass for $other {
                fn constructor(classes: &Classes) -> &FunctionRef<(), ()> {
                    &classes.$o_field
                }
            }
        )*

        /// Registers all native classes in `env` and returns the constructors of the
        /// `Resource` classes so bootstrap can install `[Symbol.asyncDispose]`.
        pub(crate) fn register_classes<'env>(env: &'env Env) -> Result<(Classes, Array<'env>)> {
            let mut resources = Vec::new();
            $(
                let ($r_field, ctor) = define_class::<$resource>(env)?;
                resources.push(ctor);
            )*
            $(
                let ($o_field, _) = define_class::<$other>(env)?;
            )*
            let classes = Classes {
                $($r_field,)*
                $($o_field,)*
                constructing: Cell::new(false),
            };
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
        outbound: ResourceHandle<config::OutboundId>,
        inbound: ResourceHandle<config::InboundId>,
        dns_service: ResourceHandle<config::DnsServiceId>,
    ],
    others: [
        ip_addr: IpAddr,
        cidr: Cidr,
        session_info: config::SessionInfo,
        endpoint: config::Endpoint,
        request: Request,
        response: Response,
        decision: Decision,
        dns_result: config::DnsHandlerResult,
        inbound_impl: config::InboundImpl,
        outbound_protocol: config::OutboundProtocol,
        host_network: HostNetwork,
    ],
}
