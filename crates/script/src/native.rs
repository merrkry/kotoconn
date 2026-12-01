//! Native values remain native; TypeScript cannot manufacture resource references.

use crate::convert::{FromJs, IntoJs, Result, invalid, js_object};
use crate::host::Host;
use kotoconn_config as config;
use napi::{
    Either, Env, JsValue,
    bindgen_prelude::{FromNapiValue, ToNapiValue, Uint8Array, Unknown},
    sys,
};
use napi_derive::napi;
use ts_rs::TS;

/// Converts a class instance by cloning its native value; other values are rejected.
macro_rules! js_class {
    ($($class:ident),* $(,)?) => {
        $(
            impl FromJs for $class {
                fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
                    let expected = || invalid(concat!("expected ", stringify!($class)));
                    let tag = <$class as napi::bindgen_prelude::TypeTag>::type_tag();
                    // SAFETY: `value` belongs to `env` and lives for this call.
                    unsafe {
                        napi::bindgen_prelude::validate_type_tag(
                            env.raw(),
                            value.raw(),
                            &tag,
                            stringify!($class),
                        )
                    }
                    .map_err(|_| expected())?;

                    let mut wrapped = std::ptr::null_mut();
                    // SAFETY: as above; `wrapped` is a valid output location.
                    let status = unsafe { sys::napi_unwrap(env.raw(), value.raw(), &mut wrapped) };
                    if status != sys::Status::napi_ok || wrapped.is_null() {
                        return Err(expected());
                    }
                    // SAFETY: only instances of this class carry its type tag, and their
                    // wrapped pointer is the instance's native value, which lives as long
                    // as the object. It is cloned before any JavaScript can run.
                    Ok(unsafe { &*wrapped.cast::<$class>() }.clone())
                }
            }

            impl IntoJs for $class {
                fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
                    ToNapiValue::into_unknown(self, env)
                }
            }
        )*
    };
}

pub(crate) use js_class;

#[duplicate::duplicate_item(
    Wrapper Native TypeScript;
    [Outbound] [config::OutboundId] [ts(as = "config::OutboundId")];
    [Inbound] [config::InboundId] [ts(as = "config::InboundId")];
    [DnsServiceRef] [config::DnsServiceId] [ts(as = "config::DnsServiceId")];
)]
#[napi]
#[derive(Clone, TS)]
#[TypeScript]
pub struct Wrapper {
    pub(crate) value: Native,
    pub(crate) label: Option<String>,
}

#[duplicate::duplicate_item(
    Wrapper Native;
    [Outbound] [config::OutboundId];
    [Inbound] [config::InboundId];
    [DnsServiceRef] [config::DnsServiceId];
)]
impl Wrapper {
    pub(crate) fn new(value: Native, label: Option<String>) -> Self {
        Self { value, label }
    }
}

#[duplicate::duplicate_item(
    Wrapper Native;
    [Outbound] [config::OutboundId];
    [Inbound] [config::InboundId];
    [DnsServiceRef] [config::DnsServiceId];
)]
impl From<Native> for Wrapper {
    fn from(value: Native) -> Self {
        Self { value, label: None }
    }
}

#[duplicate::duplicate_item(
    Wrapper Native;
    [Outbound] [config::OutboundId];
    [Inbound] [config::InboundId];
    [DnsServiceRef] [config::DnsServiceId];
)]
impl From<Wrapper> for Native {
    fn from(wrapper: Wrapper) -> Self {
        wrapper.value
    }
}

#[duplicate::duplicate_item(
    Wrapper Native TypeScript;
    [InboundImpl] [config::InboundImpl] [ts(as = "config::InboundImpl")];
    [OutboundProtocol] [config::OutboundProtocol] [ts(as = "config::OutboundProtocol")];
    [HostNetwork] [config::HostNetworkConfig] [ts(type = "{ readonly __brand: unique symbol }")];
    [Decision] [config::RouteDecision] [ts(as = "config::RouteDecision")];
    [DnsResult] [config::DnsHandlerResult] [ts(as = "config::DnsHandlerResult")];
)]
#[napi]
#[derive(Clone, derive_more::From, derive_more::Into, TS)]
#[TypeScript]
pub struct Wrapper {
    pub(crate) value: Native,
}

js_class!(
    Outbound,
    Inbound,
    DnsServiceRef,
    InboundImpl,
    OutboundProtocol,
    HostNetwork,
    Decision,
    DnsResult,
    IpAddr,
    Cidr,
    Endpoint,
);

/// Accepts any `Temporal.DurationLike` (a `Temporal.Duration`, duration object, or ISO 8601 string).
#[derive(Clone, Copy, derive_more::From, derive_more::Into)]
pub(crate) struct DurationLike(pub std::time::Duration);

impl FromJs for DurationLike {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        Host::get(env)?.parse_duration(env, value).map(Self)
    }
}

/// Returned to JavaScript as a `Temporal.Duration`.
#[derive(Clone, Copy, derive_more::From, derive_more::Into)]
pub(crate) struct Duration(pub std::time::Duration);

impl IntoJs for Duration {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        Host::get(env)?.make_duration(env, self.0)
    }
}

#[napi]
#[derive(Clone, derive_more::From, derive_more::Into, TS)]
#[ts(type = "({ readonly version: 4 } | { readonly version: 6 }) & {
        equals(other: IpAddr): boolean;
        is_private(): boolean;
        is_loopback(): boolean;
        is_link_local(): boolean;
        is_multicast(): boolean;
        is_unspecified(): boolean;
        toString(): string;
        readonly __brand: unique symbol;
    }")]
pub struct IpAddr {
    pub(crate) value: config::IpAddr,
}

#[napi]
impl IpAddr {
    #[napi(getter)]
    pub fn version(&self) -> u8 {
        if self.value.is_ipv4() { 4 } else { 6 }
    }

    #[napi]
    pub fn equals(&self, other: &IpAddr) -> bool {
        self.value == other.value
    }

    #[napi(js_name = "is_private")]
    pub fn is_private(&self) -> bool {
        match self.value {
            config::IpAddr::V4(address) => address.is_private(),
            config::IpAddr::V6(address) => address.is_unique_local(),
        }
    }

    #[napi(js_name = "is_loopback")]
    pub fn is_loopback(&self) -> bool {
        self.value.is_loopback()
    }

    #[napi(js_name = "is_link_local")]
    pub fn is_link_local(&self) -> bool {
        match self.value {
            config::IpAddr::V4(address) => address.is_link_local(),
            config::IpAddr::V6(address) => address.is_unicast_link_local(),
        }
    }

    #[napi(js_name = "is_multicast")]
    pub fn is_multicast(&self) -> bool {
        self.value.is_multicast()
    }

    #[napi(js_name = "is_unspecified")]
    pub fn is_unspecified(&self) -> bool {
        self.value.is_unspecified()
    }

    #[napi(js_name = "toString")]
    pub fn display(&self) -> String {
        self.value.to_string()
    }
}

#[napi]
#[derive(Clone, derive_more::From, derive_more::Into, TS)]
#[ts(
    type = "{ contains(address: IpAddr): boolean; toString(): string; readonly __brand: unique symbol }"
)]
pub struct Cidr {
    pub(crate) value: ipnet::IpNet,
}

#[napi]
impl Cidr {
    #[napi]
    pub fn contains(&self, address: &IpAddr) -> bool {
        self.value.contains(&address.value)
    }

    #[napi(js_name = "toString")]
    pub fn display(&self) -> String {
        self.value.to_string()
    }
}

#[napi]
#[derive(Clone, derive_more::From, derive_more::Into, TS)]
#[ts(as = "config::Endpoint")]
pub struct Endpoint {
    pub(crate) value: config::Endpoint,
}

#[napi]
impl Endpoint {
    #[napi(getter)]
    pub fn port(&self) -> u16 {
        self.value.port()
    }

    #[napi(getter)]
    pub fn domain(&self) -> Either<String, ()> {
        match &self.value {
            config::Endpoint::Domain { name, .. } => Either::A(name.clone()),
            config::Endpoint::Ip { .. } => Either::B(()),
        }
    }

    #[napi(getter)]
    pub fn ip(&self) -> Either<IpAddr, ()> {
        match self.value {
            config::Endpoint::Ip { address, .. } => Either::A(address.into()),
            config::Endpoint::Domain { .. } => Either::B(()),
        }
    }
}

// JavaScript numbers are doubles, so validate configuration numbers before narrowing.
#[duplicate::duplicate_item(Wrapper Native; [Port] [u16]; [Byte] [u8]; [Mtu] [u16]; [Length] [u16]; [Capacity] [u32]; [Mark] [u32]; [TypeCode] [u16];)]
mod checked_number {
    use super::*;

    #[derive(Clone, derive_more::From, derive_more::Into, TS)]
    #[ts(type = "number")]
    pub(crate) struct Wrapper(pub Native);

    impl FromJs for Wrapper {
        fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
            let number = f64::from_js(env, value).map_err(|_| invalid("expected a number"))?;

            if !number.is_finite()
                || number.fract() != 0.0
                || number < 0.0
                || number > Native::MAX as f64
            {
                return Err(invalid("integer out of range"));
            }
            Ok(Self(number as Native))
        }
    }

    impl IntoJs for Wrapper {
        fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
            self.0.into_js(env)
        }
    }
}

pub(crate) use checked_number_byte::Byte;
pub(crate) use checked_number_capacity::Capacity;
pub(crate) use checked_number_length::Length;
pub(crate) use checked_number_mark::Mark;
pub(crate) use checked_number_mtu::Mtu;
pub(crate) use checked_number_port::Port;
pub(crate) use checked_number_type_code::TypeCode;

/// Binary data, exchanged with JS as a `Uint8Array`.
#[derive(derive_more::From, derive_more::Into, TS)]
#[ts(type = "Uint8Array")]
pub(crate) struct Bytes(pub Vec<u8>);

impl FromJs for Bytes {
    fn from_js(_: &Env, value: Unknown<'_>) -> Result<Self> {
        if !value.is_typedarray()? {
            return Err(invalid("expected a Uint8Array"));
        }
        let array =
            Uint8Array::from_unknown(value).map_err(|_| invalid("expected a Uint8Array"))?;
        Ok(Self(array.to_vec()))
    }
}

impl IntoJs for Bytes {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        Uint8Array::new(self.0).into_unknown(env)
    }
}

/// Options for draining a resource.
#[derive(TS)]
pub(crate) struct DrainOptions {
    /// Accepted work that has not finished by then is aborted.
    #[ts(optional, type = "Temporal.DurationLike")]
    pub timeout: Option<DurationLike>,
}

js_object!(from; DrainOptions { timeout });

/// A health check through an outbound: connect to `target`, send `request` and read
/// `length` response bytes, 1 unless given. Latency is measured at the first byte.
#[derive(TS)]
pub(crate) struct ProbeOptions {
    pub target: Endpoint,
    #[ts(optional)]
    pub request: Option<Bytes>,
    #[ts(optional)]
    pub length: Option<Length>,
    #[ts(type = "Temporal.DurationLike")]
    pub timeout: DurationLike,
}

js_object!(from; ProbeOptions { target, request, length, timeout });

#[derive(TS)]
pub(crate) struct ProbeResult {
    /// Elapsed time from the start of the probe to the first response bytes.
    #[ts(type = "Temporal.Duration")]
    pub latency: Duration,
    pub response: Bytes,
}

js_object!(into; ProbeResult { latency, response });

#[duplicate::duplicate_item(Kind; [Outbound]; [Inbound]; [DnsServiceRef];)]
#[napi]
impl Kind {
    #[napi(getter)]
    pub fn id(&self) -> f64 {
        self.value.0.get() as f64
    }

    #[napi(getter)]
    pub fn label(&self) -> Either<String, ()> {
        match &self.label {
            Some(label) => Either::A(label.clone()),
            None => Either::B(()),
        }
    }

    #[napi]
    pub fn equals(&self, other: &Kind) -> bool {
        self.value == other.value
    }

    #[napi]
    pub fn close(&self, env: Env) -> Result<()> {
        Host::get(&env)?
            .resources
            .close(self.value.into())
            .map_err(invalid)
    }

    #[napi]
    pub fn drain(&self, env: Env, options: Option<Unknown<'_>>) -> Result<()> {
        let timeout = match options {
            Some(value) if value.get_type()? != napi::ValueType::Undefined => {
                DrainOptions::from_js(&env, value)?
                    .timeout
                    .map(|timeout| timeout.0)
            }
            _ => None,
        };
        Host::get(&env)?
            .resources
            .drain(self.value.into(), timeout)
            .map_err(invalid)
    }

    #[napi]
    pub fn wait(&self, env: Env) -> Result<sys::napi_value> {
        let host = Host::get(&env)?;
        let released = host.resources.released(self.value.into());
        let promise = host.spawn(
            &env,
            async move {
                released.await;
                Ok::<_, String>(())
            },
            |_, _| Ok(crate::convert::Undefined),
        )?;
        crate::api::returned(&env, promise)
    }
}
