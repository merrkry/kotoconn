//! DNS messages exchanged with policy: request construction and read-only message views.

use crate::convert::{FromJs, IntoJs, Result, invalid};
use crate::native::{Bytes, Inbound, IpAddr, TypeCode, js_class};
use hickory_proto::{
    op::{Message, Query},
    rr::{self, Name, RData, rdata},
    serialize::binary::{BinEncodable, BinEncoder, NameEncoding},
};
use kotoconn_config as config;
use napi::{
    Env, JsValue, ValueType,
    bindgen_prelude::{JsObjectValue, Object, ToNapiValue, Unknown},
    sys,
};
use napi_derive::napi;
use ts_rs::TS;

/// Record types whose data is a normalized domain name.
const NAME_TYPES: [rr::RecordType; 4] = [
    rr::RecordType::ANAME,
    rr::RecordType::CNAME,
    rr::RecordType::NS,
    rr::RecordType::PTR,
];

/// Mnemonics of the RFC 1035 and RFC 2136 response codes, indexed by code.
const RESPONSE_CODE_NAMES: [&str; 11] = [
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET",
    "NXRRSET", "NOTAUTH", "NOTZONE",
];

// These types have TypeScript declarations derived from hickory and the tables above.
macro_rules! declared {
    ($type:ident, $cfg:ident => $inline:expr) => {
        impl TS for $type {
            type WithoutGenerics = Self;
            type OptionInnerType = Self;

            fn name(_: &ts_rs::Config) -> String {
                stringify!($type).into()
            }

            fn inline($cfg: &ts_rs::Config) -> String {
                $inline
            }

            fn decl(cfg: &ts_rs::Config) -> String {
                format!("type {} = {};", <Self as TS>::name(cfg), Self::inline(cfg))
            }

            fn decl_concrete(cfg: &ts_rs::Config) -> String {
                Self::decl(cfg)
            }
        }
    };
}

/// Builds an IN-class query with recursion desired and a random message ID.
pub(crate) fn request(name: &str, record_type: RecordType) -> Result<config::DnsRequest> {
    if name.is_empty() {
        return Err(invalid("DNS name must not be empty"));
    }

    let mut name = name
        .parse::<Name>()
        .map_err(|e| invalid(format!("invalid DNS name: {e}")))?;
    name.set_fqdn(true);

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.queries.push(Query::query(name, record_type.0));
    Ok(message.into())
}

/// Lowercase without the final dot, except for the root `.`.
fn view_name(name: &Name) -> String {
    let name = name.to_lowercase().to_utf8();
    match name.strip_suffix('.') {
        Some(stripped) if !stripped.is_empty() => stripped.to_owned(),
        _ => name,
    }
}

/// Known types by name, others by number.
#[derive(Clone, Copy)]
pub(crate) struct RecordType(pub rr::RecordType);

impl RecordType {
    /// Names that hickory both prints and parses, so policy can pass every name it reads.
    fn known_name(self) -> Option<&'static str> {
        let name: &'static str = self.0.into();
        (name.parse::<rr::RecordType>().ok() == Some(self.0)).then_some(name)
    }

    fn names() -> impl Iterator<Item = &'static str> {
        (0..=u16::MAX).filter_map(|code| Self(code.into()).known_name())
    }
}

declared!(RecordType, _cfg => RecordType::names()
    .map(|name| format!("\"{name}\""))
    .chain(["number".into()])
    .collect::<Vec<_>>()
    .join(" | "));

impl FromJs for RecordType {
    fn from_js(env: &Env, value: Unknown<'_>) -> Result<Self> {
        if value.get_type()? != ValueType::String {
            return Ok(Self(TypeCode::from_js(env, value)?.0.into()));
        }

        let name = String::from_js(env, value)?;
        name.parse::<rr::RecordType>()
            .ok()
            .map(Self)
            .filter(|record_type| record_type.known_name() == Some(name.as_str()))
            .ok_or_else(|| invalid(format!("unknown DNS record type name: {name}")))
    }
}

impl IntoJs for RecordType {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        match self.known_name() {
            Some(name) => name.into_js(env),
            None => u16::from(self.0).into_js(env),
        }
    }
}

/// Known response codes by mnemonic, others by number.
pub(crate) struct ResponseCode(pub hickory_proto::op::ResponseCode);

declared!(ResponseCode, _cfg => RESPONSE_CODE_NAMES
    .iter()
    .map(|name| format!("\"{name}\""))
    .chain(["number".into()])
    .collect::<Vec<_>>()
    .join(" | "));

impl IntoJs for ResponseCode {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        let code = u16::from(self.0);
        match RESPONSE_CODE_NAMES.get(usize::from(code)) {
            Some(name) => (*name).into_js(env),
            None => code.into_js(env),
        }
    }
}

enum RecordData {
    Address(IpAddr),
    Name(String),
    /// Uncompressed RDATA wire bytes.
    Bytes(Bytes),
}

pub(crate) struct DnsRecord {
    name: String,
    record_type: RecordType,
    class: u16,
    ttl: u32,
    data: RecordData,
}

declared!(DnsRecord, cfg => {
    let names = NAME_TYPES
        .map(|record_type| {
            // SAFETY: every name-valued type is a named hickory record type.
            let name = RecordType(record_type).known_name().expect("named record type");
            format!("\"{name}\"")
        })
        .join(" | ");

    format!(
        "{{ readonly name: string; readonly class: number; readonly ttl: number }} & (\
         {{ readonly type: \"A\"; readonly data: Extract<IpAddr, {{ readonly version: 4 }}> }} | \
         {{ readonly type: \"AAAA\"; readonly data: Extract<IpAddr, {{ readonly version: 6 }}> }} | \
         {{ readonly type: {names}; readonly data: string }} | \
         {{ readonly type: Exclude<{}, \"A\" | \"AAAA\" | {names}>; readonly data: Uint8Array }})",
        <RecordType as TS>::name(cfg),
    )
});

impl TryFrom<&rr::Record> for DnsRecord {
    type Error = napi::Error;

    fn try_from(record: &rr::Record) -> Result<Self> {
        let record_type = record.record_type();

        let data = match &record.data {
            RData::A(rdata::A(address)) => RecordData::Address(config::IpAddr::V4(*address).into()),
            RData::AAAA(rdata::AAAA(address)) => {
                RecordData::Address(config::IpAddr::V6(*address).into())
            }
            RData::ANAME(rdata::ANAME(name))
            | RData::CNAME(rdata::CNAME(name))
            | RData::NS(rdata::NS(name))
            | RData::PTR(rdata::PTR(name)) => {
                debug_assert!(NAME_TYPES.contains(&record_type));
                RecordData::Name(view_name(name))
            }
            data => {
                // hickory decodes empty RDATA of any type without validating it.
                if matches!(record_type, rr::RecordType::A | rr::RecordType::AAAA)
                    || NAME_TYPES.contains(&record_type)
                {
                    return Err(invalid(format!("malformed DNS {record_type} record data")));
                }

                let mut bytes = Vec::new();
                let mut encoder = BinEncoder::new(&mut bytes);
                encoder.set_name_encoding(NameEncoding::Uncompressed);
                data.emit(&mut encoder)
                    .map_err(|e| invalid(format!("DNS record data: {e}")))?;
                RecordData::Bytes(Bytes(bytes))
            }
        };

        Ok(Self {
            name: view_name(&record.name),
            record_type: RecordType(record_type),
            class: record.dns_class.into(),
            ttl: record.ttl,
            data,
        })
    }
}

impl IntoJs for DnsRecord {
    fn into_js(self, env: &Env) -> Result<Unknown<'_>> {
        let mut view = Object::new(env)?;
        view.set_named_property("name", self.name.into_js(env)?)?;
        view.set_named_property("type", self.record_type.into_js(env)?)?;
        view.set_named_property("class", self.class.into_js(env)?)?;
        view.set_named_property("ttl", self.ttl.into_js(env)?)?;
        let data = match self.data {
            RecordData::Address(address) => address.into_js(env)?,
            RecordData::Name(name) => name.into_js(env)?,
            RecordData::Bytes(bytes) => bytes.into_js(env)?,
        };
        view.set_named_property("data", data)?;
        frozen(env, view)
    }
}

/// Views are read-only, like the native values they describe.
fn frozen<'env>(env: &'env Env, mut view: Object<'_>) -> Result<Unknown<'env>> {
    view.freeze()?;
    view.into_unknown(env)
}

#[napi]
#[derive(Clone, TS)]
#[ts(
    type = "{ readonly query: { readonly name: string; readonly type: RecordType; readonly class: number }; readonly inbound: Inbound | undefined; readonly source: SocketAddr | undefined; readonly protocol: TransportProtocol | undefined; readonly __brand: unique symbol }"
)]
pub struct Request {
    pub(crate) value: config::DnsRequest,
    pub(crate) info: Option<config::DnsRequestInfo>,
}

impl From<config::DnsRequest> for Request {
    fn from(value: config::DnsRequest) -> Self {
        Self { value, info: None }
    }
}

#[napi]
impl Request {
    #[napi(getter)]
    pub fn query(&self, env: Env) -> Result<sys::napi_value> {
        let [query] = self.value.queries.as_slice() else {
            return Err(invalid("expected exactly one DNS question"));
        };

        let mut view = Object::new(&env)?;
        view.set_named_property("name", view_name(&query.name).into_js(&env)?)?;
        view.set_named_property("type", RecordType(query.query_type).into_js(&env)?)?;
        view.set_named_property("class", u16::from(query.query_class).into_js(&env)?)?;
        Ok(frozen(&env, view)?.raw())
    }

    #[napi(getter)]
    pub fn inbound(&self, env: Env) -> Result<sys::napi_value> {
        let inbound: Option<Inbound> = match self.info {
            Some(info) => {
                let label = crate::host::Host::get(&env)?
                    .resources
                    .label(info.inbound.into());
                Some(Inbound::new(info.inbound, label))
            }
            None => None,
        };
        Ok(inbound.into_js(&env)?.raw())
    }

    #[napi(getter)]
    pub fn source(&self, env: Env) -> Result<sys::napi_value> {
        let source: Option<crate::data::SocketAddr> = self.info.map(|info| info.source.into());
        Ok(source.into_js(&env)?.raw())
    }

    #[napi(getter)]
    pub fn protocol(&self, env: Env) -> Result<sys::napi_value> {
        let protocol: Option<crate::data::TransportProtocol> =
            self.info.map(|info| info.protocol.into());
        Ok(protocol.into_js(&env)?.raw())
    }
}

#[napi]
#[derive(Clone, derive_more::From, derive_more::Into, TS)]
#[ts(
    type = "{ readonly code: ResponseCode; readonly answers: readonly DnsRecord[]; readonly __brand: unique symbol }"
)]
pub struct Response {
    pub(crate) value: config::DnsResponse,
}

#[napi]
impl Response {
    #[napi(getter)]
    pub fn code(&self, env: Env) -> Result<sys::napi_value> {
        Ok(ResponseCode(self.value.metadata.response_code)
            .into_js(&env)?
            .raw())
    }

    #[napi(getter)]
    pub fn answers(&self, env: Env) -> Result<sys::napi_value> {
        let answers = self
            .value
            .answers
            .iter()
            .map(DnsRecord::try_from)
            .collect::<Result<Vec<_>>>()?;
        Ok(answers.into_js(&env)?.raw())
    }
}

js_class!(Request, Response);
