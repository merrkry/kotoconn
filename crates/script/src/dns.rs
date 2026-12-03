//! DNS messages exchanged with policy: request construction and read-only message views.

use crate::class::native_class;
use crate::convert::{Bytes, FromJs, IntoJs, OrUndefined, ReadonlyVec, Result, invalid};
use crate::data::SocketAddr;
use hickory_proto::{
    op::{Message, Query},
    rr::{self, Name, RData, rdata},
    serialize::binary::{BinEncodable, BinEncoder, NameEncoding},
};
use kotoconn_config as config;
use napi::{
    Env, ValueType,
    bindgen_prelude::{JsObjectValue, Object, ToNapiValue, Unknown},
};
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

/// Known record types sorted by numeric code: every entry is both printed and parsed by hickory.
static KNOWN_RECORD_TYPES: std::sync::LazyLock<Vec<(u16, &'static str)>> =
    std::sync::LazyLock::new(|| {
        (0..=u16::MAX)
            .filter_map(|code| {
                let record_type = rr::RecordType::from(code);
                if matches!(record_type, rr::RecordType::Unknown(_)) {
                    return None;
                }
                let name: &'static str = record_type.into();
                (name.parse::<rr::RecordType>().ok() == Some(record_type)).then_some((code, name))
            })
            .collect()
    });

/// Known types by name, others by number.
#[derive(Clone, Copy)]
pub(crate) struct RecordType(pub rr::RecordType);

impl RecordType {
    /// Names that hickory both prints and parses, so policy can pass every name it reads.
    fn known_name(self) -> Option<&'static str> {
        let code = u16::from(self.0);
        KNOWN_RECORD_TYPES
            .binary_search_by_key(&code, |&(known, _)| known)
            .ok()
            .map(|index| KNOWN_RECORD_TYPES[index].1)
    }

    fn names() -> impl Iterator<Item = &'static str> {
        KNOWN_RECORD_TYPES.iter().map(|&(_, name)| name)
    }
}

declared!(RecordType, _cfg => RecordType::names()
    .map(|name| format!("\"{name}\""))
    .chain(["number".into()])
    .collect::<Vec<_>>()
    .join(" | "));

impl<'env> FromJs<'env> for RecordType {
    fn from_js(env: &'env Env, value: Unknown<'env>) -> Result<Self> {
        if value.get_type()? != ValueType::String {
            return Ok(Self(u16::from_js(env, value)?.into()));
        }

        let name = String::from_js(env, value)?;
        name.parse::<rr::RecordType>()
            .ok()
            .map(Self)
            .filter(|record_type| record_type.known_name() == Some(name.as_str()))
            .ok_or_else(|| invalid(format!("unknown DNS record type name: {name}")))
    }
}

impl<'env> IntoJs<'env> for RecordType {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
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

impl<'env> IntoJs<'env> for ResponseCode {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
        let code = u16::from(self.0);
        match RESPONSE_CODE_NAMES.get(usize::from(code)) {
            Some(name) => (*name).into_js(env),
            None => code.into_js(env),
        }
    }
}

enum RecordData {
    Address(config::IpAddr),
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
            #[expect(
                clippy::expect_used,
                reason = "every name-valued type in NAME_TYPES is a named hickory record type"
            )]
            let name = RecordType(record_type).known_name().expect("named record type");
            format!("\"{name}\"")
        })
        .join(" | ");

    format!(
        "{{ readonly name: string; readonly class: number; readonly ttl: number }} & (\
         {{ readonly type: \"A\"; readonly data: IPv4 }} | \
         {{ readonly type: \"AAAA\"; readonly data: IPv6 }} | \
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
            RData::A(rdata::A(address)) => RecordData::Address(config::IpAddr::V4(*address)),
            RData::AAAA(rdata::AAAA(address)) => RecordData::Address(config::IpAddr::V6(*address)),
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

impl<'env> IntoJs<'env> for DnsRecord {
    fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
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

macro_rules! frozen_view {
    ($name:ident { $($field:ident as $js:literal : $ty:ty),* $(,)? }) => {
        struct $name {
            $($field: $ty),*
        }

        impl<'env> IntoJs<'env> for $name {
            fn into_js(self, env: &'env Env) -> Result<Unknown<'env>> {
                let mut view = Object::new(env)?;
                $(view.set_named_property($js, self.$field.into_js(env)?)?;)*
                frozen(env, view)
            }
        }

        impl ts_rs::TS for $name {
            type WithoutGenerics = Self;
            type OptionInnerType = Self;

            fn name(cfg: &ts_rs::Config) -> String {
                Self::inline(cfg)
            }

            fn inline(cfg: &ts_rs::Config) -> String {
                let fields = [$(format!("readonly {}: {}", $js, <$ty as ts_rs::TS>::name(cfg))),*];
                format!("{{ {} }}", fields.join("; "))
            }

            fn decl(cfg: &ts_rs::Config) -> String {
                Self::inline(cfg)
            }

            fn decl_concrete(cfg: &ts_rs::Config) -> String {
                Self::inline(cfg)
            }
        }
    };
}

frozen_view!(DnsQuestion {
    name as "name": String,
    record_type as "type": RecordType,
    class as "class": u16,
});

#[derive(Clone, TS)]
#[ts(type = "Request")]
pub(crate) struct Request {
    pub value: config::DnsRequest,
    pub info: Option<config::DnsRequestInfo>,
}

impl From<config::DnsRequest> for Request {
    fn from(value: config::DnsRequest) -> Self {
        Self { value, info: None }
    }
}

native_class! {
    Request(Request) {
        get query(this, _env) -> DnsQuestion {
            let [query] = this.value.queries.as_slice() else {
                return Err(invalid("expected exactly one DNS question"));
            };
            Ok(DnsQuestion {
                name: view_name(&query.name),
                record_type: RecordType(query.query_type),
                class: query.query_class.into(),
            })
        }

        get inbound(this, _env) -> OrUndefined<config::InboundId> {
            Ok(OrUndefined(this.info.map(|info| info.inbound)))
        }

        get source(this, _env) -> OrUndefined<SocketAddr> {
            Ok(OrUndefined(this.info.map(|info| info.source.into())))
        }

        get protocol(this, _env) -> OrUndefined<config::TransportProtocol> {
            Ok(OrUndefined(this.info.map(|info| info.protocol)))
        }
    }
}

#[derive(Clone, TS)]
#[ts(type = "Response")]
pub(crate) struct Response(pub config::DnsResponse);

native_class! {
    Response(Response) {
        get code(this, _env) -> ResponseCode {
            Ok(ResponseCode(this.0.metadata.response_code))
        }

        get answers(this, _env) -> ReadonlyVec<DnsRecord> {
            let answers = this
                .0
                .answers
                .iter()
                .map(DnsRecord::try_from)
                .collect::<Result<Vec<_>>>()?;
            Ok(ReadonlyVec(answers))
        }
    }
}
