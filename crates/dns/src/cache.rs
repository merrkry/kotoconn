use hickory_net::proto::{
    op::{DnsRequest, Message, ResponseCode},
    rr::{DNSClass, Name, RData, RecordType},
};
use kotoconn_config::DnsResponse;
use moka::{Expiry, sync::Cache};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    name: Name,
    query_type: RecordType,
    query_class: DNSClass,
    recursion_desired: bool,
    checking_disabled: bool,
    authentic_data: bool,
    edns: Option<EdnsKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct EdnsKey {
    version: u8,
    max_payload: u16,
    dnssec_ok: bool,
    z: u16,
}

#[derive(Clone)]
struct Entry {
    message: Message,
    inserted: tokio::time::Instant,
    ttl: Duration,
}

struct EntryExpiry;

impl Expiry<CacheKey, Entry> for EntryExpiry {
    fn expire_after_create(
        &self,
        _key: &CacheKey,
        value: &Entry,
        _created: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }

    fn expire_after_update(
        &self,
        _key: &CacheKey,
        value: &Entry,
        _updated: Instant,
        _remaining: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

pub(crate) struct ResponseCache(Cache<CacheKey, Entry>);

impl ResponseCache {
    pub fn new(capacity: u32) -> Self {
        Self(
            Cache::builder()
                .max_capacity(u64::from(capacity))
                .expire_after(EntryExpiry)
                .build(),
        )
    }

    pub fn key(request: &DnsRequest) -> Option<CacheKey> {
        // Client-specific EDNS options and authenticated/non-standard messages
        // must reach the upstream. All relevant query and EDNS flags stay in the key.
        if request.signature.is_some()
            || !request.answers.is_empty()
            || !request.authorities.is_empty()
            || !request.additionals.is_empty()
            || request.queries.len() != 1
            || request.metadata.truncation
            || request.metadata.response_code != ResponseCode::NoError
        {
            return None;
        }
        let edns = match &request.edns {
            Some(edns) => {
                if !edns.options().as_ref().is_empty() {
                    return None;
                }
                let flags = edns.flags();
                Some(EdnsKey {
                    version: edns.version(),
                    max_payload: edns.max_payload(),
                    dnssec_ok: flags.dnssec_ok,
                    z: flags.z,
                })
            }
            None => None,
        };
        let query = &request.queries[0];
        Some(CacheKey {
            name: query.name.to_lowercase(),
            query_type: query.query_type,
            query_class: query.query_class,
            recursion_desired: request.metadata.recursion_desired,
            checking_disabled: request.metadata.checking_disabled,
            authentic_data: request.metadata.authentic_data,
            edns,
        })
    }

    pub fn get(&self, key: &CacheKey, request: &DnsRequest) -> Option<DnsResponse> {
        let entry = self.0.get(key)?;
        let elapsed = entry.inserted.elapsed();
        if elapsed >= entry.ttl {
            self.0.invalidate(key);
            return None;
        }

        let mut message = entry.message;
        message.metadata.id = request.metadata.id;
        message.queries = request.queries.clone();
        let seconds = elapsed.as_secs().min(u64::from(u32::MAX)) as u32;
        for record in message
            .answers
            .iter_mut()
            .chain(message.authorities.iter_mut())
            .chain(message.additionals.iter_mut())
        {
            record.ttl = record.ttl.saturating_sub(seconds);
        }
        DnsResponse::from_message(message).ok()
    }

    pub fn insert(&self, key: CacheKey, response: &Message) {
        if response.metadata.truncation
            || response.signature.is_some()
            || !matches!(
                response.metadata.response_code,
                ResponseCode::NoError | ResponseCode::NXDomain
            )
            || response
                .edns
                .as_ref()
                .is_some_and(|edns| !edns.options().as_ref().is_empty())
        {
            return;
        }

        let query_type = response.queries.first().map(|query| query.query_type);
        let positive = response.metadata.response_code == ResponseCode::NoError
            && response.answers.iter().any(|record| {
                Some(record.record_type()) == query_type || query_type == Some(RecordType::ANY)
            });
        let records_ttl = response
            .answers
            .iter()
            .chain(response.authorities.iter())
            .chain(response.additionals.iter())
            .map(|record| record.ttl)
            .min();
        let ttl = if positive {
            records_ttl
        } else {
            negative_ttl(response).map(|ttl| records_ttl.map_or(ttl, |records| records.min(ttl)))
        };
        let Some(ttl) = ttl.filter(|ttl| *ttl > 0) else {
            return;
        };

        let mut message = response.clone();
        if !positive {
            for record in &mut message.authorities {
                if record.record_type() == RecordType::SOA {
                    record.ttl = record.ttl.min(ttl);
                }
            }
        }

        self.0.insert(
            key,
            Entry {
                message,
                inserted: tokio::time::Instant::now(),
                ttl: Duration::from_secs(u64::from(ttl)),
            },
        );
    }
}

fn negative_ttl(message: &Message) -> Option<u32> {
    message
        .authorities
        .iter()
        .find_map(|record| match &record.data {
            RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_net::proto::{
        op::Query,
        rr::{
            Name, RData, Record,
            rdata::{A, CNAME, SOA},
        },
    };

    #[tokio::test(start_paused = true)]
    async fn cache_ages_all_sections_and_expires_at_positive_and_negative_ttl() {
        let cache = ResponseCache::new(8);
        let mut message = Message::query();
        message.queries.push(Query::query(
            Name::from_ascii("alias.example.").unwrap(),
            RecordType::A,
        ));
        let mut request = DnsRequest::from(message);
        let key = ResponseCache::key(&request).unwrap();

        let mut response = Message::response(1, hickory_net::proto::op::OpCode::Query);
        response.queries = request.queries.clone();
        response.answers.push(Record::from_rdata(
            Name::from_ascii("alias.example.").unwrap(),
            2,
            RData::CNAME(CNAME(Name::from_ascii("target.example.").unwrap())),
        ));
        response.answers.push(Record::from_rdata(
            Name::from_ascii("target.example.").unwrap(),
            60,
            RData::A(A([192, 0, 2, 1].into())),
        ));
        cache.insert(key.clone(), &response);
        tokio::time::advance(Duration::from_secs(1)).await;
        request.metadata.id = 42;
        let mut mixed_case = Message::query();
        mixed_case.metadata.id = 99;
        mixed_case.queries.push(Query::query(
            Name::from_ascii("AlIaS.ExAmPlE.").unwrap(),
            RecordType::A,
        ));
        let mixed_request = DnsRequest::from(mixed_case);
        assert_eq!(ResponseCache::key(&mixed_request).as_ref(), Some(&key));
        let mixed_cached = cache.get(&key, &mixed_request).unwrap();
        assert_eq!(mixed_cached.metadata.id, 99);
        assert_eq!(mixed_cached.queries[0].name.to_ascii(), "AlIaS.ExAmPlE.");
        let cached = cache.get(&key, &request).unwrap();
        assert_eq!(cached.metadata.id, 42);
        assert_eq!(cached.answers[0].ttl, 1);
        assert_eq!(cached.answers[1].ttl, 59);
        assert_eq!(
            Message::from_vec(&cached.to_vec().unwrap())
                .unwrap()
                .metadata
                .id,
            42
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cache.get(&key, &request).is_none());

        let mut response = Message::response(1, hickory_net::proto::op::OpCode::Query);
        response.queries = request.queries.clone();
        response.metadata.response_code = ResponseCode::NXDomain;
        response.authorities.push(Record::from_rdata(
            Name::from_ascii("example.").unwrap(),
            60,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.").unwrap(),
                Name::from_ascii("hostmaster.example.").unwrap(),
                1,
                60,
                60,
                60,
                2,
            )),
        ));
        cache.insert(key.clone(), &response);
        tokio::time::advance(Duration::from_secs(1)).await;
        let cached = cache.get(&key, &request).unwrap();
        assert_eq!(cached.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(cached.authorities[0].ttl, 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cache.get(&key, &request).is_none());
    }

    #[test]
    fn cache_key_distinguishes_query_and_edns_flags_and_skips_options() {
        use hickory_net::proto::{op::Edns, rr::rdata::opt::EdnsOption};

        let make_query = |name: &str| {
            let mut message = Message::query();
            message
                .queries
                .push(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
            message
        };

        let base = ResponseCache::key(&DnsRequest::from(make_query("Example.COM."))).unwrap();
        let lower = ResponseCache::key(&DnsRequest::from(make_query("example.com."))).unwrap();
        assert_eq!(base, lower);

        let mut cd = make_query("example.com.");
        cd.metadata.checking_disabled = true;
        assert_ne!(ResponseCache::key(&DnsRequest::from(cd)).unwrap(), base);

        let mut ad = make_query("example.com.");
        ad.metadata.authentic_data = true;
        assert_ne!(ResponseCache::key(&DnsRequest::from(ad)).unwrap(), base);

        let mut edns_msg = make_query("example.com.");
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        edns_msg.edns = Some(edns);
        let with_do = ResponseCache::key(&DnsRequest::from(edns_msg)).unwrap();
        assert_ne!(with_do, base);

        let mut edns_opt = make_query("example.com.");
        let mut edns = Edns::new();
        edns.options_mut()
            .insert(EdnsOption::Subnet("192.0.2.0/24".parse().unwrap()));
        edns_opt.edns = Some(edns);
        assert!(ResponseCache::key(&DnsRequest::from(edns_opt)).is_none());
    }
}
