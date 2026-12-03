#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[path = "support/resources.rs"]
mod resources;

use hickory_proto::{
    op::{Message, OpCode, ResponseCode},
    rr::{self, Name, RData, Record, rdata},
};
use kotoconn_config::*;
use resources::load;

fn name(text: &str) -> Name {
    Name::from_ascii(text).unwrap()
}

/// The handler of the first DNS listener.
fn answer(recorder: &resources::Recorder) -> DnsPolicy {
    recorder
        .created()
        .into_iter()
        .find_map(|(_, config)| match config {
            ResourceConfig::DnsListener(listener) => Some(listener.answer),
            _ => None,
        })
        .unwrap()
}

fn listener(handler: &str) -> String {
    format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            await daemon.dnsListener({{label: 'dns-in', listen: {{address: k.ip('127.0.0.1'), port: 0}}, protocols: ['udp'], answer: {handler}}});
            await daemon.serve();
        }}
        "#
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_requests_are_recursive_internet_queries_with_read_only_views() {
    let (script, recorder) = load(&listener(
        r#"request => {
            const {query} = request;
            if (query.name !== 'www.example.com' || query.type !== 'AAAA' || query.class !== 1) throw Error('query view');
            if (!request.inbound.equals(request.inbound) || request.inbound.id !== 1 || request.inbound.label !== 'dns-in' || request.source.port !== 5353 || request.protocol !== 'udp') throw Error('listener context');
            try { query.name = 'changed'; } catch {}
            if (query.name !== 'www.example.com') throw Error('writable view');

            for (const type of ['aaaa', '*', 'IXFR', 65536, 1.5]) {
                let rejected = false;
                try { k.dnsRequest('example.com', type); } catch { rejected = true; }
                if (!rejected) throw Error(`accepted record type ${type}`);
            }
            let empty = false;
            try { k.dnsRequest('', 'A'); } catch { empty = true; }
            if (!empty) throw Error('accepted an empty name');

            const unknown = k.dnsRequest('.', 65280);
            if (unknown.query.name !== '.' || unknown.query.type !== 65280) throw Error('unknown query');
            const fresh = k.dnsRequest('WWW.Example.com', 28);
            if (fresh.inbound !== undefined || fresh.source !== undefined || fresh.protocol !== undefined) throw Error('fresh context');
            const wire = k.requestBytes(fresh);
            // A response echoes the question with the QR flag set.
            wire[2] |= 0x80;
            return k.respond(k.dnsResponse(wire));
        }"#,
    ))
    .await;

    let mut message = Message::query();
    message.queries.push(hickory_proto::op::Query::query(
        name("WWW.Example.com."),
        rr::RecordType::AAAA,
    ));
    let info = DnsRequestInfo {
        inbound: InboundId(std::num::NonZeroU64::MIN),
        source: "192.0.2.1:5353".parse().unwrap(),
        protocol: TransportProtocol::Udp,
    };
    let result = script
        .dns(&answer(&recorder), message.into(), Some(info))
        .await
        .unwrap();

    let DnsHandlerResult::Response(response) = result else {
        panic!("expected a response");
    };
    let [query] = response.queries.as_slice() else {
        panic!("one question")
    };
    assert!(response.metadata.recursion_desired);
    assert!(query.name.is_fqdn());
    assert_eq!(query.query_class, rr::DNSClass::IN);
    assert_eq!(query.query_type, rr::RecordType::AAAA);
}

/// A response as the byte array literal that policy passes to `k.dns_response`.
fn response(answers: Vec<Record>) -> String {
    let mut message = Message::response(7, OpCode::Query);
    message.metadata.response_code = ResponseCode::NXDomain;
    message.answers = answers;
    format!("new Uint8Array({:?})", message.to_vec().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_views_expose_addresses_names_and_uncompressed_data() {
    let answers = response(vec![
        Record::from_rdata(
            name("WWW.Example.com."),
            300,
            RData::CNAME(rdata::CNAME(name("Edge.Example.NET."))),
        ),
        Record::from_rdata(
            name("edge.example.net."),
            60,
            RData::A(rdata::A([192, 0, 2, 1].into())),
        ),
        Record::from_rdata(
            name("edge.example.net."),
            60,
            RData::AAAA(rdata::AAAA("2001:db8::1".parse().unwrap())),
        ),
        Record::from_rdata(
            name("example.com."),
            60,
            RData::MX(rdata::MX::new(10, name("mail.example.com."))),
        ),
        // A compressing encoder would replace the shared suffix with a pointer.
        Record::from_rdata(
            name("example."),
            60,
            RData::SOA(rdata::SOA::new(
                name("ns.example."),
                name("h.example."),
                1,
                2,
                3,
                4,
                5,
            )),
        ),
    ]);
    // hickory decodes a zero-length RDATA of any type into this variant.
    let empty = response(vec![Record::from_rdata(
        name("example."),
        60,
        RData::Update0(rr::RecordType::A),
    )]);

    load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            const response = k.dnsResponse({answers});
            if (response.code !== 'NXDOMAIN') throw Error('code');
            const [alias, v4, v6, mx, soa] = response.answers;
            if (alias.name !== 'www.example.com' || alias.type !== 'CNAME' || alias.data !== 'edge.example.net') throw Error('cname');
            if (alias.ttl !== 300 || alias.class !== 1) throw Error('cname metadata');
            if (v4.type !== 'A' || v4.data.version !== 4 || v4.data.toString() !== '192.0.2.1') throw Error('a');
            if (v6.type !== 'AAAA' || v6.data.version !== 6 || v6.data.toString() !== '2001:db8::1') throw Error('aaaa');
            const bytes = (record) => record.data instanceof Uint8Array && JSON.stringify(Array.from(record.data));
            const mail = [4, 109, 97, 105, 108, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0];
            if (mx.type !== 'MX' || bytes(mx) !== JSON.stringify([0, 10, ...mail])) throw Error('mx');
            const names = [2, 110, 115, 7, 101, 120, 97, 109, 112, 108, 101, 0, 1, 104, 7, 101, 120, 97, 109, 112, 108, 101, 0];
            const counters = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5];
            if (bytes(soa) !== JSON.stringify([...names, ...counters])) throw Error('soa');

            let rejected = false;
            try {{ k.dnsResponse({empty}).answers; }} catch {{ rejected = true; }}
            if (!rejected) throw Error('empty address data was accepted');
            await daemon.serve();
        }}
        "#
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_resolver_turns_a_custom_query_function_into_a_resolve_policy() {
    let mut a = Message::response(1, hickory_proto::op::OpCode::Query);
    a.answers.push(Record::from_rdata(
        name("app.example."),
        60,
        RData::CNAME(rdata::CNAME(name("edge.example."))),
    ));
    a.answers.push(Record::from_rdata(
        name("edge.example."),
        60,
        RData::A(rdata::A([192, 0, 2, 10].into())),
    ));
    let mut aaaa = Message::response(2, hickory_proto::op::OpCode::Query);
    aaaa.answers.push(Record::from_rdata(
        name("app.example."),
        60,
        RData::AAAA(rdata::AAAA("2001:db8::10".parse().unwrap())),
    ));
    let a = format!("new Uint8Array({:?})", a.to_vec().unwrap());
    let aaaa = format!("new Uint8Array({:?})", aaaa.to_vec().unwrap());

    load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ dnsResolver }} from '@kotoconn/api';
        export default async function (daemon) {{
            const resolve = dnsResolver(async (request) => {{
                if (request.query.type === 'A') return k.dnsResponse({a});
                return k.dnsResponse({aaaa});
            }});
            const addresses = await resolve('app.example');
            const list = addresses.map(a => a.toString()).join(',');
            if (list !== '192.0.2.10,2001:db8::10') throw Error(`unexpected addresses: ${{list}}`);
            await daemon.serve();
        }}
        "#
    ))
    .await;
}
