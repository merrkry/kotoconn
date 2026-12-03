#[path = "support/resources.rs"]
mod resources;

use kotoconn_script::Script;
use resources::{Ending, load};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rejected_subscription_update_keeps_the_current_dialers() {
    let result = evaluate(
        r#"
        import * as k from '@kotoconn/bindings';
        import { subscription } from '@kotoconn/api';
        export default async function (daemon) {
            const config = {via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()};
            let entries = new Map([['a', config]]);
            let reject = false;
            await using subscribed = await subscription(daemon, {
                load: async () => entries, interval: { hours: 1 }, drain: { seconds: 1 },
                update: () => { if (reject) throw Error('consumer could not apply update'); },
            });
            const [original] = subscribed.outbounds;
            entries = new Map([['b', config]]);
            reject = true;
            try { await subscribed.refresh(); } catch {}
            if (!subscribed.outbounds[0].equals(original)) throw Error('failed update replaced current outbounds');
            await daemon.serve();
        }
        "#,
    )
    .await;
    assert!(result.is_ok(), "{}", result.err().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_removes_routes_that_an_installation_adds_meanwhile() {
    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { autoRoute } from '@kotoconn/api';
        export default async function (daemon) {
            let release;
            let entered;
            const installing = new Promise(resolve => { entered = resolve; });
            const resume = new Promise(resolve => { release = resolve; });
            const rules = new Set();
            daemon.signal.addEventListener('abort', () => release(), { once: true });
            const exec = async argv => {
                const [, family, kind, operation] = argv;
                if (kind === 'rule') {
                    const priority = argv[5];
                    const key = `${family}/${priority}`;
                    if (operation === 'del') {
                        return {status: rules.delete(key) ? 0 : 2, stdout: '', stderr: ''};
                    }
                    if (family === '-6' && priority === '9002') {
                        entered();
                        await resume;
                    }
                    rules.add(key);
                }
                return {status: 0, stdout: '', stderr: ''};
            };
            await daemon.outbound({
                via: k.hostNetwork({}),
                protocol: k.directOutbound(),
                resolveServer: () => {
                    if (rules.size !== 0) throw Error(`installation added rules after cleanup: ${[...rules]}`);
                    return [];
                },
            });
            const install = autoRoute({
                interface: 'testtun0', mark: 8226, exec, signal: daemon.signal,
                inbound: {drain() {}, async wait() {}},
            });
            await installing;
            daemon.ready();
            await install;
        }
        "#,
    )
    .await;

    script.shutdown().await.unwrap();
    let result = script.resolve(&recorder.resolve_server(), "check").await;
    assert!(result.is_ok(), "{}", result.err().unwrap());
}

async fn evaluate(source: &str) -> Result<Script, kotoconn_script::Error> {
    resources::start(&[("main.ts", source)])
        .await
        .map(|(script, _)| script)
}

// Minimal resources exercise the public Script entry points, without a proxy configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resources_register_their_handlers_and_each_handler_family_is_callable() {
    use kotoconn_config::{
        DnsHandlerResult, DnsRequest, Endpoint, ResourceConfig, RouteDecision, SessionInfo,
        TransportProtocol,
    };

    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            await daemon.outbound({via: k.hostNetwork({}), resolveServer: async () => [k.ip('127.0.0.1')], protocol: k.directOutbound()});
            await daemon.inbound({
                label: 'http-in',
                implementation: k.httpInbound({listen: {address: k.ip('127.0.0.1'), port: 0}}),
                udpIdleTimeout: { seconds: 1 },
                route: flow => {
                    if (flow.protocol !== 'udp' || flow.destination.domain !== 'test.invalid' || flow.destination.port !== 53) {
                        throw Error('flow was not preserved');
                    }
                    if (flow.inbound.label !== 'http-in') {
                        throw Error(`inbound label was not preserved: ${flow.inbound.label}`);
                    }
                    if (!flow.source.address.equals(k.ip('192.0.2.1')) || flow.source.port !== 12345) {
                        throw Error('source was not preserved');
                    }
                    return k.reject();
                },
            });
            let dnsCalls = 0;
            await daemon.dnsListener({listen: {address: k.ip('127.0.0.1'), port: 0}, protocols: ['udp'], answer: request => {
                if (++dnsCalls === 2) return k.drop();
                if (dnsCalls === 3) throw Error('dns handler failed');
                const wire = k.requestBytes(request);
                wire[2] |= 0x80;
                const response = k.dnsResponse(wire);
                const roundtrip = k.responseBytes(response);
                if (roundtrip.length !== wire.length || roundtrip.some((byte, index) => byte !== wire[index])) {
                    throw Error('DNS bytes changed');
                }
                return k.respond(response);
            }});
            await daemon.serve();
        }
        "#,
    )
    .await;

    let created = recorder.created();
    let [
        (_, ResourceConfig::Outbound(outbound)),
        (inbound, ResourceConfig::Inbound(routing)),
        (_, ResourceConfig::DnsListener(listener)),
    ] = created.as_slice()
    else {
        panic!("unexpected resources: {created:?}");
    };
    assert_eq!(
        script
            .resolve(outbound.resolve_server.as_ref().unwrap(), "test")
            .await
            .unwrap(),
        vec!["127.0.0.1".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(
        script
            .route(
                &routing.route,
                SessionInfo {
                    inbound: kotoconn_config::InboundId(inbound.0),
                    source: "192.0.2.1:12345".parse().unwrap(),
                    protocol: TransportProtocol::Udp,
                    sniff: None,
                    destination: Endpoint::Domain {
                        name: "test.invalid".into(),
                        port: 53
                    },
                }
            )
            .await
            .unwrap(),
        RouteDecision::Reject
    );

    let request = || {
        DnsRequest::new(
            hickory_proto::op::Message::from_vec(&[0; 12]).unwrap(),
            Default::default(),
        )
    };
    let dns = &listener.answer;
    let response = script.dns(dns, request(), None).await.unwrap();
    let DnsHandlerResult::Response(response) = response else {
        panic!("expected a DNS response")
    };
    assert_eq!(response.to_vec().unwrap()[2] & 0x80, 0x80);

    assert!(matches!(
        script.dns(dns, request(), None).await.unwrap(),
        DnsHandlerResult::Drop
    ));
    assert!(
        script
            .dns(dns, request(), None)
            .await
            .unwrap_err()
            .to_string()
            .contains("dns handler failed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resources_close_drain_and_wait_through_their_references() {
    use kotoconn_config::ResourceId;
    use std::{num::NonZeroU64, time::Duration};

    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const host = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});
            const upper = await daemon.outbound({via: host, resolveServer: () => [], protocol: k.socks5Outbound({server: k.domain('proxy.invalid', 1080)})});
            if (!upper.equals(upper) || upper.equals(host)) throw Error('outbound identity');
            upper.drain({timeout: { milliseconds: 1500 }});
            upper.drain({timeout: { milliseconds: 10 }});
            host.close();
            await upper.wait();
            let rejected = false;
            try {
                await daemon.outbound({via: host, resolveServer: () => [], protocol: k.directOutbound()});
            } catch (error) {
                rejected = String(error).includes('referenced resource is closed');
            }
            if (!rejected) throw Error('created an outbound on a closed carrier');
            await daemon.serve();
        }
        "#,
    )
    .await;

    let id = |id| ResourceId(NonZeroU64::new(id).unwrap());
    assert_eq!(recorder.ended(id(1)), Some(Ending::Abort));
    assert_eq!(
        recorder.ended(id(2)),
        Some(Ending::Drain(Some(Duration::from_millis(1500))))
    );
    assert_eq!(recorder.created().len(), 2);
    drop(script);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_fails_on_unhandled_rejections_before_ready() {
    let policy = |floating: &str| {
        format!(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                const options = {{resolveServer: () => [], protocol: k.directOutbound()}};
                const closed = await daemon.outbound({{via: k.hostNetwork({{}}), ...options}});
                closed.close();
                const pending = daemon.outbound({{via: closed, ...options}}){floating};
                await Promise.allSettled([pending]);
                await daemon.serve();
            }}
            "#
        )
    };

    let unhandled = r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const options = {resolveServer: () => [], protocol: k.directOutbound()};
            const closed = await daemon.outbound({via: k.hostNetwork({}), ...options});
            closed.close();
            const rejected = new Promise((resolve) => process.once('unhandledRejection', resolve));
            daemon.outbound({via: closed, ...options});
            await rejected;
            await daemon.serve();
        }
    "#;

    let error = evaluate(unhandled).await.err().unwrap().to_string();
    assert!(
        error.contains("unhandled promise rejection during startup")
            && error.contains("referenced resource is closed"),
        "{error}"
    );

    // Returning early without calling ready()/serve() still surfaces buffered startup rejections.
    let early_return = r#"
        export default async function () {
            const rejected = new Promise((resolve) => process.once('unhandledRejection', resolve));
            Promise.reject(new Error('the real cause'));
            await rejected;
        }
    "#;
    let error = evaluate(early_return).await.err().unwrap().to_string();
    assert!(
        error.contains("daemon.ready()") && error.contains("the real cause"),
        "{error}"
    );
    evaluate(&policy(".catch(() => {})")).await.unwrap();
}

#[tokio::test]
async fn ip_helpers_match_native_addresses_and_reject_invalid_cidrs() {
    let source = r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            for (const [text, ...expected] of [
                ['10.0.0.1', true, false, false, false, false],
                ['fd00::1', true, false, false, false, false],
                ['127.0.0.1', false, true, false, false, false],
                ['::1', false, true, false, false, false],
                ['169.254.1.1', false, false, true, false, false],
                ['fe80::1', false, false, true, false, false],
                ['224.0.0.1', false, false, false, true, false],
                ['ff02::1', false, false, false, true, false],
                ['0.0.0.0', false, false, false, false, true],
                ['::', false, false, false, false, true],
                ['100.64.0.1', false, false, false, false, false],
                ['2001:db8::1', false, false, false, false, false],
                ['::ffff:10.0.0.1', false, false, false, false, false],
            ]) {
                const ip = k.ip(text);
                const actual = [
                    ip.isPrivate(), ip.isLoopback(), ip.isLinkLocal(),
                    ip.isMulticast(), ip.isUnspecified(),
                ];
                if (actual.some((value, index) => value !== expected[index])) {
                    throw Error(`incorrect IP classification: ${text}`);
                }
            }

            for (const [prefix, address, expected] of [
                ['192.168.0.0/24', '192.168.0.255', true],
                ['192.168.0.0/24', '192.168.1.0', false],
                ['192.168.0.42/24', '192.168.0.1', true],
                ['192.168.0.0/24', '::ffff:192.168.0.1', false],
                ['0.0.0.0/0', '203.0.113.1', true],
                ['0.0.0.0/0', '::1', false],
                ['192.0.2.1/32', '192.0.2.1', true],
                ['192.0.2.1/32', '192.0.2.2', false],
                ['fd00::/8', 'fdff:ffff::1', true],
                ['fd00::/8', 'fc00::1', false],
                ['::/0', '2001:db8::1', true],
                ['::/0', '127.0.0.1', false],
                ['::1/128', '::1', true],
                ['::1/128', '::2', false],
            ]) {
                if (k.cidr(prefix).contains(k.ip(address)) !== expected) {
                    throw Error(`incorrect CIDR match: ${prefix}, ${address}`);
                }
            }
            if (k.cidr('192.168.0.0/24').toString() !== '192.168.0.0/24') throw Error('CIDR display');

            const network = k.cidr('192.168.0.0/24');
            for (const address of ['192.168.0.1', {version: 4}, network, null]) {
                let rejected = false;
                try { network.contains(address); } catch { rejected = true; }
                if (!rejected) throw Error('CIDR accepted a value without a native IP');
            }

            for (const prefix of ['', 'invalid', '192.168.0.0', '192.168.0.0/33', '::/129']) {
                let rejected = false;
                try { k.cidr(prefix); } catch (error) {
                    rejected = String(error).includes('invalid CIDR');
                }
                if (!rejected) throw Error(`accepted invalid CIDR: ${prefix}`);
            }
            await daemon.serve();
        }
    "#;
    load(source).await;
}

#[tokio::test]
async fn domain_suffix_matching_observes_dns_label_boundaries() {
    let source = r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            for (const [name, suffix, matches, subdomain] of [
                ['example.com', 'example.com', true, false],
                ['a.b.example.com', 'example.com', true, true],
                ['*.example.com', 'example.com', true, true],
                ['badexample.com', 'example.com', false, false],
                ['example.com.bad', 'example.com', false, false],
                ['example.net', 'example.com', false, false],
                ['example.com.', 'example.com', true, false],
                ['example.com', 'example.com.', true, false],
                ['a.EXAMPLE.com.', 'EXAMPLE.COM.', true, true],
                ['a\\.example.com', 'example.com', false, false],
                ['example.com', '.', true, true],
                ['.', '.', true, false],
                ['.', 'example.com', false, false],
            ]) {
                if (k.domainSuffix(name, suffix) !== matches || k.isSubdomain(name, suffix) !== subdomain) {
                    throw Error(`incorrect domain suffix match: ${name}, ${suffix}`);
                }
            }

            for (const [name, suffix] of [
                ['', 'example.com'], ['example.com', ''],
                ['a..example.com', 'example.com'], ['example.com', 'example..com'],
                ['.example.com', 'example.com'], ['example.com', '.example.com'],
            ]) {
                for (const match of [k.domainSuffix, k.isSubdomain]) {
                    let rejected = false;
                    try { match(name, suffix); } catch (error) {
                        rejected = String(error).includes('domain');
                    }
                    if (!rejected) throw Error(`accepted invalid domain: ${name}, ${suffix}`);
                }
            }
            await daemon.serve();
        }
    "#;
    load(source).await;
}

#[tokio::test]
async fn native_ip_and_target_views_preserve_address_families() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            for (const [text, version] of [['192.0.2.1', 4], ['::1', 6], ['::ffff:192.0.2.1', 6]]) {
                const ip = k.ip(text);
                if (ip.version !== version || ip.toString() !== text || !ip.equals(k.ip(text))) {
                    throw Error(`incorrect IP view: ${text}`);
                }
            }
            if (k.ip('192.0.2.1').equals(k.ip('192.0.2.2')) || k.ip('192.0.2.1').equals(k.ip('::ffff:192.0.2.1'))) {
                throw Error('distinct IP addresses compared equal');
            }

            const domain = k.domain('example.com', 443);
            if (domain.domain !== 'example.com' || domain.port !== 443 || domain.ip !== undefined) {
                throw Error('incorrect domain target view');
            }
            const ip = k.ipEndpoint(k.ip('::1'), 53);
            if (ip.domain !== undefined || ip.port !== 53 || !ip.ip.equals(k.ip('::1'))) {
                throw Error('incorrect IP target view');
            }

            for (const text of ['', 'invalid', '256.0.0.1', '192.0.2.1/24']) {
                let rejected = false;
                try { k.ip(text); } catch (error) {
                    rejected = String(error).includes('invalid IP address');
                }
                if (!rejected) throw Error(`accepted invalid IP: ${text}`);
            }
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test]
async fn proxy_configuration_preserves_native_targets_and_optional_fields() {
    use kotoconn_config::*;
    use std::time::Duration;

    let (_script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const server = k.domain('proxy.invalid', 8443);
            const resolveServer = () => [];
            let previous = k.hostNetwork({mark: 0xffffffff, interface: 'eth0'});
            for (const protocol of [
                k.hysteria2Outbound({server, password: 'secret',
                    tls: {serverName: 'server.invalid', certificate: 'CA'}, obfsPassword: 'obfs'}),
                k.shadowsocks2022Outbound({server, password: 'secret'}),
                k.socks5Outbound({server}),
            ]) {
                previous = await daemon.outbound({via: previous, resolveServer, protocol});
            }
            await daemon.inbound({
                implementation: k.directInbound({listen: {address: k.ip('::1'), port: 10000},
                    target: k.ipEndpoint(k.ip('2001:db8::1'), 443)}),
                route: flow => k.route(previous, flow.destination),
                sniff: {timeout: { milliseconds: 300 }, protocols: ['tls', 'quic']}, udpIdleTimeout: { seconds: 1 },
            });
            await daemon.serve();
        }
        "#,
    )
    .await;
    let server = Endpoint::Domain {
        name: "proxy.invalid".into(),
        port: 8443,
    };
    let expected = [
        OutboundProtocol::Hysteria2(Hysteria2OutboundConfig {
            server: server.clone(),
            password: "secret".into(),
            tls: Some(TlsClientConfig {
                server_name: Some("server.invalid".into()),
                certificate: Some("CA".into()),
            }),
            obfs_password: Some("obfs".into()),
        }),
        OutboundProtocol::Shadowsocks2022(Shadowsocks2022OutboundConfig {
            server: server.clone(),
            password: "secret".into(),
        }),
        OutboundProtocol::Socks5(Socks5OutboundConfig { server }),
    ];

    let created = recorder.created();
    assert_eq!(created.len(), expected.len() + 1);
    let mut lower = None;
    for ((id, config), implementation) in created.iter().zip(expected) {
        let ResourceConfig::Outbound(outbound) = config else {
            panic!("expected an outbound: {config:?}");
        };
        assert_eq!(outbound.protocol, implementation);
        let carrier = match lower {
            Some(lower) => OutboundVia::Outbound(OutboundId(lower)),
            None => OutboundVia::Host(HostNetworkConfig {
                mark: Some(u32::MAX),
                interface: Some("eth0".into()),
            }),
        };
        assert_eq!(outbound.via, carrier);
        lower = Some(id.0);
    }

    let ResourceConfig::Inbound(inbound) = &created[3].1 else {
        panic!("expected an inbound");
    };
    assert_eq!(inbound.udp_idle_timeout, Duration::from_millis(1000));
    assert_eq!(
        inbound.sniff,
        Some(SniffConfig {
            timeout: Duration::from_millis(300),
            protocols: Some(vec![SniffProtocol::Tls, SniffProtocol::Quic]),
        })
    );
    assert_eq!(
        inbound.implementation,
        InboundImpl::Direct(DirectInboundConfig {
            listen: "[::1]:10000".parse().unwrap(),
            target: Endpoint::Ip {
                address: "2001:db8::1".parse().unwrap(),
                port: 443
            },
        })
    );
}

#[tokio::test]
async fn numeric_api_arguments_reject_truncation_and_dns_packets_require_header_bytes() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            for (const [convert, max] of [
                [value => k.domain('example.com', value), 65535],
                [value => k.ipEndpoint(k.ip('::1'), value), 65535],
            ]) {
                convert(0);
                convert(max);
                for (const value of [-1, 1.5, max + 1, NaN, Infinity, '1']) {
                    let rejected = false;
                    try { convert(value); } catch (error) {
                        const message = String(error);
                        rejected = message.includes('integer out of range') || message.includes('expected a number');
                    }
                    if (!rejected) throw Error(`accepted invalid number: ${value}`);
                }
            }

            const header = new Uint8Array(12);
            header[2] = 0x80;
            k.dnsResponse(header);
            for (const [bytes, message] of [
                [new Uint8Array(), 'accepted DNS packet without a header'],
                [Array.from(header), 'accepted a plain array as DNS bytes'],
            ]) {
                let rejected = false;
                try { k.dnsResponse(bytes); } catch { rejected = true; }
                if (!rejected) throw Error(message);
            }
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test]
async fn tun_configuration_preserves_native_addresses_and_checks_numeric_ranges() {
    let source = r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            await daemon.inbound({implementation: k.tunInbound({name: 'test0', mtu: 1500, addresses: [
                {address: k.ip('192.0.2.1'), prefix: 30}, {address: k.ip('fd00::1'), prefix: 126}
            ]}), route: () => k.reject(), udpIdleTimeout: { seconds: 1 }});
            await daemon.serve();
        }
    "#;
    let (_script, recorder) = load(source).await;

    let created = recorder.created();
    let kotoconn_config::ResourceConfig::Inbound(inbound) = &created[0].1 else {
        panic!("expected an inbound");
    };
    let kotoconn_config::InboundImpl::Tun(tun) = &inbound.implementation else {
        panic!("expected a TUN inbound");
    };
    assert_eq!(tun.name, "test0");
    assert_eq!(tun.mtu, 1500);
    assert_eq!(
        tun.addresses[0].address,
        "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!(tun.addresses[1].prefix, 126);

    for value in ["1.5", "65536", "-1", "NaN", "Infinity", "'1500'"] {
        let bad = source.replace("mtu: 1500", &format!("mtu: {value}"));
        assert!(evaluate(&bad).await.is_err());
    }
}

#[tokio::test]
async fn dns_helpers_create_services_and_validate_cache_options() {
    use kotoconn_config::ResourceConfig;

    let (_script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { dnsService } from '@kotoconn/api';
        export default async function (daemon) {
            const outbound = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});
            const options = {outbound, upstream: {protocol: 'tcp', server: {address: k.ip('192.0.2.53'), port: 53}}};
            const service = await dnsService(daemon, options);
            const uncached = await dnsService(daemon, {...options, cache: false, timeout: { milliseconds: 1234 }});
            if (!service.equals(service) || !service.equals(service.ref) || !service.ref.equals(service.ref)) {
                throw Error('dnsService identity mismatch');
            }
            if (service.equals(uncached) || service.equals(uncached.ref)) {
                throw Error('distinct dnsServices compared equal');
            }
            for (const capacity of [0, -1, 1.5, 4294967296, NaN, Infinity]) {
                let rejected = false;
                try { await dnsService(daemon, {...options, cache: {capacity}}); } catch (error) {
                    rejected = String(error).includes('cache capacity');
                }
                if (!rejected) throw Error('accepted invalid capacity');
            }
            let invalidProtocol = false;
            try {
                await daemon.dnsService({
                    outbound,
                    upstream: {protocol: 'doh', server: {address: k.ip('192.0.2.53'), port: 443}},
                    cacheCapacity: 0,
                    timeout: { seconds: 1 },
                });
            } catch (error) {
                invalidProtocol = String(error).includes('protocol');
            }
            if (!invalidProtocol) throw Error('accepted unknown DNS upstream protocol');
            await daemon.dnsListener({listen: {address: k.ip('127.0.0.1'), port: 1053}, protocols: ['udp', 'tcp'], answer: service.handler});
            uncached.drain({timeout: { milliseconds: 10 }});
            service.close();
            await daemon.serve();
        }
        "#,
    )
    .await;

    let services: Vec<_> = recorder
        .created()
        .into_iter()
        .filter_map(|(id, config)| match config {
            ResourceConfig::DnsService(service) => Some((id, service)),
            _ => None,
        })
        .collect();
    let [(cached_id, cached), (uncached_id, uncached)] = services.as_slice() else {
        panic!("expected two DNS services: {services:?}");
    };
    assert_eq!(cached.cache_capacity, 4096);
    assert_eq!(cached.timeout, std::time::Duration::from_secs(5));
    assert_eq!(uncached.cache_capacity, 0);
    assert_eq!(uncached.timeout, std::time::Duration::from_millis(1234));
    assert_eq!(recorder.ended(*cached_id), Some(Ending::Abort));
    assert_eq!(
        recorder.ended(*uncached_id),
        Some(Ending::Drain(Some(std::time::Duration::from_millis(10))))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn groups_pick_members_from_health_checks() {
    use kotoconn_config::{ProbeResult, ResourceId};
    use std::{num::NonZeroU64, sync::Arc, time::Duration};

    let recorder = Arc::new(resources::Recorder::default());
    let healthy = |milliseconds, status: &str| {
        Ok(ProbeResult {
            latency: Duration::from_millis(milliseconds),
            response: format!("HTTP/1.1 {status} OK\r\n").into_bytes(),
        })
    };
    let id = |id| ResourceId(NonZeroU64::new(id).unwrap());
    recorder.set_probe(id(1), healthy(50, "204"));
    recorder.set_probe(id(2), healthy(20, "204"));
    recorder.set_probe(id(3), Err("unreachable".into()));
    recorder.set_probe(id(4), healthy(5, "500"));

    resources::start_with(
        recorder,
        &[(
            "main.ts",
            r#"
            import * as k from '@kotoconn/bindings';
            import { fallback, fastest, httpCheck, selector } from '@kotoconn/api';
            export default async function (daemon) {
                const options = {resolveServer: () => [], protocol: k.directOutbound()};
                const outbounds = [];
                for (let index = 0; index < 4; index++) {
                    outbounds.push(await daemon.outbound({via: k.hostNetwork({}), ...options}));
                }
                const expect = (group, outbound, message) => {
                    if (!group.current.equals(outbound)) throw Error(message);
                };
                const check = httpCheck(daemon, {target: k.domain('check.invalid', 80), timeout: { seconds: 1 }});
                const interval = { hours: 1 };

                using latest = fastest({outbounds, check, interval, signal: daemon.signal});
                await latest.check();
                expect(latest, outbounds[1], 'fastest healthy member');
                using sticky = fastest({outbounds, check, interval, tolerance: { milliseconds: 40 }, signal: daemon.signal});
                await sticky.check();
                expect(sticky, outbounds[0], 'tolerance keeps the current member');
                sticky.update([outbounds[2], outbounds[0]]);
                await sticky.check();
                expect(sticky, outbounds[0], 'update keeps a remaining member');

                using ordered = fallback({outbounds: [outbounds[2], outbounds[3], outbounds[1], outbounds[0]], check, interval, signal: daemon.signal});
                await ordered.check();
                expect(ordered, outbounds[1], 'first healthy member');
                using unhealthy = fallback({outbounds: [outbounds[2], outbounds[3]], check, interval, signal: daemon.signal});
                await unhealthy.check();
                expect(unhealthy, outbounds[2], 'first member without a healthy one');

                using manual = selector(outbounds);
                expect(manual, outbounds[0], 'selector starts with the first member');
                manual.select(outbounds[2]);
                expect(manual, outbounds[2], 'selected member');
                manual.update([outbounds[1]]);
                expect(manual, outbounds[1], 'update replaces a removed selection');
                let rejected = false;
                try { manual.select(outbounds[0]); } catch { rejected = true; }
                if (!rejected) throw Error('selected an outbound outside the group');
                await daemon.serve();
            }
            "#,
        )],
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_create_new_dialers_before_draining_removed_ones() {
    let (_script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { subscription } from '@kotoconn/api';
        export default async function (daemon) {
            const config = (port) => ({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.socks5Outbound({server: k.domain('proxy.invalid', port)})});
            let entries = new Map([['a', config(1)], ['b', config(2)]]);
            const updates = [];
            const warnings = [];
            const onWarning = (warning) => warnings.push(warning.name);
            process.on('warning', onWarning);
            try {
                await using subscribed = await subscription(daemon, {
                    load: async () => entries,
                    // Exceeds Node's 32-bit timer limit (~24.85 days) to verify chunked waits.
                    interval: { days: 30 },
                    drain: { milliseconds: 1234 },
                    update: outbounds => updates.push(outbounds),
                });
                const [a] = subscribed.outbounds;

                entries = new Map([['a', config(1)], ['c', config(3)]]);
                await subscribed.refresh();
                const [kept, added] = subscribed.outbounds;
                if (!kept.equals(a) || updates.length !== 2 || updates[1].length !== 2 || !updates[1][1].equals(added)) {
                    throw Error('subscription did not keep a and add c');
                }

                // Refreshes apply one at a time, so each new outbound is created once.
                entries = new Map([['a', config(1)], ['c', config(3)], ['d', config(4)]]);
                await Promise.all([subscribed.refresh(), subscribed.refresh()]);
                if (subscribed.outbounds.length !== 3) throw Error('concurrent refreshes');

                // Routing needs an outbound, so a load without any keeps the current ones.
                entries = new Map();
                let rejected = false;
                try { await subscribed.refresh(); } catch { rejected = true; }
                if (!rejected || subscribed.outbounds.length !== 3 || updates.length !== 4) {
                    throw Error('an empty load replaced the outbounds');
                }
                if (warnings.includes('TimeoutOverflowWarning')) {
                    throw Error(`timer overflowed: ${warnings.join(',')}`);
                }
            } finally {
                process.off('warning', onWarning);
            }
            await daemon.serve();
        }
        "#,
    )
    .await;

    use kotoconn_config::ResourceId;
    use std::{num::NonZeroU64, time::Duration};
    let id = |id| ResourceId(NonZeroU64::new(id).unwrap());
    assert_eq!(recorder.created().len(), 4);
    assert_eq!(
        recorder.ended(id(2)),
        Some(Ending::Drain(Some(Duration::from_millis(1234))))
    );
    for kept in [1, 3, 4] {
        assert_eq!(recorder.ended(id(kept)), None);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_auto_route_installation_removes_what_it_added() {
    evaluate(
        r#"
        import { autoRoute } from '@kotoconn/api';
        export default async function (daemon) {
            // Rules and routes the recorded `ip` commands leave, as family/kind/priority keys.
            const installed = new Set();
            const exec = async argv => {
                const [, family, kind, operation] = argv;
                const key = `${family}/${kind}/${kind === 'rule' ? argv[5] : 'default'}`;
                if (operation === 'del' || operation === 'flush') {
                    return {status: installed.delete(key) ? 0 : 2, stdout: '', stderr: ''};
                }
                // IPv6 is unavailable.
                if (family === '-6') return {status: 2, stdout: '', stderr: 'IPv6 is disabled'};
                installed.add(key);
                return {status: 0, stdout: '', stderr: ''};
            };

            let rejected = false;
            try {
                await autoRoute({interface: 'testtun0', mark: 8226, exec, inbound: {drain() {}, async wait() {}}});
            } catch (error) {
                rejected = String(error).includes('IPv6 is disabled');
            }
            if (!rejected || installed.size !== 0) throw Error(`left ${[...installed]}`);
            await daemon.serve();
        }
        "#,
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_checks_address_the_target_authority() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { httpCheck } from '@kotoconn/api';
        export default async function (daemon) {
            const outbound = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});
            const mockDaemon = {
                async probe(_, options) {
                    const request = String.fromCharCode(...options.request);
                    if (!request.includes('\r\nHost: [::1]:8080\r\n')) {
                        throw Error(`incorrect HTTP authority: ${JSON.stringify(request)}`);
                    }
                    return {latency: Temporal.Duration.from({ milliseconds: 1 }), response: new Uint8Array([72,84,84,80,47,49,46,49,32,50,48,52])};
                },
            };
            await httpCheck(mockDaemon, {target: k.ipEndpoint(k.ip('::1'), 8080), timeout: { seconds: 1 }})(outbound);
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_throwing_health_check_fails_only_its_member() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { fallback } from '@kotoconn/api';
        export default async function (daemon) {
            const config = {via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()};
            const a = await daemon.outbound(config);
            const b = await daemon.outbound(config);
            using group = fallback({
                outbounds: [a, b], interval: { hours: 1 },
                check: outbound => {
                    if (outbound.equals(a)) throw Error('member is unavailable');
                    return Promise.resolve(Temporal.Duration.from({ milliseconds: 10 }));
                },
            });
            await group.check();
            if (!group.current.equals(b)) throw Error('healthy member was not selected');
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn temporal_durations_are_validated_and_converted() {
    use kotoconn_config::{ProbeResult, ResourceConfig, ResourceId};
    use std::{num::NonZeroU64, sync::Arc, time::Duration};

    let recorder = Arc::new(resources::Recorder::default());
    recorder.set_probe(
        ResourceId(NonZeroU64::new(1).unwrap()),
        Ok(ProbeResult {
            latency: Duration::new(2, 123_456_789),
            response: vec![1],
        }),
    );

    let _script = resources::start_with(
        recorder.clone(),
        &[(
            "main.ts",
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {
                const outbound = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});

                const result = await daemon.probe(outbound, {
                    target: k.domain('example.com', 80),
                    timeout: Temporal.Duration.from({ seconds: 1, milliseconds: 500 }),
                });
                if (!(result.latency instanceof Temporal.Duration)) {
                    throw Error('probe latency was not a Temporal.Duration');
                }
                if (
                    result.latency.seconds !== 2 ||
                    result.latency.milliseconds !== 123 ||
                    result.latency.microseconds !== 456 ||
                    result.latency.nanoseconds !== 789
                ) {
                    throw Error(`unexpected probe latency: ${result.latency.toString()}`);
                }

                await daemon.inbound({
                    implementation: k.httpInbound({listen: {address: k.ip('127.0.0.1'), port: 0}}),
                    route: () => k.reject(),
                    sniff: { timeout: 'PT0.3S' },
                    udpIdleTimeout: { days: 1, hours: 2, minutes: 3, seconds: 4, milliseconds: 5, microseconds: 6, nanoseconds: 7 },
                });

                for (const bad of [
                    1000,
                    {},
                    { seconds: -1 },
                    '-PT1S',
                    { years: 1 },
                    { months: 1 },
                    { weeks: 1 },
                    { nanoseconds: 9_007_199_254_740_992 },
                    'not a duration',
                ]) {
                    let rejected = false;
                    try {
                        outbound.drain({ timeout: bad });
                    } catch {
                        rejected = true;
                    }
                    if (!rejected) throw Error(`accepted invalid duration: ${JSON.stringify(bad)}`);
                }

                await daemon.serve();
            }
            "#,
        )],
    )
    .await
    .unwrap();

    let created = recorder.created();
    let ResourceConfig::Inbound(inbound) = &created[1].1 else {
        panic!("expected an inbound");
    };
    assert_eq!(
        inbound.sniff,
        Some(kotoconn_config::SniffConfig {
            timeout: Duration::from_millis(300),
            protocols: None,
        })
    );
    assert_eq!(
        inbound.udp_idle_timeout,
        Duration::new(86_400 + 7_200 + 180 + 4, 5_006_007)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_route_validates_drain_up_front_and_removes_rules_when_drain_throws() {
    load(
        r#"
        import { autoRoute } from '@kotoconn/api';
        export default async function (daemon) {
            let calls = 0;
            let rejected = false;
            try {
                await autoRoute({
                    interface: 'testtun0',
                    mark: 8226,
                    drain: { seconds: -1 },
                    inbound: { drain() {}, async wait() {} },
                    exec: async (argv) => {
                        calls++;
                        return { status: argv[3] === 'del' ? 2 : 0, stderr: '' };
                    },
                });
            } catch {
                rejected = true;
            }
            if (!rejected || calls !== 0) {
                throw Error(`expected invalid drain to reject before ip calls (calls=${calls})`);
            }

            const rules = new Set();
            const exec = async (argv) => {
                const [, family, kind, op] = argv;
                if (kind === 'rule') {
                    const key = `${family}/${argv[5]}`;
                    if (op === 'add') rules.add(key);
                    if (op === 'del') return { status: rules.delete(key) ? 0 : 2, stderr: '' };
                }
                return { status: 0, stderr: '' };
            };
            const handle = await autoRoute({
                interface: 'testtun0',
                mark: 8226,
                exec,
                inbound: {
                    drain() { throw Error('already closed'); },
                    async wait() {},
                },
            });
            if (rules.size !== 6) throw Error(`expected 6 installed rules, got ${rules.size}`);
            let closeFailed = false;
            try { await handle.close(); } catch { closeFailed = true; }
            if (!closeFailed) throw Error('expected close() to surface drain error');
            if (rules.size !== 0) throw Error(`rules remained after drain error: ${[...rules]}`);
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checked_group_keeps_tolerance_across_equal_wrappers_and_stops_after_close() {
    load(
        r#"
        import { fastest } from '@kotoconn/api';
        export default async function (daemon) {
            const make = (id) => ({ id, equals: (other) => other.id === id });
            const a = make(1);
            // Distinct object representing the same resource identity as `a`.
            const aCopy = make(1);
            const b = make(2);

            let checks = 0;
            const group = fastest({
                outbounds: [a, b],
                interval: { hours: 1 },
                tolerance: { milliseconds: 50 },
                check: async (member) => {
                    checks++;
                    return Temporal.Duration.from({ milliseconds: member.id === a.id ? 60 : 30 });
                },
            });
            await group.check();
            if (!group.current.equals(a)) throw Error('expected tolerance to keep a');

            // Replace list with distinct wrapper object for `a` and re-check tolerance.
            group.update([aCopy, b]);
            await group.check();
            if (!group.current.equals(a)) throw Error('expected tolerance across wrapper identity');

            group.close();
            const before = checks;
            group.update([b]);
            await group.check();
            if (checks !== before) throw Error(`check ran after close: ${checks} !== ${before}`);
            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_close_mid_refresh_skips_update_and_closes_new_outbounds() {
    let (_script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { subscription } from '@kotoconn/api';
        export default async function (daemon) {
            const config = (label) => ({ label, via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound() });
            let phase = 0;
            let bReady, cEntered, cReady, releaseC, dEntered, releaseD;
            const bCreated = new Promise((resolve) => { bReady = resolve; });
            const cStarted = new Promise((resolve) => { cEntered = resolve; });
            const cCreated = new Promise((resolve) => { cReady = resolve; });
            const cGate = new Promise((resolve) => { releaseC = resolve; });
            const dStarted = new Promise((resolve) => { dEntered = resolve; });
            const dGate = new Promise((resolve) => { releaseD = resolve; });
            let updates = 0;
            let bOutbound, cOutbound;

            const assertClosed = async (outbound, message) => {
                let rejected = false;
                try {
                    await daemon.outbound({ via: outbound, resolveServer: () => [], protocol: k.directOutbound() });
                } catch (error) {
                    rejected = String(error).includes('referenced resource is closed');
                }
                if (!rejected) throw Error(message);
            };

            const wrappedDaemon = {
                signal: daemon.signal,
                outbound: async (cfg) => {
                    if (cfg.label === 'c') {
                        cEntered();
                        await cGate;
                    }
                    if (cfg.label === 'd') {
                        dEntered();
                        await dGate;
                    }
                    const outbound = await daemon.outbound(cfg);
                    if (cfg.label === 'b') {
                        bOutbound = outbound;
                        bReady();
                    }
                    if (cfg.label === 'c') {
                        cOutbound = outbound;
                        cReady();
                    }
                    return outbound;
                },
            };

            const sub = await subscription(wrappedDaemon, {
                interval: { hours: 1 },
                load: async () => {
                    phase++;
                    if (phase === 1) return new Map([['a', config('a')]]);
                    return new Map([['a', config('a')], ['b', config('b')], ['c', config('c')], ['d', config('d')]]);
                },
                update: () => { updates++; },
            });
            const pending = sub.refresh();
            await Promise.all([bCreated, cStarted, dStarted]);
            // Flush microtasks so `b` is recorded in the in-flight batch before closing.
            await Promise.resolve();
            const closing = sub.close();
            // `b` must be closed immediately on `close()`, without waiting for `c` or `d`.
            await assertClosed(bOutbound, 'completed sibling outbound stayed open until batch finished');

            // Releasing `c` while `d` is still pending must close `c` as soon as it resolves.
            releaseC();
            await cCreated;
            await Promise.resolve();
            await assertClosed(cOutbound, 'late outbound stayed open while the final sibling was pending');

            releaseD();
            await pending;
            await closing;
            if (updates !== 1) throw Error(`closed subscription called update: ${updates}`);
            if (sub.outbounds.length !== 1) throw Error('closed subscription replaced outbounds');
            await daemon.serve();
        }
        "#,
    )
    .await;

    use kotoconn_config::ResourceId;
    use std::num::NonZeroU64;
    let id = |id| ResourceId(NonZeroU64::new(id).unwrap());
    assert_eq!(recorder.created().len(), 4);
    assert_eq!(recorder.ended(id(1)), None);
    assert_eq!(recorder.ended(id(2)), Some(Ending::Abort));
    assert_eq!(recorder.ended(id(3)), Some(Ending::Abort));
    assert_eq!(recorder.ended(id(4)), Some(Ending::Abort));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auto_route_validates_inputs_upfront_and_preserves_original_error_on_rollback_failure() {
    load(
        r#"
        import { autoRoute } from '@kotoconn/api';
        export default async function (daemon) {
            let calls = 0;
            const countingExec = async (argv) => {
                calls++;
                return { status: argv[3] === 'del' ? 2 : 0, stderr: '' };
            };
            const inbound = { drain() {}, async wait() {} };

            const invalidCases = [
                { interface: '', mark: 1 },
                { interface: '-tun0', mark: 1 },
                { interface: 'tun 0', mark: 1 },
                { interface: 'tun\n0', mark: 1 },
                { interface: 'tun0', mark: -1 },
                { interface: 'tun0', mark: 1.5 },
                { interface: 'tun0', mark: 0x1_0000_0000 },
                { interface: 'tun0', mark: NaN },
                { interface: 'tun0', mark: 1, table: 0 },
                { interface: 'tun0', mark: 1, table: 253 },
                { interface: 'tun0', mark: 1, table: 254 },
                { interface: 'tun0', mark: 1, table: 255 },
                { interface: 'tun0', mark: 1, table: 0x1_0000_0000 },
                { interface: 'tun0', mark: 1, priority: 0 },
                { interface: 'tun0', mark: 1, priority: 32766 },
                { interface: 'tun0', mark: 1, priority: 1.5 },
            ];
            for (const options of invalidCases) {
                let rejected = false;
                try {
                    await autoRoute({ ...options, inbound, exec: countingExec });
                } catch (error) {
                    rejected = error instanceof RangeError;
                }
                if (!rejected || calls !== 0) {
                    throw Error(`expected RangeError before exec for ${JSON.stringify(options)} (calls=${calls})`);
                }
            }

            // When both installation and rollback throw, SuppressedError preserves both errors.
            let phase = 'cleanup';
            let caught;
            try {
                await autoRoute({
                    interface: 'testtun0',
                    mark: 8226,
                    inbound,
                    exec: async (argv) => {
                        if (argv[3] === 'replace') {
                            phase = 'rollback';
                            throw new Error('install boom');
                        }
                        if (phase === 'rollback') {
                            throw new Error('rollback boom');
                        }
                        return { status: 2, stderr: '' };
                    },
                });
            } catch (error) {
                caught = error;
            }
            if (!(caught instanceof SuppressedError)) {
                throw Error(`expected SuppressedError, got ${String(caught)}`);
            }
            if (!String(caught.suppressed).includes('install boom') || !String(caught.error).includes('rollback boom')) {
                throw Error(`missing errors on SuppressedError: error=${caught.error}, suppressed=${caught.suppressed}`);
            }

            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn groups_validate_options_and_isolate_invalid_health_check_durations() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { fallback, fastest, httpCheck } from '@kotoconn/api';
        export default async function (daemon) {
            let probeCalled = false;
            const mockDaemon = {
                async probe() {
                    probeCalled = true;
                    throw Error('should not run');
                },
            };
            let badTimeoutRejected = false;
            try {
                httpCheck(mockDaemon, { target: k.domain('check.invalid', 80), timeout: { seconds: -1 } });
            } catch {
                badTimeoutRejected = true;
            }
            if (!badTimeoutRejected || probeCalled) {
                throw Error('httpCheck did not eagerly validate timeout');
            }

            const config = { via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound() };
            const a = await daemon.outbound(config);
            const b = await daemon.outbound(config);

            for (const create of [fastest, fallback]) {
                let zeroIntervalRejected = false;
                try {
                    create({
                        outbounds: [a],
                        interval: { seconds: 0 },
                        check: async () => Temporal.Duration.from({ milliseconds: 1 }),
                    });
                } catch (error) {
                    zeroIntervalRejected = error instanceof RangeError;
                }
                if (!zeroIntervalRejected) throw Error('accepted zero check interval');
            }

            // Invalid duration returned by one member fails only that member.
            using group = fastest({
                outbounds: [a, b],
                interval: { hours: 1 },
                check: async (member) =>
                    member.equals(a)
                        ? Temporal.Duration.from({ seconds: -5 })
                        : Temporal.Duration.from({ milliseconds: 15 }),
            });
            await group.check();
            if (!group.current.equals(b)) {
                throw Error('invalid duration from one member broke selection of healthy member');
            }

            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscription_validates_interval_aborts_load_handles_rollback_errors_and_awaits_retiring() {
    load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { subscription } from '@kotoconn/api';
        export default async function (daemon) {
            const config = (label) => ({ label, via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound() });

            let zeroIntervalRejected = false;
            try {
                await subscription(daemon, {
                    interval: { seconds: 0 },
                    load: async () => new Map([['a', config('a')]]),
                    update: () => {},
                });
            } catch (error) {
                zeroIntervalRejected = error instanceof RangeError;
            }
            if (!zeroIntervalRejected) throw Error('accepted zero subscription interval');

            // Update rollback closes every newly created outbound even if one close() throws,
            // without masking the original update() error.
            let closedCount = 0;
            const makeMockOutbound = (id, throwOnClose, waitGate) => ({
                id,
                equals: (other) => other.id === id,
                close() {
                    closedCount++;
                    if (throwOnClose) throw new Error('close failed');
                },
                drain() {},
                async wait() {
                    if (waitGate) await waitGate;
                },
            });

            let releaseRetiring;
            const retiringGate = new Promise((resolve) => { releaseRetiring = resolve; });
            let nextId = 1;
            const mockDaemon = {
                signal: daemon.signal,
                async outbound(cfg) {
                    const id = nextId++;
                    if (cfg.label === 'initial') return makeMockOutbound(id, false, retiringGate);
                    if (cfg.label === 'throw-close') return makeMockOutbound(id, true);
                    return makeMockOutbound(id, false);
                },
            };

            let loadSignal;
            let entries = new Map([['a', config('initial')]]);
            let failUpdate = false;
            const sub = await subscription(mockDaemon, {
                interval: { hours: 1 },
                load: async (signal) => {
                    loadSignal = signal;
                    return entries;
                },
                update: () => {
                    if (failUpdate) throw new Error('update boom');
                },
            });
            if (!(loadSignal instanceof AbortSignal) || loadSignal.aborted) {
                throw Error('load did not receive an active AbortSignal');
            }

            entries = new Map([['b', config('throw-close')], ['c', config('clean-close')]]);
            failUpdate = true;
            let updateError;
            try {
                await sub.refresh();
            } catch (error) {
                updateError = error;
            }
            if (!String(updateError).includes('update boom')) {
                throw Error(`original update error was masked: ${String(updateError)}`);
            }
            if (closedCount !== 2) {
                throw Error(`expected both created outbounds to be closed, got ${closedCount}`);
            }

            // Replace initial outbound so it enters retiring state, then verify close() awaits wait().
            failUpdate = false;
            entries = new Map([['d', config('steady')]]);
            await sub.refresh();

            let closeResolved = false;
            const closing = sub.close().then(() => { closeResolved = true; });
            if (!loadSignal.aborted) throw Error('close() did not abort load signal');
            await new Promise((resolve) => setImmediate(resolve));
            if (closeResolved) throw Error('close() resolved before retiring outbound finished waiting');

            releaseRetiring();
            await closing;
            if (!closeResolved) throw Error('close() did not resolve after retiring outbound released');

            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cell_aborts_and_discards_inflight_replace_on_dispose() {
    load(
        r#"
        import { cell } from '@kotoconn/api';
        export default async function (daemon) {
            const events = [];
            const makeUnit = (name) => ({
                name,
                async [Symbol.asyncDispose]() {
                    events.push(`dispose:${name}`);
                },
            });

            let builderEntered;
            let releaseBuilder;
            const entered = new Promise((resolve) => { builderEntered = resolve; });
            const gate = new Promise((resolve) => { releaseBuilder = resolve; });
            let receivedSignal;

            const slot = await cell((scope, _prev, signal) => {
                if (!(signal instanceof AbortSignal) || signal.aborted) {
                    throw Error('initial cell build did not receive active AbortSignal');
                }
                return scope.use(makeUnit('v1'));
            });

            const replacing = slot.replace(async (scope, _prev, signal) => {
                receivedSignal = signal;
                scope.use(makeUnit('v2-aborted'));
                builderEntered();
                // Deliberately ignore `signal` to test post-await `if (disposed)` rollback.
                await gate;
                return makeUnit('v2-unused');
            });

            await entered;
            const disposing = slot[Symbol.asyncDispose]();
            if (!receivedSignal?.aborted) {
                throw Error('dispose() did not abort in-flight CellBuilder signal');
            }
            releaseBuilder();

            let replaceError;
            try {
                await replacing;
            } catch (error) {
                replaceError = error;
            }
            await disposing;

            if (!String(replaceError).includes('cell has been disposed')) {
                throw Error(`expected replace to reject after dispose, got ${String(replaceError)}`);
            }
            if (slot.current.name !== 'v1') {
                throw Error(`disposed cell swapped current to ${slot.current.name}`);
            }
            if (events.join(',') !== 'dispose:v2-aborted,dispose:v1') {
                throw Error(`unexpected disposal order: ${events.join(',')}`);
            }

            await daemon.serve();
        }
        "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_lifecycle_edge_cases_cleanup_and_abort_signals() {
    load(
        r#"
        import { autoRoute, cell, fastest, subscription } from '@kotoconn/api';
        export default async function (daemon) {
            // 1. cell: using a disposed scope does not leak refcount on another resource.
            let disposedCount = 0;
            const makeTracked = () => ({
                async [Symbol.asyncDispose]() { disposedCount++; },
            });
            const v1 = makeTracked();
            const v2 = makeTracked();
            let leakedScope;
            const slot = await cell((scope) => {
                leakedScope = scope;
                return scope.use(v1);
            });
            await slot.replace((scope) => scope.use(v2));
            let useThrew = false;
            try { leakedScope.use(v2); } catch { useThrew = true; }
            if (!useThrew) throw Error('expected disposed scope.use to throw');
            await slot[Symbol.asyncDispose]();
            if (disposedCount !== 2) throw Error(`expected both resources disposed without leaked refcount, got ${disposedCount}`);

            // 2. autoRoute: preserves drain error via SuppressedError when remove() also fails.
            let failRemove = false;
            const fakeInbound = {
                drain() { throw new Error('drain boom'); },
                wait() { return Promise.resolve(); },
            };
            const ar = await autoRoute({
                interface: 'tun0',
                inbound: fakeInbound,
                mark: 1,
                exec: async (argv) => {
                    if (failRemove && argv.includes('del')) throw new Error('remove boom');
                    if (argv.includes('del')) return { status: 1, stderr: '' };
                    return { status: 0, stderr: '' };
                },
            });
            failRemove = true;
            let closeErr;
            try { await ar.close(); } catch (e) { closeErr = e; }
            if (!(closeErr instanceof SuppressedError)) {
                throw Error(`expected SuppressedError, got ${String(closeErr)}`);
            }
            if (!String(closeErr.suppressed).includes('drain boom') || !String(closeErr.error).includes('remove boom')) {
                throw Error(`unexpected SuppressedError contents: ${String(closeErr.suppressed)} / ${String(closeErr.error)}`);
            }

            // 3. group: passes AbortSignal and does not duplicate startup probes on immediate check().
            const fakeOutbounds = [
                { id: 1, equals(o) { return o.id === 1; } },
                { id: 2, equals(o) { return o.id === 2; } },
            ];
            let probeCalls = 0;
            let capturedSignal;
            const grp = fastest({
                outbounds: fakeOutbounds,
                interval: { hours: 1 },
                check: async (o, signal) => {
                    probeCalls++;
                    capturedSignal = signal;
                    return Temporal.Duration.from({ milliseconds: o.id * 10 });
                },
            });
            await grp.check();
            await new Promise((r) => setImmediate(r));
            if (probeCalls !== 2) throw Error(`expected 2 probe calls without duplicate startup round, got ${probeCalls}`);
            grp.close();
            if (!capturedSignal?.aborted) throw Error('closing group did not abort health check signal');

            // 4. subscription: close() awaits aborted outbounds created during an interrupted refresh.
            let releaseAbortedWait;
            let releaseOutbound2;
            let outbound2Started;
            const outbound2Gate = new Promise((r) => { releaseOutbound2 = r; });
            const outbound2Begun = new Promise((r) => { outbound2Started = r; });
            let abortedWaitDone = false;
            let callIndex = 0;
            const fakeDaemon = {
                signal: daemon.signal,
                async outbound() {
                    const idx = ++callIndex;
                    if (idx === 2) {
                        outbound2Started();
                        await outbound2Gate;
                    }
                    return {
                        id: idx,
                        close() {},
                        drain() {},
                        wait() {
                            if (idx === 2) {
                                return new Promise((resolve) => {
                                    releaseAbortedWait = () => { abortedWaitDone = true; resolve(); };
                                });
                            }
                            return Promise.resolve();
                        },
                    };
                },
            };
            let loadCount = 0;
            const sub = await subscription(fakeDaemon, {
                interval: { hours: 1 },
                update() {},
                load: async () => {
                    loadCount++;
                    if (loadCount === 1) return new Map([['a', {}]]);
                    return new Map([['a', {}], ['b', {}]]);
                },
            });
            const refreshing = sub.refresh();
            await outbound2Begun;
            let subClosed = false;
            const closing = sub.close().then(() => { subClosed = true; });
            releaseOutbound2();
            await new Promise((r) => setImmediate(r));
            if (!releaseAbortedWait) {
                throw Error('expected aborted outbound wait() to be tracked');
            }
            if (subClosed) {
                throw Error('subscription.close() resolved before aborted outbound wait() finished');
            }
            releaseAbortedWait();
            await Promise.allSettled([refreshing, closing]);
            if (!abortedWaitDone || !subClosed) {
                throw Error('aborted outbound wait() did not complete before close()');
            }

            await daemon.serve();
        }
        "#,
    )
    .await;
}
