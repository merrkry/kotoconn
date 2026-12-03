#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[path = "support/resources.rs"]
mod resources;

use kotoconn_config::*;
use kotoconn_script::{NativeFuture, Resources, Script};
use resources::{Recorder, load, with_resolver};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::oneshot;

const TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_results_convert_whether_returned_awaited_or_thrown() {
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            {}
            await daemon.serve();
        }}
        "#,
        with_resolver(
            r#"async name => {
                if (name === 'sync') return [k.ip('192.0.2.1')];
                await null;
                if (name === 'async') return [k.ip('192.0.2.2')];
                if (name === 'rejected') throw new Error('rejected handler');
                if (name === 'string') return ['192.0.2.3'];
                return 'not an array';
            }"#
        )
    ))
    .await;
    let handler = recorder.resolve_server();

    let address = |text: &str| vec![text.parse::<IpAddr>().unwrap()];
    assert_eq!(
        script.resolve(&handler, "sync").await.unwrap(),
        address("192.0.2.1")
    );
    assert_eq!(
        script.resolve(&handler, "async").await.unwrap(),
        address("192.0.2.2")
    );
    for (name, message) in [
        ("rejected", "rejected handler"),
        ("string", "expected IpAddr"),
        ("other", "expected an array"),
    ] {
        let error = script
            .resolve(&handler, name)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(message), "{name}: {error}");
    }

    // Many calls can wait on the JavaScript thread at once.
    let calls = (0..64).map(|_| script.resolve(&handler, "async"));
    for result in futures_util::future::join_all(calls).await {
        assert_eq!(result.unwrap(), address("192.0.2.2"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_references_cannot_be_manufactured() {
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            const outbound = await daemon.outbound({{via: k.hostNetwork({{}}), resolveServer: () => [], protocol: k.directOutbound()}});
            const rejects = (create, message) => {{
                try {{ create(); }} catch (error) {{
                    if (String(error).includes(message)) return;
                    throw error;
                }}
                throw Error(`accepted: ${{message}}`);
            }};
            rejects(() => k.route({{ value: 1 }}, k.domain('example.com', 80)), 'outbound: expected Outbound');
            rejects(() => k.route(k.ip('192.0.2.1'), k.domain('example.com', 80)), 'outbound: expected Outbound');
            rejects(() => k.route(outbound, Object.create(k.domain('a.example', 80))), 'to: expected Endpoint');
            rejects(() => new outbound.constructor(), 'cannot be constructed directly');
            rejects(() => new (k.ip('192.0.2.1').constructor)(), 'cannot be constructed directly');
            rejects(() => outbound.drain({{ timeout: {{ seconds: -1 }} }}), 'duration must not be negative');
            rejects(() => outbound.drain({{ timeout: {{ years: 1 }} }}), 'calendar units');
            rejects(() => k.httpInbound({{}}), 'options: listen: expected an object');
            const shared = {{ listen: {{ address: k.ip('127.0.0.1'), port: 8080 }}, label: 'web' }};
            k.httpInbound(shared);
            k.hostNetwork();
            const addr = k.ip('127.0.0.1');
            addr.isPrivate = () => false;
            if (addr.isPrivate() !== false) throw Error('expected overridden native method');
            rejects(() => {{ addr.version = 6; }}, 'Cannot set property version');
            {}
            await daemon.serve();
        }}
        "#,
        with_resolver("name => k.route(outbound, k.domain(name, 80))"),
    ))
    .await;
    let resolve = recorder
        .created()
        .into_iter()
        .filter_map(|(_, config)| match config {
            ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .nth(1)
        .unwrap();

    // A decision is not a list of addresses.
    let error = script.resolve(&resolve, "example.com").await.unwrap_err();
    assert!(error.to_string().contains("expected an array"), "{error}");
}

/// Signals `entered` the first time any resource is closed.
struct SignalOnClose {
    recorder: Recorder,
    entered: Mutex<Option<oneshot::Sender<()>>>,
}

impl Resources for SignalOnClose {
    fn create(&self, config: ResourceConfig) -> NativeFuture<Result<ResourceId, String>> {
        self.recorder.create(config)
    }
    fn close(&self, id: ResourceId) -> Result<(), String> {
        if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        self.recorder.close(id)
    }
    fn drain(&self, id: ResourceId, timeout: Option<Duration>) -> Result<(), String> {
        self.recorder.drain(id, timeout)
    }
    fn released(&self, id: ResourceId) -> NativeFuture<()> {
        self.recorder.released(id)
    }
    fn probe(
        &self,
        outbound: OutboundId,
        probe: Probe,
    ) -> NativeFuture<Result<ProbeResult, String>> {
        self.recorder.probe(outbound, probe)
    }
    fn dns_query(
        &self,
        service: DnsServiceId,
        request: DnsRequest,
    ) -> NativeFuture<Result<DnsResponse, String>> {
        self.recorder.dns_query(service, request)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_interrupts_running_javascript_and_fails_pending_calls() {
    let (entered_tx, entered_rx) = oneshot::channel();
    let resources = Arc::new(SignalOnClose {
        recorder: Recorder::default(),
        entered: Mutex::new(Some(entered_tx)),
    });
    let directory = resources::write(&[(
        "main.ts",
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const marker = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});
            await daemon.outbound({
                via: k.hostNetwork({}),
                resolveServer: () => { marker.close(); for (;;) {} },
                protocol: k.directOutbound(),
            });
            await daemon.serve();
        }
        "#,
    )]);
    let script =
        Arc::new(Script::start(&directory.path().join("main.ts"), resources.clone()).unwrap());
    script.ready().await.unwrap();
    let handler = resources
        .recorder
        .created()
        .into_iter()
        .filter_map(|(_, config)| match config {
            ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .nth(1)
        .unwrap();

    let call = tokio::spawn({
        let script = script.clone();
        let handler = handler.clone();
        async move { script.resolve(&handler, "spin").await }
    });
    tokio::time::timeout(TIMEOUT, entered_rx)
        .await
        .unwrap()
        .unwrap();

    script.stop();
    let result = tokio::time::timeout(TIMEOUT, call).await.unwrap().unwrap();
    assert!(result.is_err());
    tokio::time::timeout(TIMEOUT, script.finished())
        .await
        .unwrap()
        .unwrap();
    assert!(script.resolve(&handler, "later").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn process_exit_stops_only_the_policy() {
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            {}
            await daemon.serve();
        }}
        "#,
        with_resolver("() => process.exit(3)")
    ))
    .await;

    let _ = script.resolve(&recorder.resolve_server(), "exit").await;
    let error = tokio::time::timeout(TIMEOUT, script.finished())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("process.exit(3)"), "{error}");
}

/// A probe that reports when it starts and when it is dropped, and waits until
/// the test releases it.
struct GatedProbe {
    started: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    dropped: oneshot::Sender<()>,
}

#[derive(Default)]
struct Gated {
    recorder: Recorder,
    probe: Mutex<Option<GatedProbe>>,
}

impl Resources for Gated {
    fn create(&self, config: ResourceConfig) -> NativeFuture<Result<ResourceId, String>> {
        self.recorder.create(config)
    }

    fn close(&self, id: ResourceId) -> Result<(), String> {
        self.recorder.close(id)
    }

    fn drain(&self, id: ResourceId, timeout: Option<Duration>) -> Result<(), String> {
        self.recorder.drain(id, timeout)
    }

    fn released(&self, id: ResourceId) -> NativeFuture<()> {
        self.recorder.released(id)
    }

    fn probe(&self, _: OutboundId, _: Probe) -> NativeFuture<Result<ProbeResult, String>> {
        let GatedProbe {
            started,
            release,
            dropped,
        } = self.probe.lock().unwrap().take().unwrap();
        Box::pin(async move {
            struct OnDrop(Option<oneshot::Sender<()>>);
            impl Drop for OnDrop {
                fn drop(&mut self) {
                    let _ = self.0.take().unwrap().send(());
                }
            }
            let _dropped = OnDrop(Some(dropped));
            let _ = started.send(());
            let _ = release.await;
            Err("released".into())
        })
    }

    fn dns_query(
        &self,
        service: DnsServiceId,
        request: DnsRequest,
    ) -> NativeFuture<Result<DnsResponse, String>> {
        self.recorder.dns_query(service, request)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_cancels_native_work_that_policy_started() {
    let resources = Arc::new(Gated::default());
    let (started, start) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let (dropped, cancelled) = oneshot::channel();
    *resources.probe.lock().unwrap() = Some(GatedProbe {
        started,
        release: released,
        dropped,
    });

    let directory = resources::write(&[(
        "main.ts",
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const outbound = await daemon.outbound({via: k.hostNetwork({}), resolveServer: () => [], protocol: k.directOutbound()});
            daemon.probe(outbound, {target: k.domain('example.com', 80), timeout: { seconds: 1 }}).catch(() => {});
            await daemon.serve();
        }
        "#,
    )]);
    let script = Script::start(&directory.path().join("main.ts"), resources.clone()).unwrap();
    script.ready().await.unwrap();

    tokio::time::timeout(TIMEOUT, start).await.unwrap().unwrap();
    drop(script);
    tokio::time::timeout(TIMEOUT, cancelled)
        .await
        .unwrap()
        .unwrap();
    // Hold the release sender until cancellation is observed.
    drop(release);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_and_bindings_exports_match_declarations() {
    let decls = kotoconn_script::typescript_declarations();
    let mut expected_exports: Vec<String> = decls
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("export declare function ")?;
            Some(rest.split('(').next()?.to_owned())
        })
        .collect();
    expected_exports.sort();

    let mut expected_daemon = Vec::new();
    let mut in_daemon = false;
    for line in decls.lines() {
        if line == "export interface Daemon {" {
            in_daemon = true;
            continue;
        }
        if in_daemon && line == "}" {
            in_daemon = false;
            continue;
        }
        if in_daemon {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('*') {
                continue;
            }
            let without_readonly = trimmed.strip_prefix("readonly ").unwrap_or(trimmed);
            let name = without_readonly
                .split(['(', ':'])
                .next()
                .unwrap()
                .trim_end_matches('?');
            expected_daemon.push(name.to_owned());
        }
    }
    expected_daemon.sort();

    let expected_exports = expected_exports
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let expected_daemon = expected_daemon
        .iter()
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ");

    load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            const actualExports = Object.keys(k).sort().join(',');
            const expectedExports = [{expected_exports}].join(',');
            if (actualExports !== expectedExports) {{
                throw Error(`bindings mismatch: ${{actualExports}} !== ${{expectedExports}}`);
            }}
            const actualDaemon = Object.keys(daemon).sort().join(',');
            const expectedDaemon = [{expected_daemon}].join(',');
            if (actualDaemon !== expectedDaemon) {{
                throw Error(`daemon mismatch: ${{actualDaemon}} !== ${{expectedDaemon}}`);
            }}
            await daemon.serve();
        }}
        "#
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throwing_right_after_ready_fails_startup() {
    let err = resources::start(&[(
        "main.ts",
        r#"
        export default async function (daemon) {
            daemon.ready();
            throw new Error('startup throw after ready');
        }
        "#,
    )])
    .await
    .err()
    .expect("expected startup to fail");
    assert!(
        err.to_string().contains("startup throw after ready"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_thenables_preserve_promise_resolution_semantics() {
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            {}
            await daemon.serve();
        }}
        "#,
        with_resolver(
            r#"name => {
                if (name === 'microtask-order') {
                    let ready = false;
                    queueMicrotask(() => { ready = true; });
                    return {
                        then(resolve) {
                            resolve(ready ? [k.ip('192.0.2.10')] : [k.ip('192.0.2.99')]);
                        },
                    };
                }
                if (name === 'shadowed-call') {
                    const then = Object.assign(
                        (resolve) => resolve([k.ip('192.0.2.11')]),
                        { call: null },
                    );
                    return { then };
                }
                if (name === 'promise-then-getter') {
                    let reads = 0;
                    const promise = Promise.resolve([k.ip('192.0.2.12')]);
                    Object.defineProperty(promise, 'then', {
                        get() {
                            if (++reads > 1) throw new Error('then getter read twice');
                            return Promise.prototype.then;
                        },
                    });
                    return promise;
                }
                if (name === 'proxy-throwing-prototype') {
                    return new Proxy(
                        { then(resolve) { resolve([k.ip('192.0.2.13')]); } },
                        { getPrototypeOf() { throw new Error('prototype unavailable'); } },
                    );
                }
                return [];
            }"#,
        ),
    ))
    .await;

    let handler = recorder.resolve_server();
    for (name, expected) in [
        ("microtask-order", "192.0.2.10"),
        ("shadowed-call", "192.0.2.11"),
        ("promise-then-getter", "192.0.2.12"),
        ("proxy-throwing-prototype", "192.0.2.13"),
    ] {
        assert_eq!(
            script.resolve(&handler, name).await.unwrap(),
            vec![expected.parse::<IpAddr>().unwrap()],
            "{name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn self_referencing_route_dns_decisions_are_garbage_collected() {
    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { setFlagsFromString } from 'node:v8';
        import { runInNewContext } from 'node:vm';

        export default async function (daemon) {
            setFlagsFromString('--expose-gc');
            const gc = runInNewContext('gc');

            const total = 100;
            let collected = 0;
            const registry = new FinalizationRegistry(() => { collected++; });
            for (let index = 0; index < total; index++) {
                let decision;
                decision = k.routeDns(() => { void decision; return k.drop(); });
                registry.register(decision, index);
            }
            for (let pass = 0; pass < 10 && collected < total; pass++) {
                gc();
                await new Promise((resolve) => setImmediate(resolve));
            }
            if (collected < total) {
                throw Error(`collected only ${collected} of ${total} self-referencing decisions`);
            }

            // Reusing a self-referencing decision across multiple route() calls still works.
            let reused;
            reused = k.routeDns((req) => {
                void reused;
                const wire = k.requestBytes(req);
                wire[2] |= 0x80;
                return k.respond(k.dnsResponse(wire));
            });
            await daemon.inbound({
                implementation: k.httpInbound({ listen: { address: k.ip('127.0.0.1'), port: 0 } }),
                udpIdleTimeout: { seconds: 1 },
                route: () => reused,
            });
            await daemon.serve();
        }
        "#,
    )
    .await;

    let created = recorder.created();
    let [(inbound_id, ResourceConfig::Inbound(inbound))] = created.as_slice() else {
        panic!("expected one inbound: {created:?}");
    };
    let flow = SessionInfo {
        inbound: InboundId(inbound_id.0),
        source: "192.0.2.1:5353".parse().unwrap(),
        protocol: TransportProtocol::Udp,
        sniff: None,
        destination: Endpoint::Ip {
            address: "192.0.2.53".parse().unwrap(),
            port: 53,
        },
    };
    for _ in 0..2 {
        let RouteDecision::Dns { answer } =
            script.route(&inbound.route, flow.clone()).await.unwrap()
        else {
            panic!("expected RouteDecision::Dns");
        };
        let req = DnsRequest::new(
            hickory_proto::op::Message::from_vec(&[0; 12]).unwrap(),
            Default::default(),
        );
        let DnsHandlerResult::Response(resp) = script.dns(&answer, req, None).await.unwrap() else {
            panic!("expected DNS response");
        };
        assert_eq!(resp.to_vec().unwrap()[2] & 0x80, 0x80);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throwing_getters_in_handler_results_fail_without_unhandled_rejections() {
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            const leaked = [];
            process.on('unhandledRejection', (reason) => leaked.push(`rejection:${{String(reason)}}`));
            process.on('uncaughtException', (error) => leaked.push(`exception:${{String(error)}}`));

            const makeThrowingArray = (message) => {{
                const arr = [];
                Object.defineProperty(arr, 0, {{
                    enumerable: true,
                    get() {{ throw new Error(message); }},
                }});
                arr.length = 1;
                return arr;
            }};
            const makeThrowingProxy = (message) => {{
                const arr = new Array(1);
                Object.setPrototypeOf(arr, new Proxy({{}}, {{
                    get(_target, prop) {{
                        if (prop === 'then') return undefined;
                        throw new Error(message);
                    }},
                }}));
                return arr;
            }};
            const makeRevokedProxy = () => {{
                const {{ proxy, revoke }} = Proxy.revocable([], {{}});
                revoke();
                return proxy;
            }};
            const makeThrowingThen = (message) => ({{
                get then() {{ throw new Error(message); }},
            }});

            {}
            await daemon.serve();
        }}
        "#,
        with_resolver(
            r#"name => {
                if (name === 'sync-array') return makeThrowingArray('sync array getter boom');
                if (name === 'async-array') return Promise.resolve(makeThrowingArray('async array getter boom'));
                if (name === 'sync-proxy') return makeThrowingProxy('sync proxy getter boom');
                if (name === 'async-proxy') return Promise.resolve(makeThrowingProxy('async proxy getter boom'));
                if (name === 'revoked-proxy') return makeRevokedProxy();
                if (name === 'then-getter') return makeThrowingThen('then getter boom');
                if (name === 'check-leaked') {
                    if (leaked.length > 0) throw new Error(`leaked events: ${leaked.join('; ')}`);
                    return [k.ip('192.0.2.1')];
                }
                return [];
            }"#,
        ),
    ))
    .await;

    let handler = recorder.resolve_server();
    for (name, expected) in [
        ("sync-array", "sync array getter boom"),
        ("async-array", "async array getter boom"),
        ("sync-proxy", "sync proxy getter boom"),
        ("async-proxy", "async proxy getter boom"),
        ("revoked-proxy", "revoked"),
        ("then-getter", "then getter boom"),
    ] {
        let error = script
            .resolve(&handler, name)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{name}: {error}");
    }

    // Subsequent normal calls still work and no unhandledRejection / uncaughtException leaked.
    assert_eq!(
        script.resolve(&handler, "check-leaked").await.unwrap(),
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_shutdown_does_not_swallow_post_ready_crash() {
    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            let trigger;
            const gate = new Promise((resolve) => { trigger = resolve; });
            await daemon.outbound({
                via: k.hostNetwork({}),
                protocol: k.directOutbound(),
                resolveServer: () => {
                    trigger();
                    return [];
                },
            });
            daemon.ready();
            await gate;
            throw new Error('post-ready crash');
        }
        "#,
    )
    .await;

    script
        .resolve(&recorder.resolve_server(), "crash")
        .await
        .unwrap();
    let (_, done) = tokio::join!(script.shutdown(), script.done());
    let error = done.expect_err("expected post-ready crash to be reported");
    assert!(error.to_string().contains("post-ready crash"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gc_abandoned_promise_fails_call_instead_of_hanging() {
    let (entered_tx, entered_rx) = oneshot::channel();
    let resources = Arc::new(SignalOnClose {
        recorder: Recorder::default(),
        entered: Mutex::new(Some(entered_tx)),
    });
    let directory = resources::write(&[(
        "main.ts",
        r#"
        import * as k from '@kotoconn/bindings';
        import { setFlagsFromString } from 'node:v8';
        import { runInNewContext } from 'node:vm';
        export default async function (daemon) {
            setFlagsFromString('--expose-gc');
            const gc = runInNewContext('gc');
            const marker = await daemon.outbound({
                via: k.hostNetwork({}),
                resolveServer: () => [],
                protocol: k.directOutbound(),
            });
            await daemon.outbound({
                via: k.hostNetwork({}),
                resolveServer: (name) => {
                    if (name === 'hang') {
                        marker.close();
                        return new Promise(() => {});
                    }
                    if (name === 'gc') {
                        gc();
                        return new Promise((resolve) => setImmediate(() => resolve([])));
                    }
                    return [];
                },
                protocol: k.directOutbound(),
            });
            await daemon.serve();
        }
        "#,
    )]);
    let script =
        Arc::new(Script::start(&directory.path().join("main.ts"), resources.clone()).unwrap());
    script.ready().await.unwrap();
    let handler = resources
        .recorder
        .created()
        .into_iter()
        .filter_map(|(_, config)| match config {
            ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .nth(1)
        .unwrap();

    let mut pending = tokio::spawn({
        let script = script.clone();
        let handler = handler.clone();
        async move { script.resolve(&handler, "hang").await }
    });
    tokio::time::timeout(TIMEOUT, entered_rx)
        .await
        .unwrap()
        .unwrap();

    let result = tokio::time::timeout(TIMEOUT, async {
        loop {
            tokio::select! {
                outcome = &mut pending => return outcome.unwrap(),
                gc = script.resolve(&handler, "gc") => {
                    gc.unwrap();
                }
            }
        }
    })
    .await
    .unwrap();
    let error = result.expect_err("GC'd unresolved promise should fail");
    assert!(error.to_string().contains("never settled"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_rejects_tcp_udp_decision_mismatch() {
    let (script, recorder) = load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            const outbound = await daemon.outbound({
                via: k.hostNetwork({}),
                resolveServer: () => [],
                protocol: k.directOutbound(),
            });
            await daemon.inbound({
                implementation: k.httpInbound({ listen: { address: k.ip('127.0.0.1'), port: 0 } }),
                udpIdleTimeout: { seconds: 1 },
                route: (flow) =>
                    flow.protocol === 'udp'
                        ? k.route(outbound, flow.destination)
                        : k.routeUdp(outbound),
            });
            await daemon.serve();
        }
        "#,
    )
    .await;
    let created = recorder.created();
    let (inbound_id, inbound) = created
        .iter()
        .find_map(|(id, config)| match config {
            ResourceConfig::Inbound(inbound) => Some((*id, inbound)),
            _ => None,
        })
        .unwrap();
    let make_flow = |protocol| SessionInfo {
        inbound: InboundId(inbound_id.0),
        source: "192.0.2.1:12345".parse().unwrap(),
        protocol,
        sniff: None,
        destination: Endpoint::Ip {
            address: "192.0.2.2".parse().unwrap(),
            port: 443,
        },
    };
    let udp_err = script
        .route(&inbound.route, make_flow(TransportProtocol::Udp))
        .await
        .unwrap_err()
        .to_string();
    assert!(udp_err.contains("routeUdp"), "{udp_err}");
    let tcp_err = script
        .route(&inbound.route, make_flow(TransportProtocol::Tcp))
        .await
        .unwrap_err()
        .to_string();
    assert!(tcp_err.contains("must use route"), "{tcp_err}");
}
