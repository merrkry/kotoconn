#[path = "support/resources.rs"]
mod resources;

use kotoconn_config::ResolvePolicy;
use kotoconn_script::Script;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);

async fn load(source: &str) -> (Script, ResolvePolicy) {
    let (script, recorder) = resources::load(source).await;
    (script, recorder.resolve_server())
}

// Policies record events in `log`; their resolve handler fails unless `log` matches `name`.
const CHECK_LOG: &str = "if (log.join('|') !== name) throw Error(`log: ${log.join('|')}`);";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entry_function_aborts_signal_and_unwinds_async_using_in_reverse_order() {
    let (script, id) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ setTimeout as delay }} from 'node:timers/promises';

        export default async function (daemon) {{
            const log = [];
            const aborted = delay(3_600_000, undefined, {{ signal: daemon.signal }})
                .then(() => 'woke', () => 'aborted');

            await using first = {{
                async [Symbol.asyncDispose]() {{
                    if (!daemon.signal.aborted) throw Error('signal not aborted before disposal');
                    log.push('first');
                }},
            }};
            await using failing = {{
                async [Symbol.asyncDispose]() {{
                    log.push('failing');
                    throw Error('disposal failed');
                }},
            }};
            await using second = {{
                async [Symbol.asyncDispose]() {{
                    log.push('second');
                }},
            }};
            void first; void failing; void second;

            await daemon.outbound({{
                via: k.hostNetwork({{}}),
                protocol: k.directOutbound(),
                resolveServer: async name => {{
                    if (await aborted !== 'aborted') throw Error('signal did not abort pending delay');
                    {CHECK_LOG}
                    return [];
                }},
            }});

            await daemon.serve();
        }}
    "#
    ))
    .await;

    tokio::time::timeout(TIMEOUT, script.shutdown())
        .await
        .unwrap()
        .unwrap();

    script.resolve(&id, "second|failing|first").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entry_module_validation_and_runtime_failure_reporting() {
    let missing = resources::start(&[("main.ts", "export const x = 1;")]).await;
    assert!(
        missing
            .err()
            .unwrap()
            .to_string()
            .contains("must export a default function")
    );

    let forgot_ready =
        resources::start(&[("main.ts", "export default async function () {}")]).await;
    assert!(
        forgot_ready
            .err()
            .unwrap()
            .to_string()
            .contains("daemon.ready()")
    );

    let (script, recorder) = resources::load(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            let trigger;
            const crash = new Promise((resolve) => { trigger = resolve; });
            await daemon.outbound({
                via: k.hostNetwork({}),
                protocol: k.directOutbound(),
                resolveServer: () => { trigger(); return []; },
            });
            daemon.ready();
            await crash;
            throw new Error('runtime boom');
        }
        "#,
    )
    .await;
    let _ = script.resolve(&recorder.resolve_server(), "crash").await;
    let error = tokio::time::timeout(TIMEOUT, script.done())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("runtime boom"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_resources_expose_id_label_and_async_dispose_drain() {
    let (script, recorder) = resources::load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { autoRoute } from '@kotoconn/api';

        export default async function (daemon) {
            const installed = new Set();
            const exec = async argv => {
                const [, family, kind, operation] = argv;
                const key = `${family}/${kind}/${kind === 'rule' ? argv[5] : 'default'}`;
                if (operation === 'del' || operation === 'flush') {
                    return {status: installed.delete(key) ? 0 : 2, stderr: ''};
                }
                installed.add(key);
                return {status: 0, stderr: ''};
            };

            {
                await using drainedOutbound = await daemon.outbound({
                    label: 'primary',
                    via: k.hostNetwork({}),
                    protocol: k.directOutbound(),
                });
                if (drainedOutbound.id !== 1 || drainedOutbound.label !== 'primary') {
                    throw Error(`unexpected metadata: id=${drainedOutbound.id} label=${drainedOutbound.label}`);
                }
                if (typeof drainedOutbound[Symbol.asyncDispose] !== 'function') {
                    throw Error('missing Symbol.asyncDispose on native resource');
                }
                if (Symbol.dispose in drainedOutbound) {
                    throw Error('native resource must not implement synchronous Symbol.dispose');
                }
            }

            const closedOutbound = await daemon.outbound({
                via: k.hostNetwork({}),
                protocol: k.directOutbound(),
            });
            if (closedOutbound.id !== 2 || closedOutbound.label !== undefined) {
                throw Error(`unexpected unlabeled metadata: id=${closedOutbound.id} label=${closedOutbound.label}`);
            }
            closedOutbound.close();

            let drained = 0;
            {
                await using routes = await autoRoute({
                    interface: 'testtun0',
                    mark: 8226,
                    exec,
                    inbound: { drain() { drained++; }, async wait() {} },
                });
                if (installed.size === 0) throw Error('autoRoute did not install routes');
                await routes.close();
                if (installed.size !== 0 || drained !== 1) {
                    throw Error(`close failed: installed=${installed.size} drained=${drained}`);
                }
            }
            // Disposing after close is idempotent.
            if (drained !== 1) throw Error(`close was not idempotent: drained=${drained}`);

            await daemon.serve();
        }
    "#,
    )
    .await;

    script.shutdown().await.unwrap();
    let created = recorder.created();
    assert_eq!(created.len(), 2);
    assert_eq!(
        recorder.ended(created[0].0),
        Some(resources::Ending::Drain(None))
    );
    assert_eq!(recorder.ended(created[1].0), Some(resources::Ending::Abort));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cell_supports_prev_reuse_refcounting_rollback_and_direct_passthrough() {
    let (script, recorder) = resources::load(
        r#"
        import * as k from '@kotoconn/bindings';
        import { cell, directPassthrough, hostDirectOutbound } from '@kotoconn/api';

        export default async function (daemon) {
            const events = [];
            const makeUnit = (name) => ({
                name,
                async [Symbol.asyncDispose]() {
                    events.push(`dispose:${name}`);
                },
            });

            {
                await using slot = await cell((scope, prev) => {
                    if (prev !== undefined) throw Error('initial build should see undefined prev');
                    const shared = scope.use(makeUnit('shared'));
                    const oldOnly = scope.use(makeUnit('old-only'));
                    // Re-using the same resource within one generation is idempotent.
                    scope.use(shared);
                    return { shared, oldOnly };
                });

                // A failed replace rolls back newly created resources and preserves shared ones.
                let failed = false;
                try {
                    await slot.replace((scope, prev) => {
                        scope.use(prev.shared);
                        scope.use(makeUnit('rolled-back'));
                        throw Error('build failed');
                    });
                } catch {
                    failed = true;
                }
                if (!failed) throw Error('expected replace failure');
                if (events.join(',') !== 'dispose:rolled-back') {
                    throw Error(`unexpected rollback events: ${events.join(',')}`);
                }

                // A successful replace keeps `shared` alive and disposes `old-only`.
                await slot.replace((scope, prev) => {
                    const shared = scope.use(prev.shared);
                    const fresh = scope.use(makeUnit('fresh'));
                    return { shared, oldOnly: fresh };
                });
                // Give background disposal a microtask turn to run.
                await new Promise((resolve) => setImmediate(resolve));
                if (events.join(',') !== 'dispose:rolled-back,dispose:old-only') {
                    throw Error(`unexpected replace events: ${events.join(',')}`);
                }
            }
            if (events.join(',') !== 'dispose:rolled-back,dispose:old-only,dispose:fresh,dispose:shared') {
                throw Error(`unexpected final disposal events: ${events.join(',')}`);
            }

            // Explicit direct passthrough shortcut resolves TCP domains, handles IP targets,
            // rejects domain UDP targets, and drains cleanly upon replacement.
            await using router = await cell(directPassthrough(daemon, {
                label: 'bootstrap',
                resolve: (name) => (name === 'example.test' ? [k.ip('192.0.2.10')] : []),
            }));
            // Verify directPassthrough returns synchronously (no Promise) for IP TCP and UDP flows.
            const fakeInbound = await daemon.inbound({
                implementation: k.httpInbound({ listen: { address: k.ip('127.0.0.1'), port: 0 } }),
                route: (flow) => router.current(flow),
                udpIdleTimeout: { seconds: 1 },
            });
            for (const flow of [
                { inbound: fakeInbound, source: { address: k.ip('127.0.0.1'), port: 1 }, protocol: 'tcp', destination: k.ipEndpoint(k.ip('192.0.2.20'), 80) },
                { inbound: fakeInbound, source: { address: k.ip('127.0.0.1'), port: 1 }, protocol: 'udp', destination: k.ipEndpoint(k.ip('192.0.2.20'), 53) },
                { inbound: fakeInbound, source: { address: k.ip('127.0.0.1'), port: 1 }, protocol: 'udp', destination: k.domain('example.test', 53) },
            ]) {
                const decision = router.current(flow);
                if (decision instanceof Promise) {
                    throw Error(`expected synchronous decision for ${flow.protocol} flow`);
                }
            }
            const inbound = fakeInbound;
            await daemon.serve();
            await router.replace(async (scope) => {
                const next = scope.use(await hostDirectOutbound(daemon, { label: 'steady' }));
                return (flow) => k.route(next, flow.destination);
            });
            inbound.close();
        }
        "#,
    )
    .await;

    use kotoconn_config::{
        Endpoint, InboundId, OutboundId, ResourceConfig, RouteDecision, SessionInfo,
        TransportProtocol,
    };

    let created = recorder.created();
    let [
        (bootstrap_id, _),
        (inbound_id, ResourceConfig::Inbound(inbound)),
    ] = created.as_slice()
    else {
        panic!("expected bootstrap outbound and inbound: {created:?}");
    };
    let bootstrap_outbound = OutboundId(bootstrap_id.0);
    let session = |protocol, destination| SessionInfo {
        inbound: InboundId(inbound_id.0),
        source: "127.0.0.1:12345".parse().unwrap(),
        protocol,
        sniff: None,
        destination,
    };
    assert_eq!(
        script
            .route(
                &inbound.route,
                session(
                    TransportProtocol::Tcp,
                    Endpoint::Domain {
                        name: "example.test".into(),
                        port: 443,
                    },
                ),
            )
            .await
            .unwrap(),
        RouteDecision::ForwardTcp {
            outbound: bootstrap_outbound,
            to: Endpoint::Ip {
                address: "192.0.2.10".parse().unwrap(),
                port: 443,
            },
        }
    );
    assert_eq!(
        script
            .route(
                &inbound.route,
                session(
                    TransportProtocol::Tcp,
                    Endpoint::Domain {
                        name: "missing.test".into(),
                        port: 443,
                    },
                ),
            )
            .await
            .unwrap(),
        RouteDecision::Reject
    );
    assert_eq!(
        script
            .route(
                &inbound.route,
                session(
                    TransportProtocol::Tcp,
                    Endpoint::Ip {
                        address: "192.0.2.20".parse().unwrap(),
                        port: 80,
                    },
                ),
            )
            .await
            .unwrap(),
        RouteDecision::ForwardTcp {
            outbound: bootstrap_outbound,
            to: Endpoint::Ip {
                address: "192.0.2.20".parse().unwrap(),
                port: 80,
            },
        }
    );
    assert_eq!(
        script
            .route(
                &inbound.route,
                session(
                    TransportProtocol::Udp,
                    Endpoint::Ip {
                        address: "192.0.2.20".parse().unwrap(),
                        port: 53,
                    },
                ),
            )
            .await
            .unwrap(),
        RouteDecision::ForwardUdp {
            outbound: bootstrap_outbound,
        }
    );
    assert_eq!(
        script
            .route(
                &inbound.route,
                session(
                    TransportProtocol::Udp,
                    Endpoint::Domain {
                        name: "example.test".into(),
                        port: 53,
                    },
                ),
            )
            .await
            .unwrap(),
        RouteDecision::Reject
    );

    script.shutdown().await.unwrap();
    let created = recorder.created();
    assert_eq!(created.len(), 3);
    assert_eq!(created[0].1.label(), Some("bootstrap"));
    assert_eq!(created[2].1.label(), Some("steady"));
    assert_eq!(
        recorder.ended(created[0].0),
        Some(resources::Ending::Drain(None))
    );
    assert_eq!(
        recorder.ended(created[2].0),
        Some(resources::Ending::Drain(None))
    );
}
