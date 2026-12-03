#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[path = "support/policy.rs"]
mod policy;

use kotoconn_config::{ResolvePolicy, ResourceConfig};
use kotoconn_daemon::{Daemon, Error, Policy, Shutdown};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_policy_calls_do_not_block_the_policy_that_releases_them() {
    let daemon = start(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            let entered = 0;
            let ready, release;
            const allEntered = new Promise(resolve => ready = resolve);
            const gate = new Promise(resolve => release = resolve);
            await daemon.outbound({via: k.hostNetwork({}), protocol: k.directOutbound(), resolveServer: async name => {
                if (name === 'release') {
                    await allEntered;
                    release();
                    return [];
                }
                if (++entered === 80) ready();
                await gate;
                return [k.ip('192.0.2.1')];
            }});
            await daemon.serve();
        }
    "#,
        TIMEOUT,
    )
    .await;
    let policy = daemon.policy().clone();
    let id = handler(&daemon);
    tokio::time::timeout(TIMEOUT, async {
        let mut calls = tokio::task::JoinSet::new();
        for _ in 0..80 {
            let (policy, id) = (policy.clone(), id.clone());
            calls.spawn(async move { policy.resolve(&id, "wait".into()).await });
        }
        policy.resolve(&id, "release".into()).await.unwrap();
        while let Some(result) = calls.join_next().await {
            assert_eq!(result.unwrap().unwrap()[0].to_string(), "192.0.2.1");
        }
    })
    .await
    .unwrap();
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);
}

async fn start(source: &str, grace: Duration) -> Daemon {
    tokio::time::timeout(TIMEOUT, Daemon::start(policy::entry(source), grace))
        .await
        .unwrap()
        .unwrap()
}

fn handler(daemon: &Daemon) -> ResolvePolicy {
    daemon
        .resources()
        .into_iter()
        .find_map(|(_, config)| match config {
            ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_accepted_calls_and_closes_existing_handles() {
    fn shared<T: Send + Sync>() {}
    shared::<Policy>();
    shared::<Daemon>();
    let directory = tempfile::tempdir().unwrap();
    let entered = directory.path().join("entered");
    let gate = directory.path().join("gate");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&gate)
            .status()
            .unwrap()
            .success()
    );
    let source = format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ writeFileSync }} from 'node:fs';
        import {{ readFile }} from 'node:fs/promises';
        export default async function (daemon) {{
            await daemon.outbound({{via: k.hostNetwork({{}}), protocol: k.directOutbound(), resolveServer: async () => {{
                writeFileSync({entered:?}, '');
                // Reading the FIFO completes once the test writes to it.
                await readFile({gate:?});
                return [k.ip('127.0.0.1')];
            }}}});
            await daemon.serve();
        }}
    "#
    );
    let daemon = start(&source, TIMEOUT).await;

    let policy = daemon.policy().clone();
    let id = handler(&daemon);
    let request = tokio::spawn({
        let (policy, id) = (policy.clone(), id.clone());
        async move { policy.resolve(&id, "work".into()).await }
    });
    tokio::time::timeout(TIMEOUT, async {
        while !entered.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Hold an accepted call at the gate until shutdown is requested.
    let shutdown = daemon.shutdown();
    tokio::pin!(shutdown);
    tokio::select! {
        biased;
        result = &mut shutdown => panic!("shutdown skipped an active call: {result:?}"),
        _ = std::future::ready(()) => {}
    }

    // Opening the FIFO for writing waits for its reader, so it runs on its own thread.
    std::thread::spawn(move || std::fs::write(gate, "open"));
    assert_eq!(
        tokio::time::timeout(TIMEOUT, shutdown)
            .await
            .unwrap()
            .unwrap(),
        Shutdown::Drained
    );
    assert_eq!(request.await.unwrap().unwrap().len(), 1);
    assert!(matches!(
        policy.resolve(&id, "work".into()).await,
        Err(Error::Closed)
    ));
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_unwinds_policy_before_admission_closes_and_release_pending_sleeps() {
    let directory = tempfile::tempdir().unwrap();
    let cleaned = directory.path().join("cleaned");
    let source = format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ writeFile }} from 'node:fs/promises';
        import {{ setTimeout as delay }} from 'node:timers/promises';
        export default async function (daemon) {{
            // A refresh loop keeps a timer pending until shutdown aborts daemon.signal.
            (async () => {{ while (true) await delay(3_600_000, undefined, {{ signal: daemon.signal }}); }})().catch(() => {{}});
            let served;
            const handled = new Promise(resolve => served = resolve);
            await daemon.outbound({{via: k.hostNetwork({{}}), protocol: k.directOutbound(), resolveServer: () => {{ served(); return [k.ip('192.0.2.1')]; }}}});
            await using _cleanup = {{
                async [Symbol.asyncDispose]() {{
                    await handled;
                    await writeFile({path:?}, 'cleaned');
                }},
            }};
            await daemon.serve();
        }}
    "#,
        path = cleaned.to_str().unwrap(),
    );
    // The deadline equals the test timeout, so a sleep that holds the drain reports TimedOut.
    let daemon = start(&source, TIMEOUT).await;
    let policy = daemon.policy().clone();
    let id = handler(&daemon);

    daemon.stop();
    // The disposer waits for this call, so admission is still open after the shutdown request.
    let addresses = tokio::time::timeout(TIMEOUT, policy.resolve(&id, "during unwinding".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(addresses.len(), 1);

    assert_eq!(
        tokio::time::timeout(2 * TIMEOUT, daemon.wait())
            .await
            .unwrap()
            .unwrap(),
        Shutdown::Drained
    );
    assert_eq!(std::fs::read_to_string(&cleaned).unwrap(), "cleaned");
    assert!(matches!(
        policy.resolve(&id, "after unwinding".into()).await,
        Err(Error::Closed)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_unwinds_policy_when_an_inbound_fails_to_bind() {
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let directory = tempfile::tempdir().unwrap();
    let cleaned = directory.path().join("cleaned");
    let source = format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ writeFile }} from 'node:fs/promises';
        export default async function (daemon) {{
            await using _cleanup = {{
                async [Symbol.asyncDispose]() {{
                    await writeFile({path:?}, 'cleaned');
                }},
            }};
            await daemon.inbound({{
                implementation: k.socks5Inbound({{ listen: {{ address: k.ip('127.0.0.1'), port: {port} }} }}),
                route: () => null,
                udpIdleTimeout: {{ seconds: 1 }},
            }});
            await daemon.serve();
        }}
    "#,
        path = cleaned.to_str().unwrap(),
    );

    let started = tokio::time::timeout(TIMEOUT, Daemon::start(policy::entry(source), TIMEOUT))
        .await
        .unwrap();

    assert!(started.is_err());
    assert_eq!(std::fs::read_to_string(&cleaned).unwrap(), "cleaned");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deadline_cancels_unsettled_promises_and_interrupts_running_js() {
    for body in ["await new Promise(() => {});", "while (true) {}"] {
        let source = format!(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                await daemon.outbound({{via: k.hostNetwork({{}}), protocol: k.directOutbound(), resolveServer: async () => {{ {body} return []; }}}});
                await daemon.serve();
            }}
        "#
        );
        let daemon = start(&source, Duration::from_millis(30)).await;
        let policy = daemon.policy().clone();
        let id = handler(&daemon);

        let request = policy.resolve(&id, "work".into());
        tokio::pin!(request);
        // Poll once to enqueue the call before shutdown, without a scheduling delay.
        tokio::select! {
            biased;
            result = &mut request => panic!("handler unexpectedly completed: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(
            tokio::time::timeout(TIMEOUT, daemon.shutdown())
                .await
                .unwrap()
                .unwrap(),
            Shutdown::TimedOut
        );
        assert!(request.await.is_err());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_sources_load_imports_and_preserve_startup_errors() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("policy");
    std::fs::create_dir(&root).unwrap();

    let entry = root.join("main.ts");
    std::fs::write(root.join("value.ts"), "export const value: number = 42;").unwrap();
    std::fs::write(
        &entry,
        "import { value } from './value.ts'; export default async function (daemon) { if (value !== 42) throw Error('wrong import'); await daemon.serve(); }",
    )
    .unwrap();
    let daemon = Daemon::start(&entry, TIMEOUT).await.unwrap();
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);
    drop(daemon);

    std::fs::write(root.join("value.ts"), "throw Error('startup failed');").unwrap();
    std::fs::write(
        &entry,
        "import './value.ts'; export default async function () {}",
    )
    .unwrap();
    let error = Daemon::start(&entry, TIMEOUT).await.err().unwrap();
    assert!(error.to_string().contains("startup failed"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voluntary_exit_drains_cleanly_and_runtime_throw_fails_wait() {
    let directory = tempfile::tempdir().unwrap();
    let return_aborted = directory.path().join("return-aborted");
    let return_stopped = directory.path().join("return-stopped");
    let daemon = start(
        &format!(
            r#"
            import {{ writeFileSync }} from 'node:fs';
            export default async function (daemon) {{
                daemon.signal.addEventListener('abort', () => writeFileSync({return_aborted:?}, ''));
                daemon.stopped.then(() => writeFileSync({return_stopped:?}, ''));
                daemon.ready();
            }}
            "#
        ),
        TIMEOUT,
    )
    .await;
    assert_eq!(
        tokio::time::timeout(TIMEOUT, daemon.wait())
            .await
            .unwrap()
            .unwrap(),
        Shutdown::Drained
    );
    assert!(
        return_aborted.exists(),
        "daemon.signal did not abort on return"
    );
    assert!(
        return_stopped.exists(),
        "daemon.stopped did not resolve on return"
    );

    let throw_aborted = directory.path().join("throw-aborted");
    let throw_stopped = directory.path().join("throw-stopped");
    let daemon = start(
        &format!(
            r#"
            import * as k from '@kotoconn/bindings';
            import {{ writeFileSync }} from 'node:fs';
            export default async function (daemon) {{
                daemon.signal.addEventListener('abort', () => writeFileSync({throw_aborted:?}, ''));
                daemon.stopped.then(() => writeFileSync({throw_stopped:?}, ''));
                let trigger;
                const crash = new Promise((resolve) => {{ trigger = resolve; }});
                await daemon.outbound({{
                    via: k.hostNetwork({{}}),
                    protocol: k.directOutbound(),
                    resolveServer: () => {{ trigger(); return []; }},
                }});
                daemon.ready();
                await crash;
                throw new Error('policy crashed');
            }}
            "#
        ),
        TIMEOUT,
    )
    .await;
    let id = handler(&daemon);
    let _ = daemon.policy().resolve(&id, "crash".into()).await;
    let error = tokio::time::timeout(TIMEOUT, daemon.wait())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("policy crashed"), "{error}");
    assert!(
        throw_aborted.exists(),
        "daemon.signal did not abort on throw"
    );
    assert!(
        throw_stopped.exists(),
        "daemon.stopped did not resolve on throw"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runtime_throw_releases_listeners_before_wait_is_called() {
    let daemon = start(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {
            let trigger;
            const crash = new Promise((resolve) => { trigger = resolve; });
            const direct = await daemon.outbound({
                via: k.hostNetwork({}),
                protocol: k.directOutbound(),
                resolveServer: () => { trigger(); return []; },
            });
            await daemon.inbound({
                implementation: k.socks5Inbound({
                    listen: { address: k.ip('127.0.0.1'), port: 0 },
                }),
                route: flow => k.route(direct, flow.destination),
                udpIdleTimeout: { seconds: 1 },
            });
            daemon.ready();
            await crash;
            throw new Error('policy crashed early');
        }
        "#,
        Duration::from_secs(30),
    )
    .await;

    let listen = *daemon.listen_addresses().values().next().unwrap();
    let id = handler(&daemon);
    let _ = daemon.policy().resolve(&id, "crash".into()).await;

    // Without calling `daemon.wait()`, the listener must be released promptly.
    tokio::time::timeout(TIMEOUT, async {
        while !daemon.listen_addresses().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("listener stayed open after policy crash before wait()");
    assert!(tokio::net::TcpStream::connect(listen).await.is_err());

    let error = tokio::time::timeout(TIMEOUT, daemon.wait())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error.to_string().contains("policy crashed early"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_ready_reports_timeout_when_startup_stop_exceeds_deadline() {
    let entry = policy::entry(
        r#"
        export default async function () {
            await new Promise(() => {});
        }
        "#,
    );
    let daemon = Daemon::launch(&entry, Duration::from_millis(50)).unwrap();
    daemon.stop();
    let error = tokio::time::timeout(TIMEOUT, daemon.wait_ready())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, Error::TimedOut),
        "expected Error::TimedOut, got {error:?}"
    );
    assert_eq!(
        tokio::time::timeout(TIMEOUT, daemon.wait())
            .await
            .unwrap()
            .unwrap(),
        Shutdown::TimedOut
    );
}
