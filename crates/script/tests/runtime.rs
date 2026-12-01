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
            const outbound = await daemon.outbound({{via: k.host_network({{}}), resolve_server: () => [], protocol: k.direct_outbound({{}})}});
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
            rejects(() => outbound.drain({{ timeout: {{ seconds: -1 }} }}), 'duration must not be negative');
            rejects(() => outbound.drain({{ timeout: {{ years: 1 }} }}), 'calendar units');
            rejects(() => k.http_inbound({{}}), 'options: listen: expected an object');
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_interrupts_running_javascript_and_fails_pending_calls() {
    let directory = tempfile::tempdir().unwrap();
    let entered = directory.path().join("entered");
    let (script, recorder) = load(&format!(
        r#"
        import * as k from '@kotoconn/bindings';
        import {{ writeFileSync }} from 'node:fs';
        export default async function (daemon) {{
            {}
            await daemon.serve();
        }}
        "#,
        with_resolver(&format!(
            "() => {{ writeFileSync({entered:?}, ''); for (;;) {{}} }}"
        ))
    ))
    .await;
    let handler = recorder.resolve_server();
    let script = Arc::new(script);

    let call = tokio::spawn({
        let script = script.clone();
        let handler = handler.clone();
        async move { script.resolve(&handler, "spin").await }
    });
    while !entered.exists() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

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
            const outbound = await daemon.outbound({via: k.host_network({}), resolve_server: () => [], protocol: k.direct_outbound({})});
            daemon.probe(outbound, {target: k.domain('example.com', 80), timeout: { seconds: 1 }}).catch(() => {});
            await daemon.serve();
        }
        "#,
    )]);
    let script = Script::start(&directory.join("main.ts"), resources.clone()).unwrap();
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
