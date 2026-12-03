#![expect(clippy::unwrap_used, reason = "integration test helpers")]

#[path = "support/policy.rs"]
mod policy;

use kotoconn_daemon::{Daemon, Shutdown};
use std::{
    fmt::Write,
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing::{Level, Subscriber, field::Field};
use tracing_subscriber::{Layer, layer::Context, prelude::*, registry::LookupSpan};

const TIMEOUT: Duration = Duration::from_secs(3);

/// Level, active span name, and formatted fields of one `policy` event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    level: Level,
    span: Option<&'static str>,
    fields: String,
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<Event>>>);

impl<S: Subscriber + for<'a> LookupSpan<'a>> Layer<S> for Events {
    fn on_event(&self, event: &tracing::Event<'_>, ctx: Context<'_, S>) {
        if event.metadata().target() != "policy" {
            return;
        }

        let span = ctx.event_span(event).map(|span| span.name());
        let mut fields = String::new();
        event.record(&mut |field: &Field, value: &dyn std::fmt::Debug| {
            let _ = write!(fields, "{}={value:?} ", field.name());
        });
        self.0.lock().unwrap().push(Event {
            level: *event.metadata().level(),
            span,
            fields,
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_logs_and_reports_rejections_left_unhandled_after_queued_jobs() {
    let events = Events::default();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(events.clone()));

    let daemon = tokio::time::timeout(
        TIMEOUT,
        Daemon::start(policy::entry(r#"
                import * as k from '@kotoconn/bindings';
                export default async function (daemon) {
                    await daemon.outbound({via: k.hostNetwork({}), protocol: k.directOutbound(), resolveServer: async () => {
                        k.log('info', 'resolving');
                        Promise.reject(Error('lost'));
                        // A handler attached by a later job still observes the rejection.
                        const late = Promise.reject(Error('late'));
                        await null;
                        late.catch(() => {});
                        return [];
                    }});
                    await daemon.serve();
                }
            "#), TIMEOUT),
    )
    .await
    .unwrap()
    .unwrap();
    let id = resolve_server(&daemon);

    daemon
        .policy()
        .resolve(&id, "example".into())
        .await
        .unwrap();
    // Shutdown drains the job queue and the native tasks that report rejections.
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);

    let events = events.0.lock().unwrap().clone();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(
        events[0],
        Event {
            level: Level::INFO,
            span: Some("resolve"),
            fields: "message=resolving ".into(),
        }
    );
    assert_eq!(events[1].level, Level::WARN);
    assert!(
        events[1].fields.contains("unhandled promise rejection"),
        "{events:?}"
    );
    assert!(events[1].fields.contains("lost"), "{events:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ignores_signal_aborts_and_logs_disposal_errors() {
    let events = Events::default();
    let _subscriber =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(events.clone()));

    // Clean shutdown of signal-aware Node APIs (AbortError with cause === shutdownReason) logs nothing.
    let daemon = Daemon::start(
        policy::entry(
            r#"
            import { setInterval } from 'node:timers/promises';
            export default async function (daemon) {
                daemon.ready();
                for await (const _ of setInterval(3_600_000, undefined, { signal: daemon.signal })) {}
            }
            "#,
        ),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);
    assert!(
        events.0.lock().unwrap().is_empty(),
        "{:?}",
        events.0.lock().unwrap()
    );

    // When unwinding throws alongside a shutdown abort (SuppressedError), only the real error is logged.
    let daemon = Daemon::start(
        policy::entry(
            r#"
            export default async function (daemon) {
                await using _r = {
                    async [Symbol.asyncDispose]() {
                        throw new Error('dispose failed');
                    },
                };
                daemon.ready();
                await daemon.stopped;
                daemon.signal.throwIfAborted();
            }
            "#,
        ),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(daemon.shutdown().await.unwrap(), Shutdown::Drained);

    let recorded = events.0.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].level, Level::ERROR);
    assert!(
        recorded[0].fields.contains("dispose failed"),
        "{recorded:?}"
    );
    assert!(
        !recorded[0].fields.contains("policy is shutting down"),
        "{recorded:?}"
    );
}

fn resolve_server(daemon: &Daemon) -> kotoconn_config::ResolvePolicy {
    daemon
        .resources()
        .into_iter()
        .find_map(|(_, config)| match config {
            kotoconn_config::ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .unwrap()
}
