// A resource manager that records creations instead of starting native resources.
#![allow(
    clippy::allow_attributes,
    dead_code,
    reason = "shared test support module"
)]
#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test helpers"
)]

use kotoconn_config::*;
use kotoconn_script::{NativeFuture, Resources, Script};
use std::{
    collections::HashMap,
    num::NonZeroU64,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Abort,
    Drain(Option<Duration>),
}

#[derive(Default)]
pub struct Recorder {
    created: Mutex<Vec<(ResourceId, ResourceConfig)>>,
    ended: Mutex<HashMap<ResourceId, Ending>>,
    probes: Mutex<HashMap<ResourceId, Result<ProbeResult, String>>>,
}

impl Recorder {
    pub fn created(&self) -> Vec<(ResourceId, ResourceConfig)> {
        self.created.lock().unwrap().clone()
    }

    pub fn ended(&self, id: ResourceId) -> Option<Ending> {
        self.ended.lock().unwrap().get(&id).copied()
    }

    /// The resolve handler of the first outbound that registered one.
    pub fn resolve_server(&self) -> ResolvePolicy {
        self.created()
            .into_iter()
            .find_map(|(_, config)| match config {
                ResourceConfig::Outbound(outbound) => outbound.resolve_server,
                _ => None,
            })
            .expect("an outbound with resolve_server was created")
    }

    /// The result of later probes through `outbound`; probes fail without one.
    pub fn set_probe(&self, outbound: ResourceId, result: Result<ProbeResult, String>) {
        self.probes.lock().unwrap().insert(outbound, result);
    }

    /// Forget recorded configurations, dropping their handler references.
    pub fn clear(&self) {
        self.created.lock().unwrap().clear();
    }
}

impl Resources for Recorder {
    /// Rejects references to resources that were never created or have ended.
    fn create(&self, config: ResourceConfig) -> NativeFuture<Result<ResourceId, String>> {
        let referenced = match &config {
            ResourceConfig::Outbound(OutboundConfig {
                via: OutboundVia::Outbound(id),
                ..
            }) => Some(ResourceId::from(*id)),
            ResourceConfig::DnsService(service) => Some(service.outbound.into()),
            _ => None,
        };
        let open = |id| {
            self.created
                .lock()
                .unwrap()
                .iter()
                .any(|(created, _)| *created == id)
                && !self.ended.lock().unwrap().contains_key(&id)
        };
        if referenced.is_some_and(|id| !open(id)) {
            return Box::pin(async { Err("referenced resource is closed".to_owned()) });
        }

        let mut created = self.created.lock().unwrap();
        let id = ResourceId(NonZeroU64::new(created.len() as u64 + 1).unwrap());
        created.push((id, config));
        Box::pin(async move { Ok(id) })
    }

    fn close(&self, id: ResourceId) -> Result<(), String> {
        self.ended.lock().unwrap().insert(id, Ending::Abort);
        Ok(())
    }

    fn drain(&self, id: ResourceId, timeout: Option<Duration>) -> Result<(), String> {
        self.ended
            .lock()
            .unwrap()
            .entry(id)
            .or_insert(Ending::Drain(timeout));
        Ok(())
    }

    fn released(&self, _: ResourceId) -> NativeFuture<()> {
        Box::pin(async {})
    }

    fn label(&self, id: ResourceId) -> Option<String> {
        self.created
            .lock()
            .unwrap()
            .iter()
            .find(|(created, _)| *created == id)
            .and_then(|(_, config)| config.label().map(str::to_owned))
    }

    fn probe(&self, outbound: OutboundId, _: Probe) -> NativeFuture<Result<ProbeResult, String>> {
        let result = self
            .probes
            .lock()
            .unwrap()
            .get(&outbound.into())
            .cloned()
            .unwrap_or_else(|| Err("no probe result".to_owned()));
        Box::pin(async move { result })
    }

    fn dns_query(
        &self,
        _: DnsServiceId,
        _: DnsRequest,
    ) -> NativeFuture<Result<DnsResponse, String>> {
        Box::pin(async { Err("DNS queries are not recorded".to_owned()) })
    }
}

/// Writes `sources`, relative paths and their contents, to a new directory under
/// Cargo's scratch directory for tests, and returns the directory handle.
pub fn write(sources: &[(&str, &str)]) -> tempfile::TempDir {
    let directory = tempfile::Builder::new()
        .prefix("policy-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    for (name, source) in sources {
        let path = directory.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    directory
}

/// Starts `main.ts` from `sources` and waits until it is ready.
pub async fn start(
    sources: &[(&str, &str)],
) -> Result<(Script, Arc<Recorder>), kotoconn_script::Error> {
    start_with(Arc::new(Recorder::default()), sources).await
}

pub async fn start_with(
    recorder: Arc<Recorder>,
    sources: &[(&str, &str)],
) -> Result<(Script, Arc<Recorder>), kotoconn_script::Error> {
    let directory = write(sources);
    let script = Script::start(&directory.path().join("main.ts"), recorder.clone())?;
    script.ready().await?;
    Ok((script, recorder))
}

pub async fn load(source: &str) -> (Script, Arc<Recorder>) {
    start(&[("main.ts", source)]).await.unwrap()
}

/// Registers `handler` as the resolve handler of an outbound, so tests can call it.
pub fn with_resolver(handler: &str) -> String {
    format!(
        "await daemon.outbound({{via: k.hostNetwork({{}}), resolveServer: {handler}, protocol: k.directOutbound()}});"
    )
}
