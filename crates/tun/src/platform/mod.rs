use anyhow::Result;
use futures_util::future::BoxFuture;
use kotoconn_config::TunInboundConfig;
use kotoconn_protocol::ServerContext;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", test))]
pub(crate) use linux::offload;

pub struct BoundTun {
    pub name: String,
    pub run: BoxFuture<'static, Result<()>>,
}

#[cfg(target_os = "linux")]
pub fn bind(options: TunInboundConfig, context: ServerContext) -> Result<BoundTun> {
    linux::bind(options, context)
}

#[cfg(not(target_os = "linux"))]
pub fn bind(_: TunInboundConfig, _: ServerContext) -> Result<BoundTun> {
    anyhow::bail!("TUN inbounds are supported only on Linux")
}
