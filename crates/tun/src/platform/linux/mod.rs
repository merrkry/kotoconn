pub(crate) mod offload;

use super::BoundTun;
use anyhow::{Context, Result, bail, ensure};
use kotoconn_config::TunInboundConfig;
use kotoconn_protocol::ServerContext;
use rustix::{
    io::Errno,
    net::{self, AddressFamily, SocketFlags, SocketType, netdevice::name_to_index},
};
use std::net::IpAddr;

pub(super) fn bind(options: TunInboundConfig, context: ServerContext) -> Result<BoundTun> {
    ensure!(
        !options.name.is_empty()
            && options.name.len() < 16
            && options.name != "."
            && options.name != ".."
            && options
                .name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
        "invalid TUN interface name"
    );

    let query = net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .context("open interface query socket")?;
    match name_to_index(&query, &options.name) {
        Ok(_) => bail!("interface {} already exists", options.name),
        Err(Errno::NODEV | Errno::NXIO) => {}
        Err(error) => return Err(error).context("check TUN interface name"),
    }

    let vnet_hdr = true;
    let mut builder = tun_rs::DeviceBuilder::new()
        .name(&options.name)
        .mtu(options.mtu)
        .offload(vnet_hdr)
        .multi_queue(true)
        .packet_information(false);

    for address in options.addresses {
        match address.address {
            IpAddr::V4(ip) => {
                builder = builder.ipv4(ip, address.prefix, None);
            }
            IpAddr::V6(ip) => {
                builder = builder.ipv6(ip, address.prefix);
            }
        }
    }

    let device = builder
        .enable(true)
        .build_sync()
        .context("create Linux TUN interface")?;

    let name = device.name().context("read TUN interface name")?;
    Ok(BoundTun {
        name,
        run: Box::pin(crate::endpoint::run_workers(
            offload::queues(device, usize::from(options.mtu), vnet_hdr)?,
            usize::from(options.mtu),
            context,
            true,
        )),
    })
}
