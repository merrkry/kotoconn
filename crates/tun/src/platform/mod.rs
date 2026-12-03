use anyhow::{Result, ensure};
use futures_util::future::BoxFuture;
use kotoconn_config::TunInboundConfig;
use kotoconn_protocol::ServerContext;
use std::{collections::HashSet, net::IpAddr};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(all(target_os = "linux", test))]
pub(crate) use linux::offload;

pub struct BoundTun {
    pub name: String,
    pub run: BoxFuture<'static, Result<()>>,
}

pub(crate) fn validate_config(options: &TunInboundConfig, context: &ServerContext) -> Result<()> {
    ensure!(
        (1280..=65535).contains(&options.mtu),
        "TUN MTU must be between 1280 and 65535"
    );
    ensure!(
        !context.udp_idle_timeout.is_zero(),
        "UDP idle timeout must be positive"
    );
    let mut addresses = HashSet::new();
    let mut ipv4 = false;
    for address in &options.addresses {
        ensure!(
            crate::packet::unicast(address.address.into()),
            "TUN address must be unicast"
        );
        ensure!(addresses.insert(address.address), "duplicate TUN address");
        match address.address {
            IpAddr::V4(_) => {
                ensure!(!ipv4, "TUN supports one IPv4 interface address");
                ensure!(address.prefix <= 32, "invalid TUN IPv4 address or prefix");
                ipv4 = true;
            }
            IpAddr::V6(_) => {
                ensure!(address.prefix <= 128, "invalid TUN IPv6 address or prefix");
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn bind(options: TunInboundConfig, context: ServerContext) -> Result<BoundTun> {
    validate_config(&options, &context)?;
    linux::bind(options, context)
}

#[cfg(not(target_os = "linux"))]
pub fn bind(options: TunInboundConfig, context: ServerContext) -> Result<BoundTun> {
    validate_config(&options, &context)?;
    anyhow::bail!("TUN inbounds are supported only on Linux")
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotoconn_config::TunAddress;
    use std::time::Duration;

    fn valid_config() -> TunInboundConfig {
        TunInboundConfig {
            name: "tun0".into(),
            mtu: 1500,
            addresses: vec![
                TunAddress {
                    address: "198.18.0.1".parse().unwrap(),
                    prefix: 24,
                },
                TunAddress {
                    address: "fd00::1".parse().unwrap(),
                    prefix: 64,
                },
            ],
        }
    }

    #[test]
    fn portable_config_validation_rejects_invalid_mtu_timeout_and_addresses() {
        let context = crate::parallel_tests::context();
        assert!(validate_config(&valid_config(), &context).is_ok());

        let mut bad_mtu = valid_config();
        bad_mtu.mtu = 1279;
        assert!(validate_config(&bad_mtu, &context).is_err());

        let mut zero_timeout = context.clone();
        zero_timeout.udp_idle_timeout = Duration::ZERO;
        assert!(validate_config(&valid_config(), &zero_timeout).is_err());

        let mut multicast = valid_config();
        multicast.addresses[0].address = "224.0.0.1".parse().unwrap();
        assert!(validate_config(&multicast, &context).is_err());

        let mut bad_v4_prefix = valid_config();
        bad_v4_prefix.addresses[0].prefix = 33;
        assert!(validate_config(&bad_v4_prefix, &context).is_err());

        let mut bad_v6_prefix = valid_config();
        bad_v6_prefix.addresses[1].prefix = 129;
        assert!(validate_config(&bad_v6_prefix, &context).is_err());

        let mut dup_v4 = valid_config();
        dup_v4.addresses.push(TunAddress {
            address: "198.18.0.2".parse().unwrap(),
            prefix: 24,
        });
        assert!(validate_config(&dup_v4, &context).is_err());

        let mut dup_v6 = valid_config();
        dup_v6.addresses.push(dup_v6.addresses[1].clone());
        assert!(validate_config(&dup_v6, &context).is_err());
    }
}
