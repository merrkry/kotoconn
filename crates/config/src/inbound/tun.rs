use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct TunAddress {
    #[ts(type = "IpAddr")]
    pub address: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct TunInboundConfig {
    pub name: String,
    pub mtu: u16,
    #[ts(type = "readonly TunAddress[]")]
    pub addresses: Vec<TunAddress>,
}
