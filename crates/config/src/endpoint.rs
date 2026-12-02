use crate::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq, Hash, ts_rs::TS)]
#[ts(type = "Endpoint")]
pub enum Endpoint {
    Domain { name: String, port: u16 },
    Ip { address: IpAddr, port: u16 },
}

impl Endpoint {
    pub fn port(&self) -> u16 {
        match self {
            Self::Domain { port, .. } | Self::Ip { port, .. } => *port,
        }
    }
}
