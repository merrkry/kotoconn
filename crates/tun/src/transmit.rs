use crate::storage;
use bytes::Bytes;
use std::{net::SocketAddr, num::NonZeroU16};

/// TCP already produced an IP packet. UDP is packetized by the endpoint so
/// all associations share the same fragment identification state.
#[derive(Debug)]
pub(crate) enum Transmit {
    Packet(Bytes),
    PacketVectors {
        packet: Bytes,
        payload: Vec<Bytes>,
    },
    TcpOffload {
        packet: Bytes,
        payload: Vec<Bytes>,
        segment_size: Option<NonZeroU16>,
    },
    Datagrams {
        source: SocketAddr,
        destination: SocketAddr,
        payload: Vec<Bytes>,
    },
}

impl Transmit {
    pub(crate) fn size(&self) -> usize {
        match self {
            Self::Packet(packet) => storage::charge(packet.len()),
            Self::PacketVectors { packet, payload }
            | Self::TcpOffload {
                packet, payload, ..
            } => {
                storage::charge(packet.len() + payload.iter().map(Bytes::len).sum::<usize>())
                    + payload.len() * std::mem::size_of::<Bytes>()
            }
            Self::Datagrams { payload, .. } => payload.iter().map(|p| p.len() + 48).sum(),
        }
    }
}
