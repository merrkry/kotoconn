use super::storage::Storage;
use crate::{storage::PacketArena, transmit::Transmit};
use bytes::Bytes;
use kotoconn_protocol::queue;
use smoltcp::{phy::ChecksumCapabilities, wire::*};
use std::result::Result;

pub(super) fn emit_scattered(
    arena: &mut PacketArena,
    output: &queue::Sender<Transmit>,
    ip: IpRepr,
    repr: TcpRepr<'_>,
    segment_size: Option<std::num::NonZeroU16>,
    storage: &Storage,
    range: std::ops::Range<usize>,
) -> Result<(), (queue::Error, usize)> {
    if range.is_empty() {
        return emit(arena, output, ip, repr, segment_size);
    }
    let count = storage.segment_count(range.clone());
    // Small non-GSO segments pack cheaply into PacketArena's shared block and
    // avoid writev/Vec<Bytes> per-packet overhead; large frames (e.g. jumbo MTU)
    // benefit from skipping the payload copy.
    let scattered = segment_size.is_some() || (ip.buffer_len() > 4096 && count <= 64);
    let cost = crate::storage::charge(ip.buffer_len())
        + if scattered {
            count * std::mem::size_of::<Bytes>()
        } else {
            0
        };
    let permit = output.try_reserve(cost).map_err(|e| (e, cost))?;
    let header_len = ip.header_len() + repr.header_len();
    let parts = scattered.then(|| storage.segments(range.clone(), count));
    let len = if scattered {
        header_len
    } else {
        ip.buffer_len()
    };
    let (_, packet) = arena.encode(len, |bytes| {
        ip.emit(
            &mut bytes[..ip.header_len()],
            &ChecksumCapabilities::default(),
        );
        let tcp = &mut bytes[ip.header_len()..];
        let mut checksums = ChecksumCapabilities::default();
        checksums.tcp = smoltcp::phy::Checksum::Rx;
        // SAFETY: The allocation includes the complete IP and TCP headers.
        repr.emit(
            &mut TcpPacket::new_unchecked(&mut *tcp),
            &ip.src_addr(),
            &ip.dst_addr(),
            &checksums,
        );
        if segment_size.is_some() {
            let seed = checksum::pseudo_header(
                &ip.src_addr(),
                &ip.dst_addr(),
                IpProtocol::Tcp,
                ip.payload_len() as u32,
            );
            TcpPacket::new_unchecked(tcp).set_checksum(seed);
        } else if let Some(parts) = &parts {
            crate::checksum::fill_tcp_parts(
                &mut TcpPacket::new_unchecked(tcp),
                parts,
                &ip.src_addr(),
                &ip.dst_addr(),
            );
        } else {
            storage.copy_range(range.clone(), &mut tcp[repr.header_len()..]);
            crate::checksum::fill_tcp(
                &mut TcpPacket::new_unchecked(tcp),
                &ip.src_addr(),
                &ip.dst_addr(),
            );
        }
    });
    permit.send(match (segment_size, parts) {
        (Some(size), Some(payload)) => Transmit::TcpGso {
            packet,
            payload,
            segment_size: size.get(),
        },
        (None, Some(payload)) => Transmit::PacketVectors { packet, payload },
        _ => Transmit::Packet(packet),
    });
    Ok(())
}

pub(super) fn emit(
    arena: &mut PacketArena,
    output: &queue::Sender<Transmit>,
    ip: IpRepr,
    repr: TcpRepr<'_>,
    segment_size: Option<std::num::NonZeroU16>,
) -> Result<(), (queue::Error, usize)> {
    let cost = crate::storage::charge(ip.buffer_len());
    let permit = output.try_reserve(cost).map_err(|error| (error, cost))?;
    let (_, packet) = arena.encode(ip.buffer_len(), |bytes| {
        let (header, payload) = bytes.split_at_mut(ip.header_len());
        ip.emit(header, &ChecksumCapabilities::default());
        let mut checksums = ChecksumCapabilities::default();
        checksums.tcp = smoltcp::phy::Checksum::Rx;
        // SAFETY: The arena allocated the complete IP/TCP packet length.
        let mut tcp = TcpPacket::new_unchecked(&mut *payload);
        repr.emit(&mut tcp, &ip.src_addr(), &ip.dst_addr(), &checksums);
        if segment_size.is_some() {
            // CHECKSUM_PARTIAL carries the folded pseudo-header sum, without
            // complement. Linux completes the TCP checksum and segmentation.
            let seed = checksum::pseudo_header(
                &ip.src_addr(),
                &ip.dst_addr(),
                IpProtocol::Tcp,
                repr.buffer_len() as u32,
            );
            tcp.set_checksum(seed);
        } else {
            crate::checksum::fill_tcp(&mut tcp, &ip.src_addr(), &ip.dst_addr());
        }
    });
    permit.send(match segment_size {
        Some(size) => Transmit::TcpGso {
            packet,
            payload: Vec::new(),
            segment_size: size.get(),
        },
        None => Transmit::Packet(packet),
    });
    Ok(())
}
