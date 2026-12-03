//! Normalize Linux virtio frames before the common IP validation path.
use crate::{
    PacketReceive, PacketSend, ReceiveBuffer, Received,
    packet::{self, IpMeta, TransportProtocol},
};
use bytes::Bytes;
use smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket};
use std::{
    io::{self, IoSlice},
    num::NonZeroU16,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tun_rs::{
    AsyncDevice, SyncDevice, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};

const MAX_IP_PACKET: usize = 65575;
const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

pub(crate) struct OffloadMetadata {
    pub checksum_verified: bool,
    pub udp_segment_size: Option<NonZeroU16>,
    pub ip: Option<IpMeta>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Capabilities {
    /// Whether the kernel TUN descriptor frames reads and writes with `VirtioNetHdr`.
    /// Tied to `DeviceBuilder::offload(vnet_hdr)` because `tun-rs` sets `IFF_VNET_HDR`
    /// during `TUNSETIFF` even if `TUNSETOFFLOAD` fails and `tcp_gso()` returns false.
    pub vnet_hdr: bool,
    /// Whether TCP GSO segmentation offload is active on the descriptor.
    pub tcp_gso: bool,
    /// Whether UDP GSO segmentation offload is active on the descriptor.
    pub udp_gso: bool,
}

impl Capabilities {
    fn from_device(device: &SyncDevice, vnet_hdr: bool) -> Self {
        Self {
            vnet_hdr,
            tcp_gso: vnet_hdr && device.tcp_gso(),
            udp_gso: vnet_hdr && device.udp_gso(),
        }
    }
}

pub(crate) struct Receiver {
    device: Arc<AsyncDevice>,
    mtu: usize,
    vnet_hdr: bool,
}

pub(crate) struct Sender {
    device: Arc<AsyncDevice>,
    caps: Capabilities,
}

pub(crate) fn tcp_offload_header(
    packet: &[u8],
    segment_size: Option<NonZeroU16>,
) -> io::Result<[u8; VIRTIO_NET_HDR_LEN]> {
    let (ip_len, tcp_gso_type) = match packet.first().map(|b| b >> 4) {
        Some(4) => (usize::from(packet[0] & 15) * 4, VIRTIO_NET_HDR_GSO_TCPV4),
        Some(6) => (40, VIRTIO_NET_HDR_GSO_TCPV6),
        _ => return Err(invalid("invalid TCP offload IP version")),
    };
    let payload = packet
        .get(ip_len..)
        .ok_or_else(|| invalid("short TCP offload IP header"))?;
    let tcp =
        TcpPacket::new_checked(payload).map_err(|_| invalid("invalid TCP offload TCP header"))?;
    let (gso_type, gso_size) = match segment_size {
        Some(size) => (tcp_gso_type, size.get()),
        None => (0, 0),
    };
    let mut bytes = [0; VIRTIO_NET_HDR_LEN];
    VirtioNetHdr {
        flags: 1, // VIRTIO_NET_HDR_F_NEEDS_CSUM
        gso_type,
        hdr_len: (ip_len + usize::from(tcp.header_len())) as u16,
        gso_size,
        csum_start: ip_len as u16,
        csum_offset: 16,
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}

fn split(device: AsyncDevice, mtu: usize, caps: Capabilities) -> (Receiver, Sender) {
    let device = Arc::new(device);
    (
        Receiver {
            device: device.clone(),
            mtu,
            vnet_hdr: caps.vnet_hdr,
        },
        Sender { device, caps },
    )
}

pub(crate) fn queues(
    device: SyncDevice,
    mtu: usize,
    vnet_hdr: bool,
) -> io::Result<Vec<impl FnOnce() -> io::Result<(Receiver, Sender)> + Send>> {
    let count = match std::thread::available_parallelism() {
        Ok(count) => count.get(),
        Err(error) => {
            tracing::warn!(%error, "failed to determine available CPUs; using one TUN queue");
            1
        }
    };
    let mut queues = Vec::with_capacity(count);
    // Keep the original descriptor at index zero, matching Linux queue indices.
    for _ in 1..count {
        queues.push(device.try_clone()?);
    }
    queues.insert(0, device);
    Ok(queues
        .into_iter()
        .map(move |device| {
            move || {
                let caps = Capabilities::from_device(&device, vnet_hdr);
                Ok(split(AsyncDevice::new(device)?, mtu, caps))
            }
        })
        .collect())
}

impl PacketReceive for Receiver {
    fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReceiveBuffer,
    ) -> Poll<io::Result<Received>> {
        let vnet_hdr = self.vnet_hdr;
        let length = if vnet_hdr {
            MAX_IP_PACKET + VIRTIO_NET_HDR_LEN
        } else {
            self.mtu
        };
        loop {
            let lease = buffer
                .lease
                .get_or_insert_with(|| buffer.pool.acquire(length));
            let len = ready!(self.device.poll_recv(cx, lease.as_mut()))?;
            let metadata = if vnet_hdr {
                match normalize(&mut lease.as_mut()[..len]) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        // Locally generated non-unicast (mDNS/SSDP/DHCP) or non-TCP/UDP
                        // (e.g. ICMPv6) packets can carry offload checksum flags; drop
                        // unsupported/malformed frames instead of stopping the TUN inbound.
                        tracing::debug!(%error, "dropped unsupported offloaded TUN frame");
                        continue;
                    }
                }
            } else {
                OffloadMetadata {
                    checksum_verified: false,
                    udp_segment_size: None,
                    ip: None,
                }
            };
            let (bytes, allocation_size) = buffer.publish(len);
            return Poll::Ready(Ok(Received {
                allocation_size,
                bytes: if vnet_hdr {
                    bytes.slice(VIRTIO_NET_HDR_LEN..)
                } else {
                    bytes
                },
                checksum_verified: metadata.checksum_verified,
                udp_segment_size: metadata.udp_segment_size,
                ip: metadata.ip,
            }));
        }
    }
}

impl PacketSend for Sender {
    fn tcp_checksum(&self) -> bool {
        self.caps.vnet_hdr
    }

    fn tcp_gso(&self) -> bool {
        self.caps.tcp_gso
    }

    fn udp_gso(&self) -> bool {
        self.caps.udp_gso
    }

    async fn send_udp_segments(
        &mut self,
        header: &[u8],
        payload: &[Bytes],
        size: u16,
    ) -> io::Result<()> {
        debug_assert!(self.caps.udp_gso && self.caps.vnet_hdr);
        let ip_len = match header.first().map(|b| b >> 4) {
            Some(4) => 20,
            Some(6) => 40,
            _ => return Err(invalid("invalid UDP IP version")),
        };
        let mut virtio = [0; VIRTIO_NET_HDR_LEN];
        VirtioNetHdr {
            flags: 1,
            gso_type: if payload.len() > 1 {
                VIRTIO_NET_HDR_GSO_UDP_L4
            } else {
                0
            },
            hdr_len: ip_len + 8,
            gso_size: if payload.len() > 1 { size } else { 0 },
            csum_start: ip_len,
            csum_offset: 6,
        }
        .encode(&mut virtio)?;
        send_vectors(&self.device, Some(&virtio), header, payload).await
    }

    async fn send_tcp_segments(
        &mut self,
        header: &[u8],
        payload: &[Bytes],
        segment_size: Option<NonZeroU16>,
    ) -> io::Result<()> {
        debug_assert!(self.caps.vnet_hdr && (segment_size.is_none() || self.caps.tcp_gso));
        let virtio = tcp_offload_header(header, segment_size)?;
        send_vectors(&self.device, Some(&virtio), header, payload).await
    }

    async fn send_packet_vectors<T: AsRef<[u8]> + Sync>(
        &mut self,
        header: &[u8],
        payload: &[T],
    ) -> io::Result<()> {
        if self.caps.vnet_hdr {
            let virtio = [0; VIRTIO_NET_HDR_LEN];
            send_vectors(&self.device, Some(&virtio), header, payload).await
        } else {
            send_vectors(&self.device, None, header, payload).await
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if !self.caps.vnet_hdr {
            return self.device.poll_send(cx, bytes);
        }
        let header = [0; VIRTIO_NET_HDR_LEN];
        loop {
            ready!(self.device.poll_writable(cx))?;
            match self
                .device
                .try_send_vectored(&[IoSlice::new(&header), IoSlice::new(bytes)])
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                result => {
                    return Poll::Ready(result.and_then(|len| {
                        len.checked_sub(VIRTIO_NET_HDR_LEN)
                            .ok_or_else(|| invalid("short virtio write"))
                    }));
                }
            }
        }
    }
}

async fn send_vectors<T: AsRef<[u8]>>(
    device: &AsyncDevice,
    virtio: Option<&[u8]>,
    header: &[u8],
    payload: &[T],
) -> io::Result<()> {
    let mut stack = [IoSlice::new(&[]); 66];
    let mut heap = Vec::new();
    let vectors: &[IoSlice<'_>] = if payload.len() <= 64 {
        let mut count = 0;
        if let Some(virtio) = virtio {
            stack[count] = IoSlice::new(virtio);
            count += 1;
        }
        stack[count] = IoSlice::new(header);
        count += 1;
        for part in payload {
            let slice = part.as_ref();
            if !slice.is_empty() {
                stack[count] = IoSlice::new(slice);
                count += 1;
            }
        }
        &stack[..count]
    } else {
        heap.reserve(payload.len() + 2);
        if let Some(virtio) = virtio {
            heap.push(IoSlice::new(virtio));
        }
        heap.push(IoSlice::new(header));
        for part in payload {
            let slice = part.as_ref();
            if !slice.is_empty() {
                heap.push(IoSlice::new(slice));
            }
        }
        &heap
    };
    loop {
        std::future::poll_fn(|cx| device.poll_writable(cx)).await?;
        match device.try_send_vectored(vectors) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => {
                if result? != vectors.iter().map(|v| v.len()).sum::<usize>() {
                    return Err(invalid("partial TUN offload write"));
                }
                return Ok(());
            }
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Normalize lengths in place. Linux has already validated or scheduled the
/// transport checksum; retain that fact instead of computing and verifying it.
/// Structural validation still runs here and in the common decoder.
pub(crate) fn normalize(frame: &mut [u8]) -> io::Result<OffloadMetadata> {
    let header = VirtioNetHdr::decode(frame)?;
    let packet = &mut frame[VIRTIO_NET_HDR_LEN..];
    let gso = header.gso_type != 0;
    let verified = header.flags & 3 != 0;
    if !gso && !verified {
        return Ok(OffloadMetadata {
            checksum_verified: false,
            udp_segment_size: None,
            ip: None,
        });
    }
    let gso_size = if gso {
        if !verified {
            return Err(invalid("invalid GSO checksum or segment size"));
        }
        Some(
            NonZeroU16::new(header.gso_size)
                .ok_or_else(|| invalid("invalid GSO checksum or segment size"))?,
        )
    } else {
        None
    };
    let is_v6 = match packet.first().map(|b| b >> 4) {
        Some(4) => false,
        Some(6) => true,
        _ => return Err(invalid("invalid offload IP version")),
    };
    if gso {
        if is_v6 {
            let length = packet
                .len()
                .checked_sub(40)
                .filter(|n| *n <= 65535)
                .ok_or_else(|| invalid("invalid GSO IPv6 size"))?;
            // SAFETY: The length check establishes the fixed IPv6 header.
            Ipv6Packet::new_unchecked(&mut *packet).set_payload_len(length as u16);
        } else {
            let length =
                u16::try_from(packet.len()).map_err(|_| invalid("invalid GSO IPv4 size"))?;
            if packet.len() < 20 {
                return Err(invalid("short GSO IPv4 header"));
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || header_len > packet.len() {
                return Err(invalid("short GSO IPv4 header"));
            }
            // SAFETY: The length and IHL checks above establish a complete IPv4 header;
            // write `total_len` before `new_checked` so zeroed GSO wire lengths pass.
            let mut ip = Ipv4Packet::new_unchecked(&mut *packet);
            ip.set_total_len(length);
            ip.fill_checksum();
            Ipv4Packet::new_checked(&*packet).map_err(|_| invalid("short GSO IPv4 header"))?;
        }
    }
    let (protocol, meta) = {
        let parsed = packet::parse(packet)
            .filter(|parsed| !parsed.is_fragment())
            .ok_or_else(|| invalid("invalid offload IP header or fragmented frame"))?;
        let protocol = parsed
            .transport()
            .ok_or_else(|| invalid("unsupported offload transport"))?;
        (protocol, parsed.meta(packet))
    };
    let start = meta.payload_offset();
    if (gso || header.flags & 1 != 0)
        && (usize::from(header.csum_start) != start
            || header.csum_offset != protocol.checksum_offset())
    {
        return Err(invalid(
            "offload checksum metadata does not match transport",
        ));
    }
    if protocol == TransportProtocol::Tcp {
        TcpPacket::new_checked(&packet[start..])
            .map_err(|_| invalid("short offload TCP header"))?;
        if gso
            && (header.gso_type & !VIRTIO_NET_HDR_GSO_ECN)
                != if is_v6 {
                    VIRTIO_NET_HDR_GSO_TCPV6
                } else {
                    VIRTIO_NET_HDR_GSO_TCPV4
                }
        {
            return Err(invalid("GSO type does not match TCP"));
        }
        return Ok(OffloadMetadata {
            checksum_verified: true,
            udp_segment_size: None,
            ip: Some(meta),
        });
    }
    let length =
        u16::try_from(packet.len() - start).map_err(|_| invalid("invalid offload UDP size"))?;
    if gso {
        if header.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4 {
            return Err(invalid("GSO type does not match UDP"));
        }
        if packet.len() - start < 8 {
            return Err(invalid("short offload UDP header"));
        }
        // SAFETY: The check above establishes the fixed 8-byte UDP header; write
        // `len` before `new_checked` so zeroed GSO UDP wire lengths pass.
        UdpPacket::new_unchecked(&mut packet[start..]).set_len(length);
    }
    UdpPacket::new_checked(&packet[start..]).map_err(|_| invalid("short offload UDP header"))?;
    Ok(OffloadMetadata {
        checksum_verified: true,
        udp_segment_size: gso_size,
        ip: Some(meta),
    })
}
