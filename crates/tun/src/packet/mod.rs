//! Validate and normalize IP before allocating transport state. Reassembly is
//! shared by TCP and UDP, including fragmented initial SYNs.
mod decoder;

pub(crate) use crate::reassembly::Limits as ReassemblyLimits;
pub(crate) use decoder::{Decoder, REASSEMBLY_LIFETIME};

use bytes::Bytes;
use smoltcp::{phy::ChecksumCapabilities, wire::*};
use std::{net::SocketAddr, ops::Deref, sync::Arc};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum FlowId {
    Tcp(FlowKey, u64),
    Udp(FlowKey, u64),
}

#[derive(Debug)]
pub(crate) enum Payload<'a> {
    Borrowed(&'a [u8]),
    Owned(Bytes),
}

impl PartialEq for Payload<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for Payload<'_> {}

impl From<Vec<u8>> for Payload<'_> {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Owned(Bytes::from(bytes))
    }
}

impl Deref for Payload<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

impl AsRef<[u8]> for Payload<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

pub(crate) struct Packet<'a> {
    pub ip: IpRepr,
    pub payload: Payload<'a>,
}

impl Packet<'_> {
    pub fn into_owned(self) -> Packet<'static> {
        let payload = match self.payload {
            Payload::Borrowed(bytes) => Payload::Owned(Bytes::copy_from_slice(bytes)),
            Payload::Owned(bytes) => Payload::Owned(bytes),
        };
        Packet {
            ip: self.ip,
            payload,
        }
    }

    pub fn owned_bytes(&self) -> Option<&Bytes> {
        match &self.payload {
            Payload::Owned(bytes) => Some(bytes),
            Payload::Borrowed(_) => None,
        }
    }

    pub fn storage_size(&self) -> usize {
        self.ip.header_len() + self.payload.len()
    }

    #[cfg(test)]
    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(self.ip.buffer_len());
        // Initialize only the header; the payload is copied in full below.
        data.resize(self.ip.header_len(), 0);
        // SAFETY: IpRepr emits only the header, whose storage is initialized.
        self.ip.emit(&mut data, &ChecksumCapabilities::default());
        data.extend_from_slice(&self.payload);
        data
    }

    #[cfg(test)]
    pub fn tcp(&self) -> Option<(FlowKey, TcpRepr<'_>)> {
        self.tcp_with_checksum(false)
    }

    pub fn tcp_with_checksum(&self, verified: bool) -> Option<(FlowKey, TcpRepr<'_>)> {
        let packet = TcpPacket::new_checked(&self.payload[..]).ok()?;
        if !verified
            && !crate::checksum::verify_tcp(&packet, &self.ip.src_addr(), &self.ip.dst_addr())
        {
            return None;
        }
        let repr = TcpRepr::parse(
            &packet,
            &self.ip.src_addr(),
            &self.ip.dst_addr(),
            &no_transport_checksum(),
        )
        .ok()?;
        Some((self.flow(repr.src_port, repr.dst_port)?, repr))
    }

    #[cfg(test)]
    pub fn udp(&self) -> Option<(FlowKey, &[u8])> {
        self.udp_with_checksum(false)
    }

    pub fn udp_with_checksum(&self, verified: bool) -> Option<(FlowKey, &[u8])> {
        let packet = UdpPacket::new_checked(&self.payload[..]).ok()?;
        if !verified
            && !crate::checksum::verify_udp(&packet, &self.ip.src_addr(), &self.ip.dst_addr())
        {
            return None;
        }
        UdpRepr::parse(
            &packet,
            &self.ip.src_addr(),
            &self.ip.dst_addr(),
            &no_transport_checksum(),
        )
        .ok()?;
        // The IP payload may contain padding, but the UDP length defines the datagram.
        Some((
            self.flow(packet.src_port(), packet.dst_port())?,
            packet.payload(),
        ))
    }

    fn flow(&self, source: u16, destination: u16) -> Option<FlowKey> {
        (destination != 0).then(|| FlowKey {
            source: SocketAddr::new(self.ip.src_addr().into(), source),
            destination: SocketAddr::new(self.ip.dst_addr().into(), destination),
        })
    }
}

fn no_transport_checksum() -> ChecksumCapabilities {
    let mut caps = ChecksumCapabilities::default();
    caps.tcp = smoltcp::phy::Checksum::None;
    caps.udp = smoltcp::phy::Checksum::None;
    caps
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FragmentKey {
    // IPv6 identifies a datagram without its next header, so conflicting fragments
    // must poison one assembly instead of starting separate ones.
    ipv4_protocol: Option<IpProtocol>,
    source: IpAddress,
    destination: IpAddress,
    id: u32,
}

impl FragmentKey {
    pub fn is_ipv4(&self) -> bool {
        self.ipv4_protocol.is_some()
    }

    pub fn is_ipv6(&self) -> bool {
        self.ipv4_protocol.is_none()
    }
}

#[derive(Clone, Copy)]
pub(super) struct Fragment {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
    pub prefix_len: usize,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum RouteKey {
    Flow(u8, FlowKey),
    Fragment(FragmentKey),
}

pub(crate) struct Parsed<'a> {
    ip: IpRepr,
    payload: &'a [u8],
    fragment: Option<Fragment>,
}

impl<'a> Parsed<'a> {
    pub fn is_supported_transport(&self) -> bool {
        matches!(self.ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp)
    }

    pub fn route(&self) -> Option<RouteKey> {
        if let Some(key) = self.fragment_key() {
            // IPv4 fragment keys include protocol, so non-TCP/UDP fragments can
            // never collide with a TCP/UDP assembly. IPv6 keys omit protocol, so
            // ICMPv6 fragments still route for conflict checks against live entries.
            if key.is_ipv4() && !self.is_supported_transport() {
                return None;
            }
            return Some(RouteKey::Fragment(key));
        }
        self.first_route()
    }

    pub(super) fn fragment_key(&self) -> Option<FragmentKey> {
        self.fragment.map(|fragment| FragmentKey {
            ipv4_protocol: matches!(self.ip, IpRepr::Ipv4(_)).then_some(self.ip.next_header()),
            source: self.ip.src_addr(),
            destination: self.ip.dst_addr(),
            id: fragment.id,
        })
    }

    /// Ports select a worker only; transport validation still follows reassembly.
    pub fn first_route(&self) -> Option<RouteKey> {
        if self.fragment.is_some_and(|fragment| fragment.offset != 0) {
            return None;
        }
        if !matches!(self.ip.next_header(), IpProtocol::Tcp | IpProtocol::Udp) {
            return None;
        }
        let ports = self.payload.get(..4)?;
        // SAFETY: get above established all four bytes of the transport ports.
        debug_assert!(ports.len() == 4);
        let source = u16::from_be_bytes([ports[0], ports[1]]);
        let destination = u16::from_be_bytes([ports[2], ports[3]]);
        (destination != 0).then(|| {
            RouteKey::Flow(
                u8::from(self.ip.next_header()),
                FlowKey {
                    source: SocketAddr::new(self.ip.src_addr().into(), source),
                    destination: SocketAddr::new(self.ip.dst_addr().into(), destination),
                },
            )
        })
    }

    pub fn decode(self, decoder: &mut Decoder, now: Instant) -> Option<Packet<'a>> {
        self.decode_with(decoder, now, None)
    }

    pub(super) fn decode_with(
        self,
        decoder: &mut Decoder,
        now: Instant,
        binding: Option<&Arc<crate::fragments::Binding>>,
    ) -> Option<Packet<'a>> {
        let fragment_key = self.fragment_key();
        let mut ip = self.ip;
        let payload = if let Some(fragment) = self.fragment {
            let key = fragment_key?;
            Payload::Owned(decoder.reassemble(
                key,
                ip.next_header(),
                fragment,
                self.payload,
                now,
                binding,
            )?)
        } else {
            Payload::Borrowed(self.payload)
        };
        ip.set_payload_len(payload.len());
        Some(Packet { ip, payload })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn offload_transport(data: &[u8]) -> Option<(IpProtocol, usize)> {
    let parsed = parse(data)?;
    if parsed.fragment.is_some() {
        return None;
    }
    Some((
        parsed.ip.next_header(),
        parsed.payload.as_ptr() as usize - data.as_ptr() as usize,
    ))
}

pub(crate) fn parse(data: &[u8]) -> Option<Parsed<'_>> {
    // SAFETY: IpVersion::of_packet reads the first byte without checking length.
    data.first()?;
    let (ip, payload, fragment) = match IpVersion::of_packet(data).ok()? {
        IpVersion::Ipv4 => {
            let packet = Ipv4Packet::new_checked(data).ok()?;
            // Repr::parse rejects fragments unless smoltcp's per-interface
            // fragment storage is enabled. Reassembly belongs to this decoder,
            // so validate the wire header without allocating that storage in
            // every TCP interface.
            if packet.version() != 4 || !packet.verify_checksum() {
                return None;
            }
            let repr = Ipv4Repr {
                src_addr: packet.src_addr(),
                dst_addr: packet.dst_addr(),
                next_header: packet.next_header(),
                payload_len: packet.payload().len(),
                hop_limit: packet.hop_limit(),
            };
            // SAFETY: Successful checked parsing establishes the fixed
            // header and the complete options slice within this buffer.
            debug_assert!((20..=data.len()).contains(&usize::from(packet.header_len())));
            // Source routing is deliberately outside this unicast proxy's policy.
            if !ipv4_options(&data[20..packet.header_len() as usize]) {
                return None;
            }
            let fragment = (packet.more_frags() || packet.frag_offset() != 0).then_some((
                u32::from(packet.ident()),
                usize::from(packet.frag_offset()),
                packet.more_frags(),
            ));
            if let Some((_, offset, more)) = fragment
                && (packet.payload().is_empty()
                    || offset + packet.payload().len() > 65515
                    || (more && !packet.payload().len().is_multiple_of(8)))
            {
                return None;
            }
            (
                IpRepr::Ipv4(repr),
                packet.payload(),
                fragment.map(|(id, offset, more)| Fragment {
                    id,
                    offset,
                    more,
                    prefix_len: usize::from(packet.header_len()),
                }),
            )
        }
        IpVersion::Ipv6 => {
            let packet = Ipv6Packet::new_checked(data).ok()?;
            let mut repr = Ipv6Repr::parse(&packet).ok()?;
            let (protocol, payload, fragment) =
                ipv6_extensions(repr.next_header, packet.payload())?;
            repr.next_header = protocol;
            repr.payload_len = payload.len();
            (IpRepr::Ipv6(repr), payload, fragment)
        }
    };

    if !unicast(ip.src_addr()) || !unicast(ip.dst_addr()) || ip.hop_limit() == 0 {
        return None;
    }
    Some(Parsed {
        ip,
        payload,
        fragment,
    })
}

pub(crate) fn unicast(address: IpAddress) -> bool {
    match address {
        IpAddress::Ipv4(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.octets()[0] != 0
                && ip.octets()[0] < 240
        }
        IpAddress::Ipv6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn ipv4_options(mut options: &[u8]) -> bool {
    while let Some(&kind) = options.first() {
        match kind {
            0 => return true,
            1 => options = &options[1..],
            // Loose and strict source route options.
            131 | 137 => return false,
            _ => {
                let Some(&len) = options.get(1) else {
                    return false;
                };
                if len < 2 || usize::from(len) > options.len() {
                    return false;
                }
                options = &options[usize::from(len)..];
            }
        }
    }
    true
}

fn ipv6_extensions(
    mut protocol: IpProtocol,
    mut payload: &[u8],
) -> Option<(IpProtocol, &[u8], Option<Fragment>)> {
    let initial_len = payload.len();

    // A finite chain bounds CPU even for tiny extension headers. Unsupported
    // routing/security extensions are filtered before transport admission.
    for index in 0..8 {
        match protocol {
            IpProtocol::HopByHop | IpProtocol::Ipv6Opts => {
                if protocol == IpProtocol::HopByHop && index != 0 {
                    return None;
                }
                let header = Ipv6ExtHeader::new_checked(payload).ok()?;
                let repr = Ipv6ExtHeaderRepr::parse(&header).ok()?;
                for option in Ipv6OptionsIterator::new(repr.data) {
                    if let Ipv6OptionRepr::Unknown { type_, .. } = option.ok()?
                        && Ipv6OptionFailureType::from(type_) != Ipv6OptionFailureType::Skip
                    {
                        return None;
                    }
                }
                protocol = repr.next_header;
                // SAFETY: The checked extension header and parsed option data
                // both borrow this payload and include the complete header.
                debug_assert!(repr.header_len() + repr.data.len() <= payload.len());
                payload = &payload[repr.header_len() + repr.data.len()..];
            }
            IpProtocol::Ipv6Frag => {
                let header = payload.get(..8)?;
                // SAFETY: get above established all eight fragment-header
                // bytes, including the fields after the first two bytes.
                debug_assert!(payload.len() >= 8);
                let fragment = Ipv6FragmentHeader::new_checked(&header[2..]).ok()?;
                let fragment = Ipv6FragmentRepr::parse(&fragment).ok()?;
                protocol = IpProtocol::from(header[0]);
                // Require an upper-layer header directly after the fragment header.
                if !matches!(
                    protocol,
                    IpProtocol::Tcp | IpProtocol::Udp | IpProtocol::Icmpv6
                ) {
                    return None;
                }
                let offset = usize::from(fragment.frag_offset) * 8;
                let more = fragment.more_frags;
                let id = fragment.ident;
                // RFC 6946 atomic fragments never interact with queued fragments.
                return Some((
                    protocol,
                    &payload[8..],
                    (offset != 0 || more).then_some(Fragment {
                        id,
                        offset,
                        more,
                        prefix_len: initial_len - payload.len(),
                    }),
                ));
            }
            IpProtocol::Tcp | IpProtocol::Udp | IpProtocol::Icmpv6 => {
                return Some((protocol, payload, None));
            }
            _ => return None,
        }
    }
    None
}

// RFC 7112: the first IPv6 fragment must contain the complete transport header.
// TCP options belong to that header; UDP/ICMP need their fixed eight bytes.
pub(super) fn complete_transport_header(protocol: IpProtocol, data: &[u8]) -> bool {
    match protocol {
        IpProtocol::Tcp => TcpPacket::new_checked(data).is_ok(),
        IpProtocol::Udp | IpProtocol::Icmpv6 => data.len() >= 8,
        _ => false,
    }
}
