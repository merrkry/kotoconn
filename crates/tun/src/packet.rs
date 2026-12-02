//! Validate and normalize IP before allocating transport state. Reassembly is
//! shared by TCP and UDP, including fragmented initial SYNs.
use ahash::AHashMap as HashMap;
use bytes::Bytes;
use smoltcp::{phy::ChecksumCapabilities, wire::*};
use std::{net::SocketAddr, ops::Deref, sync::Arc, time::Duration};
use tokio::time::Instant;

pub(crate) const REASSEMBLY_LIFETIME: Duration = Duration::from_secs(60);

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

#[derive(Clone, Copy)]
struct Fragment {
    id: u32,
    offset: usize,
    more: bool,
    prefix_len: usize,
}

struct Assembly {
    binding: Option<Arc<crate::fragments::Binding>>,
    lease: crate::reassembly::Lease,
    expires: Instant,
    ranges: smoltcp::storage::Assembler,
    data: Vec<u8>,
    protocol: IpProtocol,
    prefix_len: usize,
    total: Option<usize>,
    poisoned: bool,
}

const ASSEMBLY_METADATA: usize = std::mem::size_of::<(FragmentKey, Assembly)>();

impl Assembly {
    fn poison(&mut self, now: Instant) {
        self.ranges.clear();
        self.data = Vec::new();
        self.lease.resize(ASSEMBLY_METADATA, now);
        self.poisoned = true;
    }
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
            if key.ipv4_protocol.is_some() && !self.is_supported_transport() {
                return None;
            }
            return Some(RouteKey::Fragment(key));
        }
        self.first_route()
    }

    fn fragment_key(&self) -> Option<FragmentKey> {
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

    fn decode_with(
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

pub(crate) use crate::reassembly::Limits as ReassemblyLimits;

pub(crate) struct Decoder {
    fragments: HashMap<FragmentKey, Assembly>,
    limits: ReassemblyLimits,
    next_expiry: Option<Instant>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(ReassemblyLimits::default())
    }
}

impl Decoder {
    pub fn new(limits: ReassemblyLimits) -> Self {
        Self {
            fragments: HashMap::new(),
            limits,
            next_expiry: None,
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        if self.fragments.is_empty() {
            None
        } else {
            self.next_expiry
        }
    }

    /// Reclaim one incomplete datagram under shared pressure. Poisoned IPv6
    /// identities remain until expiry, so resource pressure cannot bypass RFC 5722.
    /// A bound datagram returns its route identity for retiring queued deliveries.
    pub fn discard_oldest(&mut self) -> Option<Arc<crate::fragments::Binding>> {
        let key = self
            .fragments
            .iter()
            .filter(|(_, assembly)| !assembly.poisoned)
            .min_by_key(|(_, assembly)| assembly.expires)
            .map(|(key, _)| *key)?;
        self.fragments.remove(&key)?.binding
    }

    pub fn expire(&mut self, now: Instant) {
        // Ordinary packet processing must not scan an unbounded fragment table.
        // A completed earliest assembly may cause one early wake, which is safe.
        if self.next_expiry.is_some_and(|at| at <= now) {
            self.fragments.retain(|_, a| a.expires > now);
            self.next_expiry = self.fragments.values().map(|a| a.expires).min();
        }
    }

    pub fn decode<'a>(&mut self, data: &'a [u8], now: Instant) -> Option<Packet<'a>> {
        parse(data)?.decode(self, now)
    }

    pub fn decode_fragment<'a>(
        &mut self,
        data: &'a [u8],
        now: Instant,
        binding: &Arc<crate::fragments::Binding>,
    ) -> Option<Packet<'a>> {
        if !binding.active(now) {
            return None;
        }
        if binding.is_conflicted() {
            if self.fragments.get(&binding.key).is_some_and(|assembly| {
                assembly
                    .binding
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, binding))
            }) {
                self.fragments.remove(&binding.key);
            }
            return None;
        }
        let parsed = parse(data)?;
        debug_assert_eq!(parsed.fragment_key(), Some(binding.key));
        if self.fragments.get(&binding.key).is_some_and(|assembly| {
            assembly
                .binding
                .as_ref()
                .is_none_or(|old| !Arc::ptr_eq(old, binding))
        }) {
            // A reused ID must not inherit an expired or completed assembly.
            self.fragments.remove(&binding.key);
        }
        parsed.decode_with(self, now, Some(binding))
    }

    pub fn retains(&self, binding: &Arc<crate::fragments::Binding>) -> bool {
        self.fragments.get(&binding.key).is_some_and(|assembly| {
            assembly
                .binding
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, binding))
        })
    }

    fn reassemble(
        &mut self,
        key: FragmentKey,
        protocol: IpProtocol,
        fragment: Fragment,
        data: &[u8],
        now: Instant,
        binding: Option<&Arc<crate::fragments::Binding>>,
    ) -> Option<Bytes> {
        let Fragment {
            offset,
            more,
            prefix_len,
            ..
        } = fragment;
        // SAFETY: Parsing validates the IP length and derives the byte offset
        // from the fragment header's 13-bit field for either address family.
        debug_assert!(prefix_len <= 65535);
        debug_assert!(offset <= 0xfff8 && offset.is_multiple_of(8));
        self.expire(now);

        if let std::collections::hash_map::Entry::Vacant(entry) = self.fragments.entry(key) {
            if !matches!(protocol, IpProtocol::Tcp | IpProtocol::Udp) {
                return None;
            }
            let lease = self.limits.reserve(ASSEMBLY_METADATA, now)?;
            let expires = binding
                .as_ref()
                .map_or(now + REASSEMBLY_LIFETIME, |binding| binding.expires);
            self.next_expiry = Some(self.next_expiry.map_or(expires, |at| at.min(expires)));
            entry.insert(Assembly {
                binding: binding.cloned(),
                lease,
                expires,
                ranges: smoltcp::storage::Assembler::new(),
                data: Vec::new(),
                protocol,
                prefix_len,
                total: None,
                poisoned: false,
            });
        }
        let assembly = self.fragments.get_mut(&key)?;
        if assembly.poisoned {
            return None;
        }

        let end = offset + data.len();
        let ipv4 = key.ipv4_protocol.is_some();
        if ipv4 {
            assembly.prefix_len = assembly.prefix_len.max(prefix_len);
        }
        let prefix_len = if ipv4 {
            assembly.prefix_len
        } else {
            prefix_len
        };
        if data.is_empty()
            || end > 65535 - prefix_len
            || prefix_len != assembly.prefix_len
            || (!ipv4 && offset == 0 && !complete_transport_header(protocol, data))
            || protocol != assembly.protocol
            || (more && !data.len().is_multiple_of(8))
            || assembly
                .total
                .is_some_and(|total| end > total || (!more && end != total))
            || (!more && assembly.data.len() > end)
            || (!ipv4
                && assembly
                    .ranges
                    .iter_data()
                    .any(|(start, stop)| start < end && stop > offset))
            || assembly.data.len() > 65535 - prefix_len
        {
            if ipv4 {
                self.fragments.remove(&key);
            } else {
                // RFC 5722: poison the whole IPv6 datagram until its original expiry.
                assembly.poison(now);
            }
            return None;
        }

        let length = assembly.data.len().max(end);
        // Reject growth before allocating or zeroing attacker-selected offsets.
        let required = assembly.data.capacity().max(length);
        if !assembly.lease.resize(ASSEMBLY_METADATA + required, now) {
            self.fragments.remove(&key);
            return None;
        }

        // Avoid Vec's geometric growth exceeding the reserved allowance or crowding
        // out concurrent interleaved datagrams. The allocator may still supply
        // extra capacity, which must also be charged.
        assembly.data.reserve_exact(length - assembly.data.len());
        if !assembly
            .lease
            .resize(ASSEMBLY_METADATA + assembly.data.capacity(), now)
        {
            self.fragments.remove(&key);
            return None;
        }

        if assembly.ranges.add(offset, data.len()).is_err() {
            if ipv4 {
                self.fragments.remove(&key);
            } else {
                assembly.poison(now);
            }
            return None;
        }
        if !more {
            assembly.total = Some(end);
        }

        // SAFETY: `reserve_exact` and the lease check above already budgeted
        // `capacity >= length` where `length = max(len, end)` and `end = offset + data.len()`,
        // so appending or resizing up to `length` cannot reallocate past the lease,
        // and `offset..end` lies within the initialized slice on the overwrite branch.
        debug_assert!(assembly.data.capacity() >= length);
        if offset == assembly.data.len() {
            assembly.data.extend_from_slice(data);
        } else if offset > assembly.data.len() {
            assembly.data.resize(offset, 0);
            assembly.data.extend_from_slice(data);
        } else {
            if length > assembly.data.len() {
                assembly.data.resize(length, 0);
            }
            debug_assert!(offset <= end && end <= assembly.data.len());
            debug_assert_eq!(end - offset, data.len());
            assembly.data[offset..end].copy_from_slice(data);
        }
        if assembly.total != Some(assembly.ranges.peek_front()) {
            return None;
        }
        let assembly = self.fragments.remove(&key)?;
        if binding.is_some_and(|binding| binding.is_conflicted()) {
            return None;
        }
        assembly.lease.complete(now);
        // Drop any spare capacity from allocator rounding so downstream queues
        // charging `payload.len()` account for actual retained storage.
        Some(Bytes::from(assembly.data.into_boxed_slice()))
    }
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
fn complete_transport_header(protocol: IpProtocol, data: &[u8]) -> bool {
    match protocol {
        IpProtocol::Tcp => TcpPacket::new_checked(data).is_ok(),
        IpProtocol::Udp | IpProtocol::Icmpv6 => data.len() >= 8,
        _ => false,
    }
}
