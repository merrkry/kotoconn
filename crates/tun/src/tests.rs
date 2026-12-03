use super::*;
use packet::{Decoder, FlowKey, Packet};
use smoltcp::{phy::ChecksumCapabilities, wire::*};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

pub(super) fn flow(ipv6: bool) -> FlowKey {
    FlowKey {
        source: if ipv6 {
            "[fd00::2]:12345"
        } else {
            "192.0.2.2:12345"
        }
        .parse()
        .unwrap(),
        destination: if ipv6 {
            "[2001:db8::1]:443"
        } else {
            "198.51.100.1:443"
        }
        .parse()
        .unwrap(),
    }
}

pub(super) fn segment(
    flow: FlowKey,
    seq: i32,
    ack: Option<i32>,
    control: TcpControl,
    payload: &[u8],
) -> tcp::QueuedPacket {
    let repr = TcpRepr {
        src_port: flow.source.port(),
        dst_port: flow.destination.port(),
        control,
        seq_number: TcpSeqNumber(seq),
        ack_number: ack.map(TcpSeqNumber),
        window_len: 65535,
        window_scale: None,
        max_seg_size: Some(1220),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        IpProtocol::Tcp,
        repr.buffer_len(),
        64,
    );
    let mut payload = vec![0; repr.buffer_len()];
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut payload),
        &ip.src_addr(),
        &ip.dst_addr(),
        &ChecksumCapabilities::default(),
    );
    tcp::QueuedPacket {
        bytes: Packet {
            ip,
            payload: payload.into(),
        }
        .encode(),
    }
}

pub(super) fn decoded(bytes: &[u8]) -> Packet<'static> {
    Decoder::default()
        .decode(bytes, Instant::now())
        .unwrap()
        .into_owned()
}

#[cfg(target_os = "linux")]
#[test]
fn gso_tcp_preserves_aggregate_bytes_sequence_and_flags_in_both_families() {
    for ipv6 in [false, true] {
        let payload: Vec<_> = (0..60000).map(|i| (i % 251) as u8).collect();
        let packet = segment(flow(ipv6), 100, Some(200), TcpControl::Psh, &payload).bytes;
        let header = tun_rs::VirtioNetHdr {
            flags: 1,
            gso_type: if ipv6 {
                tun_rs::VIRTIO_NET_HDR_GSO_TCPV6
            } else {
                tun_rs::VIRTIO_NET_HDR_GSO_TCPV4
            },
            hdr_len: 0, // Linux forwarding may report an unusable hdr_len.
            gso_size: 1220,
            csum_start: if ipv6 { 40 } else { 20 },
            csum_offset: 16,
        };
        let mut frame = vec![0; tun_rs::VIRTIO_NET_HDR_LEN];
        header.encode(&mut frame).unwrap();
        frame.extend_from_slice(&packet);
        let meta = platform::offload::normalize(&mut frame).unwrap();
        let packet = decoded(&frame[tun_rs::VIRTIO_NET_HDR_LEN..]);
        let (actual_flow, tcp) = packet.tcp_with_checksum(meta.checksum_verified).unwrap();
        assert_eq!(actual_flow, flow(ipv6));
        assert_eq!(tcp.seq_number, TcpSeqNumber(100));
        assert_eq!(tcp.ack_number, Some(TcpSeqNumber(200)));
        assert_eq!(tcp.control, TcpControl::Psh);
        assert_eq!(tcp.payload, payload);
        assert!(meta.udp_segment_size.is_none());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn gso_udp_preserves_payload_and_segment_size_in_both_families() {
    for (ipv6, segment_size) in [(false, 1000), (true, 1000), (false, 8), (true, 8)] {
        let flow = flow(ipv6);
        let payload: Vec<_> = (0..2501).map(|i| (i % 251) as u8).collect();
        let packet = udp::Encoder::new(65535)
            .encode(flow.source, flow.destination, &payload)
            .unwrap()
            .remove(0)
            .to_vec();
        let header = tun_rs::VirtioNetHdr {
            flags: 1,
            gso_type: tun_rs::VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 0,
            gso_size: segment_size as u16,
            csum_start: if ipv6 { 40 } else { 20 },
            csum_offset: 6,
        };
        let mut frame = vec![0; tun_rs::VIRTIO_NET_HDR_LEN];
        header.encode(&mut frame).unwrap();
        frame.extend_from_slice(&packet);
        let meta = platform::offload::normalize(&mut frame).unwrap();
        let packet = decoded(&frame[tun_rs::VIRTIO_NET_HDR_LEN..]);
        let (actual_flow, actual) = packet.udp_with_checksum(meta.checksum_verified).unwrap();
        assert_eq!(actual_flow, flow);
        assert_eq!(
            meta.udp_segment_size,
            std::num::NonZeroU16::new(segment_size as u16)
        );
        assert_eq!(actual, payload);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn udp_offload_encodes_a_computed_zero_checksum_as_all_ones() {
    for ipv6 in [false, true] {
        let flow = flow(ipv6);
        let start = if ipv6 { 40 } else { 20 };
        let encoder = udp::Encoder::new(65535);
        let seed = encoder
            .encode(flow.source, flow.destination, &[0; 2])
            .unwrap()
            .remove(0)
            .to_vec();
        // Adding this word to the payload makes the computed checksum zero.
        let payload = UdpPacket::new_checked(&seed[start..])
            .unwrap()
            .checksum()
            .to_be_bytes();
        for gso in [false, true] {
            let data = if gso {
                payload.repeat(2)
            } else {
                payload.to_vec()
            };
            let mut packet = encoder
                .encode(flow.source, flow.destination, &data)
                .unwrap()
                .remove(0)
                .to_vec();
            if !gso {
                let mut udp = UdpPacket::new_checked(&mut packet[start..]).unwrap();
                assert_eq!(udp.checksum(), 0xffff);
                udp.set_checksum(smoltcp::wire::checksum::pseudo_header(
                    &flow.source.ip().into(),
                    &flow.destination.ip().into(),
                    IpProtocol::Udp,
                    10,
                ));
            }
            let header = tun_rs::VirtioNetHdr {
                flags: 1,
                gso_type: if gso {
                    tun_rs::VIRTIO_NET_HDR_GSO_UDP_L4
                } else {
                    0
                },
                hdr_len: 0,
                gso_size: if gso { 2 } else { 0 },
                csum_start: start as u16,
                csum_offset: 6,
            };
            let mut frame = vec![0; tun_rs::VIRTIO_NET_HDR_LEN];
            header.encode(&mut frame).unwrap();
            frame.extend_from_slice(&packet);
            let meta = platform::offload::normalize(&mut frame).unwrap();
            let packet = decoded(&frame[tun_rs::VIRTIO_NET_HDR_LEN..]);
            let (_, actual) = packet.udp_with_checksum(meta.checksum_verified).unwrap();
            let parts: Vec<_> = actual
                .chunks(
                    meta.udp_segment_size
                        .map(|s| usize::from(s.get()))
                        .unwrap_or(actual.len()),
                )
                .collect();
            assert_eq!(parts.len(), if gso { 2 } else { 1 });
            for part in parts {
                assert_eq!(part, payload);
                let encoded = encoder.encode(flow.source, flow.destination, part).unwrap();
                assert_eq!(
                    UdpPacket::new_checked(&encoded[0][start..])
                        .unwrap()
                        .checksum(),
                    0xffff
                );
                assert_eq!(decoded(&encoded[0]).udp().unwrap().1, payload);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn udp_output_views_segment_into_valid_wire_datagrams() {
    for ipv6 in [false, true] {
        let flow = flow(ipv6);
        let encoder = udp::Encoder::new(1500);
        let size = 1232;
        let payload: Vec<_> = (0..3).flat_map(|i| vec![i; size]).collect();
        let header = encoder
            .header(flow.source, flow.destination, size, payload.len())
            .unwrap();
        let mut aggregate = header.as_slice().to_vec();
        aggregate.extend_from_slice(&payload);
        let metadata = tun_rs::VirtioNetHdr {
            flags: 1,
            gso_type: tun_rs::VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: header.as_slice().len() as u16,
            gso_size: size as u16,
            csum_start: if ipv6 { 40 } else { 20 },
            csum_offset: 6,
        };
        let mut packets = vec![vec![0; 1500]; 3];
        let mut lengths = [0; 3];
        assert_eq!(
            tun_rs::gso_split(
                &mut aggregate,
                metadata,
                &mut packets,
                &mut lengths,
                0,
                ipv6
            )
            .unwrap(),
            3
        );
        for (i, packet) in packets.iter().enumerate() {
            let packet = decoded(&packet[..lengths[i]]);
            let (actual, data) = packet.udp().unwrap();
            assert_eq!(actual, flow);
            assert_eq!(data, vec![i as u8; size]);
        }
        assert!(!encoder.can_offload(flow.source, flow.destination, 4096));
        assert!(
            encoder
                .encode(flow.source, flow.destination, &[0; 4096])
                .unwrap()
                .len()
                > 1
        );
    }
}

#[test]
fn udp_roundtrips_empty_and_fragmented_datagrams_in_both_families() {
    for mtu in [1280, 1500, 9000, 65535] {
        for ipv6 in [false, true] {
            let flow = flow(ipv6);
            let boundary = mtu - if ipv6 { 48 } else { 28 };
            let maximum = if ipv6 { 65527 } else { 65507 };
            for size in [
                0,
                1,
                boundary - 1,
                boundary,
                (boundary + 1).min(maximum),
                4096,
                maximum,
            ] {
                let payload: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
                let encoder = udp::Encoder::new(mtu);
                let mut packets = encoder
                    .encode(flow.source, flow.destination, &payload)
                    .unwrap();
                assert!(!packets.is_empty());
                assert!(packets.iter().all(|p| p.len() <= mtu));
                // The last fragment may arrive first.
                packets.reverse();
                let mut decoder = Decoder::default();
                let now = Instant::now();
                let mut completed = Vec::new();
                for packet in packets {
                    if let Some(packet) = decoder.decode(&packet, now) {
                        completed.push(packet.into_owned());
                    }
                }
                assert_eq!(completed.len(), 1, "IPv6={ipv6}, payload={size}");
                let (received_flow, received) = completed[0].udp().unwrap();
                assert_eq!(received_flow, flow);
                assert_eq!(received, payload);
            }
        }
    }
}

#[test]
fn checksums_lengths_flags_and_unspecified_addresses_are_validated() {
    for ipv6 in [false, true] {
        let flow = flow(ipv6);
        let original = segment(flow, 100, None, TcpControl::Syn, &[]).bytes;
        for cut in 0..original.len() {
            let packet = Decoder::default().decode(&original[..cut], Instant::now());
            assert!(packet.is_none_or(|p| p.tcp().is_none()));
        }
        let mut corrupt = original.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(decoded(&corrupt).tcp().is_none());
        let header = if ipv6 { 40 } else { 20 };
        let mut corrupt = original.clone();
        corrupt[header + 13] |= 1; // SYN + FIN is invalid, even with a valid checksum.
        let mut tcp = TcpPacket::new_unchecked(&mut corrupt[header..]);
        tcp.fill_checksum(&flow.source.ip().into(), &flow.destination.ip().into());
        assert!(decoded(&corrupt).tcp().is_none());
        let mut bad_flow = flow;
        bad_flow
            .source
            .set_ip(if ipv6 { "::" } else { "0.0.0.0" }.parse().unwrap());
        assert!(
            Decoder::default()
                .decode(
                    &segment(bad_flow, 1, None, TcpControl::Syn, &[]),
                    Instant::now()
                )
                .is_none()
        );
        if !ipv6 {
            let mut corrupt = original;
            corrupt[8] ^= 1;
            assert!(
                Decoder::default()
                    .decode(&corrupt, Instant::now())
                    .is_none()
            );
        }
    }
}

fn route_and_decode(
    routes: &fragments::Routes,
    decoder: &mut Decoder,
    bytes: &[u8],
    now: Instant,
) -> Option<Packet<'static>> {
    let parsed = packet::parse(bytes)?;
    let packet::RouteKey::Fragment(key) = parsed.route()? else {
        return parsed.decode(decoder, now).map(Packet::into_owned);
    };
    let owner = parsed.first_route().map(|_| 0);
    let mut delivery = routes.route(
        0,
        key,
        owner,
        parsed.is_supported_transport(),
        Received::new(bytes::Bytes::copy_from_slice(bytes), bytes.len()),
        now,
    )?;
    let mut completed = None;
    let mut consume = |frame: Received| {
        if let Some(packet) = decoder.decode_fragment(&frame.bytes, now, &delivery.binding) {
            completed = Some(packet.into_owned());
        }
        routes.settle(&delivery.binding, decoder, now);
    };
    if let Some(pending) = &mut delivery.pending {
        for frame in pending.frames.drain(..) {
            consume(frame);
        }
    }
    drop(delivery.pending);
    consume(delivery.frame);
    completed
}

#[test]
fn ipv6_overlaps_poison_the_datagram_but_atomic_fragments_are_independent() {
    let flow = flow(true);
    let mut packets = udp::Encoder::new(1280)
        .encode(flow.source, flow.destination, &vec![7; 2500])
        .unwrap();
    let limits = packet::ReassemblyLimits::default();
    let routes = fragments::Routes::new(1, limits.clone());
    let mut decoder = Decoder::new(limits);
    let now = Instant::now();
    assert!(route_and_decode(&routes, &mut decoder, &packets[0], now).is_none());
    assert!(route_and_decode(&routes, &mut decoder, &packets[0], now).is_none());
    decoder.discard_oldest();
    for packet in &packets {
        assert!(route_and_decode(&routes, &mut decoder, packet, now).is_none());
    }
    // Reuse the ID with an atomic fragment. RFC 6946 forbids sharing reassembly state.
    let small = udp::Encoder::new(1280)
        .encode(flow.source, flow.destination, b"atomic")
        .unwrap()
        .remove(0)
        .to_vec();
    let mut atomic = vec![0; small.len() + 8];
    atomic[..40].copy_from_slice(&small[..40]);
    let mut ip = Ipv6Packet::new_unchecked(&mut atomic);
    ip.set_next_header(IpProtocol::Ipv6Frag);
    ip.set_payload_len((small.len() - 40 + 8) as u16);
    atomic[40] = u8::from(IpProtocol::Udp);
    atomic[44..48].copy_from_slice(&packets[0][44..48]);
    atomic[48..].copy_from_slice(&small[40..]);
    assert_eq!(
        route_and_decode(&routes, &mut decoder, &atomic, now)
            .unwrap()
            .udp()
            .unwrap()
            .1,
        b"atomic"
    );
    // Expiry is measured from the first fragment, not refreshed by invalid traffic.
    let after_expiry = now + Duration::from_secs(60);
    decoder.expire(after_expiry);
    let mut completed = None;
    for packet in packets.drain(..) {
        completed = route_and_decode(&routes, &mut decoder, &packet, after_expiry).or(completed);
    }
    assert_eq!(completed.unwrap().udp().unwrap().1, vec![7; 2500]);
}

#[test]
fn closed_tcp_ports_use_rfc_reset_sequence_numbers() {
    for ipv6 in [false, true] {
        let mut arena = storage::PacketArena::default();
        let (output, mut replies) =
            kotoconn_protocol::queue::channel(128 * 1024, transmit::Transmit::size);
        let syn = decoded(&segment(flow(ipv6), 100, None, TcpControl::Syn, &[]));
        let (_, repr) = syn.tcp().unwrap();
        tcp::reject(&mut arena, &output, &syn.ip, &repr).unwrap();
        let transmit::Transmit::Packet(bytes) = replies.try_recv().unwrap() else {
            panic!("packet expected")
        };
        let reply = decoded(&bytes);
        let (_, repr) = reply.tcp().unwrap();
        assert_eq!(repr.control, TcpControl::Rst);
        assert_eq!(repr.ack_number, Some(TcpSeqNumber(101)));
        let ack = decoded(&segment(flow(ipv6), 100, Some(999), TcpControl::None, &[]));
        let (_, repr) = ack.tcp().unwrap();
        tcp::reject(&mut arena, &output, &ack.ip, &repr).unwrap();
        let transmit::Transmit::Packet(bytes) = replies.try_recv().unwrap() else {
            panic!("packet expected")
        };
        let reply = decoded(&bytes);
        let (_, repr) = reply.tcp().unwrap();
        assert_eq!(repr.seq_number, TcpSeqNumber(999));
        assert_eq!(repr.ack_number, None);
        let rst = decoded(&segment(flow(ipv6), 100, None, TcpControl::Rst, &[]));
        let (_, repr) = rst.tcp().unwrap();
        tcp::reject(&mut arena, &output, &rst.ip, &repr).unwrap();
        assert!(replies.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn dropped_resets_do_not_scatter_queued_packets_across_blocks() {
    use kotoconn_protocol::queue;

    for _ in [1500, 65535] {
        let mut arena = storage::PacketArena::default();
        let (output, mut replies) = queue::channel(128 * 1024, transmit::Transmit::size);
        let syn = decoded(&segment(flow(false), 100, None, TcpControl::Syn, &[]));
        let (_, repr) = syn.tcp().unwrap();
        let mut queued = 0;
        while tcp::reject(&mut arena, &output, &syn.ip, &repr).is_ok() {
            queued += 1;
        }
        assert!(queued * 40 > 16 * 1024);

        // Keep the queue full while repeatedly dropping enough responses to
        // consume an entire arena block if admission happens after encoding.
        for _ in 0..queued {
            drop(replies.try_recv().unwrap());
            tcp::reject(&mut arena, &output, &syn.ip, &repr).unwrap();
            for _ in 0..512 {
                assert_eq!(
                    tcp::reject(&mut arena, &output, &syn.ip, &repr),
                    Err(queue::Error::Full)
                );
            }
        }
        let mut packets = Vec::new();
        while let Ok(transmit::Transmit::Packet(packet)) = replies.try_recv() {
            assert_eq!(packet.len(), 40);
            assert_eq!(decoded(&packet).tcp().unwrap().1.control, TcpControl::Rst);
            packets.push(packet);
        }
        assert_eq!(packets.len(), queued);
        // Retain every view while checking contiguous packing, so allocator
        // reuse cannot make unrelated blocks appear to be shared.
        let blocks = 1 + packets
            .windows(2)
            .filter(|pair| pair[1].as_ptr() as usize != pair[0].as_ptr() as usize + pair[0].len())
            .count();
        assert!(blocks * 16 * 1024 <= queued * 40 * 2 + 2 * 16 * 1024);
    }
}

async fn accepted(
    ipv6: bool,
) -> (
    tcp::Stream,
    kotoconn_protocol::queue::Sender<tcp::QueuedPacket>,
    kotoconn_protocol::queue::Receiver<transmit::Transmit>,
    tokio::task::JoinHandle<io::Result<()>>,
    i32,
) {
    let (output, mut replies) =
        kotoconn_protocol::queue::channel(128 * 1024, transmit::Transmit::size);
    let conn = tcp::connection(flow(ipv6), 1280, output, CancellationToken::new());
    let driver = tokio::spawn(conn.driver);
    conn.packets
        .send(segment(flow(ipv6), 100, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let synack = decoded(&replies.recv().await.unwrap().packet());
    let (_, repr) = synack.tcp().unwrap();
    assert_eq!(repr.control, TcpControl::Syn);
    assert_eq!(repr.ack_number, Some(TcpSeqNumber(101)));
    let server_seq = repr.seq_number.0.wrapping_add(1);
    conn.packets
        .send(segment(
            flow(ipv6),
            101,
            Some(server_seq),
            TcpControl::None,
            &[],
        ))
        .await
        .unwrap();
    (
        conn.accepted.await.unwrap(),
        conn.packets,
        replies,
        driver,
        server_seq,
    )
}

#[tokio::test(start_paused = true)]
async fn tcp_admits_without_application_io_and_preserves_half_close() {
    for ipv6 in [false, true] {
        let (mut stream, packets, mut replies, driver, server_seq) = accepted(ipv6).await;
        packets
            .send(segment(
                flow(ipv6),
                101,
                Some(server_seq),
                TcpControl::Fin,
                b"hello",
            ))
            .await
            .unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"hello");
        stream.write_all(b"world").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        loop {
            let packet = decoded(&replies.recv().await.unwrap().packet());
            let (_, repr) = packet.tcp().unwrap();
            response.extend_from_slice(repr.payload);
            let fin = repr.control == TcpControl::Fin;
            let end = repr.seq_number + repr.payload.len() + usize::from(fin);
            packets
                .send(segment(flow(ipv6), 107, Some(end.0), TcpControl::None, &[]))
                .await
                .unwrap();
            if fin {
                break;
            }
        }
        assert_eq!(response, b"world");
        drop(stream);
        driver.await.unwrap().unwrap();
    }
}

struct ShortWrites {
    socket: tokio::net::TcpStream,
    pause: bool,
}

impl tokio::io::AsyncRead for ShortWrites {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_read(cx, out)
    }
}

impl tokio::io::AsyncWrite for ShortWrites {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.socket).poll_write(cx, &bytes[..bytes.len().min(3)])
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if std::mem::take(&mut self.pause) {
            cx.waker().wake_by_ref();
            return std::task::Poll::Pending;
        }
        let mut prefix = [0; 3];
        let mut count = 0;
        for part in bytes {
            let n = part.len().min(prefix.len() - count);
            prefix[count..count + n].copy_from_slice(&part[..n]);
            count += n;
        }
        let result = std::pin::Pin::new(&mut self.socket).poll_write(cx, &prefix[..count]);
        self.pause = result.is_ready();
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

impl kotoconn_protocol::Stream for ShortWrites {
    fn poll_direct(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(true))
    }
}

#[tokio::test]
async fn direct_handoff_preserves_prequeued_bytes_partial_writes_half_close_and_counts() {
    for ipv6 in [false, true] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (stream, packets, mut replies, driver, server_seq) = accepted(ipv6).await;
            let listener =
                tokio::net::TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
                    .await
                    .unwrap();
            let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut sequence = 101;
            for bytes in [b"he".as_slice(), b"llo", b" wo", b"rld"] {
                packets
                    .send(segment(
                        flow(ipv6),
                        sequence,
                        Some(server_seq),
                        TcpControl::None,
                        bytes,
                    ))
                    .await
                    .unwrap();
                sequence += bytes.len() as i32;
            }
            packets
                .send(segment(
                    flow(ipv6),
                    sequence,
                    Some(server_seq),
                    TcpControl::Fin,
                    &[],
                ))
                .await
                .unwrap();
            let relay = tokio::spawn(async move {
                let mut stream: kotoconn_protocol::BoxStream = Box::pin(stream);
                // Force accepted prefixes to end both inside a block and across
                // block boundaries before FIN can shut down the socket.
                kotoconn_protocol::relay(
                    &mut stream,
                    Box::pin(ShortWrites {
                        socket,
                        pause: false,
                    }),
                )
                .await
            });
            let remote = tokio::spawn(async move {
                let mut data = Vec::new();
                peer.read_to_end(&mut data).await.unwrap();
                assert_eq!(data, b"hello world");
                peer.write_all(b"world").await.unwrap();
                peer.shutdown().await.unwrap();
            });
            let mut received = Vec::new();
            loop {
                let packet = decoded(&replies.recv().await.unwrap().packet());
                let (_, repr) = packet.tcp().unwrap();
                received.extend_from_slice(repr.payload);
                let fin = repr.control == TcpControl::Fin;
                let end = repr.seq_number + repr.payload.len() + usize::from(fin);
                packets
                    .send(segment(
                        flow(ipv6),
                        sequence + 1,
                        Some(end.0),
                        TcpControl::None,
                        &[],
                    ))
                    .await
                    .unwrap();
                if fin {
                    break;
                }
            }
            assert_eq!(received, b"world");
            assert_eq!(relay.await.unwrap().unwrap(), (11, 5));
            remote.await.unwrap();
            // The data contract completed; stop this fixture's TIME_WAIT owner.
            driver.abort();
            let _ = driver.await;
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn cancelling_handoff_before_its_first_poll_revokes_the_socket() {
    use kotoconn_protocol::Stream as _;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut stream, _packets, _replies, driver, _) = accepted(false).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut socket: Option<kotoconn_protocol::BoxStream> = Some(Box::pin(socket));
        let completion = std::pin::Pin::new(&mut stream)
            .take_over(&mut socket, &mut bytes::Bytes::new())
            .unwrap();
        drop(completion);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(
            driver.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn tcp_drop_aborts_and_remote_reset_is_an_io_error() {
    let (stream, _packets, mut replies, driver, _) = accepted(false).await;
    drop(stream);
    let mut reset = false;
    while let Some(packet) = replies.recv().await {
        reset |= decoded(&packet.packet()).tcp().unwrap().1.control == TcpControl::Rst;
    }
    assert!(reset);
    assert_eq!(
        driver.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    let (mut stream, packets, _replies, driver, server_seq) = accepted(true).await;
    packets
        .send(segment(
            flow(true),
            101,
            Some(server_seq),
            TcpControl::Rst,
            &[],
        ))
        .await
        .unwrap();
    assert_eq!(
        driver.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        stream.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}

#[tokio::test(start_paused = true)]
async fn tcp_retransmits_without_caller_polling_and_cancelled_admission_releases_state() {
    let (output, mut replies) =
        kotoconn_protocol::queue::channel(128 * 1024, transmit::Transmit::size);
    let stopping = CancellationToken::new();
    let conn = tcp::connection(flow(false), 1280, output, stopping.clone());
    let driver = tokio::spawn(conn.driver);
    conn.packets
        .send(segment(flow(false), 100, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let first = decoded(&replies.recv().await.unwrap().packet());
    let second = decoded(&replies.recv().await.unwrap().packet());
    assert_eq!(first.payload, second.payload);
    stopping.cancel();
    assert_eq!(
        driver.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    assert!(conn.accepted.await.is_err());
}

impl std::ops::Deref for tcp::QueuedPacket {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

#[test]
fn udp_zero_checksum_is_only_valid_for_ipv4_and_source_port_may_be_omitted() {
    for ipv6 in [false, true] {
        let flow = flow(ipv6);
        let mut bytes = udp::Encoder::new(1280)
            .encode(flow.source, flow.destination, b"test")
            .unwrap()
            .remove(0)
            .to_vec();
        let offset = if ipv6 { 40 } else { 20 };
        let mut udp = UdpPacket::new_unchecked(&mut bytes[offset..]);
        udp.set_src_port(0);
        udp.fill_checksum(&flow.source.ip().into(), &flow.destination.ip().into());
        assert_eq!(decoded(&bytes).udp().unwrap().0.source.port(), 0);
        UdpPacket::new_unchecked(&mut bytes[offset..]).set_checksum(0);
        assert_eq!(decoded(&bytes).udp().is_some(), !ipv6);
    }
}

impl transmit::Transmit {
    fn packet(self) -> Vec<u8> {
        match self {
            Self::Packet(packet) => packet.to_vec(),
            Self::PacketVectors { packet, payload } => {
                let mut out = Vec::with_capacity(
                    packet.len() + payload.iter().map(bytes::Bytes::len).sum::<usize>(),
                );
                out.extend_from_slice(&packet);
                for part in payload {
                    out.extend_from_slice(&part);
                }
                out
            }
            Self::Datagrams { .. } | Self::TcpOffload { .. } => {
                panic!("expected ordinary TCP packet")
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn reset_during_handshake_releases_state_without_waiting_for_a_timeout() {
    let (output, mut replies) =
        kotoconn_protocol::queue::channel(128 * 1024, transmit::Transmit::size);
    let conn = tcp::connection(flow(false), 1280, output, CancellationToken::new());
    let driver = tokio::spawn(conn.driver);
    conn.packets
        .send(segment(flow(false), 100, None, TcpControl::Syn, &[]))
        .await
        .unwrap();
    let synack = decoded(&replies.recv().await.unwrap().packet());
    let seq = (synack.tcp().unwrap().1.seq_number + 1).0;
    let before = Instant::now();
    conn.packets
        .send(segment(flow(false), 101, Some(seq), TcpControl::Rst, &[]))
        .await
        .unwrap();
    assert!(conn.accepted.await.is_err());
    assert!(driver.await.unwrap().is_err());
    assert_eq!(Instant::now(), before);
    assert!(
        replies.try_recv().is_err(),
        "RST must not elicit another RST"
    );
}

fn ipv6_fragment(
    bytes: &[u8],
    protocol: IpProtocol,
    offset: usize,
    more: bool,
    id: u32,
) -> Vec<u8> {
    let flow = flow(true);
    let repr = Ipv6Repr {
        src_addr: match flow.source.ip() {
            std::net::IpAddr::V6(ip) => ip,
            _ => unreachable!(),
        },
        dst_addr: match flow.destination.ip() {
            std::net::IpAddr::V6(ip) => ip,
            _ => unreachable!(),
        },
        next_header: IpProtocol::Ipv6Frag,
        payload_len: bytes.len() + 8,
        hop_limit: 64,
    };
    let mut packet = vec![0; 48 + bytes.len()];
    repr.emit(&mut Ipv6Packet::new_unchecked(&mut packet));
    packet[40] = u8::from(protocol);
    Ipv6FragmentRepr {
        frag_offset: (offset / 8) as u16,
        more_frags: more,
        ident: id,
    }
    .emit(&mut Ipv6FragmentHeader::new_unchecked(&mut packet[42..48]));
    packet[48..].copy_from_slice(bytes);
    packet
}

#[test]
fn ipv6_first_fragment_requires_the_complete_tcp_header_and_reserved_bits_are_ignored() {
    let syn = segment(flow(true), 100, None, TcpControl::Syn, &[]);
    let tcp = &syn.bytes[40..];
    let mut decoder = Decoder::default();
    let now = Instant::now();
    assert!(
        decoder
            .decode(&ipv6_fragment(&tcp[..8], IpProtocol::Tcp, 0, true, 1), now)
            .is_none()
    );
    assert!(
        decoder
            .decode(&ipv6_fragment(&tcp[8..], IpProtocol::Tcp, 8, false, 1), now)
            .is_none()
    );
    let mut atomic = ipv6_fragment(tcp, IpProtocol::Tcp, 0, false, 2);
    atomic[41] = 0xff;
    atomic[43] |= 6;
    assert!(decoder.decode(&atomic, now).unwrap().tcp().is_some());
}

#[test]
fn ipv6_reassembly_capacity_expires_and_malformed_input_does_not_panic() {
    let mut decoder = Decoder::default();
    let now = Instant::now();
    let first = ipv6_fragment(&[0; 8], IpProtocol::Udp, 0, true, 64);
    let last = ipv6_fragment(&[0; 8], IpProtocol::Udp, 8, false, 64);
    assert!(decoder.decode(&first, now).is_none());
    decoder.expire(now + Duration::from_secs(60));
    assert!(
        decoder
            .decode(&last, now + Duration::from_secs(60))
            .is_none()
    );
    assert!(
        decoder
            .decode(&first, now + Duration::from_secs(60))
            .is_some()
    );
    // Exercise all lengths and version nibbles with a reproducible corpus.
    for length in 0..512 {
        for version in 0..16 {
            let mut bytes: Vec<u8> = (0..length).map(|i| (i * 31 + length) as u8).collect();
            if let Some(first) = bytes.first_mut() {
                *first = version << 4 | (*first & 15);
            }
            if let Some(packet) = decoder.decode(&bytes, now + Duration::from_secs(60)) {
                match packet.ip.next_header() {
                    IpProtocol::Tcp => {
                        let _ = packet.tcp();
                    }
                    IpProtocol::Udp => {
                        let _ = packet.udp();
                    }
                    _ => {}
                }
            }
        }
    }
}

#[test]
fn ipv4_reassembly_accounts_for_options_in_the_original_size_limit() {
    let flow = flow(false);
    for size in [4096, 65507] {
        let mut packets = udp::Encoder::new(1280)
            .encode(flow.source, flow.destination, &vec![7; size])
            .unwrap()
            .into_iter()
            .map(|packet| packet.to_vec())
            .collect::<Vec<_>>();
        packets[0].splice(20..20, [1, 1, 1, 1]);
        let len = packets[0].len();
        let mut first = Ipv4Packet::new_unchecked(&mut packets[0]);
        first.set_header_len(24);
        first.set_total_len(len as u16);
        first.fill_checksum();
        for reverse in [false, true] {
            let mut decoder = Decoder::default();
            let now = Instant::now();
            let mut complete = None;
            if reverse {
                packets.reverse();
            }
            for packet in &packets {
                complete = decoder.decode(packet, now).or(complete);
            }
            assert_eq!(complete.is_some(), size == 4096);
            if let Some(packet) = complete {
                assert_eq!(packet.udp().unwrap().1, vec![7; size]);
            }
        }
    }
}

#[test]
fn concurrent_reassembly_keeps_datagrams_separate_across_workers() {
    for ipv6 in [false, true] {
        let limits = packet::ReassemblyLimits::new(1024 * 1024);
        let mut decoders = [Decoder::new(limits.clone()), Decoder::new(limits)];
        let f = flow(ipv6);
        let now = Instant::now();
        let encoder = udp::Encoder::new(1280);
        let mut datagrams = Vec::new();
        for index in 0..8 {
            let frames = encoder
                .encode(f.source, f.destination, &vec![index as u8; 2500])
                .unwrap();
            assert!(decoders[index % 2].decode(&frames[0], now).is_none());
            datagrams.push(frames);
        }
        for (index, frames) in datagrams.iter().enumerate() {
            let mut completed = None;
            for frame in &frames[1..] {
                completed = decoders[index % 2]
                    .decode(frame, now)
                    .map(Packet::into_owned)
                    .or(completed);
            }
            assert_eq!(completed.unwrap().udp().unwrap().1, vec![index as u8; 2500]);
        }
    }
}

#[test]
fn reassembly_fits_its_allowance_without_geometric_buffer_growth() {
    for ipv6 in [false, true] {
        let limits = packet::ReassemblyLimits::new(5000);
        let mut decoders = [Decoder::new(limits.clone()), Decoder::new(limits)];
        let f = flow(ipv6);
        let now = Instant::now();
        let encoder = udp::Encoder::new(1280);

        // Payload and metadata fit, but Vec's geometric growth would not.
        // Completing on one worker must release the shared allowance for another.
        for decoder in &mut decoders {
            let frames = encoder.encode(f.source, f.destination, &[7; 4000]).unwrap();
            let mut completed = None;
            for frame in &frames {
                completed = decoder
                    .decode(frame, now)
                    .map(Packet::into_owned)
                    .or(completed);
            }
            let packet = completed.unwrap();
            let (_, payload) = packet.udp().unwrap();
            assert_eq!(payload, [7; 4000]);
            let backing = packet.owned_bytes().unwrap();
            let view = crate::storage::view(backing, payload).unwrap();
            assert_eq!(view.as_ptr(), payload.as_ptr());
            assert_eq!(view.len(), payload.len());
        }
    }
}

#[test]
fn idle_reassembly_releases_shared_storage_on_expiry_or_pressure() {
    for reclaim in [false, true] {
        for ipv6 in [false, true] {
            let limits = packet::ReassemblyLimits::new(8192);
            let pressure = limits.pressure();
            let mut idle = Decoder::new(limits.clone());
            let mut active = Decoder::new(limits);
            let f = flow(ipv6);
            let now = Instant::now();
            let encoder = udp::Encoder::new(1280);
            for _ in 0..64 {
                let frames = encoder.encode(f.source, f.destination, &[7; 2500]).unwrap();
                assert!(idle.decode(&frames[0], now).is_none());
            }
            let frames = encoder.encode(f.source, f.destination, &[9; 2500]).unwrap();
            for frame in &frames {
                assert!(active.decode(frame, now).is_none());
            }
            let deadline = if reclaim {
                assert!(pressure.has_changed().unwrap());
                for _ in 0..64 {
                    idle.discard_oldest();
                    active.discard_oldest();
                }
                now
            } else {
                let deadline = idle.deadline().unwrap();
                idle.expire(deadline);
                active.expire(deadline);
                deadline
            };
            assert_eq!(idle.deadline(), None);
            let mut completed = None;
            for frame in &frames {
                completed = active
                    .decode(frame, deadline)
                    .map(Packet::into_owned)
                    .or(completed);
            }
            assert_eq!(completed.unwrap().udp().unwrap().1, [9; 2500]);
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn offload_normalize_accepts_zeroed_gso_lengths() {
    let flow = flow(false);
    let size = 1232;
    let payload: Vec<_> = (0..2).flat_map(|i| vec![i; size]).collect();
    let encoder = udp::Encoder::new(1500);
    let header = encoder
        .header(flow.source, flow.destination, size, payload.len())
        .unwrap();
    let mut frame = vec![0; tun_rs::VIRTIO_NET_HDR_LEN];
    frame.extend_from_slice(header.as_slice());
    frame.extend_from_slice(&payload);
    // Simulate Linux GSO frames arriving with zeroed IPv4 total_len and UDP len.
    let ip_offset = tun_rs::VIRTIO_NET_HDR_LEN;
    frame[ip_offset + 2..ip_offset + 4].fill(0);
    frame[ip_offset + 24..ip_offset + 26].fill(0);
    tun_rs::VirtioNetHdr {
        flags: 1,
        gso_type: tun_rs::VIRTIO_NET_HDR_GSO_UDP_L4,
        hdr_len: 28,
        gso_size: size as u16,
        csum_start: 20,
        csum_offset: 6,
    }
    .encode(&mut frame[..tun_rs::VIRTIO_NET_HDR_LEN])
    .unwrap();
    let meta = platform::offload::normalize(&mut frame).unwrap();
    assert!(meta.checksum_verified);
    assert_eq!(
        meta.udp_segment_size,
        std::num::NonZeroU16::new(size as u16)
    );
}

#[test]
fn reassembly_drops_malformed_ipv4_without_poisoning_and_detects_icmpv6_conflicts() {
    let now = Instant::now();
    // Malformed IPv4 fragment removes the assembly instead of poisoning the ID.
    let f4 = flow(false);
    let frames4 = udp::Encoder::new(1280)
        .encode(f4.source, f4.destination, &[5; 2500])
        .unwrap();
    let mut bad = frames4[1].to_vec();
    let mut ip4 = Ipv4Packet::new_unchecked(&mut bad);
    ip4.set_next_header(IpProtocol::Icmp);
    ip4.fill_checksum();
    // Non-TCP/UDP IPv4 fragments must not be routed into fragment storage at all.
    assert!(packet::parse(&bad).unwrap().route().is_none());

    // Trigger an IPv4 reassembly validation error (fragment past the recorded total length).
    let mut decoder4 = Decoder::default();
    assert!(decoder4.decode(&frames4[1], now).is_none());
    let mut bad_past_end = frames4[1].to_vec();
    let mut ip4 = Ipv4Packet::new_unchecked(&mut bad_past_end);
    ip4.set_frag_offset(ip4.frag_offset() + 8);
    ip4.fill_checksum();
    assert!(decoder4.decode(&bad_past_end, now).is_none());
    // Re-sending the valid fragments immediately succeeds because IPv4 does not poison.
    let mut completed = None;
    for frame in &frames4 {
        completed = decoder4
            .decode(frame, now)
            .map(Packet::into_owned)
            .or(completed);
    }
    assert_eq!(completed.unwrap().udp().unwrap().1, [5; 2500]);

    // Conflicting ICMPv6 fragment poisons an existing IPv6 UDP binding even when
    // it arrives before the owner decodes the first delivery, while standalone
    // ICMPv6 fragments never allocate a route or assembly entry.
    let f6 = flow(true);
    let encoder6 = udp::Encoder::new(1280);
    let frames6 = encoder6
        .encode(f6.source, f6.destination, &[3; 2500])
        .unwrap();
    let mut icmp6 = frames6[1].to_vec();
    icmp6[40] = u8::from(IpProtocol::Icmpv6);

    let limits = packet::ReassemblyLimits::default();
    let routes = fragments::Routes::new(1, limits.clone());
    let mut decoder6 = Decoder::new(limits);
    let parsed_icmp6 = packet::parse(&icmp6).unwrap();
    let packet::RouteKey::Fragment(key6) = parsed_icmp6.route().unwrap() else {
        panic!("expected IPv6 fragment key");
    };
    assert!(
        routes
            .route(
                0,
                key6,
                None,
                parsed_icmp6.is_supported_transport(),
                Received::new(icmp6.clone().into(), icmp6.len()),
                now,
            )
            .is_none()
    );

    // Admit UDP fragment 0, then hit it with ICMPv6 before the decoder sees fragment 0.
    let parsed0 = packet::parse(&frames6[0]).unwrap();
    let first = routes
        .route(
            0,
            key6,
            Some(0),
            parsed0.is_supported_transport(),
            Received::new(frames6[0].clone(), frames6[0].len()),
            now,
        )
        .unwrap();
    let conflict_notice = routes
        .route(
            0,
            key6,
            None,
            parsed_icmp6.is_supported_transport(),
            Received::new(icmp6.into(), frames6[1].len()),
            now,
        )
        .unwrap();
    assert!(conflict_notice.frame.bytes.is_empty());
    assert!(first.binding.is_rejected());
    assert!(
        decoder6
            .decode_fragment(&first.frame.bytes, now, &first.binding)
            .is_none()
    );
    assert!(
        decoder6
            .decode_fragment(&conflict_notice.frame.bytes, now, &conflict_notice.binding)
            .is_none()
    );
    // Subsequent UDP fragments for the conflicted ID are dropped without re-opening.
    let parsed1 = packet::parse(&frames6[1]).unwrap();
    assert!(
        routes
            .route(
                0,
                key6,
                None,
                parsed1.is_supported_transport(),
                Received::new(frames6[1].clone(), frames6[1].len()),
                now,
            )
            .is_none()
    );
}

#[test]
fn ipv6_overlap_flood_does_not_exhaust_reassembly_budget_or_evict_rejections() {
    let now = Instant::now();
    let limits = packet::ReassemblyLimits::new(8192);
    let routes = fragments::Routes::with_caps(1, limits.clone(), 16, 8);
    let mut decoder = Decoder::new(limits.clone());
    let f6 = flow(true);
    let udp_datagram = udp::Encoder::new(65535)
        .encode(f6.source, f6.destination, &[0xab; 16])
        .unwrap()
        .remove(0);
    let udp_payload = &udp_datagram[40..];

    // Poison identity 1, then flood 32 more overlapping IPv6 datagrams (far
    // exceeding both the 8192-byte budget if assemblies were kept and the 8-slot
    // per-shard IPv6 identity ceiling).
    for id in 1..=32u32 {
        let first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, id);
        let overlap = ipv6_fragment(&udp_payload[8..], IpProtocol::Udp, 8, false, id);
        assert!(route_and_decode(&routes, &mut decoder, &first, now).is_none());
        assert!(route_and_decode(&routes, &mut decoder, &overlap, now).is_none());
    }

    // All active assembly storage and budget leases were freed immediately.
    assert!(limits.reserve(8192, now).is_some());
    assert_eq!(decoder.deadline(), None);

    // Every poisoned IPv6 identity (including identity 1) stays rejected until
    // its original 60s expiry; the flood must never evict earlier rejections.
    let later = now + Duration::from_secs(1);
    for id in 1..=8u32 {
        let first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, id);
        let second = ipv6_fragment(&udp_payload[16..], IpProtocol::Udp, 16, false, id);
        assert!(route_and_decode(&routes, &mut decoder, &first, later).is_none());
        assert!(route_and_decode(&routes, &mut decoder, &second, later).is_none());
    }

    // New IPv6 fragment identities fail closed while rejection slots are full,
    // while legitimate fragmented IPv4 datagrams still reassemble immediately.
    let blocked_first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, 999);
    let blocked_second = ipv6_fragment(&udp_payload[16..], IpProtocol::Udp, 16, false, 999);
    assert!(route_and_decode(&routes, &mut decoder, &blocked_first, later).is_none());
    assert!(route_and_decode(&routes, &mut decoder, &blocked_second, later).is_none());

    let f4 = flow(false);
    let frames4 = udp::Encoder::new(1280)
        .encode(f4.source, f4.destination, &[0x44; 2500])
        .unwrap();
    let mut completed_v4 = None;
    for frame in &frames4 {
        completed_v4 = route_and_decode(&routes, &mut decoder, frame, later).or(completed_v4);
    }
    assert_eq!(completed_v4.unwrap().udp().unwrap().1, [0x44; 2500]);

    // After the original 60s lifetime expires, IPv6 identities can be admitted again.
    let after_expiry = now + packet::REASSEMBLY_LIFETIME;
    let first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, 1);
    let second = ipv6_fragment(&udp_payload[16..], IpProtocol::Udp, 16, false, 1);
    assert!(route_and_decode(&routes, &mut decoder, &first, after_expiry).is_none());
    let packet = route_and_decode(&routes, &mut decoder, &second, after_expiry).unwrap();
    assert_eq!(packet.udp().unwrap().1, [0xab; 16]);
}

#[test]
fn bounded_reassembly_admission_caps_active_assemblies_and_orphan_fragments() {
    let now = Instant::now();
    let f = flow(true);
    let udp_datagram = udp::Encoder::new(65535)
        .encode(f.source, f.destination, &[0xcd; 16])
        .unwrap()
        .remove(0);
    let udp_payload = &udp_datagram[40..];

    let mut decoder = Decoder::with_max_assemblies(packet::ReassemblyLimits::default(), 2);
    for id in 1..=2u32 {
        let first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, id);
        assert!(decoder.decode(&first, now).is_none());
    }
    // The 3rd concurrent datagram exceeds the active assembly cap and is dropped.
    let third_first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, 3);
    let third_second = ipv6_fragment(&udp_payload[16..], IpProtocol::Udp, 16, false, 3);
    assert!(decoder.decode(&third_first, now).is_none());
    assert!(decoder.decode(&third_second, now).is_none());

    // The 2 already-admitted datagrams still complete normally.
    for id in 1..=2u32 {
        let second = ipv6_fragment(&udp_payload[16..], IpProtocol::Udp, 16, false, id);
        let packet = decoder.decode(&second, now).unwrap();
        assert_eq!(packet.udp().unwrap().1, [0xcd; 16]);
    }

    // Exceeding the per-datagram orphan pending fragment cap drops the orphan
    // entry and releases its storage before offset 0 arrives.
    let limits = packet::ReassemblyLimits::default();
    let routes = fragments::Routes::new(1, limits);
    let mut key = None;
    for index in 1..=129usize {
        let frag = ipv6_fragment(&[0; 8], IpProtocol::Udp, index * 8, true, 77);
        let parsed = packet::parse(&frag).unwrap();
        let packet::RouteKey::Fragment(k) = parsed.route().unwrap() else {
            panic!("expected fragment key");
        };
        key = Some(k);
        assert!(
            routes
                .route(0, k, None, true, Received::new(frag.into(), 256), now,)
                .is_none()
        );
    }
    let first = ipv6_fragment(&udp_payload[..16], IpProtocol::Udp, 0, true, 77);
    let delivery = routes
        .route(
            0,
            key.unwrap(),
            Some(0),
            true,
            Received::new(first.into(), 256),
            now,
        )
        .unwrap();
    // Overflow on the 129th orphan dropped the pending list cleanly.
    assert!(delivery.pending.is_none());
}

#[tokio::test]
async fn tcp_direct_drains_pre_handoff_outgoing_and_empty_chunk_writes_succeed() {
    use kotoconn_protocol::Stream as _;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut stream, packets, mut replies, driver, _server_seq) = accepted(false).await;
        let mut empty = bytes::Bytes::new();
        assert_eq!(
            std::future::poll_fn(
                |cx| std::pin::Pin::new(&mut stream).poll_write_chunk(cx, &mut empty)
            )
            .await
            .unwrap(),
            0
        );
        // Queue outgoing bytes on `Stream` before handoff.
        stream.write_all(b"before-").await.unwrap();

        let mut peer: Option<kotoconn_protocol::BoxStream> = Some(Box::pin(DirectPeer {
            outgoing: b"after".to_vec(),
            incoming: Vec::new(),
        }));
        let completion = std::pin::Pin::new(&mut stream)
            .take_over(&mut peer, &mut bytes::Bytes::new())
            .unwrap();
        let mut received = Vec::new();
        while let Some(reply) = replies.recv().await {
            let bytes = match reply {
                transmit::Transmit::Packet(bytes) => bytes,
                _ => panic!("expected TCP packet"),
            };
            let decoded = decoded(&bytes);
            let (_, repr) = decoded.tcp().unwrap();
            received.extend_from_slice(repr.payload);
            let fin = repr.control == TcpControl::Fin;
            let end = repr.seq_number + repr.payload.len() + usize::from(fin);
            packets
                .send(segment(
                    flow(false),
                    101,
                    Some(end.0),
                    TcpControl::None,
                    &[],
                ))
                .await
                .unwrap();
            if fin {
                packets
                    .send(segment(flow(false), 101, Some(end.0), TcpControl::Fin, &[]))
                    .await
                    .unwrap();
                break;
            }
        }
        assert_eq!(received, b"before-after");
        assert_eq!(completion.await.unwrap(), (0, 5));
        driver.abort();
        let _ = driver.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_takeover_preserves_sniffed_prefix_and_unread_head_accounting() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut stream, packets, mut replies, driver, server_seq) = accepted(false).await;
        let rx = stream.rx_counters();
        let first_chunk: Vec<u8> = (0u8..64).collect();
        packets
            .send(segment(
                flow(false),
                101,
                Some(server_seq),
                TcpControl::None,
                &first_chunk,
            ))
            .await
            .unwrap();

        // Simulate partial sniffing: 16 bytes become Prefix, 48 bytes stay in Stream::head.
        let mut sniffed = [0u8; 16];
        stream.read_exact(&mut sniffed).await.unwrap();
        assert_eq!(
            rx.outstanding.load(std::sync::atomic::Ordering::Acquire),
            48
        );
        let mut prefixed =
            kotoconn_protocol::prefix(bytes::Bytes::copy_from_slice(&sniffed), Box::pin(stream));

        let uploaded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut peer: Option<kotoconn_protocol::BoxStream> = Some(Box::pin(ChunkedDirectPeer {
            outgoing: b"reply".to_vec(),
            uploaded: uploaded.clone(),
            max_write: 10,
        }));
        let mut extra = bytes::Bytes::new();
        let completion = prefixed
            .as_mut()
            .take_over(&mut peer, &mut extra)
            .expect("prefixed TUN stream must accept direct takeover");
        assert!(peer.is_none());
        assert!(extra.is_empty());

        let trailing: Vec<u8> = (64u8..96).collect();
        packets
            .send(segment(
                flow(false),
                101 + first_chunk.len() as i32,
                Some(server_seq),
                TcpControl::Fin,
                &trailing,
            ))
            .await
            .unwrap();

        let mut downloaded = Vec::new();
        let client_end = 101 + first_chunk.len() as i32 + trailing.len() as i32 + 1;
        while let Some(reply) = replies.recv().await {
            let bytes = match reply {
                transmit::Transmit::Packet(bytes) => bytes,
                _ => panic!("expected TCP packet"),
            };
            let decoded = decoded(&bytes);
            let (_, repr) = decoded.tcp().unwrap();
            downloaded.extend_from_slice(repr.payload);
            let fin = repr.control == TcpControl::Fin;
            let end = repr.seq_number + repr.payload.len() + usize::from(fin);
            if !repr.payload.is_empty() || fin {
                packets
                    .send(segment(
                        flow(false),
                        client_end,
                        Some(end.0),
                        TcpControl::None,
                        &[],
                    ))
                    .await
                    .unwrap();
            }
            if fin {
                break;
            }
        }

        let expected_upload: Vec<u8> = (0u8..96).collect();
        assert_eq!(completion.await.unwrap(), (96, 5));
        assert_eq!(*uploaded.lock().unwrap(), expected_upload);
        assert_eq!(downloaded, b"reply");
        assert_eq!(rx.outstanding.load(std::sync::atomic::Ordering::Acquire), 0);
        driver.abort();
        let _ = driver.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn direct_takeover_after_reset_returns_error_without_hanging() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut stream, packets, _replies, driver, server_seq) = accepted(false).await;
        let first_chunk: Vec<u8> = (0u8..64).collect();
        packets
            .send(segment(
                flow(false),
                101,
                Some(server_seq),
                TcpControl::None,
                &first_chunk,
            ))
            .await
            .unwrap();

        let mut sniffed = [0u8; 16];
        stream.read_exact(&mut sniffed).await.unwrap();
        let mut prefixed =
            kotoconn_protocol::prefix(bytes::Bytes::copy_from_slice(&sniffed), Box::pin(stream));

        // Client resets the connection after sniffing, retiring the TUN worker flow.
        packets
            .send(segment(
                flow(false),
                101 + first_chunk.len() as i32,
                Some(server_seq),
                TcpControl::Rst,
                &[],
            ))
            .await
            .unwrap();
        assert_eq!(
            driver.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );

        let uploaded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let peer: kotoconn_protocol::BoxStream = Box::pin(ChunkedDirectPeer {
            outgoing: Vec::new(),
            uploaded: uploaded.clone(),
            max_write: 64,
        });
        let error = kotoconn_protocol::relay(&mut prefixed, peer)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(uploaded.lock().unwrap().is_empty());
    })
    .await
    .unwrap();
}

struct StoppedReadingPeer {
    outgoing: Vec<u8>,
}

impl tokio::io::AsyncRead for StoppedReadingPeer {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.outgoing.is_empty() {
            let n = out.remaining().min(self.outgoing.len());
            out.put_slice(&self.outgoing.drain(..n).collect::<Vec<_>>());
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for StoppedReadingPeer {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(kotoconn_protocol::PeerStoppedReading::error()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl kotoconn_protocol::Stream for StoppedReadingPeer {
    fn poll_direct(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(true))
    }
}

#[tokio::test]
async fn direct_takeover_drains_upload_after_peer_stops_reading_and_delivers_reply() {
    use kotoconn_protocol::Stream as _;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut stream, packets, mut replies, driver, server_seq) = accepted(false).await;
        let rx = stream.rx_counters();

        // Client uploads a first chunk before handoff; peer stops reading and replies.
        packets
            .send(segment(
                flow(false),
                101,
                Some(server_seq),
                TcpControl::None,
                b"early-upload",
            ))
            .await
            .unwrap();
        let mut peer: Option<kotoconn_protocol::BoxStream> = Some(Box::pin(StoppedReadingPeer {
            outgoing: b"early-reply".to_vec(),
        }));
        let completion = std::pin::Pin::new(&mut stream)
            .take_over(&mut peer, &mut bytes::Bytes::new())
            .expect("direct takeover accepted");

        // Client continues uploading and closes after the reply arrives.
        let mut downloaded = Vec::new();
        let client_seq = 101 + b"early-upload".len() as i32;
        let mut server_ack = server_seq;
        while let Some(reply) = replies.recv().await {
            let transmit::Transmit::Packet(bytes) = reply else {
                panic!("expected TCP packet");
            };
            let decoded = decoded(&bytes);
            let (_, repr) = decoded.tcp().unwrap();
            assert_ne!(repr.control, TcpControl::Rst);
            downloaded.extend_from_slice(repr.payload);
            let fin = repr.control == TcpControl::Fin;
            let end = repr.seq_number + repr.payload.len() + usize::from(fin);
            if end != TcpSeqNumber(server_ack) {
                server_ack = end.0;
                packets
                    .send(segment(
                        flow(false),
                        client_seq,
                        Some(server_ack),
                        TcpControl::None,
                        &[],
                    ))
                    .await
                    .unwrap();
            }
            if fin {
                packets
                    .send(segment(
                        flow(false),
                        client_seq,
                        Some(server_ack),
                        TcpControl::Fin,
                        b"trailing-upload",
                    ))
                    .await
                    .unwrap();
                break;
            }
        }
        assert_eq!(downloaded, b"early-reply");
        assert_eq!(completion.await.unwrap(), (0, b"early-reply".len() as u64));
        assert_eq!(rx.outstanding.load(std::sync::atomic::Ordering::Acquire), 0);
        driver.abort();
        let _ = driver.await;
    })
    .await
    .unwrap();
}

struct ChunkedDirectPeer {
    outgoing: Vec<u8>,
    uploaded: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    max_write: usize,
}

impl tokio::io::AsyncRead for ChunkedDirectPeer {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.outgoing.is_empty() {
            let n = out.remaining().min(self.outgoing.len());
            out.put_slice(&self.outgoing.drain(..n).collect::<Vec<_>>());
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for ChunkedDirectPeer {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let n = buf.len().min(self.max_write);
        self.uploaded.lock().unwrap().extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut remaining = self.max_write;
        let mut written = 0;
        let mut uploaded = self.uploaded.lock().unwrap();
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            uploaded.extend_from_slice(&slice[..take]);
            remaining -= take;
            written += take;
        }
        std::task::Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl kotoconn_protocol::Stream for ChunkedDirectPeer {
    fn poll_direct(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(true))
    }
}

struct DirectPeer {
    outgoing: Vec<u8>,
    incoming: Vec<u8>,
}

impl tokio::io::AsyncRead for DirectPeer {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.outgoing.is_empty() {
            let n = out.remaining().min(self.outgoing.len());
            out.put_slice(&self.outgoing.drain(..n).collect::<Vec<_>>());
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for DirectPeer {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        self.incoming.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl kotoconn_protocol::Stream for DirectPeer {
    fn poll_direct(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<bool>> {
        std::task::Poll::Ready(Ok(true))
    }
}

#[cfg(target_os = "linux")]
#[test]
fn offload_normalize_passes_non_gso_data_valid_fragments_to_reassembly() {
    use std::net::SocketAddr;
    use tun_rs::{VIRTIO_NET_HDR_LEN, VirtioNetHdr};

    let encoder = udp::Encoder::new(1280);
    let source: SocketAddr = "192.0.2.2:1234".parse().unwrap();
    let destination: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let payload = vec![0xabu8; 2000];
    let frames = encoder.encode(source, destination, &payload).unwrap();
    assert!(frames.len() >= 2);

    let mut decoder = Decoder::default();
    let now = Instant::now();
    let mut reassembled = None;
    for raw in frames {
        let mut virtio_frame = vec![0u8; VIRTIO_NET_HDR_LEN + raw.len()];
        VirtioNetHdr {
            flags: 2, // VIRTIO_NET_HDR_F_DATA_VALID only
            gso_type: 0,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 0,
            csum_offset: 0,
        }
        .encode(&mut virtio_frame[..VIRTIO_NET_HDR_LEN])
        .unwrap();
        virtio_frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&raw);
        let meta = crate::platform::offload::normalize(&mut virtio_frame)
            .expect("DATA_VALID IP fragment must not be dropped");
        assert!(!meta.checksum_verified);
        assert!(meta.ip.is_some());
        if let Some(packet) =
            decoder.decode_received(&virtio_frame[VIRTIO_NET_HDR_LEN..], meta.ip.as_ref(), now)
        {
            reassembled = Some(packet.into_owned());
        }
    }
    let packet = reassembled.expect("fragments must reassemble");
    let (_, decoded) = packet.udp().unwrap();
    assert_eq!(decoded, payload.as_slice());
}

#[test]
fn malformed_ipv6_fragments_are_rejected_at_parse_and_rejected_assemblies_sweep() {
    use crate::packet::RouteKey;
    use std::{net::SocketAddr, sync::Arc};
    // Empty non-atomic fragment must be rejected before fragment routing.
    let empty_more = ipv6_fragment(&[], IpProtocol::Udp, 0, true, 10);
    assert!(packet::parse(&empty_more).is_none());
    let empty_tail = ipv6_fragment(&[], IpProtocol::Udp, 8, false, 11);
    assert!(packet::parse(&empty_tail).is_none());

    // Non-final fragment whose length is not a multiple of 8 bytes must be rejected.
    let unaligned = ipv6_fragment(&[0u8; 10], IpProtocol::Udp, 0, true, 12);
    assert!(packet::parse(&unaligned).is_none());

    // Fragment whose end exceeds 65535 - prefix_len must be rejected.
    let overflow = ipv6_fragment(&[0u8; 16], IpProtocol::Udp, 65528, false, 13);
    assert!(packet::parse(&overflow).is_none());

    // Rejected assemblies are preferred for reclamation under pressure.
    let limits = packet::ReassemblyLimits::default();
    let routes = fragments::Routes::new(1, limits.clone());
    let mut decoder = Decoder::with_max_assemblies(limits, 2);
    let now = Instant::now();
    let encoder = udp::Encoder::new(1280);
    let src6: SocketAddr = "[2001:db8::2]:1234".parse().unwrap();
    let dst6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let frames_a = encoder.encode(src6, dst6, &vec![1u8; 2000]).unwrap();
    let frames_b = encoder.encode(src6, dst6, &vec![2u8; 2000]).unwrap();
    let parsed_a = packet::parse(&frames_a[0]).unwrap();
    let RouteKey::Fragment(key_a) = parsed_a.route().unwrap() else {
        panic!()
    };
    let delivery_a = routes
        .route(
            0,
            key_a,
            Some(0),
            true,
            Received::new(frames_a[0].clone(), frames_a[0].len()),
            now,
        )
        .unwrap();
    assert!(
        decoder
            .decode_fragment(&delivery_a.frame.bytes, now, &delivery_a.binding)
            .is_none()
    );
    let parsed_b = packet::parse(&frames_b[0]).unwrap();
    let RouteKey::Fragment(key_b) = parsed_b.route().unwrap() else {
        panic!()
    };
    let delivery_b = routes
        .route(
            0,
            key_b,
            Some(0),
            true,
            Received::new(frames_b[0].clone(), frames_b[0].len()),
            now + Duration::from_secs(1),
        )
        .unwrap();
    assert!(
        decoder
            .decode_fragment(
                &delivery_b.frame.bytes,
                now + Duration::from_secs(1),
                &delivery_b.binding
            )
            .is_none()
    );
    // Reject the newer assembly; discard_oldest must reclaim it before the older live one.
    delivery_b.binding.reject();
    let evicted = decoder.discard_oldest().unwrap();
    assert!(Arc::ptr_eq(&evicted, &delivery_b.binding));
    assert!(decoder.retains(&delivery_a.binding));
}
