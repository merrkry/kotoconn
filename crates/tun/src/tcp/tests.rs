use super::*;
use crate::packet::Decoder;

#[cfg(target_os = "linux")]
#[test]
fn native_gso_preserves_dual_stack_payload_sequence_and_checksums() {
    for ipv6 in [false, true] {
        let source: IpAddress = if ipv6 { "fd00::1" } else { "192.0.2.1" }.parse().unwrap();
        let destination: IpAddress = if ipv6 { "fd00::2" } else { "192.0.2.2" }.parse().unwrap();
        let data: Vec<u8> = (0..60001).map(|n| (n % 251) as u8).collect();
        let repr = TcpRepr {
            src_port: 443,
            dst_port: 12345,
            control: TcpControl::Psh,
            seq_number: TcpSeqNumber(100),
            ack_number: Some(TcpSeqNumber(77)),
            window_len: 1234,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &data,
        };
        let ip = IpRepr::new(source, destination, IpProtocol::Tcp, repr.buffer_len(), 64);
        let (output, mut input) = queue::channel(INITIAL, Transmit::size);
        let counters = Counters::new(INITIAL);
        counters.outstanding.store(data.len(), Ordering::Release);
        let mut storage = Storage::new(Pool::default(), counters, true);
        for part in data.chunks(8192) {
            storage.push(Bytes::copy_from_slice(part));
        }
        let repr = TcpRepr {
            payload: &[],
            ..repr
        };
        emit::emit_scattered(
            &mut PacketArena::default(),
            &output,
            ip,
            repr,
            std::num::NonZeroU16::new(1200),
            &storage,
            0..data.len(),
        )
        .unwrap();
        let Transmit::TcpGso {
            packet,
            segment_size,
            payload,
        } = input.try_recv().unwrap()
        else {
            panic!()
        };
        assert!(payload.len() > 1);
        smoltcp::socket::tcp::Buffer::dequeue_allocated(&mut storage, data.len());
        let mut full_packet = packet.to_vec();
        for part in payload {
            full_packet.extend_from_slice(&part);
        }
        let packet = Bytes::from(full_packet);
        let header = crate::platform::offload::tcp_gso_header(&packet, segment_size).unwrap();
        let header = tun_rs::VirtioNetHdr::decode(&header).unwrap();
        assert_eq!(header.flags, 1);
        assert_eq!(header.gso_size, 1200);
        let mut frames = vec![vec![0; 1280]; 51];
        let mut sizes = vec![0; frames.len()];
        let count = tun_rs::gso_split(
            &mut packet.to_vec(),
            header,
            &mut frames,
            &mut sizes,
            0,
            ipv6,
        )
        .unwrap();
        let mut reconstructed = Vec::new();
        for (index, (frame, len)) in frames.iter().zip(sizes).take(count).enumerate() {
            let packet = Decoder::default()
                .decode(&frame[..len], Instant::now())
                .unwrap()
                .into_owned();
            let (_, tcp) = packet.tcp().unwrap();
            assert_eq!(tcp.seq_number, TcpSeqNumber(100) + reconstructed.len());
            assert_eq!(tcp.ack_number, Some(TcpSeqNumber(77)));
            assert!(tcp.payload.len() <= 1200);
            assert_eq!(tcp.control == TcpControl::Psh, index + 1 == count);
            reconstructed.extend_from_slice(tcp.payload);
        }
        assert_eq!(reconstructed, data);
    }
}

#[tokio::test(start_paused = true)]
async fn dynamic_receive_window_preserves_advertised_space_when_target_falls() {
    let flow = FlowKey {
        source: "192.0.2.2:12345".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let (ready, _runnable) = mpsc::unbounded_channel();
    let mut conn = Connection::new(
        flow,
        Link {
            mtu: 1280,
            gso: false,
        },
        ready,
        1,
        Pool::default(),
    )
    .unwrap();
    let (output, mut replies) = queue::channel(INITIAL, Transmit::size);
    let mut arena = PacketArena::default();
    let mut repr = TcpRepr {
        src_port: flow.source.port(),
        dst_port: flow.destination.port(),
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(100),
        ack_number: None,
        window_len: 65535,
        window_scale: Some(7),
        max_seg_size: Some(1220),
        sack_permitted: true,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        IpProtocol::Tcp,
        repr.buffer_len(),
        64,
    );
    let now = Instant::now();
    conn.input(&ip, &repr, now, &output, &mut arena);
    assert!(
        conn.poll(now, false, &output, &mut arena)
            .accepted
            .is_none()
    );
    let Transmit::Packet(synack) = replies.try_recv().unwrap() else {
        panic!()
    };
    let packet = Decoder::default()
        .decode(&synack, now)
        .unwrap()
        .into_owned();
    let (_, synack) = packet.tcp().unwrap();
    assert_eq!(synack.window_scale, Some(7));
    assert_eq!(synack.window_len, 65535);
    assert!(
        replies.try_recv().is_err(),
        "a larger receive window must not repeatedly transmit SYN-ACK"
    );
    assert!(matches!(
        conn.poll(now, false, &output, &mut arena).progress,
        Progress::Idle(Some(at)) if at > now
    ));
    assert!(replies.try_recv().is_err());
    repr.seq_number = TcpSeqNumber(101);
    repr.ack_number = Some(synack.seq_number + 1);
    repr.control = TcpControl::None;
    repr.window_scale = None;
    conn.input(&ip, &repr, now, &output, &mut arena);
    let stream = conn
        .poll(now, false, &output, &mut arena)
        .accepted
        .expect("handshake completed");
    let mut right = 101usize + 65535;
    while let Ok(Transmit::Packet(bytes)) = replies.try_recv() {
        let packet = Decoder::default().decode(&bytes, now).unwrap().into_owned();
        let (_, ack) = packet.tcp().unwrap();
        right = ack.ack_number.unwrap().0 as usize + ((ack.window_len as usize) << 7);
    }
    assert!(right <= 101 + INITIAL);
    assert!(right > 101 + 65535);

    // Lower the desired window, then receive a segment inside the previously
    // advertised range. Scaling may round the wire edge down by 127 bytes,
    // but all previously promised bytes must remain acceptable.
    conn.rx_capacity = Capacity::new(16384);
    repr.payload = b"payload";
    conn.input(&ip, &repr, now, &output, &mut arena);
    conn.poll(now + Duration::from_millis(20), false, &output, &mut arena);
    let mut observed = false;
    while let Ok(Transmit::Packet(bytes)) = replies.try_recv() {
        let packet = Decoder::default().decode(&bytes, now).unwrap().into_owned();
        let (_, ack) = packet.tcp().unwrap();
        let new_right = ack.ack_number.unwrap().0 as usize + ((ack.window_len as usize) << 7);
        assert!((right - 127..=right).contains(&new_right));
        observed = true;
    }
    assert!(observed);

    // Leave the application stalled. Fill the old window, including its
    // quantized tail, then probe past it with one-byte segments. Repeated
    // ACK rounding must not create fresh credit or discard the old tail.
    let fill = vec![0; 60000];
    let mut sent = repr.payload.len();
    while sent < INITIAL - 128 {
        let n = fill.len().min(INITIAL - 128 - sent);
        repr.seq_number = TcpSeqNumber(101) + sent;
        repr.payload = &fill[..n];
        conn.input(&ip, &repr, now, &output, &mut arena);
        conn.poll(now + Duration::from_millis(20), false, &output, &mut arena);
        while replies.try_recv().is_ok() {}
        sent += n;
    }
    let mut final_ack = None;
    for offset in sent..INITIAL + 256 {
        repr.seq_number = TcpSeqNumber(101) + offset;
        repr.payload = b"x";
        conn.input(&ip, &repr, now, &output, &mut arena);
        conn.poll(now + Duration::from_millis(20), false, &output, &mut arena);
        while let Ok(Transmit::Packet(bytes)) = replies.try_recv() {
            let packet = Decoder::default().decode(&bytes, now).unwrap().into_owned();
            let (_, ack) = packet.tcp().unwrap();
            final_ack = Some((ack.ack_number.unwrap(), ack.window_len));
        }
    }
    assert_eq!(conn.shared.rx.outstanding.load(Ordering::Acquire), INITIAL);
    assert_eq!(final_ack, Some((TcpSeqNumber(101) + INITIAL, 0)));
    drop(stream);
}
