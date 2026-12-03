use super::{
    BlockedQueue, FlowLimits, Shared, Statistics, Worker, tcp::TcpEntry, udp::udp_replies,
};
use crate::{
    packet::{Decoder, FlowId, FlowKey, ReassemblyLimits},
    tcp,
    transmit::Transmit,
    udp,
};
use ahash::{AHashMap as HashMap, RandomState};
use anyhow::Result;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use kotoconn_protocol::{self as p, Scope, ServerContext, queue};
use smoltcp::wire::*;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

struct CountingHandler {
    tcp_calls: Arc<AtomicUsize>,
    udp_calls: Arc<AtomicUsize>,
    tcp_streams: mpsc::UnboundedSender<(SocketAddr, p::BoxStream)>,
}

impl p::InboundHandler for CountingHandler {
    fn tcp(
        &self,
        source: SocketAddr,
        _: p::Endpoint,
        stream: p::BoxStream,
        _: Scope,
    ) -> BoxFuture<'_, Result<()>> {
        self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.tcp_streams.send((source, stream));
        Box::pin(async { Ok(()) })
    }

    fn udp(&self, _: SocketAddr, mut packets: p::Datagram) -> BoxFuture<'_, Result<()>> {
        self.udp_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            while let Some(packet) = packets.rx.recv().await {
                packets.tx.send(packet).await?;
            }
            Ok(())
        })
    }
}

fn test_worker(
    context: ServerContext,
    limits: FlowLimits,
    output_capacity: usize,
) -> (
    Worker,
    queue::Receiver<Transmit>,
    mpsc::UnboundedReceiver<FlowId>,
) {
    let (output, packets) = queue::channel(output_capacity, Transmit::size);
    let (ready, runnable) = mpsc::unbounded_channel();
    let (done, _completed) = mpsc::unbounded_channel();
    let (drained, _draining) = mpsc::unbounded_channel();
    let (inbox_tx, _inbox_rx) =
        queue::channel(crate::reassembly::DEFAULT_BYTES, super::Forwarded::size);
    let pool = crate::pool::Pool::default();
    let link = tcp::Link {
        mtu: 1280,
        gso: false,
        checksum_offload: false,
    };
    let shared = Arc::new(Shared {
        drained,
        hash: RandomState::new(),
        inboxes: vec![inbox_tx],
        reassembly: ReassemblyLimits::default(),
        fragments: crate::fragments::Routes::new(1, ReassemblyLimits::default()),
        limits,
        stop: CancellationToken::new(),
    });
    let worker = Worker {
        id: 0,
        link,
        context,
        shared,
        limits,
        tcp: HashMap::new(),
        half_open_tcp: 0,
        udp: HashMap::new(),
        done,
        output,
        ready,
        transfers: mpsc::unbounded_channel().0,
        timers: BTreeMap::new(),
        blocked: BlockedQueue::default(),
        pool: pool.clone(),
        arena: crate::storage::PacketArena::with_pool(pool),
        generation: 0,
        stopping: false,
        stats: Statistics {
            queue: 0,
            received_packets: 0,
            received_bytes: 0,
            forwarded_packets: 0,
            processed_packets: 0,
            capacity_drops: 0,
            forwarding_drops: 0,
        },
    };
    (worker, packets, runnable)
}

fn drain_runnable(
    worker: &mut Worker,
    runnable: &mut mpsc::UnboundedReceiver<FlowId>,
    now: Instant,
) {
    while let Ok(id) = runnable.try_recv() {
        worker.drive(id, now);
    }
}

fn tcp_flow(port: u16) -> FlowKey {
    FlowKey {
        source: SocketAddr::new("192.0.2.2".parse().unwrap(), port),
        destination: "198.51.100.1:443".parse().unwrap(),
    }
}

fn feed_raw(worker: &mut Worker, decoder: &mut Decoder, bytes: Vec<u8>, now: Instant) {
    let len = bytes.len();
    let frame = crate::Received::new(Bytes::from(bytes), len);
    worker.frame(frame, decoder, now).unwrap();
}

#[tokio::test(start_paused = true)]
async fn partial_udp_reply_batch_refreshes_idle_before_capacity_wait() {
    let scope = Scope::new();
    let lifetime = p::UdpSession::new(scope.clone(), Duration::from_secs(10));
    let activity = lifetime.activity();
    let flow = FlowKey {
        source: "192.0.2.2:12345".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let (input, replies) = queue::channel(queue::INITIAL_BYTES, |p: &p::Packet| p.payload.len());
    for port in [443, 444] {
        input
            .send(p::Packet {
                target: p::target(SocketAddr::new(flow.destination.ip(), port)),
                payload: Bytes::from_static(b"x"),
            })
            .await
            .unwrap();
    }
    // One reply fits. The next target starts a separate batch and waits.
    let (output, mut transmitted) = queue::channel(49, Transmit::size);
    let mut running = Box::pin(lifetime.run(udp_replies(flow, replies, output, activity)));
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(futures_util::poll!(running.as_mut()).is_pending());

    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(futures_util::poll!(running.as_mut()).is_pending());
    tokio::time::advance(Duration::from_secs(9)).await;
    running.await.unwrap();
    assert!(scope.is_closed());

    let Transmit::Datagrams {
        source, payload, ..
    } = transmitted.try_recv().unwrap()
    else {
        panic!("expected the forwarded reply");
    };
    assert_eq!(source.port(), 443);
    assert_eq!(payload, vec![Bytes::from_static(b"x")]);
    assert!(matches!(
        transmitted.try_recv(),
        Err(queue::TryRecvError::Closed)
    ));
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_blocked_handshake_replaces_its_wait_and_releases_it_on_close() {
    let context = crate::parallel_tests::context();
    let (mut worker, mut packets, _runnable) =
        test_worker(context, FlowLimits::for_workers(1), 512);
    worker
        .output
        .try_reserve(512)
        .unwrap()
        .send(Transmit::Packet(Bytes::from(vec![0; 256])));
    let flow = FlowKey {
        source: "192.0.2.2:12345".parse().unwrap(),
        destination: "198.51.100.1:443".parse().unwrap(),
    };
    let mut connection = tcp::Connection::new(
        flow,
        worker.link,
        worker.ready.clone(),
        1,
        worker.pool.clone(),
    )
    .unwrap();
    let syn = TcpRepr {
        src_port: flow.source.port(),
        dst_port: flow.destination.port(),
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(100),
        ack_number: None,
        window_len: 65535,
        window_scale: Some(7),
        max_seg_size: Some(1220),
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: &[],
    };
    let ip = IpRepr::new(
        flow.source.ip().into(),
        flow.destination.ip().into(),
        IpProtocol::Tcp,
        syn.buffer_len(),
        64,
    );
    connection.input(&ip, &syn, Instant::now(), &worker.output, &mut worker.arena);
    worker.half_open_tcp = 1;
    worker.generation = 1;
    worker.tcp.insert(
        flow,
        TcpEntry {
            connection,
            generation: 1,
            deadline: None,
            blocked: None,
            half_open: true,
            _tracking: None,
        },
    );

    let now = Instant::now();
    worker.drive(FlowId::Tcp(flow, 1), now);
    let syn_cost = worker.blocked.min_bytes().unwrap();
    assert_eq!(worker.blocked.len(), 1);

    // Cancellation supersedes the pending SYN-ACK with a smaller reset.
    // The output queue remains full while another readiness event runs TCP.
    worker.tcp.get(&flow).unwrap().connection.abort();
    worker.drive(FlowId::Tcp(flow, 1), now);
    assert_eq!(worker.blocked.len(), 1);
    assert!(worker.blocked.min_bytes().unwrap() < syn_cost);

    packets.try_recv().unwrap();
    worker.drive(FlowId::Tcp(flow, 1), now);
    assert!(worker.tcp.is_empty());
    assert_eq!(worker.half_open_tcp, 0);
    assert!(worker.blocked.is_empty());
    let Transmit::Packet(bytes) = packets.try_recv().unwrap() else {
        panic!()
    };
    let packet = Decoder::default()
        .decode(&bytes, Instant::now())
        .unwrap()
        .into_owned();
    assert_eq!(packet.tcp().unwrap().1.control, TcpControl::Rst);
}

#[tokio::test(start_paused = true)]
async fn tcp_handler_spawns_only_after_handshake_and_half_open_limit_bounds_syn_flood() {
    use crate::tests::{decoded, segment};

    let tcp_calls = Arc::new(AtomicUsize::new(0));
    let udp_calls = Arc::new(AtomicUsize::new(0));
    let (stream_tx, mut streams) = mpsc::unbounded_channel();
    let mut context = crate::parallel_tests::context();
    context.handler = Arc::new(CountingHandler {
        tcp_calls: tcp_calls.clone(),
        udp_calls,
        tcp_streams: stream_tx,
    });
    let limits = FlowLimits {
        max_tcp_flows: 10,
        max_half_open_tcp: 2,
        max_udp_flows: 10,
    };
    let (mut worker, mut packets, mut runnable) = test_worker(context.clone(), limits, 128 * 1024);
    let mut decoder = Decoder::default();
    let now = Instant::now();

    // Admit two half-open TCP flows up to `max_half_open_tcp`.
    let f1 = tcp_flow(1001);
    let f2 = tcp_flow(1002);
    let f3 = tcp_flow(1003);
    for f in [f1, f2] {
        feed_raw(
            &mut worker,
            &mut decoder,
            segment(f, 100, None, TcpControl::Syn, &[]).bytes,
            now,
        );
    }
    drain_runnable(&mut worker, &mut runnable, now);
    tokio::task::yield_now().await;

    assert_eq!(worker.tcp.len(), 2);
    assert_eq!(worker.half_open_tcp, 2);
    assert_eq!(tcp_calls.load(Ordering::SeqCst), 0);
    assert!(streams.try_recv().is_err());

    // Extract SYN-ACK sequence numbers for f1 and f2.
    let mut synacks = HashMap::new();
    while let Ok(Transmit::Packet(bytes)) = packets.try_recv() {
        let packet = decoded(&bytes);
        let (reply_flow, repr) = packet.tcp().unwrap();
        assert_eq!(repr.control, TcpControl::Syn);
        synacks.insert(reply_flow.destination.port(), repr.seq_number);
    }
    assert_eq!(synacks.len(), 2);

    // A 3rd SYN is silently dropped while half-open slots are full.
    feed_raw(
        &mut worker,
        &mut decoder,
        segment(f3, 100, None, TcpControl::Syn, &[]).bytes,
        now,
    );
    drain_runnable(&mut worker, &mut runnable, now);
    assert_eq!(worker.tcp.len(), 2);
    assert_eq!(worker.half_open_tcp, 2);
    assert_eq!(worker.stats.capacity_drops, 1);
    assert!(
        packets.try_recv().is_err(),
        "overflow SYN must not send RST"
    );

    // Completing f1's handshake spawns its handler and frees one half-open slot.
    let seq1 = (synacks[&f1.source.port()] + 1).0;
    feed_raw(
        &mut worker,
        &mut decoder,
        segment(f1, 101, Some(seq1), TcpControl::None, b"hi").bytes,
        now,
    );
    drain_runnable(&mut worker, &mut runnable, now);
    let (accepted_source, stream) = streams.recv().await.unwrap();
    assert_eq!(accepted_source, f1.source);
    assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);
    assert_eq!(worker.half_open_tcp, 1);
    assert_eq!(worker.tcp.len(), 2);

    // Now f3 is admitted into the freed half-open slot.
    feed_raw(
        &mut worker,
        &mut decoder,
        segment(f3, 100, None, TcpControl::Syn, &[]).bytes,
        now,
    );
    drain_runnable(&mut worker, &mut runnable, now);
    assert_eq!(worker.tcp.len(), 3);
    assert_eq!(worker.half_open_tcp, 2);

    drop(stream);
    drain_runnable(&mut worker, &mut runnable, now);
    drop(worker);
    context.scope.close();
    context.scope.wait().await;
}

#[tokio::test(start_paused = true)]
async fn flow_limits_cap_total_tcp_and_udp_tables_while_keeping_existing_flows_active() {
    use crate::tests::{decoded, segment};
    use tokio::io::AsyncReadExt;

    let tcp_calls = Arc::new(AtomicUsize::new(0));
    let udp_calls = Arc::new(AtomicUsize::new(0));
    let (stream_tx, mut streams) = mpsc::unbounded_channel();
    let mut context = crate::parallel_tests::context();
    context.handler = Arc::new(CountingHandler {
        tcp_calls: tcp_calls.clone(),
        udp_calls: udp_calls.clone(),
        tcp_streams: stream_tx,
    });
    let limits = FlowLimits {
        max_tcp_flows: 2,
        max_half_open_tcp: 2,
        max_udp_flows: 2,
    };
    let (mut worker, mut packets, mut runnable) = test_worker(context.clone(), limits, 128 * 1024);
    let mut decoder = Decoder::default();
    let now = Instant::now();

    // Fill total TCP flow table to its cap of 2; 3rd TCP flow is dropped.
    for port in [2001, 2002, 2003] {
        feed_raw(
            &mut worker,
            &mut decoder,
            segment(tcp_flow(port), 100, None, TcpControl::Syn, &[]).bytes,
            now,
        );
    }
    drain_runnable(&mut worker, &mut runnable, now);
    assert_eq!(worker.tcp.len(), 2);
    assert_eq!(worker.stats.capacity_drops, 1);

    // An already-admitted TCP flow still completes its handshake and delivers
    // payload while the TCP table remains at its cap of 2.
    let mut synack_2001 = None;
    while let Ok(Transmit::Packet(bytes)) = packets.try_recv() {
        let packet = decoded(&bytes);
        let (reply_flow, repr) = packet.tcp().unwrap();
        if reply_flow.destination.port() == 2001 {
            synack_2001 = Some(repr.seq_number);
        }
    }
    let ack_seq = (synack_2001.expect("SYN-ACK for port 2001") + 1).0;
    feed_raw(
        &mut worker,
        &mut decoder,
        segment(tcp_flow(2001), 101, Some(ack_seq), TcpControl::None, b"ok").bytes,
        now,
    );
    drain_runnable(&mut worker, &mut runnable, now);
    let (source, mut stream) = streams.recv().await.unwrap();
    assert_eq!(source.port(), 2001);
    let mut received = [0u8; 2];
    stream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ok");
    assert_eq!(tcp_calls.load(Ordering::SeqCst), 1);
    assert_eq!(worker.tcp.len(), 2);
    drop(stream);

    // Fill total UDP flow table to its cap of 2; 3rd UDP flow is dropped while
    // existing UDP flow continues receiving replies.
    let encoder = udp::Encoder::new(1280);
    for port in [3001u16, 3002, 3003] {
        let pkt = encoder
            .encode(
                SocketAddr::new("192.0.2.2".parse().unwrap(), port),
                "198.51.100.1:53".parse().unwrap(),
                b"ping",
            )
            .unwrap()
            .remove(0);
        feed_raw(&mut worker, &mut decoder, pkt.to_vec(), now);
    }
    assert_eq!(worker.udp.len(), 2);
    assert_eq!(worker.stats.capacity_drops, 2);

    // Send another packet on an existing admitted UDP flow (3001) and verify it echoes.
    let again = encoder
        .encode(
            "192.0.2.2:3001".parse().unwrap(),
            "198.51.100.1:53".parse().unwrap(),
            b"pong",
        )
        .unwrap()
        .remove(0);
    feed_raw(&mut worker, &mut decoder, again.to_vec(), now);
    let mut echoed = Vec::new();
    while echoed.len() < 3 {
        if let Transmit::Datagrams { payload, .. } = packets.recv().await.unwrap() {
            echoed.extend(payload);
        }
    }
    assert!(echoed.iter().any(|p| p.as_ref() == b"pong"));
    assert_eq!(udp_calls.load(Ordering::SeqCst), 2);

    drop(worker);
    context.scope.close();
    context.scope.wait().await;
}

#[tokio::test(start_paused = true)]
async fn stopping_aborts_half_open_tcp_without_spawning_handler() {
    use crate::tests::{decoded, segment};

    let tcp_calls = Arc::new(AtomicUsize::new(0));
    let udp_calls = Arc::new(AtomicUsize::new(0));
    let (stream_tx, mut streams) = mpsc::unbounded_channel();
    let mut context = crate::parallel_tests::context();
    context.handler = Arc::new(CountingHandler {
        tcp_calls: tcp_calls.clone(),
        udp_calls,
        tcp_streams: stream_tx,
    });
    let (mut worker, mut packets, mut runnable) =
        test_worker(context.clone(), FlowLimits::for_workers(1), 128 * 1024);
    let mut decoder = Decoder::default();
    let now = Instant::now();

    let f = tcp_flow(4001);
    feed_raw(
        &mut worker,
        &mut decoder,
        segment(f, 100, None, TcpControl::Syn, &[]).bytes,
        now,
    );
    drain_runnable(&mut worker, &mut runnable, now);
    assert_eq!(worker.half_open_tcp, 1);
    // Drain SYN-ACK.
    assert!(packets.try_recv().is_ok());

    // Trigger graceful stop through the same entry point as `dispatch`:
    // half-open flow aborts immediately without waiting 30s or spawning a handler.
    worker.begin_stopping();
    drain_runnable(&mut worker, &mut runnable, now);
    tokio::task::yield_now().await;

    assert!(worker.tcp.is_empty());
    assert_eq!(worker.half_open_tcp, 0);
    assert_eq!(tcp_calls.load(Ordering::SeqCst), 0);
    assert!(streams.try_recv().is_err());
    let Transmit::Packet(rst) = packets.try_recv().unwrap() else {
        panic!("expected RST packet")
    };
    assert_eq!(decoded(&rst).tcp().unwrap().1.control, TcpControl::Rst);
    assert_eq!(Instant::now(), now);
}

#[tokio::test(start_paused = true)]
async fn udp_scope_close_does_not_fail_worker_or_insert_flow() {
    let context = crate::parallel_tests::context();
    let (mut worker, _packets, _runnable) =
        test_worker(context.clone(), FlowLimits::for_workers(1), 128 * 1024);
    context.scope.close();
    let mut decoder = Decoder::default();
    let pkt = udp::Encoder::new(1280)
        .encode(
            "192.0.2.2:5001".parse().unwrap(),
            "198.51.100.1:53".parse().unwrap(),
            b"ping",
        )
        .unwrap()
        .remove(0);
    let len = pkt.len();
    worker
        .frame(crate::Received::new(pkt, len), &mut decoder, Instant::now())
        .expect("closed scope must not fail the TUN worker");
    assert!(worker.udp.is_empty());
}

#[tokio::test(start_paused = true)]
async fn blocked_queue_does_not_stall_small_flow_behind_large_reservation() {
    let (output, mut packets) = queue::channel(1024, Transmit::size);
    // Occupy 768 bytes of the 1024-byte queue so 120 bytes fit, but 65536 bytes do not.
    output
        .try_reserve(700)
        .unwrap()
        .send(Transmit::Packet(Bytes::from(vec![0; 350])));
    let mut blocked = BlockedQueue::default();
    let large = FlowId::Tcp(tcp_flow(6001), 1);
    let small = FlowId::Tcp(tcp_flow(6002), 2);
    blocked.insert(large, 65536);
    blocked.insert(small, 120);

    // Wait threshold must be the smaller reservation, not the large GSO head.
    assert_eq!(blocked.min_bytes(), Some(120));
    // While only small capacity is available, the smaller flow bypasses the large head.
    assert_eq!(blocked.pop_ready(&output), Some(small));
    assert_eq!(blocked.min_bytes(), Some(65536));

    // Once the queue drains completely, FIFO order resumes and the large head runs.
    packets.try_recv().unwrap();
    let second_small = FlowId::Tcp(tcp_flow(6003), 3);
    blocked.insert(second_small, 120);
    assert_eq!(blocked.pop_ready(&output), Some(large));
    assert_eq!(blocked.pop_ready(&output), Some(second_small));
    assert!(blocked.is_empty());
}
