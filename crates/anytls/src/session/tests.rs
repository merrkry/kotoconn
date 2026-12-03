use super::{
    CONTROL_QUEUE, Handle, RECEIVE_BYTES, Role, Session, State, WRITE_QUEUE, Write, blocked_credit,
    client::Open, server::ServerRole, writer,
};
use crate::{
    frame::{self, Command, Frame, FrameReader, Sid},
    padding::PaddingScheme,
    stream::Received,
};
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use kotoconn_protocol::{BoxStream, Scope};
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::{Semaphore, mpsc, oneshot, watch},
};
use tokio_util::sync::CancellationToken;

const LIMIT: Duration = Duration::from_secs(10);

struct Peer {
    done: CancellationToken,
    accepted: mpsc::UnboundedReceiver<BoxStream>,
    frames: FrameReader<ReadHalf<DuplexStream>>,
    writer: WriteHalf<DuplexStream>,
}

/// A server session on a 64-byte pipe whose peer sent settings and opened sid 1.
async fn server_stream(stopping: CancellationToken) -> Result<(BoxStream, Peer)> {
    let (transport, peer) = tokio::io::duplex(64);
    let (admitted, mut accepted) = mpsc::unbounded_channel();
    let done = Session::server(
        transport,
        &Scope::new(),
        PaddingScheme::default(),
        Box::new(move |stream| {
            admitted
                .send(stream)
                .map_err(|_| anyhow::anyhow!("admission closed"))
        }),
        stopping,
        kotoconn_protocol::HANDSHAKE_TIMEOUT,
    )?;
    let (reader, mut writer) = tokio::io::split(peer);
    let mut opening = BytesMut::new();
    let settings = format!("v=2\npadding-md5={}", PaddingScheme::default().md5());
    Frame::Settings(settings.into()).encode(&mut opening);
    Frame::Syn(Sid::new(1).unwrap()).encode(&mut opening);
    writer.write_all(&opening).await?;

    let mut frames = FrameReader::new(reader);
    assert!(matches!(
        frames.next().await?,
        Some(Frame::ServerSettings(_))
    ));
    assert!(matches!(frames.next().await?, Some(Frame::SynAck(_, _))));
    let stream = accepted.recv().await.unwrap();
    let peer = Peer {
        done,
        accepted,
        frames,
        writer,
    };
    Ok((stream, peer))
}

#[tokio::test]
async fn draining_flushes_the_last_stream_before_ending_the_session() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let stopping = CancellationToken::new();
        let (mut stream, peer) = server_stream(stopping.clone()).await?;
        let Peer {
            done, mut frames, ..
        } = peer;
        stopping.cancel();
        let payload = vec![b'x'; 4096];
        stream.write_all(&payload).await?;

        let (shutdown, (received, end)) = tokio::join!(stream.shutdown(), async {
            let mut received = Vec::new();
            loop {
                match frames.next().await {
                    Ok(Some(Frame::Push(_, bytes))) => received.extend_from_slice(&bytes),
                    end => break (received, end),
                }
            }
        });
        shutdown?;
        assert_eq!(received, payload);
        assert!(matches!(end, Ok(Some(Frame::Fin(_)))), "{end:?}");
        done.cancelled().await;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn exhausted_receive_credit_pauses_reading_but_not_local_close() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let (mut stream, peer) = server_stream(CancellationToken::new()).await?;
        let Peer {
            mut frames,
            mut writer,
            ..
        } = peer;
        let chunk = Bytes::from(vec![7; u16::MAX as usize]);
        let fitting = RECEIVE_BYTES / (chunk.len() + std::mem::size_of::<Received>());
        let mut push = BytesMut::new();
        Frame::Push(Sid::new(1).unwrap(), chunk).encode(&mut push);
        for _ in 0..=fitting {
            writer.write_all(&push).await?;
        }
        // Filling the 64-byte pipe again requires the session to have read
        // the last PSH, which then waits for credit.
        let mut waste = Vec::from(frame::header(Command::Waste, 0, 64 - frame::HEADER));
        waste.resize(64, 0);
        writer.write_all(&waste).await?;

        stream.shutdown().await?;
        assert!(matches!(frames.next().await?, Some(Frame::Fin(_))));
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await?;
        assert_eq!(received.len(), fitting * u16::MAX as usize);
        assert!(received.iter().all(|&byte| byte == 7));
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn closing_a_stream_does_not_hold_up_its_siblings() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let (mut first, mut peer) = server_stream(CancellationToken::new()).await?;
        let second = Sid::new(2).unwrap();
        peer.writer
            .write_all(&frame::header(Command::Syn, second.get(), 0))
            .await?;
        assert_eq!(
            peer.frames.next().await?,
            Some(Frame::SynAck(second, Bytes::new()))
        );
        let mut sibling = peer.accepted.recv().await.unwrap();

        // The peer stops reading, so this tail and its FIN cannot leave.
        first.write_all(&[1; 4096]).await?;
        drop(first);
        let mut push = BytesMut::new();
        Frame::Push(second, Bytes::from_static(b"sibling")).encode(&mut push);
        peer.writer.write_all(&push).await?;
        let mut received = [0; 7];
        sibling.read_exact(&mut received).await?;
        assert_eq!(&received, b"sibling");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn a_session_returns_to_the_pool_only_after_synack() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let (transport, peer) = tokio::io::duplex(4096);
        let (reader, mut writer) = tokio::io::split(peer);
        let mut frames = FrameReader::new(reader);
        let scope = Scope::new();
        let (padding, _) = watch::channel(PaddingScheme::parse(b"stop=1")?);
        let (idled, mut idle) = mpsc::unbounded_channel();
        let notify = Box::new(move || idled.send(()).unwrap());
        let session = Session::client(transport, &scope.child(), padding, notify)?;
        let address = Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]);
        let mut stream = session.open(address, scope.track()?).await?;

        // A short connection closes before the server answers SYN.
        stream.shutdown().await?;
        let sid = Sid::new(1).unwrap();
        assert!(matches!(frames.next().await?, Some(Frame::Settings(_))));
        assert_eq!(frames.next().await?, Some(Frame::Syn(sid)));
        assert!(matches!(frames.next().await?, Some(Frame::Push(_, _))));
        assert_eq!(frames.next().await?, Some(Frame::Fin(sid)));
        assert!(idle.try_recv().is_err());

        let mut reply = BytesMut::new();
        Frame::SynAck(sid, Bytes::new()).encode(&mut reply);
        writer.write_all(&reply).await?;
        idle.recv().await.unwrap();
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn an_unacknowledged_stream_retires_the_session() -> Result<()> {
    let (transport, _peer) = tokio::io::duplex(4096);
    let scope = Scope::new();
    let (padding, _) = watch::channel(PaddingScheme::default());
    let session = Session::client(transport, &scope.child(), padding, Box::new(|| {}))?;
    let address = Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]);
    let mut stream = session.open(address, scope.track()?).await?;

    // The peer never answers SYN; the paused clock reaches the deadline.
    assert!(stream.read(&mut [0]).await.is_err());
    session.closed.cancelled().await;
    Ok(())
}

/// A server session driven by direct calls instead of its run loop.
fn unstarted() -> (Session, mpsc::Receiver<Write>) {
    let (control, _control_rx) = mpsc::channel(CONTROL_QUEUE);
    let (writes, pending) = mpsc::channel(WRITE_QUEUE);
    let (close_sender, closed) = mpsc::unbounded_channel();
    let session = Session {
        state: State {
            entries: HashMap::new(),
            receive_credit: Arc::new(Semaphore::new(RECEIVE_BYTES)),
            blocked: None,
            last_sid: 0,
            closed,
            close_sender,
            control,
            writes,
            pending_control: VecDeque::new(),
            pending_writes: VecDeque::new(),
        },
        role: Role::Server(ServerRole::with_settings_settled(
            PaddingScheme::default(),
            Box::new(|_| Ok(())),
            CancellationToken::new(),
        )),
    };
    (session, pending)
}

#[tokio::test]
async fn shutdown_fails_when_the_session_ends_before_sending_fin() {
    let (mut session, pending) = unstarted();
    let mut stream = session.state.stream(Sid::new(1).unwrap(), None);
    let mut shutdown = Box::pin(stream.shutdown());
    assert!(futures_util::poll!(&mut shutdown).is_pending());

    let closed = session.state.closed.recv().await.unwrap();
    session.close(closed.sid, None, closed.complete).unwrap();
    // The writer ends with the FIN still queued.
    drop(pending);
    assert!(shutdown.await.is_err());
}

#[tokio::test]
async fn peer_fin_wakes_a_writer_waiting_for_queue_space() {
    struct Count(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    let (mut session, _pending) = unstarted();
    let sid = Sid::new(1).unwrap();
    let mut stream = session.state.stream(sid, None);
    for _ in 0..WRITE_QUEUE {
        stream.write_all(b"queued").await.unwrap();
    }
    let reply = Bytes::from_static(b"reply");
    session.received(Frame::Push(sid, reply)).await.unwrap();

    let wakes = Arc::new(Count(Default::default()));
    let waker = std::task::Waker::from(wakes.clone());
    let mut cx = std::task::Context::from_waker(&waker);
    let mut waiting = Box::pin(stream.write_all(b"after the queue filled"));
    assert!(waiting.as_mut().poll(&mut cx).is_pending());
    session.received(Frame::Fin(sid)).await.unwrap();
    assert!(wakes.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let error = waiting.await.unwrap_err();
    assert!(kotoconn_protocol::PeerStoppedReading::is(&error));

    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"reply");
}

#[tokio::test]
async fn exhausted_receive_credit_delays_data_instead_of_dropping_it() {
    let (mut session, _pending) = unstarted();
    let sid = Sid::new(1).unwrap();
    let mut stream = session.state.stream(sid, None);
    let chunk = Bytes::from(vec![7; u16::MAX as usize]);
    let fitting = RECEIVE_BYTES / (chunk.len() + std::mem::size_of::<Received>());
    for _ in 0..=fitting {
        session
            .received(Frame::Push(sid, chunk.clone()))
            .await
            .unwrap();
    }
    assert!(session.state.blocked.is_some());

    let mut received = vec![0; chunk.len()];
    stream.read_exact(&mut received).await.unwrap();
    let credit = blocked_credit(&session.state.receive_credit, &session.state.blocked).await;
    session.state.deliver(credit);

    let mut rest = vec![0; fitting * chunk.len()];
    stream.read_exact(&mut rest).await.unwrap();
    assert!(rest.iter().all(|&byte| byte == 7));
}

#[tokio::test]
async fn relay_forwards_data_received_before_peer_fin_while_still_uploading() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let (transport, peer) = tokio::io::duplex(4096);
        let (reader, mut writer) = tokio::io::split(peer);
        let mut frames = FrameReader::new(reader);
        let scope = Scope::new();
        let (padding, _) = watch::channel(PaddingScheme::parse(b"stop=1")?);
        let session = Session::client(transport, &scope, padding, Box::new(|| {}))?;
        let sid = Sid::new(1).unwrap();
        let address = Bytes::from_static(&[1, 127, 0, 0, 1, 0, 80]);
        let (stream, ()) = tokio::try_join!(session.open(address, scope.track()?), async {
            assert!(matches!(frames.next().await?, Some(Frame::Settings(_))));
            assert_eq!(frames.next().await?, Some(Frame::Syn(sid)));
            assert!(matches!(frames.next().await?, Some(Frame::Push(_, _))));
            let mut reply = BytesMut::new();
            Frame::SynAck(sid, Bytes::new()).encode(&mut reply);
            Frame::Push(sid, Bytes::from_static(b"request rejected")).encode(&mut reply);
            Frame::Fin(sid).encode(&mut reply);
            Frame::HeartRequest.encode(&mut reply);
            writer.write_all(&reply).await?;
            // The heartbeat reply shows the session applied FIN before
            // the relay sees more of the request body.
            assert_eq!(frames.next().await?, Some(Frame::HeartResponse));
            Ok(())
        })?;

        let (local, mut app) = tokio::io::duplex(64);
        let mut local: BoxStream = Box::pin(local);
        let client = async {
            // Still uploading; the relay must drain this to deliver the reply.
            app.write_all(&[1; 4096]).await?;
            let mut response = Vec::new();
            app.read_to_end(&mut response).await?;
            app.shutdown().await?;
            Ok::<_, anyhow::Error>(response)
        };
        let (relayed, response) =
            tokio::join!(kotoconn_protocol::relay(&mut local, stream), client);
        relayed?;
        assert_eq!(response?, b"request rejected");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn cancelling_an_open_before_publication_releases_its_reserved_session() {
    let scope = Scope::new();
    let (sender, receiver) = mpsc::channel(1);
    let caller = Scope::new();
    let (complete, _) = oneshot::channel();
    sender
        .send(Open {
            address: Bytes::new(),
            work: caller.track().unwrap(),
            complete,
        })
        .await
        .unwrap();
    let handle = Handle::new(sender, CancellationToken::new(), scope.clone());
    let mut opening = Box::pin(handle.open(Bytes::new(), caller.track().unwrap()));
    assert!(futures_util::poll!(&mut opening).is_pending());

    drop(opening);
    assert!(scope.is_closed());
    drop(receiver);
    caller.wait().await;
}

#[tokio::test]
async fn draining_server_rejects_new_syn_with_error_synack_and_fin() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let stopping = CancellationToken::new();
        let (_stream, mut peer) = server_stream(stopping.clone()).await?;
        stopping.cancel();

        let sid2 = Sid::new(2).unwrap();
        let mut opening = BytesMut::new();
        Frame::Syn(sid2).encode(&mut opening);
        peer.writer.write_all(&opening).await?;

        match peer.frames.next().await? {
            Some(Frame::SynAck(sid, error)) => {
                assert_eq!(sid, sid2);
                assert!(!error.is_empty());
            }
            other => panic!("expected rejecting SynAck, got {other:?}"),
        }
        assert_eq!(peer.frames.next().await?, Some(Frame::Fin(sid2)));
        assert!(peer.accepted.try_recv().is_err());
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn control_and_close_do_not_block_when_stream_write_queue_is_full() {
    let (control, mut control_rx) = mpsc::channel(WRITE_QUEUE);
    let (writes, _pending) = mpsc::channel(WRITE_QUEUE);
    let (close_sender, closed) = mpsc::unbounded_channel();
    let mut session = Session {
        state: State {
            entries: HashMap::new(),
            receive_credit: Arc::new(Semaphore::new(RECEIVE_BYTES)),
            blocked: None,
            last_sid: 0,
            closed,
            close_sender,
            control,
            writes,
            pending_control: VecDeque::new(),
            pending_writes: VecDeque::new(),
        },
        role: Role::Server(ServerRole::with_settings_settled(
            PaddingScheme::default(),
            Box::new(|_| Ok(())),
            CancellationToken::new(),
        )),
    };
    let sid = Sid::new(1).unwrap();
    let mut stream = session.state.stream(sid, None);
    for _ in 0..WRITE_QUEUE {
        stream.write_all(b"full").await.unwrap();
    }
    // Control responses still enqueue without blocking on `writes`.
    session.received(Frame::HeartRequest).await.unwrap();
    assert!(control_rx.try_recv().is_ok());
    // Local close queues FIN in `pending_writes` instead of blocking `Session::run`.
    session.close(sid, None, None).unwrap();
    assert_eq!(session.state.pending_writes.len(), 1);
}

#[tokio::test]
async fn continuous_control_traffic_does_not_starve_stream_data_or_fin() -> Result<()> {
    let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
    let (pending_tx, pending_rx) = mpsc::channel(WRITE_QUEUE);
    let (transport, peer) = tokio::io::duplex(64 * 1024);

    let writer = tokio::spawn(writer::write(transport, control_rx, pending_rx, None));
    let sid = Sid::new(1).unwrap();
    pending_tx
        .send(Write::Push {
            sid,
            data: Bytes::from_static(b"payload"),
        })
        .await?;
    pending_tx
        .send(Write::Control(State::encode_control(&[Frame::Fin(sid)])))
        .await?;
    for _ in 0..CONTROL_QUEUE {
        control_tx
            .send(Write::Control(State::encode_control(&[
                Frame::HeartResponse,
            ])))
            .await?;
    }
    let flood = tokio::spawn(async move {
        for _ in 0..32 {
            if control_tx
                .send(Write::Control(State::encode_control(&[
                    Frame::HeartResponse,
                ])))
                .await
                .is_err()
            {
                break;
            }
        }
    });
    drop(pending_tx);

    let mut frames = FrameReader::new(peer);
    let mut saw_push = false;
    let mut saw_fin = false;
    let mut control_before_push = 0;
    while let Some(frame) = frames.next().await? {
        match frame {
            Frame::HeartResponse if !saw_push => control_before_push += 1,
            Frame::Push(id, data) => {
                assert_eq!(id, sid);
                assert_eq!(data, Bytes::from_static(b"payload"));
                saw_push = true;
            }
            Frame::Fin(id) => {
                assert_eq!(id, sid);
                saw_fin = true;
            }
            _ => {}
        }
    }
    assert!(saw_push && saw_fin);
    assert!(control_before_push <= CONTROL_QUEUE);
    flood.await?;
    writer.await??;
    Ok(())
}

#[tokio::test]
async fn control_flood_under_backpressure_does_not_deadlock_session_run() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let stopping = CancellationToken::new();
        let (mut stream, mut peer) = server_stream(stopping).await?;

        // Stop reading from `peer.frames` to fill the 64-byte duplex pipe and `control` channel,
        // then send far more than `CONTROL_QUEUE` heartbeats.
        let mut flood = BytesMut::new();
        for _ in 0..(CONTROL_QUEUE * 4) {
            Frame::HeartRequest.encode(&mut flood);
        }
        let sending = tokio::spawn(async move {
            peer.writer.write_all(&flood).await?;
            Ok::<_, std::io::Error>(peer.writer)
        });

        // Local stream close must still be processed by `Session::run` while control is backpressured!
        let mut shutdown = Box::pin(stream.shutdown());
        let mut drained_responses = 0usize;
        let mut saw_fin = false;
        while drained_responses < CONTROL_QUEUE * 4 || !saw_fin {
            tokio::select! {
                res = &mut shutdown, if !saw_fin => {
                    res?;
                }
                frame = peer.frames.next() => match frame? {
                    Some(Frame::HeartResponse) => drained_responses += 1,
                    Some(Frame::Fin(_)) => saw_fin = true,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        }
        let _writer = sending.await??;
        let _ = shutdown.await;
        Ok(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn server_closes_session_when_settings_timeout_expires() -> Result<()> {
    let (transport, _peer) = tokio::io::duplex(64);
    let scope = Scope::new();
    let done = Session::server(
        transport,
        &scope,
        PaddingScheme::default(),
        Box::new(|_| Ok(())),
        CancellationToken::new(),
        Duration::from_millis(50),
    )?;
    tokio::time::advance(Duration::from_millis(100)).await;
    done.cancelled().await;
    scope.wait().await;
    Ok(())
}

#[tokio::test]
async fn server_rejects_streams_past_max_streams_limit() -> Result<()> {
    let (transport, peer) = tokio::io::duplex(64 * 1024);
    let scope = Scope::new();
    let (admitted, mut accepted) = mpsc::unbounded_channel();
    let _done = Session::server(
        transport,
        &scope,
        PaddingScheme::default(),
        Box::new(move |stream| {
            admitted
                .send(stream)
                .map_err(|_| anyhow::anyhow!("admission closed"))
        }),
        CancellationToken::new(),
        kotoconn_protocol::HANDSHAKE_TIMEOUT,
    )?;
    let (reader, mut writer) = tokio::io::split(peer);
    let mut frames = FrameReader::new(reader);
    let mut out = BytesMut::new();
    let settings = format!("v=2\npadding-md5={}", PaddingScheme::default().md5());
    Frame::Settings(settings.into()).encode(&mut out);
    for id in 1..=(super::MAX_STREAMS as u32 + 1) {
        Frame::Syn(Sid::new(id).unwrap()).encode(&mut out);
    }
    writer.write_all(&out).await?;
    assert!(matches!(
        frames.next().await?,
        Some(Frame::ServerSettings(_))
    ));

    let mut held = Vec::with_capacity(super::MAX_STREAMS);
    for id in 1..=(super::MAX_STREAMS as u32) {
        let Some(Frame::SynAck(sid, err)) = frames.next().await? else {
            panic!("expected SynAck for stream {id}");
        };
        assert_eq!(sid.get(), id);
        assert!(err.is_empty());
        held.push(accepted.recv().await.unwrap());
    }
    // Stream MAX_STREAMS + 1 must be rejected with an error SynAck and Fin.
    let overflow = super::MAX_STREAMS as u32 + 1;
    let Some(Frame::SynAck(sid, err)) = frames.next().await? else {
        panic!("expected rejecting SynAck");
    };
    assert_eq!(sid.get(), overflow);
    assert!(!err.is_empty());
    assert_eq!(
        frames.next().await?,
        Some(Frame::Fin(Sid::new(overflow).unwrap()))
    );

    drop(held);
    scope.close();
    scope.wait().await;
    Ok(())
}
