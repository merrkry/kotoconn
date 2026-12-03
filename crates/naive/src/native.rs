//! Async I/O adaptation only. Cronet implements TLS, H2, H3 and flow control.
use crate::{
    client::{EngineHandle, StreamLease},
    padding::Padding,
};
use anyhow::ensure;
use bytes::Bytes;
use cronet::{BidirectionalStream, BidirectionalStreamHandle, BidirectionalStreamHandler, Header};
use kotoconn_protocol::{
    BoxStream, ChunkBuffer, Scope, Stream, pool::Pool, with_handshake_timeout,
};
use std::{
    cell::UnsafeCell,
    future::poll_fn,
    io,
    ops::Range,
    pin::Pin,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const BUFFER: usize = 65536;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamPhase {
    Starting,
    Ready,
    Canceling,
    Terminal,
}

enum ReadState {
    Idle,
    Reading,
    Buffered(Range<usize>),
    Eof,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteState {
    Idle,
    Writing,
    ShuttingDown,
    Shutdown,
}

struct State {
    phase: StreamPhase,
    headers: Option<Vec<Header>>,
    error: Option<String>,
    read: ReadState,
    write: WriteState,
    reader: Option<Waker>,
    writer: Option<Waker>,
    control: Option<Waker>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            phase: StreamPhase::Starting,
            headers: None,
            error: None,
            read: ReadState::Idle,
            write: WriteState::Idle,
            reader: None,
            writer: None,
            control: None,
        }
    }
}

struct Shared {
    state: Mutex<State>,
    finished: Condvar,
    /// Stable heap buffers handed to Cronet across FFI. `ReadState::Reading` and
    /// `WriteState::{Writing, ShuttingDown}` strictly arbitrate exclusive access
    /// between Rust (under `state`) and Cronet (while an operation is in flight).
    read_buf: UnsafeCell<Box<[u8]>>,
    write_buf: UnsafeCell<Box<[u8]>>,
}

// SAFETY: `read_buf` and `write_buf` are exclusively accessed either by Rust
// while holding `state` with no in-flight Cronet read/write, or by Cronet while
// `ReadState::Reading` or `WriteState::{Writing, ShuttingDown}` is active.
// `OwnedSession::drop` waits for `StreamPhase::Terminal` before releasing `Shared`.
unsafe impl Sync for Shared {}

impl Default for Shared {
    fn default() -> Self {
        Self {
            state: Mutex::new(State::default()),
            finished: Condvar::new(),
            read_buf: UnsafeCell::new(vec![0; BUFFER].into_boxed_slice()),
            write_buf: UnsafeCell::new(vec![0; BUFFER].into_boxed_slice()),
        }
    }
}

impl Shared {
    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("Cronet stream state poisoned"))
    }

    fn lock_unpoisoned(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn terminal(&self, error: Option<String>) {
        // Terminal completion must always set `StreamPhase::Terminal` and wake
        // `OwnedSession::drop` so native buffers are never freed while Cronet runs.
        let mut state = self.lock_unpoisoned();
        state.phase = StreamPhase::Terminal;
        if state.error.is_none() {
            state.error = error;
        }
        if state.error.is_some() || !matches!(state.read, ReadState::Buffered(_)) {
            state.read = ReadState::Eof;
        }
        if matches!(state.write, WriteState::Writing | WriteState::ShuttingDown) {
            state.write = WriteState::Shutdown;
        }
        wake(&mut state.reader);
        wake(&mut state.writer);
        wake(&mut state.control);
        self.finished.notify_all();
    }
}

fn wake(waker: &mut Option<Waker>) {
    if let Some(waker) = waker.take() {
        waker.wake();
    }
}

fn failure(state: &State) -> io::Result<()> {
    match &state.error {
        Some(error) => Err(io::Error::other(error.clone())),
        None => Ok(()),
    }
}

struct Callbacks(Arc<Shared>);

impl BidirectionalStreamHandler for Callbacks {
    fn on_stream_ready(&mut self, _: BidirectionalStreamHandle) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        if state.phase == StreamPhase::Starting {
            state.phase = StreamPhase::Ready;
        }
        wake(&mut state.reader);
        wake(&mut state.writer);
    }

    fn on_response_headers(
        &mut self,
        _: BidirectionalStreamHandle,
        headers: Vec<Header>,
        _: String,
    ) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        state.headers = Some(headers);
        wake(&mut state.control);
    }

    fn on_read_completed(&mut self, _: BidirectionalStreamHandle, n: i32) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        debug_assert!(matches!(state.read, ReadState::Reading));
        if let Ok(n) = usize::try_from(n)
            && n <= BUFFER
        {
            state.read = if n == 0 {
                ReadState::Eof
            } else {
                ReadState::Buffered(0..n)
            };
        } else {
            state.read = ReadState::Eof;
            if state.error.is_none() {
                state.error = Some("Cronet returned an invalid read length".into());
            }
        }
        wake(&mut state.reader);
    }

    fn on_write_completed(&mut self, _: BidirectionalStreamHandle) {
        let Ok(mut state) = self.0.state.lock() else {
            return;
        };
        match state.write {
            WriteState::Writing => state.write = WriteState::Idle,
            WriteState::ShuttingDown => state.write = WriteState::Shutdown,
            WriteState::Idle | WriteState::Shutdown => {
                debug_assert!(false, "unexpected Cronet write completion");
            }
        }
        wake(&mut state.writer);
    }

    fn on_succeeded(&mut self, _: BidirectionalStreamHandle) {
        self.0.terminal(None);
    }

    fn on_failed(&mut self, _: BidirectionalStreamHandle, error: i32) {
        self.0
            .terminal(Some(format!("Cronet network error {error}")));
    }

    fn on_canceled(&mut self, _: BidirectionalStreamHandle) {
        self.0.terminal(Some("Cronet stream canceled".into()));
    }
}

/// Owns a Cronet bidirectional stream paired with its `EngineHandle` and FFI
/// buffers. Field drop order ensures `stream` is destroyed before `_engine`.
struct OwnedSession {
    stream: BidirectionalStream<'static>,
    shared: Arc<Shared>,
    started: AtomicBool,
    _engine: Arc<EngineHandle>,
}

impl OwnedSession {
    fn new(engine: Arc<EngineHandle>, shared: Arc<Shared>) -> Self {
        let stream = engine
            .engine()
            .create_bidirectional_stream(Callbacks(shared.clone()));
        // SAFETY: `BidirectionalStream<'engine>` only carries `PhantomData<&'engine Engine>`,
        // `engine` is heap-allocated behind `Arc<EngineHandle>`, and `_engine` is declared
        // after `stream` so Rust always drops `stream` before `_engine`.
        let stream: BidirectionalStream<'static> = unsafe { std::mem::transmute(stream) };
        Self {
            stream,
            shared,
            started: AtomicBool::new(false),
            _engine: engine,
        }
    }

    fn start(&self, url: &str, headers: &[Header]) -> bool {
        let ok = self.stream.start("CONNECT", url, headers, 0, false);
        if ok {
            self.started.store(true, Ordering::Release);
        }
        ok
    }

    async fn finish(&self) {
        if !self.started.load(Ordering::Acquire) {
            return;
        }
        let need_cancel = {
            let mut state = self.shared.lock_unpoisoned();
            match state.phase {
                StreamPhase::Terminal => return,
                StreamPhase::Canceling => false,
                StreamPhase::Starting | StreamPhase::Ready => {
                    state.phase = StreamPhase::Canceling;
                    wake(&mut state.reader);
                    wake(&mut state.writer);
                    wake(&mut state.control);
                    true
                }
            }
        };
        if need_cancel {
            self.stream.cancel();
        }
        poll_fn(|cx| {
            let mut state = self.shared.lock_unpoisoned();
            if state.phase == StreamPhase::Terminal {
                Poll::Ready(())
            } else {
                state.control = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

impl Drop for OwnedSession {
    fn drop(&mut self) {
        if !self.started.load(Ordering::Acquire) {
            return;
        }
        let need_cancel = {
            let mut state = self.shared.lock_unpoisoned();
            match state.phase {
                StreamPhase::Terminal => return,
                StreamPhase::Canceling => false,
                StreamPhase::Starting | StreamPhase::Ready => {
                    state.phase = StreamPhase::Canceling;
                    true
                }
            }
        };
        if need_cancel {
            self.stream.cancel();
        }
        // Native callbacks run on Cronet's thread. Outbound hooks never wait for
        // Tokio, so this fallback also works if the runtime stops abruptly.
        let mut state = self.shared.lock_unpoisoned();
        while state.phase != StreamPhase::Terminal {
            state = self
                .shared
                .finished
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

struct NativeIo {
    session: Arc<OwnedSession>,
}

impl NativeIo {
    fn poll_start_read(
        &self,
        mut state: MutexGuard<'_, State>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match state.phase {
            StreamPhase::Terminal => Poll::Ready(Ok(())),
            StreamPhase::Starting | StreamPhase::Canceling => {
                state.reader = Some(cx.waker().clone());
                Poll::Pending
            }
            StreamPhase::Ready => {
                state.read = ReadState::Reading;
                state.reader = Some(cx.waker().clone());
                // SAFETY: `ReadState::Reading` is now active so no Rust code accesses
                // `read_buf` until `on_read_completed` or a terminal callback fires.
                // Release `state` before calling Cronet to avoid AB-BA lock inversion.
                // `OwnedSession` waits for `StreamPhase::Terminal` before freeing `Shared`.
                let buf_ptr = unsafe { (*self.session.shared.read_buf.get()).as_mut_ptr() };
                drop(state);
                // SAFETY: `buf_ptr` points to `Shared::read_buf` of length `BUFFER`,
                // `ReadState::Reading` excludes Rust access until Cronet completes,
                // and `OwnedSession` waits for `StreamPhase::Terminal` before freeing `Shared`.
                let started = unsafe {
                    let slice = std::slice::from_raw_parts_mut(buf_ptr, BUFFER);
                    self.session.stream.read(slice)
                };
                if started == 0 {
                    if let Ok(mut state) = self.session.shared.state.lock()
                        && matches!(state.read, ReadState::Reading)
                    {
                        state.read = ReadState::Idle;
                    }
                    return Poll::Ready(Err(io::Error::other("Cronet rejected read")));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for NativeIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.session.shared.lock()?;
        failure(&state)?;
        match &mut state.read {
            ReadState::Buffered(range) => {
                let n = out.remaining().min(range.len());
                let start = range.start;
                // SAFETY: `ReadState::Buffered` proves Cronet is not writing `read_buf`,
                // and we hold `state`.
                let read_buf = unsafe { &*self.session.shared.read_buf.get() };
                out.put_slice(&read_buf[start..start + n]);
                range.start += n;
                if range.start == range.end {
                    state.read = ReadState::Idle;
                }
                return Poll::Ready(Ok(()));
            }
            ReadState::Eof => return Poll::Ready(Ok(())),
            ReadState::Reading => {
                state.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            ReadState::Idle => {}
        }

        self.poll_start_read(state, cx)
    }
}

impl AsyncWrite for NativeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.session.shared.lock()?;
        failure(&state)?;
        if matches!(state.phase, StreamPhase::Terminal | StreamPhase::Canceling)
            || matches!(state.write, WriteState::ShuttingDown | WriteState::Shutdown)
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if state.phase != StreamPhase::Ready || state.write != WriteState::Idle {
            state.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }

        let n = bytes.len().min(BUFFER);
        // SAFETY: `WriteState::Idle` proves Cronet is not reading `write_buf`,
        // and we hold `state`.
        let buf_ptr = unsafe {
            let write_buf = &mut *self.session.shared.write_buf.get();
            write_buf[..n].copy_from_slice(&bytes[..n]);
            write_buf.as_ptr()
        };
        state.write = WriteState::Writing;
        // Release `state` before calling Cronet to prevent AB-BA deadlock.
        drop(state);
        // SAFETY: `WriteState::Writing` is active, so Rust will not mutate `write_buf`
        // until `on_write_completed` or a terminal callback clears it. `OwnedSession`
        // waits for `StreamPhase::Terminal` before releasing `Shared`.
        let started = unsafe {
            let slice = std::slice::from_raw_parts(buf_ptr, n);
            self.session.stream.write(slice, false)
        };
        if started == 0 {
            if let Ok(mut state) = self.session.shared.state.lock()
                && state.write == WriteState::Writing
            {
                state.write = WriteState::Idle;
            }
            return Poll::Ready(Err(io::Error::other("Cronet rejected write")));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.session.shared.lock()?;
        failure(&state)?;
        match state.write {
            WriteState::Writing | WriteState::ShuttingDown => {
                state.writer = Some(cx.waker().clone());
                Poll::Pending
            }
            WriteState::Idle | WriteState::Shutdown => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.session.shared.lock()?;
        failure(&state)?;
        match (state.phase, state.write) {
            (StreamPhase::Terminal, _) | (_, WriteState::Shutdown) => Poll::Ready(Ok(())),
            (StreamPhase::Canceling | StreamPhase::Starting, _)
            | (_, WriteState::Writing | WriteState::ShuttingDown) => {
                state.writer = Some(cx.waker().clone());
                Poll::Pending
            }
            (StreamPhase::Ready, WriteState::Idle) => {
                state.write = WriteState::ShuttingDown;
                state.writer = Some(cx.waker().clone());
                // SAFETY: `WriteState::Idle` was verified under `state`, so Cronet
                // is not accessing `write_buf`.
                let buf_ptr = unsafe { (*self.session.shared.write_buf.get()).as_ptr() };
                drop(state);
                // SAFETY: The empty slice points into `Shared`'s stable `write_buf`
                // while `WriteState::ShuttingDown` is active until EOS or terminal callback.
                let started = unsafe {
                    let slice = std::slice::from_raw_parts(buf_ptr, 0);
                    self.session.stream.write(slice, true)
                };
                if started == 0 {
                    if let Ok(mut state) = self.session.shared.state.lock()
                        && state.write == WriteState::ShuttingDown
                    {
                        state.write = WriteState::Idle;
                    }
                    return Poll::Ready(Err(io::Error::other("Cronet rejected end of stream")));
                }
                Poll::Pending
            }
        }
    }
}

impl Stream for NativeIo {
    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        let mut state = self.session.shared.lock()?;
        failure(&state)?;
        match &state.read {
            ReadState::Buffered(range) => {
                let range = range.clone();
                // SAFETY: `ReadState::Buffered` proves Cronet is not writing `read_buf`,
                // and we hold `state`. Copy directly into a pooled chunk to avoid the
                // intermediate `RECEIVE_SCRATCH` copy used by the default `AsyncRead` path.
                let read_buf = unsafe { &*self.session.shared.read_buf.get() };
                let bytes = Pool::shared().copy(&read_buf[range]);
                state.read = ReadState::Idle;
                return Poll::Ready(Ok(bytes));
            }
            ReadState::Eof => return Poll::Ready(Ok(Bytes::new())),
            ReadState::Reading => {
                state.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            ReadState::Idle => {}
        }
        match self.poll_start_read(state, cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(Bytes::new())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

struct Tunnel {
    io: Padding<NativeIo>,
    scope: Scope,
}

impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, out)
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl Stream for Tunnel {
    fn poll_read_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        Pin::new(&mut self.io).poll_read_chunk(cx, buffer)
    }

    fn consume_chunk(mut self: Pin<&mut Self>, bytes: usize) {
        Pin::new(&mut self.io).consume_chunk(bytes);
    }

    fn poll_write_chunk(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_chunk(cx, bytes)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.scope.close();
    }
}

pub(crate) async fn connect(
    engine: Arc<EngineHandle>,
    url: String,
    headers: Vec<Header>,
    scope: Scope,
    lease: StreamLease,
) -> anyhow::Result<BoxStream> {
    let stream_scope = scope.child();
    let guard = stream_scope.track()?;
    let shared = Arc::new(Shared::default());
    let session = Arc::new(OwnedSession::new(engine, shared.clone()));
    ensure!(
        session.start(&url, &headers),
        "Cronet rejected CONNECT parameters"
    );

    // Lightweight async cleanup task: awaits cancellation of `stream_scope` (from
    // caller scope close or `Tunnel::drop`), asynchronously cancels and finishes
    // Cronet without blocking Tokio workers, then releases the lease and guard.
    let close_on_err = stream_scope.clone().close_on_drop();
    let cleanup_scope = stream_scope.clone();
    let cleanup_session = session.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let _lease = lease;
        cleanup_scope.cancelled().await;
        cleanup_session.finish().await;
    });

    let negotiated = with_handshake_timeout(poll_fn(|cx| {
        let mut state = shared.lock()?;
        failure(&state)?;
        if let Some(headers) = state.headers.take() {
            Poll::Ready(Ok::<_, anyhow::Error>(headers))
        } else if matches!(state.phase, StreamPhase::Terminal | StreamPhase::Canceling) {
            Poll::Ready(Err(anyhow::anyhow!(
                "Cronet stream closed before CONNECT response"
            )))
        } else {
            state.control = Some(cx.waker().clone());
            Poll::Pending
        }
    }))
    .await?;

    ensure!(
        negotiated
            .iter()
            .any(|h| h.name == ":status" && h.value == "200"),
        "Naive CONNECT was rejected"
    );
    let padded = negotiated
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("padding"));

    close_on_err.disarm();
    Ok(Box::pin(Tunnel {
        io: Padding::new(NativeIo { session }, padded),
        scope: stream_scope,
    }))
}
