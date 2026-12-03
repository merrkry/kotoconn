use crate::{BoxStream, ChunkBuffer, Scope, Stream, WorkGuard};
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use std::{
    future::Future,
    io,
    pin::Pin,
    ptr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicPtr, Ordering, fence},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct Value<T> {
    io: T,
    _work: WorkGuard,
}

struct ConnectError {
    kind: io::ErrorKind,
    message: String,
}

impl ConnectError {
    fn from_anyhow(error: &anyhow::Error) -> Self {
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map_or(io::ErrorKind::Other, io::Error::kind);
        Self {
            kind,
            message: format!("{error:#}"),
        }
    }

    fn to_io(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

pub(crate) struct Shared<T: Send> {
    value: AtomicPtr<Value<T>>,
    error: OnceLock<ConnectError>,
    pub(crate) reader: AtomicWaker,
    pub(crate) writer: AtomicWaker,
}

impl<T: Send> Shared<T> {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            value: AtomicPtr::new(ptr::null_mut()),
            error: OnceLock::new(),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    pub(crate) fn with<R>(&self, operation: impl FnOnce(&mut T) -> R) -> Option<R> {
        let value = self.take()?;
        Some(self.run_with(value, operation))
    }

    fn run_with<R>(&self, mut value: Box<Value<T>>, operation: impl FnOnce(&mut T) -> R) -> R {
        struct UnwindClose<'a, T: Send> {
            shared: &'a Shared<T>,
            armed: bool,
        }
        impl<T: Send> Drop for UnwindClose<'_, T> {
            fn drop(&mut self) {
                if self.armed {
                    self.shared.close();
                }
            }
        }
        let mut guard = UnwindClose {
            shared: self,
            armed: true,
        };
        let result = operation(&mut value.io);
        guard.armed = false;
        self.put(value);
        result
    }

    pub(crate) fn poll_with<R>(
        &self,
        waker: &AtomicWaker,
        cx: &mut Context<'_>,
        operation: impl FnOnce(&mut T, &mut Context<'_>) -> Poll<io::Result<R>>,
        on_closed: impl FnOnce() -> io::Result<R>,
    ) -> Poll<io::Result<R>> {
        let value = match self.take() {
            Some(value) => value,
            None => {
                if self.is_closed() {
                    return Poll::Ready(self.closed_result(on_closed));
                }
                waker.register(cx.waker());
                fence(Ordering::SeqCst);
                match self.take() {
                    Some(value) => value,
                    None => {
                        return if self.is_closed() {
                            Poll::Ready(self.closed_result(on_closed))
                        } else {
                            Poll::Pending
                        };
                    }
                }
            }
        };
        let result = self.run_with(value, |io| operation(io, cx));
        if result.is_pending() {
            waker.register(cx.waker());
            fence(Ordering::SeqCst);
            if self.is_closed() {
                return Poll::Ready(self.closed_result(on_closed));
            }
        }
        result
    }

    fn closed_result<R>(&self, on_closed: impl FnOnce() -> io::Result<R>) -> io::Result<R> {
        match self.error.get() {
            Some(error) => Err(error.to_io()),
            None => on_closed(),
        }
    }

    fn closed_pointer() -> *mut Value<T> {
        // SAFETY: Value contains a WorkGuard with pointer-aligned storage, so 1
        // can never equal a live allocation. This sentinel is never dereferenced.
        const {
            assert!(std::mem::align_of::<Value<T>>() >= 2);
        }
        ptr::without_provenance_mut(1)
    }

    fn is_closed(&self) -> bool {
        self.value.load(Ordering::Acquire) == Self::closed_pointer()
    }

    fn take(&self) -> Option<Box<Value<T>>> {
        let pointer = self
            .value
            .try_update(Ordering::AcqRel, Ordering::Acquire, |pointer| {
                (!pointer.is_null() && pointer != Self::closed_pointer()).then_some(ptr::null_mut())
            })
            .ok()?;

        // SAFETY: The successful CAS takes the slot's sole live Box. The closed
        // sentinel is excluded and remains installed permanently once observed.
        Some(unsafe { Box::from_raw(pointer) })
    }

    fn put(&self, value: Box<Value<T>>) {
        let pointer = Box::into_raw(value);
        if let Err(state) = self.value.compare_exchange(
            ptr::null_mut(),
            pointer,
            Ordering::Release,
            Ordering::Relaxed,
        ) {
            // SAFETY: The CAS did not publish this Box, so this caller still owns
            // it. Cancellation cannot take it and no future poll can acquire it.
            drop(unsafe { Box::from_raw(pointer) });
            // SAFETY: Only one I/O handle publishes; cancellation is the sole
            // competing writer. It replaces an empty/busy slot with the sentinel.
            assert_eq!(state, Self::closed_pointer(), "occupied I/O slot");
        }
    }

    fn fail(&self, error: &anyhow::Error) {
        let _ = self.error.set(ConnectError::from_anyhow(error));
        self.close();
    }

    pub(crate) fn close(&self) {
        let pointer = self.value.swap(Self::closed_pointer(), Ordering::AcqRel);
        fence(Ordering::SeqCst);
        if !pointer.is_null() && pointer != Self::closed_pointer() {
            // SAFETY: swap takes ownership of the published Box exactly once.
            // A concurrent poll either took it earlier or observes the sentinel.
            drop(unsafe { Box::from_raw(pointer) });
        }
        self.reader.wake();
        self.writer.wake();
    }
}

impl<T: Send> Drop for Shared<T> {
    fn drop(&mut self) {
        self.close();
    }
}

struct Owner<T: Send>(Arc<Shared<T>>);

impl<T: Send> Drop for Owner<T> {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Setup runs eagerly and cancellation revokes idle I/O. The owner task carries
/// no payload: established calls operate directly on the concrete stream.
pub fn stream_task(
    scope: Scope,
    connect: impl Future<Output = anyhow::Result<BoxStream>> + Send + 'static,
) -> anyhow::Result<BoxStream> {
    let shared = Shared::new();
    let owner = Owner(shared.clone());
    let tracking = scope.clone();
    scope.spawn(async move {
        let owner = owner;
        let stream = match connect.await {
            Ok(stream) => stream,
            Err(error) => {
                // Deliver the connect error to the stream consumer without also
                // emitting a duplicate warning from `Scope::spawn`.
                owner.0.fail(&error);
                return Ok(());
            }
        };
        let work = tracking.track()?;
        owner.0.put(Box::new(Value {
            io: stream,
            _work: work,
        }));
        fence(Ordering::SeqCst);
        owner.0.reader.wake();
        owner.0.writer.wake();
        std::future::pending::<()>().await;
        Ok(())
    })?;
    Ok(Box::pin(Scoped { shared, scope }))
}

/// Revocation stays active even when an established owner is never polled again.
pub(crate) fn installed<T: Send + 'static>(scope: &Scope, io: T) -> anyhow::Result<Arc<Shared<T>>> {
    let shared = Shared::new();
    shared.put(Box::new(Value {
        io,
        _work: scope.track()?,
    }));
    let owner = Owner(shared.clone());
    scope.spawn(async move {
        let _owner = owner;
        std::future::pending::<()>().await;
        Ok(())
    })?;
    Ok(shared)
}

struct Scoped {
    shared: Arc<Shared<BoxStream>>,
    scope: Scope,
}

impl Drop for Scoped {
    fn drop(&mut self) {
        self.shared.close();
        self.scope.close();
    }
}

impl AsyncRead for Scoped {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.shared.poll_with(
            &self.shared.reader,
            cx,
            |stream, cx| stream.as_mut().poll_read(cx, out),
            || Ok(()),
        )
    }
}

impl AsyncWrite for Scoped {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.shared.poll_with(
            &self.shared.writer,
            cx,
            |stream, cx| stream.as_mut().poll_write(cx, bytes),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.shared.poll_with(
            &self.shared.writer,
            cx,
            |stream, cx| stream.as_mut().poll_write_vectored(cx, bytes),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn is_write_vectored(&self) -> bool {
        self.shared
            .with(|stream| stream.is_write_vectored())
            .unwrap_or(false)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.poll_with(
            &self.shared.writer,
            cx,
            |stream, cx| stream.as_mut().poll_flush(cx),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.poll_with(
            &self.shared.writer,
            cx,
            |stream, cx| stream.as_mut().poll_shutdown(cx),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }
}

impl Stream for Scoped {
    fn scope(&self) -> Option<&Scope> {
        Some(&self.scope)
    }

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.poll_with(
            &self.shared.reader,
            cx,
            |stream, cx| stream.as_mut().poll_ready(cx),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.shared.poll_with(
            &self.shared.reader,
            cx,
            |stream, cx| stream.as_mut().poll_direct(cx),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn poll_read_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ChunkBuffer,
    ) -> Poll<io::Result<Bytes>> {
        self.shared.poll_with(
            &self.shared.reader,
            cx,
            |stream, cx| stream.as_mut().poll_read_chunk(cx, buffer),
            || Ok(Bytes::new()),
        )
    }

    fn poll_write_chunk(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Bytes,
    ) -> Poll<io::Result<usize>> {
        self.shared.poll_with(
            &self.shared.writer,
            cx,
            |stream, cx| stream.as_mut().poll_write_chunk(cx, bytes),
            || Err(io::ErrorKind::BrokenPipe.into()),
        )
    }

    fn consume_chunk(self: Pin<&mut Self>, bytes: usize) {
        self.shared
            .with(|stream| stream.as_mut().consume_chunk(bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct Resource(Arc<AtomicBool>);
    impl Drop for Resource {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancellation_waits_for_in_flight_io_and_prevents_republication() {
        let scope = Scope::new();
        let dropped = Arc::new(AtomicBool::new(false));
        let shared = installed(&scope, Resource(dropped.clone())).unwrap();
        let io = shared.clone();
        let (entered, executing) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            io.with(|_| {
                entered.send(()).unwrap();
                released.recv().unwrap();
            })
        });
        executing.await.unwrap();
        scope.close();
        std::future::poll_fn(|cx| {
            shared.reader.register(cx.waker());
            if shared.is_closed() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        tokio::select! {
            biased;
            _ = scope.wait() => panic!("scope finished while I/O retained its resource"),
            _ = std::future::ready(()) => {},
        }
        assert!(!dropped.load(Ordering::Acquire));
        release.send(()).unwrap();
        assert_eq!(thread.join().unwrap(), Some(()));
        scope.wait().await;
        assert!(dropped.load(Ordering::Acquire));
        assert!(shared.is_closed());
        assert!(shared.with(|_| ()).is_none());
    }

    #[tokio::test]
    async fn connect_error_propagates_across_all_stream_operations() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let scope = Scope::new();
        let mut stream = stream_task(scope, async {
            Err(
                anyhow::Error::new(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                    .context("upstream dial failed"),
            )
        })
        .unwrap();

        let err = crate::ready(&mut stream).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().contains("upstream dial failed"), "{err}");

        let err = stream.read(&mut [0; 4]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let mut buf = ChunkBuffer::default();
        let err = std::future::poll_fn(|cx| stream.as_mut().poll_read_chunk(cx, &mut buf))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let err = stream.write(b"hi").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let mut chunk = Bytes::from_static(b"hi");
        let err = std::future::poll_fn(|cx| stream.as_mut().poll_write_chunk(cx, &mut chunk))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let err = stream.flush().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let err = stream.shutdown().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        let err = std::future::poll_fn(|cx| stream.as_mut().poll_direct(cx))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    }

    #[tokio::test]
    async fn panic_in_with_closes_shared_instead_of_stranding_slot() {
        let scope = Scope::new();
        let shared = installed(&scope, 42u32).unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            shared.with(|_| panic!("boom"));
        }));
        assert!(panic.is_err());
        assert!(shared.is_closed());
        assert!(shared.with(|_| ()).is_none());
    }

    #[tokio::test]
    async fn lazy_waker_skips_registration_on_ready_and_wakes_on_install_and_close() {
        use std::sync::atomic::AtomicUsize;
        use std::task::{Wake, Waker};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct CountingWake(AtomicUsize);
        impl Wake for CountingWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let scope = Scope::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let mut stream = stream_task(scope.clone(), async move {
            let io: BoxStream = rx.await.unwrap();
            Ok(io)
        })
        .unwrap();

        let counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(stream.as_mut().poll_ready(&mut cx).is_pending());

        let (client, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"ok").await.unwrap();
        assert!(tx.send(Box::pin(client) as BoxStream).is_ok());
        crate::ready(&mut stream).await.unwrap();

        // A ready read must not register or invoke our waker on the hot path.
        let mut out = [0u8; 2];
        let mut buf = ReadBuf::new(&mut out);
        let ready_counter = Arc::new(CountingWake(AtomicUsize::new(0)));
        let ready_waker = Waker::from(ready_counter.clone());
        let mut ready_cx = Context::from_waker(&ready_waker);
        assert!(matches!(
            stream.as_mut().poll_read(&mut ready_cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled(), b"ok");
        drop(ready_waker);
        assert_eq!(Arc::strong_count(&ready_counter), 1);

        // A pending read must register and wake when the scope closes.
        let pending_read = tokio::spawn(async move { stream.read(&mut [0u8; 4]).await });
        tokio::task::yield_now().await;
        scope.close();
        assert_eq!(pending_read.await.unwrap().unwrap(), 0);
    }
}
