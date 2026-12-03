use crate::{BoxStream, Datagram, Endpoint, Scope};
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

pub trait InboundHandler: Send + Sync {
    /// Source is the accepted transport peer, or the original packet source for TUN.
    fn tcp(
        &self,
        source: SocketAddr,
        destination: Endpoint,
        stream: BoxStream,
        scope: Scope,
    ) -> BoxFuture<'_, Result<()>>;

    /// A protocol association can contain multiple destination-specific sessions.
    /// Source is the peer when the association starts, even if its transport later migrates.
    fn udp(&self, source: SocketAddr, packets: Datagram) -> BoxFuture<'_, Result<()>>;
}

#[derive(Clone)]
pub struct ServerContext {
    pub handler: Arc<dyn InboundHandler>,
    pub scope: Scope,
    pub stopping: CancellationToken,
    pub udp_idle_timeout: Duration,
    pub handshake_timeout: Duration,
}

pub struct BoundServer {
    pub local_addr: SocketAddr,
    pub run: BoxFuture<'static, Result<()>>,
}

pub trait Server: Send + Sync {
    fn bind(
        &self,
        address: SocketAddr,
        context: ServerContext,
    ) -> BoxFuture<'_, Result<BoundServer>>;
}

/// Default time limit for completing an inbound protocol handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default time limit for completing an outbound protocol handshake.
pub const OUTBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Retry after other accept errors, such as descriptor exhaustion, without spinning.
const ACCEPT_RETRY: Duration = Duration::from_secs(1);

/// Bound an inbound handshake by both `timeout` and `stopping`.
/// Returns `Ok(None)` when draining stops admission before the handshake finishes.
pub async fn accept_handshake_with<T>(
    stopping: &CancellationToken,
    timeout: Duration,
    work: impl Future<Output = Result<T>>,
) -> Result<Option<T>> {
    tokio::select! {
        biased;
        _ = stopping.cancelled() => Ok(None),
        result = tokio::time::timeout(timeout, work) => {
            result
                .context("inbound handshake timed out")?
                .map(Some)
        }
    }
}

/// Bound an inbound handshake by both [`HANDSHAKE_TIMEOUT`] and `stopping`.
/// Returns `Ok(None)` when draining stops admission before the handshake finishes.
pub async fn accept_handshake<T>(
    stopping: &CancellationToken,
    work: impl Future<Output = Result<T>>,
) -> Result<Option<T>> {
    accept_handshake_with(stopping, HANDSHAKE_TIMEOUT, work).await
}

/// Bound an outbound handshake by [`OUTBOUND_HANDSHAKE_TIMEOUT`].
pub async fn with_handshake_timeout<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(OUTBOUND_HANDSHAKE_TIMEOUT, work)
        .await
        .context("outbound handshake timed out")?
}

/// Whether a UDP `recv_from` error is a transient platform ICMP error from an
/// earlier reply rather than a fatal socket failure.
pub fn is_transient_udp_recv_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::Interrupted
    )
}

/// The next connection, or `None` once `stop` completes. Accept errors never end
/// the loop: they come from one connection or from a condition the OS can recover
/// from, and the listener stays usable.
pub async fn accept(
    listener: &TcpListener,
    stop: impl Future<Output = ()>,
) -> Option<(TcpStream, SocketAddr)> {
    tokio::pin!(stop);

    loop {
        let accepted = tokio::select! {
            biased;
            _ = &mut stop => return None,
            result = listener.accept() => result,
        };

        match accepted {
            Ok(accepted) => return Some(accepted),
            Err(error) if is_connection_error(&error) => {
                tracing::debug!(%error, "connection failed before accept");
            }
            Err(error) => {
                tracing::warn!(%error, "accept failed; retrying");
                tokio::select! {
                    biased;
                    _ = &mut stop => return None,
                    _ = tokio::time::sleep(ACCEPT_RETRY) => {}
                }
            }
        }
    }
}

pub async fn accept_loop<F, Fut>(
    listener: TcpListener,
    context: ServerContext,
    accept: F,
) -> Result<()>
where
    F: Fn(BoxStream, SocketAddr, SocketAddr, Scope) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(1024));
    let stopped = || async {
        tokio::select! {
            _ = context.stopping.cancelled() => {}
            _ = context.scope.cancelled() => {}
        }
    };
    loop {
        let permit = tokio::select! {
            biased;
            _ = context.stopping.cancelled() => return Ok(()),
            _ = context.scope.cancelled() => return Ok(()),
            permit = admission.clone().acquire_owned() => permit?,
        };

        let Some((stream, peer)) = self::accept(&listener, stopped()).await else {
            return Ok(());
        };

        // The peer can reset the connection before its address is read.
        // Relayed responses and handshake replies must not wait for the
        // peer's delayed ACK, matching connected outbound sockets.
        let local = match stream.set_nodelay(true).and_then(|()| stream.local_addr()) {
            Ok(local) => local,
            Err(error) => {
                tracing::debug!(%peer, %error, "connection failed after accept");
                continue;
            }
        };

        let scope = context.scope.child();
        let work = accept(Box::pin(stream), peer, local, scope.clone());
        let span = tracing::info_span!("connection", %peer, %local);
        let spawned = span.in_scope(|| {
            scope.spawn(async move {
                let _permit = permit;
                work.await
            })
        });

        // Spawning fails only once the inbound scope closes, which ends the loop.
        if spawned.is_err() {
            debug_assert!(context.scope.is_closed());
            return Ok(());
        }
    }
}

/// Bind TCP and/or UDP sockets on `address`. When both protocols are requested
/// on port 0, retry TCP/UDP port collisions up to 8 times.
pub async fn bind_tcp_udp(
    address: SocketAddr,
    tcp: bool,
    udp: bool,
) -> Result<(SocketAddr, Option<TcpListener>, Option<UdpSocket>)> {
    ensure!(tcp || udp, "at least one transport protocol is required");
    for attempt in 0..8 {
        let mut bound = address;
        let listener = if tcp {
            let listener = TcpListener::bind(bound)
                .await
                .with_context(|| format!("TCP listener {bound}"))?;
            bound = listener.local_addr()?;
            Some(listener)
        } else {
            None
        };
        let socket = if udp {
            match UdpSocket::bind(bound).await {
                Ok(socket) => {
                    bound = socket.local_addr()?;
                    Some(socket)
                }
                // TCP port-zero allocation cannot see UDP reservations. A new
                // allocation may resolve that collision; explicit ports fail.
                Err(error)
                    if error.kind() == std::io::ErrorKind::AddrInUse
                        && address.port() == 0
                        && listener.is_some()
                        && attempt < 7 =>
                {
                    continue;
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("UDP listener {bound}"));
                }
            }
        } else {
            None
        };
        return Ok((bound, listener, socket));
    }
    // SAFETY: Every iteration returns except retryable port-zero collisions on attempts 0..7.
    unreachable!("final bind attempt returns its result")
}

/// Errors that belong to one pending connection. Linux also reports pending
/// network errors of the new connection through accept.
fn is_connection_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;

    matches!(
        error.kind(),
        ConnectionAborted
            | ConnectionRefused
            | ConnectionReset
            | Interrupted
            | HostUnreachable
            | NetworkDown
            | NetworkUnreachable
            | TimedOut
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn accept_handshake_stops_on_cancellation_and_timeout() {
        let stopping = CancellationToken::new();
        stopping.cancel();
        let result = accept_handshake(&stopping, std::future::pending::<Result<u8>>()).await;
        assert_eq!(result.unwrap(), None);

        let open = CancellationToken::new();
        let timed_out = accept_handshake(&open, std::future::pending::<Result<u8>>()).await;
        assert!(timed_out.is_err());

        let outbound_timeout = with_handshake_timeout(std::future::pending::<Result<u8>>()).await;
        assert!(outbound_timeout.is_err());
    }
}
