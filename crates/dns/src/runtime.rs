use anyhow::Result;
use futures_util::io::{AsyncRead, AsyncWrite};
use hickory_net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_net::runtime::{DnsTcpStream, DnsUdpSocket, RuntimeProvider, Spawn, TokioTime};
use kotoconn_protocol::{
    BoxStream, Connector, Datagram, Endpoint, Packet, Scope,
    pool::Pool,
    queue::{self, Sender},
    target,
};
use parking_lot::Mutex;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct Runtime {
    pub carrier: Arc<dyn Connector>,
    pub scope: Scope,
    pub finished: CancellationToken,
}

#[derive(Clone)]
pub(crate) struct Executor {
    scope: Scope,
    finished: CancellationToken,
}

struct Finished(CancellationToken);

impl Drop for Finished {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

impl Spawn for Executor {
    fn spawn_bg(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        // Closed scopes reject new work. The future is dropped in that case.
        let guard = Finished(self.finished.clone());
        let _ = self.scope.spawn(async move {
            let _guard = guard;
            future.await;
            Ok(())
        });
    }
}

impl RuntimeProvider for Runtime {
    type Handle = Executor;
    type Timer = TokioTime;
    type Udp = Udp;
    type Tcp = Tcp;

    fn create_handle(&self) -> Self::Handle {
        Executor {
            scope: self.scope.clone(),
            finished: self.finished.clone(),
        }
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Future<Output = io::Result<Tcp>> + Send>> {
        let runtime = self.clone();
        Box::pin(async move {
            if bind.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "DNS outbounds do not support local bind addresses",
                ));
            }

            let connect = async {
                let mut stream = runtime
                    .carrier
                    .tcp_scoped(target(server), runtime.scope.clone())
                    .await
                    .map_err(io::Error::other)?;
                kotoconn_protocol::ready(&mut stream).await?;
                Ok::<_, io::Error>(stream)
            };
            let stream = match timeout {
                Some(timeout) => tokio::time::timeout(timeout, connect)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??,
                None => connect.await?,
            };

            Ok(Tcp(AsyncIoTokioAsStd(SyncStream(Mutex::new(stream)))))
        })
    }

    fn bind_udp(
        &self,
        _local: SocketAddr,
        server: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<Udp>> + Send>> {
        let runtime = self.clone();
        Box::pin(async move {
            // Source-port selection belongs to the selected outbound. Hickory's
            // proposed local address has no meaning for a remote proxy association.
            let datagram = runtime
                .carrier
                .udp_scoped(target(server), runtime.scope.clone())
                .await
                .map_err(io::Error::other)?;
            let tx = datagram.tx.clone();
            let scope = datagram.scope.clone();
            Ok(Udp {
                datagram: Mutex::new(datagram),
                tx,
                scope,
                pool: Pool::shared(),
                sending: Mutex::new(None),
            })
        })
    }
}

struct SyncStream(Mutex<BoxStream>);

impl TokioRead for SyncStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.get_mut().as_mut().poll_read(cx, buffer)
    }
}

impl TokioWrite for SyncStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.get_mut().as_mut().poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.get_mut().as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.get_mut().as_mut().poll_shutdown(cx)
    }
}

pub(crate) struct Tcp(AsyncIoTokioAsStd<SyncStream>);

impl DnsTcpStream for Tcp {
    type Time = TokioTime;
}

impl AsyncRead for Tcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, buffer)
    }
}

impl AsyncWrite for Tcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_close(cx)
    }
}

type SendPacket = Pin<Box<dyn Future<Output = Result<usize>> + Send>>;

pub(crate) struct Udp {
    datagram: Mutex<Datagram>,
    tx: Sender<Packet>,
    scope: Scope,
    pool: Pool,
    sending: Mutex<Option<SendPacket>>,
}

impl DnsUdpSocket for Udp {
    type Time = TokioTime;

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut datagram = self.datagram.lock();
        let packet = ready!(datagram.rx.poll_recv(cx))
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let Endpoint::Ip { address, port } = packet.target else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS reply source must be an IP address",
            )));
        };

        let length = packet.payload.len().min(buffer.len());
        buffer[..length].copy_from_slice(&packet.payload[..length]);
        // This is the logical upstream peer, never the proxy's outer address.
        Poll::Ready(Ok((length, SocketAddr::new(address, port))))
    }

    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buffer: &[u8],
        address: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        let mut sending = self.sending.lock();
        let pending = match sending.as_mut() {
            Some(pending) => pending,
            None => {
                if self.scope.is_closed() {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                let length = buffer.len();
                match self.tx.try_reserve(length) {
                    Ok(permit) => {
                        permit.send(Packet {
                            target: target(address),
                            payload: self.pool.copy(buffer),
                        });
                        return Poll::Ready(Ok(length));
                    }
                    Err(queue::Error::Closed) => {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                    Err(queue::Error::Full) => {
                        let sender = self.tx.clone();
                        let scope = self.scope.clone();
                        let packet = Packet {
                            target: target(address),
                            payload: self.pool.copy(buffer),
                        };
                        sending.insert(Box::pin(async move {
                            scope
                                .run(async move {
                                    sender.send(packet).await?;
                                    Ok(length)
                                })
                                .await
                        }))
                    }
                }
            }
        };
        let result = ready!(pending.as_mut().poll(cx));
        *sending = None;
        Poll::Ready(result.map_err(io::Error::other))
    }
}
