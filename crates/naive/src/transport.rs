//! Adapt the configured carrier to Cronet-owned file descriptors. Hooks return
//! immediately; policy resolution and carrier I/O run on the Tokio executor.
use anyhow::{Result, bail, ensure};
use cronet::{NetworkHooks, UdpDialResult};
use kotoconn_protocol::{
    BoxStream, Connector, Packet, Scope, ServerEndpoint, UdpSession, copy_bidirectional,
    from_server, pool::Pool, queue,
};
use std::{
    io,
    net::{TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, IntoRawFd},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

const ADDRESS: &str = "192.0.2.1";
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const BRIDGE_ACCEPT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_STRAY_PEERS: usize = 16;

pub(crate) fn resolver_rules(host: &str) -> String {
    format!("MAP {host} {ADDRESS}, MAP * ~NOTFOUND")
}

fn accept_loopback_peer(
    listener: &TcpListener,
    expected: std::net::SocketAddr,
) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + BRIDGE_ACCEPT_TIMEOUT;
    let mut stray = 0usize;
    loop {
        match listener.accept() {
            Ok((local, peer)) if peer == expected => return Ok(local),
            Ok((_stray, _)) => {
                stray += 1;
                if stray >= MAX_STRAY_PEERS {
                    bail!("unexpected Cronet bridge peer limit exceeded");
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    bail!("timed out accepting Cronet loopback bridge");
                }
                let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single-element stack struct and `listener`
                // stays open throughout this synchronous `poll` call.
                let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if ready < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err.into());
                }
                if ready == 0 {
                    bail!("timed out accepting Cronet loopback bridge");
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub(crate) fn hooks(
    carrier: Arc<dyn Connector>,
    endpoint: ServerEndpoint,
    scope: Scope,
    quic: bool,
    host: &str,
) -> NetworkHooks {
    let runtime = Handle::current();
    let port = endpoint.address.port();
    let allowed_ip = host
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string());
    let allowed = move |address: &str, requested_port| {
        requested_port == port && (address == ADDRESS || allowed_ip.as_deref() == Some(address))
    };
    let tcp_carrier = carrier.clone();
    let tcp_endpoint = endpoint.clone();
    let tcp_scope = scope.clone();
    let tcp_runtime = runtime.clone();
    let tcp_allowed = allowed.clone();

    NetworkHooks::default().tcp_dialer(move |address, port| {
        let result = (|| -> Result<i32> {
            ensure!(!quic && tcp_allowed(address, port), "unexpected Cronet TCP destination");
            // Real TCP sockets support Chromium's socket options. Both ends
            // remain on loopback; only the carrier can reach the proxy server.
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let native = TcpStream::connect(listener.local_addr()?)?;
            let local = accept_loopback_peer(&listener, native.local_addr()?)?;
            native.set_nodelay(true)?;
            local.set_nodelay(true)?;
            local.set_nonblocking(true)?;
            let _enter = tcp_runtime.enter();
            let mut local: BoxStream = Box::pin(tokio::net::TcpStream::from_std(local)?);
            let carrier = tcp_carrier.clone();
            let endpoint = tcp_endpoint.clone();
            let connection = tcp_scope.child();
            let work_scope = connection.clone();

            connection.spawn(async move {
                let target = endpoint.target(carrier.capabilities()).await?;
                let mut remote = carrier.tcp_scoped(target, work_scope).await?;
                copy_bidirectional(&mut local, &mut remote).await?;
                Ok(())
            })?;
            // Cronet now owns this descriptor; the relay owns its other end.
            Ok(native.into_raw_fd())
        })();
        match result {
            Ok(fd) => fd,
            Err(error) => {
                tracing::debug!(%error, "Cronet carrier TCP setup failed");
                -104 // Chromium ERR_CONNECTION_FAILED.
            }
        }
    }).udp_dialer(move |address, port| {
        let result = (|| -> Result<UdpDialResult> {
            ensure!(quic && allowed(address, port), "unexpected Cronet UDP destination");
            let native = UdpSocket::bind("127.0.0.1:0")?;
            let local = UdpSocket::bind("127.0.0.1:0")?;
            native.connect(local.local_addr()?)?;
            local.connect(native.local_addr()?)?;
            local.set_nonblocking(true)?;
            let local_address = native.local_addr()?;
            let _enter = runtime.enter();
            let local = tokio::net::UdpSocket::from_std(local)?;
            let carrier = carrier.clone();
            let endpoint = endpoint.clone();
            let connection = scope.child();
            let work_scope = connection.clone();

            connection.spawn(async move {
                let lifetime = UdpSession::new(work_scope.clone(), UDP_IDLE_TIMEOUT);
                let activity = lifetime.activity();
                lifetime
                    .run(async move {
                        let target = endpoint.target(carrier.capabilities()).await?;
                        let mut remote = carrier.udp_scoped(target.clone(), work_scope).await?;
                        let mut buffer = vec![0; 65536];
                        let mut batch = Vec::with_capacity(32);
                        let pool = Pool::shared();
                        loop {
                            tokio::select! {
                                result = local.recv(&mut buffer) => {
                                    let n = match result {
                                        Ok(n) => n,
                                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                                            return Ok(());
                                        }
                                        Err(error) => return Err(error.into()),
                                    };
                                    activity.record();
                                    if matches!(
                                        remote.tx.try_send(Packet {
                                            target: target.clone(),
                                            payload: pool.copy(&buffer[..n]),
                                        }),
                                        Err(queue::Error::Closed)
                                    ) {
                                        return Ok(());
                                    }
                                }
                                count = remote.rx.recv_many(&mut batch, 32) => {
                                    if count == 0 {
                                        return Ok(());
                                    }
                                    for packet in batch.drain(..) {
                                        if from_server(&target, &packet.target) {
                                            activity.record();
                                            match local.send(&packet.payload).await {
                                                Ok(n) if n == packet.payload.len() => {}
                                                Ok(_) => {
                                                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                                                }
                                                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                                                    return Ok(());
                                                }
                                                Err(error) => return Err(error.into()),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    })
                    .await
            })?;
            Ok(UdpDialResult {
                fd: native.into_raw_fd(),
                local_address: local_address.ip().to_string(),
                local_port: local_address.port(),
            })
        })();
        result.unwrap_or_else(|error| {
            tracing::debug!(%error, "Cronet carrier UDP setup failed");
            UdpDialResult { fd: -104, local_address: String::new(), local_port: 0 }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_bridge_rejects_stray_peer_and_accepts_expected_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let _stray = TcpStream::connect(addr).unwrap();
        let native = TcpStream::connect(addr).unwrap();
        let accepted = accept_loopback_peer(&listener, native.local_addr().unwrap()).unwrap();
        assert_eq!(accepted.peer_addr().unwrap(), native.local_addr().unwrap());
    }
}
