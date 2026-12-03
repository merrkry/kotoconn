use crate::{Client, Server, stream, tls, wire};
use anyhow::Result;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use kotoconn_config::{
    Hysteria2InboundConfig, Hysteria2OutboundConfig, TlsClientConfig, TlsServerConfig,
};
use kotoconn_protocol::{
    self as p, BoundServer, Capabilities, Connector, Datagram, Endpoint, OutboundAdapter as _,
    Packet, Resolver, Scope, Server as _, ServerContext, ServerEndpoint,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Handler(Arc<AtomicUsize>);

impl p::InboundHandler for Handler {
    fn tcp(
        &self,
        _: std::net::SocketAddr,
        _: Endpoint,
        mut stream: p::BoxStream,
        _: Scope,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.0.fetch_add(1, Ordering::SeqCst);
            stream.write_all(b"hello").await?;
            stream.shutdown().await?;
            Ok(())
        })
    }

    fn udp(&self, _: std::net::SocketAddr, _: p::Datagram) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { anyhow::bail!("unexpected UDP session") })
    }
}

async fn auth(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    uri: &str,
    password: &str,
) -> Result<http::Response<()>> {
    let mut request = sender
        .send_request(
            http::Request::post(uri)
                .header("Hysteria-Auth", password)
                .header("Hysteria-CC-RX", "0")
                .body(())?,
        )
        .await?;
    request.finish().await?;
    Ok(request.recv_response().await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_authentication_gates_proxying_and_stalled_streams_do_not_block_admission()
-> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let server = Server::new(&Hysteria2InboundConfig {
            listen: "127.0.0.1:0".parse()?,
            password: "secret".into(),
            tls: TlsServerConfig {
                certificate: certificate.cert.pem(),
                private_key: certificate.signing_key.serialize_pem().into(),
            },
            obfs_password: None,
        })?;
        let scope = Scope::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let BoundServer { local_addr, run } = server
            .bind(
                "127.0.0.1:0".parse()?,
                ServerContext {
                    handler: Arc::new(Handler(calls.clone())),
                    scope: scope.clone(),
                    stopping: Default::default(),
                    udp_idle_timeout: Duration::from_secs(30),
                    handshake_timeout: kotoconn_protocol::HANDSHAKE_TIMEOUT,
                },
            )
            .await?;
        scope.spawn(run)?;
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(tls::client(&Hysteria2OutboundConfig {
            server: p::target(local_addr),
            password: "secret".into(),
            tls: Some(TlsClientConfig {
                server_name: Some("localhost".into()),
                certificate: Some(certificate.cert.pem()),
            }),
            obfs_password: None,
        })?);
        let connection = endpoint.connect(local_addr, "localhost")?.await?;
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
        scope.spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            Ok(())
        })?;

        let mut unauthorized = stream::open(&connection).await?;
        wire::request(&mut unauthorized, &p::target(local_addr)).await?;
        assert!(wire::read_response(&mut unauthorized).await.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            auth(&mut sender, "https://hysteria/auth", "wrong")
                .await?
                .status(),
            404
        );
        assert_eq!(
            auth(&mut sender, "https://example.test/auth", "secret")
                .await?
                .status(),
            404
        );
        let response = auth(&mut sender, "https://hysteria/auth", "secret").await?;
        assert_eq!(response.status().as_u16(), 233);
        assert_eq!(response.headers()["Hysteria-CC-RX"], "auto");
        assert_eq!(response.headers()["Hysteria-UDP"], "true");

        // One partial frame type must not hold up another bidirectional stream.
        let mut stalled = stream::open(&connection).await?;
        stalled.write_all(&[0x40]).await?;
        let mut accepted = stream::open(&connection).await?;
        wire::request(&mut accepted, &p::target(local_addr)).await?;
        wire::read_response(&mut accepted).await?;
        let mut greeting = [0; 5];
        accepted.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // HTTP/3 continues handling requests after native TCP streams were used.
        assert_eq!(
            auth(&mut sender, "https://hysteria/unknown", "secret")
                .await?
                .status(),
            404
        );
        assert_eq!(
            auth(&mut sender, "https://hysteria/auth", "secret")
                .await?
                .status()
                .as_u16(),
            233
        );
        connection.close(0u32.into(), b"");
        scope.close();
        scope.wait().await;
        endpoint.wait_idle().await;
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn early_auth_response_accepts_only_success_with_a_clean_request_stop() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        for (status, code, accepted) in [
            (233, h3::error::Code::H3_NO_ERROR, true),
            (404, h3::error::Code::H3_NO_ERROR, false),
            (233, h3::error::Code::H3_REQUEST_REJECTED, false),
        ] {
            let scope = Scope::new();
            let server = quinn::Endpoint::server(
                tls::server(&Hysteria2InboundConfig {
                    listen: "127.0.0.1:0".parse()?,
                    password: "secret".into(),
                    tls: TlsServerConfig {
                        certificate: certificate.cert.pem(),
                        private_key: certificate.signing_key.serialize_pem().into(),
                    },
                    obfs_password: None,
                })?,
                "127.0.0.1:0".parse()?,
            )?;
            let address = server.local_addr()?;
            let accepting = server.clone();
            scope.spawn(async move {
                let connection = accepting.accept().await.unwrap().await?;
                let mut http = h3::server::builder()
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection.clone()))
                    .await?;
                let (_, mut response) = http.accept().await?.unwrap().resolve_request().await?;
                response.stop_sending(code);
                response
                    .send_response(http::Response::builder().status(status).body(())?)
                    .await?;
                response.finish().await?;
                connection.closed().await;
                Ok(())
            })?;

            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
            endpoint.set_default_client_config(tls::client(&Hysteria2OutboundConfig {
                server: p::target(address),
                password: "secret".into(),
                tls: Some(TlsClientConfig {
                    server_name: Some("localhost".into()),
                    certificate: Some(certificate.cert.pem()),
                }),
                obfs_password: None,
            })?);
            let connection = endpoint.connect(address, "localhost")?.await?;
            let (mut driver, mut sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
            scope.spawn(async move {
                let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                Ok(())
            })?;
            let auth = sender
                .send_request(http::Request::post("https://hysteria/auth").body(())?)
                .await?;

            // Observe receipt of STOP_SENDING before finishing the request.
            // This forces the race without relying on a delay or packet timing.
            while connection.stats().frame_rx.stop_sending == 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                crate::client::authentication_response(auth).await.is_ok(),
                accepted
            );

            connection.close(0u32.into(), b"");
            scope.close();
            scope.wait().await;
            server.close(0u32.into(), b"");
            endpoint.close(0u32.into(), b"");
            server.wait_idle().await;
            endpoint.wait_idle().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

struct NoopResolver;

impl Resolver for NoopResolver {
    fn resolve(&self, _: String) -> BoxFuture<'_, Result<Vec<std::net::IpAddr>>> {
        Box::pin(async { anyhow::bail!("unexpected DNS resolution") })
    }
}

struct LoopbackCarrier {
    scope: Scope,
    dials: Arc<AtomicUsize>,
}

impl Connector for LoopbackCarrier {
    fn capabilities(&self) -> Capabilities {
        Capabilities::BOTH
    }

    fn scope(&self) -> &Scope {
        &self.scope
    }

    fn tcp_scoped(&self, _: Endpoint, _: Scope) -> BoxFuture<'_, Result<p::BoxStream>> {
        Box::pin(async { anyhow::bail!("unexpected TCP carrier dial") })
    }

    fn udp_scoped(&self, _: Endpoint, caller: Scope) -> BoxFuture<'_, Result<Datagram>> {
        let dials = self.dials.clone();
        let scope = self.scope.child().tracked_by(&caller);
        Box::pin(async move {
            dials.fetch_add(1, Ordering::SeqCst);
            let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
            let (datagram, driver) = p::packet_pair(scope.clone());
            let parts = driver.into_parts();
            let mut outbound = parts.rx;
            let inbound = parts.tx;
            let close = parts.close;
            let send_socket = socket.clone();
            let recv_socket = socket;
            scope.spawn(async move {
                let _close = close;
                let mut buf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        packet = outbound.recv() => {
                            let Some(packet) = packet else { return Ok(()); };
                            let target = p::socket_addr(&packet.target)?;
                            send_socket.send_to(&packet.payload, target).await?;
                        }
                        received = recv_socket.recv_from(&mut buf) => {
                            let (len, peer) = received?;
                            if inbound.send(Packet {
                                target: p::target(peer),
                                payload: Bytes::copy_from_slice(&buf[..len]),
                            }).await.is_err() {
                                return Ok(());
                            }
                        }
                    }
                }
            })?;
            Ok(datagram)
        })
    }
}

async fn start_test_server() -> Result<(std::net::SocketAddr, String, Scope, Arc<AtomicUsize>)> {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_pem = certificate.cert.pem();
    let server = Server::new(&Hysteria2InboundConfig {
        listen: "127.0.0.1:0".parse()?,
        password: "secret".into(),
        tls: TlsServerConfig {
            certificate: cert_pem.clone(),
            private_key: certificate.signing_key.serialize_pem().into(),
        },
        obfs_password: None,
    })?;
    let scope = Scope::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let BoundServer { local_addr, run } = server
        .bind(
            "127.0.0.1:0".parse()?,
            ServerContext {
                handler: Arc::new(Handler(calls.clone())),
                scope: scope.clone(),
                stopping: Default::default(),
                udp_idle_timeout: Duration::from_secs(30),
                handshake_timeout: kotoconn_protocol::HANDSHAKE_TIMEOUT,
            },
        )
        .await?;
    scope.spawn(run)?;
    Ok((local_addr, cert_pem, scope, calls))
}

fn test_client(
    local_addr: std::net::SocketAddr,
    cert_pem: &str,
    carrier_scope: Scope,
    dials: Arc<AtomicUsize>,
) -> Result<Client> {
    let options = Hysteria2OutboundConfig {
        server: p::target(local_addr),
        password: "secret".into(),
        tls: Some(TlsClientConfig {
            server_name: Some("localhost".into()),
            certificate: Some(cert_pem.to_owned()),
        }),
        obfs_password: None,
    };
    Client::new(
        ServerEndpoint {
            address: p::target(local_addr),
            resolver: Arc::new(NoopResolver),
        },
        Arc::new(LoopbackCarrier {
            scope: carrier_scope,
            dials,
        }),
        &options,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_drain_waits_for_active_stream_then_retires_session() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (local_addr, cert_pem, server_scope, _calls) = start_test_server().await?;

        // Drain while a stream is active keeps that stream alive, then retires
        // the QUIC session immediately once the stream drops.
        let active_scope = Scope::new();
        let active_dials = Arc::new(AtomicUsize::new(0));
        let active_client = test_client(
            local_addr,
            &cert_pem,
            active_scope.clone(),
            active_dials.clone(),
        )?;
        let mut stream = active_client
            .tcp(p::target(local_addr), Scope::new())
            .await?;
        active_client.drain();
        let mut greeting = [0u8; 5];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        drop(stream);
        active_scope.wait().await;
        assert_eq!(active_dials.load(Ordering::SeqCst), 1);

        server_scope.close();
        server_scope.wait().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_retires_cached_session_on_idle_timeout() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (local_addr, cert_pem, server_scope, calls) = start_test_server().await?;
        let carrier_scope = Scope::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let mut client = test_client(local_addr, &cert_pem, carrier_scope.clone(), dials.clone())?;
        client.set_idle_timeout(Duration::from_millis(50));

        let mut first = client.tcp(p::target(local_addr), Scope::new()).await?;
        let mut greeting = [0u8; 5];
        first.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        drop(first);

        // Observe the idle session closing via carrier scope completion.
        carrier_scope.wait().await;
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        let mut second = client.tcp(p::target(local_addr), Scope::new()).await?;
        second.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        drop(second);
        assert_eq!(dials.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        client.drain();
        carrier_scope.wait().await;
        server_scope.close();
        server_scope.wait().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_connect_survives_single_waiter_cancellation_and_fans_out_failures() -> Result<()>
{
    struct GatedCarrier {
        inner: LoopbackCarrier,
        started: tokio::sync::Notify,
        release: tokio_util::sync::CancellationToken,
        fail: bool,
    }

    impl Connector for GatedCarrier {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        fn scope(&self) -> &Scope {
            self.inner.scope()
        }
        fn tcp_scoped(
            &self,
            target: Endpoint,
            caller: Scope,
        ) -> BoxFuture<'_, Result<p::BoxStream>> {
            self.inner.tcp_scoped(target, caller)
        }
        fn udp_scoped(&self, _target: Endpoint, caller: Scope) -> BoxFuture<'_, Result<Datagram>> {
            Box::pin(async move {
                self.inner.dials.fetch_add(1, Ordering::SeqCst);
                self.started.notify_waiters();
                self.release.cancelled().await;
                if self.fail {
                    anyhow::bail!("carrier refused UDP");
                }
                let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
                let scope = self.inner.scope.child().tracked_by(&caller);
                let (datagram, driver) = p::packet_pair(scope.clone());
                let parts = driver.into_parts();
                let mut outbound = parts.rx;
                let inbound = parts.tx;
                let close = parts.close;
                let send_socket = socket.clone();
                let recv_socket = socket;
                scope.spawn(async move {
                    let _close = close;
                    let mut buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            packet = outbound.recv() => {
                                let Some(packet) = packet else { return Ok(()); };
                                let target = p::socket_addr(&packet.target)?;
                                send_socket.send_to(&packet.payload, target).await?;
                            }
                            received = recv_socket.recv_from(&mut buf) => {
                                let (len, peer) = received?;
                                if inbound.send(Packet {
                                    target: p::target(peer),
                                    payload: Bytes::copy_from_slice(&buf[..len]),
                                }).await.is_err() {
                                    return Ok(());
                                }
                            }
                        }
                    }
                })?;
                Ok(datagram)
            })
        }
    }

    tokio::time::timeout(Duration::from_secs(20), async {
        let (local_addr, cert_pem, server_scope, _calls) = start_test_server().await?;

        // 1. Two concurrent callers share one connect(); cancelling the first must not abort the second.
        let carrier_scope = Scope::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let release = tokio_util::sync::CancellationToken::new();
        let carrier = Arc::new(GatedCarrier {
            inner: LoopbackCarrier {
                scope: carrier_scope.clone(),
                dials: dials.clone(),
            },
            started: tokio::sync::Notify::new(),
            release: release.clone(),
            fail: false,
        });
        let options = Hysteria2OutboundConfig {
            server: p::target(local_addr),
            password: "secret".into(),
            tls: Some(TlsClientConfig {
                server_name: Some("localhost".into()),
                certificate: Some(cert_pem.clone()),
            }),
            obfs_password: None,
        };
        let client = Arc::new(Client::new(
            ServerEndpoint {
                address: p::target(local_addr),
                resolver: Arc::new(NoopResolver),
            },
            carrier.clone(),
            &options,
        )?);

        let notified = carrier.started.notified();
        let scope1 = Scope::new();
        let c1 = client.clone();
        let s1 = scope1.clone();
        let t1 = tokio::spawn(async move { c1.tcp(p::target(local_addr), s1).await });
        notified.await;

        let mut t2 = Box::pin(client.tcp(p::target(local_addr), Scope::new()));
        assert!(futures_util::poll!(&mut t2).is_pending());

        scope1.close();
        assert!(t1.await?.is_err());

        release.cancel();
        let mut stream2 = t2.await?;
        let mut greeting = [0u8; 5];
        stream2.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        drop(stream2);
        client.drain();
        carrier_scope.wait().await;

        // 2. Concurrent callers waiting on a failing connect() all fail from a single attempt.
        let fail_scope = Scope::new();
        let fail_dials = Arc::new(AtomicUsize::new(0));
        let fail_release = tokio_util::sync::CancellationToken::new();
        let fail_carrier = Arc::new(GatedCarrier {
            inner: LoopbackCarrier {
                scope: fail_scope.clone(),
                dials: fail_dials.clone(),
            },
            started: tokio::sync::Notify::new(),
            release: fail_release.clone(),
            fail: true,
        });
        let fail_client = Arc::new(Client::new(
            ServerEndpoint {
                address: p::target(local_addr),
                resolver: Arc::new(NoopResolver),
            },
            fail_carrier.clone(),
            &options,
        )?);

        let notified = fail_carrier.started.notified();
        let fc1 = fail_client.clone();
        let f1 = tokio::spawn(async move { fc1.tcp(p::target(local_addr), Scope::new()).await });
        notified.await;
        let mut f2 = Box::pin(fail_client.tcp(p::target(local_addr), Scope::new()));
        assert!(futures_util::poll!(&mut f2).is_pending());
        fail_release.cancel();

        assert!(f1.await?.is_err());
        assert!(f2.await.is_err());
        assert_eq!(fail_dials.load(Ordering::SeqCst), 1);

        server_scope.close();
        server_scope.wait().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_drain_finishes_active_tcp_and_udp_and_rejects_new_sessions() -> Result<()> {
    struct DrainHandler {
        tcp_release: tokio_util::sync::CancellationToken,
        udp_admitted: tokio::sync::mpsc::UnboundedSender<()>,
    }

    impl p::InboundHandler for DrainHandler {
        fn tcp(
            &self,
            _: std::net::SocketAddr,
            _: Endpoint,
            mut stream: p::BoxStream,
            _: Scope,
        ) -> BoxFuture<'_, Result<()>> {
            let release = self.tcp_release.clone();
            Box::pin(async move {
                stream.write_all(b"hi").await?;
                release.cancelled().await;
                stream.write_all(b"bye").await?;
                stream.shutdown().await?;
                let _ = stream.read(&mut [0]).await;
                Ok(())
            })
        }

        fn udp(&self, _: std::net::SocketAddr, mut packets: Datagram) -> BoxFuture<'_, Result<()>> {
            let admitted = self.udp_admitted.clone();
            Box::pin(async move {
                let _ = admitted.send(());
                while let Some(packet) = packets.rx.recv().await {
                    let done = packet.payload.as_ref() == b"done";
                    packets.tx.send(packet).await?;
                    if done {
                        break;
                    }
                }
                Ok(())
            })
        }
    }

    tokio::time::timeout(Duration::from_secs(20), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert_pem = certificate.cert.pem();
        let server = Server::new(&Hysteria2InboundConfig {
            listen: "127.0.0.1:0".parse()?,
            password: "secret".into(),
            tls: TlsServerConfig {
                certificate: cert_pem.clone(),
                private_key: certificate.signing_key.serialize_pem().into(),
            },
            obfs_password: None,
        })?;
        let server_scope = Scope::new();
        let stopping = tokio_util::sync::CancellationToken::new();
        let tcp_release = tokio_util::sync::CancellationToken::new();
        let (udp_tx, mut udp_rx) = tokio::sync::mpsc::unbounded_channel();
        let BoundServer { local_addr, run } = server
            .bind(
                "127.0.0.1:0".parse()?,
                ServerContext {
                    handler: Arc::new(DrainHandler {
                        tcp_release: tcp_release.clone(),
                        udp_admitted: udp_tx,
                    }),
                    scope: server_scope.clone(),
                    stopping: stopping.clone(),
                    udp_idle_timeout: Duration::from_secs(30),
                    handshake_timeout: kotoconn_protocol::HANDSHAKE_TIMEOUT,
                },
            )
            .await?;
        let server_run = tokio::spawn(run);

        let carrier_scope = Scope::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let client = test_client(local_addr, &cert_pem, carrier_scope.clone(), dials)?;

        let mut tcp = client.tcp(p::target(local_addr), Scope::new()).await?;
        let mut hi = [0u8; 2];
        tcp.read_exact(&mut hi).await?;
        assert_eq!(&hi, b"hi");

        let dest = Endpoint::Domain {
            name: "example.com".into(),
            port: 53,
        };
        let mut udp1 = client.udp(dest.clone(), Scope::new()).await?;
        udp1.tx
            .send(Packet {
                target: dest.clone(),
                payload: Bytes::from_static(b"first"),
            })
            .await?;
        assert_eq!(udp1.rx.recv().await.unwrap().payload.as_ref(), b"first");
        assert!(udp_rx.recv().await.is_some());

        // Start draining: existing TCP must continue, new UDP must not be admitted,
        // and idle UDP sessions must not stall drain for 30s.
        stopping.cancel();

        let udp2 = client.udp(dest.clone(), Scope::new()).await?;
        udp2.tx
            .send(Packet {
                target: dest,
                payload: Bytes::from_static(b"rejected"),
            })
            .await?;

        tcp_release.cancel();
        let mut bye = [0u8; 3];
        tcp.read_exact(&mut bye).await?;
        assert_eq!(&bye, b"bye");

        drop(tcp);
        drop(udp1);
        drop(udp2);
        client.drain();

        server_run.await??;
        server_scope.wait().await;
        carrier_scope.wait().await;
        assert!(udp_rx.try_recv().is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn salamander_fragmented_udp_and_burst_tcp_opens_succeed() -> Result<()> {
    struct EchoHandler;
    impl p::InboundHandler for EchoHandler {
        fn tcp(
            &self,
            _: std::net::SocketAddr,
            _: Endpoint,
            mut stream: p::BoxStream,
            _: Scope,
        ) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                let mut buf = [0u8; 32];
                let n = stream.read(&mut buf).await?;
                stream.write_all(&buf[..n]).await?;
                stream.shutdown().await?;
                Ok(())
            })
        }

        fn udp(&self, _: std::net::SocketAddr, mut packets: Datagram) -> BoxFuture<'_, Result<()>> {
            Box::pin(async move {
                while let Some(packet) = packets.rx.recv().await {
                    packets.tx.send(packet).await?;
                }
                Ok(())
            })
        }
    }

    tokio::time::timeout(Duration::from_secs(20), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let obfs = Some("salamander-secret".into());
        let server_cfg = Hysteria2InboundConfig {
            listen: "127.0.0.1:0".parse()?,
            password: "secret".into(),
            tls: kotoconn_config::TlsServerConfig {
                certificate: cert.cert.pem(),
                private_key: cert.signing_key.serialize_pem().into(),
            },
            obfs_password: obfs.clone(),
        };
        let server = Server::new(&server_cfg)?;
        let server_scope = Scope::new();
        let stopping = tokio_util::sync::CancellationToken::new();
        let bound = p::Server::bind(
            &server,
            "127.0.0.1:0".parse()?,
            ServerContext {
                handler: Arc::new(EchoHandler),
                scope: server_scope.clone(),
                stopping: stopping.clone(),
                udp_idle_timeout: Duration::from_secs(30),
                handshake_timeout: p::HANDSHAKE_TIMEOUT,
            },
        )
        .await?;
        let addr = bound.local_addr;
        let server_run = tokio::spawn(bound.run);

        let carrier_scope = Scope::new();
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = Arc::new(LoopbackCarrier {
            scope: carrier_scope.clone(),
            dials,
        });
        let client = Arc::new(Client::new(
            ServerEndpoint {
                address: p::target(addr),
                resolver: Arc::new(NoopResolver),
            },
            carrier,
            &Hysteria2OutboundConfig {
                server: p::target(addr),
                password: "secret".into(),
                tls: Some(kotoconn_config::TlsClientConfig {
                    server_name: Some("localhost".into()),
                    certificate: Some(cert.cert.pem()),
                }),
                obfs_password: obfs,
            },
        )?);

        // Fragmented UDP over Salamander (payload > QUIC datagram MTU).
        let dest = Endpoint::Domain {
            name: "echo.example".into(),
            port: 53,
        };
        let udp_scope = Scope::new();
        let mut assoc = client.udp(dest.clone(), udp_scope.clone()).await?;
        let big_payload = Bytes::from(vec![0x5cu8; 8192]);
        assoc
            .tx
            .send(Packet {
                target: dest.clone(),
                payload: big_payload.clone(),
            })
            .await?;
        let reply = assoc.rx.recv().await.unwrap();
        assert_eq!(reply.target, dest);
        assert_eq!(reply.payload, big_payload);
        udp_scope.close();
        drop(assoc);

        // Burst of 80 concurrent TCP opens (> old 64 channel capacity) must all succeed.
        let mut opens = Vec::with_capacity(80);
        for i in 0..80usize {
            let client = client.clone();
            opens.push(tokio::spawn(async move {
                let mut stream = client.tcp(p::target(addr), Scope::new()).await?;
                let msg = format!("msg-{i:03}");
                stream.write_all(msg.as_bytes()).await?;
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await?;
                assert_eq!(buf, msg.as_bytes());
                Ok::<_, anyhow::Error>(())
            }));
        }
        for task in opens {
            task.await??;
        }

        client.drain();
        stopping.cancel();
        server_run.await??;
        server_scope.wait().await;
        carrier_scope.wait().await;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}
