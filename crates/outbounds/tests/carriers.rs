use anyhow::{Result, bail};
use futures_util::future::BoxFuture;
use kotoconn_config::*;
use kotoconn_outbounds::{Outbound, System, SystemResolver};
use kotoconn_protocol::*;
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::io::AsyncReadExt;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";

/// Records each connection request and fails it without I/O.
struct Recording {
    scope: Scope,
    capabilities: Capabilities,
    requests: Mutex<Vec<Endpoint>>,
}

impl Recording {
    fn new(domain_targets: bool) -> Arc<Self> {
        Arc::new(Self {
            scope: Scope::new(),
            capabilities: Capabilities {
                domain_targets,
                ..Capabilities::BOTH
            },
            requests: Mutex::new(Vec::new()),
        })
    }

    fn record(&self, target: Endpoint) {
        self.requests.lock().unwrap().push(target);
    }
}

impl Connector for Recording {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn scope(&self) -> &Scope {
        &self.scope
    }

    fn tcp_scoped(&self, target: Endpoint, _: Scope) -> BoxFuture<'_, Result<BoxStream>> {
        self.record(target);
        Box::pin(async { bail!("recorded") })
    }

    fn udp_scoped(&self, target: Endpoint, _: Scope) -> BoxFuture<'_, Result<Datagram>> {
        self.record(target);
        Box::pin(async { bail!("recorded") })
    }
}

struct Counting(AtomicUsize);

impl Resolver for Counting {
    fn resolve(&self, _: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(vec!["192.0.2.7".parse()?]) })
    }
}

/// Connection setup runs in the stream's own task, so a setup failure can
/// instead end the stream before its first byte.
async fn failed_tcp(client: &Outbound, target: Endpoint) {
    if let Ok(mut stream) = client.tcp(target).await {
        assert!(!matches!(stream.read(&mut [0]).await, Ok(1)));
    }
}

fn server() -> Endpoint {
    Endpoint::Domain {
        name: "proxy.test".into(),
        port: 443,
    }
}

fn outbounds() -> [OutboundProtocol; 5] {
    [
        OutboundProtocol::Http(HttpOutboundConfig { server: server() }),
        OutboundProtocol::Socks5(Socks5OutboundConfig { server: server() }),
        OutboundProtocol::Shadowsocks2022(Shadowsocks2022OutboundConfig {
            server: server(),
            password: KEY.into(),
        }),
        OutboundProtocol::AnyTls(AnyTlsOutboundConfig {
            server: server(),
            password: KEY.into(),
            tls: TlsClientConfig {
                server_name: None,
                certificate: None,
            },
            idle_session_timeout: None,
        }),
        OutboundProtocol::Hysteria2(Hysteria2OutboundConfig {
            server: server(),
            password: KEY.into(),
            server_name: None,
            ca_certificate: None,
            obfs_password: None,
        }),
    ]
}

#[tokio::test]
async fn server_names_are_resolved_only_for_carriers_that_require_ip_targets() {
    for domain_targets in [true, false] {
        for outbound in outbounds() {
            let name = format!("{outbound:?}");
            let carrier = Recording::new(domain_targets);
            let resolver = Arc::new(Counting(AtomicUsize::new(0)));
            let client = Outbound::new(outbound, carrier.clone(), resolver.clone()).unwrap();
            assert!(client.capabilities().domain_targets, "{name}");

            let destination = target("198.51.100.1:80".parse().unwrap());
            failed_tcp(&client, destination).await;

            let expected = if domain_targets {
                server()
            } else {
                target("192.0.2.7:443".parse().unwrap())
            };
            assert_eq!(carrier.requests.lock().unwrap()[0], expected, "{name}");
            assert_eq!(
                resolver.0.load(Ordering::SeqCst),
                usize::from(!domain_targets),
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn domain_targets_pass_through_direct_only_when_its_carrier_accepts_them() {
    let destination = Endpoint::Domain {
        name: "destination.test".into(),
        port: 80,
    };
    let direct = || OutboundProtocol::Direct(DirectOutboundConfig {});

    let host = Outbound::new(
        direct(),
        Arc::new(System::new(Scope::new(), Default::default()).unwrap()),
        Arc::new(SystemResolver),
    )
    .unwrap();
    assert!(!host.capabilities().domain_targets);
    for result in [
        host.tcp(destination.clone()).await.err(),
        host.udp(destination.clone()).await.err(),
    ] {
        let error = result.unwrap().to_string();
        assert!(
            error.contains("carrier lacks required capabilities"),
            "{error}"
        );
    }

    let carrier = Recording::new(false);
    let socks = Outbound::new(
        OutboundProtocol::Socks5(Socks5OutboundConfig {
            server: target("192.0.2.1:1080".parse().unwrap()),
        }),
        carrier.clone(),
        Arc::new(SystemResolver),
    )
    .unwrap();
    let proxied = Outbound::new(direct(), Arc::new(socks), Arc::new(SystemResolver)).unwrap();
    assert!(proxied.capabilities().domain_targets);
    failed_tcp(&proxied, destination).await;
    assert_eq!(
        *carrier.requests.lock().unwrap(),
        [target("192.0.2.1:1080".parse().unwrap())]
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn host_network_options_apply_to_every_socket_kind() {
    let destination = target("127.0.0.1:9".parse().unwrap());
    let missing = System::new(
        Scope::new(),
        HostNetworkConfig {
            mark: None,
            interface: Some("kotoconn-none".into()),
        },
    )
    .unwrap();

    // Binding to a missing interface fails, so each path must have applied it.
    let errors = [
        missing.tcp(destination.clone()).await.err(),
        missing.udp(destination.clone()).await.err(),
        missing
            .udp_native_scoped(destination, Scope::new())
            .await
            .err(),
    ];
    for error in errors {
        let error = error.unwrap();
        let error = error.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::ENODEV), "{error}");
    }

    for interface in ["", "sixteen-bytes-xx", "nul\0"] {
        let options = HostNetworkConfig {
            mark: None,
            interface: Some(interface.into()),
        };
        assert!(System::new(Scope::new(), options).is_err(), "{interface:?}");
    }
}

// A carrier can be another open outbound, so rejected options must leave no work on it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn rejected_options_leave_no_work_on_the_carrier() {
    let scope = Scope::new();
    let result = Outbound::new(
        OutboundProtocol::Naive(NaiveOutboundConfig {
            server: target("127.0.0.1:443".parse().unwrap()),
            username: String::new(),
            password: "password".into(),
            server_name: None,
            certificate: None,
            quic: None,
        }),
        Arc::new(System::new(scope.clone(), Default::default()).unwrap()),
        Arc::new(SystemResolver),
    );
    assert!(result.is_err());

    let released = tokio::select! {
        biased;
        _ = scope.wait() => true,
        _ = std::future::ready(()) => false,
    };
    assert!(released, "rejected options left work on the carrier");
}

#[tokio::test]
async fn direct_tcp_respects_single_and_nested_control_cancellation() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let destination = target(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut accepted = Vec::new();
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            accepted.push(socket);
        }
        accepted
    });

    let root = Scope::new();
    let system = Arc::new(System::new(root.clone(), Default::default()).unwrap());
    let middle = Arc::new(
        Outbound::new(
            OutboundProtocol::Direct(DirectOutboundConfig {}),
            system,
            Arc::new(SystemResolver),
        )
        .unwrap(),
    );
    let leaf = Outbound::new(
        OutboundProtocol::Direct(DirectOutboundConfig {}),
        middle.clone(),
        Arc::new(SystemResolver),
    )
    .unwrap();

    let caller = Scope::new();
    let mut leaf_stream = leaf
        .tcp_scoped(destination.clone(), caller.clone())
        .await
        .unwrap();
    let mut sibling_stream = middle
        .tcp_scoped(destination, caller.clone())
        .await
        .unwrap();
    // Single-hop Direct(System) adopts its own TCP connection scope directly.
    assert!(sibling_stream.scope().is_some_and(|scope| {
        middle
            .control(TransportProtocol::Tcp)
            .is_strict_ancestor_of(scope)
    }));

    let mut peers = server.await.unwrap();
    leaf_stream.write_all(b"leaf").await.unwrap();
    let mut buf = [0u8; 4];
    peers[0].read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"leaf");

    // Closing leaf's TCP scope must revoke leaf's stream without affecting middle's sibling.
    let leaf_tcp = leaf.control(TransportProtocol::Tcp);
    leaf_tcp.close();
    leaf_tcp.wait().await;
    assert_eq!(peers[0].read(&mut [0]).await.unwrap(), 0);
    assert_eq!(leaf_stream.read(&mut [0]).await.unwrap(), 0);

    sibling_stream.write_all(b"keep").await.unwrap();
    peers[1].read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"keep");
    assert!(!middle.control(TransportProtocol::Tcp).is_closed());

    drop(sibling_stream);
    caller.wait().await;
    root.close();
    root.wait().await;
}

#[tokio::test]
async fn dropping_one_system_connection_keeps_shared_caller_scope_and_siblings_alive() {
    use std::{future::poll_fn, time::Duration};
    use tokio::io::AsyncWriteExt;

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_dest = target(listener.local_addr().unwrap());
        let tcp_server = tokio::spawn(async move {
            let (mut a, _) = listener.accept().await.unwrap();
            let mut tag = [0u8; 1];
            a.read_exact(&mut tag).await.unwrap();
            let (mut b, _) = listener.accept().await.unwrap();
            b.read_exact(&mut tag).await.unwrap();
            assert_eq!(a.read(&mut [0]).await.unwrap(), 0);
            let mut buf = [0u8; 4];
            b.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"live");
        });

        let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_dest = target(udp_echo.local_addr().unwrap());
        let udp_server = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            for _ in 0..2 {
                let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
                udp_echo.send_to(&buf[..n], peer).await.unwrap();
            }
        });

        let root = Scope::new();
        let system = System::new(root.clone(), Default::default()).unwrap();
        let shared = root.child();

        let mut tcp_a = system
            .tcp_scoped(tcp_dest.clone(), shared.clone())
            .await
            .unwrap();
        tcp_a.write_all(b"a").await.unwrap();
        let mut tcp_b = system.tcp_scoped(tcp_dest, shared.clone()).await.unwrap();
        tcp_b.write_all(b"b").await.unwrap();
        let udp_a = system
            .udp_scoped(udp_dest.clone(), shared.clone())
            .await
            .unwrap();
        let mut udp_b = system
            .udp_scoped(udp_dest.clone(), shared.clone())
            .await
            .unwrap();
        let native_a = system
            .udp_native_scoped(udp_dest.clone(), shared.clone())
            .await
            .unwrap()
            .unwrap();
        let mut native_b = system
            .udp_native_scoped(udp_dest.clone(), shared.clone())
            .await
            .unwrap()
            .unwrap();

        // Dropping one connection from each kind must not close the shared caller scope.
        drop((tcp_a, udp_a, native_a));
        assert!(!shared.is_closed());

        tcp_b.write_all(b"live").await.unwrap();
        tcp_server.await.unwrap();

        udp_b
            .tx
            .send(Packet {
                target: udp_dest.clone(),
                payload: b"ping".as_slice().into(),
            })
            .await
            .unwrap();
        assert_eq!(udp_b.rx.recv().await.unwrap().payload, b"ping"[..]);

        let packet = Packet {
            target: udp_dest,
            payload: b"pong".as_slice().into(),
        };
        assert_eq!(
            poll_fn(|cx| native_b.io.poll_send(cx, std::slice::from_ref(&packet)))
                .await
                .unwrap(),
            1
        );
        let mut received = Vec::new();
        assert_eq!(
            poll_fn(|cx| native_b.io.poll_recv(cx, &mut received))
                .await
                .unwrap(),
            1
        );
        assert_eq!(received[0].payload, b"pong"[..]);
        udp_server.await.unwrap();

        // Closing the shared caller scope revokes all remaining sibling connections.
        shared.close();
        shared.wait().await;
        assert_eq!(tcp_b.read(&mut [0]).await.unwrap(), 0);
        assert!(udp_b.scope.is_closed());
        assert!(native_b.scope.is_closed());
        root.close();
        root.wait().await;
    })
    .await
    .unwrap();
}
