#[path = "support/policy.rs"]
mod policy;

use anyhow::Result;
use kotoconn_config::*;
use kotoconn_daemon::{Daemon, Shutdown};
use kotoconn_outbounds::{Outbound, System, SystemResolver};
use kotoconn_protocol::*;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const LIMIT: Duration = Duration::from_secs(20);

async fn start(source: String) -> Result<Daemon> {
    Ok(Daemon::start(policy::entry(source), LIMIT).await?)
}

/// The resolve handler of the first outbound, which the policies use as a command hook.
fn hook(daemon: &Daemon) -> ResolvePolicy {
    daemon
        .resources()
        .into_iter()
        .find_map(|(_, config)| match config {
            ResourceConfig::Outbound(outbound) => outbound.resolve_server,
            _ => None,
        })
        .unwrap()
}

async fn command(daemon: &Daemon, name: &str) -> Result<(), kotoconn_daemon::Error> {
    daemon
        .policy()
        .resolve(&hook(daemon), name.into())
        .await
        .map(drop)
}

/// A TCP server that greets each client and closes.
async fn greeter(scope: &Scope) -> Result<Endpoint> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = target(listener.local_addr()?);
    scope.spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await?;
            stream.write_all(b"hello").await?;
            stream.shutdown().await?;
        }
    })?;
    Ok(address)
}

/// Whether a SOCKS5 inbound at `proxy` relays a connection to `destination`.
async fn relays(proxy: SocketAddr, destination: &Endpoint) -> Result<bool> {
    let client = Outbound::new(
        OutboundProtocol::Socks5(Socks5OutboundConfig {
            server: target(proxy),
        }),
        Arc::new(System::new(Scope::new(), Default::default())?),
        Arc::new(SystemResolver),
    )?;

    // A failed route ends the stream before its first byte.
    let mut greeting = Vec::new();
    Ok(match client.tcp(destination.clone()).await {
        Ok(mut stream) => {
            let _ = stream.read_to_end(&mut greeting).await;
            greeting == b"hello"
        }
        Err(_) => false,
    })
}

fn listen_address(daemon: &Daemon) -> SocketAddr {
    *daemon.listen_addresses().values().next().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_creates_and_closes_resources_while_running() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let scope = Scope::new();
        let destination = greeter(&scope).await?;
        let daemon = start(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {
                const direct = k.directOutbound();
                let carrier, upper, inbound, service;
                const hook = async name => {
                    switch (name) {
                        case 'create':
                            carrier = await daemon.outbound({via: k.hostNetwork({}), resolveServer: hook, protocol: direct});
                            upper = await daemon.outbound({via: carrier, resolveServer: hook, protocol: direct});
                            service = await daemon.dnsService({
                                outbound: carrier, cacheCapacity: 0, timeout: { seconds: 1 },
                                upstream: {protocol: 'udp', server: {address: k.ip('127.0.0.1'), port: 53}},
                            });
                            inbound = await daemon.inbound({
                                implementation: k.socks5Inbound({listen: {address: k.ip('127.0.0.1'), port: 0}}),
                                route: flow => k.route(upper, flow.destination),
                                udpIdleTimeout: { seconds: 1 },
                            });
                            break;
                        case 'close carrier': carrier.close(); break;
                        case 'close upper': upper.close(); await upper.wait(); break;
                        case 'close service': service.drain({timeout: { seconds: 60 }}); await service.wait(); break;
                        // References to the closed outbound never reach a later one.
                        case 'replace upper':
                            await daemon.outbound({via: k.hostNetwork({}), resolveServer: hook, protocol: direct});
                            break;
                        case 'reuse carrier':
                            await daemon.outbound({via: carrier, resolveServer: hook, protocol: direct});
                            break;
                        case 'drain inbound': inbound.drain({timeout: { seconds: 60 }}); await inbound.wait(); break;
                    }
                    return [];
                };
                await daemon.outbound({via: k.hostNetwork({}), resolveServer: hook, protocol: direct});
                await daemon.serve();
            }
        "#
            .into(),
        )
        .await?;
        assert!(daemon.listen_addresses().is_empty());

        command(&daemon, "create").await?;
        assert_eq!(daemon.resources().len(), 5);
        let proxy = listen_address(&daemon);
        assert!(relays(proxy, &destination).await?);

        let error = command(&daemon, "close carrier").await.unwrap_err();
        assert!(error.to_string().contains("used by 2 open resources"), "{error}");
        command(&daemon, "close upper").await?;
        assert!(!relays(proxy, &destination).await?);
        command(&daemon, "close service").await?;
        command(&daemon, "close carrier").await?;
        let error = command(&daemon, "reuse carrier").await.unwrap_err();
        assert!(error.to_string().contains("referenced resource is closed"), "{error}");
        command(&daemon, "replace upper").await?;
        assert!(!relays(proxy, &destination).await?);

        command(&daemon, "drain inbound").await?;
        assert!(daemon.listen_addresses().is_empty());
        assert_eq!(daemon.resources().len(), 2);
        assert!(tokio::net::TcpStream::connect(proxy).await.is_err());

        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        scope.close();
        scope.wait().await;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialer_drain_keeps_accepted_sessions_until_they_finish() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let echo = TcpListener::bind("127.0.0.1:0").await?;
        let destination = target(echo.local_addr()?);
        let daemon = start(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {
                const direct = k.directOutbound();
                const hook = async name => {
                    if (name === 'drain') outbound.drain({timeout: { seconds: 60 }});
                    if (name === 'wait') await outbound.wait();
                    return [];
                };
                const outbound = await daemon.outbound({via: k.hostNetwork({}), resolveServer: hook, protocol: direct});
                await daemon.inbound({
                    implementation: k.socks5Inbound({listen: {address: k.ip('127.0.0.1'), port: 0}}),
                    route: flow => k.route(outbound, flow.destination),
                    udpIdleTimeout: { seconds: 1 },
                });
                await daemon.serve();
            }
        "#
            .into(),
        )
        .await?;
        let proxy = listen_address(&daemon);

        let client = Outbound::new(
            OutboundProtocol::Socks5(Socks5OutboundConfig {
                server: target(proxy),
            }),
            Arc::new(System::new(Scope::new(), Default::default())?),
            Arc::new(SystemResolver),
        )?;
        let mut session = client.tcp(destination.clone()).await?;
        let (mut accepted, _) = echo.accept().await?;
        session.write_all(b"before").await?;
        let mut received = [0; 6];
        accepted.read_exact(&mut received).await?;

        command(&daemon, "drain").await?;
        assert!(!relays(proxy, &destination).await?);

        // The release waits for the accepted session, which still forwards traffic.
        let released = command(&daemon, "wait");
        tokio::pin!(released);
        let traffic = async {
            accepted.write_all(b"during").await?;
            session.read_exact(&mut received).await?;
            assert_eq!(&received, b"during");
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            result = &mut released => panic!("drain ended with an active session: {result:?}"),
            result = traffic => result?,
        }

        drop(session);
        drop(accepted);
        released.await?;
        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_failure_releases_the_resources_created_before_failure() -> Result<()> {
    let port = TcpListener::bind("127.0.0.1:0").await?.local_addr()?.port();
    let source = format!(
        r#"
        import * as k from '@kotoconn/bindings';
        export default async function (daemon) {{
            const outbound = await daemon.outbound({{via: k.hostNetwork({{}}), resolveServer: () => [], protocol: k.directOutbound()}});
            await daemon.inbound({{
                implementation: k.socks5Inbound({{listen: {{address: k.ip('127.0.0.1'), port: {port}}}}}),
                route: flow => k.route(outbound, flow.destination),
                udpIdleTimeout: {{ seconds: 1 }},
            }});
            throw Error('later failure');
        }}
    "#
    );

    let error = tokio::time::timeout(LIMIT, start(source))
        .await?
        .err()
        .unwrap();
    assert!(error.to_string().contains("later failure"), "{error}");
    TcpListener::bind(("127.0.0.1", port)).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dns_listener_drain_answers_accepted_queries_and_admits_no_new_ones() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let daemon = start(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {
                let calls = 0, markEntered, release;
                const entered = new Promise(resolve => markEntered = resolve);
                const gate = new Promise(resolve => release = resolve);
                let listener;
                const hook = async name => {
                    if (name === 'entered') await entered;
                    if (name === 'drain') listener.drain({timeout: { seconds: 60 }});
                    if (name === 'release') release();
                    if (name === 'wait') await listener.wait();
                    if (name === 'calls' && calls !== 1) throw Error(`${calls} DNS handler calls`);
                    return [];
                };
                await daemon.outbound({via: k.hostNetwork({}), resolveServer: hook, protocol: k.directOutbound()});
                listener = await daemon.dnsListener({
                    listen: {address: k.ip('127.0.0.1'), port: 0}, protocols: ['udp'],
                    answer: async request => {
                        calls++;
                        markEntered();
                        await gate;
                        const bytes = k.requestBytes(request);
                        bytes[2] |= 0x80;
                        return k.respond(k.dnsResponse(bytes));
                    },
                });
                await daemon.serve();
            }
        "#
            .into(),
        )
        .await?;
        let listener = listen_address(&daemon);
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let query = |id: u8| {
            [
                0x12, id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, b't', b'e', b's', b't', 0, 0, 1, 0, 1,
            ]
        };

        socket.send_to(&query(1), listener).await?;
        command(&daemon, "entered").await?;
        command(&daemon, "drain").await?;
        socket.send_to(&query(2), listener).await?;

        // The accepted query is answered after the drain started.
        command(&daemon, "release").await?;
        let mut response = [0; 512];
        let received = socket.recv_from(&mut response).await?.0;
        let mut answered = query(1);
        answered[2] |= 0x80;
        assert_eq!(response[..received], answered);

        command(&daemon, "wait").await?;
        command(&daemon, "calls").await?;
        assert!(daemon.listen_addresses().is_empty());
        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probes_measure_a_response_through_an_open_dialer() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let address = server.local_addr()?;
        let serving = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await?;
            let mut request = [0; 4];
            stream.read_exact(&mut request).await?;
            assert_eq!(&request, b"ping");
            stream.write_all(b"pong").await?;
            Ok::<_, anyhow::Error>(())
        });

        let daemon = start(format!(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                let outbound;
                const target = k.ipEndpoint(k.ip('127.0.0.1'), {port});
                const probe = () => daemon.probe(outbound, {{
                    // The server closes after four bytes, which ends the read early.
                    target, request: new Uint8Array([112, 105, 110, 103]), length: 8, timeout: {{ seconds: 10 }},
                }});
                const hook = async name => {{
                    if (name === 'probe') {{
                        const result = await probe();
                        if (String.fromCharCode(...result.response) !== 'pong' || !(result.latency instanceof Temporal.Duration) || !(result.latency.total('milliseconds') >= 0)) {{
                            throw Error('unexpected probe result');
                        }}
                    }}
                    if (name === 'closed') {{
                        outbound.close();
                        await probe();
                    }}
                    return [];
                }};
                outbound = await daemon.outbound({{via: k.hostNetwork({{}}), resolveServer: hook, protocol: k.directOutbound()}});
                await daemon.serve();
            }}
        "#,
            port = address.port(),
        ))
        .await?;

        command(&daemon, "probe").await?;
        serving.await??;
        let error = command(&daemon, "closed").await.unwrap_err();
        assert!(error.to_string().contains("outbound is closed"), "{error}");
        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolve_server_is_optional_unless_a_domain_server_needs_ip_resolution() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        let daemon = start(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {
                const direct = await daemon.outbound({
                    via: k.hostNetwork({}),
                    protocol: k.directOutbound(),
                });
                const socks = await daemon.outbound({
                    via: k.hostNetwork({}),
                    protocol: k.socks5Outbound({ server: k.ipEndpoint(k.ip('127.0.0.1'), 1080) }),
                });
                // Chaining over SOCKS5 accepts domain targets, so resolveServer is not needed.
                await daemon.outbound({
                    via: socks,
                    protocol: k.httpOutbound({ server: k.domain('upstream.invalid', 8080) }),
                });
                let rejected = false;
                try {
                    await daemon.outbound({
                        via: k.hostNetwork({}),
                        protocol: k.httpOutbound({ server: k.domain('upstream.invalid', 8080) }),
                    });
                } catch (error) {
                    rejected = String(error).includes('resolveServer is required');
                }
                if (!rejected) throw Error('accepted domain server without resolveServer');
                direct.close();
                await daemon.serve();
            }
            "#
            .into(),
        )
        .await?;
        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_probe_cancels_in_flight_handshake_and_releases_outbound() -> Result<()> {
    tokio::time::timeout(LIMIT, async {
        // Accept a SOCKS5 connection and never reply, holding the outbound's handshake open.
        let stalled_proxy = TcpListener::bind("127.0.0.1:0").await?;
        let proxy_addr = stalled_proxy.local_addr()?;
        let observed_eof = tokio::spawn(async move {
            let (mut stream, _) = stalled_proxy.accept().await?;
            let mut buf = [0u8; 64];
            loop {
                if stream.read(&mut buf).await? == 0 {
                    return Ok::<_, anyhow::Error>(());
                }
            }
        });

        let daemon = start(format!(
            r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                const direct = await daemon.outbound({{
                    via: k.hostNetwork({{}}),
                    resolveServer: () => [],
                    protocol: k.directOutbound(),
                }});
                const socks = await daemon.outbound({{
                    via: direct,
                    protocol: k.socks5Outbound({{
                        server: k.ipEndpoint(k.ip('127.0.0.1'), {port}),
                    }}),
                }});
                let timedOut = false;
                try {{
                    await daemon.probe(socks, {{
                        target: k.ipEndpoint(k.ip('192.0.2.1'), 80),
                        timeout: {{ milliseconds: 50 }},
                    }});
                }} catch (error) {{
                    timedOut = String(error).includes('probe timed out');
                }}
                if (!timedOut) throw Error('expected probe to time out');
                // A leaked in-flight dial task would block draining the outbound indefinitely.
                socks.drain({{ timeout: {{ seconds: 60 }} }});
                await socks.wait();
                direct.close();
                await daemon.serve();
            }}
        "#,
            port = proxy_addr.port(),
        ))
        .await?;

        observed_eof.await??;
        assert_eq!(daemon.shutdown().await?, Shutdown::Drained);
        Ok(())
    })
    .await?
}
