#[path = "support/policy.rs"]
mod policy;

use anyhow::Result;
use kotoconn_config::{
    InboundId, InboundImpl, OutboundProtocol, ResourceConfig, Socks5OutboundConfig,
};
use kotoconn_daemon::Daemon;
use kotoconn_outbounds::{Outbound, System, SystemResolver};
use kotoconn_protocol::*;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

async fn start(source: String) -> Result<Daemon> {
    Ok(Daemon::start(policy::entry(source), Duration::from_secs(1)).await?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typescript_anytls_routes_tcp_and_udp_over_an_http_carrier() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(20), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let pem = certificate.cert.pem();
        let key = certificate.signing_key.serialize_pem();
        let server = start(format!(r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                const direct = await daemon.outbound({{ via: k.host_network({{}}), protocol: k.direct_outbound({{}}) }});
                const routing = flow => flow.protocol === 'udp' ? k.route_udp(direct) : k.route(direct, flow.destination);
                const listen = {{address: k.ip('127.0.0.1'), port: 0}};
                for (const implementation of [
                    k.http_inbound({{listen}}),
                    k.anytls_inbound({{listen, password: 'secret', tls: {{certificate: {pem:?}, private_key: {key:?}}}, padding_scheme: 'stop=2\n0=32-32\n1=256-256'}}),
                ]) await daemon.inbound({{implementation, route: routing, udp_idle_timeout: {{ seconds: 30 }}}});
                await daemon.serve();
            }}
        "#)).await?;
        let addresses = server.listen_addresses();
        let inbound = |anytls| {
            let id = server.resources().into_iter().find_map(|(id, config)| match config {
                ResourceConfig::Inbound(config) if matches!(config.implementation, InboundImpl::AnyTls(_)) == anytls => Some(InboundId(id.0)),
                _ => None,
            }).unwrap();
            addresses[&id]
        };
        let client = start(format!(r#"
            import * as k from '@kotoconn/bindings';
            export default async function (daemon) {{
                const lower = await daemon.outbound({{via: k.host_network({{}}), protocol: k.http_outbound({{server: k.ip_endpoint(k.ip('127.0.0.1'), {})}})}});
                const anytls = await daemon.outbound({{via: lower, protocol: k.anytls_outbound({{
                    server: k.ip_endpoint(k.ip('127.0.0.1'), {}), password: 'secret',
                    tls: {{server_name: 'localhost', certificate: {pem:?}}}, idle_session_timeout: {{ seconds: 60 }},
                }})}});
                const routing = flow => flow.protocol === 'udp' ? k.route_udp(anytls) : k.route(anytls, flow.destination);
                await daemon.inbound({{implementation: k.socks5_inbound({{listen: {{address: k.ip('127.0.0.1'), port: 0}}}}), route: routing, udp_idle_timeout: {{ seconds: 30 }}}});
                await daemon.serve();
            }}
        "#, inbound(false).port(), inbound(true).port())).await?;

        let scope = Scope::new();
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let tcp_target = target(tcp.local_addr()?);
        let udp_target = target(udp.local_addr()?);
        scope.spawn(async move {
            let (mut stream, _) = tcp.accept().await?;
            stream.write_all(b"hello").await?;
            let (mut read, mut write) = stream.split();
            tokio::io::copy(&mut read, &mut write).await?;
            Ok(())
        })?;
        scope.spawn(async move {
            let mut bytes = vec![0; 65536];
            loop {
                let (n, peer) = udp.recv_from(&mut bytes).await?;
                udp.send_to(&bytes[..n], peer).await?;
            }
        })?;
        let carrier = Outbound::new(
            OutboundProtocol::Socks5(Socks5OutboundConfig { server: target(*client.listen_addresses().values().next().unwrap()) }),
            Arc::new(System::new(scope.clone(), Default::default()).unwrap()), Arc::new(SystemResolver),
        )?;
        let mut stream = carrier.tcp(tcp_target).await?;
        let mut greeting = [0; 5];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        stream.write_all(b"through-http-anytls").await?;
        let mut reply = [0; 19];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"through-http-anytls");

        let mut association = carrier.udp(udp_target.clone()).await?;
        for payload in [vec![], vec![42; 8192]] {
            association.tx.send(Packet { target: udp_target.clone(), payload: payload.clone().into() }).await?;
            let reply = association.rx.recv().await.unwrap();
            assert_eq!(reply.payload, payload);
            assert_eq!(reply.target, udp_target);
        }

        drop(stream);
        drop(association);
        scope.close();
        scope.wait().await;
        assert_eq!(client.shutdown().await?, kotoconn_daemon::Shutdown::Drained);
        assert_eq!(server.shutdown().await?, kotoconn_daemon::Shutdown::Drained);
        Ok::<_, anyhow::Error>(())
    }).await?
}
