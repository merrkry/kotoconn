import {
  httpInbound,
  ip,
  ipEndpoint,
  reject,
  route,
  routeUdp,
  shadowsocks2022Inbound,
  socks5Inbound,
  type Daemon,
  type RoutePolicy,
} from "@kotoconn/bindings";
import { dnsService, hostDirectOutbound } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  const outbound = await hostDirectOutbound(daemon, { label: "direct" });

  const dns = await dnsService(daemon, {
    upstream: { protocol: "udp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound,
  });

  const routing: RoutePolicy = async (flow) => {
    if (flow.protocol === "udp") {
      // This direct carrier needs an IP. UDP policy cannot rewrite the destination.
      return flow.destination.ip ? routeUdp(outbound) : reject();
    }
    const domain = flow.sniff?.domain ?? flow.destination.domain;
    if (domain) {
      const addresses = await dns.resolve(domain);
      const address = addresses[0];
      return address ? route(outbound, ipEndpoint(address, flow.destination.port)) : reject();
    }
    return route(outbound, flow.destination);
  };

  for (const implementation of [
    httpInbound({ listen: { address: ip("127.0.0.1"), port: 8080 } }),
    socks5Inbound({ listen: { address: ip("127.0.0.1"), port: 1080 } }),
    shadowsocks2022Inbound({
      listen: { address: ip("127.0.0.1"), port: 8388 },
      password: "AAECAwQFBgcICQoLDA0ODw==",
    }),
  ]) {
    await daemon.inbound({
      route: routing,
      sniff: { timeout: { milliseconds: 300 } },
      udpIdleTimeout: { seconds: 60 },
      implementation,
    });
  }

  await daemon.serve();
}
