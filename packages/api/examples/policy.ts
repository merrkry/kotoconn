import {
  http_inbound,
  ip,
  ip_endpoint,
  reject,
  route,
  route_udp,
  shadowsocks2022_inbound,
  socks5_inbound,
  timeout,
  type Daemon,
  type RoutePolicy,
} from "@kotoconn/bindings";
import { dns_service, host_direct_outbound } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  const outbound = await host_direct_outbound(daemon, { label: "direct" });

  const dns = await dns_service(daemon, {
    upstream: { protocol: "udp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound,
  });

  const routing: RoutePolicy = async (flow) => {
    if (flow.protocol === "udp") {
      // This direct carrier needs an IP. UDP policy cannot rewrite the destination.
      return flow.destination.ip ? route_udp(outbound) : reject();
    }
    const domain = flow.sniff?.domain ?? flow.destination.domain;
    if (domain) {
      const addresses = await dns.resolve(domain);
      const address = addresses[0];
      return address ? route(outbound, ip_endpoint(address, flow.destination.port)) : reject();
    }
    return route(outbound, flow.destination);
  };

  for (const implementation of [
    http_inbound({ listen: { address: ip("127.0.0.1"), port: 8080 } }),
    socks5_inbound({ listen: { address: ip("127.0.0.1"), port: 1080 } }),
    shadowsocks2022_inbound({
      listen: { address: ip("127.0.0.1"), port: 8388 },
      password: "AAECAwQFBgcICQoLDA0ODw==",
    }),
  ]) {
    await daemon.inbound({
      route: routing,
      sniff: { timeout: timeout(300) },
      udp_idle_timeout: timeout(60_000),
      implementation,
    });
  }

  await daemon.serve();
}
