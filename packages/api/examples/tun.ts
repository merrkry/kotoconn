import {
  ip,
  route,
  route_dns,
  route_udp,
  timeout,
  tun_inbound,
  type Daemon,
} from "@kotoconn/bindings";
import { auto_route, dns_service, host_direct_outbound } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  // The mark lets the daemon's own sockets bypass the TUN routes.
  const mark = 0x2022;
  const direct = await host_direct_outbound(daemon, { mark, label: "direct" });
  const dns = await dns_service(daemon, {
    upstream: { protocol: "udp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound: direct,
  });

  const tun = await daemon.inbound({
    implementation: tun_inbound({
      name: "kototun0",
      mtu: 1500,
      addresses: [
        { address: ip("172.19.0.1"), prefix: 30 },
        { address: ip("fd00:19::1"), prefix: 126 },
      ],
    }),
    // DNS captured by the TUN reaches DNS policy instead of being forwarded as is.
    route: (flow) => {
      if (flow.destination.port === 53) return route_dns(dns.handler);
      return flow.protocol === "udp" ? route_udp(direct) : route(direct, flow.destination);
    },
    udp_idle_timeout: timeout(60_000),
  });

  await using _routes = await auto_route({
    interface: "kototun0",
    inbound: tun,
    mark,
    signal: daemon.signal,
  });

  await daemon.serve();
}
