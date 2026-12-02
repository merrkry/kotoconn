import { ip, route, routeDns, routeUdp, tunInbound, type Daemon } from "@kotoconn/bindings";
import { autoRoute, dnsService, hostDirectOutbound } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  // The mark lets the daemon's own sockets bypass the TUN routes.
  const mark = 0x2022;
  const direct = await hostDirectOutbound(daemon, { mark, label: "direct" });
  const dns = await dnsService(daemon, {
    upstream: { protocol: "udp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound: direct,
  });

  const tun = await daemon.inbound({
    implementation: tunInbound({
      name: "kototun0",
      mtu: 1500,
      addresses: [
        { address: ip("172.19.0.1"), prefix: 30 },
        { address: ip("fd00:19::1"), prefix: 126 },
      ],
    }),
    // DNS captured by the TUN reaches DNS policy instead of being forwarded as is.
    route: (flow) => {
      if (flow.destination.port === 53) return routeDns(dns.handler);
      return flow.protocol === "udp" ? routeUdp(direct) : route(direct, flow.destination);
    },
    udpIdleTimeout: { seconds: 60 },
  });

  await using _routes = await autoRoute({
    interface: "kototun0",
    inbound: tun,
    mark,
    signal: daemon.signal,
  });

  await daemon.serve();
}
