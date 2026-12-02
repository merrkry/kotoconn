import {
  anytlsOutbound,
  domain,
  hostNetwork,
  ip,
  route,
  routeUdp,
  socks5Inbound,
  type Daemon,
} from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";

export default async function (daemon: Daemon) {
  const anytls = await daemon.outbound({
    via: hostNetwork({}),
    resolveServer: async (name) => (await lookup(name, { all: true })).map((r) => ip(r.address)),
    protocol: anytlsOutbound({
      server: domain("proxy.example.com", 443),
      password: "replace-with-server-password",
      tls: { serverName: "proxy.example.com" },
      idleSessionTimeout: { seconds: 60 },
    }),
  });

  await daemon.inbound({
    implementation: socks5Inbound({
      listen: { address: ip("127.0.0.1"), port: 1080 },
    }),
    route: (flow) => (flow.protocol === "udp" ? routeUdp(anytls) : route(anytls, flow.destination)),
    udpIdleTimeout: { seconds: 60 },
  });

  await daemon.serve();
}
