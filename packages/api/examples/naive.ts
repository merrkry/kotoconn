import {
  domain,
  hostNetwork,
  ip,
  naiveInbound,
  naiveOutbound,
  reject,
  route,
  socks5Inbound,
  type Daemon,
} from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";

export default async function (daemon: Daemon) {
  const naive = await daemon.outbound({
    via: hostNetwork({}),
    resolveServer: async (name) => (await lookup(name, { all: true })).map((r) => ip(r.address)),
    protocol: naiveOutbound({
      server: domain("proxy.example.com", 443),
      username: "user",
      password: "replace-with-your-password",
    }),
  });
  await daemon.inbound({
    implementation: socks5Inbound({
      listen: { address: ip("127.0.0.1"), port: 1080 },
    }),
    route: (flow) => (flow.protocol === "tcp" ? route(naive, flow.destination) : reject()),
    udpIdleTimeout: { seconds: 30 },
  });

  await daemon.serve();
}

// For a server policy, supply PEM strings and create an inbound with this
// implementation and a routing handler that selects your desired outbound.
export function naiveServer(certificate: string, privateKey: string) {
  return naiveInbound({
    listen: { address: ip("0.0.0.0"), port: 443 },
    username: "user",
    password: "replace-with-your-password",
    tls: { certificate, privateKey },
  });
}
