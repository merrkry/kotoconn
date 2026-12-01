import {
  domain,
  host_network,
  ip,
  naive_inbound,
  naive_outbound,
  reject,
  route,
  socks5_inbound,
  timeout,
  type Daemon,
} from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";

export default async function (daemon: Daemon) {
  const naive = await daemon.outbound({
    via: host_network({}),
    resolve_server: async (name) => (await lookup(name, { all: true })).map((r) => ip(r.address)),
    protocol: naive_outbound({
      server: domain("proxy.example.com", 443),
      username: "user",
      password: "replace-with-your-password",
    }),
  });
  await daemon.inbound({
    implementation: socks5_inbound({
      listen: { address: ip("127.0.0.1"), port: 1080 },
    }),
    route: (flow) => (flow.protocol === "tcp" ? route(naive, flow.destination) : reject()),
    udp_idle_timeout: timeout(30_000),
  });

  await daemon.serve();
}

// For a server policy, supply PEM strings and create an inbound with this
// implementation and a routing handler that selects your desired outbound.
export function naiveServer(certificate: string, privateKey: string) {
  return naive_inbound({
    listen: { address: ip("0.0.0.0"), port: 443 },
    username: "user",
    password: "replace-with-your-password",
    certificate,
    private_key: privateKey,
  });
}
