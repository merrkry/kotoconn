import {
  anytls_outbound,
  domain,
  host_network,
  ip,
  route,
  route_udp,
  socks5_inbound,
  timeout,
  type Daemon,
} from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";

export default async function (daemon: Daemon) {
  const anytls = await daemon.outbound({
    via: host_network({}),
    resolve_server: async (name) => (await lookup(name, { all: true })).map((r) => ip(r.address)),
    protocol: anytls_outbound({
      server: domain("proxy.example.com", 443),
      password: "replace-with-server-password",
      tls: { server_name: "proxy.example.com" },
      idle_session_timeout: timeout(60_000),
    }),
  });

  await daemon.inbound({
    implementation: socks5_inbound({
      listen: { address: ip("127.0.0.1"), port: 1080 },
    }),
    route: (flow) =>
      flow.protocol === "udp" ? route_udp(anytls) : route(anytls, flow.destination),
    udp_idle_timeout: timeout(60_000),
  });

  await daemon.serve();
}
