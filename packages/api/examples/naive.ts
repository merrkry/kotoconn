import { kotoconn as k } from "@kotoconn/bindings";
import { lookup } from "@kotoconn/api";

const naive = await k.outbound({
  via: k.host_network({}),
  resolve_server: lookup,
  protocol: k.naive_outbound({
    server: k.domain("proxy.example.com", 443),
    username: "user",
    password: "replace-with-your-password",
  }),
});
await k.inbound({
  implementation: k.socks5_inbound({
    listen: { address: k.ip("127.0.0.1"), port: 1080 },
  }),
  route: (flow) => (flow.protocol === "tcp" ? k.route(naive, flow.destination) : k.reject()),
  udp_idle_timeout: k.timeout(30_000),
});

// For a server policy, supply PEM strings and create an inbound with this
// implementation and a routing handler that selects your desired outbound.
export function naiveServer(certificate: string, privateKey: string) {
  return k.naive_inbound({
    listen: { address: k.ip("0.0.0.0"), port: 443 },
    username: "user",
    password: "replace-with-your-password",
    certificate,
    private_key: privateKey,
  });
}
