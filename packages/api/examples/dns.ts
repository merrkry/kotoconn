import {
  domain,
  domain_suffix,
  drop,
  host_network,
  http_outbound,
  ip,
  ip_endpoint,
  respond,
  socks5_outbound,
  type Daemon,
} from "@kotoconn/bindings";
import { dns_service } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  const proxy = await daemon.outbound({
    via: host_network({}),
    protocol: socks5_outbound({
      server: ip_endpoint(ip("127.0.0.1"), 1080),
    }),
  });

  const upstream = await dns_service(daemon, {
    upstream: { protocol: "tcp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound: proxy,
    cache: { capacity: 4096 },
  });

  // The service resolves this server name through `proxy`, so its connections never
  // depend on themselves.
  await daemon.outbound({
    via: host_network({}),
    resolve_server: upstream.resolve,
    protocol: http_outbound({ server: domain("proxy.example.com", 8080) }),
  });

  await daemon.dns_listener({
    listen: { address: ip("127.0.0.1"), port: 1053 },
    protocols: ["udp", "tcp"],
    answer: async (request) => {
      if (domain_suffix(request.query.name, "blocked.example")) {
        return drop();
      }

      const response = await upstream.query(request);
      // Drop answers that point at private networks, such as DNS rebinding attempts.
      const rebinding = response.answers.some(
        (record) => (record.type === "A" || record.type === "AAAA") && record.data.is_private(),
      );
      return rebinding ? drop() : respond(response);
    },
  });

  await daemon.serve();
}
