import {
  domain,
  domainSuffix,
  drop,
  hostNetwork,
  httpOutbound,
  ip,
  ipEndpoint,
  respond,
  socks5Outbound,
  type Daemon,
} from "@kotoconn/bindings";
import { dnsService } from "@kotoconn/api";

export default async function (daemon: Daemon) {
  const proxy = await daemon.outbound({
    via: hostNetwork({}),
    protocol: socks5Outbound({
      server: ipEndpoint(ip("127.0.0.1"), 1080),
    }),
  });

  const upstream = await dnsService(daemon, {
    upstream: { protocol: "tcp", server: { address: ip("1.1.1.1"), port: 53 } },
    outbound: proxy,
    cache: { capacity: 4096 },
  });

  // The service resolves this server name through `proxy`, so its connections never
  // depend on themselves.
  await daemon.outbound({
    via: hostNetwork({}),
    resolveServer: upstream.resolve,
    protocol: httpOutbound({ server: domain("proxy.example.com", 8080) }),
  });

  await daemon.dnsListener({
    listen: { address: ip("127.0.0.1"), port: 1053 },
    protocols: ["udp", "tcp"],
    answer: async (request) => {
      if (domainSuffix(request.query.name, "blocked.example")) {
        return drop();
      }

      const response = await upstream.query(request);
      // Drop answers that point at private networks, such as DNS rebinding attempts.
      const rebinding = response.answers.some(
        (record) => (record.type === "A" || record.type === "AAAA") && record.data.isPrivate(),
      );
      return rebinding ? drop() : respond(response);
    },
  });

  await daemon.serve();
}
