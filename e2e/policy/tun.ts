import { autoRoute } from "@kotoconn/api";
import * as k from "@kotoconn/bindings";
import { readFileSync } from "node:fs";

interface AutoRouteConfig {
  mark: number;
  table: number;
  priority: number;
}

interface TunPolicyConfig {
  name: string;
  mtu: number;
  idleMs: number;
  outbound: "direct" | "socks5";
  autoRoute?: AutoRouteConfig;
  duplicateTun?: boolean;
}

export default async function (daemon: k.Daemon): Promise<void> {
  const config = JSON.parse(
    readFileSync(new URL("./policy.json", import.meta.url), "utf8"),
  ) as TunPolicyConfig;

  const direct = await daemon.outbound({
    via: k.hostNetwork({}),
    protocol: k.directOutbound(),
  });
  const directRouting: k.RoutePolicy = (flow) =>
    flow.protocol === "udp" ? k.routeUdp(direct) : k.route(direct, flow.destination);

  let tunRoute: k.RoutePolicy = directRouting;
  if (config.outbound === "socks5") {
    await daemon.inbound({
      implementation: k.socks5Inbound({
        listen: { address: k.ip("127.0.0.1"), port: 9100 },
      }),
      route: directRouting,
      udpIdleTimeout: { seconds: 30 },
    });
    const proxy = await daemon.outbound({
      via: k.hostNetwork({}),
      protocol: k.socks5Outbound({
        server: k.ipEndpoint(k.ip("127.0.0.1"), 9100),
      }),
    });
    tunRoute = (flow) =>
      flow.protocol === "udp" ? k.routeUdp(proxy) : k.route(proxy, flow.destination);
  }

  const tun = await daemon.inbound({
    implementation: k.tunInbound({
      name: config.name,
      mtu: config.mtu,
      addresses: [
        { address: k.ip("192.0.2.1"), prefix: 30 },
        { address: k.ip("fd00::1"), prefix: 126 },
      ],
    }),
    route: tunRoute,
    udpIdleTimeout: { milliseconds: config.idleMs },
  });

  if (config.duplicateTun) {
    await daemon.inbound({
      implementation: k.tunInbound({
        name: config.name,
        mtu: config.mtu,
        addresses: [],
      }),
      route: directRouting,
      udpIdleTimeout: { seconds: 30 },
    });
  }

  if (config.autoRoute !== undefined) {
    await using _routes = await autoRoute({
      interface: config.name,
      inbound: tun,
      mark: config.autoRoute.mark,
      table: config.autoRoute.table,
      priority: config.autoRoute.priority,
      signal: daemon.signal,
    });
    await daemon.serve();
    return;
  }

  await daemon.serve();
}
