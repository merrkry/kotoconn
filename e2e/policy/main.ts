import * as k from "@kotoconn/bindings";
import { readFileSync } from "node:fs";
import { lookup as hostLookup } from "node:dns/promises";
import { destination } from "./routing.ts";

interface TlsClientOptions {
  serverName?: string;
  certificate?: string;
}

interface TlsServerOptions {
  certificate: string;
  privateKey: string;
}

interface HopConfig {
  kind: "direct" | "http" | "socks5" | "shadowsocks2022" | "naive" | "hysteria2" | "anytls";
  server?: string;
  port?: number;
  password?: string;
  username?: string;
  tls?: TlsClientOptions;
  quic?: boolean;
  obfsPassword?: string;
}

interface InboundSpec {
  kind: "http" | "socks5" | "shadowsocks2022" | "naive" | "hysteria2" | "anytls";
  password?: string;
  username?: string;
  tls?: TlsServerOptions;
  obfsPassword?: string;
}

interface PolicyConfig {
  inbound: InboundSpec;
  chain: HopConfig[];
  rewrite: boolean;
}

const lookup = async (name: string): Promise<k.IpAddr[]> =>
  (await hostLookup(name, { all: true })).map((record) => k.ip(record.address));

async function outboundProtocol(hop: HopConfig): Promise<k.OutboundProtocol> {
  if (hop.kind === "direct") {
    return k.directOutbound();
  }
  const address = (await lookup(hop.server!))[0]!;
  const server = k.ipEndpoint(address, hop.port ?? 1080);
  switch (hop.kind) {
    case "http":
      return k.httpOutbound({ server });
    case "socks5":
      return k.socks5Outbound({ server });
    case "shadowsocks2022":
      return k.shadowsocks2022Outbound({ server, password: hop.password! });
    case "naive":
      return k.naiveOutbound({
        server,
        username: hop.username!,
        password: hop.password!,
        ...(hop.tls !== undefined ? { tls: hop.tls } : {}),
        ...(hop.quic !== undefined ? { quic: hop.quic } : {}),
      });
    case "hysteria2":
      return k.hysteria2Outbound({
        server,
        password: hop.password!,
        ...(hop.tls !== undefined ? { tls: hop.tls } : {}),
        ...(hop.obfsPassword !== undefined ? { obfsPassword: hop.obfsPassword } : {}),
      });
    case "anytls":
      return k.anytlsOutbound({
        server,
        password: hop.password!,
        ...(hop.tls !== undefined ? { tls: hop.tls } : {}),
      });
  }
}

function inboundImplementation(spec: InboundSpec, listenPort: number): k.InboundImpl {
  const listen = { address: k.ip("0.0.0.0"), port: listenPort };
  switch (spec.kind) {
    case "http":
      return k.httpInbound({ listen });
    case "socks5":
      return k.socks5Inbound({ listen });
    case "shadowsocks2022":
      return k.shadowsocks2022Inbound({ listen, password: spec.password! });
    case "naive":
      return k.naiveInbound({
        listen,
        username: spec.username!,
        password: spec.password!,
        tls: spec.tls!,
      });
    case "hysteria2":
      return k.hysteria2Inbound({
        listen,
        password: spec.password!,
        tls: spec.tls!,
        ...(spec.obfsPassword !== undefined ? { obfsPassword: spec.obfsPassword } : {}),
      });
    case "anytls":
      return k.anytlsInbound({
        listen,
        password: spec.password!,
        tls: spec.tls!,
      });
  }
}

export default async function (daemon: k.Daemon): Promise<void> {
  const config = JSON.parse(
    readFileSync(new URL("./policy.json", import.meta.url), "utf8"),
  ) as PolicyConfig;
  const listenPort: number = await Promise.resolve(1080);

  let previous: k.OutboundVia = k.hostNetwork({});
  for (const hop of config.chain) {
    previous = await daemon.outbound({
      via: previous,
      protocol: await outboundProtocol(hop),
    });
  }
  const egress = previous as k.Outbound;

  const routing: k.RoutePolicy = async (flow) => {
    if (config.rewrite && flow.destination.port === 9002) return k.reject();
    const target = await destination(flow.destination, config.rewrite);
    return flow.protocol === "udp" ? k.routeUdp(egress) : k.route(egress, target);
  };

  await daemon.inbound({
    implementation: inboundImplementation(config.inbound, listenPort),
    route: routing,
    udpIdleTimeout: { seconds: 30 },
  });
  await daemon.serve();
}
