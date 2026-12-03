import {
  directOutbound,
  hostNetwork,
  ip,
  ipEndpoint,
  reject,
  route,
  routeUdp,
} from "@kotoconn/bindings";
import type {
  Daemon,
  HostNetworkConfig,
  IpAddr,
  Outbound,
  ResolvePolicy,
  RoutePolicy,
} from "@kotoconn/bindings";
import { lookup } from "node:dns/promises";
import type { CellBuilder } from "./cell.js";

export interface HostDirectOptions extends HostNetworkConfig {
  label?: string;
}

/** Creates a direct outbound over the host network. */
export function hostDirectOutbound(daemon: Daemon, options?: HostDirectOptions): Promise<Outbound> {
  const { label, ...host } = options ?? {};
  return daemon.outbound({
    ...(label !== undefined ? { label } : {}),
    via: hostNetwork(host),
    protocol: directOutbound(),
  });
}

export interface DirectPassthroughOptions extends HostDirectOptions {
  /**
   * Resolves domain destinations for TCP flows. Defaults to the host's resolver
   * (`node:dns/promises` `lookup`).
   */
  resolve?: ResolvePolicy;
}

/**
 * A `CellBuilder<RoutePolicy>` that forwards TCP and IP-addressed UDP traffic directly
 * over the host network. Domain TCP destinations are resolved to IP endpoints because
 * the host direct carrier requires IP targets; domain UDP destinations are rejected
 * because UDP routing cannot rewrite targets.
 */
export function directPassthrough(
  daemon: Daemon,
  options?: DirectPassthroughOptions,
): CellBuilder<RoutePolicy> {
  const { resolve, ...directOptions } = options ?? {};
  const resolveDomain: ResolvePolicy =
    resolve ?? (async (name) => [ip((await lookup(name)).address)]);
  return async (scope) => {
    const outbound = scope.use(await hostDirectOutbound(daemon, directOptions));
    return (flow) => {
      if (flow.protocol === "udp") {
        // The host direct carrier needs an IP, and UDP routing cannot rewrite targets.
        return flow.destination.domain === undefined ? routeUdp(outbound) : reject();
      }
      const domain = flow.destination.domain;
      if (domain) {
        const port = flow.destination.port;
        const pick = (addresses: readonly IpAddr[]) => {
          const address = addresses[0];
          return address ? route(outbound, ipEndpoint(address, port)) : reject();
        };
        const resolved = resolveDomain(domain);
        if (Array.isArray(resolved)) return pick(resolved);
        return Promise.resolve(resolved).then(pick);
      }
      return route(outbound, flow.destination);
    };
  };
}
