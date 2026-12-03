import { dnsRequest, log, respond } from "@kotoconn/bindings";
import type {
  Daemon,
  DnsPolicy,
  DnsServiceRef,
  DnsUpstreamConfig,
  DrainOptions,
  IpAddr,
  Outbound,
  Request,
  Resource,
  Response,
} from "@kotoconn/bindings";

/** A function that answers one DNS request through Kotoconn's DNS pipeline. */
export type DnsQuery = (request: Request) => Promise<Response>;

/**
 * Builds a resolve handler that queries A and AAAA records through `query`,
 * following CNAME chains and ignoring records for other owners. NXDOMAIN and
 * NODATA give no addresses; other response codes and query errors fail that
 * query. When one query fails and the other gives addresses, they are returned
 * and the failure is logged as a warning; otherwise a failure rejects.
 */
export function dnsResolver(query: DnsQuery): (name: string) => Promise<IpAddr[]> {
  const lookup = async (name: string, type: "A" | "AAAA") => {
    const request = dnsRequest(name, type);
    const response = await query(request);
    const code = response.code;
    if (code !== "NOERROR" && code !== "NXDOMAIN") {
      throw new Error(`${type} query for ${name} returned ${code}`);
    }

    // Addresses count only for the queried name and the aliases its CNAME chain reaches.
    const answers = response.answers;
    const aliases = new Map(
      answers.flatMap((record) =>
        record.type === "CNAME" ? [[record.name, record.data] as const] : [],
      ),
    );
    const chain = new Set<string>();
    for (
      let owner: string | undefined = request.query.name;
      owner !== undefined && !chain.has(owner);
      owner = aliases.get(owner)
    ) {
      chain.add(owner);
    }

    return answers.flatMap((record) =>
      (record.type === "A" || record.type === "AAAA") &&
      record.type === type &&
      chain.has(record.name)
        ? [record.data]
        : [],
    );
  };

  return async (name: string) => {
    const results = await Promise.allSettled([lookup(name, "A"), lookup(name, "AAAA")]);
    const addresses = results.flatMap((result) =>
      result.status === "fulfilled" ? result.value : [],
    );
    const failures = results.flatMap((result) =>
      result.status === "rejected"
        ? [result.reason instanceof Error ? result.reason.message : String(result.reason)]
        : [],
    );

    if (failures.length > 0 && addresses.length === 0) {
      throw new Error(`DNS resolution of ${name} failed: ${failures.join("; ")}`);
    }

    for (const failure of failures) {
      log("warn", `DNS resolution of ${name} ignored a failure: ${failure}`);
    }
    return addresses;
  };
}

export interface DnsServiceOptions {
  label?: string;
  upstream: DnsUpstreamConfig;
  outbound: Outbound;
  /** TTL cache capacity in responses. Defaults to 4096; false disables caching. */
  cache?: false | { capacity: number };
  /** Total upstream query deadline. Defaults to 5 seconds. */
  timeout?: Temporal.DurationLike;
}

/** A native DNS service; disposing drains its queries and releases cached state. */
export interface DnsService extends Resource {
  readonly ref: DnsServiceRef;
  equals(other: DnsService | DnsServiceRef): boolean;
  readonly query: DnsQuery;
  readonly handler: DnsPolicy;
  /** Resolves a host name through this service; usable directly as a resolve handler. */
  readonly resolve: (name: string) => Promise<IpAddr[]>;
}

/** Create one upstream DNS service. */
export async function dnsService(daemon: Daemon, options: DnsServiceOptions): Promise<DnsService> {
  if (options.cache !== undefined && options.cache !== false) {
    const capacity = options.cache.capacity;
    if (!Number.isInteger(capacity) || capacity <= 0 || capacity > 0xffff_ffff) {
      throw new RangeError("DNS cache capacity must be a positive 32-bit integer");
    }
  }

  const service = await daemon.dnsService({
    ...(options.label !== undefined ? { label: options.label } : {}),
    upstream: options.upstream,
    outbound: options.outbound,
    cacheCapacity: options.cache === false ? 0 : (options.cache?.capacity ?? 4096),
    timeout: options.timeout ?? { seconds: 5 },
  });

  const query: DnsQuery = (request) => daemon.dnsQuery(service, request);
  const handler: DnsPolicy = async (request) => respond(await query(request));
  const resolve = dnsResolver(query);

  return Object.freeze({
    ref: service,
    get id() {
      return service.id;
    },
    get label() {
      return service.label;
    },
    equals: (other: DnsService | DnsServiceRef) =>
      service.equals("ref" in other ? other.ref : other),
    query,
    handler,
    resolve,
    close: () => service.close(),
    drain: (drainOptions?: DrainOptions) => service.drain(drainOptions),
    wait: () => service.wait(),
    [Symbol.asyncDispose]: () => service[Symbol.asyncDispose](),
  });
}
