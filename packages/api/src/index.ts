import {
  directOutbound,
  dnsRequest,
  hostNetwork,
  ip,
  ipEndpoint,
  log,
  reject,
  respond,
  route,
  routeUdp,
} from "@kotoconn/bindings";
import { execFile } from "node:child_process";
import { lookup } from "node:dns/promises";
import { setTimeout as delay } from "node:timers/promises";
import type {
  Daemon,
  DnsPolicy,
  DnsServiceRef,
  DnsUpstreamConfig,
  DrainOptions,
  Endpoint,
  HostNetworkConfig,
  Inbound,
  IpAddr,
  Outbound,
  OutboundConfig,
  Request,
  ResolvePolicy,
  Resource,
  Response,
  RoutePolicy,
} from "@kotoconn/bindings";

const MAX_TIMER_MS = 2_147_483_647;

function durationMilliseconds(duration: Temporal.DurationLike): number {
  const parsed = Temporal.Duration.from(duration);
  if (parsed.years !== 0 || parsed.months !== 0 || parsed.weeks !== 0) {
    throw new RangeError("calendar units (years, months, weeks) are not supported");
  }
  if (parsed.sign < 0) {
    throw new RangeError("duration must not be negative");
  }
  const total = parsed.total("milliseconds");
  if (!Number.isFinite(total)) {
    throw new RangeError("duration out of range");
  }
  return total;
}

/** Waits for `milliseconds`, splitting waits that exceed Node's 32-bit timer limit. */
async function sleep(milliseconds: number, signal: AbortSignal): Promise<void> {
  let remaining = milliseconds;
  while (remaining > MAX_TIMER_MS) {
    await delay(MAX_TIMER_MS, undefined, { signal });
    remaining -= MAX_TIMER_MS;
  }
  await delay(remaining, undefined, { signal });
}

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
    if (response.code !== "NOERROR" && response.code !== "NXDOMAIN") {
      throw new Error(`${type} query for ${name} returned ${response.code}`);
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
    return async (flow) => {
      if (flow.protocol === "udp") {
        // The host direct carrier needs an IP, and UDP routing cannot rewrite targets.
        return flow.destination.ip ? routeUdp(outbound) : reject();
      }
      if (flow.destination.domain) {
        const addresses = await resolveDomain(flow.destination.domain);
        const address = addresses[0];
        return address ? route(outbound, ipEndpoint(address, flow.destination.port)) : reject();
      }
      return route(outbound, flow.destination);
    };
  };
}

export type DisposableResource = AsyncDisposable | Disposable;

/**
 * Tracks resources owned by one generation of a `Cell`. Registering an already-managed
 * resource increments its reference count so it survives the previous generation's
 * disposal without draining or recreating it.
 */
export interface CellScope {
  use<R extends DisposableResource>(resource: R): R;
  adopt<R>(value: R, onDispose: (value: R) => void | PromiseLike<void>): R;
  defer(onDispose: () => void | PromiseLike<void>): void;
}

export type CellBuilder<T> = (scope: CellScope, prev: T | undefined) => T | PromiseLike<T>;

/**
 * Holds a live value whose underlying resources can be swapped with make-before-break
 * replacement. New generations are built before `current` switches, and replaced
 * generations dispose in reverse dependency order in the background.
 */
export interface Cell<T> extends AsyncDisposable {
  readonly current: T;
  replace(build: CellBuilder<T>): Promise<void>;
}

async function disposeResource(resource: DisposableResource): Promise<void> {
  if (Symbol.asyncDispose in resource && typeof resource[Symbol.asyncDispose] === "function") {
    await resource[Symbol.asyncDispose]();
    return;
  }
  if (Symbol.dispose in resource && typeof resource[Symbol.dispose] === "function") {
    resource[Symbol.dispose]();
  }
}

/**
 * Builds the initial generation and returns a `Cell` managing its lifetime.
 * Resources shared across generations can be passed through `prev` and retained with
 * `scope.use(existing)`; bundle interdependent resources into one `AsyncDisposable`
 * when reusing them together.
 */
export async function cell<T>(build: CellBuilder<T>): Promise<Cell<T>> {
  const refs = new Map<DisposableResource, number>();
  const retiring = new Set<Promise<void>>();
  let disposed = false;
  let queue = Promise.resolve();

  const createGeneration = () => {
    const claimed = new Set<DisposableResource>();
    const stack = new AsyncDisposableStack();

    const scope: CellScope = {
      use<R extends DisposableResource>(resource: R): R {
        if (claimed.has(resource)) return resource;
        claimed.add(resource);
        refs.set(resource, (refs.get(resource) ?? 0) + 1);
        stack.defer(async () => {
          const remaining = (refs.get(resource) ?? 1) - 1;
          if (remaining <= 0) {
            refs.delete(resource);
            await disposeResource(resource);
          } else {
            refs.set(resource, remaining);
          }
        });
        return resource;
      },
      adopt<R>(value: R, onDispose: (value: R) => void | PromiseLike<void>): R {
        return stack.adopt(value, onDispose);
      },
      defer(onDispose: () => void | PromiseLike<void>): void {
        stack.defer(onDispose);
      },
    };
    return { scope, stack };
  };

  const initial = createGeneration();
  let current: T;
  try {
    current = await build(initial.scope, undefined);
  } catch (error) {
    await initial.stack.disposeAsync();
    throw error;
  }
  let currentStack = initial.stack;

  const replace = (nextBuild: CellBuilder<T>): Promise<void> => {
    const applied = queue.then(async () => {
      if (disposed) throw new Error("cell has been disposed");
      const next = createGeneration();
      let value: T;
      try {
        value = await nextBuild(next.scope, current);
      } catch (error) {
        await next.stack.disposeAsync();
        throw error;
      }
      const previous = currentStack;
      current = value;
      currentStack = next.stack;
      const retirement = previous.disposeAsync().catch((error) => {
        log("warn", `cell previous generation disposal failed: ${String(error)}`);
      });
      retiring.add(retirement);
      void retirement.finally(() => retiring.delete(retirement));
    });
    queue = applied.catch(() => {});
    return applied;
  };

  let disposal: Promise<void> | undefined;
  const dispose = (): Promise<void> => {
    disposed = true;
    disposal ??= (async () => {
      await queue;
      try {
        await currentStack.disposeAsync();
      } finally {
        while (retiring.size > 0) {
          await Promise.all([...retiring]);
        }
      }
    })();
    return disposal;
  };

  return {
    get current() {
      return current;
    },
    replace,
    [Symbol.asyncDispose]: dispose,
  };
}

/** Measures one outbound, resolving to its latency or rejecting when unhealthy. */
export type HealthCheck = (outbound: Outbound) => Promise<Temporal.Duration>;

export interface HttpCheckOptions {
  /** The HTTP server, reached through the probed outbound. */
  target: Endpoint;
  /** Defaults to `/generate_204`. */
  path?: string;
  timeout: Temporal.DurationLike;
}

const encoder = new TextEncoder();

/**
 * A plain HTTP health check: a HEAD request through the outbound, healthy when the
 * status is 2xx or 3xx. The latency includes connecting through the carrier chain.
 */
export function httpCheck(daemon: Daemon, options: HttpCheckOptions): HealthCheck {
  const { domain, ip, port } = options.target;
  const name = domain ?? (ip?.version === 6 ? `[${ip.toString()}]` : String(ip));
  const host = port === 80 ? name : `${name}:${port}`;
  const request = encoder.encode(
    `HEAD ${options.path ?? "/generate_204"} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
  );

  return async (outbound) => {
    const result = await daemon.probe(outbound, {
      target: options.target,
      request,
      // "HTTP/1.1 204", which can arrive in several reads.
      length: 12,
      timeout: options.timeout,
    });
    const status = /^HTTP\/1\.[01] ([0-9]{3})/.exec(
      String.fromCharCode(...result.response.subarray(0, 16)),
    );
    const code = Number(status?.[1]);
    if (!(code >= 200 && code < 400)) {
      throw new Error(`health check returned ${status ? code : "no HTTP status"}`);
    }
    return result.latency;
  };
}

/** Chooses the outbound that routing uses for a set of members. */
export interface Group extends Disposable {
  /** The outbound routing should use now. */
  readonly current: Outbound;
  /** Replace the members, for example after a subscription update. */
  update(outbounds: readonly Outbound[]): void;
  /** Stop health checks. Members stay open; closing them is up to their owner. */
  close(): void;
}

export interface Selector extends Group {
  /** Make a member current until the next selection or update. */
  select(outbound: Outbound): void;
}

/** A group whose current member policy picks explicitly; it starts with the first one. */
export function selector(outbounds: readonly Outbound[]): Selector {
  let members = nonEmpty(outbounds);
  let current = members[0];

  return {
    get current() {
      return current;
    },
    update(outbounds) {
      members = nonEmpty(outbounds);
      if (!members.some((member) => member.equals(current))) current = members[0];
    },
    select(outbound) {
      if (!members.some((member) => member.equals(outbound))) {
        throw new Error("outbound is not a member of this group");
      }
      current = outbound;
    },
    close() {},
    [Symbol.dispose]() {},
  };
}

export interface CheckedGroupOptions {
  outbounds: readonly Outbound[];
  check: HealthCheck;
  /** Time between check rounds. Rounds stop on disposal or when `signal` aborts. */
  interval: Temporal.DurationLike;
  /** Optional signal that also stops check rounds, such as `daemon.signal`. */
  signal?: AbortSignal;
}

/** A group that picks its member from health checks. */
export interface CheckedGroup extends Group {
  /** Check every member now and pick again. */
  check(): Promise<void>;
}

export interface FastestOptions extends CheckedGroupOptions {
  /** Keep the current member unless another is faster by more than this duration. */
  tolerance?: Temporal.DurationLike;
}

/** Uses the member with the lowest checked latency; until a round finds one, the first. */
export function fastest(options: FastestOptions): CheckedGroup {
  const tolerance = options.tolerance ? durationMilliseconds(options.tolerance) : 0;
  return checked(options, (members, latencies, current) => {
    let best: { member: Outbound; latency: number } | undefined;
    for (const member of members) {
      const latency = latencies.get(member);
      if (latency !== undefined && (best === undefined || latency < best.latency)) {
        best = { member, latency };
      }
    }
    if (best === undefined) return current;

    const kept = latencies.get(current);
    return kept !== undefined && kept - best.latency <= tolerance ? current : best.member;
  });
}

/** Uses the first member, in order, that passed its last check; the first if none did. */
export function fallback(options: CheckedGroupOptions): CheckedGroup {
  return checked(
    options,
    (members, latencies) => members.find((member) => latencies.has(member)) ?? members[0],
  );
}

/** Runs check rounds and picks the current member from the latencies of healthy members. */
function checked(
  options: CheckedGroupOptions,
  pick: (members: Members, latencies: Map<Outbound, number>, current: Outbound) => Outbound,
): CheckedGroup {
  let members = nonEmpty(options.outbounds);
  const intervalMs = durationMilliseconds(options.interval);
  let current = members[0];
  const stopped = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([options.signal, stopped.signal])
    : stopped.signal;
  let rounds = 0;

  const check = async () => {
    if (signal.aborted) return;
    const round = ++rounds;
    const checked = members;
    // A check that throws instead of rejecting fails only its own member.
    const results = await Promise.allSettled(checked.map(async (member) => options.check(member)));
    // A later round, an update, or closing makes these measurements stale.
    if (signal.aborted || round !== rounds || checked !== members) return;

    const latencies = new Map<Outbound, number>();
    checked.forEach((member, index) => {
      const result = results[index];
      if (result?.status === "fulfilled") {
        latencies.set(member, durationMilliseconds(result.value));
      }
    });
    current = pick(members, latencies, current);
  };

  (async () => {
    while (!signal.aborted) {
      await check();
      await sleep(intervalMs, signal);
    }
  })().catch(() => {
    // Closing the group or aborting `signal` ends the check loop.
  });

  const close = () => stopped.abort();

  return {
    get current() {
      return current;
    },
    update(outbounds) {
      members = nonEmpty(outbounds);
      current = members.find((member) => member.equals(current)) ?? members[0];
      if (!signal.aborted) {
        check().catch((error) => log("warn", `group check failed: ${String(error)}`));
      }
    },
    check,
    close,
    [Symbol.dispose]: close,
  };
}

/** Group members; a group always has a current member. */
type Members = readonly [Outbound, ...Outbound[]];

function nonEmpty(outbounds: readonly Outbound[]): Members {
  const [first, ...rest] = outbounds;
  if (first === undefined) throw new Error("a group needs at least one outbound");
  return [first, ...rest];
}

export interface SubscriptionOptions {
  /**
   * Loads the subscribed outbounds. Each key identifies one outbound and must change
   * whenever its configuration changes.
   */
  load: () => Promise<ReadonlyMap<string, OutboundConfig>>;
  /** Time between loads. Updates end on disposal or daemon shutdown. */
  interval: Temporal.DurationLike;
  /** Receives the open outbounds after each change, for example `group.update`. */
  update: (outbounds: readonly Outbound[]) => void;
  /** Deadline for outbounds that left the subscription to finish their sessions. */
  drain?: Temporal.DurationLike;
}

export interface Subscription extends Disposable {
  readonly outbounds: readonly Outbound[];
  /** Load and apply the subscription now. */
  refresh(): Promise<void>;
  /** Stop periodic updates. Outbounds stay open; drain them through `outbounds` if needed. */
  close(): void;
}

/**
 * Keeps a set of outbounds in sync with a subscription. Outbounds for new keys are created
 * and passed to `update` before the outbounds of removed keys drain, so routing moves
 * away from them first. The first load must succeed; later failures, including a
 * load without any usable outbound, are logged and keep the current outbounds.
 */
export async function subscription(
  daemon: Daemon,
  options: SubscriptionOptions,
): Promise<Subscription> {
  const intervalMs = durationMilliseconds(options.interval);
  if (options.drain !== undefined) durationMilliseconds(options.drain);
  let outbounds = new Map<string, Outbound>();
  let initialized = false;
  const stopped = new AbortController();
  const signal = AbortSignal.any([daemon.signal, stopped.signal]);
  // Refreshes run one at a time, so each compares against the outbounds the last one left.
  let previous = Promise.resolve();

  const refresh = () => {
    const applied = previous.then(apply);
    previous = applied.catch(() => {});
    return applied;
  };

  const closeOutbound = (outbound: Outbound) => {
    try {
      outbound.close();
    } catch (error) {
      log("warn", `subscription outbound cleanup failed: ${String(error)}`);
    }
  };

  const abortIfStopped = () => {
    if (!signal.aborted) return false;
    if (!initialized) {
      throw signal.reason ?? new Error("subscription aborted");
    }
    return true;
  };

  const apply = async () => {
    if (abortIfStopped()) return;
    const loaded = await options.load();
    if (abortIfStopped()) return;

    const created = new Set<Outbound>();
    const closeCreated = () => {
      for (const outbound of created) {
        created.delete(outbound);
        closeOutbound(outbound);
      }
    };
    signal.addEventListener("abort", closeCreated, { once: true });
    let resolved: ([string, Outbound] | undefined)[];
    try {
      resolved = await Promise.all(
        [...loaded].map(async ([key, config]): Promise<[string, Outbound] | undefined> => {
          const existing = outbounds.get(key);
          if (existing) return [key, existing];
          if (signal.aborted) return undefined;
          try {
            const outbound = await daemon.outbound(config);
            if (signal.aborted) {
              closeOutbound(outbound);
              return undefined;
            }
            created.add(outbound);
            return [key, outbound];
          } catch (error) {
            log("warn", `subscription outbound ${key} failed: ${String(error)}`);
            return undefined;
          }
        }),
      );
    } finally {
      signal.removeEventListener("abort", closeCreated);
    }
    if (signal.aborted) {
      closeCreated();
      abortIfStopped();
      return;
    }

    const next = new Map<string, Outbound>();
    for (const entry of resolved) {
      if (entry) next.set(entry[0], entry[1]);
    }

    // Routing needs an outbound, so an update without any keeps the current ones.
    if (next.size === 0) throw new Error("subscription has no usable outbounds");

    const removed = [...outbounds].filter(([key]) => !next.has(key));
    try {
      options.update([...next.values()]);
    } catch (error) {
      // Routing kept the current outbounds, so the new ones were never used.
      for (const outbound of created) {
        outbound.close();
      }
      throw error;
    }
    outbounds = next;
    initialized = true;
    const drainOptions = options.drain ? { timeout: options.drain } : undefined;
    for (const [key, outbound] of removed) {
      try {
        outbound.drain(drainOptions);
      } catch (error) {
        log("warn", `subscription outbound ${key} could not drain: ${String(error)}`);
      }
    }
  };

  await refresh();
  (async () => {
    while (!signal.aborted) {
      await sleep(intervalMs, signal);
      await refresh().catch((error) => log("warn", `subscription update failed: ${String(error)}`));
    }
  })().catch(() => {
    // Closing the subscription or stopping the daemon aborts the delay, which ends updates.
  });

  const close = () => stopped.abort();

  return {
    get outbounds() {
      return [...outbounds.values()];
    },
    refresh,
    close,
    [Symbol.dispose]: close,
  };
}

export interface CommandResult {
  /** The exit status, unless a signal ended the command. */
  status: number | undefined;
  stderr: string;
}

function runCommand(argv: readonly string[]): Promise<CommandResult> {
  const [program, ...args] = argv;
  if (program === undefined) return Promise.reject(new Error("command needs a program"));
  return new Promise((resolve, reject) => {
    execFile(program, args, { encoding: "utf8" }, (error, _stdout, stderr) => {
      if (error && typeof error.code === "string") {
        reject(new Error(`spawn ${program}: ${error.message}`));
        return;
      }
      let status: number | undefined = 0;
      if (error) {
        status = typeof error.code === "number" ? error.code : undefined;
      }
      resolve({ status, stderr });
    });
  });
}

export interface AutoRouteOptions {
  /** The TUN interface name given to `tunInbound`. */
  interface: string;
  /** The TUN inbound to route traffic through. */
  inbound: Inbound;
  /**
   * Socket mark of traffic that bypasses the TUN. Set the same `mark` on the
   * host network carriers of outbounds that reach the network directly.
   */
  mark: number;
  /** Routing table that holds the default route through the TUN. Defaults to 2022. */
  table?: number;
  /** The rules use this priority and the next two. Defaults to 9000. */
  priority?: number;
  /** Deadline for the TUN to drain before the routes are removed. Defaults to 5 seconds. */
  drain?: Temporal.DurationLike;
  /**
   * By default, the TUN keeps its routes while it drains to prevent traffic
   * from bypassing the proxy. New connections through the TUN fail during the
   * drain. Set to `false` to remove the routes first and allow traffic to bypass
   * the proxy during the drain.
   */
  drainFirst?: boolean;
  /** Aborts installation if triggered while routes are being installed, cleaning up partial rules. */
  signal?: AbortSignal;
  /** Runs the `ip` commands. Defaults to `node:child_process`'s `execFile`. */
  exec?: (argv: readonly string[]) => Promise<CommandResult>;
}

/** Host routing rules installed by `autoRoute`; closing drains the TUN and removes them. */
export interface AutoRoute extends AsyncDisposable {
  /** Drains the TUN (when `drainFirst` is enabled) and removes the routes and rules. Idempotent. */
  close(): Promise<void>;
}

/**
 * Routes host IPv4 and IPv6 traffic through a TUN inbound. Requires Linux, the
 * `ip` command, and permission to change routes and policy rules. Traffic with
 * the configured mark bypasses the TUN. Routes in the main table that are more
 * specific than a default route, such as local network routes, stay in use.
 *
 * Reserve the routing table and all three rule priorities exclusively for this
 * instance in both IPv4 and IPv6. Startup and disposal clear every route in the
 * table and every rule at those priorities, regardless of who created them.
 * Manage the returned handle with `await using` or call `close()`.
 */
export async function autoRoute(options: AutoRouteOptions): Promise<AutoRoute> {
  if (options.drain !== undefined) durationMilliseconds(options.drain);
  const table = String(options.table ?? 2022);
  const priority = options.priority ?? 9000;
  const rules: [priority: string, selector: string[]][] = [
    [String(priority), ["fwmark", String(options.mark), "lookup", "main"]],
    [String(priority + 1), ["lookup", "main", "suppress_prefixlength", "0"]],
    [String(priority + 2), ["lookup", table]],
  ];
  const run = options.exec ?? runCommand;
  const ip = async (argv: string[]) => {
    const result = await run(["ip", ...argv]);
    if (result.status !== 0) {
      throw new Error(`ip ${argv.join(" ")} failed: ${result.stderr.trim()}`);
    }
  };

  const remove = async () => {
    for (const family of ["-4", "-6"]) {
      for (const [priority] of rules) {
        // Each deletion removes one rule; a failure means none is left.
        while ((await run(["ip", family, "rule", "del", "priority", priority])).status === 0) {}
      }
      // Flushing fails when the table does not exist, which leaves nothing to remove.
      await run(["ip", family, "route", "flush", "table", table]);
    }
  };

  let closed: Promise<void> | undefined;
  const close = () => {
    closed ??= (async () => {
      try {
        if (options.drainFirst ?? true) {
          options.inbound.drain({ timeout: options.drain ?? { seconds: 5 } });
          await options.inbound.wait();
        }
      } finally {
        await remove();
      }
    })();
    return closed;
  };

  if (options.signal?.aborted) {
    throw options.signal.reason;
  }

  await remove();
  try {
    for (const family of ["-4", "-6"]) {
      await ip([family, "route", "replace", "default", "dev", options.interface, "table", table]);
      if (options.signal?.aborted) throw options.signal.reason;
      for (const [priority, selector] of rules) {
        await ip([family, "rule", "add", "priority", priority, ...selector]);
        if (options.signal?.aborted) throw options.signal.reason;
      }
    }
  } catch (error) {
    // Partial routes could send traffic into the TUN without the bypass rules.
    await remove();
    closed = Promise.resolve();
    throw error;
  }

  return Object.freeze({
    close,
    [Symbol.asyncDispose]: close,
  });
}
