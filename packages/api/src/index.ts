import { kotoconn as k } from "@kotoconn/bindings";
import { spawn } from "node:child_process";
import { lookup as resolveHost } from "node:dns/promises";
import { setTimeout as delay } from "node:timers/promises";
import type {
  Outbound,
  OutboundConfig,
  DnsPolicy,
  DnsUpstreamConfig,
  Inbound,
  IpAddr,
  Request,
  Resource,
  Response,
  Endpoint,
  Timeout,
} from "@kotoconn/bindings";

/** Waits for `timeout`. Rejects once shutdown starts, including when it already has. */
export function sleep(timeout: Timeout): Promise<void> {
  return delay(timeout.milliseconds, undefined, { signal: k.shutdown_signal });
}

/**
 * Addresses of a host name from the operating system's resolver, which also reads
 * `/etc/hosts`, without duplicates. Usable directly as a resolve handler.
 */
export async function lookup(name: string): Promise<IpAddr[]> {
  const results = await resolveHost(name, { all: true });
  const addresses = [...new Set(results.map((result) => result.address))];
  return addresses.map((address) => k.ip(address));
}

export interface ExecOptions {
  /** Kills the program and the processes it started once it runs this long. */
  timeout?: Timeout;
  /** Written to the program's standard input, which is empty otherwise. */
  input?: string;
}

export interface ExecResult {
  /** The exit status, unless a signal ended the program. */
  status: number | undefined;
  /** The name of the signal that ended the program, such as `SIGKILL`. */
  signal: string | undefined;
  stdout: string;
  stderr: string;
}

/**
 * Runs a program without a shell until it exits and its output closes. The program
 * gets its own process group, so terminal signals for the daemon do not reach it.
 * A timeout, or the daemon stopping, before the program exits kills its group;
 * processes that a program leaves behind after it exits are its own business.
 */
export function exec(argv: readonly string[], options: ExecOptions = {}): Promise<ExecResult> {
  const [program, ...args] = argv;
  if (program === undefined) return Promise.reject(new Error("exec needs a program"));

  return new Promise((resolve, reject) => {
    const child = spawn(program, args, { detached: true, stdio: "pipe" });
    let exited = false;
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    // A program may exit without reading its input; its result still counts.
    child.stdin.on("error", () => {});
    child.stdin.end(options.input);

    const timer =
      options.timeout &&
      setTimeout(() => {
        if (!exited) processes.kill(child.pid);
        reject(new Error(`${program} timed out after ${options.timeout?.milliseconds} ms`));
      }, options.timeout.milliseconds);

    child.on("spawn", () => processes.started(child.pid));
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(new Error(`spawn ${program}: ${error.message}`));
    });
    child.on("exit", () => {
      exited = true;
      processes.exited(child.pid);
    });
    child.on("close", (status, signal) => {
      clearTimeout(timer);
      resolve({
        status: status ?? undefined,
        signal: signal ?? undefined,
        stdout: Buffer.concat(stdout).toString(),
        stderr: Buffer.concat(stderr).toString(),
      });
    });
  });
}

/** Process groups of running programs, which the runtime kills when it stops. */
const processes: {
  started(pid: number | undefined): void;
  exited(pid: number | undefined): void;
  kill(pid: number | undefined): void;
} = (
  process as unknown as { _linkedBinding(name: string): { processes: typeof processes } }
)._linkedBinding("kotoconn").processes;

export interface DnsServiceOptions {
  upstream: DnsUpstreamConfig;
  outbound: Outbound;
  /** TTL cache capacity in responses. Defaults to 4096; false disables caching. */
  cache?: false | { capacity: number };
  /** Total upstream query deadline. Defaults to 5000 milliseconds. */
  timeout?: Timeout;
}

/** A native DNS service; closing it ends its queries and cached state. */
export interface DnsService extends Resource {
  readonly query: (request: Request) => Promise<Response>;
  readonly handler: DnsPolicy;
  /**
   * A and AAAA addresses of a name and the aliases its CNAME chain reaches; records for
   * other owners are ignored. NXDOMAIN and NODATA give no addresses; other response
   * codes and query errors fail that query. When one query fails and the other gives
   * addresses, they are returned and the failure is logged as a warning; otherwise a failure
   * rejects. Usable directly as a resolve handler.
   */
  readonly resolve: (name: string) => Promise<IpAddr[]>;
}

/** Create one upstream service. */
export async function dns_service(options: DnsServiceOptions): Promise<DnsService> {
  if (options.cache !== undefined && options.cache !== false) {
    const capacity = options.cache.capacity;
    if (!Number.isInteger(capacity) || capacity <= 0 || capacity > 0xffff_ffff) {
      throw new RangeError("DNS cache capacity must be a positive 32-bit integer");
    }
  }

  const service = await k.dns_service({
    upstream: options.upstream,
    outbound: options.outbound,
    cache_capacity: options.cache === false ? 0 : (options.cache?.capacity ?? 4096),
    timeout: options.timeout ?? k.timeout(5000),
  });

  const query = (request: Request) => k.dns_query(service, request);
  const handler: DnsPolicy = async (request) => k.respond(await query(request));

  const lookup = async (name: string, type: "A" | "AAAA") => {
    const request = k.dns_request(name, type);
    const response = await query(request);
    if (response.code !== "NOERROR" && response.code !== "NXDOMAIN") {
      throw new Error(`${type} query for ${name} returned ${response.code}`);
    }

    // Addresses count only for the queried name and the aliases its CNAME chain reaches.
    const aliases = new Map(
      response.answers.flatMap((record) =>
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

    return response.answers.flatMap((record) =>
      (record.type === "A" || record.type === "AAAA") &&
      record.type === type &&
      chain.has(record.name)
        ? [record.data]
        : [],
    );
  };

  const resolve = async (name: string) => {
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
      k.log("warn", `DNS resolution of ${name} ignored a failure: ${failure}`);
    }
    return addresses;
  };

  return Object.freeze({
    query,
    handler,
    resolve,
    close: () => service.close(),
    drain: (options: { timeout: Timeout }) => service.drain(options),
    wait: () => service.wait(),
  });
}

/** Measures one outbound, resolving to a latency in milliseconds or rejecting when unhealthy. */
export type HealthCheck = (outbound: Outbound) => Promise<number>;

export interface HttpCheckOptions {
  /** The HTTP server, reached through the probed outbound. */
  target: Endpoint;
  /** Defaults to `/generate_204`. */
  path?: string;
  timeout: Timeout;
}

/**
 * A plain HTTP health check: a HEAD request through the outbound, healthy when the
 * status is 2xx or 3xx. The latency includes connecting through the carrier chain.
 */
export function http_check(options: HttpCheckOptions): HealthCheck {
  const { domain, ip, port } = options.target;
  const name = domain ?? (ip?.version === 6 ? `[${ip.toString()}]` : String(ip));
  const host = port === 80 ? name : `${name}:${port}`;
  const request = ascii(
    `HEAD ${options.path ?? "/generate_204"} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
  );

  return async (outbound) => {
    const result = await k.probe(outbound, {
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

function ascii(text: string): Uint8Array {
  return Uint8Array.from(text, (character) => character.charCodeAt(0));
}

/** Chooses the outbound that routing uses for a set of members. */
export interface Group {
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
  };
}

export interface CheckedGroupOptions {
  outbounds: readonly Outbound[];
  check: HealthCheck;
  /** Time between check rounds. Rounds start when the group is created and end at shutdown. */
  interval: Timeout;
}

/** A group that picks its member from health checks. */
export interface CheckedGroup extends Group {
  /** Check every member now and pick again. */
  check(): Promise<void>;
}

export interface FastestOptions extends CheckedGroupOptions {
  /** Keep the current member unless another is faster by more than this many milliseconds. */
  tolerance?: number;
}

/** Uses the member with the lowest checked latency; until a round finds one, the first. */
export function fastest(options: FastestOptions): CheckedGroup {
  const tolerance = options.tolerance ?? 0;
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
  let current = members[0];
  let closed = false;
  let rounds = 0;

  const check = async () => {
    const round = ++rounds;
    const checked = members;
    // A check that throws instead of rejecting fails only its own member.
    const results = await Promise.allSettled(checked.map(async (member) => options.check(member)));
    // A later round or an update makes these measurements stale.
    if (round !== rounds || checked !== members) return;

    const latencies = new Map<Outbound, number>();
    checked.forEach((member, index) => {
      const result = results[index];
      if (result?.status === "fulfilled") latencies.set(member, result.value);
    });
    current = pick(members, latencies, current);
  };

  (async () => {
    while (!closed) {
      await check();
      await sleep(options.interval);
    }
  })().catch(() => {
    // Shutdown rejects the sleep, which ends the rounds.
  });

  return {
    get current() {
      return current;
    },
    update(outbounds) {
      members = nonEmpty(outbounds);
      if (!members.some((member) => member.equals(current))) current = members[0];
      check().catch((error) => k.log("warn", `group check failed: ${String(error)}`));
    },
    check,
    close() {
      closed = true;
    },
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
  /** Time between loads. Updates end at shutdown. */
  interval: Timeout;
  /** Receives the open outbounds after each change, for example `group.update`. */
  update: (outbounds: readonly Outbound[]) => void;
  /** Deadline for outbounds that left the subscription to finish their sessions. */
  drain: Timeout;
}

export interface Subscription {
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
export async function subscription(options: SubscriptionOptions): Promise<Subscription> {
  let outbounds = new Map<string, Outbound>();
  let closed = false;
  // Refreshes run one at a time, so each compares against the outbounds the last one left.
  let previous = Promise.resolve();

  const refresh = () => {
    const applied = previous.then(apply);
    previous = applied.catch(() => {});
    return applied;
  };

  const apply = async () => {
    const loaded = await options.load();
    const next = new Map<string, Outbound>();
    for (const [key, config] of loaded) {
      const existing = outbounds.get(key);
      if (existing) {
        next.set(key, existing);
        continue;
      }
      try {
        next.set(key, await k.outbound(config));
      } catch (error) {
        k.log("warn", `subscription outbound ${key} failed: ${String(error)}`);
      }
    }

    // Routing needs an outbound, so an update without any keeps the current ones.
    if (next.size === 0) throw new Error("subscription has no usable outbounds");

    const removed = [...outbounds].filter(([key]) => !next.has(key));
    try {
      options.update([...next.values()]);
    } catch (error) {
      // Routing kept the current outbounds, so the new ones were never used.
      for (const [key, outbound] of next) {
        if (!outbounds.has(key)) outbound.close();
      }
      throw error;
    }
    outbounds = next;
    for (const [key, outbound] of removed) {
      try {
        outbound.drain({ timeout: options.drain });
      } catch (error) {
        k.log("warn", `subscription outbound ${key} could not drain: ${String(error)}`);
      }
    }
  };

  await refresh();
  (async () => {
    while (!closed) {
      await sleep(options.interval);
      if (closed) return;
      await refresh().catch((error) =>
        k.log("warn", `subscription update failed: ${String(error)}`),
      );
    }
  })().catch(() => {
    // Shutdown rejects the sleep, which ends the updates.
  });

  return {
    get outbounds() {
      return [...outbounds.values()];
    },
    refresh,
    close() {
      closed = true;
    },
  };
}

export interface AutoRouteOptions {
  /** The TUN interface name given to `k.tun_inbound`. */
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
  /** Deadline for the TUN to drain before the routes are removed. Defaults to 5000 milliseconds. */
  drain?: Timeout;
  /**
   * By default, the TUN keeps its routes while it drains to prevent traffic
   * from bypassing the proxy. New connections through the TUN fail during the
   * drain. Set to `false` to remove the routes first and allow traffic to bypass
   * the proxy during the drain.
   */
  drain_first?: boolean;
  /** Runs the `ip` commands. Defaults to `exec`. */
  exec?: (argv: readonly string[]) => Promise<ExecResult>;
}

/**
 * Routes host IPv4 and IPv6 traffic through a TUN inbound. Requires Linux, the
 * `ip` command, and permission to change routes and policy rules. Traffic with
 * the configured mark bypasses the TUN. Routes in the main table that are more
 * specific than a default route, such as local network routes, stay in use.
 *
 * Reserve the routing table and all three rule priorities exclusively for this
 * instance in both IPv4 and IPv6. Startup and graceful shutdown clear every
 * route in the table and every rule at those priorities, regardless of who
 * created them. A crash or forced stop can leave entries that affect routing.
 * Restart with the same table and priorities to clear them, or remove the old
 * entries manually before switching to different values.
 */
export async function auto_route(options: AutoRouteOptions): Promise<void> {
  const table = String(options.table ?? 2022);
  const priority = options.priority ?? 9000;
  const rules: [priority: string, selector: string[]][] = [
    [String(priority), ["fwmark", String(options.mark), "lookup", "main"]],
    [String(priority + 1), ["lookup", "main", "suppress_prefixlength", "0"]],
    [String(priority + 2), ["lookup", table]],
  ];
  const run = options.exec ?? exec;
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

  // Registered first, so a startup that fails later still removes the routes.
  let stopping = false;
  k.on_shutdown(async () => {
    stopping = true;
    if (options.drain_first ?? true) {
      options.inbound.drain({ timeout: options.drain ?? k.timeout(5000) });
      await options.inbound.wait();
    }
    await remove();
  });

  await remove();
  try {
    for (const family of ["-4", "-6"]) {
      await ip([family, "route", "replace", "default", "dev", options.interface, "table", table]);
      for (const [priority, selector] of rules) {
        await ip([family, "rule", "add", "priority", priority, ...selector]);
      }
    }
  } catch (error) {
    // Partial routes could send traffic into the TUN without the bypass rules.
    await remove();
    throw error;
  }
  // Shutdown may have removed the routes while these commands still ran.
  if (stopping) await remove();
}
