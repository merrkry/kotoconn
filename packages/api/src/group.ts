import { log } from "@kotoconn/bindings";
import type { Daemon, Endpoint, Outbound } from "@kotoconn/bindings";
import { durationMilliseconds, sleep } from "./duration.js";

/** Measures one outbound, resolving to its latency or rejecting when unhealthy. */
export type HealthCheck = (outbound: Outbound, signal?: AbortSignal) => Promise<Temporal.Duration>;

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
  durationMilliseconds(options.timeout);
  const { domain, ip, port } = options.target;
  const name = domain ?? (ip?.version === 6 ? `[${ip.toString()}]` : String(ip));
  const host = port === 80 ? name : `${name}:${port}`;
  const request = encoder.encode(
    `HEAD ${options.path ?? "/generate_204"} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
  );

  return async (outbound, signal) => {
    if (signal?.aborted) {
      throw signal.reason ?? new Error("health check aborted");
    }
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
  const tolerance = options.tolerance !== undefined ? durationMilliseconds(options.tolerance) : 0;
  return checked(options, (members, latencies, current) => {
    let best: { member: Outbound; latency: number } | undefined;
    for (const member of members) {
      const latency = latencies.get(member.id);
      if (latency !== undefined && (best === undefined || latency < best.latency)) {
        best = { member, latency };
      }
    }
    if (best === undefined) return current;

    const kept = latencies.get(current.id);
    return kept !== undefined && kept - best.latency <= tolerance ? current : best.member;
  });
}

/** Uses the first member, in order, that passed its last check; the first if none did. */
export function fallback(options: CheckedGroupOptions): CheckedGroup {
  return checked(
    options,
    (members, latencies) => members.find((member) => latencies.has(member.id)) ?? members[0],
  );
}

/** Runs check rounds and picks the current member from the latencies of healthy members. */
function checked(
  options: CheckedGroupOptions,
  pick: (members: Members, latencies: Map<number, number>, current: Outbound) => Outbound,
): CheckedGroup {
  let members = nonEmpty(options.outbounds);
  const intervalMs = durationMilliseconds(options.interval);
  if (intervalMs <= 0) {
    throw new RangeError("group check interval must be greater than zero");
  }
  let current = members[0];
  const stopped = new AbortController();
  const signal = options.signal
    ? AbortSignal.any([options.signal, stopped.signal])
    : stopped.signal;
  let rounds = 0;
  let roundController: AbortController | undefined;
  signal.addEventListener(
    "abort",
    () => {
      roundController?.abort(signal.reason);
    },
    { once: true },
  );

  const check = async () => {
    if (signal.aborted) return;
    roundController?.abort(new Error("health check round superseded"));
    const controller = new AbortController();
    roundController = controller;
    const roundSignal = AbortSignal.any([signal, controller.signal]);
    const round = ++rounds;
    const checked = members;
    // A check that throws instead of rejecting fails only its own member.
    const results = await Promise.allSettled(
      checked.map(async (member) => options.check(member, roundSignal)),
    );
    // A later round, an update, or closing makes these measurements stale.
    if (signal.aborted || round !== rounds || checked !== members) return;

    const latencies = new Map<number, number>();
    checked.forEach((member, index) => {
      const result = results[index];
      if (result?.status === "fulfilled") {
        try {
          latencies.set(member.id, durationMilliseconds(result.value));
        } catch (error) {
          log("warn", `group health check returned invalid duration: ${String(error)}`);
        }
      }
    });
    current = pick(members, latencies, current);
  };

  (async () => {
    // Defer the initial round by one microtask so an immediate explicit `check()`
    // does not launch a second overlapping probe round.
    await Promise.resolve();
    if (!signal.aborted && rounds === 0) {
      await check();
    }
    while (!signal.aborted) {
      await sleep(intervalMs, signal);
      await check();
    }
  })().catch((error) => {
    // Closing the group or aborting `signal` ends the check loop.
    if (!signal.aborted) {
      log("warn", `group check loop failed: ${String(error)}`);
    }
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
