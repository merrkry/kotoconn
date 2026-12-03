import { log } from "@kotoconn/bindings";
import type { Daemon, Outbound, OutboundConfig } from "@kotoconn/bindings";
import { durationMilliseconds, sleep } from "./duration.js";

export interface SubscriptionOptions {
  /**
   * Loads the subscribed outbounds. Each key identifies one outbound and must change
   * whenever its configuration changes. `signal` aborts on close or daemon shutdown.
   */
  load: (signal: AbortSignal) => Promise<ReadonlyMap<string, OutboundConfig>>;
  /** Time between loads. Updates end on disposal or daemon shutdown. */
  interval: Temporal.DurationLike;
  /** Receives the open outbounds after each change, for example `group.update`. */
  update: (outbounds: readonly Outbound[]) => void;
  /** Deadline for outbounds that left the subscription to finish their sessions. */
  drain?: Temporal.DurationLike;
}

export interface Subscription extends AsyncDisposable {
  readonly outbounds: readonly Outbound[];
  /** Load and apply the subscription now. */
  refresh(): Promise<void>;
  /**
   * Stop periodic updates, wait for any in-flight refresh, and wait for retiring
   * outbounds to release. Current outbounds stay open; drain them through `outbounds` if needed.
   */
  close(): Promise<void>;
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
  if (intervalMs <= 0) {
    throw new RangeError("subscription interval must be greater than zero");
  }
  if (options.drain !== undefined) durationMilliseconds(options.drain);
  let outbounds = new Map<string, Outbound>();
  let initialized = false;
  const retiring = new Set<Promise<void>>();
  const stopped = new AbortController();
  const signal = AbortSignal.any([daemon.signal, stopped.signal]);
  // Refreshes run one at a time, so each compares against the outbounds the last one left.
  let previous = Promise.resolve();

  const refresh = () => {
    const applied = previous.then(apply);
    previous = applied.catch(() => {});
    return applied;
  };

  const trackRetirement = (key: string, waiting: Promise<void>) => {
    let retirement: Promise<void> | undefined;
    retirement = (async () => {
      try {
        await waiting;
      } catch (error) {
        log("warn", `subscription outbound ${key} wait failed: ${String(error)}`);
      } finally {
        if (retirement !== undefined) retiring.delete(retirement);
      }
    })();
    retiring.add(retirement);
  };

  const closeOutbound = (key: string, outbound: Outbound) => {
    try {
      outbound.close();
      trackRetirement(key, outbound.wait());
    } catch (error) {
      log("warn", `subscription outbound ${key} cleanup failed: ${String(error)}`);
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
    const loaded = await options.load(signal);
    if (abortIfStopped()) return;

    const created = new Map<Outbound, string>();
    const closeCreated = () => {
      for (const [outbound, key] of created) {
        created.delete(outbound);
        closeOutbound(key, outbound);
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
              closeOutbound(key, outbound);
              return undefined;
            }
            created.set(outbound, key);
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
      closeCreated();
      throw error;
    }
    outbounds = next;
    initialized = true;
    const drainOptions = options.drain ? { timeout: options.drain } : undefined;
    for (const [key, outbound] of removed) {
      try {
        outbound.drain(drainOptions);
        trackRetirement(key, outbound.wait());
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
  })().catch((error) => {
    // Closing the subscription or stopping the daemon aborts the delay, which ends updates.
    if (!signal.aborted) {
      log("warn", `subscription update loop failed: ${String(error)}`);
    }
  });

  let closed: Promise<void> | undefined;
  const close = (): Promise<void> => {
    stopped.abort();
    closed ??= (async () => {
      await previous;
      while (retiring.size > 0) {
        await Promise.all([...retiring]);
      }
    })();
    return closed;
  };

  return {
    get outbounds() {
      return [...outbounds.values()];
    },
    refresh,
    close,
    [Symbol.asyncDispose]: close,
  };
}
