import type { Inbound } from "@kotoconn/bindings";
import { execFile } from "node:child_process";
import { durationMilliseconds } from "./duration.js";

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
