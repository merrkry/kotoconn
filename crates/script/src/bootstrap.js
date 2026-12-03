"use strict";
// The main script of a policy environment. It serves the kotoconn modules and
// TypeScript, runs the entry module's default export with `daemon`, and reports
// readiness, completion, unhandled errors and shutdown to native code.

const { createRequire, registerHooks } = require("node:module");
const { existsSync, readFileSync } = require("node:fs");
const { fileURLToPath, pathToFileURL } = require("node:url");
const {
  types: { isPromise },
} = require("node:util");

process.setSourceMapsEnabled(true);

const [, entry] = process.argv;

const BINDINGS = "kotoconn://bindings";
const API_BASE = "kotoconn://api/";
const API_ENTRY = `${API_BASE}index.ts`;
// The main script's own import() only reaches built-in modules. A CommonJS module
// loaded through the regular loader imports with the default ESM loader.
const LOADER = "file:///kotoconn/loader.cjs";

const binding = process._linkedBinding("kotoconn");

const controller = new AbortController();
const shutdownReason = new Error("policy is shutting down");
let resolveStopped;
const stopped = new Promise((resolve) => {
  resolveStopped = resolve;
});
controller.signal.addEventListener("abort", () => resolveStopped(), { once: true });

const TemporalDuration = Temporal.Duration;

function parseDuration(value) {
  try {
    const duration = TemporalDuration.from(value);
    if (duration.years !== 0 || duration.months !== 0 || duration.weeks !== 0) {
      return "calendar units (years, months, weeks) are not supported";
    }
    if (duration.sign < 0) {
      return "duration must not be negative";
    }
    return [
      duration.days,
      duration.hours,
      duration.minutes,
      duration.seconds,
      duration.milliseconds,
      duration.microseconds,
      duration.nanoseconds,
    ];
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

function makeDuration(seconds, milliseconds, microseconds, nanoseconds) {
  return new TemporalDuration(0, 0, 0, 0, 0, 0, seconds, milliseconds, microseconds, nanoseconds);
}

const dnsDecisions = new WeakMap();
const weakMapSet = WeakMap.prototype.set.bind(dnsDecisions);
const weakMapGet = WeakMap.prototype.get.bind(dnsDecisions);
const promiseThen = Promise.prototype.then;
const reflectApply = Reflect.apply;
const setDnsAnswer = (decision, answer) => {
  weakMapSet(decision, answer);
};
const getDnsAnswer = (decision) => weakMapGet(decision);

const {
  exports: bindings,
  daemon,
  internal,
  resources,
} = binding.start({
  awaitThenable,
  shutdown,
  describe,
  parseDuration,
  makeDuration,
  setDnsAnswer,
  getDnsAnswer,
});
for (const Resource of resources) {
  Resource.prototype[Symbol.asyncDispose] = async function () {
    this.drain();
    await this.wait();
  };
}
// For the modules that the bootstrap serves.
binding.exports = Object.freeze(bindings);

let shuttingDown = false;
let readyCalled = false;
let readyTimer;
let readySettled = false;
let doneSettled = false;

function abortShutdown() {
  shuttingDown = true;
  if (!controller.signal.aborted) controller.abort(shutdownReason);
}

function reportReady(failure) {
  if (readySettled) return;
  readySettled = true;
  internal.ready(failure);
}

async function reportDone(failure) {
  if (doneSettled) return;
  doneSettled = true;
  if (!controller.signal.aborted) {
    abortShutdown();
    // Let `daemon.stopped` continuations run before signaling completion to Rust.
    await nextImmediate();
  }
  internal.done(failure);
}

// Reasons that fail startup; `undefined` once readiness has been settled.
let failures = [];

function formatFailure({ kind, reason }) {
  const label = kind === "rejection" ? "unhandled promise rejection" : "uncaught exception";
  return `${label} during startup: ${reason}`;
}

function takeFailures() {
  const entries = failures ?? [];
  failures = undefined;
  return entries;
}

function flushStartupFailures() {
  for (const { kind, reason } of takeFailures()) internal.report(kind, reason);
}

function report(kind, reason) {
  if (failures === undefined) {
    internal.report(kind, reason);
  } else {
    failures.push({ kind, reason });
  }
}

process.on("unhandledRejection", (reason) => report("rejection", describe(reason)));
process.on("uncaughtException", (error) => report("exception", describe(error)));

const nextImmediate = () => new Promise((resolve) => setImmediate(resolve));

Object.defineProperties(daemon, {
  signal: { value: controller.signal, enumerable: true },
  stopped: { value: stopped, enumerable: true },
  ready: {
    value() {
      if (readyCalled) return;
      readyCalled = true;
      readyTimer = setImmediate(() => {
        readyTimer = undefined;
        if (readySettled) return;
        const entries = takeFailures();
        reportReady(entries.length > 0 ? entries.map(formatFailure).join("; ") : undefined);
      });
    },
    enumerable: true,
  },
  serve: {
    value() {
      daemon.ready();
      return stopped;
    },
    enumerable: true,
  },
});
Object.freeze(daemon);

function resolveApiModule(specifier, parentURL) {
  if (specifier === "@kotoconn/api") return API_ENTRY;
  if (
    typeof parentURL !== "string" ||
    !parentURL.startsWith(API_BASE) ||
    (!specifier.startsWith("./") && !specifier.startsWith("../"))
  ) {
    return undefined;
  }
  const resolved = new URL(specifier, parentURL).href;
  if (!resolved.startsWith(API_BASE) || !resolved.endsWith(".js")) return undefined;
  const target = `${resolved.slice(0, -3)}.ts`;
  return internal.loadApi(target) !== undefined ? target : undefined;
}

function resolveTsSibling(specifier, parentURL) {
  if (
    typeof parentURL !== "string" ||
    !parentURL.startsWith("file:") ||
    (!specifier.startsWith("./") && !specifier.startsWith("../"))
  ) {
    return undefined;
  }
  if (!/\.m?ts$/.test(new URL(parentURL).pathname)) return undefined;
  const resolved = new URL(specifier, parentURL);
  if (resolved.protocol !== "file:") return undefined;
  let tsPathname;
  if (resolved.pathname.endsWith(".js")) {
    tsPathname = `${resolved.pathname.slice(0, -3)}.ts`;
  } else if (resolved.pathname.endsWith(".mjs")) {
    tsPathname = `${resolved.pathname.slice(0, -4)}.mts`;
  } else {
    return undefined;
  }
  if (existsSync(fileURLToPath(resolved))) return undefined;
  const candidate = new URL(resolved);
  candidate.pathname = tsPathname;
  return existsSync(fileURLToPath(candidate)) ? candidate.href : undefined;
}

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@kotoconn/bindings") return { url: BINDINGS, shortCircuit: true };
    const apiUrl = resolveApiModule(specifier, context.parentURL);
    if (apiUrl !== undefined) return { url: apiUrl, shortCircuit: true };
    if (specifier === LOADER) return { url: LOADER, format: "commonjs", shortCircuit: true };
    const tsUrl = resolveTsSibling(specifier, context.parentURL);
    if (tsUrl !== undefined) return { url: tsUrl, shortCircuit: true };
    return next(specifier, context);
  },
  load(url, context, next) {
    if (url === BINDINGS) {
      const names = Object.keys(binding.exports);
      const source = [
        'const b = process._linkedBinding("kotoconn").exports;',
        ...names.map((name) => `export const ${name} = b.${name};`),
      ].join("\n");
      return { format: "module", source, shortCircuit: true };
    }
    if (url.startsWith(API_BASE)) {
      const source = internal.loadApi(url);
      if (source !== undefined) {
        return { format: "module", source, shortCircuit: true };
      }
    }
    if (url === LOADER) {
      const source = "module.exports = (url) => import(url);";
      return { format: "commonjs", source, shortCircuit: true };
    }
    if (url.startsWith("file:") && /\.m?ts$/.test(new URL(url).pathname)) {
      const path = fileURLToPath(url);
      const source = internal.transpile(path, readFileSync(path, "utf8"));
      return { format: "module", source, shortCircuit: true };
    }
    return next(url, context);
  },
});

/** Describes a thrown value for logs; describing must not throw itself. */
function describe(value) {
  try {
    if (value instanceof Error && typeof value.stack === "string") return value.stack;
    return String(value);
  } catch {
    return "<unprintable value>";
  }
}

const pendingCalls = new FinalizationRegistry((call) => internal.abandon(call));

/** Awaits a thenable whose `.then` property was already read once and reports its settled result. */
function awaitThenable(result, then, call) {
  const token = {};
  let settled = false;
  const settle = (fulfilled, value) => {
    if (settled) return;
    settled = true;
    pendingCalls.unregister(token);
    internal.settle(call, fulfilled, value);
  };
  const onFulfilled = (value) => settle(true, value);
  const onRejected = (error) => settle(false, describe(error));
  if (isPromise(result) && then === promiseThen) {
    pendingCalls.register(result, call, token);
    reflectApply(promiseThen, result, [onFulfilled, onRejected]);
    return;
  }
  const chained = Promise.resolve().then(
    () => new Promise((resolve, reject) => reflectApply(then, result, [resolve, reject])),
  );
  pendingCalls.register(chained, call, token);
  reflectApply(promiseThen, chained, [onFulfilled, onRejected]);
}

function isShutdownAbort(error) {
  const seen = new Set();
  for (let current = error; current && typeof current === "object"; current = current.cause) {
    if (current === shutdownReason) return true;
    if (seen.has(current)) return false;
    seen.add(current);
  }
  return false;
}

function reportShutdownFailure(error) {
  if (isShutdownAbort(error)) return;
  if (error instanceof SuppressedError) {
    reportShutdownFailure(error.suppressed);
    reportShutdownFailure(error.error);
    return;
  }
  internal.report("shutdown", describe(error));
}

async function run() {
  const load = createRequire(entry)(LOADER);
  const mod = await load(pathToFileURL(entry).href);
  if (typeof mod?.default !== "function") {
    throw new TypeError("policy entry module must export a default function");
  }
  await mod.default(daemon);
}

const mainDone = run().then(
  async () => {
    await nextImmediate();
    if (!readySettled) {
      if (readyCalled) {
        const entries = takeFailures();
        reportReady(entries.length > 0 ? entries.map(formatFailure).join("; ") : undefined);
      } else if (shuttingDown) {
        flushStartupFailures();
        reportReady("policy stopped during startup");
      } else {
        const entries = takeFailures();
        const suffix = entries.length > 0 ? `; ${entries.map(formatFailure).join("; ")}` : "";
        reportReady(`policy exited without calling daemon.ready() or daemon.serve()${suffix}`);
        await reportDone(undefined);
        return;
      }
    }
    await reportDone(undefined);
  },
  async (error) => {
    const wasShuttingDown = shuttingDown;
    if (readyTimer !== undefined) {
      clearImmediate(readyTimer);
      readyTimer = undefined;
    }
    if (!readySettled) {
      await nextImmediate();
      if (!readySettled) {
        flushStartupFailures();
        if (wasShuttingDown) {
          reportShutdownFailure(error);
          reportReady("policy stopped during startup");
        } else {
          reportReady(describe(error));
        }
        await reportDone(undefined);
        return;
      }
    }
    if (wasShuttingDown) {
      reportShutdownFailure(error);
      await reportDone(undefined);
    } else {
      await reportDone(describe(error));
    }
  },
);

async function shutdown() {
  abortShutdown();
  await mainDone;
}
