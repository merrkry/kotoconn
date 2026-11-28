"use strict";
// The main script of a policy environment. It serves the kotoconn modules and
// TypeScript, loads the entry module, and reports startup, unhandled errors and
// shutdown to native code.

const { createRequire, registerHooks } = require("node:module");
const { readFileSync } = require("node:fs");
const { fileURLToPath, pathToFileURL } = require("node:url");

const [, entry, id] = process.argv;
// Policy sees the entry module as its only argument.
process.argv.length = 2;

const BINDINGS = "kotoconn:bindings";
const API = "kotoconn:api";
// The main script's own import() only reaches built-in modules. A CommonJS module
// loaded through the regular loader imports with the default ESM loader.
const LOADER = "file:///kotoconn/loader.cjs";

const binding = process._linkedBinding("kotoconn");
const controller = new AbortController();
const { kotoconn, internal } = binding.start(id, { invoke, shutdown, finish });
kotoconn.shutdown_signal = controller.signal;
// For the modules that the bootstrap serves.
binding.kotoconn = kotoconn;
binding.processes = internal.processes;

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@kotoconn/bindings") return { url: BINDINGS, shortCircuit: true };
    if (specifier === "@kotoconn/api") return { url: API, shortCircuit: true };
    if (specifier === LOADER) return { url: LOADER, format: "commonjs", shortCircuit: true };
    return next(specifier, context);
  },
  load(url, context, next) {
    if (url === BINDINGS) {
      const source = 'export const kotoconn = process._linkedBinding("kotoconn").kotoconn;';
      return { format: "module", source, shortCircuit: true };
    }
    if (url === API) return { format: "module", source: internal.api, shortCircuit: true };
    if (url === LOADER) {
      const source = "module.exports = (url) => import(url);";
      return { format: "commonjs", source, shortCircuit: true };
    }
    if (url.startsWith("file:") && /\.m?ts$/.test(url)) {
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

/** Calls a policy function and reports its settled result for `call`. */
function invoke(fn, input, call) {
  let result;
  try {
    result = fn(input);
  } catch (error) {
    internal.settle(call, false, describe(error));
    return;
  }
  Promise.resolve(result).then(
    (value) => internal.settle(call, true, value),
    (error) => internal.settle(call, false, describe(error)),
  );
}

async function shutdown() {
  controller.abort(new Error("policy is shutting down"));
  for (let hook; (hook = internal.next_shutdown_hook()) !== undefined; ) {
    try {
      await hook();
    } catch (error) {
      internal.report("hook", describe(error));
    }
  }
}

// Reasons that fail startup; `undefined` once startup has finished.
let failures = [];

function report(kind, reason) {
  if (failures === undefined) {
    internal.report(kind, reason);
  } else {
    const label = kind === "rejection" ? "unhandled promise rejection" : "uncaught exception";
    failures.push(`${label} during startup: ${reason}`);
  }
}

// A rejection counts as unhandled only if no handler is attached by the time
// the event loop next checks for immediates, so reporting waits until then.
const unhandled = new Map();
let flushing = false;

function flush() {
  flushing = false;
  const reasons = [...unhandled.values()];
  unhandled.clear();
  for (const reason of reasons) report("rejection", reason);
}

process.on("unhandledRejection", (reason, promise) => {
  unhandled.set(promise, describe(reason));
  if (!flushing) {
    flushing = true;
    setImmediate(flush);
  }
});
process.on("rejectionHandled", (promise) => unhandled.delete(promise));
process.on("uncaughtException", (error) => report("exception", describe(error)));

const nextImmediate = () => new Promise((resolve) => setImmediate(resolve));

// Reporting a reason can reject another promise, which schedules another report.
async function finish() {
  while (flushing) await nextImmediate();
}

async function startup() {
  const load = createRequire(entry)(LOADER);
  await load(pathToFileURL(entry).href);
  // A creation's handlers can start another creation.
  while (internal.creations_pending() > 0) {
    await new Promise((resolve) => internal.on_creations_settled(resolve));
    await nextImmediate();
  }
  await nextImmediate();
  flush();
}

startup().then(
  () => {
    const reasons = failures;
    failures = undefined;
    internal.ready(reasons.length > 0 ? reasons.join("; ") : undefined);
  },
  (error) => {
    const reasons = failures;
    failures = undefined;
    for (const reason of reasons) internal.report("rejection", reason);
    internal.ready(describe(error));
  },
);
