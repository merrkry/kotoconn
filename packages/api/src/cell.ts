import { log } from "@kotoconn/bindings";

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
