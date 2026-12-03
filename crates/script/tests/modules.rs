#[path = "support/resources.rs"]
mod resources;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imports_files_packages_and_builtins_and_evaluates_shared_modules_once() {
    resources::start(&[
        (
            "lib/value.ts",
            "export enum Kind { Value = 1 }\nexport const state: { count: number } = { count: 0 };",
        ),
        ("lib/entry.ts", "export { state } from './value.ts';"),
        (
            "node_modules/typed/package.json",
            r#"{ "name": "typed", "type": "module", "exports": "./index.ts" }"#,
        ),
        (
            "node_modules/typed/index.ts",
            "export const double = (value: number): number => value * 2;",
        ),
        (
            "main.ts",
            r#"
            import { state } from './lib/entry.ts';
            import { double } from 'typed';
            import { isIP } from 'node:net';
            export default async function (daemon) {
                const again = await import('./lib/../lib/value.ts');
                const withQuery = await import('./lib/value.ts?v=1');
                state.count++;
                if (again.state !== state || again.state.count !== 1) throw Error('module cache');
                if (withQuery.state.count !== 0 || withQuery.Kind.Value !== 1) throw Error('query-string TS import');
                if (double(21) !== 42 || isIP('::1') !== 6) throw Error('imports');
                await daemon.serve();
            }
        "#,
        ),
    ])
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typescript_semantics_survive_transpilation() {
    resources::load(
        r#"
        import type { Missing } from './types-only.ts';
        enum Stage { Ready = 42 }
        export default async function (daemon) {
            const events: string[] = [];
            class Service {
                constructor(readonly value: number) {}
                async run<T>(input: T): Promise<T> {
                    events.push('start');
                    try {
                        if (await Promise.resolve(this.value) !== Stage.Ready) throw Error('constructor');
                        events.push('resume');
                        await Promise.reject(new Error('expected'));
                    } catch (error: unknown) {
                        if (!(error instanceof Error) || error.message !== 'expected') throw error;
                        events.push('catch');
                        return input;
                    } finally {
                        events.push('finally');
                    }
                }
            }
            const pending = new Service(Stage.Ready).run<string>('result' as Missing & string);
            events.push('caller');
            if (await pending !== 'result') throw Error('wrong return value');
            if (events.join(',') !== 'start,caller,resume,catch,finally') throw Error(events.join(','));
            await daemon.serve();
        }
    "#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn propagates_module_resolution_syntax_and_execution_errors() {
    for (source, message) in [
        ("import './missing.ts';", "missing.ts"),
        ("const value: =", "main.ts"),
        ("throw new Error('evaluation failed');", "evaluation failed"),
        (
            "await Promise.reject(new Error('job failed'));",
            "job failed",
        ),
        (
            "export default async function (daemon) { queueMicrotask(() => { throw new Error('task failed'); }); await daemon.serve(); }",
            "uncaught exception during startup",
        ),
    ] {
        let result = resources::start(&[("main.ts", source)]).await;
        let error = result.err().expect("expected module loading to fail");

        assert!(error.to_string().contains(message), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn maps_runtime_stack_traces_to_typescript_lines() {
    // Leading type-only lines are stripped during transpilation, shifting the
    // generated JS line far earlier than line 10 in the TypeScript source.
    let source = concat!(
        "type A = { a: string };\n",
        "type B = { b: number };\n",
        "interface C {\n",
        "    one: A;\n",
        "    two: B;\n",
        "}\n",
        "export type Unused = C;\n",
        "export default async function () {\n",
        "    const label: string = 'mapped boom';\n",
        "    throw new Error(label);\n",
        "}\n",
    );
    let error = resources::start(&[("main.ts", source)])
        .await
        .err()
        .expect("expected policy failure");
    let text = error.to_string();
    assert!(text.contains("mapped boom"), "{text}");
    assert!(
        text.contains("main.ts:10:"),
        "expected stack trace mapped to TypeScript line 10, got:\n{text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resolves_relative_js_and_mjs_imports_to_sibling_typescript_files() {
    resources::start(&[
        ("lib/helper.ts", "export const fromTs: number = 21;"),
        ("lib/mod.mts", "export const fromMts: number = 21;"),
        ("lib/real.js", "export const which = 'js';"),
        ("lib/real.ts", "export const which: string = 'ts';"),
        (
            "main.ts",
            r#"
            import { fromTs } from './lib/helper.js';
            import { fromMts } from './lib/mod.mjs';
            import { which } from './lib/real.js';
            export default async function (daemon) {
                if (fromTs + fromMts !== 42) throw Error('sibling TS fallback failed');
                if (which !== 'js') throw Error(`existing .js should take precedence, got ${which}`);
                await daemon.serve();
            }
            "#,
        ),
    ])
    .await
    .unwrap();

    let missing = resources::start(&[("main.ts", "import './missing.js';")]).await;
    assert!(
        missing
            .err()
            .expect("expected missing .js without sibling .ts to fail")
            .to_string()
            .contains("missing.js")
    );
}
