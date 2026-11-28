#[path = "support/resources.rs"]
mod resources;

use kotoconn_config::ResolvePolicy;
use kotoconn_script::Script;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);

async fn load(source: &str) -> (Script, ResolvePolicy) {
    let (script, recorder) = resources::load(source).await;
    (script, recorder.resolve_server())
}

// Policies record events in `log`; their resolve handler fails unless `log` matches `name`.
const CHECK_LOG: &str = "if (log.join('|') !== name) throw Error(`log: ${log.join('|')}`);";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sleep_waits_for_its_timeout_and_rejects_once_shutdown_starts() {
    let (script, id) = load(&format!(
        r#"
        import {{ kotoconn as k }} from '@kotoconn/bindings';
        import {{ sleep }} from '@kotoconn/api';
        const log = [];
        const slept = sleep(k.timeout(1)).then(() => log.push('slept'));
        sleep(k.timeout(3600000)).then(() => log.push('woke'), () => log.push('pending rejected'));
        await k.outbound({{via: k.host_network({{}}), protocol: k.direct_outbound({{}}), resolve_server: async name => {{
            await slept;
            if (name === 'late') {{
                await sleep(k.timeout(60000)).then(() => log.push('late slept'), () => log.push('late rejected'));
                return [];
            }}
            {CHECK_LOG}
            return [];
        }}}});
    "#
    ))
    .await;

    script.resolve(&id, "slept").await.unwrap();
    script.shutdown().await.unwrap();
    script.resolve(&id, "late").await.unwrap();
    script
        .resolve(&id, "slept|pending rejected|late rejected")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_hooks_run_newest_first_one_at_a_time_despite_failures() {
    let (script, id) = load(&format!(
        r#"
        import {{ kotoconn as k }} from '@kotoconn/bindings';
        import {{ exec, sleep }} from '@kotoconn/api';
        const log = [];
        k.on_shutdown(() => {{ log.push('first'); }});
        k.on_shutdown(async () => {{ throw Error('rejected hook'); }});
        k.on_shutdown(() => {{ throw Error('thrown hook'); }});
        k.on_shutdown(async () => {{
            const result = await exec(['sh', '-c', 'cat; echo diagnostic >&2; exit 3'], {{ input: 'input' }});
            await sleep(k.timeout(0)).catch(() => log.push('sleep rejected'));
            log.push(`${{result.status}} ${{result.signal}} ${{result.stdout}} ${{result.stderr.trim()}}`);
        }});
        await k.outbound({{via: k.host_network({{}}), protocol: k.direct_outbound({{}}), resolve_server: name => {{
            if (name === 'register') k.on_shutdown(() => {{ log.push('registered later'); }});
            else if (name === 'register again') k.on_shutdown(() => {{}});
            else {CHECK_LOG}
            return [];
        }}}});
    "#
    ))
    .await;

    script.resolve(&id, "register").await.unwrap();
    tokio::time::timeout(TIMEOUT, script.shutdown())
        .await
        .unwrap()
        .unwrap();

    script
        .resolve(
            &id,
            "registered later|sleep rejected|3 undefined input diagnostic|first",
        )
        .await
        .unwrap();
    let error = script.resolve(&id, "register again").await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("shutdown hooks have already run"),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_reports_results_and_rejects_failures() {
    let directory = tempfile::tempdir().unwrap();
    let pid_file = directory.path().join("pid");
    let (script, id) = load(&format!(
        r#"
        import {{ kotoconn as k }} from '@kotoconn/bindings';
        import {{ exec }} from '@kotoconn/api';
        const log = [];
        const rejects = async (promise, message) => {{
            try {{ await promise; }} catch (error) {{
                if (String(error).includes(message)) return log.push(message);
                throw error;
            }}
            throw Error(`expected rejection: ${{message}}`);
        }};
        await k.outbound({{via: k.host_network({{}}), protocol: k.direct_outbound({{}}), resolve_server: async name => {{
            if (name !== 'run') {{ {CHECK_LOG} return []; }}

            const empty = await exec(['cat']);
            log.push(`${{empty.status}} ${{empty.signal}} [${{empty.stdout}}]`);
            const killed = await exec(['sh', '-c', 'kill -9 $$']);
            log.push(`${{killed.status}} ${{killed.signal}}`);
            const lossy = await exec(['printf', '\\377']);
            log.push(lossy.stdout === '\uFFFD' ? 'lossy' : `bytes ${{lossy.stdout}}`);

            await rejects(exec([]), 'needs a program');
            await rejects(exec(['/nonexistent/kotoconn-program']), 'spawn');
            await rejects(exec(
                ['sh', '-c', 'sleep 1000 & echo $! > "$1"; wait', 'sh', {pid_file:?}],
                {{ timeout: k.timeout(200) }},
            ), 'timed out');
            return [];
        }}}});
    "#,
        pid_file = pid_file.to_str().unwrap(),
    ))
    .await;

    tokio::time::timeout(TIMEOUT, script.resolve(&id, "run"))
        .await
        .unwrap()
        .unwrap();
    script
        .resolve(
            &id,
            "0 undefined []|undefined SIGKILL|lossy|needs a program|spawn|timed out",
        )
        .await
        .unwrap();

    // The timeout kills the shell's background child too. It can fire before the shell
    // records the child's PID; then nothing is left to observe.
    if let Some(pid) = std::fs::read_to_string(&pid_file)
        .ok()
        .and_then(|pid| pid.trim().parse::<u32>().ok())
    {
        tokio::time::timeout(TIMEOUT, exited(pid)).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_kills_running_programs_and_leaves_what_exited_programs_started() {
    let directory = tempfile::tempdir().unwrap();
    let running = directory.path().join("running");
    let left = directory.path().join("left");
    let (script, id) = load(&format!(
        r#"
        import {{ kotoconn as k }} from '@kotoconn/bindings';
        import {{ exec }} from '@kotoconn/api';
        const record = 'echo $$ > "$1.tmp" && mv "$1.tmp" "$1"';
        await k.outbound({{via: k.host_network({{}}), protocol: k.direct_outbound({{}}), resolve_server: async name => {{
            if (name === 'start') {{
                exec(['sh', '-c', `${{record}} && exec sleep 1000`, 'sh', {running:?}]);
            }} else {{
                // The shell exits once it has started the sleep, which keeps running.
                await exec(['sh', '-c', `sh -c '${{record}} && exec sleep 1000' sh "$1" > /dev/null 2>&1 &`, 'sh', {left:?}]);
            }}
            return [];
        }}}});
    "#,
        running = running.to_str().unwrap(),
        left = left.to_str().unwrap(),
    ))
    .await;

    script.resolve(&id, "start").await.unwrap();
    script.resolve(&id, "leave").await.unwrap();
    let running = recorded(&running).await;
    let left = recorded(&left).await;

    script.stop();
    script.finished().await.unwrap();
    tokio::time::timeout(TIMEOUT, exited(running))
        .await
        .unwrap();
    let alive = std::fs::exists(format!("/proc/{left}")).unwrap();
    let _ = std::process::Command::new("kill")
        .arg(left.to_string())
        .status();
    assert!(alive, "the exited program's background process was killed");
}

/// The PID that a program wrote to `path`.
async fn recorded(path: &std::path::Path) -> u32 {
    tokio::time::timeout(TIMEOUT, async {
        loop {
            if let Some(pid) = std::fs::read_to_string(path)
                .ok()
                .and_then(|pid| pid.trim().parse().ok())
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap()
}

// SIGKILL delivery is asynchronous, and the child may stay a zombie until it is reaped.
async fn exited(pid: u32) {
    loop {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return,
            Ok(stat)
                if stat
                    .rsplit_once(") ")
                    .is_some_and(|(_, rest)| rest.starts_with('Z')) =>
            {
                return;
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}
