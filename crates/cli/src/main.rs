use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use kotoconn_daemon::{Daemon, Shutdown};
use std::{io::IsTerminal, path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(name = "kotoconn", version, about = "Programmable proxy daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Log output format on stderr; RUST_LOG controls filtering.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
}

#[derive(Clone, Copy, ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Run a policy in the foreground until SIGINT or SIGTERM.
    Run {
        /// TypeScript or JavaScript entry module.
        #[arg(short, long)]
        config: PathBuf,
        /// Seconds to dispose policy resources and drain accepted work.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
        shutdown_timeout: u64,
    },
}

fn main() -> Result<std::process::ExitCode> {
    // Before any thread starts, so that every thread inherits the signal mask.
    let signals = signals::block()?;
    let cli = Cli::parse();
    init_logging(cli.log_format)?;

    let result = execute(cli, signals);
    if let Err(error) = &result {
        tracing::error!(event = "daemon_failed", error = %format_args!("{error:#}"), "daemon failed");
    }

    Ok(if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    })
}

fn execute(cli: Cli, signals: signals::Blocked) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(run(cli, signals));
    // The daemon already drained or cancelled its work. OS resolver calls may be
    // uncancellable; they must not extend the shutdown deadline during runtime drop.
    runtime.shutdown_background();

    result
}

fn init_logging(format: LogFormat) -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env()
        .context("invalid RUST_LOG filter")?;
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);

    match format {
        LogFormat::Text => subscriber
            .with_ansi(std::io::stderr().is_terminal())
            .try_init(),
        LogFormat::Json => subscriber.json().try_init(),
    }
    .map_err(|error| anyhow::anyhow!("initialize logging: {error}"))
}

async fn run(Cli { command, .. }: Cli, signals: signals::Blocked) -> Result<()> {
    match command {
        Command::Run {
            config,
            shutdown_timeout,
        } => {
            let signal = signals.shutdown()?;
            let daemon = Daemon::launch(config, Duration::from_secs(shutdown_timeout))?;

            let running = async {
                daemon.wait_ready().await?;
                tracing::info!(
                    event = "daemon_ready",
                    resources = daemon.resources().len(),
                    "daemon ready"
                );

                let shutdown = daemon.wait().await?;
                if shutdown == Shutdown::TimedOut {
                    bail!("shutdown deadline exceeded; remaining policy work was cancelled");
                }
                tracing::info!(event = "daemon_stopped", "daemon stopped");
                Ok(())
            };
            tokio::select! {
                biased;
                _ = signal => {}
                result = running => return result,
            }

            daemon.stop();
            tracing::info!(event = "daemon_stopping", "daemon stopping");
            if daemon.wait().await? == Shutdown::TimedOut {
                bail!("shutdown deadline exceeded; remaining policy work was cancelled");
            }
            tracing::info!(event = "daemon_stopped", "daemon stopped");
        }
    }
    Ok(())
}

/// Shutdown signals. Embedded Node.js installs its own signal handlers, so the
/// daemon blocks the signals in every thread and receives them synchronously.
#[cfg(unix)]
mod signals {
    use anyhow::{Context, Result};
    use std::{future::Future, io, mem::MaybeUninit};

    pub struct Blocked(libc::sigset_t);

    fn check(rc: libc::c_int) -> io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn block() -> Result<Blocked> {
        let mut set = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: `sigemptyset` initializes `set` before `assume_init`, and `sigaddset`
        // + `pthread_sigmask` operate on the initialized signal set with valid signal numbers.
        let set = unsafe {
            check(libc::sigemptyset(set.as_mut_ptr())).context("initialize signal set")?;
            let mut set = set.assume_init();
            check(libc::sigaddset(&mut set, libc::SIGINT)).context("add SIGINT to signal set")?;
            check(libc::sigaddset(&mut set, libc::SIGTERM)).context("add SIGTERM to signal set")?;
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc)).context("block shutdown signals");
            }
            set
        };
        Ok(Blocked(set))
    }

    impl Blocked {
        /// Completes on the first SIGINT or SIGTERM; a second signal exits
        /// immediately so an operator can terminate a hung shutdown.
        pub fn shutdown(self) -> Result<impl Future<Output = ()>> {
            let (received, signal) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("kotoconn-signals".into())
                .spawn(move || {
                    let mut received = Some(received);
                    let mut sig = 0;
                    // SAFETY: `self.0` is an initialized signal set containing SIGINT/SIGTERM,
                    // and `sig` is a valid writable `c_int` out-parameter.
                    while unsafe { libc::sigwait(&self.0, &mut sig) } == 0 {
                        if let Some(tx) = received.take() {
                            let _ = tx.send(());
                        } else {
                            std::process::exit(128 + sig);
                        }
                    }
                })
                .context("listen for shutdown signals")?;
            Ok(async move {
                // A failed wait leaves the daemon running until another stop.
                if signal.await.is_err() {
                    std::future::pending::<()>().await;
                }
            })
        }
    }
}

#[cfg(windows)]
mod signals {
    use anyhow::{Context, Result};
    use std::future::Future;

    pub struct Blocked;

    pub fn block() -> Result<Blocked> {
        Ok(Blocked)
    }

    impl Blocked {
        pub fn shutdown(self) -> Result<impl Future<Output = ()>> {
            let mut ctrl_c = tokio::signal::windows::ctrl_c().context("listen for Ctrl-C")?;
            let mut ctrl_break =
                tokio::signal::windows::ctrl_break().context("listen for Ctrl-Break")?;
            let mut ctrl_close =
                tokio::signal::windows::ctrl_close().context("listen for console close")?;
            let mut ctrl_shutdown =
                tokio::signal::windows::ctrl_shutdown().context("listen for shutdown")?;
            Ok(async move {
                tokio::select! {
                    _ = ctrl_c.recv() => {}
                    _ = ctrl_break.recv() => {}
                    _ = ctrl_close.recv() => {}
                    _ = ctrl_shutdown.recv() => {}
                }
            })
        }
    }
}
