//! Policy log events, emitted through the daemon's tracing subscriber.

use crate::convert::js_string_enum;
use ts_rs::TS;

js_string_enum! {
    #[derive(TS)]
    #[ts(rename_all = "lowercase")]
    pub(crate) enum LogLevel {
        Error = "error",
        Warn = "warn",
        Info = "info",
        Debug = "debug",
        Trace = "trace",
    }
}

/// Events use the `policy` target and the span of the call that runs them.
pub(crate) fn log(level: LogLevel, message: &str) {
    match level {
        LogLevel::Error => tracing::error!(target: "policy", "{message}"),
        LogLevel::Warn => tracing::warn!(target: "policy", "{message}"),
        LogLevel::Info => tracing::info!(target: "policy", "{message}"),
        LogLevel::Debug => tracing::debug!(target: "policy", "{message}"),
        LogLevel::Trace => tracing::trace!(target: "policy", "{message}"),
    }
}
