//! NaiveProxy CONNECT tunnels. Cronet owns outbound TLS/H2/H3; h2 and rustls
//! own inbound TLS/H2. Only the Naive padding codec lives in this adapter.
#[cfg(target_os = "linux")]
mod client;
#[cfg(target_os = "linux")]
mod native;
mod padding;
mod server;
#[cfg(target_os = "linux")]
mod transport;

#[cfg(target_os = "linux")]
pub use client::Client;
pub use server::Server;

use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn authorization(username: &str, password: &str) -> Result<String> {
    ensure!(!username.is_empty(), "Naive username must not be empty");
    ensure!(
        !username.contains(':'),
        "Naive username must not contain ':'"
    );
    Ok(format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    ))
}
