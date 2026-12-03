//! Shared rustls client/server configuration builders.
use crate::{Endpoint, pem};
use anyhow::{Context, Result};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion, pki_types::ServerName,
};
use std::sync::Arc;

/// Resolve the TLS server name from an explicit override or the server endpoint.
pub fn server_name(override_name: Option<&str>, server: &Endpoint) -> Result<ServerName<'static>> {
    let raw = match override_name {
        Some(name) => name.to_owned(),
        None => match server {
            Endpoint::Ip { address, .. } => address.to_string(),
            Endpoint::Domain { name, .. } => name.clone(),
        },
    };
    ServerName::try_from(raw).context("invalid TLS server name")
}

/// Build the system webpki root store with an optional extra PEM trust anchor bundle.
pub fn root_store(extra_certificate_pem: Option<&str>) -> Result<RootCertStore> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(certificate) = extra_certificate_pem {
        for certificate in pem::certificates(certificate)? {
            roots.add(certificate).context("invalid TLS trust anchor")?;
        }
    }
    Ok(roots)
}

/// Build a rustls `ClientConfig` using the workspace aws-lc-rs provider.
/// Pass `versions = None` for safe default protocol versions.
pub fn client_config(
    extra_certificate_pem: Option<&str>,
    versions: Option<&[&'static SupportedProtocolVersion]>,
    alpn: &[&[u8]],
) -> Result<ClientConfig> {
    let roots = root_store(extra_certificate_pem)?;
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ));
    let builder = match versions {
        Some(versions) => builder.with_protocol_versions(versions)?,
        None => builder.with_safe_default_protocol_versions()?,
    };
    let mut config = builder.with_root_certificates(roots).with_no_client_auth();
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    }
    Ok(config)
}

/// Build a rustls `ServerConfig` using the workspace aws-lc-rs provider.
/// Pass `versions = None` for safe default protocol versions.
pub fn server_config(
    certificate_pem: &str,
    private_key_pem: &str,
    versions: Option<&[&'static SupportedProtocolVersion]>,
    alpn: &[&[u8]],
) -> Result<ServerConfig> {
    let certificates = pem::certificates(certificate_pem)?;
    let key = pem::private_key(private_key_pem)?;
    let builder = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ));
    let builder = match versions {
        Some(versions) => builder.with_protocol_versions(versions)?,
        None => builder.with_safe_default_protocol_versions()?,
    };
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .context("invalid TLS certificate or mismatched private key")?;
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    }
    Ok(config)
}
