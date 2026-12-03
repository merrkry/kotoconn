use anyhow::Result;
use kotoconn_config::{Endpoint, TlsClientConfig, TlsServerConfig};
use kotoconn_protocol::tls;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub(crate) fn client(
    options: Option<&TlsClientConfig>,
    server: &Endpoint,
) -> Result<(TlsConnector, ServerName<'static>)> {
    let name = tls::server_name(options.and_then(|tls| tls.server_name.as_deref()), server)?;
    let config = tls::client_config(
        options.and_then(|tls| tls.certificate.as_deref()),
        None,
        &[],
    )?;
    Ok((TlsConnector::from(Arc::new(config)), name))
}

pub(crate) fn server(options: &TlsServerConfig) -> Result<TlsAcceptor> {
    let config = tls::server_config(&options.certificate, &options.private_key, None, &[])?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
