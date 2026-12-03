/// PEM contents, not file paths. TLS verifies both the certificate and server name.
#[derive(Debug, Clone, Default, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase", optional_fields)]
pub struct TlsClientConfig {
    /// TLS server name; defaults to the configured server's domain or IP.
    pub server_name: Option<String>,
    /// Additional trust anchors alongside Mozilla's public roots.
    pub certificate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, ts_rs::TS)]
#[ts(rename_all = "camelCase")]
pub struct TlsServerConfig {
    /// PEM certificate chain, leaf first.
    pub certificate: String,
    /// PEM private key matching the leaf certificate.
    pub private_key: String,
}
