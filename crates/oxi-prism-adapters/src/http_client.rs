//! Hardened async HTTP client builder using `reqwest 0.13.5` + `rustls` (AWS-LC) + WebPKI roots.
//!
//! Strictly zero `reqwest::blocking`, zero `native-tls`, zero `openssl-sys`, and `Policy::none()` redirects.

use std::time::Duration;

use reqwest::Client;
use reqwest::redirect::Policy;

pub const USER_AGENT: &str = concat!("oxi-prism/", env!("CARGO_PKG_VERSION"));

pub fn build_rustls_config_with_extra_ca(
    extra_ca_certs_der: &[Vec<u8>],
) -> Result<rustls::ClientConfig, String> {
    let mut roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    for der in extra_ca_certs_der {
        roots
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(|err| format!("invalid extra CA certificate: {err}"))?;
    }
    let mut config = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .map_err(|err| err.to_string())?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

pub fn build_hardened_async_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, String> {
    build_hardened_async_client_with_extra_ca_der(connect_timeout, request_timeout, &[])
}

pub fn build_hardened_async_client_with_extra_ca_der(
    connect_timeout: Duration,
    request_timeout: Duration,
    extra_ca_certs_der: &[Vec<u8>],
) -> Result<Client, String> {
    if connect_timeout.is_zero() || request_timeout.is_zero() {
        return Err("connect_timeout and request_timeout must be non-zero".to_string());
    }
    let tls_config = build_rustls_config_with_extra_ca(extra_ca_certs_der)?;
    Client::builder()
        .tls_backend_preconfigured(tls_config)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(Policy::none())
        .no_proxy()
        .user_agent(USER_AGENT)
        .build()
        .map_err(|err| err.to_string())
}

/// Bounded streaming response body reader rejecting oversized payloads before OOM.
pub async fn read_bounded_response_bytes(
    mut response: reqwest::Response,
    limit_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    if let Some(len) = response.content_length()
        && len > limit_bytes as u64
    {
        return Err(BoundedReadError::TooLarge { limit_bytes });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            BoundedReadError::Timeout
        } else {
            BoundedReadError::Transport(err.to_string())
        }
    })? {
        if body.len().saturating_add(chunk.len()) > limit_bytes {
            return Err(BoundedReadError::TooLarge { limit_bytes });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Debug, Clone)]
pub enum BoundedReadError {
    TooLarge { limit_bytes: usize },
    Timeout,
    Transport(String),
}
