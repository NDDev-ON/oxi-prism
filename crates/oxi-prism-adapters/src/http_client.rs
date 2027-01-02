//! Hardened async HTTP client builder using `reqwest 0.13.5` + `rustls` (AWS-LC) + WebPKI roots.
//!
//! Strictly zero `reqwest::blocking`, zero `native-tls`, zero `openssl-sys`, and `Policy::none()` redirects.

use std::time::Duration;

use reqwest::Client;
use reqwest::redirect::Policy;

pub const USER_AGENT: &str = concat!("oxi-prism/", env!("CARGO_PKG_VERSION"));

/// Root certificate trust policy for hardened `rustls` (AWS-LC) clients.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CaTrustMode {
    /// Trust the built-in `webpki-roots` bundle only.
    #[default]
    WebPkiDefault,
    /// Trust ONLY the provided DER-encoded custom CA certificates (do NOT union with `webpki-roots`).
    /// Fails closed if empty or if any certificate is invalid X.509 DER.
    CustomCaOnly(Vec<Vec<u8>>),
    /// Trust `webpki-roots` plus optional extra DER-encoded CA certificates
    /// (preserves backward-compatible additive behavior for existing callers).
    WebPkiPlusExtra(Vec<Vec<u8>>),
}

pub fn build_rustls_config_with_ca_trust(
    ca_trust: &CaTrustMode,
) -> Result<rustls::ClientConfig, String> {
    let roots = match ca_trust {
        CaTrustMode::WebPkiDefault => webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect(),
        CaTrustMode::CustomCaOnly(certs) => {
            if certs.is_empty() {
                return Err("custom CA trust mode requires at least one CA certificate".to_string());
            }
            let mut store = rustls::RootCertStore::empty();
            for der in certs {
                store
                    .add(rustls::pki_types::CertificateDer::from(der.clone()))
                    .map_err(|err| format!("invalid custom CA certificate: {err}"))?;
            }
            store
        }
        CaTrustMode::WebPkiPlusExtra(certs) => {
            let mut store: rustls::RootCertStore =
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
            for der in certs {
                store
                    .add(rustls::pki_types::CertificateDer::from(der.clone()))
                    .map_err(|err| format!("invalid extra CA certificate: {err}"))?;
            }
            store
        }
    };
    if roots.is_empty() {
        return Err("TLS root certificate store must not be empty".to_string());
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

pub fn build_rustls_config_with_extra_ca(
    extra_ca_certs_der: &[Vec<u8>],
) -> Result<rustls::ClientConfig, String> {
    if extra_ca_certs_der.is_empty() {
        build_rustls_config_with_ca_trust(&CaTrustMode::WebPkiDefault)
    } else {
        build_rustls_config_with_ca_trust(&CaTrustMode::WebPkiPlusExtra(
            extra_ca_certs_der.to_vec(),
        ))
    }
}

pub fn build_hardened_async_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, String> {
    build_hardened_async_client_with_ca_trust(
        connect_timeout,
        request_timeout,
        &CaTrustMode::WebPkiDefault,
    )
}

pub fn build_hardened_async_client_with_extra_ca_der(
    connect_timeout: Duration,
    request_timeout: Duration,
    extra_ca_certs_der: &[Vec<u8>],
) -> Result<Client, String> {
    let mode = if extra_ca_certs_der.is_empty() {
        CaTrustMode::WebPkiDefault
    } else {
        CaTrustMode::WebPkiPlusExtra(extra_ca_certs_der.to_vec())
    };
    build_hardened_async_client_with_ca_trust(connect_timeout, request_timeout, &mode)
}

pub fn build_hardened_async_client_with_ca_trust(
    connect_timeout: Duration,
    request_timeout: Duration,
    ca_trust: &CaTrustMode,
) -> Result<Client, String> {
    if connect_timeout.is_zero() || request_timeout.is_zero() {
        return Err("connect_timeout and request_timeout must be non-zero".to_string());
    }
    let tls_config = build_rustls_config_with_ca_trust(ca_trust)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_ca_only_rejects_empty_and_invalid_der() {
        let empty_err = build_rustls_config_with_ca_trust(&CaTrustMode::CustomCaOnly(Vec::new()))
            .expect_err("empty CustomCaOnly must fail closed");
        assert!(empty_err.contains("at least one CA certificate"));

        let bad_der_err =
            build_rustls_config_with_ca_trust(&CaTrustMode::CustomCaOnly(vec![vec![0, 1, 2, 3]]))
                .expect_err("invalid DER must fail closed");
        assert!(bad_der_err.contains("invalid custom CA certificate"));

        assert!(build_rustls_config_with_ca_trust(&CaTrustMode::WebPkiDefault).is_ok());
    }
}
