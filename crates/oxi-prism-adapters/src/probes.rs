//! Async probe executors:
//! - Active bounded idempotent deploy-watch `smoke_urls` HTTP/TLS prober (verifies status,
//!   release header, body substring, SNI/chain/hostname, zero credential forwarding).
//! - Tier-3 untrusted-client outside-in probes (`ExternalHttp`, `TlsCert`) verifying DNS/SNI,
//!   rustls/WebPKI chain + hostname, and X.509 `notBefore`/`notAfter` certificate expiry with ZERO
//!   hub credentials.
//! - Local builtin async probes (`Filesystem`, `Http`, `Tcp`, `SystemdStatus`, `Docker`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_prism_core::config::{is_valid_docker_container_target, is_valid_systemd_unit_target};
use oxi_prism_core::deploy_watch::{DeployWatchRequestV2, ResolvedSmokeTarget, SmokeProbeResult};
use oxi_prism_core::modules::ModuleId;
use oxi_prism_core::openobserve::format_scrubbed_excerpt;
use oxi_prism_core::ports::{BoxFuture, SmokeProbePort};
use oxi_prism_core::probe::{PlannedProbe, ProbeKind};
use oxi_prism_core::scrub::Scrubber;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::clock::SystemClock;
use crate::http_client::{
    CaTrustMode, build_hardened_async_client_with_ca_trust,
    build_hardened_async_client_with_extra_ca_der, build_rustls_config_with_ca_trust,
    read_bounded_response_bytes,
};
use crate::secrets::{load_ca_certs_from_file_env, load_ca_certs_from_process_env};

const MAX_SMOKE_BODY_BYTES: usize = 64 * 1024;
const MAX_EXTERNAL_HTTP_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_MIN_CERT_EXPIRY_DAYS: u32 = 14;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeExecutionResult {
    pub module: ModuleId,
    pub host_id: String,
    pub probe_id: String,
    pub kind: ProbeKind,
    pub ok: bool,
    pub executed: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCertInspection {
    pub hostname: String,
    pub port: u16,
    pub chain_len: usize,
    pub not_before_unix_secs: i64,
    pub not_after_unix_secs: i64,
    pub remaining_days: i64,
}

/// Active bounded idempotent synthetic `smoke_urls` HTTP/TLS prober for deploy-watch v2.
///
/// Strictly sends ZERO hub credentials (`Authorization`/`Cookie` are never attached),
/// disables redirects (`Policy::none()`), enforces rustls/AWS-LC SNI + chain + hostname verification,
/// and validates expected status, release header, and optional body substring.
type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

#[derive(Clone)]
pub struct AsyncSmokeProber {
    scrubber: Scrubber,
    env_lookup: EnvLookupFn,
    extra_headers: BTreeMap<String, String>,
}

impl AsyncSmokeProber {
    pub fn new(scrubber: Scrubber) -> Self {
        Self {
            scrubber,
            env_lookup: Arc::new(|name| std::env::var(name).ok()),
            extra_headers: BTreeMap::new(),
        }
    }

    pub fn with_env_lookup<F>(scrubber: Scrubber, env_lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String> + Send + Sync + 'static,
    {
        Self {
            scrubber,
            env_lookup: Arc::new(env_lookup),
            extra_headers: BTreeMap::new(),
        }
    }

    pub fn with_extra_headers(mut self, extra_headers: BTreeMap<String, String>) -> Self {
        self.extra_headers = extra_headers;
        self
    }

    async fn probe_single_target(
        &self,
        req: &DeployWatchRequestV2,
        target: &ResolvedSmokeTarget,
        timeout: Duration,
    ) -> SmokeProbeResult {
        let start = Instant::now();
        let target_url = target.endpoint.url.trim().to_string();
        let parsed = match Url::parse(&target_url) {
            Ok(u) => u,
            Err(err) => {
                return SmokeProbeResult {
                    target_url: self.scrubber.scrub_text(&target_url),
                    ok: false,
                    status_code: None,
                    release_matched: false,
                    tls_verified: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(format!("invalid smoke URL: {err}")),
                };
            }
        };
        let is_https = parsed.scheme() == "https";
        let extra_ca = match target.ca_cert_file_env.as_deref() {
            Some(env_var) => match load_ca_certs_from_file_env(env_var, |k| (self.env_lookup)(k)) {
                Ok(certs) => certs,
                Err(err) => {
                    return SmokeProbeResult {
                        target_url: self.scrubber.scrub_text(&target_url),
                        ok: false,
                        status_code: None,
                        release_matched: false,
                        tls_verified: false,
                        latency_ms: start.elapsed().as_millis() as u64,
                        error: Some(self.scrubber.scrub_text(&err.to_string())),
                    };
                }
            },
            None => Vec::new(),
        };

        let client = match build_hardened_async_client_with_extra_ca_der(
            timeout.min(Duration::from_secs(2)),
            timeout,
            &extra_ca,
        ) {
            Ok(c) => c,
            Err(err) => {
                return SmokeProbeResult {
                    target_url: self.scrubber.scrub_text(&target_url),
                    ok: false,
                    status_code: None,
                    release_matched: false,
                    tls_verified: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(self.scrubber.scrub_text(&err)),
                };
            }
        };

        // Untrusted synthetic smoke request: ZERO hub credentials, explicit synthetic marker headers.
        let mut req_builder = client
            .get(&target_url)
            .header("X-Prism-Synthetic", "1")
            .header("X-Prism-Deployment-Id", &req.deployment_id);
        for (name, value) in &self.extra_headers {
            let lower = name.trim().to_ascii_lowercase();
            let forbidden = matches!(
                lower.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "set-cookie"
                    | "x-api-key"
                    | "api-key"
                    | "x-auth-token"
                    | "x-access-token"
                    | "x-sentry-auth"
                    | "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "connection"
                    | "user-agent"
            ) || self.scrubber.is_sensitive_key(&lower)
                || Scrubber::contains_secret_literal(value).is_some();
            if !forbidden {
                req_builder = req_builder.header(name.trim(), value.trim());
            }
        }
        let resp = match req_builder.send().await {
            Ok(r) => r,
            Err(err) => {
                return SmokeProbeResult {
                    target_url: self.scrubber.scrub_text(&target_url),
                    ok: false,
                    status_code: None,
                    release_matched: false,
                    tls_verified: false,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(self.scrubber.scrub_text(&err.to_string())),
                };
            }
        };

        let status = resp.status();
        let status_code = status.as_u16();
        let headers = resp.headers().clone();

        if status.is_redirection() {
            return SmokeProbeResult {
                target_url: self.scrubber.scrub_text(&target_url),
                ok: false,
                status_code: Some(status_code),
                release_matched: false,
                tls_verified: is_https,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(format!("unexpected redirect HTTP {status_code}")),
            };
        }

        let body_bytes = match read_bounded_response_bytes(resp, MAX_SMOKE_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                return SmokeProbeResult {
                    target_url: self.scrubber.scrub_text(&target_url),
                    ok: false,
                    status_code: Some(status_code),
                    release_matched: false,
                    tls_verified: is_https,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some(format!("smoke response read failed: {err:?}")),
                };
            }
        };

        let status_ok = status_code == target.expected_status;
        let release_matched = match target.expected_release_header.as_deref() {
            Some(header_name) if req.release_digest != "unspecified" => headers
                .get(header_name)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    let trimmed = v.trim();
                    trimmed == req.release_digest || trimmed.contains(&req.release_digest)
                }),
            _ => true,
        };
        let body_ok = match target.expected_body_substring.as_deref() {
            Some(needle) => String::from_utf8_lossy(&body_bytes).contains(needle),
            None => true,
        };

        let mut error_parts = Vec::new();
        if !status_ok {
            error_parts.push(format!(
                "status {status_code} != expected {}",
                target.expected_status
            ));
        }
        if !release_matched {
            error_parts.push(format!(
                "release header '{}' did not match '{}'",
                target.expected_release_header.as_deref().unwrap_or(""),
                req.release_digest
            ));
        }
        if !body_ok {
            error_parts.push("expected body substring missing".to_string());
        }

        SmokeProbeResult {
            target_url: self.scrubber.scrub_text(&target_url),
            ok: status_ok && release_matched && body_ok,
            status_code: Some(status_code),
            release_matched,
            tls_verified: is_https,
            latency_ms: start.elapsed().as_millis() as u64,
            error: (!error_parts.is_empty()).then(|| error_parts.join("; ")),
        }
    }
}

impl SmokeProbePort for AsyncSmokeProber {
    fn execute_smoke_probes<'a>(
        &'a self,
        req: &'a DeployWatchRequestV2,
        targets: &'a [ResolvedSmokeTarget],
    ) -> BoxFuture<'a, Vec<SmokeProbeResult>> {
        Box::pin(async move {
            let timeout = Duration::from_millis(req.thresholds.smoke_timeout_ms);
            let futs = targets
                .iter()
                .map(|target| self.probe_single_target(req, target, timeout));
            futures_util::future::join_all(futs).await
        })
    }
}

/// Tier-3 untrusted-client outside-in HTTP/TLS probe (ZERO hub credentials sent).
pub async fn execute_external_http_probe(
    target_url: &str,
    expected_status: u16,
    expected_body_contains: Option<&str>,
    timeout: Duration,
    extra_ca_der: &[Vec<u8>],
    scrubber: &Scrubber,
) -> Result<String, String> {
    let ca_trust = if extra_ca_der.is_empty() {
        CaTrustMode::WebPkiDefault
    } else {
        CaTrustMode::WebPkiPlusExtra(extra_ca_der.to_vec())
    };
    execute_external_http_probe_with_ca_trust(
        target_url,
        expected_status,
        expected_body_contains,
        timeout,
        &ca_trust,
        scrubber,
    )
    .await
}

async fn execute_external_http_probe_with_ca_trust(
    target_url: &str,
    expected_status: u16,
    expected_body_contains: Option<&str>,
    timeout: Duration,
    ca_trust: &CaTrustMode,
    scrubber: &Scrubber,
) -> Result<String, String> {
    let client = build_hardened_async_client_with_ca_trust(
        timeout.min(Duration::from_secs(3)),
        timeout,
        ca_trust,
    )?;
    let resp = client
        .get(target_url)
        .send()
        .await
        .map_err(|err| scrubber.scrub_text(&format!("external_http failed: {err}")))?;
    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "external_http redirect rejected (HTTP {})",
            status.as_u16()
        ));
    }
    let body = read_bounded_response_bytes(resp, MAX_EXTERNAL_HTTP_BODY_BYTES)
        .await
        .map_err(|err| format!("external_http read error: {err:?}"))?;
    if status.as_u16() != expected_status {
        return Err(format!(
            "external_http status {} != expected {}",
            status.as_u16(),
            expected_status
        ));
    }
    if let Some(needle) = expected_body_contains
        && !String::from_utf8_lossy(&body).contains(needle)
    {
        return Err("external_http expected body assertion failed".to_string());
    }
    Ok(format!("external_http HTTP {} ok", status.as_u16()))
}

/// Tier-3 untrusted-client outside-in TLS certificate probe:
/// Verifies DNS/TCP connectivity, SNI, full rustls/WebPKI chain + hostname verification,
/// and X.509 `notBefore`/`notAfter` expiry margin with ZERO credentials sent.
pub async fn execute_tls_cert_probe(
    target_host_port: &str,
    min_expiry_days: u32,
    timeout: Duration,
    extra_ca_der: &[Vec<u8>],
    now_unix_secs: i64,
) -> Result<TlsCertInspection, String> {
    let ca_trust = if extra_ca_der.is_empty() {
        CaTrustMode::WebPkiDefault
    } else {
        CaTrustMode::WebPkiPlusExtra(extra_ca_der.to_vec())
    };
    execute_tls_cert_probe_with_ca_trust(
        target_host_port,
        min_expiry_days,
        timeout,
        &ca_trust,
        now_unix_secs,
    )
    .await
}

async fn execute_tls_cert_probe_with_ca_trust(
    target_host_port: &str,
    min_expiry_days: u32,
    timeout: Duration,
    ca_trust: &CaTrustMode,
    now_unix_secs: i64,
) -> Result<TlsCertInspection, String> {
    let (raw_host, port_str) = target_host_port
        .trim()
        .rsplit_once(':')
        .ok_or_else(|| "tls_cert target must be hostname:port".to_string())?;
    let hostname = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port: u16 = port_str
        .parse()
        .map_err(|_| "tls_cert target has invalid port".to_string())?;

    let server_name = ServerName::try_from(hostname.clone())
        .map_err(|_| format!("invalid TLS SNI server name '{hostname}'"))?;
    let tls_cfg = build_rustls_config_with_ca_trust(ca_trust)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    let connect_fut = async {
        let tcp = TcpStream::connect((hostname.as_str(), port))
            .await
            .map_err(|err| format!("TCP connect to {hostname}:{port} failed: {err}"))?;
        let tls_stream = connector.connect(server_name, tcp).await.map_err(|err| {
            format!("TLS handshake/verification for {hostname}:{port} failed: {err}")
        })?;
        let (_, conn) = tls_stream.get_ref();
        let certs = conn
            .peer_certificates()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| "TLS peer presented zero certificates".to_string())?;
        let (not_before, not_after) = parse_x509_der_validity(certs[0].as_ref())?;
        let remaining_secs = not_after - now_unix_secs;
        let remaining_days = remaining_secs / 86_400;
        if now_unix_secs < not_before {
            return Err("TLS certificate is not yet valid (notBefore in future)".to_string());
        }
        if remaining_secs <= 0 {
            return Err("TLS certificate has expired".to_string());
        }
        if remaining_days < i64::from(min_expiry_days) {
            return Err(format!(
                "TLS certificate expires in {remaining_days} days (< required {min_expiry_days} days)"
            ));
        }
        Ok(TlsCertInspection {
            hostname: hostname.clone(),
            port,
            chain_len: certs.len(),
            not_before_unix_secs: not_before,
            not_after_unix_secs: not_after,
            remaining_days,
        })
    };

    tokio::time::timeout(timeout, connect_fut)
        .await
        .map_err(|_| format!("tls_cert probe timed out after {}ms", timeout.as_millis()))?
}

/// Pure-Rust ASN.1 DER parser extracting `(notBefore, notAfter)` Unix seconds from an X.509 v1/v3 certificate.
pub fn parse_x509_der_validity(der: &[u8]) -> Result<(i64, i64), String> {
    let (cert_body, _) = read_der_tlv(der, 0x30)?; // Certificate SEQUENCE
    let (tbs_body, _) = read_der_tlv(cert_body, 0x30)?; // TBSCertificate SEQUENCE

    let mut rest = tbs_body;
    // Optional explicit [0] version
    if rest.first() == Some(&0xA0) {
        let (_, after) = read_der_tlv(rest, 0xA0)?;
        rest = after;
    }
    let (_, rest) = read_der_tlv(rest, 0x02)?; // serialNumber INTEGER
    let (_, rest) = read_der_tlv(rest, 0x30)?; // signature AlgorithmIdentifier SEQUENCE
    let (_, rest) = read_der_tlv(rest, 0x30)?; // issuer Name SEQUENCE
    let (validity_body, _) = read_der_tlv(rest, 0x30)?; // validity SEQUENCE

    let (not_before_bytes, after_nb, nb_tag) = read_der_any_tlv(validity_body)?;
    let (not_after_bytes, _, na_tag) = read_der_any_tlv(after_nb)?;

    let not_before = parse_asn1_time(nb_tag, not_before_bytes)?;
    let not_after = parse_asn1_time(na_tag, not_after_bytes)?;
    Ok((not_before, not_after))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (val, rest, tag) = read_der_any_tlv(input)?;
    if tag != expected_tag {
        return Err(format!(
            "unexpected ASN.1 tag 0x{tag:02x} (expected 0x{expected_tag:02x})"
        ));
    }
    Ok((val, rest))
}

fn read_der_any_tlv(input: &[u8]) -> Result<(&[u8], &[u8], u8), String> {
    let &tag = input
        .first()
        .ok_or_else(|| "truncated ASN.1 DER TLV".to_string())?;
    let &len_byte = input
        .get(1)
        .ok_or_else(|| "truncated ASN.1 DER length".to_string())?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("invalid ASN.1 DER length encoding".to_string());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .filter(|&e| e <= input.len())
        .ok_or_else(|| "ASN.1 DER value exceeds buffer".to_string())?;
    Ok((&input[header_len..end], &input[end..], tag))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64, String> {
    let s = std::str::from_utf8(bytes).map_err(|_| "ASN.1 time is not valid UTF-8")?;
    let trimmed = s
        .strip_suffix('Z')
        .ok_or("ASN.1 time missing 'Z' UTC suffix")?;
    let (year, rest) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSS
            if trimmed.len() != 12 {
                return Err(format!("invalid UTCTime length: '{s}'"));
            }
            let yy: i64 = trimmed[0..2].parse().map_err(|_| "invalid UTCTime year")?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &trimmed[2..])
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSS
            if trimmed.len() != 14 {
                return Err(format!("invalid GeneralizedTime length: '{s}'"));
            }
            let year: i64 = trimmed[0..4]
                .parse()
                .map_err(|_| "invalid GeneralizedTime year")?;
            (year, &trimmed[4..])
        }
        other => return Err(format!("unsupported ASN.1 time tag 0x{other:02x}")),
    };
    let month: u32 = rest[0..2].parse().map_err(|_| "invalid ASN.1 month")?;
    let day: u32 = rest[2..4].parse().map_err(|_| "invalid ASN.1 day")?;
    let hour: i64 = rest[4..6].parse().map_err(|_| "invalid ASN.1 hour")?;
    let min: i64 = rest[6..8].parse().map_err(|_| "invalid ASN.1 minute")?;
    let sec: i64 = rest[8..10].parse().map_err(|_| "invalid ASN.1 second")?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(format!("out-of-range ASN.1 time '{s}'"));
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Ok(days * 86_400 + hour * 3600 + min * 60 + sec.min(59))
}

/// Execute any planned probe asynchronously (local builtin OR Tier-3 external untrusted).
pub async fn execute_planned_probe(
    probe: &PlannedProbe,
    scrubber: &Scrubber,
) -> ProbeExecutionResult {
    execute_planned_probe_with_ca_loader(probe, scrubber, load_ca_certs_from_process_env).await
}

/// Execute any planned probe asynchronously with an injected environment lookup closure
/// for resolving optional `ca_cert_file_env` bundles.
pub async fn execute_planned_probe_with_env<F>(
    probe: &PlannedProbe,
    scrubber: &Scrubber,
    env_lookup: F,
) -> ProbeExecutionResult
where
    F: Fn(&str) -> Option<String>,
{
    execute_planned_probe_with_ca_loader(probe, scrubber, |env_var| {
        load_ca_certs_from_file_env(env_var, &env_lookup)
    })
    .await
}

async fn execute_planned_probe_with_ca_loader<L>(
    probe: &PlannedProbe,
    scrubber: &Scrubber,
    load_ca: L,
) -> ProbeExecutionResult
where
    L: Fn(&str) -> Result<Vec<Vec<u8>>, oxi_prism_core::openobserve::OpenObserveError>,
{
    let start = Instant::now();
    let timeout = Duration::from_secs(probe.timeout_seconds.max(1));

    let resolve_ca_trust = || -> Result<CaTrustMode, String> {
        match probe.ca_cert_file_env.as_deref() {
            Some(env_var) => load_ca(env_var)
                .map(CaTrustMode::CustomCaOnly)
                .map_err(|err| scrubber.scrub_text(&err.to_string())),
            None => Ok(CaTrustMode::WebPkiDefault),
        }
    };

    let outcome: Result<String, String> = match probe.kind {
        ProbeKind::Filesystem => verify_mounted_filesystem_path(Path::new(&probe.target))
            .map(|detail| scrubber.scrub_text(&detail))
            .map_err(|err| scrubber.scrub_text(&err)),
        ProbeKind::Http => match resolve_ca_trust() {
            Ok(ca_trust) => {
                let client = build_hardened_async_client_with_ca_trust(
                    timeout.min(Duration::from_secs(3)),
                    timeout,
                    &ca_trust,
                );
                match client {
                    Ok(c) => match c.get(&probe.target).send().await {
                        Ok(resp) if resp.status().is_redirection() => Err(format!(
                            "http probe redirect rejected (HTTP {})",
                            resp.status().as_u16()
                        )),
                        Ok(resp) if resp.status().is_success() => {
                            Ok(format!("HTTP {} ok", resp.status().as_u16()))
                        }
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let body = read_bounded_response_bytes(resp, 16 * 1024)
                                .await
                                .unwrap_or_default();
                            let excerpt = format_scrubbed_excerpt(scrubber, &body);
                            Err(format!("HTTP {status}: {excerpt}"))
                        }
                        Err(err) => Err(scrubber.scrub_text(&err.to_string())),
                    },
                    Err(err) => Err(scrubber.scrub_text(&err)),
                }
            }
            Err(err) => Err(err),
        },
        ProbeKind::Tcp => {
            match tokio::time::timeout(timeout, TcpStream::connect(&probe.target)).await {
                Ok(Ok(_)) => Ok("tcp connect ok".to_string()),
                Ok(Err(err)) => Err(scrubber.scrub_text(&format!("tcp connect failed: {err}"))),
                Err(_) => Err(format!(
                    "tcp connect timed out after {}s",
                    probe.timeout_seconds
                )),
            }
        }
        ProbeKind::SystemdStatus => {
            match execute_systemd_probe_with_binary("systemctl", &probe.target, timeout, scrubber)
                .await
            {
                (true, msg) => Ok(msg),
                (false, msg) => Err(msg),
            }
        }
        ProbeKind::Docker => {
            match execute_docker_probe_with_binary("docker", &probe.target, timeout, scrubber).await
            {
                (true, msg) => Ok(msg),
                (false, msg) => Err(msg),
            }
        }
        ProbeKind::ExternalHttp => match resolve_ca_trust() {
            Ok(ca_trust) => {
                execute_external_http_probe_with_ca_trust(
                    &probe.target,
                    probe.expected_status.unwrap_or(200),
                    probe.expected_body_contains.as_deref(),
                    timeout,
                    &ca_trust,
                    scrubber,
                )
                .await
            }
            Err(err) => Err(err),
        },
        ProbeKind::TlsCert => match resolve_ca_trust() {
            Ok(ca_trust) => {
                let min_days = probe
                    .min_cert_expiry_days
                    .unwrap_or(DEFAULT_MIN_CERT_EXPIRY_DAYS);
                let now = SystemClock::current_unix_secs() as i64;
                execute_tls_cert_probe_with_ca_trust(
                    &probe.target,
                    min_days,
                    timeout,
                    &ca_trust,
                    now,
                )
                .await
                .map(|insp| {
                    format!(
                        "tls_cert ok: chain={} remaining_days={}",
                        insp.chain_len, insp.remaining_days
                    )
                })
            }
            Err(err) => Err(err),
        },
        ProbeKind::Telemetry => {
            return ProbeExecutionResult {
                module: probe.module,
                host_id: probe.host_id.clone(),
                probe_id: probe.probe_id.clone(),
                kind: probe.kind,
                ok: false,
                executed: false,
                latency_ms: 0,
                detail: "telemetry probe is evaluated from OpenObserve by report/digest"
                    .to_string(),
            };
        }
        ProbeKind::Custom => {
            return ProbeExecutionResult {
                module: probe.module,
                host_id: probe.host_id.clone(),
                probe_id: probe.probe_id.clone(),
                kind: probe.kind,
                ok: true,
                executed: false,
                latency_ms: 0,
                detail: format!("custom provider '{}' delegated", probe.provider),
            };
        }
    };

    let latency_ms = start.elapsed().as_millis() as u64;
    match outcome {
        Ok(detail) => ProbeExecutionResult {
            module: probe.module,
            host_id: probe.host_id.clone(),
            probe_id: probe.probe_id.clone(),
            kind: probe.kind,
            ok: true,
            executed: true,
            latency_ms,
            detail: scrubber.scrub_text(&detail),
        },
        Err(detail) => ProbeExecutionResult {
            module: probe.module,
            host_id: probe.host_id.clone(),
            probe_id: probe.probe_id.clone(),
            kind: probe.kind,
            ok: false,
            executed: true,
            latency_ms,
            detail: scrubber.scrub_text(&detail),
        },
    }
}

pub async fn execute_systemd_probe_with_binary(
    binary: &str,
    unit: &str,
    timeout: Duration,
    scrubber: &Scrubber,
) -> (bool, String) {
    if unit.starts_with('-') {
        return (
            false,
            "systemd probe target must not start with '-'".to_string(),
        );
    }
    if !is_valid_systemd_unit_target(unit) {
        return (
            false,
            "systemd probe target contains invalid unit characters".to_string(),
        );
    }
    match run_bounded_command(
        binary,
        &["is-active", "--quiet", "--", unit],
        timeout,
        false,
        scrubber,
    )
    .await
    {
        Ok(_) => (true, "systemd unit active".to_string()),
        Err(detail) => (false, detail),
    }
}

pub async fn execute_docker_probe_with_binary(
    binary: &str,
    container: &str,
    timeout: Duration,
    scrubber: &Scrubber,
) -> (bool, String) {
    if container.starts_with('-') {
        return (
            false,
            "docker probe target must not start with '-'".to_string(),
        );
    }
    if !is_valid_docker_container_target(container) {
        return (
            false,
            "docker probe target contains invalid characters".to_string(),
        );
    }
    match run_bounded_command(
        binary,
        &["inspect", "--format", "{{.State.Status}}", "--", container],
        timeout,
        true,
        scrubber,
    )
    .await
    {
        Ok(stdout) => {
            let state = stdout.trim().to_string();
            let ok = state == "running";
            (ok, format!("docker container state={state}"))
        }
        Err(detail) => (false, detail),
    }
}

async fn run_bounded_command(
    program: &str,
    args: &[&str],
    timeout: Duration,
    capture_stdout: bool,
    scrubber: &Scrubber,
) -> Result<String, String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|err| scrubber.scrub_text(&format!("{program} execution failed: {err}")))?;

    let mut stdout_pipe = child.stdout.take();
    let wait_res = tokio::time::timeout(timeout, async {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let mut limited = pipe.take(4096);
            let _ = limited.read_to_end(&mut buf).await;
        }
        let status = child.wait().await;
        (status, buf)
    })
    .await;

    match wait_res {
        Ok((Ok(status), stdout)) if status.success() => {
            Ok(String::from_utf8_lossy(&stdout).into_owned())
        }
        Ok((Ok(status), _)) => Err(format!("{program} failed (exit {:?})", status.code())),
        Ok((Err(err), _)) => Err(scrubber.scrub_text(&format!("{program} wait failed: {err}"))),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(format!("{program} probe timed out after {timeout:?}"))
        }
    }
}

/// Parse Linux `/proc/self/mountinfo` and return the set of unescaped mountpoint paths (column 5).
pub fn parse_proc_mountinfo_mountpoints(raw: &str) -> BTreeSet<String> {
    let mut mounts = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(raw_mount) = trimmed.split_whitespace().nth(4) {
            let unescaped = unescape_mountinfo_path(raw_mount);
            let normalized = if unescaped == "/" {
                "/".to_string()
            } else {
                unescaped.trim_end_matches('/').to_string()
            };
            if !normalized.is_empty() {
                mounts.insert(normalized);
            }
        }
    }
    mounts
}

fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Pure mountpoint decision used by both filesystem probes and disk alert checks:
/// - Root `"/"` is always accepted when accessible as a directory.
/// - Any non-root path must either reside on a distinct device from `"/"` (`path_dev != root_dev`)
///   or appear explicitly as a mountpoint in `/proc/self/mountinfo` (e.g. bind mounts or
///   subvolume mounts). An unmounted empty directory on `"/"` fails closed.
pub fn verify_mountpoint_decision(
    canonical_path: &str,
    is_dir: bool,
    path_dev: u64,
    root_dev: u64,
    mountinfo: Option<&BTreeSet<String>>,
) -> Result<(), String> {
    let normalized = if canonical_path == "/" {
        "/"
    } else {
        canonical_path.trim_end_matches('/')
    };
    if normalized == "/" {
        if is_dir {
            return Ok(());
        }
        return Err("root path '/' is not a directory".to_string());
    }
    if mountinfo.is_some_and(|set| set.contains(normalized)) {
        return Ok(());
    }
    if !is_dir {
        return Err(format!("path '{normalized}' is not a directory mountpoint"));
    }
    if path_dev != root_dev {
        return Ok(());
    }
    Err(format!(
        "path '{normalized}' is not mounted on a distinct device from '/' (same device as '/' and not listed in /proc/self/mountinfo)"
    ))
}

/// Verify that `path` exists AND (for non-root paths) is actually mounted on a distinct device
/// from `"/"` or explicitly listed in `/proc/self/mountinfo`, rather than being an unmounted
/// directory on `"/"`.
pub fn verify_mounted_filesystem_path(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|err| {
        format!(
            "path '{}' is not accessible: {}",
            path.display(),
            err.kind()
        )
    })?;
    let canonical = std::fs::canonicalize(path).map_err(|err| {
        format!(
            "path '{}' cannot be canonicalized: {}",
            path.display(),
            err.kind()
        )
    })?;
    let canonical_str = canonical.to_string_lossy().into_owned();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let root_meta = std::fs::metadata("/")
            .map_err(|err| format!("cannot stat root filesystem '/': {}", err.kind()))?;
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .map(|raw| parse_proc_mountinfo_mountpoints(&raw));
        verify_mountpoint_decision(
            &canonical_str,
            meta.is_dir(),
            meta.dev(),
            root_meta.dev(),
            mountinfo.as_ref(),
        )?;
        Ok(format!(
            "mountpoint '{}' verified (dev={})",
            canonical_str,
            meta.dev()
        ))
    }

    #[cfg(not(unix))]
    {
        if !meta.is_dir() {
            return Err(format!("path '{}' is not a directory", canonical_str));
        }
        Ok(format!("path '{}' accessible", canonical_str))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use oxi_prism_core::config::EndpointConfig;
    use oxi_prism_core::deploy_watch::{
        DEPLOY_WATCH_SCHEMA_VERSION_V2, DeployWatchSourcePolicy, DeployWatchThresholds,
    };
    use oxi_prism_core::scrub::ScrubProfile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::*;

    #[test]
    fn smoke_probe_emits_prism_synthetic_and_safe_extra_headers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread tokio runtime");

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind loopback smoke listener");
            let addr = listener.local_addr().expect("listener local addr");
            let (tx, rx) = oneshot::channel::<BTreeMap<String, String>>();

            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept smoke connection");
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.expect("read smoke request");
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }

                let text = String::from_utf8_lossy(&buf);
                let mut headers = BTreeMap::new();
                for line in text.split("\r\n").skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let _ = tx.send(headers);

                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await
                    .expect("write smoke response");
                let _ = stream.shutdown().await;
            });

            let prober = AsyncSmokeProber::new(Scrubber::new(ScrubProfile::SecretsDefault))
                .with_extra_headers(BTreeMap::from([
                    ("X-Smoke-Channel".to_string(), "canary".to_string()),
                    (
                        "Authorization".to_string(),
                        "Bearer should-never-forward".to_string(),
                    ),
                ]));
            let req = DeployWatchRequestV2 {
                schema: DEPLOY_WATCH_SCHEMA_VERSION_V2,
                deployment_id: "dep-synth-hdr-01".to_string(),
                service_name: "catalog-api".to_string(),
                environment: "prod".to_string(),
                slot: "green".to_string(),
                release_digest: "unspecified".to_string(),
                cutover_us: 1_797_443_900_000_000,
                observation_end_us: 1_797_444_000_000_000,
                thresholds: DeployWatchThresholds {
                    max_5xx_rate: 0.01,
                    max_sentry_events: 5,
                    request_budget_ms: 4000,
                    smoke_timeout_ms: 2000,
                },
                source_policy: DeployWatchSourcePolicy::default(),
            };
            let target = ResolvedSmokeTarget {
                endpoint: EndpointConfig {
                    url: format!("http://{addr}/healthz"),
                    insecure_scope: None,
                },
                expected_status: 200,
                expected_release_header: None,
                expected_body_substring: Some("ok".to_string()),
                ca_cert_file_env: None,
            };

            let results = prober.execute_smoke_probes(&req, &[target]).await;
            assert_eq!(results.len(), 1);
            assert!(results[0].ok, "smoke probe should pass: {:?}", results[0]);

            let headers = rx.await.expect("receive captured headers");
            server.await.expect("join mock smoke server");

            assert_eq!(
                headers.get("x-prism-synthetic").map(String::as_str),
                Some("1"),
                "headers={headers:?}"
            );
            assert_eq!(
                headers.get("x-smoke-channel").map(String::as_str),
                Some("canary"),
                "headers={headers:?}"
            );
            assert_eq!(
                headers.get("x-prism-deployment-id").map(String::as_str),
                Some("dep-synth-hdr-01"),
                "headers={headers:?}"
            );
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.contains_key("cookie"));
        });
    }

    #[test]
    fn parse_proc_mountinfo_extracts_unescaped_mountpoints() {
        let sample = "\
24 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
31 24 0:28 / /mnt/fast-temp rw,nosuid,nodev shared:12 - tmpfs tmpfs rw\n\
45 24 259:3 / /mnt/data\\040vol rw,relatime shared:19 - ext4 /dev/nvme1n1 rw\n\
52 24 259:2 /var/bind-src /mnt/bind-target rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n";
        let parsed = parse_proc_mountinfo_mountpoints(sample);
        assert!(parsed.contains("/"));
        assert!(parsed.contains("/mnt/fast-temp"));
        assert!(parsed.contains("/mnt/data vol"));
        assert!(parsed.contains("/mnt/bind-target"));
        assert!(!parsed.contains("/mnt/unmounted-dir"));
    }

    #[test]
    fn verify_mountpoint_decision_rejects_unmounted_dir_on_root_and_accepts_real_mounts() {
        let mut mountinfo = BTreeSet::new();
        mountinfo.insert("/".to_string());
        mountinfo.insert("/mnt/fast-temp".to_string());
        mountinfo.insert("/mnt/bind-target".to_string());

        // Root `/` always passes.
        assert!(verify_mountpoint_decision("/", true, 100, 100, Some(&mountinfo)).is_ok());

        // Distinct device from `/` passes even for subdirectories on a separate volume.
        assert!(
            verify_mountpoint_decision("/var/app/workspace", true, 200, 100, Some(&mountinfo))
                .is_ok()
        );

        // Mounted tmpfs passes (distinct device + in mountinfo).
        assert!(
            verify_mountpoint_decision("/mnt/fast-temp", true, 300, 100, Some(&mountinfo)).is_ok()
        );

        // Bind mount on same device passes because it is listed in mountinfo.
        assert!(
            verify_mountpoint_decision("/mnt/bind-target", true, 100, 100, Some(&mountinfo))
                .is_ok()
        );

        // Empty unmounted directory on `/` (same device, not in mountinfo) MUST fail closed!
        let err =
            verify_mountpoint_decision("/mnt/unmounted-vol", true, 100, 100, Some(&mountinfo))
                .expect_err("unmounted dir on root must fail");
        assert!(
            err.contains("not mounted on a distinct device"),
            "err={err}"
        );

        // Non-directory on distinct device fails when not a bind mountpoint.
        let file_err = verify_mountpoint_decision(
            "/var/app/workspace/file.txt",
            false,
            200,
            100,
            Some(&mountinfo),
        )
        .expect_err("regular file must fail mountpoint probe");
        assert!(file_err.contains("not a directory"), "err={file_err}");
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_probe_verifies_real_mountpoints_and_rejects_unmounted_root_dirs() {
        use std::os::unix::fs::MetadataExt;

        assert!(verify_mounted_filesystem_path(Path::new("/")).is_ok());
        assert!(
            verify_mounted_filesystem_path(Path::new("/nonexistent-prism-mount-check-9999"))
                .is_err()
        );
        if Path::new("/proc").exists() {
            assert!(verify_mounted_filesystem_path(Path::new("/proc")).is_ok());
        }

        // Verify a real directory on `/` that is not a mountpoint fails closed.
        let root_dev = std::fs::metadata("/").expect("stat /").dev();
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .map(|raw| parse_proc_mountinfo_mountpoints(&raw));
        if let Ok(etc_meta) = std::fs::metadata("/etc")
            && etc_meta.dev() == root_dev
            && !mountinfo.as_ref().is_some_and(|set| set.contains("/etc"))
        {
            let err = verify_mounted_filesystem_path(Path::new("/etc"))
                .expect_err("/etc on root filesystem must fail mountpoint check");
            assert!(
                err.contains("not mounted on a distinct device"),
                "err={err}"
            );
        }
    }
}
