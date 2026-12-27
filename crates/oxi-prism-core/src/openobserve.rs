//! Pure OpenObserve DTOs, credential parser, PEM decoder, and scrubbed response parsers.
//!
//! All HTTP/network transport lives exclusively in `oxi-prism-adapters::openobserve`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::ConfigError;
use crate::scrub::Scrubber;
use crate::secrets::SecretError;
use crate::strict_json::parse_strict_json;

pub const DEFAULT_OPENOBSERVE_ORG: &str = "default";
pub const OPENOBSERVE_ERR_SEARCH_STREAM_NOT_FOUND: u64 = 20002;
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_PROMQL_TIMEOUT_SECONDS: u64 = 10;

const MAX_ERROR_EXCERPT_CHARS: usize = 256;

#[derive(Debug, Error)]
pub enum OpenObserveError {
    #[error("openobserve module is disabled in prism.toml")]
    ModuleDisabled,
    #[error("modules.openobserve.endpoint is required when openobserve is enabled")]
    MissingEndpoint,
    #[error(transparent)]
    InvalidEndpoint(#[from] ConfigError),
    #[error("invalid openobserve org identifier '{org}'")]
    InvalidOrg { org: String },
    #[error("missing required openobserve credentials in environment variable '{env_var}'")]
    MissingCredentials { env_var: String },
    #[error(transparent)]
    Secret(#[from] SecretError),
    #[error("invalid openobserve credentials: {reason}")]
    InvalidCredentials { reason: &'static str },
    #[error("invalid openobserve timeout configuration: {reason}")]
    InvalidTimeout { reason: &'static str },
    #[error("invalid response size cap {limit} bytes (must be 1..={max})")]
    InvalidResponseLimit { limit: usize, max: usize },
    #[error("failed to construct hardened HTTP client: {reason}")]
    ClientBuild { reason: String },
    #[error("openobserve request to '{endpoint}' timed out after {timeout_ms}ms")]
    Timeout { endpoint: String, timeout_ms: u64 },
    #[error("openobserve redirect rejected for '{endpoint}' (HTTP {status})")]
    RedirectRejected { endpoint: String, status: u16 },
    #[error("openobserve response from '{endpoint}' exceeded hard cap of {limit_bytes} bytes")]
    ResponseTooLarge {
        endpoint: String,
        limit_bytes: usize,
    },
    #[error("openobserve HTTP {status} from '{endpoint}': {excerpt}")]
    HttpStatus {
        endpoint: String,
        status: u16,
        excerpt: String,
    },
    #[error(
        "openobserve search stream not found (HTTP {status}, code {code}) from '{endpoint}': {excerpt}"
    )]
    SearchStreamNotFound {
        endpoint: String,
        status: u16,
        code: u64,
        stream: Option<String>,
        excerpt: String,
    },
    #[error("openobserve transport error for '{endpoint}': {detail}")]
    Transport { endpoint: String, detail: String },
    #[error("openobserve response decode error for '{endpoint}': {detail}")]
    ResponseDecode { endpoint: String, detail: String },
    #[error("invalid openobserve query: {reason}")]
    InvalidQuery { reason: &'static str },
}

#[derive(Clone, Default, PartialEq, Eq)]
pub enum OpenObserveAuth {
    #[default]
    None,
    Basic {
        username: String,
        password: String,
    },
    Bearer(String),
    RawHeader(String),
}

impl fmt::Debug for OpenObserveAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("OpenObserveAuth::None"),
            Self::Basic { .. } => f.write_str("OpenObserveAuth::Basic([REDACTED])"),
            Self::Bearer(_) => f.write_str("OpenObserveAuth::Bearer([REDACTED])"),
            Self::RawHeader(_) => f.write_str("OpenObserveAuth::RawHeader([REDACTED])"),
        }
    }
}

impl OpenObserveAuth {
    pub fn from_env_value(raw: &str) -> Result<Self, OpenObserveError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OpenObserveError::InvalidCredentials {
                reason: "credential value must not be empty",
            });
        }
        if trimmed.contains('\r') || trimmed.contains('\n') {
            return Err(OpenObserveError::InvalidCredentials {
                reason: "credential value must not contain CR/LF control characters",
            });
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("basic ") || lower.starts_with("bearer ") {
            let value_part = trimmed.split_once(' ').map(|(_, rest)| rest.trim());
            if value_part.is_none_or(str::is_empty) {
                return Err(OpenObserveError::InvalidCredentials {
                    reason: "authorization header value after scheme is empty",
                });
            }
            return Ok(Self::RawHeader(trimmed.to_string()));
        }

        if let Some((username, password)) = trimmed.split_once(':') {
            if username.is_empty() || password.is_empty() {
                return Err(OpenObserveError::InvalidCredentials {
                    reason: "basic credentials require non-empty username and password",
                });
            }
            return Ok(Self::Basic {
                username: username.to_string(),
                password: password.to_string(),
            });
        }

        Ok(Self::Bearer(trimmed.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub healthy: bool,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamSummary {
    pub name: String,
    pub stream_type: String,
    pub doc_num: u64,
    pub storage_size: Option<f64>,
    pub compressed_size: Option<f64>,
    pub doc_time_min: Option<i64>,
    pub doc_time_max: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    pub id: String,
    pub name: String,
    pub stream_name: Option<String>,
    pub stream_type: Option<String>,
    pub enabled: bool,
    pub is_real_time: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardSummary {
    pub dashboard_id: String,
    pub title: String,
    pub description: String,
    pub folder_id: Option<String>,
    pub version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSearchRequest {
    pub sql: String,
    pub start_time: i64,
    pub end_time: i64,
    pub from: u64,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSearchResponse {
    pub took: Option<u64>,
    pub total: u64,
    pub hits: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromQuerySeries {
    pub metric: BTreeMap<String, String>,
    pub timestamp_seconds: Option<i64>,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromQueryResponse {
    pub status: String,
    pub result_type: String,
    pub result: Vec<PromQuerySeries>,
}

pub fn format_scrubbed_excerpt(scrubber: &Scrubber, raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let cleaned = scrubber.scrub_text(text.trim());
    let single_line: String = cleaned
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    if single_line.chars().count() <= MAX_ERROR_EXCERPT_CHARS {
        single_line
    } else {
        let prefix: String = single_line.chars().take(MAX_ERROR_EXCERPT_CHARS).collect();
        format!("{prefix}...")
    }
}

/// Pure PEM certificate block decoder (returns DER-encoded certificates).
pub fn parse_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(pem_bytes).map_err(|_| "CA bundle is not valid UTF-8")?;
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            if in_cert {
                return Err("nested BEGIN CERTIFICATE header in PEM bundle".to_string());
            }
            in_cert = true;
            b64.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if !in_cert {
                return Err("unexpected END CERTIFICATE footer in PEM bundle".to_string());
            }
            let der = decode_base64_strict(&b64)?;
            if der.is_empty() {
                return Err("empty CERTIFICATE PEM block".to_string());
            }
            certs.push(der);
            in_cert = false;
            b64.clear();
        } else if in_cert {
            b64.push_str(line);
        }
    }
    if in_cert {
        return Err("unterminated CERTIFICATE PEM block".to_string());
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE PEM blocks found in CA bundle".to_string());
    }
    Ok(certs)
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length in PEM block".to_string());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 byte in PEM block".to_string())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 byte in PEM block".to_string())?;
        let pad_c = chunk[2] == b'=';
        let pad_d = chunk[3] == b'=';
        if (pad_c || pad_d) && !is_last {
            return Err("unexpected base64 padding before final quantum".to_string());
        }
        if pad_c && !pad_d {
            return Err("invalid base64 padding in PEM block".to_string());
        }
        let c = if pad_c {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| "invalid base64 byte in PEM block".to_string())?
        };
        let d = if pad_d {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| "invalid base64 byte in PEM block".to_string())?
        };
        out.push((a << 2) | (b >> 4));
        if !pad_c {
            out.push(((b & 0x0f) << 4) | (c >> 2));
        }
        if !pad_d {
            out.push(((c & 0x03) << 6) | d);
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn decode_strict_json(
    bytes: &[u8],
    endpoint_label: &str,
    scrubber: &Scrubber,
) -> Result<Value, OpenObserveError> {
    let text = String::from_utf8_lossy(bytes);
    parse_strict_json(&text).map_err(|err| OpenObserveError::ResponseDecode {
        endpoint: endpoint_label.to_string(),
        detail: scrubber.scrub_text(&err.to_string()),
    })
}

/// Detect OpenObserve error code `20002` (Search stream not found) from response bytes.
pub fn parse_openobserve_stream_not_found_bytes(
    bytes: &[u8],
    scrubber: &Scrubber,
) -> Option<Option<String>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let val = parse_strict_json(text).ok()?;
    let code = val.get("code").and_then(Value::as_u64)?;
    if code != OPENOBSERVE_ERR_SEARCH_STREAM_NOT_FOUND {
        return None;
    }
    let msg = val
        .get("message")
        .or_else(|| val.get("error"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let extracted = msg
        .rsplit_once(':')
        .map(|(_, tail)| tail.trim().trim_matches(['"', '\'', '`', ' ']))
        .filter(|s| !s.is_empty())
        .map(|s| scrubber.scrub_text(s));
    Some(extracted)
}

pub fn decode_healthz_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<HealthzResponse, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;
    let status = value
        .get("status")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_else(|| "unknown".to_string());
    let healthy = status.eq_ignore_ascii_case("ok") || status.eq_ignore_ascii_case("healthy");
    Ok(HealthzResponse { healthy, status })
}

pub fn decode_streams_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<Vec<StreamSummary>, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;
    let items = value
        .get("list")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .ok_or_else(|| OpenObserveError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected 'list' array in streams response".to_string(),
        })?;

    let mut streams = Vec::with_capacity(items.len());
    for item in items {
        let name_raw = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let stream_type_raw = item
            .get("stream_type")
            .and_then(Value::as_str)
            .unwrap_or("logs");
        let stats = item.get("stats");
        let doc_num = stats
            .and_then(|s| s.get("doc_num"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let storage_size = stats
            .and_then(|s| s.get("storage_size"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite());
        let compressed_size = stats
            .and_then(|s| s.get("compressed_size"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite());
        let doc_time_min = stats
            .and_then(|s| s.get("doc_time_min"))
            .and_then(Value::as_i64);
        let doc_time_max = stats
            .and_then(|s| s.get("doc_time_max"))
            .and_then(Value::as_i64);

        streams.push(StreamSummary {
            name: scrubber.scrub_text(name_raw),
            stream_type: scrubber.scrub_text(stream_type_raw),
            doc_num,
            storage_size,
            compressed_size,
            doc_time_min,
            doc_time_max,
        });
    }

    streams.sort_by(|a, b| a.stream_type.cmp(&b.stream_type).then(a.name.cmp(&b.name)));
    Ok(streams)
}

pub fn decode_alerts_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<Vec<AlertSummary>, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;
    let items = value
        .get("list")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .ok_or_else(|| OpenObserveError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected 'list' array in alerts response".to_string(),
        })?;

    let mut alerts = Vec::with_capacity(items.len());
    for item in items {
        let name_raw = item
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| item.get("id").and_then(Value::as_str))
            .unwrap_or("unnamed-alert");
        let id_raw = item.get("id").and_then(Value::as_str).unwrap_or(name_raw);
        let stream_name = item
            .get("stream_name")
            .and_then(Value::as_str)
            .map(|s| scrubber.scrub_text(s));
        let stream_type = item
            .get("stream_type")
            .and_then(Value::as_str)
            .map(|s| scrubber.scrub_text(s));
        let enabled = item.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let is_real_time = item
            .get("is_real_time")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        alerts.push(AlertSummary {
            id: scrubber.scrub_text(id_raw),
            name: scrubber.scrub_text(name_raw),
            stream_name,
            stream_type,
            enabled,
            is_real_time,
        });
    }

    alerts.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    Ok(alerts)
}

pub fn decode_dashboards_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<Vec<DashboardSummary>, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;
    let items = value
        .get("dashboards")
        .and_then(Value::as_array)
        .or_else(|| value.get("list").and_then(Value::as_array))
        .or_else(|| value.as_array())
        .ok_or_else(|| OpenObserveError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected 'dashboards' array in dashboards response".to_string(),
        })?;

    let mut dashboards = Vec::with_capacity(items.len());
    for item in items {
        let id_raw = item
            .get("dashboardId")
            .or_else(|| item.get("dashboard_id"))
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("unnamed-dashboard");
        let title_raw = item.get("title").and_then(Value::as_str).unwrap_or(id_raw);
        let description_raw = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("");
        let folder_id = item
            .get("folder_id")
            .and_then(Value::as_str)
            .map(|s| scrubber.scrub_text(s));
        let version = item.get("version").and_then(Value::as_u64);

        dashboards.push(DashboardSummary {
            dashboard_id: scrubber.scrub_text(id_raw),
            title: scrubber.scrub_text(title_raw),
            description: scrubber.scrub_text(description_raw),
            folder_id,
            version,
        });
    }

    dashboards.sort_by(|a, b| {
        a.dashboard_id
            .cmp(&b.dashboard_id)
            .then(a.title.cmp(&b.title))
    });
    Ok(dashboards)
}

fn extract_non_empty_error_excerpt(val: &Value, scrubber: &Scrubber) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::Array(arr) if arr.is_empty() => None,
        Value::Object(map) if map.is_empty() => None,
        Value::String(s) => Some(format_scrubbed_excerpt(scrubber, s.as_bytes())),
        other => {
            let rendered = other.to_string();
            Some(format_scrubbed_excerpt(scrubber, rendered.as_bytes()))
        }
    }
}

pub fn decode_log_search_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<LogSearchResponse, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;

    if let Some(stream) = parse_openobserve_stream_not_found_bytes(bytes, scrubber) {
        return Err(OpenObserveError::SearchStreamNotFound {
            endpoint: label.to_string(),
            status: 200,
            code: OPENOBSERVE_ERR_SEARCH_STREAM_NOT_FOUND,
            stream,
            excerpt: format_scrubbed_excerpt(scrubber, bytes),
        });
    }

    if let Some(obj) = value.as_object() {
        for field in ["error", "error_detail"] {
            if let Some(err_val) = obj.get(field)
                && let Some(excerpt) = extract_non_empty_error_excerpt(err_val, scrubber)
            {
                return Err(OpenObserveError::ResponseDecode {
                    endpoint: label.to_string(),
                    detail: format!("openobserve log search returned {field}: {excerpt}"),
                });
            }
        }
        if let Some(Value::Number(code_num)) = obj.get("code")
            && !code_num.as_u64().is_some_and(|c| c == 0 || c == 200)
        {
            let excerpt = format_scrubbed_excerpt(scrubber, bytes);
            return Err(OpenObserveError::ResponseDecode {
                endpoint: label.to_string(),
                detail: format!(
                    "openobserve log search returned non-success code {code_num}: {excerpt}"
                ),
            });
        }
    }

    let took = value.get("took").and_then(Value::as_u64);
    let hits_raw = value.get("hits").and_then(Value::as_array).ok_or_else(|| {
        OpenObserveError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected 'hits' array in log search response".to_string(),
        }
    })?;
    let hits: Vec<Value> = hits_raw
        .iter()
        .map(|hit| scrubber.scrub_json(hit))
        .collect();
    let total = value
        .get("total")
        .and_then(Value::as_u64)
        .unwrap_or(hits.len() as u64);

    Ok(LogSearchResponse { took, total, hits })
}

pub fn decode_prom_query_response(
    bytes: &[u8],
    label: &str,
    scrubber: &Scrubber,
) -> Result<PromQueryResponse, OpenObserveError> {
    let value = decode_strict_json(bytes, label, scrubber)?;

    let status = value
        .get("status")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_else(|| "unknown".to_string());
    let data = value
        .get("data")
        .ok_or_else(|| OpenObserveError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "missing 'data' object in PromQL response".to_string(),
        })?;
    let result_type = data
        .get("resultType")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_else(|| "unknown".to_string());

    let mut series = Vec::new();
    if let Some(items) = data.get("result").and_then(Value::as_array) {
        for item in items {
            let mut metric = BTreeMap::new();
            if let Some(metric_obj) = item.get("metric").and_then(Value::as_object) {
                for (k, v) in metric_obj {
                    let raw_val = v
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string());
                    metric.insert(k.clone(), scrubber.scrub_kv(k, &raw_val));
                }
            }
            let (timestamp_seconds, val_str) = extract_prom_value(item, scrubber);
            series.push(PromQuerySeries {
                metric,
                timestamp_seconds,
                value: val_str,
            });
        }
    }

    series.sort_by(|a, b| a.metric.cmp(&b.metric).then(a.value.cmp(&b.value)));
    Ok(PromQueryResponse {
        status,
        result_type,
        result: series,
    })
}

fn extract_prom_value(item: &Value, scrubber: &Scrubber) -> (Option<i64>, String) {
    if let Some(arr) = item.get("value").and_then(Value::as_array)
        && arr.len() >= 2
    {
        let ts = arr[0]
            .as_i64()
            .or_else(|| arr[0].as_f64().filter(|f| f.is_finite()).map(|f| f as i64));
        let val = arr[1]
            .as_str()
            .map(|s| scrubber.scrub_text(s))
            .unwrap_or_else(|| scrubber.scrub_text(&arr[1].to_string()));
        return (ts, val);
    }
    (None, String::new())
}
