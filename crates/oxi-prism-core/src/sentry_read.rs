//! Pure Sentry Read API DTOs, credential parser, Link pagination parser, and scrubbed decoders.
//!
//! All HTTP/network transport lives exclusively in `oxi-prism-adapters::sentry_read`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;

use crate::config::ConfigError;
use crate::scrub::Scrubber;
use crate::secrets::SecretError;
use crate::strict_json::parse_strict_json;

pub const DEFAULT_SENTRY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SENTRY_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_SENTRY_PAGE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SENTRY_PAGES: u32 = 20;
pub const MAX_SENTRY_ISSUES: u32 = 2000;
pub const DEFAULT_PAGE_SIZE: u32 = 100;
pub const MAX_ERROR_EXCERPT_CHARS: usize = 256;
pub const MAX_ISSUE_EVENTS_LIMIT: u32 = 5;
pub const MAX_STATS_WINDOW_SECONDS: u64 = 86_400;

const MAX_FINGERPRINT_ENTRIES: usize = 8;

#[derive(Clone, PartialEq, Eq)]
pub struct SentryReadAuth(String);

impl SentryReadAuth {
    pub fn from_secret(raw: &str) -> Result<Self, SentryReadError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "sentry read token must not be empty",
            });
        }
        if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "sentry read token must not contain control characters",
            });
        }
        let token = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .map(str::trim)
            .unwrap_or(trimmed);
        if token.is_empty() {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "sentry bearer token value must not be empty",
            });
        }
        if looks_like_sentry_dsn(token) {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "sentry DSN is never accepted as a read API token",
            });
        }
        Ok(Self(token.to_string()))
    }

    pub fn token(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SentryReadAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SentryReadAuth([REDACTED])")
    }
}

pub fn looks_like_sentry_dsn(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://")) && lower.contains('@')
}

#[derive(Debug, Error)]
pub enum SentryReadError {
    #[error("sentry read module is disabled in prism.toml")]
    ModuleDisabled,
    #[error("modules.sentry.api.endpoint is required")]
    MissingEndpoint,
    #[error(
        "modules.sentry.api.auth_file_env (or auth_env) is required when sentry.api.enabled = true"
    )]
    MissingAuthFileEnv,
    #[error("invalid sentry read configuration: {reason}")]
    InvalidConfiguration { reason: &'static str },
    #[error(transparent)]
    InvalidEndpoint(#[from] ConfigError),
    #[error("invalid sentry {field} identifier '{value}'")]
    InvalidIdentifier { field: &'static str, value: String },
    #[error("missing required sentry read token in environment variable '{env_var}'")]
    MissingCredentials { env_var: String },
    #[error(transparent)]
    Secret(#[from] SecretError),
    #[error("sentry read endpoint must use https://")]
    HttpsRequired,
    #[error("invalid sentry event id '{value}' (must be 32 lowercase hex chars)")]
    InvalidEventId { value: String },
    #[error("invalid sentry issue id '{value}' (must be 1..=20 decimal digits)")]
    InvalidIssueId { value: String },
    #[error("failed to construct hardened sentry HTTP client: {reason}")]
    ClientBuild { reason: String },
    #[error("sentry request to '{endpoint}' timed out after {timeout_ms}ms")]
    Timeout { endpoint: String, timeout_ms: u64 },
    #[error("sentry redirect rejected for '{endpoint}' (HTTP {status})")]
    RedirectRejected { endpoint: String, status: u16 },
    #[error("sentry response from '{endpoint}' exceeded cap of {limit_bytes} bytes")]
    ResponseTooLarge {
        endpoint: String,
        limit_bytes: usize,
    },
    #[error(
        "sentry rate limit reached for '{endpoint}' (retry_after={retry_after_secs:?}s, reset={reset_unix_secs:?}): {excerpt}"
    )]
    RateLimited {
        endpoint: String,
        retry_after_secs: Option<u64>,
        reset_unix_secs: Option<u64>,
        excerpt: String,
    },
    #[error("sentry HTTP {status} from '{endpoint}': {excerpt}")]
    HttpStatus {
        endpoint: String,
        status: u16,
        excerpt: String,
    },
    #[error("sentry transport error for '{endpoint}': {detail}")]
    Transport { endpoint: String, detail: String },
    #[error("sentry response decode error for '{endpoint}': {detail}")]
    ResponseDecode { endpoint: String, detail: String },
    #[error("sentry pagination limit exceeded after {pages} pages / {issues} issues")]
    PaginationLimitExceeded { pages: u32, issues: usize },
    #[error("sentry Link pagination next URL rejected: {reason}")]
    InvalidNextLink { reason: &'static str },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryRateLimitInfo {
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    pub reset_unix_secs: Option<u64>,
    pub retry_after_secs: Option<u64>,
    pub rate_limited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryIssue {
    pub id: String,
    pub short_id: Option<String>,
    pub title: String,
    pub culprit: Option<String>,
    pub level: Option<String>,
    pub status: String,
    pub count: Option<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub permalink: Option<String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryIssueEvent {
    pub event_id: String,
    pub issue_id: Option<String>,
    pub release: Option<String>,
    pub fingerprint: Vec<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub level: Option<String>,
    pub message: String,
    pub timestamp: Option<String>,
    pub tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryIssuesPage {
    pub issues: Vec<SentryIssue>,
    pub pages_fetched: u32,
    pub bytes_read: usize,
    pub truncated_by_limit: bool,
    pub rate_limit: SentryRateLimitInfo,
}

/// Filter for scoped deploy-watch Sentry queries (eliminates unattributed project-wide bucket counts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryDeployScopeFilter {
    pub service_name: String,
    pub environment: String,
    pub release_digest: String,
    pub slot: Option<String>,
    pub deployment_id: Option<String>,
    pub start_unix_secs: u64,
    pub end_unix_secs: u64,
}

pub fn validate_hex_id_32(value: &str) -> Result<(), SentryReadError> {
    if value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(SentryReadError::InvalidEventId {
            value: value.to_string(),
        })
    }
}

pub fn validate_issue_id(value: &str) -> Result<(), SentryReadError> {
    if !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(SentryReadError::InvalidIssueId {
            value: value.to_string(),
        })
    }
}

pub fn parse_sentry_next_link(header: &str) -> Result<Option<Url>, SentryReadError> {
    parse_sentry_next_link_headers(std::iter::once(header))
}

pub fn parse_sentry_next_link_headers<'a, I>(headers: I) -> Result<Option<Url>, SentryReadError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut found_next: Option<Option<Url>> = None;
    for header in headers {
        for part in header.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut segments = trimmed.split(';');
            let Some(url_part) = segments.next().map(str::trim) else {
                continue;
            };
            let Some(inner) = url_part.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
                return Err(SentryReadError::InvalidNextLink {
                    reason: "malformed angle-bracketed URL in Link header",
                });
            };

            let mut is_next = false;
            let mut results_flag: Option<bool> = None;
            for param in segments {
                let p = param.trim();
                if let Some((k, v)) = p.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"').to_ascii_lowercase();
                    if key == "rel" && val == "next" {
                        is_next = true;
                    } else if key == "results" {
                        match val.as_str() {
                            "true" => results_flag = Some(true),
                            "false" => results_flag = Some(false),
                            _ => {}
                        }
                    }
                }
            }

            if is_next {
                if found_next.is_some() {
                    return Err(SentryReadError::InvalidNextLink {
                        reason: "duplicate rel=\"next\" entry in Link headers",
                    });
                }
                if results_flag != Some(true) {
                    found_next = Some(None);
                } else {
                    let parsed =
                        Url::parse(inner).map_err(|_| SentryReadError::InvalidNextLink {
                            reason: "invalid next URL in Link header",
                        })?;
                    if parsed.scheme() != "https" {
                        return Err(SentryReadError::InvalidNextLink {
                            reason: "next link must use https://",
                        });
                    }
                    found_next = Some(Some(parsed));
                }
            }
        }
    }
    Ok(found_next.flatten())
}

pub fn decode_sentry_issues(
    bytes: &[u8],
    scrubber: &Scrubber,
    label: &str,
) -> Result<Vec<SentryIssue>, SentryReadError> {
    let text = String::from_utf8_lossy(bytes);
    let value = parse_strict_json(&text).map_err(|err| SentryReadError::ResponseDecode {
        endpoint: label.to_string(),
        detail: scrubber.scrub_text(&err.to_string()),
    })?;
    let items = value
        .as_array()
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected JSON array of Sentry issues".to_string(),
        })?;
    items
        .iter()
        .map(|item| parse_sentry_issue(item, scrubber, label))
        .collect()
}

pub fn decode_sentry_events(
    bytes: &[u8],
    default_issue_id: Option<&str>,
    scrubber: &Scrubber,
    label: &str,
) -> Result<Vec<SentryIssueEvent>, SentryReadError> {
    let text = String::from_utf8_lossy(bytes);
    let value = parse_strict_json(&text).map_err(|err| SentryReadError::ResponseDecode {
        endpoint: label.to_string(),
        detail: scrubber.scrub_text(&err.to_string()),
    })?;
    let items = value
        .as_array()
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected JSON array of Sentry events".to_string(),
        })?;
    items
        .iter()
        .map(|item| parse_sentry_event(item, default_issue_id, scrubber, label))
        .collect()
}

pub fn decode_sentry_stats_count(
    bytes: &[u8],
    start_unix_secs: u64,
    end_unix_secs: u64,
    scrubber: &Scrubber,
    label: &str,
) -> Result<u64, SentryReadError> {
    let text = String::from_utf8_lossy(bytes);
    let value = parse_strict_json(&text).map_err(|err| SentryReadError::ResponseDecode {
        endpoint: label.to_string(),
        detail: scrubber.scrub_text(&err.to_string()),
    })?;
    let buckets = value
        .as_array()
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected JSON array of [timestamp, count] pairs from Sentry stats".to_string(),
        })?;
    let mut total = 0u64;
    for pair in buckets {
        let arr = pair.as_array().filter(|a| a.len() == 2).ok_or_else(|| {
            SentryReadError::ResponseDecode {
                endpoint: label.to_string(),
                detail: "invalid stats bucket entry".to_string(),
            }
        })?;
        let ts = arr[0]
            .as_u64()
            .ok_or_else(|| SentryReadError::ResponseDecode {
                endpoint: label.to_string(),
                detail: "invalid stats bucket timestamp".to_string(),
            })?;
        let count = arr[1]
            .as_u64()
            .ok_or_else(|| SentryReadError::ResponseDecode {
                endpoint: label.to_string(),
                detail: "invalid stats bucket count".to_string(),
            })?;
        if ts >= start_unix_secs && ts < end_unix_secs {
            total = total.saturating_add(count);
        }
    }
    Ok(total)
}

/// Filter fetched Sentry events strictly to the active deployment scope (release, environment,
/// service, optional slot/deployment_id, and half-open `[start, end)` timestamp).
pub fn count_scoped_deploy_events(
    events: &[SentryIssueEvent],
    filter: &SentryDeployScopeFilter,
) -> u64 {
    events
        .iter()
        .filter(|ev| {
            if filter.release_digest != "unspecified" && !filter.release_digest.is_empty() {
                let release_matches = ev.release.as_deref().is_some_and(|r| {
                    r == filter.release_digest || r.contains(&filter.release_digest)
                });
                if !release_matches {
                    return false;
                }
            }
            if let Some(env_tag) = ev.tags.get("environment")
                && !env_tag.eq_ignore_ascii_case(&filter.environment)
            {
                return false;
            }
            if let Some(svc_tag) = ev
                .tags
                .get("service")
                .or_else(|| ev.tags.get("service_name"))
                && !svc_tag.eq_ignore_ascii_case(&filter.service_name)
            {
                return false;
            }
            if let Some(expected_slot) = filter
                .slot
                .as_deref()
                .filter(|s| *s != "active" && !s.is_empty())
                && let Some(actual_slot) = ev.tags.get("slot")
                && !actual_slot.eq_ignore_ascii_case(expected_slot)
            {
                return false;
            }
            if let Some(expected_dep) = filter.deployment_id.as_deref()
                && !expected_dep.starts_with("v1-")
                && let Some(actual_dep) = ev.tags.get("deployment_id")
                && actual_dep != expected_dep
            {
                return false;
            }
            if let Some(ts_str) = ev.timestamp.as_deref()
                && let Some(ts_secs) = parse_rfc3339_unix_secs(ts_str)
                && (ts_secs < filter.start_unix_secs || ts_secs >= filter.end_unix_secs)
            {
                return false;
            }
            true
        })
        .count() as u64
}

pub fn parse_rfc3339_unix_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }
    // Parse YYYY-MM-DD[T| ]HH:MM:SS[.frac](Z|z|+HH:MM|-HH:MM)?
    if !trimmed.is_ascii() || trimmed.len() < 19 {
        return None;
    }
    let b = trimmed.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = trimmed[0..4].parse().ok()?;
    let month: u32 = trimmed[5..7].parse().ok()?;
    let day: u32 = trimmed[8..10].parse().ok()?;
    let hour: i64 = trimmed[11..13].parse().ok()?;
    let min: i64 = trimmed[14..16].parse().ok()?;
    let sec: i64 = trimmed[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':' {
            return None;
        }
        let tz_hour: i64 = rest[1..3].parse().ok()?;
        let tz_min: i64 = rest[4..6].parse().ok()?;
        if tz_hour > 23 || tz_min > 59 {
            return None;
        }
        let mag = tz_hour * 3600 + tz_min * 60;
        if rb[0] == b'+' { mag } else { -mag }
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?;
    // RFC 3339: UTC = local_time - offset (e.g., 12:00:00+05:00 == 07:00:00Z).
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    u64::try_from(utc_secs).ok()
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

pub fn parse_sentry_issue(
    item: &Value,
    scrubber: &Scrubber,
    label: &str,
) -> Result<SentryIssue, SentryReadError> {
    let obj = item
        .as_object()
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected issue item to be a JSON object".to_string(),
        })?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| validate_issue_id(s).is_ok())
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "issue object missing valid numeric string 'id'".to_string(),
        })?
        .to_string();

    let short_id = obj
        .get("shortId")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_default();
    let culprit = obj
        .get("culprit")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let level = obj
        .get("level")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_else(|| "unresolved".to_string());
    let count = match obj.get("count") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(scrubber.scrub_text(s.trim())),
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                return Err(SentryReadError::ResponseDecode {
                    endpoint: label.to_string(),
                    detail: "issue count must be a non-negative integer or string".to_string(),
                });
            }
        }
        _ => {
            return Err(SentryReadError::ResponseDecode {
                endpoint: label.to_string(),
                detail: "issue count has unsupported JSON type".to_string(),
            });
        }
    };
    let first_seen = obj
        .get("firstSeen")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let last_seen = obj
        .get("lastSeen")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let permalink = obj
        .get("permalink")
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));
    let metadata = obj
        .get("metadata")
        .map(|m| scrub_and_strip_pii_fields(m, scrubber))
        .unwrap_or(Value::Null);

    Ok(SentryIssue {
        id,
        short_id,
        title,
        culprit,
        level,
        status,
        count,
        first_seen,
        last_seen,
        permalink,
        metadata,
    })
}

pub fn parse_sentry_event(
    item: &Value,
    default_issue_id: Option<&str>,
    scrubber: &Scrubber,
    label: &str,
) -> Result<SentryIssueEvent, SentryReadError> {
    let obj = item
        .as_object()
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "expected event item to be a JSON object".to_string(),
        })?;
    let raw_event_id = obj
        .get("eventID")
        .or_else(|| obj.get("event_id"))
        .or_else(|| obj.get("id"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .ok_or_else(|| SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "event object missing string eventID/event_id".to_string(),
        })?;
    if validate_hex_id_32(&raw_event_id).is_err() {
        return Err(SentryReadError::ResponseDecode {
            endpoint: label.to_string(),
            detail: "event object has invalid 32-hex event id".to_string(),
        });
    }

    let issue_id = match obj.get("groupID").or_else(|| obj.get("issue_id")) {
        None | Some(Value::Null) => default_issue_id.map(str::to_string),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                default_issue_id.map(str::to_string)
            } else if validate_issue_id(trimmed).is_ok() {
                Some(trimmed.to_string())
            } else {
                return Err(SentryReadError::ResponseDecode {
                    endpoint: label.to_string(),
                    detail: "event object has invalid numeric groupID/issue_id".to_string(),
                });
            }
        }
        Some(_) => {
            return Err(SentryReadError::ResponseDecode {
                endpoint: label.to_string(),
                detail: "event object groupID/issue_id must be a string".to_string(),
            });
        }
    };

    let release = extract_release(obj).map(|s| scrubber.scrub_text(&s));

    let mut fingerprint = Vec::new();
    if let Some(fp_val) = obj.get("fingerprints").or_else(|| obj.get("fingerprint"))
        && let Some(arr) = fp_val.as_array()
    {
        for entry in arr.iter().take(MAX_FINGERPRINT_ENTRIES) {
            let s = entry
                .as_str()
                .ok_or_else(|| SentryReadError::ResponseDecode {
                    endpoint: label.to_string(),
                    detail: "event fingerprint entries must be strings".to_string(),
                })?;
            fingerprint.push(scrubber.scrub_text(s));
        }
    }

    let mut raw_tags: BTreeMap<String, String> = BTreeMap::new();
    if let Some(tags_val) = obj.get("tags") {
        if let Some(arr) = tags_val.as_array() {
            for entry in arr {
                if let Some(tag_obj) = entry.as_object()
                    && let Some(k) = tag_obj.get("key").and_then(Value::as_str)
                    && let Some(v) = scalar_to_string(tag_obj.get("value"))
                {
                    raw_tags.insert(k.to_string(), v);
                }
            }
        } else if let Some(map) = tags_val.as_object() {
            for (k, v) in map {
                if let Some(s) = scalar_to_string(Some(v)) {
                    raw_tags.insert(k.clone(), s);
                }
            }
        }
    }

    let trace_ctx = obj.get("contexts").and_then(|c| c.get("trace"));
    let trace_id = trace_ctx
        .and_then(|t| t.get("trace_id"))
        .and_then(Value::as_str)
        .or_else(|| raw_tags.get("trace_id").map(String::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| validate_hex_id_32(s).is_ok());
    let span_id = trace_ctx
        .and_then(|t| t.get("span_id"))
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s.trim()));

    let mut tags = BTreeMap::new();
    for (k, v) in raw_tags {
        let lower = k.to_ascii_lowercase();
        if lower == "user" || lower.starts_with("user.") || lower.starts_with("user_") {
            continue;
        }
        tags.insert(k.clone(), scrubber.scrub_kv(&k, &v));
    }

    let level = obj
        .get("level")
        .and_then(Value::as_str)
        .or_else(|| tags.get("level").map(String::as_str))
        .map(|s| scrubber.scrub_text(s));
    let message = obj
        .get("message")
        .or_else(|| obj.get("title"))
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_default();
    let timestamp = obj
        .get("dateCreated")
        .or_else(|| obj.get("timestamp"))
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s));

    Ok(SentryIssueEvent {
        event_id: raw_event_id,
        issue_id,
        release,
        fingerprint,
        trace_id,
        span_id,
        level,
        message,
        timestamp,
        tags,
    })
}

fn extract_release(obj: &Map<String, Value>) -> Option<String> {
    match obj.get("release") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Object(m)) => m
            .get("version")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string()),
        _ => None,
    }
}

fn scalar_to_string(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn scrub_and_strip_pii_fields(val: &Value, scrubber: &Scrubber) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if lower == "user"
                    || lower.starts_with("user.")
                    || lower.starts_with("user_")
                    || lower == "cookies"
                    || lower == "cookie"
                {
                    continue;
                }
                if scrubber.is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), scrub_and_strip_pii_fields(v, scrubber));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_and_strip_pii_fields(item, scrubber))
                .collect(),
        ),
        Value::String(s) => Value::String(scrubber.scrub_text(s)),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_handles_utc_and_positive_negative_offsets_and_rejects_invalid() {
        let utc = parse_rfc3339_unix_secs("2026-12-17T06:52:00Z").expect("parse Z");
        assert_eq!(utc, 1_797_490_320);

        // +05:00 at 11:52:00 == 06:52:00Z
        let utc_plus_5 =
            parse_rfc3339_unix_secs("2026-12-17T11:52:00.123+05:00").expect("parse +05:00");
        assert_eq!(utc_plus_5, utc);

        // -05:00 (EST) at 01:52:00 == 06:52:00Z
        let est = parse_rfc3339_unix_secs("2026-12-17T01:52:00-05:00").expect("parse -05:00");
        assert_eq!(est, utc);

        // Invalid offsets fail closed with None
        assert_eq!(parse_rfc3339_unix_secs("2026-12-17T06:52:00+24:00"), None);
        assert_eq!(parse_rfc3339_unix_secs("2026-12-17T06:52:00-00:60"), None);
        assert_eq!(parse_rfc3339_unix_secs("2026-12-17T06:52:00+0500"), None);
        assert_eq!(parse_rfc3339_unix_secs("2026-12-17T06:52:00.Z"), None);
    }

    #[test]
    fn v1_unspecified_release_and_active_slot_still_count_matching_events() {
        let filter = SentryDeployScopeFilter {
            service_name: "catalog-api".to_string(),
            environment: "production".to_string(),
            slot: Some("active".to_string()),
            deployment_id: Some("v1-catalog-api-1797490400".to_string()),
            release_digest: "unspecified".to_string(),
            start_unix_secs: 1_797_490_300,
            end_unix_secs: 1_797_490_400,
        };
        let mut tags = BTreeMap::new();
        tags.insert("environment".to_string(), "production".to_string());
        tags.insert("service".to_string(), "catalog-api".to_string());
        tags.insert("slot".to_string(), "green".to_string());
        let ev = SentryIssueEvent {
            event_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            issue_id: Some("10".to_string()),
            message: "boom".to_string(),
            level: Some("error".to_string()),
            timestamp: Some("2026-12-17T11:52:10+05:00".to_string()),
            release: None,
            trace_id: None,
            span_id: None,
            fingerprint: vec![],
            tags,
        };
        assert_eq!(count_scoped_deploy_events(&[ev], &filter), 1);
    }
}
