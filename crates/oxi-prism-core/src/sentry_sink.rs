//! Pure Sentry DSN parsing and envelope / cron check-in formatting (zero network or clock I/O).
//!
//! All HTTP delivery lives exclusively in `oxi-prism-adapters::sentry_sink`.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value, json};
use thiserror::Error;
use url::Url;

use crate::alert_bridge::{
    build_stable_alert_fingerprint_with_rules, extract_alert_code,
    parse_prefixed_alert_json_payload,
};
use crate::config::AlertBridgeFingerprintRule;
use crate::hash::sha256_bytes;
use crate::scrub::Scrubber;

pub const SENTRY_CLIENT_NAME: &str = concat!("oxi-prism/", env!("CARGO_PKG_VERSION"));
pub const SENTRY_ENVELOPE_CONTENT_TYPE: &str = "application/x-sentry-envelope";

#[derive(Debug, Error)]
pub enum SentrySinkError {
    #[error("invalid sentry DSN: {reason}")]
    InvalidDsn { reason: &'static str },
    #[error("failed to construct sentry sink HTTP client: {reason}")]
    HttpClient { reason: String },
    #[error("sentry envelope delivery failed: {reason}")]
    DeliveryFailed { reason: String },
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedDsn {
    public_key: String,
    secret_key: Option<String>,
    host: String,
    port: Option<u16>,
    path_prefix: String,
    project_id: String,
}

impl fmt::Debug for ParsedDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedDsn")
            .field("public_key", &"[REDACTED]")
            .field("has_secret", &self.secret_key.is_some())
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path_prefix", &self.path_prefix)
            .field("project_id", &self.project_id)
            .finish()
    }
}

impl ParsedDsn {
    pub fn parse(raw: &str) -> Result<Self, SentrySinkError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN must not be empty",
            });
        }
        if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN must not contain control characters",
            });
        }
        let url = Url::parse(trimmed).map_err(|_| SentrySinkError::InvalidDsn {
            reason: "DSN is not a valid URL",
        })?;
        if url.scheme() != "https" {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN scheme must be https",
            });
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN must not contain query parameters or fragments",
            });
        }

        let public_key = url.username();
        if public_key.is_empty()
            || public_key.len() > 128
            || !public_key.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN public key must be 1..=128 ASCII alphanumeric characters",
            });
        }

        let secret_key = match url.password() {
            Some(sec) => {
                if sec.is_empty()
                    || sec.len() > 128
                    || !sec
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                {
                    return Err(SentrySinkError::InvalidDsn {
                        reason: "DSN secret key contains invalid characters",
                    });
                }
                Some(sec.to_string())
            }
            None => None,
        };

        let host = url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or(SentrySinkError::InvalidDsn {
                reason: "DSN is missing host",
            })?
            .to_string();
        let port = url.port();

        let segments: Vec<&str> = url.path().split('/').filter(|s| !s.is_empty()).collect();
        let Some((&project_id, prefix_segments)) = segments.split_last() else {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN is missing numeric project_id path segment",
            });
        };
        if project_id.is_empty()
            || project_id.len() > 32
            || !project_id.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SentrySinkError::InvalidDsn {
                reason: "DSN project_id must be 1..=32 ASCII digits",
            });
        }
        for seg in prefix_segments {
            if *seg == "." || *seg == ".." {
                return Err(SentrySinkError::InvalidDsn {
                    reason: "DSN path prefix must not contain dot segments",
                });
            }
        }
        let path_prefix = if prefix_segments.is_empty() {
            String::new()
        } else {
            format!("/{}", prefix_segments.join("/"))
        };

        Ok(Self {
            public_key: public_key.to_string(),
            secret_key,
            host,
            port,
            path_prefix,
            project_id: project_id.to_string(),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    fn host_port(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        }
    }

    pub fn envelope_url(&self) -> String {
        format!(
            "https://{}{}/api/{}/envelope/",
            self.host_port(),
            self.path_prefix,
            self.project_id
        )
    }

    pub fn sanitized_endpoint(&self) -> String {
        self.envelope_url()
    }

    pub fn auth_header_value(&self) -> String {
        let mut header = format!(
            "Sentry sentry_version=7, sentry_client={SENTRY_CLIENT_NAME}, sentry_key={}",
            self.public_key
        );
        if let Some(ref secret) = self.secret_key {
            header.push_str(&format!(", sentry_secret={secret}"));
        }
        header
    }

    pub fn dsn_header_value(&self) -> String {
        match &self.secret_key {
            Some(secret) => format!(
                "https://{}:{}@{}{}/{}",
                self.public_key,
                secret,
                self.host_port(),
                self.path_prefix,
                self.project_id
            ),
            None => format!(
                "https://{}@{}{}/{}",
                self.public_key,
                self.host_port(),
                self.path_prefix,
                self.project_id
            ),
        }
    }

    pub fn redact_from_text(&self, text: &str) -> String {
        let mut out = text.replace(&self.public_key, "[REDACTED]");
        if let Some(ref secret) = self.secret_key {
            out = out.replace(secret, "[REDACTED]");
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronCheckInStatus {
    InProgress,
    Ok,
    Error,
}

impl CronCheckInStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Ok => "ok",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SentryEnvelopeBuilder {
    pub dsn: ParsedDsn,
    pub release: String,
    pub environment: String,
    pub server_name: String,
    pub scrubber: Scrubber,
}

impl SentryEnvelopeBuilder {
    pub fn should_forward_row(row: &Value) -> bool {
        // Sentry has this alert already, only a new name was added to it.
        if row.get("known_to_sentry").and_then(Value::as_bool) == Some(true) {
            return false;
        }
        // Good news would open a new issue there that nobody resolves.
        if row.get("severity").and_then(Value::as_str) == Some("INFO") {
            return false;
        }
        let Some(event_name) = row.get("event.name").and_then(Value::as_str) else {
            return true;
        };
        !event_name
            .trim()
            .to_ascii_lowercase()
            .starts_with("sentry.")
    }

    pub fn new_check_in_id(seed: &str, now_unix_secs: u64) -> String {
        generate_uuid_v4_hex("checkin", seed, now_unix_secs)
    }

    pub fn build_event_envelope(&self, row: &Value, now_unix_secs: u64) -> String {
        self.build_event_envelope_with_rules(row, now_unix_secs, &[])
    }

    pub fn build_event_envelope_with_rules(
        &self,
        row: &Value,
        now_unix_secs: u64,
        fingerprint_rules: &[AlertBridgeFingerprintRule],
    ) -> String {
        let scrubbed_row = self.scrubber.scrub_json(row);
        let event_name = scrubbed_row
            .get("event.name")
            .and_then(Value::as_str)
            .unwrap_or("alert.event");
        let host_name = scrubbed_row
            .get("host.name")
            .and_then(Value::as_str)
            .unwrap_or(&self.server_name);
        let raw_message = scrubbed_row
            .get("message")
            .and_then(Value::as_str)
            .filter(|m| !m.trim().is_empty())
            .unwrap_or(event_name);
        let message = self.scrubber.scrub_text(raw_message);
        let level = normalize_sentry_level(
            scrubbed_row
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("ERROR"),
        );
        let timestamp = scrubbed_row
            .get("timestamp")
            .and_then(Value::as_u64)
            .unwrap_or(now_unix_secs);

        let event_id = generate_uuid_v4_hex(event_name, &message, now_unix_secs);
        let sent_at = format_rfc3339_utc(now_unix_secs);

        let mut tags = Map::new();
        tags.insert(
            "event.name".to_string(),
            Value::String(self.scrubber.scrub_text(event_name)),
        );
        tags.insert(
            "host.name".to_string(),
            Value::String(self.scrubber.scrub_text(host_name)),
        );
        for optional_tag in [
            "systemd.unit",
            "journal.priority",
            "openobserve.alert_name",
            "openobserve.stream_name",
        ] {
            if let Some(val) = scrubbed_row.get(optional_tag).and_then(Value::as_str)
                && !val.trim().is_empty()
            {
                tags.insert(
                    optional_tag.to_string(),
                    Value::String(self.scrubber.scrub_text(val)),
                );
            }
        }

        let fingerprint: Vec<Value> = if let Some(fp_arr) =
            scrubbed_row.get("fingerprint").and_then(Value::as_array)
            && !fp_arr.is_empty()
        {
            fp_arr
                .iter()
                .filter_map(Value::as_str)
                .map(|s| Value::String(self.scrubber.scrub_text(s)))
                .collect()
        } else {
            build_stable_alert_fingerprint_with_rules(
                &scrubbed_row,
                host_name,
                &self.scrubber,
                fingerprint_rules,
            )
            .into_iter()
            .map(Value::String)
            .collect()
        };

        let mut extra = Map::new();
        if let Value::Object(obj) = &scrubbed_row {
            for (k, v) in obj {
                let lower = k.to_ascii_lowercase();
                if matches!(lower.as_str(), "user" | "request" | "cookies" | "cookie") {
                    continue;
                }
                extra.insert(k.clone(), self.scrubber.scrub_json(v));
            }
        }
        let raw_unscrubbed_message = row.get("message").and_then(Value::as_str);
        let alert_code = scrubbed_row
            .get("openobserve.alert_name")
            .and_then(Value::as_str)
            .and_then(extract_alert_code)
            .or_else(|| extract_alert_code(&message));
        if let Some(mut parsed_payload) = raw_unscrubbed_message
            .and_then(|raw| {
                parse_prefixed_alert_json_payload(raw, alert_code.as_deref(), &self.scrubber)
            })
            .or_else(|| {
                parse_prefixed_alert_json_payload(&message, alert_code.as_deref(), &self.scrubber)
            })
        {
            parsed_payload.retain(|k, _| {
                !matches!(
                    k.to_ascii_lowercase().as_str(),
                    "user" | "request" | "cookies" | "cookie"
                )
            });
            extra
                .entry("alert_payload".to_string())
                .or_insert(Value::Object(parsed_payload));
        }

        let event_payload = json!({
            "event_id": event_id,
            "timestamp": timestamp,
            "platform": "other",
            "level": level,
            "logger": "oxi-prism.alert_bridge",
            "environment": self.scrubber.scrub_text(&self.environment),
            "release": self.scrubber.scrub_text(&self.release),
            "server_name": self.scrubber.scrub_text(&self.server_name),
            "message": {
                "formatted": message
            },
            "tags": tags,
            "extra": extra,
            "fingerprint": fingerprint,
        });

        let event_json = serde_json::to_string(&event_payload).unwrap_or_else(|_| "{}".to_string());
        let env_header = json!({
            "event_id": event_id,
            "dsn": self.dsn.dsn_header_value(),
            "sent_at": sent_at,
        })
        .to_string();
        let item_header = json!({
            "type": "event",
            "content_type": "application/json",
            "length": event_json.len(),
        })
        .to_string();

        format!("{env_header}\n{item_header}\n{event_json}\n")
    }

    pub fn build_cron_checkin_envelope(
        &self,
        check_in_id: &str,
        monitor_slug: &str,
        status: CronCheckInStatus,
        interval_seconds: u64,
        duration_seconds: Option<f64>,
        now_unix_secs: u64,
    ) -> String {
        let sent_at = format_rfc3339_utc(now_unix_secs);
        let interval_minutes = interval_seconds.max(1).div_ceil(60).max(1);
        let mut checkin = Map::new();
        checkin.insert(
            "check_in_id".to_string(),
            Value::String(check_in_id.to_string()),
        );
        checkin.insert(
            "monitor_slug".to_string(),
            Value::String(monitor_slug.to_string()),
        );
        checkin.insert(
            "status".to_string(),
            Value::String(status.as_str().to_string()),
        );
        checkin.insert(
            "environment".to_string(),
            Value::String(self.scrubber.scrub_text(&self.environment)),
        );
        checkin.insert(
            "release".to_string(),
            Value::String(self.scrubber.scrub_text(&self.release)),
        );
        if let Some(dur) = duration_seconds
            && dur.is_finite()
            && dur >= 0.0
        {
            checkin.insert("duration".to_string(), json!(dur));
        }
        checkin.insert(
            "monitor_config".to_string(),
            json!({
                "schedule": {
                    "type": "interval",
                    "value": interval_minutes,
                    "unit": "minute",
                }
            }),
        );

        let payload_json =
            serde_json::to_string(&Value::Object(checkin)).unwrap_or_else(|_| "{}".to_string());
        let env_header = json!({
            "dsn": self.dsn.dsn_header_value(),
            "sent_at": sent_at,
        })
        .to_string();
        let item_header = json!({
            "type": "check_in",
            "content_type": "application/json",
            "length": payload_json.len(),
        })
        .to_string();

        format!("{env_header}\n{item_header}\n{payload_json}\n")
    }
}

fn normalize_sentry_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fatal" | "critical" | "emergency" | "alert" => "fatal",
        "warn" | "warning" => "warning",
        "info" | "notice" => "info",
        "debug" => "debug",
        _ => "error",
    }
}

fn generate_uuid_v4_hex(namespace: &str, seed: &str, now_unix_secs: u64) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let material = format!("{namespace}:{seed}:{now_unix_secs}:{seq}");
    let digest = sha256_bytes(material.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::SentryEnvelopeBuilder;

    #[test]
    fn a_trouble_that_is_over_opens_no_new_issue() {
        for (event, severity, forwarded) in [
            ("host.source.unavailable", "ERROR", true),
            ("host.source.unavailable", "CRITICAL", true),
            ("host.disk.warning", "WARN", true),
            ("host.source.recovered", "INFO", false),
            ("sentry.issue.observed", "ERROR", false),
            ("sentry.issue.resolved", "INFO", false),
            ("sentry.issue.event", "ERROR", false),
        ] {
            let row = json!({"event.name": event, "severity": severity});
            assert_eq!(
                SentryEnvelopeBuilder::should_forward_row(&row),
                forwarded,
                "{event} {severity}"
            );
        }
    }
}
