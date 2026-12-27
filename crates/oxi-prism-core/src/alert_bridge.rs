//! Pure alert-bridge state model, deduplication, hourly rate-limiting, webhook payload parser,
//! journal/disk filter rules, and OpenObserve ingest receipt validator.
//!
//! All filesystem, subprocess, clock, and HTTP sink I/O lives in `oxi-prism-adapters::alert_bridge`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::config::{AlertBridgeFingerprintRule, ConfigError};
use crate::hash::sha256_hex;
use crate::openobserve::OpenObserveError;
use crate::scrub::{ScrubError, Scrubber};
use crate::sentry_read::SentryReadError;
use crate::sentry_sink::SentrySinkError;
use crate::strict_json::parse_strict_json;

pub const ALERT_BRIDGE_STATE_SCHEMA: u32 = 1;
pub const ALERT_BRIDGE_REPORT_SCHEMA: u32 = 1;
pub const DEFAULT_ALERT_BRIDGE_STATE_FILE: &str = "/var/lib/oxi-prism/alert-bridge-state.json";
pub const MAX_BRIDGE_STATE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SNAPSHOT_ISSUES: usize = 2000;
pub const MAX_SYNCED_MARKERS: usize = 500;
pub const HOUR_SECONDS: u64 = 3600;
pub const DEFAULT_IGNORED_JOURNAL_UNIT_PATTERNS: &[&str] = &[
    "session-*.scope",
    "oxi-prism.service",
    "oxi-prism@*.service",
    "oxi-prism-alert-bridge.service",
];

const MAX_ERROR_CHARS: usize = 256;
const MAX_RECEIVED_ALERT_NAME_LEN: usize = 256;
const MAX_RECEIVED_ALERT_MESSAGE_LEN: usize = 4096;
const MAX_RECEIVED_ALERT_FIELD_LEN: usize = 512;
const MAX_RECEIVED_ALERT_TAGS: usize = 32;

#[derive(Debug, Error)]
pub enum AlertBridgeError {
    #[error("alert_bridge module is disabled in prism.toml")]
    ModuleDisabled,
    #[error("invalid alert_bridge configuration: {reason}")]
    InvalidConfiguration { reason: String },
    #[error("invalid alert payload: {reason}")]
    InvalidPayload { reason: String },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    SentryRead(#[from] SentryReadError),
    #[error(transparent)]
    SentrySink(#[from] SentrySinkError),
    #[error(transparent)]
    OpenObserve(#[from] OpenObserveError),
    #[error(transparent)]
    Scrub(#[from] ScrubError),
    #[error("alert bridge state file error: {reason}")]
    StateIo { reason: String },
    #[error("shared alert_bridge lock poisoned")]
    LockPoisoned,
    #[error("alert bridge webhook error: {reason}")]
    Webhook { reason: String },
    #[error("alert bridge sink delivery error: {reason}")]
    SinkDelivery { reason: String },
    #[error("openobserve ingest receipt not confirmed for stream '{stream}': {detail}")]
    IngestReceiptInvalid { stream: String, detail: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertBridgeState {
    pub schema: u32,
    #[serde(default)]
    pub journal_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_journal_poll_unix_secs: Option<u64>,
    #[serde(default)]
    pub recent_signatures: BTreeMap<String, u64>,
    #[serde(default)]
    pub hourly_error_timestamps: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sentry_sink_hourly_timestamps: Vec<u64>,
    /// Owner of legacy numeric issue IDs. Other projects use "project:id" in all three collections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_sentry_project: Option<String>,
    #[serde(default)]
    pub synced_issues: BTreeMap<String, String>,
    #[serde(default)]
    pub open_issue_ids: BTreeSet<String>,
    #[serde(default)]
    pub pending_issue_ids: BTreeSet<String>,
    #[serde(default)]
    pub last_success_unix_secs: Option<u64>,
    /// Troubles that last, by signature. Each is told once at its start, once an hour with its
    /// duration, and once when it is over.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub open_troubles: BTreeMap<String, OpenTrouble>,
    /// Alerts that were not forwarded because of the hourly limit and are not reported yet.
    #[serde(default)]
    pub alerts_over_limit: u64,
    /// The same by the unit that wrote them.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub over_limit_by_unit: BTreeMap<String, u64>,
    /// When alerts of a unit were forwarded within the last hour.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hourly_by_unit: BTreeMap<String, Vec<u64>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTrouble {
    pub since: u64,
    pub last_told: u64,
    /// Set for a trouble that others report again and again: it is over when they stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported: Option<ReportedTrouble>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportedTrouble {
    pub last_seen: u64,
    pub name: String,
}

impl AlertBridgeState {
    /// Notes that a trouble exists. Returns how long it lasts when it has to be told now.
    pub fn trouble_to_tell(&mut self, signature: &str, now_unix_secs: u64) -> Option<u64> {
        let Some(open) = self.open_troubles.get_mut(signature) else {
            let open = OpenTrouble {
                since: now_unix_secs,
                last_told: now_unix_secs,
                reported: None,
            };
            self.open_troubles.insert(signature.to_owned(), open);
            return Some(0);
        };
        if now_unix_secs.saturating_sub(open.last_told) < HOUR_SECONDS {
            return None;
        }
        open.last_told = now_unix_secs;
        Some(now_unix_secs.saturating_sub(open.since))
    }

    /// Notes a report of a lasting trouble that was written at `seen`. Returns how long it lasts
    /// when it has to be told now.
    pub fn report_to_tell(
        &mut self,
        signature: &str,
        name: &str,
        seen: u64,
        now_unix_secs: u64,
    ) -> Option<u64> {
        let to_tell = self.trouble_to_tell(signature, now_unix_secs);
        let open = self.open_troubles.get_mut(signature)?;
        open.since = open.since.min(seen);
        let last_seen = open
            .reported
            .as_ref()
            .map_or(seen, |known| known.last_seen.max(seen));
        open.reported = Some(ReportedTrouble {
            last_seen,
            name: name.to_owned(),
        });
        let since = open.since;
        to_tell.map(|_| last_seen.saturating_sub(since))
    }

    /// Ends every reported trouble without a new report for `quiet_secs` before `read_until`,
    /// the second up to which the reports were read. Returns signature, name and duration.
    pub fn reports_that_stopped(
        &mut self,
        read_until: u64,
        quiet_secs: u64,
    ) -> Vec<(String, String, u64)> {
        let stopped: Vec<(String, String, u64)> = self
            .open_troubles
            .iter()
            .filter_map(|(signature, open)| {
                let reported = open.reported.as_ref()?;
                (reported.last_seen.saturating_add(quiet_secs) < read_until).then(|| {
                    (
                        signature.clone(),
                        reported.name.clone(),
                        reported.last_seen.saturating_sub(open.since),
                    )
                })
            })
            .collect();
        for (signature, _, _) in &stopped {
            self.open_troubles.remove(signature);
        }
        stopped
    }

    /// Ends a trouble. Returns how long it lasted, or `None` when there was none.
    pub fn trouble_is_over(&mut self, signature: &str, now_unix_secs: u64) -> Option<u64> {
        self.open_troubles
            .remove(signature)
            .map(|open| now_unix_secs.saturating_sub(open.since))
    }

    pub fn prune_windows(&mut self, now_unix_secs: u64, dedup_window_secs: u64) {
        let hour_cutoff = now_unix_secs.saturating_sub(HOUR_SECONDS);
        self.hourly_error_timestamps.retain(|&ts| ts >= hour_cutoff);
        self.sentry_sink_hourly_timestamps
            .retain(|&ts| ts >= hour_cutoff);
        self.hourly_by_unit.retain(|_, times| {
            times.retain(|&ts| ts >= hour_cutoff);
            !times.is_empty()
        });
        let dedup_cutoff = now_unix_secs.saturating_sub(dedup_window_secs);
        self.recent_signatures
            .retain(|_, &mut ts| ts >= dedup_cutoff);
    }

    /// Whether an alert of this unit may go out. One unit gets at most a quarter of the hourly
    /// limit, so a service that floods the log hides nothing of the others.
    pub fn may_forward(&self, unit: &str, max_per_hour: u32, now_unix_secs: u64) -> bool {
        const SHARES: usize = 4;
        let limit = usize::try_from(max_per_hour).unwrap_or(usize::MAX);
        let of_unit = if limit < 2 * SHARES {
            limit
        } else {
            limit / SHARES
        };
        let hour_cutoff = now_unix_secs.saturating_sub(HOUR_SECONDS);
        let used = self.hourly_by_unit.get(unit).map_or(0, |times| {
            times.iter().filter(|&&ts| ts >= hour_cutoff).count()
        });
        used < of_unit && self.remaining_hourly_budget(max_per_hour, now_unix_secs) > 0
    }

    pub fn is_duplicate(
        &self,
        signature: &str,
        now_unix_secs: u64,
        dedup_window_secs: u64,
    ) -> bool {
        self.recent_signatures
            .get(signature)
            .is_some_and(|&ts| now_unix_secs.saturating_sub(ts) < dedup_window_secs)
    }

    pub fn remaining_hourly_budget(&self, max_per_hour: u32, now_unix_secs: u64) -> usize {
        let hour_cutoff = now_unix_secs.saturating_sub(HOUR_SECONDS);
        let used = self
            .hourly_error_timestamps
            .iter()
            .filter(|&&ts| ts >= hour_cutoff)
            .count();
        (max_per_hour as usize).saturating_sub(used)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertBridgeCycleReport {
    pub schema: u32,
    pub ok: bool,
    pub observed_unresolved: usize,
    pub pushed_observations: usize,
    pub pushed_resolutions: usize,
    pub pending_count: usize,
    pub host_alerts: usize,
    pub webhook_events: usize,
    #[serde(default)]
    pub sentry_events: usize,
    pub state_file: String,
    pub errors: Vec<String>,
    pub last_success_unix_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertReceiveOutcome {
    pub received: usize,
    pub forwarded: usize,
    pub deduplicated: usize,
    pub rate_limited: usize,
    pub webhook_events: usize,
    pub sentry_events: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stdout_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JournalEntry {
    pub cursor: Option<String>,
    pub unit: String,
    pub priority: String,
    pub message: String,
}

pub fn short_sha256(input: &str) -> String {
    sha256_hex(input.as_bytes()).chars().take(16).collect()
}

pub fn parse_openobserve_alert_webhook_payload(
    raw_json: &str,
    host_name: &str,
    scrubber: &Scrubber,
    now_unix_secs: u64,
) -> Result<Value, AlertBridgeError> {
    parse_openobserve_alert_webhook_payload_with_rules(
        raw_json,
        host_name,
        scrubber,
        now_unix_secs,
        &[],
    )
}

pub fn parse_openobserve_alert_webhook_payload_with_rules(
    raw_json: &str,
    host_name: &str,
    scrubber: &Scrubber,
    now_unix_secs: u64,
    fingerprint_rules: &[AlertBridgeFingerprintRule],
) -> Result<Value, AlertBridgeError> {
    let parsed = parse_strict_json(raw_json).map_err(|err| AlertBridgeError::InvalidPayload {
        reason: truncate_chars(&scrubber.scrub_text(&err.to_string()), MAX_ERROR_CHARS),
    })?;
    let root = parsed
        .as_object()
        .ok_or_else(|| AlertBridgeError::InvalidPayload {
            reason: "alert payload must be a JSON object".to_string(),
        })?;

    let container = root
        .get("payload")
        .and_then(Value::as_object)
        .or_else(|| root.get("body").and_then(Value::as_object))
        .unwrap_or(root);

    let alert_name = extract_optional_bounded_str(
        container,
        root,
        &["alert_name", "name"],
        MAX_RECEIVED_ALERT_NAME_LEN,
    )?
    .ok_or_else(|| AlertBridgeError::InvalidPayload {
        reason: "alert payload requires non-empty string field 'alert_name' (or 'name')"
            .to_string(),
    })?;

    let raw_message = extract_optional_bounded_str(
        container,
        root,
        &["message", "description", "title"],
        MAX_RECEIVED_ALERT_MESSAGE_LEN,
    )?
    .unwrap_or_else(|| format!("OpenObserve alert '{alert_name}' triggered"));

    let severity = match extract_optional_bounded_str(container, root, &["severity", "level"], 64)?
    {
        Some(raw) => normalize_received_severity(&raw)?,
        None => "WARN",
    };

    let timestamp = extract_received_timestamp(container, root)?.unwrap_or(now_unix_secs);

    let stream_name = extract_optional_bounded_str(
        container,
        root,
        &["stream_name", "stream"],
        MAX_RECEIVED_ALERT_FIELD_LEN,
    )?;
    let stream_type = extract_optional_bounded_str(container, root, &["stream_type"], 64)?;
    let trigger_type =
        extract_optional_bounded_str(container, root, &["trigger_type", "alert_type"], 128)?;
    let org = extract_optional_bounded_str(container, root, &["org"], 128)?;
    let destination = extract_optional_bounded_str(
        container,
        root,
        &["destination"],
        MAX_RECEIVED_ALERT_FIELD_LEN,
    )?;

    let scrubbed_alert_name = scrubber.scrub_text(&alert_name);

    let mut row = Map::new();
    row.insert("timestamp".to_string(), Value::from(timestamp));
    row.insert("severity".to_string(), Value::from(severity));
    row.insert("event.name".to_string(), Value::from("openobserve.alert"));
    row.insert(
        "service.name".to_string(),
        Value::from("oxi-prism-alert-bridge"),
    );
    row.insert(
        "host.name".to_string(),
        Value::from(scrubber.scrub_text(host_name)),
    );
    row.insert(
        "message".to_string(),
        Value::from(scrubber.scrub_text(&raw_message)),
    );
    row.insert(
        "openobserve.alert_name".to_string(),
        Value::from(scrubbed_alert_name),
    );
    if let Some(v) = stream_name {
        row.insert(
            "openobserve.stream_name".to_string(),
            Value::from(scrubber.scrub_text(&v)),
        );
    }
    if let Some(v) = stream_type {
        row.insert(
            "openobserve.stream_type".to_string(),
            Value::from(scrubber.scrub_text(&v)),
        );
    }
    if let Some(v) = trigger_type {
        row.insert(
            "openobserve.trigger_type".to_string(),
            Value::from(scrubber.scrub_text(&v)),
        );
    }
    if let Some(v) = org {
        row.insert(
            "openobserve.org".to_string(),
            Value::from(scrubber.scrub_text(&v)),
        );
    }
    if let Some(v) = destination {
        row.insert(
            "openobserve.destination".to_string(),
            Value::from(scrubber.scrub_text(&v)),
        );
    }
    if let Some(v) = extract_scalar_field(container, root, "value")? {
        row.insert("openobserve.value".to_string(), scrubber.scrub_json(&v));
    }
    if let Some(v) = extract_scalar_field(container, root, "threshold")? {
        row.insert("openobserve.threshold".to_string(), scrubber.scrub_json(&v));
    }
    if let Some(tags) = extract_received_tags(container, root, scrubber)? {
        row.insert("tags".to_string(), tags);
    }

    let prelim = Value::Object(row);
    let fingerprint =
        build_stable_alert_fingerprint_with_rules(&prelim, host_name, scrubber, fingerprint_rules);
    let signature = format!("openobserve-alert:{}", fingerprint.join("|"));
    let mut final_row = match prelim {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    final_row.insert("signature".to_string(), Value::from(signature));
    final_row.insert(
        "fingerprint".to_string(),
        Value::Array(fingerprint.into_iter().map(Value::String).collect()),
    );

    Ok(scrubber.scrub_json(&Value::Object(final_row)))
}

fn extract_optional_bounded_str(
    primary: &Map<String, Value>,
    fallback: &Map<String, Value>,
    keys: &[&str],
    max_len: usize,
) -> Result<Option<String>, AlertBridgeError> {
    for key in keys {
        let maybe_val = primary.get(*key).or_else(|| fallback.get(*key));
        if let Some(val) = maybe_val {
            if val.is_null() {
                continue;
            }
            let Some(s) = val.as_str() else {
                return Err(AlertBridgeError::InvalidPayload {
                    reason: format!("field '{key}' must be a string"),
                });
            };
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > max_len {
                return Err(AlertBridgeError::InvalidPayload {
                    reason: format!("field '{key}' exceeds maximum length of {max_len} bytes"),
                });
            }
            return Ok(Some(trimmed.to_string()));
        }
    }
    Ok(None)
}

fn normalize_received_severity(raw: &str) -> Result<&'static str, AlertBridgeError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "fatal" => Ok("CRITICAL"),
        "error" | "err" | "high" => Ok("ERROR"),
        "warn" | "warning" | "medium" => Ok("WARN"),
        "info" | "debug" | "low" => Ok("INFO"),
        _ => Err(AlertBridgeError::InvalidPayload {
            reason: "field 'severity' must be one of critical, error, warning, info".to_string(),
        }),
    }
}

fn extract_scalar_field(
    primary: &Map<String, Value>,
    fallback: &Map<String, Value>,
    key: &str,
) -> Result<Option<Value>, AlertBridgeError> {
    let Some(val) = primary.get(key).or_else(|| fallback.get(key)) else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::Bool(_) | Value::Number(_) => Ok(Some(val.clone())),
        Value::String(s) => {
            if s.len() > MAX_RECEIVED_ALERT_FIELD_LEN {
                return Err(AlertBridgeError::InvalidPayload {
                    reason: format!(
                        "field '{key}' exceeds maximum length of {MAX_RECEIVED_ALERT_FIELD_LEN} bytes"
                    ),
                });
            }
            Ok(Some(Value::String(s.clone())))
        }
        _ => Err(AlertBridgeError::InvalidPayload {
            reason: format!("field '{key}' must be a JSON scalar"),
        }),
    }
}

fn extract_received_tags(
    primary: &Map<String, Value>,
    fallback: &Map<String, Value>,
    scrubber: &Scrubber,
) -> Result<Option<Value>, AlertBridgeError> {
    let maybe_val = primary
        .get("tags")
        .or_else(|| primary.get("labels"))
        .or_else(|| fallback.get("tags"))
        .or_else(|| fallback.get("labels"));
    let Some(val) = maybe_val else {
        return Ok(None);
    };
    match val {
        Value::Null => Ok(None),
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map.iter().take(MAX_RECEIVED_ALERT_TAGS) {
                if k.len() > 128 {
                    continue;
                }
                let val_str = match v {
                    Value::String(s) => truncate_chars(s, MAX_RECEIVED_ALERT_FIELD_LEN),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => continue,
                };
                out.insert(k.clone(), Value::String(scrubber.scrub_kv(k, &val_str)));
            }
            Ok(Some(Value::Object(out)))
        }
        Value::Array(items) => {
            let mut out = Vec::new();
            for item in items.iter().take(MAX_RECEIVED_ALERT_TAGS) {
                match item {
                    Value::String(s) => {
                        let bounded = truncate_chars(s, MAX_RECEIVED_ALERT_FIELD_LEN);
                        out.push(Value::String(scrubber.scrub_text(&bounded)));
                    }
                    Value::Object(_) => {
                        out.push(scrubber.scrub_json(item));
                    }
                    _ => {}
                }
            }
            Ok(Some(Value::Array(out)))
        }
        _ => Err(AlertBridgeError::InvalidPayload {
            reason: "field 'tags' (or 'labels') must be an object or array".to_string(),
        }),
    }
}

fn extract_received_timestamp(
    primary: &Map<String, Value>,
    fallback: &Map<String, Value>,
) -> Result<Option<u64>, AlertBridgeError> {
    for key in ["timestamp", "start_time", "trigger_time"] {
        let Some(val) = primary.get(key).or_else(|| fallback.get(key)) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        if let Some(n) = val.as_u64() {
            return Ok(Some(normalize_epoch_to_secs(n)));
        }
        if let Some(n) = val.as_i64() {
            if n < 0 {
                return Err(AlertBridgeError::InvalidPayload {
                    reason: format!("field '{key}' must be non-negative"),
                });
            }
            return Ok(Some(normalize_epoch_to_secs(n as u64)));
        }
        if let Some(s) = val.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(n) = trimmed.parse::<u64>() {
                return Ok(Some(normalize_epoch_to_secs(n)));
            }
            if let Some(parsed) = parse_rfc3339_to_unix_secs(trimmed) {
                return Ok(Some(parsed));
            }
            return Err(AlertBridgeError::InvalidPayload {
                reason: format!("field '{key}' must be a Unix epoch integer or RFC 3339 timestamp"),
            });
        }
        return Err(AlertBridgeError::InvalidPayload {
            reason: format!("field '{key}' must be a Unix epoch integer or RFC 3339 timestamp"),
        });
    }
    Ok(None)
}

fn normalize_epoch_to_secs(raw: u64) -> u64 {
    if raw >= 1_000_000_000_000_000_000 {
        raw / 1_000_000_000
    } else if raw >= 1_000_000_000_000_000 {
        raw / 1_000_000
    } else if raw >= 1_000_000_000_000 {
        raw / 1_000
    } else {
        raw
    }
}

fn parse_rfc3339_to_unix_secs(raw: &str) -> Option<u64> {
    let b = raw.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = raw.get(0..4)?.parse().ok()?;
    let month: u32 = raw.get(5..7)?.parse().ok()?;
    let day: u32 = raw.get(8..10)?.parse().ok()?;
    let hour: u32 = raw.get(11..13)?.parse().ok()?;
    let minute: u32 = raw.get(14..16)?.parse().ok()?;
    let second: u32 = raw.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let mut rest = raw.get(19..)?;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        rest = after_dot.get(frac_len..)?;
    }
    let offset_secs: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh: i64 = rest.get(1..3)?.parse().ok()?;
        let om: i64 = rest.get(4..6)?.parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let days = days_from_civil(year, month, day)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59)))?
        .checked_sub(offset_secs)?;
    u64::try_from(total_secs).ok()
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

pub fn validate_issue_ingest_receipt(
    body: &[u8],
    stream: &str,
    expected_count: usize,
    scrubber: &Scrubber,
) -> Result<(), AlertBridgeError> {
    let text = String::from_utf8_lossy(body);
    let parsed =
        parse_strict_json(&text).map_err(|err| AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: truncate_chars(&scrubber.scrub_text(&err.to_string()), MAX_ERROR_CHARS),
        })?;
    let code = parsed.get("code").and_then(Value::as_u64);
    if code != Some(200) {
        return Err(AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: format!("receipt code expected 200, got {code:?}"),
        });
    }
    let status_arr = parsed
        .get("status")
        .and_then(Value::as_array)
        .filter(|arr| arr.len() == 1)
        .ok_or_else(|| AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: "receipt must contain a single-element 'status' array".to_string(),
        })?;
    let item = status_arr[0]
        .as_object()
        .ok_or_else(|| AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: "receipt status[0] must be a JSON object".to_string(),
        })?;
    let name = item.get("name").and_then(Value::as_str);
    if name != Some(stream) {
        return Err(AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: format!("receipt stream name mismatch: got {name:?}"),
        });
    }
    let successful = item.get("successful").and_then(Value::as_u64);
    let failed = item.get("failed").and_then(Value::as_u64);
    if successful != Some(expected_count as u64) || failed != Some(0) {
        return Err(AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: format!(
                "receipt count mismatch: expected successful={expected_count}, failed=0; got successful={successful:?}, failed={failed:?}"
            ),
        });
    }
    if let Some(raw_partial) = item.get("is_partial")
        && raw_partial.as_bool() != Some(false)
    {
        return Err(AlertBridgeError::IngestReceiptInvalid {
            stream: stream.to_string(),
            detail: "receipt indicated partial ingest".to_string(),
        });
    }
    if let Some(raw_error) = item.get("error") {
        match raw_error.as_str() {
            Some(err_str) if err_str.trim().is_empty() => {}
            Some(err_str) => {
                return Err(AlertBridgeError::IngestReceiptInvalid {
                    stream: stream.to_string(),
                    detail: truncate_chars(&scrubber.scrub_text(err_str), MAX_ERROR_CHARS),
                });
            }
            None => {
                return Err(AlertBridgeError::IngestReceiptInvalid {
                    stream: stream.to_string(),
                    detail: "receipt field 'error' must be a string".to_string(),
                });
            }
        }
    }
    Ok(())
}

pub fn emit_alert_event_json(
    scrubber: &Scrubber,
    severity: &str,
    event_name: &str,
    message: &str,
    host_name: &str,
    extra: Value,
) -> String {
    let mut obj = Map::new();
    if let Value::Object(extra_map) = scrubber.scrub_json(&extra) {
        for (k, v) in extra_map {
            obj.insert(k, v);
        }
    }
    obj.insert(
        "severity".to_string(),
        Value::from(scrubber.scrub_text(severity)),
    );
    obj.insert(
        "event.name".to_string(),
        Value::from(scrubber.scrub_text(event_name)),
    );
    obj.entry("service.name".to_string())
        .or_insert_with(|| Value::from("oxi-prism-alert-bridge"));
    obj.insert(
        "host.name".to_string(),
        Value::from(scrubber.scrub_text(host_name)),
    );
    obj.insert(
        "message".to_string(),
        Value::from(scrubber.scrub_text(message)),
    );
    serde_json::to_string(&Value::Object(obj)).unwrap_or_else(|_| "{}".to_string())
}

pub fn should_ignore_journal_unit(unit: &str, extra_patterns: &[String]) -> bool {
    let normalized = unit.trim().strip_suffix(".service").unwrap_or(unit.trim());
    for pattern in DEFAULT_IGNORED_JOURNAL_UNIT_PATTERNS {
        if unit_matches_pattern(pattern, unit.trim(), normalized) {
            return true;
        }
    }
    unit_matches_any_pattern(unit, extra_patterns)
}

/// Returns `true` if `unit` matches any exact name or bounded `*` wildcard in `patterns`.
pub fn unit_matches_any_pattern(unit: &str, patterns: &[String]) -> bool {
    let raw = unit.trim();
    let normalized = raw.strip_suffix(".service").unwrap_or(raw);
    patterns
        .iter()
        .any(|pattern| unit_matches_pattern(pattern.trim(), raw, normalized))
}

fn unit_matches_pattern(pattern: &str, raw_unit: &str, normalized_unit: &str) -> bool {
    let pat_norm = pattern.strip_suffix(".service").unwrap_or(pattern);
    wildcard_match_ascii_icase(pattern, raw_unit)
        || wildcard_match_ascii_icase(pat_norm, normalized_unit)
}

fn wildcard_match_ascii_icase(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn should_ignore_journal_message_with_extra(message: &str, extra: &[String]) -> bool {
    let lower = message.to_ascii_lowercase();
    for needle in [
        "pam_unix(cron:session): session opened",
        "pam_unix(cron:session): session closed",
    ] {
        if lower.contains(needle) {
            return true;
        }
    }
    extra.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        !p.is_empty() && lower.contains(&p)
    })
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

/// Strip volatile tokens (RFC3339/ISO timestamps, dates/times, Unix epochs, PIDs, port numbers,
/// request/trace/run/session IDs, UUIDs, and long hex tokens) so recurring alerts normalize
/// deterministically.
pub fn normalize_volatile_alert_text(raw: &str) -> String {
    static RFC3339_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static DATE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CLOCK_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEYED_ID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEYED_PID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SPACE_PID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static BRACKET_PID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEYED_TS_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KEYED_PORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SPACE_PORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HOST_PORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static UUID_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static EPOCH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static HEX_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut out = raw.to_string();

    if let Some(re) = RFC3339_RE.get_or_init(|| {
        Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
            .ok()
    }) {
        out = re.replace_all(&out, "<ts>").into_owned();
    }
    if let Some(re) = DATE_RE.get_or_init(|| Regex::new(r"\b\d{4}-\d{2}-\d{2}\b").ok()) {
        out = re.replace_all(&out, "<ts>").into_owned();
    }
    if let Some(re) = CLOCK_RE.get_or_init(|| Regex::new(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b").ok()) {
        out = re.replace_all(&out, "<ts>").into_owned();
    }
    if let Some(re) = KEYED_ID_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(request[_-]?id|req[_-]?id|trace[_-]?id|span[_-]?id|correlation[_-]?id|event[_-]?id|run[_-]?id|session[_-]?id|check[_-]?in[_-]?id|workflow[_-]?run[_-]?id|activity[_-]?id)\s*([:=])\s*[^\s,;\]\)"']+"#,
        )
        .ok()
    }) {
        out = re.replace_all(&out, "${1}${2}<id>").into_owned();
    }
    if let Some(re) = KEYED_PID_RE.get_or_init(|| Regex::new(r"(?i)\bpid\s*[:=]\s*\d+\b").ok()) {
        out = re.replace_all(&out, "pid=<pid>").into_owned();
    }
    if let Some(re) = SPACE_PID_RE.get_or_init(|| Regex::new(r"(?i)\bpid\s+\d+\b").ok()) {
        out = re.replace_all(&out, "pid <pid>").into_owned();
    }
    if let Some(re) = BRACKET_PID_RE.get_or_init(|| Regex::new(r"\[\d{2,7}\]").ok()) {
        out = re.replace_all(&out, "[<pid>]").into_owned();
    }
    if let Some(re) = KEYED_TS_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(ts|timestamp|epoch|unix_secs|unix_ms|unix_ts|time|at|since)\s*([:=])\s*\d{9,19}\b")
            .ok()
    }) {
        out = re.replace_all(&out, "${1}${2}<ts>").into_owned();
    }
    if let Some(re) =
        KEYED_PORT_RE.get_or_init(|| Regex::new(r"(?i)\bport\s*[:=]\s*\d{1,5}\b").ok())
    {
        out = re.replace_all(&out, "port=<port>").into_owned();
    }
    if let Some(re) = SPACE_PORT_RE.get_or_init(|| Regex::new(r"(?i)\bport\s+\d{1,5}\b").ok()) {
        out = re.replace_all(&out, "port <port>").into_owned();
    }
    if let Some(re) = HOST_PORT_RE
        .get_or_init(|| Regex::new(r#"([A-Za-z0-9._\-\]]):(\d{2,5})(/|[\s,;)\]"']|$)"#).ok())
    {
        out = re.replace_all(&out, "${1}:<port>${3}").into_owned();
    }
    if let Some(re) = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").ok()
    }) {
        out = re.replace_all(&out, "<uuid>").into_owned();
    }
    if let Some(re) = EPOCH_RE.get_or_init(|| Regex::new(r"\b\d{10,19}\b").ok()) {
        out = re.replace_all(&out, "<epoch>").into_owned();
    }
    if let Some(re) =
        HEX_RE.get_or_init(|| Regex::new(r"\b(?:0x[0-9a-fA-F]{6,}|[0-9a-fA-F]{16,})\b").ok())
    {
        out = re.replace_all(&out, "<hex>").into_owned();
    }

    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract a structured uppercase alert code such as `FLEET_HEALTH_ALERT`,
/// `AUTOMATION_ALERT`, `SITE_HEALTH_ALERT`, or any `*_ALERT` / `*_FAILURE` / `*_OUTAGE`
/// token from an alert name or log message.
pub fn extract_alert_code(text: &str) -> Option<String> {
    static ALERT_CODE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = ALERT_CODE_RE
        .get_or_init(|| {
            Regex::new(
                r"\b([A-Z][A-Z0-9_]{2,}_(?:ALERT|ERROR|WARN|WARNING|FAILURE|OUTAGE|DEGRADED))\b",
            )
            .ok()
        })
        .as_ref()?;
    re.captures(text)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().to_string())
}

/// What an alert is about, each with its reason when the alert says one: services, tunnels,
/// schedules, sites. Every name is a trouble of its own. An alert without names is one trouble.
pub fn alert_names(
    code: &str,
    message: &str,
    scrubber: &Scrubber,
) -> BTreeMap<String, Option<String>> {
    let payload = parse_prefixed_alert_json_payload(message, Some(code), scrubber);
    let list = |key: &str| -> Vec<Value> {
        payload
            .as_ref()
            .and_then(|payload| payload.get(key)?.as_array().cloned())
            .unwrap_or_default()
    };
    let text = |value: &Value| value.as_str().map(str::to_owned);
    let mut names: Vec<String> = list("unhealthy_endpoints")
        .iter()
        .filter_map(text)
        .collect();
    names.extend(list("client_tunnel_failures").iter().filter_map(text));
    names.extend(
        list("down_tunnels")
            .iter()
            .map(|port| format!("tunnel {port}")),
    );
    names.extend(
        list("schedules")
            .iter()
            .filter_map(|schedule| text(schedule.get("id")?)),
    );
    names.extend(
        payload
            .as_ref()
            .and_then(|payload| text(payload.get("site")?)),
    );
    if names.is_empty() {
        names.push(String::new());
    }
    names
        .into_iter()
        .map(|name| {
            let reason = payload
                .as_ref()
                .and_then(|payload| text(payload.get("reasons")?.get(&name)?));
            (name, reason)
        })
        .collect()
}

/// Identity of the reason an error with a code gives, without its changing parts. Two errors of
/// the same activity with different reasons are different troubles.
pub fn error_reason_key(code: &str, message: &str, scrubber: &Scrubber) -> Option<String> {
    let payload = parse_prefixed_alert_json_payload(message, Some(code), scrubber)?;
    let reason = ["detail", "error", "message", "reason"]
        .iter()
        .find_map(|key| payload.get(*key)?.as_str())?;
    let reason = without_long_numbers(&normalize_alert_message_for_hash(reason));
    (!reason.is_empty()).then(|| short_sha256(&reason))
}

/// Sizes, times and ids change every time. A short number like `HTTP 403` is part of the reason.
fn without_long_numbers(text: &str) -> String {
    let mut out = String::new();
    let mut digits = String::new();
    for c in text.chars().chain(std::iter::once('\0')) {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        out.push_str(if digits.len() > 3 { "#" } else { &digits });
        digits.clear();
        if c != '\0' {
            out.push(c);
        }
    }
    out
}

/// Parse an embedded JSON object payload following an uppercase alert marker prefix (for example
/// `FLEET_HEALTH_ALERT {"kind":"fleet_health",...}`) or a standalone JSON object when an alert
/// code was supplied via a structured field such as `openobserve.alert_name`.
///
/// The returned JSON object is always scrubbed through `scrubber`.
pub fn parse_prefixed_alert_json_payload(
    message: &str,
    alert_code: Option<&str>,
    scrubber: &Scrubber,
) -> Option<Map<String, Value>> {
    let candidate = if let Some(code) = alert_code {
        if let Some(pos) = message.find(code) {
            let after = message[pos + code.len()..].trim_start();
            after.strip_prefix(':').unwrap_or(after).trim_start()
        } else {
            message.trim_start()
        }
    } else {
        let code = extract_alert_code(message)?;
        let pos = message.find(&code)?;
        let after = message[pos + code.len()..].trim_start();
        after.strip_prefix(':').unwrap_or(after).trim_start()
    };

    if !candidate.starts_with('{') {
        return None;
    }

    let parsed = serde_json::Deserializer::from_str(candidate)
        .into_iter::<Value>()
        .next()?
        .ok()?;
    match scrubber.scrub_json(&parsed) {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Build a stable, deterministic Sentry fingerprint derived from:
/// normalized alert kind + host + structured JSON identifiers (via optional declarative
/// `fingerprint_rules` or generic priority key extraction) or sorted non-volatile target names
/// (or normalized non-volatile message hash when no explicit target list is present).
///
/// Guarantees that recurring OpenObserve/journald alerts always group into ONE Sentry issue
/// regardless of timestamps, Unix epochs, PIDs, port numbers, request IDs, changing counts, or
/// target/schedule ordering.
pub fn build_stable_alert_fingerprint(
    row: &Value,
    fallback_host: &str,
    scrubber: &Scrubber,
) -> Vec<String> {
    build_stable_alert_fingerprint_with_rules(row, fallback_host, scrubber, &[])
}

/// Build a stable, deterministic Sentry fingerprint using optional declarative
/// [`AlertBridgeFingerprintRule`] overrides before falling back to generic JSON key extraction.
pub fn build_stable_alert_fingerprint_with_rules(
    row: &Value,
    fallback_host: &str,
    scrubber: &Scrubber,
    rules: &[AlertBridgeFingerprintRule],
) -> Vec<String> {
    let event_name = row
        .get("event.name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("alert.event");
    let raw_host = row
        .get("host.name")
        .or_else(|| row.get("host_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_host);
    let host = scrubber.scrub_text(raw_host).trim().to_ascii_lowercase();
    let host = if host.is_empty() {
        "unknown".to_string()
    } else {
        host
    };

    let raw_message = row
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let scrubbed_message = scrubber.scrub_text(raw_message);
    let oo_alert_name = row
        .get("openobserve.alert_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let alert_code = oo_alert_name
        .and_then(extract_alert_code)
        .or_else(|| extract_alert_code(&scrubbed_message));

    let kind = if let Some(ref code) = alert_code {
        code.to_ascii_lowercase()
    } else if event_name == "openobserve.alert" {
        if let Some(name) = oo_alert_name {
            let norm_name =
                normalize_volatile_alert_text(&scrubber.scrub_text(name)).to_ascii_lowercase();
            format!("openobserve.alert:{norm_name}")
        } else {
            "openobserve.alert".to_string()
        }
    } else {
        scrubber.scrub_text(event_name).trim().to_ascii_lowercase()
    };

    let mut fp = vec!["prism-alert".to_string(), kind, host.clone()];

    if let Some(ref code) = alert_code
        && let Some(payload) = parse_prefixed_alert_json_payload(raw_message, Some(code), scrubber)
            .or_else(|| parse_prefixed_alert_json_payload(&scrubbed_message, Some(code), scrubber))
        && let Some(segments) =
            extract_structured_json_fingerprint_segments(code, &payload, scrubber, rules)
    {
        fp.extend(segments);
        return fp;
    }

    let targets = extract_sorted_alert_targets(row, &scrubbed_message, &host, scrubber);

    if !targets.is_empty() {
        fp.push(targets.join(","));
        // A line without an alert code can name the same target as a line about another fault.
        if alert_code.is_some() || event_name != "host.journald.error" {
            return fp;
        }
    }

    // For journald errors without an alert code, include the normalized unit and
    // a short hash of the volatile-stripped message so distinct failures on the same unit do
    // not collide while recurring identical failures always group into one issue.
    if event_name == "host.journald.error" {
        if let Some(unit) = row
            .get("systemd.unit")
            .and_then(Value::as_str)
            .and_then(|u| normalize_target_token(u, scrubber))
        {
            fp.push(unit);
        }
        let norm_msg = normalize_alert_message_for_hash(&scrubbed_message);
        if !norm_msg.is_empty() {
            fp.push(format!("msg:{}", short_sha256(&norm_msg)));
        }
        return fp;
    }

    // For OpenObserve alerts without explicit target lists, include stream_name if available
    // (or rely on alert_name + host already in `fp`).
    if event_name == "openobserve.alert" {
        if let Some(stream) = row
            .get("openobserve.stream_name")
            .and_then(Value::as_str)
            .and_then(|s| normalize_target_token(s, scrubber))
        {
            fp.push(stream);
        }
        return fp;
    }

    // Fallback for any other alert row with an alert code or free-form message.
    if alert_code.is_some() || !scrubbed_message.trim().is_empty() {
        let norm_msg = normalize_alert_message_for_hash(&scrubbed_message);
        if !norm_msg.is_empty() {
            fp.push(format!("msg:{}", short_sha256(&norm_msg)));
        }
    }

    fp
}

fn extract_payload_key_segment(
    payload: &Map<String, Value>,
    key: &str,
    scrubber: &Scrubber,
) -> Option<String> {
    match payload.get(key)? {
        Value::String(s) => normalize_target_token(s, scrubber),
        Value::Array(items) => {
            let mut sorted = BTreeSet::new();
            for item in items {
                if let Some(s) = item.as_str()
                    && let Some(norm) = normalize_target_token(s, scrubber)
                {
                    sorted.insert(norm);
                }
            }
            (!sorted.is_empty()).then(|| sorted.into_iter().collect::<Vec<_>>().join(","))
        }
        _ => None,
    }
}

fn extract_structured_json_fingerprint_segments(
    alert_code: &str,
    payload: &Map<String, Value>,
    scrubber: &Scrubber,
    rules: &[AlertBridgeFingerprintRule],
) -> Option<Vec<String>> {
    // 1. Declarative caller-configured rules take precedence in declared order.
    for rule in rules {
        let matched = rule.code.as_deref().is_some_and(|c| c == alert_code)
            || rule
                .code_prefix
                .as_deref()
                .is_some_and(|prefix| alert_code.starts_with(prefix));
        if !matched {
            continue;
        }
        let mut segments = Vec::new();
        for key in &rule.keys {
            if let Some(val) = extract_payload_key_segment(payload, key, scrubber)
                && !segments.contains(&val)
            {
                segments.push(val);
            }
        }
        if !segments.is_empty() {
            return Some(segments);
        }
        if let Some(fallback) = rule
            .fallback
            .as_deref()
            .and_then(|fb| normalize_target_token(fb, scrubber))
        {
            return Some(vec![fallback]);
        }
    }

    // 2. Generic structured JSON alert fingerprinting: extract stable keys in priority order
    // (`kind`, `site`, `event`, `activity_type`, then `org`, `base_url`, sorted `failures`).
    let mut segments = Vec::new();
    for key in ["kind", "site", "event", "activity_type"] {
        if let Some(val) = extract_payload_key_segment(payload, key, scrubber)
            && !segments.contains(&val)
        {
            segments.push(val);
        }
    }
    if segments.is_empty() {
        for fallback_key in ["org", "base_url", "failures"] {
            if let Some(val) = extract_payload_key_segment(payload, fallback_key, scrubber) {
                segments.push(val);
                break;
            }
        }
    }
    (!segments.is_empty()).then_some(segments)
}

pub fn normalize_alert_message_for_hash(scrubbed_message: &str) -> String {
    let volatile_stripped = normalize_volatile_alert_text(scrubbed_message);
    Scrubber::normalize_fingerprint(&volatile_stripped)
}

fn extract_sorted_alert_targets(
    row: &Value,
    scrubbed_message: &str,
    host: &str,
    scrubber: &Scrubber,
) -> Vec<String> {
    static KV_TARGETS_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut targets = BTreeSet::new();

    // 1. Structured fields on the row or inside `tags`.
    const STRUCTURED_TARGET_KEYS: &[&str] = &[
        "targets",
        "target",
        "probe_id",
        "source",
        "mount",
        "sink",
        "units",
        "failed_units",
        "services",
        "sites",
        "hosts",
        "degraded_hosts",
        "failed_probes",
        "jobs",
        "schedules",
    ];
    if let Some(obj) = row.as_object() {
        for key in STRUCTURED_TARGET_KEYS {
            if let Some(val) = obj.get(*key) {
                collect_target_value(val, host, scrubber, &mut targets);
            }
        }
        if let Some(tags) = obj.get("tags").and_then(Value::as_object) {
            for key in STRUCTURED_TARGET_KEYS {
                if let Some(val) = tags.get(*key) {
                    collect_target_value(val, host, scrubber, &mut targets);
                }
            }
        }
    }

    // 2. Explicit `key=value` target lists in the message text.
    if let Some(re) = KV_TARGETS_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(targets?|failed_units|units?|services?|hosts|sites?|probes?|jobs?|schedules?|mounts?|checks?|containers?|nodes?|endpoints?|urls?|degraded|failed)\s*=\s*([^\s;]+)"#,
        )
        .ok()
    }) {
        for caps in re.captures_iter(scrubbed_message) {
            let Some(raw_val) = caps.get(2).map(|m| m.as_str()) else {
                continue;
            };
            let cleaned_val = raw_val.trim_matches(|c| matches!(c, '[' | ']' | '(' | ')' | '"' | '\'' | ',' | ';'));
            for item in cleaned_val.split(',') {
                if let Some(norm) = normalize_target_token(item, scrubber)
                    && norm != host
                {
                    targets.insert(norm);
                }
            }
        }
    }

    targets.into_iter().collect()
}

fn collect_target_value(val: &Value, host: &str, scrubber: &Scrubber, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            for item in s.split(',') {
                if let Some(norm) = normalize_target_token(item, scrubber)
                    && norm != host
                {
                    out.insert(norm);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str()
                    && let Some(norm) = normalize_target_token(s, scrubber)
                    && norm != host
                {
                    out.insert(norm);
                }
            }
        }
        _ => {}
    }
}

fn normalize_target_token(raw: &str, scrubber: &Scrubber) -> Option<String> {
    static TRAILING_PORT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static SYSTEMD_INSTANCE_DIGITS_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let scrubbed = scrubber.scrub_text(raw.trim());
    let mut token = scrubbed
        .trim_matches(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '[' | ']' | '(' | ')' | ',' | ';')
        })
        .to_string();
    if token.is_empty() {
        return None;
    }

    // Strip URL query string and fragment.
    if let Some((before_q, _)) = token.split_once('?') {
        token = before_q.to_string();
    }
    if let Some((before_f, _)) = token.split_once('#') {
        token = before_f.to_string();
    }

    // Strip `:port` suffixes (e.g. `api.example.org:443` -> `api.example.org`,
    // `https://api.example.org:8443/health` -> `https://api.example.org/health`).
    if let Some(re) =
        TRAILING_PORT_RE.get_or_init(|| Regex::new(r"([A-Za-z0-9._\-\]]):\d{1,5}(/|$)").ok())
    {
        token = re.replace_all(&token, "${1}${2}").into_owned();
    }

    // Normalize numeric systemd template instances like `worker@12345.service` -> `worker@<n>.service`.
    if let Some(re) =
        SYSTEMD_INSTANCE_DIGITS_RE.get_or_init(|| Regex::new(r"@\d+(\.[a-z]+)?$").ok())
    {
        token = re.replace(&token, "@<n>${1}").into_owned();
    }

    let normalized = normalize_volatile_alert_text(&token)
        .trim_end_matches(['.', ',', ';', ')', ']'])
        .to_ascii_lowercase();

    if normalized.is_empty()
        || normalized.bytes().all(|b| b.is_ascii_digit())
        || matches!(
            normalized.as_str(),
            "<ts>"
                | "<pid>"
                | "<epoch>"
                | "<uuid>"
                | "<hex>"
                | "<id>"
                | "<port>"
                | "true"
                | "false"
                | "none"
                | "null"
        )
    {
        return None;
    }

    Some(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scrub::ScrubProfile;
    use serde_json::json;

    #[test]
    fn normalize_volatile_alert_text_strips_timestamps_epochs_pids_ports_and_request_ids() {
        let a = normalize_volatile_alert_text(
            "FLEET_HEALTH_ALERT host=node-01 pid=12345 port=8080 ts=1797490000 2026-12-20T04:00:01Z request_id=req-abc12345 uuid=550e8400-e29b-41d4-a716-446655440000 svc.local:5432/db daemon[9876]",
        );
        let b = normalize_volatile_alert_text(
            "FLEET_HEALTH_ALERT host=node-01 pid=99999 port=9090 ts=1797490060 2026-12-20T04:01:01Z request_id=req-zzz99999 uuid=11111111-2222-3333-4444-555555555555 svc.local:5433/db daemon[1111]",
        );
        assert_eq!(a, b);
    }

    #[test]
    fn two_faults_that_name_the_same_service_are_two_alerts() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let fingerprint = |unit: &str, message: &str| {
            let row = json!({"event.name": "host.journald.error", "host.name": "node-01",
                             "systemd.unit": unit, "message": message});
            build_stable_alert_fingerprint(&row, "node-01", &scrubber)
        };
        let first = fingerprint("a.service", "connection refused service=db pid=12");
        assert_eq!(
            first,
            fingerprint("a.service", "connection refused service=db pid=99")
        );
        assert_ne!(
            first,
            fingerprint("a.service", "disk is full service=db pid=12")
        );
        assert_ne!(
            first,
            fingerprint("b.service", "connection refused service=db pid=12")
        );
    }

    #[test]
    fn stable_alert_fingerprint_groups_recurring_structured_alerts_into_one_sentry_issue() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

        let row1 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "fleet-watch.service",
            "message": "FLEET_HEALTH_ALERT failed_units=worker-b.service,worker-a.service pid=1012 port=8080 ts=1797490000 request_id=req-111 at 2026-12-20T04:00:00Z"
        });
        let row2 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "fleet-watch.service",
            "message": "FLEET_HEALTH_ALERT failed_units=worker-a.service,worker-b.service pid=4099 port=8097 ts=1797490060 request_id=req-222 at 2026-12-20T04:01:00Z"
        });
        let fp1 = build_stable_alert_fingerprint(&row1, "node-01", &scrubber);
        let fp2 = build_stable_alert_fingerprint(&row2, "node-01", &scrubber);
        assert_eq!(fp1, fp2);
        assert_eq!(
            fp1,
            vec![
                "prism-alert",
                "fleet_health_alert",
                "node-01",
                "worker-a.service,worker-b.service"
            ]
        );

        let auto1 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": "AUTOMATION_HEALTH_ALERT schedule=daily-digest run_id=550e8400-e29b-41d4-a716-446655440000 epoch=1797490000"
        });
        let auto2 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": "AUTOMATION_HEALTH_ALERT schedule=daily-digest run_id=99999999-aaaa-bbbb-cccc-dddddddddddd epoch=1797490060"
        });
        assert_eq!(
            build_stable_alert_fingerprint(&auto1, "node-01", &scrubber),
            build_stable_alert_fingerprint(&auto2, "node-01", &scrubber)
        );

        let site1 = json!({
            "event.name": "openobserve.alert",
            "host.name": "node-01",
            "openobserve.alert_name": "SITE_HEALTH_ALERT",
            "message": "sites=https://b.example.invalid:443/health?t=1,https://a.example.invalid:8443/health?t=2 pid=55"
        });
        let site2 = json!({
            "event.name": "openobserve.alert",
            "host.name": "node-01",
            "openobserve.alert_name": "SITE_HEALTH_ALERT",
            "message": "sites=https://a.example.invalid:443/health?t=99,https://b.example.invalid:8443/health?t=88 pid=77"
        });
        let site_fp1 = build_stable_alert_fingerprint(&site1, "node-01", &scrubber);
        let site_fp2 = build_stable_alert_fingerprint(&site2, "node-01", &scrubber);
        assert_eq!(site_fp1, site_fp2);
        assert_eq!(
            site_fp1,
            vec![
                "prism-alert",
                "site_health_alert",
                "node-01",
                "https://a.example.invalid/health,https://b.example.invalid/health"
            ]
        );

        let other_host = json!({
            "event.name": "host.journald.error",
            "host.name": "edge-02",
            "message": "FLEET_HEALTH_ALERT failed_units=worker-a.service,worker-b.service"
        });
        assert_ne!(
            fp1,
            build_stable_alert_fingerprint(&other_host, "edge-02", &scrubber)
        );
    }

    #[test]
    fn structured_json_payloads_collapse_generically_and_honor_declarative_rules() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

        // 1. Generic FLEET_HEALTH_ALERT JSON collapses by `kind` across volatile changes.
        let fleet_1 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "delivery-worker.service",
            "message": r#"FLEET_HEALTH_ALERT {"checked_at_unix":1797490000,"down_tunnels":[20001],"healthy_count":8,"kind":"fleet_health","total_count":10,"unhealthy_endpoints":["http://127.0.0.1:5080/healthz"]}"#
        });
        let fleet_2 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "delivery-worker.service",
            "message": r#"FLEET_HEALTH_ALERT {"checked_at_unix":1797490060,"down_tunnels":[20001,20003],"healthy_count":5,"kind":"fleet_health","total_count":12,"unhealthy_endpoints":["http://127.0.0.1:8080/healthz"]}"#
        });
        let fleet_fp_1 = build_stable_alert_fingerprint(&fleet_1, "node-01", &scrubber);
        let fleet_fp_2 = build_stable_alert_fingerprint(&fleet_2, "node-01", &scrubber);
        assert_eq!(
            fleet_fp_1,
            vec![
                "prism-alert",
                "fleet_health_alert",
                "node-01",
                "fleet_health"
            ]
        );
        assert_eq!(fleet_fp_1, fleet_fp_2);

        // 2. Generic SITE_HEALTH_ALERT JSON groups per `site`, falling back to `base_url` or sorted `failures`.
        let site_a_1 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"SITE_HEALTH_ALERT {"base_url":"https://site-a.example.invalid","failures":["/:http_status"],"ok":false,"site":"site-a"}"#
        });
        let site_a_2 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"SITE_HEALTH_ALERT {"base_url":"https://site-a.example.invalid","failures":["/:truncated_body"],"ok":false,"site":"site-a"}"#
        });
        let site_b = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"SITE_HEALTH_ALERT {"base_url":"https://site-b.example.invalid","failures":["/:http_status"],"ok":false,"site":"site-b"}"#
        });
        let site_failures_only = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"SITE_OUTAGE {"failures":["/z:timeout","/a:http_status"]}"#
        });
        assert_eq!(
            build_stable_alert_fingerprint(&site_a_1, "node-01", &scrubber),
            vec!["prism-alert", "site_health_alert", "node-01", "site-a"]
        );
        assert_eq!(
            build_stable_alert_fingerprint(&site_a_1, "node-01", &scrubber),
            build_stable_alert_fingerprint(&site_a_2, "node-01", &scrubber)
        );
        assert_ne!(
            build_stable_alert_fingerprint(&site_a_1, "node-01", &scrubber),
            build_stable_alert_fingerprint(&site_b, "node-01", &scrubber)
        );
        assert_eq!(
            build_stable_alert_fingerprint(&site_failures_only, "node-01", &scrubber),
            vec![
                "prism-alert",
                "site_outage",
                "node-01",
                "/a:http_status,/z:timeout"
            ]
        );

        // 3. Generic WORKER_DELIVERY_ERROR extracts event + activity_type.
        let worker_1 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "delivery-worker.service",
            "message": r#"WORKER_DELIVERY_ERROR {"event":"activity_failed","activity_type":"fleet_probe","run_id":"550e8400-e29b-41d4-a716-446655440000","error":"timeout after 30012ms"}"#
        });
        let worker_2 = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "delivery-worker.service",
            "message": r#"WORKER_DELIVERY_ERROR {"event":"activity_failed","activity_type":"fleet_probe","run_id":"11111111-2222-3333-4444-555555555555","error":"timeout after 30455ms"}"#
        });
        let worker_other = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "systemd.unit": "delivery-worker.service",
            "message": r#"WORKER_DELIVERY_ERROR {"event":"activity_failed","activity_type":"deploy_execute","run_id":"22222222-3333-4444-5555-666666666666","error":"ssh exit 255"}"#
        });
        let w_fp_1 = build_stable_alert_fingerprint(&worker_1, "node-01", &scrubber);
        assert_eq!(
            w_fp_1,
            vec![
                "prism-alert",
                "worker_delivery_error",
                "node-01",
                "activity_failed",
                "fleet_probe"
            ]
        );
        assert_eq!(
            w_fp_1,
            build_stable_alert_fingerprint(&worker_2, "node-01", &scrubber)
        );
        assert_ne!(
            w_fp_1,
            build_stable_alert_fingerprint(&worker_other, "node-01", &scrubber)
        );

        // 4. Declarative fingerprint_rules override default extraction cleanly.
        let rules = vec![
            AlertBridgeFingerprintRule {
                code: Some("POLICY_DRIFT_ALERT".to_string()),
                code_prefix: None,
                keys: vec!["kind".to_string(), "org".to_string()],
                fallback: Some("policy_drift".to_string()),
            },
            AlertBridgeFingerprintRule {
                code: None,
                code_prefix: Some("CUSTOM_".to_string()),
                keys: vec!["component".to_string()],
                fallback: Some("custom_fallback".to_string()),
            },
        ];
        let drift = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"POLICY_DRIFT_ALERT {"kind":"policy_drift","org":"demo-org","count":3}"#
        });
        assert_eq!(
            build_stable_alert_fingerprint_with_rules(&drift, "node-01", &scrubber, &rules),
            vec![
                "prism-alert",
                "policy_drift_alert",
                "node-01",
                "policy_drift",
                "demo-org"
            ]
        );
        let custom_empty = json!({
            "event.name": "host.journald.error",
            "host.name": "node-01",
            "message": r#"CUSTOM_QUEUE_FAILURE {"count":9}"#
        });
        assert_eq!(
            build_stable_alert_fingerprint_with_rules(&custom_empty, "node-01", &scrubber, &rules),
            vec![
                "prism-alert",
                "custom_queue_failure",
                "node-01",
                "custom_fallback"
            ]
        );
    }

    #[test]
    fn alert_bridge_state_defaults_missing_last_journal_poll_and_roundtrips() {
        let legacy_json = json!({
            "schema": ALERT_BRIDGE_STATE_SCHEMA,
            "journal_cursor": "s=abc;t=66323c6c1e200",
            "recent_signatures": {},
            "hourly_error_timestamps": [],
            "synced_issues": {},
            "open_issue_ids": [],
            "pending_issue_ids": [],
            "last_success_unix_secs": 1_797_823_000u64
        });
        let legacy: AlertBridgeState =
            serde_json::from_value(legacy_json).expect("deserialize legacy state");
        assert_eq!(legacy.last_journal_poll_unix_secs, None);
        assert_eq!(legacy.last_success_unix_secs, Some(1_797_823_000));

        let serialized_none = serde_json::to_value(&legacy).expect("serialize legacy state");
        assert!(
            serialized_none.get("last_journal_poll_unix_secs").is_none(),
            "None last_journal_poll_unix_secs should be omitted when serializing"
        );

        let mut updated = legacy;
        updated.last_journal_poll_unix_secs = Some(1_797_822_900);
        let serialized_some = serde_json::to_value(&updated).expect("serialize updated state");
        assert_eq!(
            serialized_some
                .get("last_journal_poll_unix_secs")
                .and_then(Value::as_u64),
            Some(1_797_822_900)
        );
        let roundtripped: AlertBridgeState =
            serde_json::from_value(serialized_some).expect("roundtrip updated state");
        assert_eq!(roundtripped, updated);
    }
}
