//! Single-source secret and PII scrubbing backed by Layer-0 `oxi-telemetry`
//! (`default-features = false`, zero I/O), plus Prism's `prism.toml` perimeter
//! and technical field allowlist projection types.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use oxi_telemetry::error::ScrubError;
pub use oxi_telemetry::scrub::{ScrubProfile, normalize_for_strict_scrub};

/// Returns `true` when `profile` mandates strict PII scrubbing and allowlist projection.
#[must_use]
pub const fn is_strict_profile(profile: ScrubProfile) -> bool {
    matches!(profile, ScrubProfile::Strict)
}

const TELEGRAM_BOT_URL_EXTRA_PATTERN: &str = r"(?i)/bot\d{6,12}:[A-Za-z0-9_-]{12,}";

fn telegram_bot_url_regex() -> Result<&'static Regex, &'static str> {
    static RE: OnceLock<Result<Regex, &'static str>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(/bot)\d{6,12}:[A-Za-z0-9_-]{12,}(/|\b)")
            .map_err(|_| "invalid Telegram bot URL regex")
    })
    .as_ref()
    .map_err(|e| *e)
}

fn scrub_telegram_bot_url(text: &str) -> String {
    match telegram_bot_url_regex() {
        Ok(re) => re
            .replace_all(text, "${1}[REDACTED_TOKEN]${2}")
            .into_owned(),
        Err(_) => "[REDACTED_TOKEN]".to_string(),
    }
}

/// Prism scrubber backed by Layer-0 [`oxi_telemetry::Scrubber`] plus Telegram Bot API
/// URL token redaction (`/bot<id>:<token>`).
#[derive(Debug, Clone)]
pub struct Scrubber {
    profile: ScrubProfile,
    inner: Option<oxi_telemetry::Scrubber>,
}

impl Scrubber {
    #[must_use]
    pub fn new(profile: ScrubProfile) -> Self {
        Self {
            profile,
            inner: oxi_telemetry::Scrubber::with_extensions(
                profile,
                Vec::new(),
                vec![TELEGRAM_BOT_URL_EXTRA_PATTERN.to_string()],
            )
            .ok(),
        }
    }

    pub fn try_new(profile: ScrubProfile) -> Result<Self, ScrubError> {
        let inner = oxi_telemetry::Scrubber::with_extensions(
            profile,
            Vec::new(),
            vec![TELEGRAM_BOT_URL_EXTRA_PATTERN.to_string()],
        )?;
        Ok(Self {
            profile,
            inner: Some(inner),
        })
    }

    pub fn with_extensions(
        profile: ScrubProfile,
        extra_keys: Vec<String>,
        mut extra_patterns: Vec<String>,
    ) -> Result<Self, ScrubError> {
        extra_patterns.push(TELEGRAM_BOT_URL_EXTRA_PATTERN.to_string());
        let inner = oxi_telemetry::Scrubber::with_extensions(profile, extra_keys, extra_patterns)?;
        Ok(Self {
            profile,
            inner: Some(inner),
        })
    }

    #[must_use]
    pub const fn profile(&self) -> ScrubProfile {
        self.profile
    }

    #[must_use]
    pub fn inner(&self) -> Option<&oxi_telemetry::Scrubber> {
        self.inner.as_ref()
    }

    #[must_use]
    pub fn is_sensitive_key(&self, key: &str) -> bool {
        self.inner
            .as_ref()
            .is_none_or(|inner| inner.is_sensitive_key(key))
    }

    #[must_use]
    pub fn scrub_text(&self, text: &str) -> String {
        let Some(inner) = &self.inner else {
            return "[REDACTED]".to_string();
        };
        let stage1 = scrub_telegram_bot_url(text);
        inner.scrub_text(&stage1)
    }

    #[must_use]
    pub fn scrub_free_text(&self, text: &str) -> String {
        match self.profile {
            ScrubProfile::SecretsDefault => self.scrub_text(text),
            ScrubProfile::Strict => self.inner.as_ref().map_or_else(
                || "[REDACTED_FREE_TEXT]".to_string(),
                |i| i.scrub_free_text(text),
            ),
        }
    }

    #[must_use]
    pub fn scrub_kv(&self, key: &str, value: &str) -> String {
        if self.is_sensitive_key(key) {
            "[REDACTED]".to_string()
        } else {
            self.scrub_text(value)
        }
    }

    #[must_use]
    pub fn scrub_query_string(&self, query: &str) -> String {
        query
            .split('&')
            .map(|part| match part.split_once('=') {
                Some((k, v)) => format!("{k}={}", self.scrub_kv(k, v)),
                None => self.scrub_text(part),
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    #[must_use]
    pub fn scrub_json(&self, val: &Value) -> Value {
        match val {
            Value::String(s) => Value::String(self.scrub_text(s)),
            Value::Array(items) => Value::Array(items.iter().map(|v| self.scrub_json(v)).collect()),
            Value::Object(map) => {
                let mut cleaned = Map::with_capacity(map.len());
                for (k, v) in map {
                    if self.is_sensitive_key(k) {
                        cleaned.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                    } else {
                        cleaned.insert(k.clone(), self.scrub_json(v));
                    }
                }
                Value::Object(cleaned)
            }
            other => other.clone(),
        }
    }

    #[must_use]
    pub fn contains_secret_literal(text: &str) -> Option<&'static str> {
        if telegram_bot_url_regex().is_ok_and(|re| re.is_match(text)) {
            return Some("telegram_bot_token");
        }
        oxi_telemetry::Scrubber::contains_secret_literal(text)
    }

    #[must_use]
    pub fn normalize_fingerprint(text: &str) -> String {
        oxi_telemetry::Scrubber::normalize_fingerprint(text)
    }
}

/// Independent destination perimeter separate from the scrub profile (`prism.toml` schema v1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TelemetryPerimeter {
    /// Shared infrastructure perimeter for technical signals.
    /// Rejects non-loopback destinations when [`ScrubProfile::Strict`] is active.
    #[default]
    SharedInfra,
    /// Project-isolated perimeter requiring explicit project/region mapping,
    /// positive destination allowlisting, and optional explicit host denylisting.
    ProjectIsolated {
        project_id: String,
        region: String,
        #[serde(default)]
        allowed_hosts: Vec<String>,
        #[serde(default)]
        denied_hosts: Vec<String>,
    },
}

fn normalize_hostname(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_loopback_hostname(host: &str) -> bool {
    let h = normalize_hostname(host);
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_denied_host(host: &str, denied_hosts: &[String]) -> bool {
    let normalized = normalize_hostname(host);
    if normalized.is_empty() {
        return false;
    }
    denied_hosts.iter().any(|entry| {
        let denied = normalize_hostname(entry);
        !denied.is_empty() && (normalized == denied || normalized.ends_with(&format!(".{denied}")))
    })
}

impl TelemetryPerimeter {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::SharedInfra => "shared_infra".to_string(),
            Self::ProjectIsolated {
                project_id, region, ..
            } => format!("project_isolated:{project_id}:{region}"),
        }
    }

    /// Enforce destination host policy for a resolved endpoint host.
    pub fn verify_destination_host(&self, host: &str) -> Result<(), String> {
        self.verify_destination_for_profile(host, ScrubProfile::SecretsDefault)
    }

    /// Enforce destination host and strict-profile isolation policy.
    pub fn verify_destination_for_profile(
        &self,
        host: &str,
        profile: ScrubProfile,
    ) -> Result<(), String> {
        let normalized = normalize_hostname(host);
        if normalized.is_empty() {
            return Err("destination host must not be empty".to_string());
        }
        match self {
            Self::SharedInfra => {
                if is_strict_profile(profile) && !is_loopback_hostname(&normalized) {
                    return Err(format!(
                        "strict scrub profile '{}' forbids non-loopback destination '{}' on shared_infra perimeter; configure project_isolated with explicit allowed_hosts",
                        profile.as_str(),
                        normalized
                    ));
                }
                Ok(())
            }
            Self::ProjectIsolated {
                project_id,
                region,
                allowed_hosts,
                denied_hosts,
            } => {
                if project_id.trim().is_empty() || region.trim().is_empty() {
                    return Err(
                        "project_isolated perimeter requires non-empty project_id and region"
                            .to_string(),
                    );
                }
                if is_denied_host(&normalized, denied_hosts) {
                    return Err(format!(
                        "project_isolated perimeter ({project_id}/{region}) forbids routing to denied host '{normalized}'"
                    ));
                }
                if allowed_hosts.is_empty() {
                    return Err(format!(
                        "project_isolated perimeter ({project_id}/{region}) requires explicit allowed_hosts mapping"
                    ));
                }
                let matched = allowed_hosts
                    .iter()
                    .any(|allowed| normalize_hostname(allowed) == normalized);
                if !matched {
                    return Err(format!(
                        "destination host '{normalized}' is not in project_isolated allowed_hosts for {project_id}/{region}"
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Approved technical field projection applied BEFORE formatting, queuing, or exporting.
#[derive(Debug, Clone)]
pub struct AllowlistProjection {
    allowed_fields: BTreeSet<String>,
    max_value_chars: usize,
}

impl Default for AllowlistProjection {
    fn default() -> Self {
        Self::technical_default()
    }
}

impl AllowlistProjection {
    pub const DEFAULT_MAX_VALUE_CHARS: usize = 160;

    pub const TECHNICAL_FIELDS: &'static [&'static str] = &[
        "service",
        "service_name",
        "service_alias",
        "build",
        "release",
        "release_digest",
        "environment",
        "region",
        "perimeter",
        "slot",
        "deployment_id",
        "route_template",
        "route_id",
        "method",
        "status_class",
        "http_status",
        "latency_bucket",
        "error_category",
        "severity",
        "host_id",
        "probe_id",
        "probe_kind",
        "availability",
        "verdict",
        "status",
        "project_id",
        "synthetic",
        "count",
    ];

    #[must_use]
    pub fn technical_default() -> Self {
        Self {
            allowed_fields: Self::TECHNICAL_FIELDS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            max_value_chars: Self::DEFAULT_MAX_VALUE_CHARS,
        }
    }

    #[must_use]
    pub fn with_extra_fields(mut self, extra_fields: impl IntoIterator<Item = String>) -> Self {
        for field in extra_fields {
            let norm = field.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                self.allowed_fields.insert(norm);
            }
        }
        self
    }

    #[must_use]
    pub fn with_max_value_chars(mut self, max_value_chars: usize) -> Self {
        self.max_value_chars = max_value_chars.max(16);
        self
    }

    #[must_use]
    pub fn is_allowed_field(&self, key: &str) -> bool {
        self.allowed_fields
            .contains(&key.trim().to_ascii_lowercase())
    }

    #[must_use]
    pub fn validate_field(
        &self,
        key: &str,
        raw_value: &str,
        scrubber: &Scrubber,
    ) -> Option<String> {
        let lower = key.trim().to_ascii_lowercase();
        if !self.allowed_fields.contains(&lower) || scrubber.is_sensitive_key(&lower) {
            return None;
        }
        self.project_value(&lower, raw_value, scrubber)
    }

    #[must_use]
    pub fn project_kv(
        &self,
        raw_fields: &BTreeMap<String, String>,
        scrubber: &Scrubber,
    ) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (raw_k, raw_v) in raw_fields {
            let key = raw_k.trim().to_ascii_lowercase();
            if !self.allowed_fields.contains(&key) || scrubber.is_sensitive_key(&key) {
                continue;
            }
            if let Some(projected) = self.project_value(&key, raw_v, scrubber) {
                out.insert(key, projected);
            }
        }
        out
    }

    /// Project a flat or nested JSON object strictly into allowlisted scalar technical fields.
    #[must_use]
    pub fn project_json_object(
        &self,
        raw: &Map<String, Value>,
        scrubber: &Scrubber,
    ) -> Map<String, Value> {
        let mut out = Map::new();
        for (raw_k, raw_v) in raw {
            let key = raw_k.trim().to_ascii_lowercase();
            if !self.allowed_fields.contains(&key) || scrubber.is_sensitive_key(&key) {
                continue;
            }
            match raw_v {
                Value::String(s) => {
                    if let Some(clean) = self.project_value(&key, s, scrubber) {
                        out.insert(key, Value::String(clean));
                    }
                }
                Value::Number(n) => {
                    out.insert(key, Value::Number(n.clone()));
                }
                Value::Bool(b) => {
                    out.insert(key, Value::Bool(*b));
                }
                Value::Null | Value::Array(_) | Value::Object(_) => {}
            }
        }
        out
    }

    fn project_value(&self, key: &str, raw_value: &str, scrubber: &Scrubber) -> Option<String> {
        let cleaned = scrubber.scrub_text(raw_value.trim());
        if cleaned.is_empty() {
            return None;
        }
        let single_line: String = cleaned
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(self.max_value_chars)
            .collect();
        let trimmed = single_line.trim();
        if trimmed.is_empty() {
            return None;
        }
        match key {
            "method" => {
                let upper = trimmed.to_ascii_uppercase();
                if matches!(
                    upper.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                ) {
                    Some(upper)
                } else {
                    Some("OTHER".to_string())
                }
            }
            "status_class" => {
                if matches!(trimmed, "1xx" | "2xx" | "3xx" | "4xx" | "5xx") {
                    Some(trimmed.to_string())
                } else {
                    None
                }
            }
            "route_template" | "route_id" => {
                if trimmed.contains('?') || trimmed.contains("://") || trimmed.contains('#') {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            _ => Some(trimmed.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_secrets_default_profile() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let age = concat!("AGE-SECRET-", "KEY-1TESTEXAMPLEVALUE0000000000000000");
        let dsn = concat!(
            "https://",
            "0123456789abcdef0123456789abcdef",
            "@o12345.ingest.us.sentry.io/67890"
        );
        let cred_url = concat!(
            "https://",
            "admin:sup3rS3cret",
            "@db.example.invalid:5432/app"
        );
        let pem = concat!(
            "-----BEGIN PRIVATE ",
            "KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE ",
            "KEY-----"
        );
        let input = format!(
            "user=ops@example.invalid ip=10.42.8.9 auth=Bearer abcdef1234567890 \
             json={{\"password\":\"top-secret\"}} tok={tok} age={age} dsn={dsn} url={cred_url} key={pem}"
        );

        let actual = scrubber.scrub_text(&input);
        let expected = "user=[REDACTED_EMAIL] ip=[REDACTED_IP] auth=Bearer [REDACTED] \
             json={\"password\":\"[REDACTED]\"} tok=[REDACTED_TOKEN] age=[REDACTED_TOKEN] \
             dsn=[REDACTED_DSN] url=https://[REDACTED_CREDENTIALS]@db.example.invalid:5432/app \
             key=[REDACTED_PRIVATE_KEY]";

        assert_eq!(actual, expected);
    }

    #[test]
    fn golden_strict_profile_scrubs_contact_payment_network_and_free_text() {
        let scrubber = Scrubber::new(ScrubProfile::Strict);
        let input = "user=alice@example.invalid phone=+1 (555) 010-9988 \
             card=4000-0000-0000-0002 ipv6=2001:db8:85a3::8a2e:370:7334 status=ok";

        let actual = scrubber.scrub_text(input);
        for leaked in [
            "alice@example.invalid",
            "010-9988",
            "4000-0000-0000-0002",
            "2001:db8:85a3::8a2e:370:7334",
        ] {
            assert!(
                !actual.contains(leaked),
                "strict profile leaked '{leaked}' in: {actual}"
            );
        }
        assert!(actual.contains("[REDACTED_EMAIL]"), "actual={actual}");
        assert!(actual.contains("[REDACTED_CARD]"), "actual={actual}");
        assert!(actual.contains("[REDACTED_IP]"), "actual={actual}");
        assert!(actual.contains("status=ok"), "actual={actual}");
        assert_eq!(scrubber.scrub_text(&actual), actual);
        assert_ne!(
            scrubber.scrub_free_text("sensitive free text"),
            "sensitive free text"
        );
    }

    #[test]
    fn allowlist_projection_keeps_only_approved_technical_fields_and_drops_pii_and_nested_data() {
        let scrubber = Scrubber::new(ScrubProfile::Strict);
        let projection = AllowlistProjection::technical_default();
        let raw = serde_json::json!({
            "service_name": "billing-api",
            "method": "post",
            "status_class": "5xx",
            "route_template": "/v1/orders/:id",
            "http_status": 502,
            "user_id": "12345",
            "query_string": "token=secret&card=4000-0000-0000-0002",
            "raw_uri": "/v1/users/user@example.invalid?x=1",
            "nested": {"secret": "hidden"},
            "free_text": "Jane Doe"
        });
        let projected = projection.project_json_object(raw.as_object().unwrap(), &scrubber);
        assert_eq!(projected.get("service_name").unwrap(), "billing-api");
        assert_eq!(projected.get("method").unwrap(), "POST");
        assert_eq!(projected.get("status_class").unwrap(), "5xx");
        assert_eq!(projected.get("route_template").unwrap(), "/v1/orders/:id");
        assert_eq!(projected.get("http_status").unwrap(), 502);
        assert!(!projected.contains_key("user_id"));
        assert!(!projected.contains_key("query_string"));
        assert!(!projected.contains_key("raw_uri"));
        assert!(!projected.contains_key("nested"));
        assert!(!projected.contains_key("free_text"));
    }

    #[test]
    fn telegram_bot_url_tokens_are_scrubbed_and_detected_as_secret_literals() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let url = concat!(
            "https://api.telegram.org/bot",
            "123456789:AAFakeTelegramBotTokenValue0123456789",
            "/sendMessage"
        );
        assert_eq!(
            Scrubber::contains_secret_literal(url),
            Some("telegram_bot_token")
        );
        let clean = scrubber.scrub_text(url);
        assert_eq!(
            clean,
            "https://api.telegram.org/bot[REDACTED_TOKEN]/sendMessage"
        );
    }

    #[test]
    fn perimeter_enforces_positive_allowlist_and_explicit_denied_hosts() {
        let isolated = TelemetryPerimeter::ProjectIsolated {
            project_id: "demo-app".to_string(),
            region: "eu-central".to_string(),
            allowed_hosts: vec![
                "o2.demo.example.invalid".to_string(),
                "sub.blocked.example.invalid".to_string(),
            ],
            denied_hosts: vec!["blocked.example.invalid".to_string()],
        };
        assert!(
            isolated
                .verify_destination_host("o2.demo.example.invalid")
                .is_ok()
        );
        assert!(isolated.verify_destination_host("127.0.0.1").is_err());
        assert!(
            isolated
                .verify_destination_host("other.example.invalid")
                .is_err()
        );
        // Explicit denied_hosts matches exact host and subdomains even if listed in allowed_hosts.
        assert!(
            isolated
                .verify_destination_host("blocked.example.invalid")
                .is_err()
        );
        assert!(
            isolated
                .verify_destination_host("sub.blocked.example.invalid")
                .is_err()
        );

        let empty_allowlist = TelemetryPerimeter::ProjectIsolated {
            project_id: "demo-app".to_string(),
            region: "eu-central".to_string(),
            allowed_hosts: Vec::new(),
            denied_hosts: Vec::new(),
        };
        assert!(
            empty_allowlist
                .verify_destination_host("o2.demo.example.invalid")
                .is_err()
        );

        assert!(
            TelemetryPerimeter::SharedInfra
                .verify_destination_for_profile("127.0.0.1", ScrubProfile::Strict)
                .is_ok()
        );
        assert!(
            TelemetryPerimeter::SharedInfra
                .verify_destination_for_profile("collector.example.invalid", ScrubProfile::Strict)
                .is_err()
        );
    }
}
