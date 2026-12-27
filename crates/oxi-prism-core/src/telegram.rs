//! Pure `[modules.telegram]` domain logic:
//! - Localized daily morning digest (`digest_only` at 04:00 UTC) & opt-in project bots (`alerts_and_digest`).
//! - Mandatory `AllowlistProjection` + `Scrubber`, HTML escaping, and hard `<= 4096` character limit.
//! - Atomic UTC-day claim/outcome ledger state machine (`Pending -> Sent | Uncertain`) preventing
//!   duplicate sends on crash/timeout after remote submission.
//! - Retry policy for definitive failures only (including HTTP 429 `retry_after` bounded backoff).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::hash::sha256_hex;
use crate::inventory::HostAvailability;
use crate::probe::ProbeKind;
use crate::report::{
    HostHealthState, OpenObserveHealthState, PrismReport, ProbeFreshnessState, ReportStatus,
};
use crate::scrub::{AllowlistProjection, Scrubber};

pub const TELEGRAM_LEDGER_SCHEMA_VERSION: u32 = 1;
pub const TELEGRAM_MAX_MESSAGE_CHARS: usize = 4096;
pub const DEFAULT_DIGEST_SCHEDULE_UTC_HHMM: &str = "04:00";
pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";
pub const DEFAULT_TELEGRAM_LEDGER_PATH: &str = "/var/lib/oxi-prism/telegram-ledger.json";
/// One line a consumer adds to the digest, so it cannot push the rest out of the message.
pub(crate) const MAX_DIGEST_LINE_CHARS: usize = 400;
pub(crate) const MAX_DIGEST_BLOCK_LINES: usize = 6;
pub const MAX_RETRY_BACKOFF_MS: u64 = 30_000;
pub const BASE_RETRY_BACKOFF_MS: u64 = 500;

const LOCALE_EN_JSON: &str = include_str!("../locales/en.json");
const LOCALE_RU_JSON: &str = include_str!("../locales/ru.json");

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DigestLocale {
    #[default]
    En,
    Ru,
}

impl DigestLocale {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
        }
    }

    #[must_use]
    pub fn strings(self) -> &'static DigestStrings {
        match self {
            Self::En => {
                static EN: OnceLock<DigestStrings> = OnceLock::new();
                EN.get_or_init(|| {
                    serde_json::from_str(LOCALE_EN_JSON)
                        .unwrap_or_else(|_| DigestStrings::fallback())
                })
            }
            Self::Ru => {
                static RU: OnceLock<DigestStrings> = OnceLock::new();
                RU.get_or_init(|| {
                    serde_json::from_str(LOCALE_RU_JSON)
                        .unwrap_or_else(|_| DigestStrings::fallback())
                })
            }
        }
    }
}

/// Embedded localization catalog loaded from `locales/{en,ru}.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestStrings {
    pub header_title: String,
    pub project_line: String,
    pub status_line: String,
    pub status_ok: String,
    pub status_degraded: String,
    pub servers_ok: String,
    pub servers_degraded: String,
    pub servers_unmonitored: String,
    pub servers_unknown: String,
    pub intermittent_active: String,
    pub intermittent_sleeping: String,
    pub intermittent_total: String,
    pub intermittent_line: String,
    pub intermittent_degraded: String,
    pub intermittent_unmonitored: String,
    pub intermittent_unknown: String,
    pub disks_ok: String,
    pub disks_bad: String,
    pub failed_services: String,
    pub probe_failing: String,
    pub probe_stale: String,
    pub probe_missing: String,
    pub probe_unknown: String,
    pub probe_disabled: String,
    pub probes_ok_with_sleeping: String,
    pub probes_ok: String,
    pub probes_bad: String,
    pub probes_none: String,
    pub failed_probes_line: String,
    pub probe_fail_streak: String,
    pub logs_oo_disabled: String,
    pub logs_oo_unhealthy: String,
    pub logs_oo_unreachable: String,
    pub active_alerts: String,
    pub error_logs_1h: String,
    pub logs_read_failed: String,
    pub logs_clean: String,
    pub sentry_rate_limited: String,
    pub sentry_zero: String,
    pub sentry_count: String,
    pub sentry_read_failed: String,
    pub sentry_at_least: String,
    pub sentry_disabled: String,
    pub sentry_24h_zero: String,
    pub sentry_24h_counts: String,
    pub diag_openobserve: String,
    pub diag_sentry: String,
    pub truncated_suffix: String,
    pub query_check_failed: String,
    pub no_data: String,
    pub named_status_ok: String,
    pub named_status_degraded: String,
    pub named_section_infra: String,
    pub named_section_queries: String,
    pub named_unnamed_only: String,
    pub named_and_more: String,
    pub named_servers_line: String,
    pub named_suffix_degraded: String,
    pub named_suffix_no_data: String,
    pub named_intermittent_line: String,
    pub named_probes_ok: String,
    pub named_probes_failed: String,
    pub named_probes_stale_count: String,
    pub named_probes_stale_list: String,
    pub named_counted_exact: String,
    pub named_counted_failed: String,
    pub named_counted_at_least: String,
    pub named_label_alerts: String,
    pub named_label_error_logs: String,
    pub named_oo_unreachable: String,
    pub named_label_sentry: String,
}

impl DigestStrings {
    fn fallback() -> Self {
        Self {
            header_title: "Morning digest ({timestamp})".to_string(),
            project_line: "Project: <code>{project}</code> ({environment})".to_string(),
            status_line: "Status: <b>{status}</b>".to_string(),
            status_ok: "All clear".to_string(),
            status_degraded: "Issues detected".to_string(),
            servers_ok: "Servers: {ok} of {total} healthy".to_string(),
            servers_degraded: "Degraded servers: {list}".to_string(),
            servers_unmonitored: "Unmonitored servers: {list}".to_string(),
            servers_unknown: "Servers with unknown status: {list}".to_string(),
            intermittent_active: "active {count}".to_string(),
            intermittent_sleeping: "sleeping {count} (normal: {list})".to_string(),
            intermittent_total: "total {count}".to_string(),
            intermittent_line: "Intermittent hosts: {parts}".to_string(),
            intermittent_degraded: "Degraded intermittent hosts: {list}".to_string(),
            intermittent_unmonitored: "Unmonitored intermittent hosts: {list}".to_string(),
            intermittent_unknown: "Intermittent hosts with unknown status: {list}".to_string(),
            disks_ok: "Disks: healthy ({ok} of {total})".to_string(),
            disks_bad: "Disks: issues ({list}; healthy {ok} of {total})".to_string(),
            failed_services: "Degraded services: {list}".to_string(),
            probe_failing: "failing {count}".to_string(),
            probe_stale: "stale {count}".to_string(),
            probe_missing: "missing {count}".to_string(),
            probe_unknown: "unknown {count}".to_string(),
            probe_disabled: "unchecked {count}".to_string(),
            probes_ok_with_sleeping:
                "Checks and probes: healthy ({active} active, {sleeping} sleeping)".to_string(),
            probes_ok: "Checks and probes: healthy ({active} active)".to_string(),
            probes_bad: "Checks and probes: {parts} (healthy {active})".to_string(),
            probes_none: "Checks and probes: not configured".to_string(),
            failed_probes_line: "Failing probes: {list}".to_string(),
            probe_fail_streak: "{host}/{probe} (failed x{count})".to_string(),
            logs_oo_disabled: "Logs and alerts: OpenObserve disabled".to_string(),
            logs_oo_unhealthy: "Logs and alerts: OpenObserve unhealthy".to_string(),
            logs_oo_unreachable: "Logs and alerts: OpenObserve unreachable".to_string(),
            active_alerts: "Active alerts: {count} ({list})".to_string(),
            error_logs_1h: "Error logs in the last hour: {count}".to_string(),
            logs_read_failed: "Logs and alerts: read failed, more errors may exist".to_string(),
            logs_clean: "Logs and alerts: clean (errors in 1h: 0)".to_string(),
            sentry_rate_limited: " (API rate limited)".to_string(),
            sentry_zero: "Sentry: 0 unresolved issues{rate_note}".to_string(),
            sentry_count: "Sentry: {count} unresolved issues{breakdown}{rate_note}".to_string(),
            sentry_read_failed: "Sentry: read failed{rate_note}".to_string(),
            sentry_at_least: "Sentry: at least {count} unresolved issues{breakdown}{rate_note}"
                .to_string(),
            sentry_disabled: "Sentry: disabled".to_string(),
            sentry_24h_zero: " (24h: 0 new, 0 active)".to_string(),
            sentry_24h_counts: " (24h: {new_count} new, {active_count} active)".to_string(),
            diag_openobserve: "OpenObserve diagnostics:".to_string(),
            diag_sentry: "Sentry diagnostics:".to_string(),
            truncated_suffix: "\n…[truncated]".to_string(),
            query_check_failed: "check failed".to_string(),
            no_data: "no data".to_string(),
            named_status_ok: "All systems operational.".to_string(),
            named_status_degraded: "Attention required; details below.".to_string(),
            named_section_infra: "Servers and services".to_string(),
            named_section_queries: "Additional metrics".to_string(),
            named_unnamed_only: "{count} unnamed".to_string(),
            named_and_more: "{shown} and {more} more".to_string(),
            named_servers_line: "Servers: {ok} of {total} healthy.".to_string(),
            named_suffix_degraded: " Degraded: {list}.".to_string(),
            named_suffix_no_data: " No data: {list}.".to_string(),
            named_intermittent_line: "Intermittent hosts: {online} online, {sleeping} sleeping."
                .to_string(),
            named_probes_ok: "Disks and services: all checks passed.".to_string(),
            named_probes_failed: "Failed checks: {list}.".to_string(),
            named_probes_stale_count: "No fresh data: {count} checks.".to_string(),
            named_probes_stale_list: "No fresh data: {list}.".to_string(),
            named_counted_exact: "{label}: {count}.".to_string(),
            named_counted_failed: "{label}: read failed.".to_string(),
            named_counted_at_least: "{label}: at least {count} (incomplete read).".to_string(),
            named_label_alerts: "Active alerts".to_string(),
            named_label_error_logs: "Error logs in the last hour".to_string(),
            named_oo_unreachable:
                "Log and metrics store is unreachable; current error count is unknown.".to_string(),
            named_label_sentry: "Unresolved application errors".to_string(),
        }
    }
}

pub(crate) fn render_template(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (key, value) in vars {
        let placeholder = format!("{{{key}}}");
        out = out.replace(&placeholder, value);
    }
    out
}

#[derive(Debug, Error)]
pub enum TelegramError {
    #[error("telegram module is off in prism.toml")]
    ModuleDisabled,
    #[error("telegram configuration invalid: {reason}")]
    InvalidConfig { reason: String },
    #[error("telegram ledger error: {reason}")]
    LedgerError { reason: String },
    #[error("telegram delivery blocked: {reason}")]
    DeliveryBlocked { reason: String },
    #[error("telegram transport error (sanitized): {reason}")]
    Transport { reason: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramMode {
    #[default]
    Off,
    DigestOnly,
    AlertsAndDigest,
}

impl TelegramMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::DigestOnly => "digest_only",
            Self::AlertsAndDigest => "alerts_and_digest",
        }
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }

    pub const fn allows_alerts(self) -> bool {
        matches!(self, Self::AlertsAndDigest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramRouteConfig {
    pub project: String,
    pub environment: String,
    #[serde(default)]
    pub severities: Vec<String>,
    #[serde(default)]
    pub message_thread_id: Option<i64>,
    #[serde(default = "default_route_hourly_cap")]
    pub max_per_hour: u32,
    #[serde(default = "default_route_dedup_seconds")]
    pub dedup_window_seconds: u64,
}

fn default_route_hourly_cap() -> u32 {
    20
}

fn default_route_dedup_seconds() -> u64 {
    600
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelegramDeliveryState {
    Pending,
    Sent,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TelegramLedgerKey {
    pub perimeter: String,
    pub utc_day: String,
    pub destination: String,
    pub topic: Option<i64>,
    pub content_digest: String,
}

impl TelegramLedgerKey {
    pub fn canonical_id(&self) -> String {
        let topic_str = self
            .topic
            .map(|t| t.to_string())
            .unwrap_or_else(|| "main".to_string());
        format!(
            "{}|{}|{}|{}|{}",
            self.perimeter, self.utc_day, self.destination, topic_str, self.content_digest
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramLedgerEntry {
    pub key: TelegramLedgerKey,
    pub state: TelegramDeliveryState,
    pub attempts: u32,
    pub first_claimed_unix_secs: u64,
    pub updated_unix_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_message_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramLedgerDocument {
    pub schema: u32,
    #[serde(default)]
    pub entries: BTreeMap<String, TelegramLedgerEntry>,
    /// Route hourly delivery timestamps keyed by `project|environment|topic`.
    #[serde(default)]
    pub route_hourly_timestamps: BTreeMap<String, Vec<u64>>,
    /// Route dedup map keyed by `route_key|signature` -> last sent unix_secs.
    #[serde(default)]
    pub route_recent_signatures: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerClaimOutcome {
    /// Entry was freshly claimed in `Pending` state; caller MUST persist ledger BEFORE calling Telegram API.
    Claimed(TelegramLedgerEntry),
    /// Exact digest (or same UTC-day perimeter digest) was already confirmed `Sent`.
    AlreadySent(TelegramLedgerEntry),
    /// Prior attempt ended in `Uncertain` or crashed while `Pending` -> DO NOT blindly resend.
    RequiresReconciliation(TelegramLedgerEntry),
}

impl TelegramLedgerDocument {
    pub fn new() -> Self {
        Self {
            schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
            entries: BTreeMap::new(),
            route_hourly_timestamps: BTreeMap::new(),
            route_recent_signatures: BTreeMap::new(),
        }
    }

    /// Reconcile any stale `Pending` entries left behind by a crash into `Uncertain`.
    /// Because Telegram `sendMessage` has no client idempotency token, a crash after
    /// submitting a request could have delivered the message remotely; never blindly resend.
    pub fn reconcile_stale_pending(&mut self, now_unix_secs: u64) -> usize {
        let mut transitioned = 0usize;
        for entry in self.entries.values_mut() {
            if entry.state == TelegramDeliveryState::Pending {
                entry.state = TelegramDeliveryState::Uncertain;
                entry.updated_unix_secs = now_unix_secs;
                entry.last_error = Some(
                    "previous send left pending (process crash or timeout); marked uncertain to prevent duplicate send"
                        .to_string(),
                );
                transitioned += 1;
            }
        }
        transitioned
    }

    /// Atomically claim a UTC-day delivery key.
    ///
    /// For daily digests (`enforce_single_per_day = true`), also prevents sending a second digest
    /// for the same `(perimeter, utc_day, destination, topic)` even if content changed slightly.
    pub fn claim_delivery(
        &mut self,
        key: TelegramLedgerKey,
        now_unix_secs: u64,
        enforce_single_per_day: bool,
    ) -> LedgerClaimOutcome {
        self.schema = TELEGRAM_LEDGER_SCHEMA_VERSION;
        let id = key.canonical_id();

        if let Some(existing) = self.entries.get_mut(&id) {
            return match existing.state {
                TelegramDeliveryState::Sent => LedgerClaimOutcome::AlreadySent(existing.clone()),
                TelegramDeliveryState::Pending => {
                    existing.state = TelegramDeliveryState::Uncertain;
                    existing.updated_unix_secs = now_unix_secs;
                    existing.last_error = Some(
                        "previous attempt remained pending; reconciled to uncertain".to_string(),
                    );
                    LedgerClaimOutcome::RequiresReconciliation(existing.clone())
                }
                TelegramDeliveryState::Uncertain => {
                    LedgerClaimOutcome::RequiresReconciliation(existing.clone())
                }
            };
        }

        if enforce_single_per_day {
            for existing in self.entries.values_mut() {
                if existing.key.perimeter == key.perimeter
                    && existing.key.utc_day == key.utc_day
                    && existing.key.destination == key.destination
                    && existing.key.topic == key.topic
                {
                    return match existing.state {
                        TelegramDeliveryState::Sent => {
                            LedgerClaimOutcome::AlreadySent(existing.clone())
                        }
                        TelegramDeliveryState::Pending => {
                            existing.state = TelegramDeliveryState::Uncertain;
                            existing.updated_unix_secs = now_unix_secs;
                            LedgerClaimOutcome::RequiresReconciliation(existing.clone())
                        }
                        TelegramDeliveryState::Uncertain => {
                            LedgerClaimOutcome::RequiresReconciliation(existing.clone())
                        }
                    };
                }
            }
        }

        let entry = TelegramLedgerEntry {
            key,
            state: TelegramDeliveryState::Pending,
            attempts: 1,
            first_claimed_unix_secs: now_unix_secs,
            updated_unix_secs: now_unix_secs,
            telegram_message_id: None,
            last_error: None,
        };
        self.entries.insert(id, entry.clone());
        LedgerClaimOutcome::Claimed(entry)
    }

    pub fn mark_sent(
        &mut self,
        key: &TelegramLedgerKey,
        message_id: Option<i64>,
        attempts: u32,
        now_unix_secs: u64,
    ) {
        let id = key.canonical_id();
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.state = TelegramDeliveryState::Sent;
            entry.attempts = attempts;
            entry.updated_unix_secs = now_unix_secs;
            entry.telegram_message_id = message_id;
            entry.last_error = None;
        }
    }

    pub fn mark_uncertain(
        &mut self,
        key: &TelegramLedgerKey,
        reason: String,
        attempts: u32,
        now_unix_secs: u64,
    ) {
        let id = key.canonical_id();
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.state = TelegramDeliveryState::Uncertain;
            entry.attempts = attempts;
            entry.updated_unix_secs = now_unix_secs;
            entry.last_error = Some(reason);
        }
    }

    /// Release a claim ONLY on a definitive pre-delivery failure (e.g. HTTP 4xx/5xx/429 exhausted
    /// or TCP connect refused where Telegram definitively did NOT accept the message).
    pub fn release_definitive_failure(&mut self, key: &TelegramLedgerKey) {
        let id = key.canonical_id();
        if let Some(entry) = self.entries.get(&id)
            && entry.state == TelegramDeliveryState::Pending
        {
            self.entries.remove(&id);
        }
    }

    /// Prune entries beyond `max_entries` to keep ledger bounded.
    pub fn prune_old_entries(&mut self, max_entries: usize) {
        if self.entries.len() <= max_entries {
            return;
        }
        let mut by_time: Vec<(u64, String)> = self
            .entries
            .iter()
            .map(|(k, v)| (v.updated_unix_secs, k.clone()))
            .collect();
        by_time.sort();
        let remove_count = self.entries.len().saturating_sub(max_entries);
        for (_, key) in by_time.into_iter().take(remove_count) {
            self.entries.remove(&key);
        }
    }
}

/// Classification of a Telegram HTTP call outcome for retry vs uncertain safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramAttemptFailure {
    /// HTTP 429 Too Many Requests with optional `parameters.retry_after` or `Retry-After` seconds.
    RateLimited { retry_after_secs: Option<u64> },
    /// Definitive 5xx or pre-send connect error where Telegram did not deliver the message.
    DefinitiveRetryable { detail: String },
    /// Definitive 4xx (except 429) — retrying will not succeed.
    DefinitiveNonRetryable { status: u16, detail: String },
    /// Ambiguous timeout/disconnect after request submission — remote side may have delivered it.
    AmbiguousPostSend { detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramRetryDecision {
    RetryAfterMs(u64),
    MarkUncertain(String),
    FailDefinitive(String),
}

/// Pure retry/backoff policy:
/// - NEVER retries `AmbiguousPostSend` (marks `Uncertain` immediately to guarantee zero blind duplicates).
/// - Respects HTTP `429` `retry_after` clamped to [`MAX_RETRY_BACKOFF_MS`].
/// - Applies bounded exponential backoff on definitive transient failures up to `max_attempts`.
pub fn decide_telegram_retry(
    attempt: u32,
    max_attempts: u32,
    failure: &TelegramAttemptFailure,
) -> TelegramRetryDecision {
    match failure {
        TelegramAttemptFailure::AmbiguousPostSend { detail } => {
            TelegramRetryDecision::MarkUncertain(detail.clone())
        }
        TelegramAttemptFailure::DefinitiveNonRetryable { status, detail } => {
            TelegramRetryDecision::FailDefinitive(format!("HTTP {status}: {detail}"))
        }
        TelegramAttemptFailure::RateLimited { retry_after_secs } => {
            if attempt >= max_attempts {
                TelegramRetryDecision::FailDefinitive(format!(
                    "telegram HTTP 429 rate limit exhausted after {attempt} attempts"
                ))
            } else {
                let requested_ms = retry_after_secs
                    .unwrap_or(1)
                    .saturating_mul(1000)
                    .max(BASE_RETRY_BACKOFF_MS);
                TelegramRetryDecision::RetryAfterMs(requested_ms.min(MAX_RETRY_BACKOFF_MS))
            }
        }
        TelegramAttemptFailure::DefinitiveRetryable { detail } => {
            if attempt >= max_attempts {
                TelegramRetryDecision::FailDefinitive(format!(
                    "definitive failure exhausted after {attempt} attempts: {detail}"
                ))
            } else {
                let shift = attempt.saturating_sub(1).min(6);
                let backoff = BASE_RETRY_BACKOFF_MS
                    .saturating_mul(1u64 << shift)
                    .min(MAX_RETRY_BACKOFF_MS);
                TelegramRetryDecision::RetryAfterMs(backoff)
            }
        }
    }
}

/// Escape text safely for Telegram HTML parse_mode (`&`, `<`, `>`).
pub fn escape_telegram_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Sanitize a Telegram API error or URL so the bot token can NEVER appear in logs, errors, or JSON.
pub fn sanitize_telegram_endpoint(api_base: &str, method: &str) -> String {
    let trimmed = api_base.trim().trim_end_matches('/');
    format!("{trimmed}/bot[REDACTED]/{method}")
}

/// Rendered morning digest ready for preview (`--preview`/`--json`) or delivery (`--send`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTelegramDigest {
    pub schema: u32,
    #[serde(default)]
    pub locale: DigestLocale,
    pub perimeter: String,
    pub utc_day: String,
    pub project_id: String,
    pub environment: String,
    pub report_status: ReportStatus,
    pub parse_mode: String,
    pub content_digest: String,
    pub char_count: usize,
    pub truncated: bool,
    pub text: String,
}

/// Pure, deterministic localized morning digest renderer:
/// - Applies [`AllowlistProjection`] + [`Scrubber`] before formatting.
/// - Escapes HTML entities safely and never emits long dashes (`—` / `–`).
/// - Refuses to print a clean status whenever unresolved Sentry issues, firing OpenObserve alerts,
///   recent error logs, failed units/probes, or degraded always-on hosts exist.
/// - Separates `sleeping` intermittent hosts cleanly (never red alerts).
/// - Guarantees final message length is strictly `<= 4096` characters.
pub fn render_morning_digest(
    report: &PrismReport,
    perimeter: &str,
    utc_day: &str,
    locale: DigestLocale,
    scrubber: &Scrubber,
    projection: &AllowlistProjection,
) -> RenderedTelegramDigest {
    let t = locale.strings();
    let mut base_kv = BTreeMap::new();
    base_kv.insert("project_id".to_string(), report.project_id.clone());
    base_kv.insert("environment".to_string(), report.environment.clone());
    base_kv.insert("perimeter".to_string(), perimeter.to_string());
    let safe_kv = projection.project_kv(&base_kv, scrubber);

    let project_label = sanitize_digest_text(
        safe_kv
            .get("project_id")
            .map(String::as_str)
            .unwrap_or("unknown"),
        scrubber,
    );
    let env_label = sanitize_digest_text(
        safe_kv
            .get("environment")
            .map(String::as_str)
            .unwrap_or("unknown"),
        scrubber,
    );

    let has_problems = report.status != ReportStatus::Ok
        || !report.openobserve.digest_warnings.is_empty()
        || report.sentry.unresolved_issue_count > 0
        || !report.sentry.unresolved_issues.is_empty()
        || report.sentry.rate_limited
        || !report.sentry.errors.is_empty()
        || report.openobserve.recent_error_log_hits > 0
        || !report.openobserve.firing_alerts.is_empty()
        || !report.openobserve.errors.is_empty()
        || matches!(
            report.openobserve.health,
            OpenObserveHealthState::Unhealthy | OpenObserveHealthState::Unreachable
        )
        || report.probe_freshness.failing > 0
        || report.probe_freshness.stale > 0
        || report.probe_freshness.missing > 0
        || report.probe_freshness.unknown > 0
        || report.hosts.iter().any(|h| {
            matches!(
                h.health,
                HostHealthState::Degraded | HostHealthState::Unknown | HostHealthState::Unmonitored
            )
        });

    let effective_status = if has_problems {
        ReportStatus::Degraded
    } else {
        ReportStatus::Ok
    };
    let status_text = match effective_status {
        ReportStatus::Ok => t.status_ok.as_str(),
        ReportStatus::Degraded => t.status_degraded.as_str(),
    };

    let always_on: Vec<_> = report
        .hosts
        .iter()
        .filter(|h| h.availability == HostAvailability::AlwaysOn)
        .collect();
    let intermittent: Vec<_> = report
        .hosts
        .iter()
        .filter(|h| h.availability == HostAvailability::Intermittent)
        .collect();

    let header_timestamp = sanitize_digest_text(
        &format_digest_header_timestamp(utc_day, report.probe_freshness.reference_time_unix_secs),
        scrubber,
    );
    let mut lines = Vec::new();
    lines.push(format!(
        "<b>{}</b>",
        render_template(&t.header_title, &[("timestamp", &header_timestamp)])
    ));
    lines.push(render_template(
        &t.project_line,
        &[("project", &project_label), ("environment", &env_label)],
    ));
    lines.push(render_template(&t.status_line, &[("status", status_text)]));

    for warning in &report.openobserve.digest_warnings {
        let warning = truncate_digest_item(warning, MAX_DIGEST_LINE_CHARS);
        lines.push(format!(
            "⚠️ <b>{}</b>",
            sanitize_digest_text(&warning, scrubber)
        ));
    }
    for block in &report.openobserve.digest_blocks {
        lines.push(format!(
            "<b>{}:</b>",
            sanitize_digest_text(&block.title, scrubber)
        ));
        let shown = block.lines.iter().filter(|line| !line.trim().is_empty());
        for line in shown.take(MAX_DIGEST_BLOCK_LINES) {
            let line = truncate_digest_item(line.trim(), MAX_DIGEST_LINE_CHARS);
            lines.push(format!("• {}", sanitize_digest_text(&line, scrubber)));
        }
    }

    // 1. Always-on servers (healthy count + IDs only for degraded/unmonitored/unknown)
    if !always_on.is_empty() {
        let ok_count = always_on
            .iter()
            .filter(|h| h.health == HostHealthState::Healthy)
            .count()
            .to_string();
        let total = always_on.len().to_string();
        let degraded: Vec<String> = always_on
            .iter()
            .filter(|h| h.health == HostHealthState::Degraded)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();
        let unmonitored: Vec<String> = always_on
            .iter()
            .filter(|h| h.health == HostHealthState::Unmonitored)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();
        let unknown: Vec<String> = always_on
            .iter()
            .filter(|h| h.health == HostHealthState::Unknown)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();

        lines.push(render_template(
            &t.servers_ok,
            &[("ok", &ok_count), ("total", &total)],
        ));
        if !degraded.is_empty() {
            let list = degraded.join(", ");
            lines.push(render_template(&t.servers_degraded, &[("list", &list)]));
        }
        if !unmonitored.is_empty() {
            let list = unmonitored.join(", ");
            lines.push(render_template(&t.servers_unmonitored, &[("list", &list)]));
        }
        if !unknown.is_empty() {
            let list = unknown.join(", ");
            lines.push(render_template(&t.servers_unknown, &[("list", &list)]));
        }
    }

    // 2. Intermittent hosts (sleeping shown cleanly as normal, never red)
    if !intermittent.is_empty() {
        let active_count = intermittent
            .iter()
            .filter(|h| h.health == HostHealthState::Healthy)
            .count();
        let sleeping: Vec<String> = intermittent
            .iter()
            .filter(|h| h.health == HostHealthState::Sleeping)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();
        let degraded: Vec<String> = intermittent
            .iter()
            .filter(|h| h.health == HostHealthState::Degraded)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();
        let unmonitored: Vec<String> = intermittent
            .iter()
            .filter(|h| h.health == HostHealthState::Unmonitored)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();
        let unknown: Vec<String> = intermittent
            .iter()
            .filter(|h| h.health == HostHealthState::Unknown)
            .map(|h| sanitize_digest_text(&h.id, scrubber))
            .collect();

        let mut parts = Vec::new();
        if active_count > 0 {
            let count = active_count.to_string();
            parts.push(render_template(
                &t.intermittent_active,
                &[("count", &count)],
            ));
        }
        if !sleeping.is_empty() {
            let count = sleeping.len().to_string();
            let list = sleeping.join(", ");
            parts.push(render_template(
                &t.intermittent_sleeping,
                &[("count", &count), ("list", &list)],
            ));
        }
        if parts.is_empty() {
            let count = intermittent.len().to_string();
            parts.push(render_template(&t.intermittent_total, &[("count", &count)]));
        }
        let joined_parts = parts.join(", ");
        lines.push(render_template(
            &t.intermittent_line,
            &[("parts", &joined_parts)],
        ));
        if !degraded.is_empty() {
            let list = degraded.join(", ");
            lines.push(render_template(
                &t.intermittent_degraded,
                &[("list", &list)],
            ));
        }
        if !unmonitored.is_empty() {
            let list = unmonitored.join(", ");
            lines.push(render_template(
                &t.intermittent_unmonitored,
                &[("list", &list)],
            ));
        }
        if !unknown.is_empty() {
            let list = unknown.join(", ");
            lines.push(render_template(&t.intermittent_unknown, &[("list", &list)]));
        }
    }

    // 3. Live disk probes & systemd/probe freshness summary
    let fs_entries: Vec<_> = report
        .probe_freshness
        .entries
        .iter()
        .filter(|e| e.kind == ProbeKind::Filesystem && e.state != ProbeFreshnessState::Sleeping)
        .collect();
    if !fs_entries.is_empty() {
        let fs_fresh = fs_entries
            .iter()
            .filter(|e| e.state == ProbeFreshnessState::Fresh)
            .count()
            .to_string();
        let fs_total = fs_entries.len().to_string();
        let fs_bad: Vec<String> = fs_entries
            .iter()
            .filter(|e| e.state != ProbeFreshnessState::Fresh)
            .take(5)
            .map(|e| {
                format!(
                    "{}/{}",
                    sanitize_digest_text(&e.host_id, scrubber),
                    sanitize_digest_text(&e.probe_id, scrubber)
                )
            })
            .collect();
        if fs_bad.is_empty() {
            lines.push(render_template(
                &t.disks_ok,
                &[("ok", &fs_fresh), ("total", &fs_total)],
            ));
        } else {
            let list = fs_bad.join(", ");
            lines.push(render_template(
                &t.disks_bad,
                &[("list", &list), ("ok", &fs_fresh), ("total", &fs_total)],
            ));
        }
    }

    let failed_units: Vec<String> = report
        .probe_freshness
        .entries
        .iter()
        .filter(|e| {
            e.kind == ProbeKind::SystemdStatus
                && matches!(
                    e.state,
                    ProbeFreshnessState::Failing
                        | ProbeFreshnessState::Stale
                        | ProbeFreshnessState::Missing
                )
        })
        .take(6)
        .map(|e| {
            format!(
                "{}/{}",
                sanitize_digest_text(&e.host_id, scrubber),
                sanitize_digest_text(&e.probe_id, scrubber)
            )
        })
        .collect();
    if !failed_units.is_empty() {
        let list = failed_units.join(", ");
        lines.push(render_template(&t.failed_services, &[("list", &list)]));
    }

    let pf = &report.probe_freshness;
    if pf.total_planned > 0 {
        let mut bad_parts = Vec::new();
        if pf.failing > 0 {
            let count = pf.failing.to_string();
            bad_parts.push(render_template(&t.probe_failing, &[("count", &count)]));
        }
        if pf.stale > 0 {
            let count = pf.stale.to_string();
            bad_parts.push(render_template(&t.probe_stale, &[("count", &count)]));
        }
        if pf.missing > 0 {
            let count = pf.missing.to_string();
            bad_parts.push(render_template(&t.probe_missing, &[("count", &count)]));
        }
        if pf.unknown > 0 {
            let count = pf.unknown.to_string();
            bad_parts.push(render_template(&t.probe_unknown, &[("count", &count)]));
        }
        if pf.disabled > 0 {
            let count = pf.disabled.to_string();
            bad_parts.push(render_template(&t.probe_disabled, &[("count", &count)]));
        }

        let active = pf.fresh.to_string();
        if bad_parts.is_empty() {
            if pf.sleeping > 0 {
                let sleeping = pf.sleeping.to_string();
                lines.push(render_template(
                    &t.probes_ok_with_sleeping,
                    &[("active", &active), ("sleeping", &sleeping)],
                ));
            } else {
                lines.push(render_template(&t.probes_ok, &[("active", &active)]));
            }
        } else {
            let parts = bad_parts.join(", ");
            lines.push(render_template(
                &t.probes_bad,
                &[("parts", &parts), ("active", &active)],
            ));
            let bad_probes: Vec<String> = pf
                .entries
                .iter()
                .filter(|e| {
                    matches!(
                        e.state,
                        ProbeFreshnessState::Failing
                            | ProbeFreshnessState::Stale
                            | ProbeFreshnessState::Missing
                    )
                })
                .take(6)
                .map(|e| {
                    let host = sanitize_digest_text(&e.host_id, scrubber);
                    let probe = sanitize_digest_text(&e.probe_id, scrubber);
                    if e.state == ProbeFreshnessState::Failing && e.consecutive_failures > 1 {
                        let count = e.consecutive_failures.to_string();
                        render_template(
                            &t.probe_fail_streak,
                            &[("host", &host), ("probe", &probe), ("count", &count)],
                        )
                    } else {
                        format!("{host}/{probe}")
                    }
                })
                .collect();
            if !bad_probes.is_empty() {
                let list = bad_probes.join(", ");
                lines.push(render_template(&t.failed_probes_line, &[("list", &list)]));
            }
        }
    } else {
        lines.push(t.probes_none.clone());
    }

    // 4. Active alerts & OpenObserve error logs
    match report.openobserve.health {
        OpenObserveHealthState::Disabled => {
            lines.push(t.logs_oo_disabled.clone());
        }
        OpenObserveHealthState::Unhealthy => {
            lines.push(t.logs_oo_unhealthy.clone());
        }
        OpenObserveHealthState::Unreachable => {
            lines.push(t.logs_oo_unreachable.clone());
        }
        OpenObserveHealthState::Healthy => {
            if !report.openobserve.firing_alerts.is_empty() {
                let alert_names: Vec<String> = report
                    .openobserve
                    .firing_alerts
                    .iter()
                    .take(5)
                    .map(|a| sanitize_digest_text(&truncate_digest_item(a, 64), scrubber))
                    .collect();
                let count = report.openobserve.firing_alerts.len().to_string();
                let list = alert_names.join(", ");
                lines.push(render_template(
                    &t.active_alerts,
                    &[("count", &count), ("list", &list)],
                ));
            }
            if report.openobserve.recent_error_log_hits > 0 {
                let count = report.openobserve.recent_error_log_hits.to_string();
                lines.push(render_template(&t.error_logs_1h, &[("count", &count)]));
            } else if !report.openobserve.errors.is_empty() {
                lines.push(t.logs_read_failed.clone());
            } else if report.openobserve.firing_alerts.is_empty() {
                lines.push(t.logs_clean.clone());
            }
        }
    }

    // 5. Unresolved Sentry issues (count + 24h breakdown + short names)
    if report.sentry.enabled {
        let rate_note = if report.sentry.rate_limited {
            t.sentry_rate_limited.as_str()
        } else {
            ""
        };
        let breakdown = format_sentry_24h_breakdown(
            report.sentry.new_24h_issue_count,
            report.sentry.active_24h_issue_count,
            locale,
        );
        let count_str = report.sentry.unresolved_issue_count.to_string();
        lines.push(
            match (
                report.sentry.errors.is_empty(),
                report.sentry.unresolved_issue_count,
            ) {
                (true, 0) => render_template(&t.sentry_zero, &[("rate_note", rate_note)]),
                (true, _) => render_template(
                    &t.sentry_count,
                    &[
                        ("count", &count_str),
                        ("breakdown", &breakdown),
                        ("rate_note", rate_note),
                    ],
                ),
                (false, 0) => render_template(&t.sentry_read_failed, &[("rate_note", rate_note)]),
                (false, _) => render_template(
                    &t.sentry_at_least,
                    &[
                        ("count", &count_str),
                        ("breakdown", &breakdown),
                        ("rate_note", rate_note),
                    ],
                ),
            },
        );
        for issue in report.sentry.unresolved_issues.iter().take(5) {
            let project = issue
                .project
                .as_deref()
                .map(|p| format!("[{}] ", sanitize_digest_text(p, scrubber)))
                .unwrap_or_default();
            let short_title =
                sanitize_digest_text(&truncate_digest_item(&issue.title, 72), scrubber);
            let count_suffix = issue
                .count
                .as_deref()
                .map(str::trim)
                .filter(|c| !c.is_empty() && *c != "1")
                .map(|c| format!(" (x{})", sanitize_digest_text(c, scrubber)))
                .unwrap_or_default();
            if let Some(short_id) = issue
                .short_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                lines.push(format!(
                    "• {project}{}: {short_title}{count_suffix}",
                    sanitize_digest_text(short_id, scrubber)
                ));
            } else {
                lines.push(format!("• {project}{short_title}{count_suffix}"));
            }
        }
    } else {
        lines.push(t.sentry_disabled.clone());
    }

    for line in &report.openobserve.digest_lines {
        lines.push(sanitize_digest_text(
            &truncate_digest_item(line, MAX_DIGEST_LINE_CHARS),
            scrubber,
        ));
    }

    if !report.openobserve.errors.is_empty() {
        lines.push(t.diag_openobserve.clone());
        for err in report.openobserve.errors.iter().take(3) {
            let clean = sanitize_digest_text(&truncate_digest_item(err, 160), scrubber);
            lines.push(format!("• {clean}"));
        }
    }
    if !report.sentry.errors.is_empty() {
        lines.push(t.diag_sentry.clone());
        for err in report.sentry.errors.iter().take(3) {
            let clean = sanitize_digest_text(&truncate_digest_item(err, 160), scrubber);
            lines.push(format!("• {clean}"));
        }
    }

    let raw_text = lines.join("\n");
    let (final_text, truncated) = clamp_telegram_message_with_suffix(
        &raw_text,
        TELEGRAM_MAX_MESSAGE_CHARS,
        &t.truncated_suffix,
    );
    let char_count = final_text.chars().count();
    let content_digest = sha256_hex(final_text.as_bytes());

    RenderedTelegramDigest {
        schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
        locale,
        perimeter: perimeter.to_string(),
        utc_day: utc_day.to_string(),
        project_id: report.project_id.clone(),
        environment: report.environment.clone(),
        report_status: effective_status,
        parse_mode: "HTML".to_string(),
        content_digest,
        char_count,
        truncated,
        text: final_text,
    }
}

pub(crate) fn sanitize_digest_text(raw: &str, scrubber: &Scrubber) -> String {
    let scrubbed = scrubber.scrub_text(raw);
    let no_long_dashes = scrubbed
        .replace(['\u{2014}', '\u{2013}'], "-")
        .replace(['\r', '\n'], " ");
    escape_telegram_html(no_long_dashes.trim())
}

pub(crate) fn truncate_digest_item(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        raw.to_string()
    } else {
        let prefix: String = raw.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}

/// Clamp a Telegram HTML message to strictly `<= max_chars` using the default English suffix.
pub fn clamp_telegram_message(text: &str, max_chars: usize) -> (String, bool) {
    clamp_telegram_message_with_suffix(
        text,
        max_chars,
        &DigestLocale::En.strings().truncated_suffix,
    )
}

/// Clamp a Telegram HTML message to strictly `<= max_chars` without breaking an HTML tag or entity.
pub fn clamp_telegram_message_with_suffix(
    text: &str,
    max_chars: usize,
    suffix: &str,
) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_string(), false);
    }
    let suffix_len = suffix.chars().count();
    let budget = max_chars.saturating_sub(suffix_len);

    let mut out = String::new();
    let mut used = 0usize;
    for line in text.lines() {
        let sep_len = if out.is_empty() { 0 } else { 1 };
        let line_len = line.chars().count();
        if used + sep_len + line_len <= budget {
            if !out.is_empty() {
                out.push('\n');
                used += 1;
            }
            out.push_str(line);
            used += line_len;
        } else {
            break;
        }
    }
    if out.is_empty() {
        let plain = strip_simple_html_tags(text);
        let safe_prefix: String = plain.chars().take(budget).collect();
        out = escape_telegram_html(&safe_prefix);
        if out.chars().count() > budget {
            out = out.chars().take(budget).collect();
            if let Some(amp_idx) = out.rfind('&')
                && !out[amp_idx..].contains(';')
            {
                out.truncate(amp_idx);
            }
        }
    }
    out.push_str(suffix);
    (out, true)
}

fn strip_simple_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

/// Match an alert route by `(project, environment, severity)`.
pub fn match_telegram_route<'a>(
    routes: &'a [TelegramRouteConfig],
    project: &str,
    environment: &str,
    severity: &str,
) -> Option<&'a TelegramRouteConfig> {
    let sev_norm = severity.trim().to_ascii_lowercase();
    routes.iter().find(|route| {
        route.project.eq_ignore_ascii_case(project)
            && route.environment.eq_ignore_ascii_case(environment)
            && route
                .severities
                .iter()
                .any(|s| s.trim().eq_ignore_ascii_case(&sev_norm))
    })
}

pub(crate) fn format_digest_header_timestamp(
    utc_day: &str,
    reference_time_unix_secs: Option<i64>,
) -> String {
    let day = utc_day.trim();
    match reference_time_unix_secs
        .and_then(|ts| u64::try_from(ts).ok())
        .filter(|&ts| ts > 0)
    {
        Some(ts) if !day.contains(':') => {
            format!("{day} {} UTC", unix_secs_to_utc_hhmm(ts))
        }
        _ => day.to_string(),
    }
}

pub(crate) fn format_sentry_24h_breakdown(
    new_24h: usize,
    active_24h: usize,
    locale: DigestLocale,
) -> String {
    let t = locale.strings();
    if new_24h == 0 && active_24h == 0 {
        t.sentry_24h_zero.clone()
    } else {
        let new_count = new_24h.to_string();
        let active_count = active_24h.to_string();
        render_template(
            &t.sentry_24h_counts,
            &[("new_count", &new_count), ("active_count", &active_count)],
        )
    }
}

/// Format UTC date `YYYY-MM-DD` from Unix timestamp seconds (pure, zero external time crate needed).
pub fn unix_secs_to_utc_day(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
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
    format!("{year:04}-{m:02}-{d:02}")
}

/// Format UTC time `HH:MM` from Unix timestamp seconds (pure, zero external time crate needed).
pub fn unix_secs_to_utc_hhmm(unix_secs: u64) -> String {
    let secs_in_day = unix_secs % 86_400;
    let hours = secs_in_day / 3600;
    let minutes = (secs_in_day % 3600) / 60;
    format!("{hours:02}:{minutes:02}")
}

pub fn validate_hhmm(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 5 || bytes[2] != b':' {
        return Err(format!("invalid UTC schedule '{value}': expected HH:MM"));
    }
    let hh: u8 = value[0..2]
        .parse()
        .map_err(|_| format!("invalid hour in '{value}'"))?;
    let mm: u8 = value[3..5]
        .parse()
        .map_err(|_| format!("invalid minute in '{value}'"))?;
    if hh > 23 || mm > 59 {
        return Err(format!(
            "invalid UTC schedule '{value}': hour must be 00..=23 and minute 00..=59"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::ModuleId;
    use crate::report::{
        OpenObserveHealthState, OpenObserveReportSummary, ProbeFreshnessEntry,
        ProbeFreshnessSummary, ReportHostSummary, ReportSentryIssueItem, SentryReportSummary,
    };
    use crate::scrub::ScrubProfile;
    use crate::strict_json::parse_strict_json;

    #[test]
    fn embedded_locales_parse_strictly_with_no_long_dashes() {
        for (name, raw) in [("en", LOCALE_EN_JSON), ("ru", LOCALE_RU_JSON)] {
            let parsed = parse_strict_json(raw)
                .unwrap_or_else(|e| panic!("locale {name}.json failed strict JSON parse: {e}"));
            let strings: DigestStrings = serde_json::from_value(parsed)
                .unwrap_or_else(|e| panic!("locale {name}.json failed schema decode: {e}"));
            assert!(!strings.header_title.is_empty());
            assert!(!raw.contains('\u{2014}'), "em-dash in {name}.json");
            assert!(!raw.contains('\u{2013}'), "en-dash in {name}.json");
        }
        assert_ne!(
            DigestLocale::En.strings().status_ok,
            DigestLocale::Ru.strings().status_ok
        );
    }

    #[test]
    fn utc_day_conversion_matches_calendar() {
        assert_eq!(unix_secs_to_utc_day(0), "1970-01-01");
        assert_eq!(unix_secs_to_utc_day(1_797_465_600), "2026-12-17");
    }

    #[test]
    fn ledger_prevents_duplicate_send_and_reconciles_crashed_pending_to_uncertain() {
        let mut ledger = TelegramLedgerDocument::new();
        let key = TelegramLedgerKey {
            perimeter: "shared_infra".to_string(),
            utc_day: "2026-12-17".to_string(),
            destination: "chat-hash-1".to_string(),
            topic: None,
            content_digest: "abc123".to_string(),
        };

        assert!(matches!(
            ledger.claim_delivery(key.clone(), 1000, true),
            LedgerClaimOutcome::Claimed(_)
        ));
        let outcome = ledger.claim_delivery(key.clone(), 1050, true);
        assert!(matches!(
            outcome,
            LedgerClaimOutcome::RequiresReconciliation(e) if e.state == TelegramDeliveryState::Uncertain
        ));

        let key_day2 = TelegramLedgerKey {
            utc_day: "2026-12-18".to_string(),
            ..key
        };
        assert!(matches!(
            ledger.claim_delivery(key_day2.clone(), 2000, true),
            LedgerClaimOutcome::Claimed(_)
        ));
        ledger.mark_sent(&key_day2, Some(999), 1, 2001);
        assert!(matches!(
            ledger.claim_delivery(key_day2, 2010, true),
            LedgerClaimOutcome::AlreadySent(e) if e.telegram_message_id == Some(999)
        ));
    }

    #[test]
    fn retry_policy_respects_429_and_never_retries_ambiguous_post_send() {
        assert_eq!(
            decide_telegram_retry(
                1,
                3,
                &TelegramAttemptFailure::RateLimited {
                    retry_after_secs: Some(7)
                }
            ),
            TelegramRetryDecision::RetryAfterMs(7000)
        );
        assert_eq!(
            decide_telegram_retry(
                1,
                3,
                &TelegramAttemptFailure::RateLimited {
                    retry_after_secs: Some(999)
                }
            ),
            TelegramRetryDecision::RetryAfterMs(MAX_RETRY_BACKOFF_MS)
        );
        assert!(matches!(
            decide_telegram_retry(
                1,
                3,
                &TelegramAttemptFailure::AmbiguousPostSend {
                    detail: "read timeout".to_string()
                }
            ),
            TelegramRetryDecision::MarkUncertain(_)
        ));
    }

    #[test]
    fn morning_digest_escapes_html_scrubs_pii_and_respects_4096_char_cap_for_en_and_ru() {
        let long_err = format!(
            "error <script>alert(1)</script> card=4000-0000-0000-0002 {}",
            "x".repeat(5000)
        );
        let report = PrismReport {
            schema: 1,
            status: ReportStatus::Ok,
            project_id: "node-demo".to_string(),
            environment: "production".to_string(),
            scrub_profile: ScrubProfile::Strict,
            active_modules: Vec::new(),
            disabled_modules: Vec::new(),
            hosts: vec![ReportHostSummary {
                id: "workstation-01".to_string(),
                role: "workstation".to_string(),
                availability: HostAvailability::Intermittent,
                health: HostHealthState::Sleeping,
                planned_probe_count: 2,
                fresh_probe_count: 0,
                failing_probe_count: 0,
                stale_probe_count: 0,
                missing_probe_count: 0,
                sleeping_probe_count: 2,
                unknown_probe_count: 0,
            }],
            openobserve: OpenObserveReportSummary {
                enabled: true,
                org: "default".to_string(),
                health: OpenObserveHealthState::Healthy,
                stream_count: 3,
                total_documents: 100,
                streams: Vec::new(),
                alert_count: 0,
                enabled_alert_count: 0,
                alerts: Vec::new(),
                dashboard_count: 0,
                dashboards: Vec::new(),
                recent_error_log_hits: 0,
                firing_alerts: Vec::new(),
                prom_metric_series_count: 4,
                errors: vec![long_err],
                digest_lines: std::iter::once(
                    "detail <script>alert(1)</script> card=4000-0000-0000-0002".to_string(),
                )
                .chain((0..30).map(|idx| format!("metric-detail-{idx}: {}", "y".repeat(180))))
                .collect(),
                digest_warnings: Vec::new(),
                digest_blocks: Vec::new(),
            },
            sentry: SentryReportSummary::disabled(),
            probe_freshness: ProbeFreshnessSummary {
                reference_time_unix_secs: Some(1_797_465_600),
                total_planned: 2,
                fresh: 0,
                failing: 0,
                stale: 0,
                missing: 0,
                sleeping: 2,
                unknown: 0,
                disabled: 0,
                entries: Vec::new(),
            },
        };

        let scrubber = Scrubber::new(ScrubProfile::Strict);
        for locale in [DigestLocale::En, DigestLocale::Ru] {
            let digest = render_morning_digest(
                &report,
                "shared_infra",
                "2026-12-17",
                locale,
                &scrubber,
                &AllowlistProjection::technical_default(),
            );
            assert_eq!(digest.locale, locale);
            assert!(digest.char_count <= TELEGRAM_MAX_MESSAGE_CHARS);
            assert!(digest.text.chars().count() <= TELEGRAM_MAX_MESSAGE_CHARS);
            assert!(digest.truncated);
            assert!(
                digest.text.ends_with(&locale.strings().truncated_suffix),
                "{}",
                digest.text
            );
            assert!(digest.text.contains("workstation-01"), "{}", digest.text);
            assert!(!digest.text.contains('\u{2014}'), "{}", digest.text);
            assert!(!digest.text.contains('\u{2013}'), "{}", digest.text);
            assert!(!digest.text.contains("4000-0000-0000-0002"));
            assert!(!digest.text.contains("<script>"));
        }
    }

    #[test]
    fn digest_never_reports_an_unprobed_always_on_host_as_healthy() {
        use crate::config::PrismConfig;
        use crate::inventory::InventoryDocument;
        use crate::openobserve::{HealthzResponse, PromQueryResponse, PromQuerySeries};
        use crate::report::{OpenObserveSnapshotInput, ReportOptions, evaluate_report_pure};

        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "fleet-demo"
environment = "production"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_env = "OO_TOKEN"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[[probes]]
id = "node-root-fs"
kind = "filesystem"
target = "/"
host_id = "node-01"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();
        let inv = InventoryDocument::parse_json(
            r#"{"schema":1,"hosts":[
                {"id":"node-01","role":"primary","availability":"always_on"},
                {"id":"worker-03","role":"worker","availability":"always_on"}
            ]}"#,
        )
        .unwrap();
        let now = 1_797_465_600_i64;
        let mut metric = BTreeMap::new();
        metric.insert("host_id".to_string(), "node-01".to_string());
        metric.insert("probe_id".to_string(), "node-root-fs".to_string());
        let snapshot = OpenObserveSnapshotInput {
            healthz: Ok(HealthzResponse {
                healthy: true,
                status: "ok".to_string(),
            }),
            streams: Ok(Vec::new()),
            alerts: Ok(Vec::new()),
            dashboards: Ok(Vec::new()),
            error_logs: Vec::new(),
            prom_freshness: Ok(PromQueryResponse {
                status: "success".to_string(),
                result_type: "vector".to_string(),
                result: vec![PromQuerySeries {
                    metric,
                    timestamp_seconds: Some(now - 5),
                    value: (now - 5).to_string(),
                }],
            }),
            prom_failures: None,
            prom_consecutive_failures: None,
            telemetry_freshness: BTreeMap::new(),
        };
        let opts = ReportOptions {
            reference_time_unix_secs: Some(now),
            ..Default::default()
        };
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();

        let digest = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-17",
            DigestLocale::En,
            &Scrubber::new(ScrubProfile::Strict),
            &AllowlistProjection::technical_default(),
        );
        assert!(
            digest.text.contains("Status: <b>Issues detected</b>"),
            "{}",
            digest.text
        );
        assert!(!digest.text.contains("All clear"), "{}", digest.text);
        assert!(!digest.text.contains('\u{2014}'), "{}", digest.text);
        assert!(
            digest.text.contains("Servers: 1 of 2 healthy"),
            "{}",
            digest.text
        );
        assert!(
            digest.text.contains("Unmonitored servers: worker-03"),
            "{}",
            digest.text
        );
        assert!(
            digest.text.contains("Disks: healthy (1 of 1)"),
            "{}",
            digest.text
        );
    }

    #[test]
    fn digest_honestly_reports_sentry_alerts_units_and_sleeping_hosts() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let projection = AllowlistProjection::technical_default();

        let clean_report = PrismReport {
            schema: 1,
            status: ReportStatus::Ok,
            project_id: "fleet-demo".to_string(),
            environment: "production".to_string(),
            scrub_profile: ScrubProfile::SecretsDefault,
            active_modules: Vec::new(),
            disabled_modules: Vec::new(),
            hosts: vec![
                ReportHostSummary {
                    id: "node-01".to_string(),
                    role: "primary".to_string(),
                    availability: HostAvailability::AlwaysOn,
                    health: HostHealthState::Healthy,
                    planned_probe_count: 2,
                    fresh_probe_count: 2,
                    failing_probe_count: 0,
                    stale_probe_count: 0,
                    missing_probe_count: 0,
                    sleeping_probe_count: 0,
                    unknown_probe_count: 0,
                },
                ReportHostSummary {
                    id: "workstation-01".to_string(),
                    role: "workstation".to_string(),
                    availability: HostAvailability::Intermittent,
                    health: HostHealthState::Sleeping,
                    planned_probe_count: 1,
                    fresh_probe_count: 0,
                    failing_probe_count: 0,
                    stale_probe_count: 0,
                    missing_probe_count: 0,
                    sleeping_probe_count: 1,
                    unknown_probe_count: 0,
                },
            ],
            openobserve: OpenObserveReportSummary {
                enabled: true,
                org: "default".to_string(),
                health: OpenObserveHealthState::Healthy,
                stream_count: 3,
                total_documents: 1000,
                streams: Vec::new(),
                alert_count: 1,
                enabled_alert_count: 1,
                alerts: Vec::new(),
                dashboard_count: 1,
                dashboards: Vec::new(),
                recent_error_log_hits: 0,
                firing_alerts: Vec::new(),
                prom_metric_series_count: 2,
                errors: Vec::new(),
                digest_lines: Vec::new(),
                digest_warnings: Vec::new(),
                digest_blocks: Vec::new(),
            },
            sentry: SentryReportSummary {
                enabled: true,
                org: Some("demo-org".to_string()),
                project: Some("demo-app".to_string()),
                projects: Vec::new(),
                unresolved_issue_count: 0,
                new_24h_issue_count: 0,
                active_24h_issue_count: 0,
                unresolved_issues: Vec::new(),
                sampled_event_count: 0,
                correlated_incident_count: 0,
                uncorrelated_event_count: 0,
                rate_limited: false,
                errors: Vec::new(),
            },
            probe_freshness: ProbeFreshnessSummary {
                reference_time_unix_secs: Some(1_797_465_600),
                total_planned: 3,
                fresh: 2,
                failing: 0,
                stale: 0,
                missing: 0,
                sleeping: 1,
                unknown: 0,
                disabled: 0,
                entries: vec![
                    ProbeFreshnessEntry {
                        host_id: "node-01".to_string(),
                        probe_id: "data-fs".to_string(),
                        module: ModuleId::HostProbes,
                        kind: ProbeKind::Filesystem,
                        interval_seconds: 60,
                        state: ProbeFreshnessState::Fresh,
                        last_seen_unix_secs: Some(1_797_465_590),
                        lag_seconds: Some(10),
                        last_failure_unix_secs: None,
                        consecutive_failures: 0,
                    },
                    ProbeFreshnessEntry {
                        host_id: "node-01".to_string(),
                        probe_id: "api-svc".to_string(),
                        module: ModuleId::Systemd,
                        kind: ProbeKind::SystemdStatus,
                        interval_seconds: 60,
                        state: ProbeFreshnessState::Fresh,
                        last_seen_unix_secs: Some(1_797_465_590),
                        lag_seconds: Some(10),
                        last_failure_unix_secs: None,
                        consecutive_failures: 0,
                    },
                    ProbeFreshnessEntry {
                        host_id: "workstation-01".to_string(),
                        probe_id: "host-telemetry".to_string(),
                        module: ModuleId::OpenObserve,
                        kind: ProbeKind::Telemetry,
                        interval_seconds: 60,
                        state: ProbeFreshnessState::Sleeping,
                        last_seen_unix_secs: None,
                        lag_seconds: None,
                        last_failure_unix_secs: None,
                        consecutive_failures: 0,
                    },
                ],
            },
        };

        let clean = render_morning_digest(
            &clean_report,
            "shared_infra",
            "2026-12-21",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert_eq!(clean.report_status, ReportStatus::Ok);
        assert!(
            clean.text.contains("Status: <b>All clear</b>"),
            "{}",
            clean.text
        );
        assert!(
            clean.text.contains("Servers: 1 of 1 healthy"),
            "{}",
            clean.text
        );
        assert!(
            clean
                .text
                .contains("Intermittent hosts: sleeping 1 (normal: workstation-01)"),
            "{}",
            clean.text
        );
        assert!(
            clean.text.contains("Disks: healthy (1 of 1)"),
            "{}",
            clean.text
        );
        assert!(
            clean
                .text
                .contains("Checks and probes: healthy (2 active, 1 sleeping)"),
            "{}",
            clean.text
        );
        assert!(!clean.text.contains('\u{2014}'), "{}", clean.text);
        assert!(!clean.text.contains('\u{2013}'), "{}", clean.text);

        // Russian locale produces localized status and zero long dashes.
        let clean_ru = render_morning_digest(
            &clean_report,
            "shared_infra",
            "2026-12-21",
            DigestLocale::Ru,
            &scrubber,
            &projection,
        );
        assert!(
            clean_ru
                .text
                .contains(&DigestLocale::Ru.strings().status_ok),
            "{}",
            clean_ru.text
        );
        assert!(!clean_ru.text.contains('\u{2014}'), "{}", clean_ru.text);

        let mut broken = clean_report;
        broken.sentry.unresolved_issue_count = 2;
        broken.sentry.unresolved_issues = vec![
            ReportSentryIssueItem {
                project: None,
                id: "1001".to_string(),
                short_id: Some("APP-101".to_string()),
                title: "Database timeout \u{2014} upstream pool exhausted".to_string(),
                level: Some("error".to_string()),
                count: Some("12".to_string()),
            },
            ReportSentryIssueItem {
                project: None,
                id: "1002".to_string(),
                short_id: Some("APP-102".to_string()),
                title: "Worker panic on digest job".to_string(),
                level: Some("error".to_string()),
                count: Some("1".to_string()),
            },
        ];
        broken.openobserve.firing_alerts = vec!["FLEET_HEALTH_ALERT".to_string()];
        broken.openobserve.recent_error_log_hits = 18;
        broken.probe_freshness.fresh = 1;
        broken.probe_freshness.failing = 1;
        broken.probe_freshness.entries[1].state = ProbeFreshnessState::Failing;
        broken.probe_freshness.entries[1].consecutive_failures = 3;

        let problem_digest = render_morning_digest(
            &broken,
            "shared_infra",
            "2026-12-21",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert_eq!(problem_digest.report_status, ReportStatus::Degraded);

        let mut multi = broken.clone();
        multi.sentry.projects = vec!["app".to_string(), "worker".to_string()];
        multi.sentry.unresolved_issues[0].project = Some("app".to_string());
        multi.sentry.unresolved_issues[1].project = Some("worker".to_string());
        multi.sentry.unresolved_issues[1].short_id = None;
        let digest = render_morning_digest(
            &multi,
            "shared_infra",
            "2026-12-21",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert!(digest.text.contains("• [app] APP-101: Database timeout"));
        assert!(digest.text.contains("• [worker] Worker panic"));

        // Unread sources must never look like zero errors in either digest form.
        let mut unread = broken.clone();
        unread.sentry.unresolved_issue_count = 0;
        unread.sentry.unresolved_issues.clear();
        unread.sentry.errors = vec!["HTTP 500".to_string()];
        unread.openobserve.firing_alerts.clear();
        unread.openobserve.recent_error_log_hits = 0;
        unread.openobserve.errors = vec!["error log search failed".to_string()];
        let digest = render_morning_digest(
            &unread,
            "shared_infra",
            "2026-12-21",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert!(!digest.text.contains("clean"), "{}", digest.text);
        assert!(!digest.text.contains("0 unresolved"), "{}", digest.text);
        let names = BTreeMap::from([("node-01".to_string(), "primary server".to_string())]);
        let named =
            crate::telegram_names::with_names(digest, &unread, &names, DigestLocale::En, &scrubber)
                .text;
        assert!(!named.contains(": 0."), "{named}");
        assert_eq!(named.matches("read failed").count(), 3, "{named}");

        assert!(
            problem_digest
                .text
                .contains("Status: <b>Issues detected</b>"),
            "{}",
            problem_digest.text
        );
        assert!(
            !problem_digest.text.contains("All clear"),
            "{}",
            problem_digest.text
        );
        assert!(
            !problem_digest.text.contains('\u{2014}'),
            "{}",
            problem_digest.text
        );
        assert!(
            !problem_digest.text.contains('\u{2013}'),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest
                .text
                .contains("Active alerts: 1 (FLEET_HEALTH_ALERT)"),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest
                .text
                .contains("Error logs in the last hour: 18"),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest.text.contains("Sentry: 2 unresolved issues"),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest
                .text
                .contains("• APP-101: Database timeout - upstream pool exhausted (x12)"),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest
                .text
                .contains("Degraded services: node-01/api-svc"),
            "{}",
            problem_digest.text
        );
        assert!(
            problem_digest
                .text
                .contains("Failing probes: node-01/api-svc (failed x3)"),
            "{}",
            problem_digest.text
        );
    }

    #[test]
    fn digest_renders_utc_snapshot_time_with_fallback_and_sentry_24h_breakdown() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let projection = AllowlistProjection::technical_default();

        assert_eq!(unix_secs_to_utc_hhmm(0), "00:00");
        assert_eq!(unix_secs_to_utc_hhmm(1_797_998_400), "04:00");
        assert_eq!(unix_secs_to_utc_hhmm(1_798_000_380), "04:33");

        let mut report = PrismReport {
            schema: 1,
            status: ReportStatus::Degraded,
            project_id: "fleet-demo".to_string(),
            environment: "production".to_string(),
            scrub_profile: ScrubProfile::SecretsDefault,
            active_modules: Vec::new(),
            disabled_modules: Vec::new(),
            hosts: Vec::new(),
            openobserve: OpenObserveReportSummary {
                enabled: true,
                org: "default".to_string(),
                health: OpenObserveHealthState::Healthy,
                stream_count: 1,
                total_documents: 10,
                streams: Vec::new(),
                alert_count: 0,
                enabled_alert_count: 0,
                alerts: Vec::new(),
                dashboard_count: 0,
                dashboards: Vec::new(),
                recent_error_log_hits: 0,
                firing_alerts: Vec::new(),
                prom_metric_series_count: 0,
                errors: Vec::new(),
                digest_lines: Vec::new(),
                digest_warnings: Vec::new(),
                digest_blocks: Vec::new(),
            },
            sentry: SentryReportSummary {
                enabled: true,
                org: Some("demo-org".to_string()),
                project: Some("demo-app".to_string()),
                projects: Vec::new(),
                unresolved_issue_count: 4,
                new_24h_issue_count: 1,
                active_24h_issue_count: 2,
                unresolved_issues: Vec::new(),
                sampled_event_count: 0,
                correlated_incident_count: 0,
                uncorrelated_event_count: 0,
                rate_limited: false,
                errors: Vec::new(),
            },
            probe_freshness: ProbeFreshnessSummary {
                reference_time_unix_secs: Some(1_798_000_380),
                total_planned: 0,
                fresh: 0,
                failing: 0,
                stale: 0,
                missing: 0,
                sleeping: 0,
                unknown: 0,
                disabled: 0,
                entries: Vec::new(),
            },
        };

        let active = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-23",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert!(
            active
                .text
                .starts_with("<b>Morning digest (2026-12-23 04:33 UTC)</b>"),
            "{}",
            active.text
        );
        assert!(
            active
                .text
                .contains("Sentry: 4 unresolved issues (24h: 1 new, 2 active)"),
            "{}",
            active.text
        );
        assert!(!active.text.contains('\u{2014}') && !active.text.contains('\u{2013}'));
        assert!(active.char_count <= TELEGRAM_MAX_MESSAGE_CHARS);

        report.sentry.unresolved_issue_count = 25;
        report.sentry.new_24h_issue_count = 0;
        report.sentry.active_24h_issue_count = 0;
        report.sentry.errors = vec!["only a part of the unresolved issues was read".to_string()];
        report.probe_freshness.reference_time_unix_secs = None;
        let backlog = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-23",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert!(
            backlog
                .text
                .starts_with("<b>Morning digest (2026-12-23)</b>"),
            "{}",
            backlog.text
        );
        assert!(
            backlog
                .text
                .contains("Sentry: at least 25 unresolved issues (24h: 0 new, 0 active)"),
            "{}",
            backlog.text
        );
        assert!(!backlog.text.contains('\u{2014}') && !backlog.text.contains('\u{2013}'));

        report.probe_freshness.reference_time_unix_secs = Some(0);
        let zero_ts = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-23",
            DigestLocale::En,
            &scrubber,
            &projection,
        );
        assert!(
            zero_ts
                .text
                .starts_with("<b>Morning digest (2026-12-23)</b>"),
            "{}",
            zero_ts.text
        );
    }
}
