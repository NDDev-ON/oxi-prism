//! Async Alert Bridge runtime adapter: durable atomic state file with `File::lock()`,
//! host disk/journald probes, and async OpenObserve/Sentry/Webhook/Stdout sinks.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use oxi_prism_core::alert_bridge::{
    ALERT_BRIDGE_REPORT_SCHEMA, ALERT_BRIDGE_STATE_SCHEMA, AlertBridgeCycleReport,
    AlertBridgeError, AlertBridgeState, AlertReceiveOutcome, DEFAULT_ALERT_BRIDGE_STATE_FILE,
    JournalEntry, MAX_BRIDGE_STATE_BYTES, alert_names, build_stable_alert_fingerprint_with_rules,
    emit_alert_event_json, error_reason_key, extract_alert_code, short_sha256,
    should_ignore_journal_message_with_extra, should_ignore_journal_unit, unit_matches_any_pattern,
    validate_issue_ingest_receipt,
};
use oxi_prism_core::config::{AlertBridgeFingerprintRule, AlertBridgeModuleConfig, PrismConfig};
use oxi_prism_core::openobserve::{DEFAULT_CONNECT_TIMEOUT, format_scrubbed_excerpt};
use oxi_prism_core::ports::{OpenObservePort, SentryReadPort};
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::secrets::SecretSource;
use oxi_prism_core::sentry_sink::{CronCheckInStatus, ParsedDsn, SentryEnvelopeBuilder};
use oxi_prism_core::strict_json::parse_strict_json;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Value, json};
use tokio::process::Command;

use crate::clock::SystemClock;
use crate::fs::{acquire_exclusive_lock, atomic_write_private};
use crate::http_client::{
    build_hardened_async_client_with_extra_ca_der, read_bounded_response_bytes,
};
use crate::journal::{JournalRead, Position, parse_cursor_realtime_secs, read_journal};
use crate::openobserve::AsyncOpenObserveClient;
use crate::secrets::{load_ca_certs_from_file_env, load_secret_with_env};
use crate::sentry_read::AsyncSentryReadClient;
use crate::sentry_sink::{AsyncSentryForwarder, AsyncSentryForwarderConfig};

const DEDUP_WINDOW_SECONDS: u64 = 3600;
/// Alerts that a check writes at every round as long as the trouble lasts.
const REPEATED_ALERT_SUFFIX: &str = "_ALERT";
/// No report for this long means the trouble is over. The checks run every minute.
const REPORT_QUIET_SECS: u64 = 600;
/// More names than this in one round are told in one message.
const MAX_SINGLE_NAMES: usize = 5;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const SINK_OPENOBSERVE: &str = "openobserve";
const SINK_WEBHOOK: &str = "webhook";
const SINK_SENTRY: &str = "sentry";

#[derive(Debug, Clone)]
struct SinkFailure {
    sink: &'static str,
    reason: String,
}

/// Outcome of one independent delivery attempt across all enabled sinks.
#[derive(Debug, Default)]
struct SinkDispatch {
    stdout_events: Vec<String>,
    webhook_events: usize,
    sentry_events: usize,
    failures: Vec<SinkFailure>,
}

impl SinkDispatch {
    fn failure_summary(&self) -> Option<String> {
        if self.failures.is_empty() {
            return None;
        }
        Some(
            self.failures
                .iter()
                .map(|f| format!("{} sink: {}", f.sink, f.reason))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }
}

pub struct AsyncAlertBridge {
    prism_config: PrismConfig,
    bridge_config: AlertBridgeModuleConfig,
    state: AlertBridgeState,
    state_path: PathBuf,
    scrubber: Scrubber,
}

/// The open issues after a list was read. An issue that is missing in a list that was cut off is
/// not resolved.
fn still_open(
    mut listed: BTreeSet<String>,
    known: &BTreeSet<String>,
    complete: bool,
) -> BTreeSet<String> {
    if !complete {
        listed.extend(known.iter().cloned());
    }
    listed
}

impl AsyncAlertBridge {
    pub fn load(
        config: &PrismConfig,
        state_override: Option<&Path>,
    ) -> Result<Self, AlertBridgeError> {
        if !config.modules.alert_bridge.enabled {
            return Err(AlertBridgeError::ModuleDisabled);
        }
        let scrubber = config.scrubber()?;
        let state_path = state_override
            .map(PathBuf::from)
            .or_else(|| {
                config
                    .modules
                    .alert_bridge
                    .state_file
                    .as_deref()
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from(DEFAULT_ALERT_BRIDGE_STATE_FILE));
        let mut state = load_state_file(&state_path)?;
        // Bind legacy numeric keys once. Later config reordering must never reassign them.
        if config.modules.alert_bridge.sources.sentry.enabled
            && state.primary_sentry_project.is_none()
        {
            state.primary_sentry_project = config
                .modules
                .sentry
                .api
                .primary_project()
                .map(str::to_owned);
        }
        Ok(Self {
            prism_config: config.clone(),
            bridge_config: config.modules.alert_bridge.clone(),
            state,
            state_path,
            scrubber,
        })
    }

    pub fn state(&self) -> &AlertBridgeState {
        &self.state
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    /// Receive parsed alert webhook rows and deliver through configured async sinks.
    pub async fn deliver_received_rows<F>(
        &mut self,
        rows: Vec<Value>,
        now_unix_secs: u64,
        env_lookup: F,
    ) -> Result<AlertReceiveOutcome, AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let received = rows.len();
        let mut deduplicated = 0usize;
        let mut rate_limited = 0usize;
        let mut staged: Vec<(String, Value)> = Vec::new();

        let mut working_state = self.state.clone();
        working_state.prune_windows(now_unix_secs, DEDUP_WINDOW_SECONDS);

        for row in rows {
            let sig = row
                .get("signature")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| short_sha256(&serde_json::to_string(&row).unwrap_or_default()));
            if working_state.is_duplicate(&sig, now_unix_secs, DEDUP_WINDOW_SECONDS) {
                deduplicated += 1;
                continue;
            }
            if working_state
                .remaining_hourly_budget(self.bridge_config.max_events_per_hour, now_unix_secs)
                == 0
            {
                rate_limited += 1;
                continue;
            }
            working_state
                .recent_signatures
                .insert(sig.clone(), now_unix_secs);
            working_state.hourly_error_timestamps.push(now_unix_secs);
            staged.push((sig, row));
        }

        if staged.is_empty() {
            return Ok(AlertReceiveOutcome {
                received,
                forwarded: 0,
                deduplicated,
                rate_limited,
                webhook_events: 0,
                sentry_events: 0,
                stdout_events: Vec::new(),
            });
        }

        let payload_rows: Vec<Value> = staged.iter().map(|(_, r)| r.clone()).collect();
        let dispatch = self
            .dispatch_to_sinks(&payload_rows, &working_state, now_unix_secs, &env_lookup)
            .await;
        if let Some(reason) = dispatch.failure_summary() {
            if dispatch.sentry_events != 0 {
                // A remote acknowledgement cannot be rolled back with the source cursor.
                // Preserve only the consumed Sentry budget; undelivered rows can still retry.
                let mut accepted_state = self.state.clone();
                accepted_state.prune_windows(now_unix_secs, DEDUP_WINDOW_SECONDS);
                for _ in 0..dispatch.sentry_events {
                    accepted_state
                        .sentry_sink_hourly_timestamps
                        .push(now_unix_secs);
                }
                accepted_state.schema = ALERT_BRIDGE_STATE_SCHEMA;
                save_state_file_locked(&self.state_path, &accepted_state)?;
                self.state = accepted_state;
            }
            return Err(AlertBridgeError::SinkDelivery { reason });
        }
        let SinkDispatch {
            stdout_events,
            webhook_events,
            sentry_events,
            ..
        } = dispatch;

        for _ in 0..sentry_events {
            working_state
                .sentry_sink_hourly_timestamps
                .push(now_unix_secs);
        }
        working_state.schema = ALERT_BRIDGE_STATE_SCHEMA;
        working_state.last_success_unix_secs = Some(now_unix_secs);
        save_state_file_locked(&self.state_path, &working_state)?;
        self.state = working_state;

        Ok(AlertReceiveOutcome {
            received,
            forwarded: payload_rows.len(),
            deduplicated,
            rate_limited,
            webhook_events,
            sentry_events,
            stdout_events,
        })
    }

    /// Execute one full polling + sink forwarding cycle asynchronously.
    pub async fn run_cycle<F>(
        &mut self,
        sentry_client: Option<&AsyncSentryReadClient>,
        openobserve_client: Option<&AsyncOpenObserveClient>,
        env_lookup: F,
    ) -> Result<AlertBridgeCycleReport, AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let now = SystemClock::current_unix_secs();
        // Keep the real source results: a failed `df`/`journalctl` must surface, never vanish.
        let mut disk_samples: Vec<(String, Result<f64, String>)> = Vec::new();
        let mut journal_result = JournalRead::default();
        if self.bridge_config.sources.host.enabled {
            for mount in &self.bridge_config.sources.host.disk_mounts {
                disk_samples.push((
                    mount.path.clone(),
                    probe_disk_usage_percent(&mount.path).await,
                ));
            }
            if self.bridge_config.sources.host.journald {
                let position = Position {
                    cursor: self.state.journal_cursor.clone(),
                    read_until: effective_journal_poll_unix_secs(&self.state),
                };
                journal_result = read_journal(position, now).await;
            }
        }
        self.run_cycle_internal(
            sentry_client,
            openobserve_client,
            now,
            env_lookup,
            |path| {
                disk_samples
                    .iter()
                    .find(|(p, _)| p == path)
                    .map(|(_, result)| result.clone())
                    .unwrap_or_else(|| Err("disk probe unavailable".to_string()))
            },
            |_cursor, _limit| journal_result.clone(),
        )
        .await
    }

    /// Execute one polling + sink forwarding cycle with injectable clock and host probes.
    pub async fn run_cycle_with_env_and_probes<F, D, J>(
        &mut self,
        sentry_client: Option<&AsyncSentryReadClient>,
        openobserve_client: Option<&AsyncOpenObserveClient>,
        now: u64,
        env_lookup: F,
        disk_probe: D,
        journal_probe: J,
    ) -> Result<AlertBridgeCycleReport, AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
        D: Fn(&str) -> Result<f64, String>,
        J: Fn(Option<&str>, usize) -> Result<Vec<JournalEntry>, String>,
    {
        self.run_cycle_internal(
            sentry_client,
            openobserve_client,
            now,
            env_lookup,
            disk_probe,
            |cursor, limit| match journal_probe(cursor, limit) {
                Ok(entries) => JournalRead {
                    position: Position {
                        cursor: entries.iter().rev().find_map(|entry| entry.cursor.clone()),
                        read_until: Some(now),
                    },
                    entries,
                    error: None,
                },
                Err(error) => JournalRead {
                    error: Some(error),
                    ..JournalRead::default()
                },
            },
        )
        .await
    }

    async fn run_cycle_internal<F, D, J>(
        &mut self,
        sentry_client: Option<&AsyncSentryReadClient>,
        openobserve_client: Option<&AsyncOpenObserveClient>,
        now: u64,
        env_lookup: F,
        disk_probe: D,
        journal_probe: J,
    ) -> Result<AlertBridgeCycleReport, AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
        D: Fn(&str) -> Result<f64, String>,
        J: Fn(Option<&str>, usize) -> JournalRead,
    {
        let started = std::time::Instant::now();
        let mut working_state = self.state.clone();
        working_state.prune_windows(now, DEDUP_WINDOW_SECONDS);

        let mut rows: Vec<Value> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut observed_unresolved = 0usize;
        let mut pushed_observations = 0usize;
        let mut pushed_resolutions = 0usize;
        let mut host_alerts = 0usize;

        // Build optional Sentry forwarder upfront so Cron check-ins bracket the cycle cleanly.
        let mut sentry_unavailable: Option<String> = None;
        let sentry_forwarder = if self.bridge_config.sinks.sentry.enabled {
            match self.build_sentry_forwarder(&env_lookup) {
                Ok(fwd) => Some(fwd),
                Err(err) => {
                    // Reported below as a Sentry sink failure (cycle error plus `sink.failed` row),
                    // even on a quiet cycle with no rows.
                    sentry_unavailable = Some(self.scrubber.scrub_text(&err.to_string()));
                    None
                }
            }
        } else {
            None
        };
        let cron_checkin_id = if let (Some(fwd), Some(slug)) = (
            sentry_forwarder.as_ref(),
            self.bridge_config.sinks.sentry.cron_monitor_slug.as_deref(),
        ) {
            let cid = SentryEnvelopeBuilder::new_check_in_id(slug, now);
            if let Err(err) = fwd
                .send_cron_checkin(
                    &cid,
                    slug,
                    CronCheckInStatus::InProgress,
                    self.bridge_config.interval_seconds,
                    None,
                    now,
                )
                .await
            {
                errors.push(self.scrubber.scrub_text(&err.to_string()));
            }
            Some((cid, slug.to_string()))
        } else {
            None
        };

        // 1. Optional Sentry unresolved issues & issue events source
        let mut reconciliation_pending_ids = BTreeSet::new();
        let mut staged_events = 0usize;

        if self.bridge_config.sources.sentry.enabled {
            let want_unresolved = self.bridge_config.sources.sentry.unresolved_issues;
            let want_events = self.bridge_config.sources.sentry.issue_events;
            if (want_unresolved || want_events)
                && let Some(primary) = sentry_client
            {
                let projects = self.prism_config.modules.sentry.api.effective_projects();
                let mut pages = primary.project_issues(projects);
                while let Some((sentry, result)) = pages.next().await {
                    let project = sentry.project();
                    let page = match result {
                        Ok(page) => page,
                        Err(err) => {
                            // Leave this project's open, pending and synced keys intact.
                            errors.push(
                                self.scrubber
                                    .scrub_text(&format!("sentry source {project}: {err}")),
                            );
                            continue;
                        }
                    };
                    observed_unresolved += page.issues.len();
                    if page.rate_limit.rate_limited {
                        errors.push(
                            self.scrubber
                                .scrub_text(&format!("sentry source {project}: rate limited")),
                        );
                    }
                    // IDs are numeric and validated slugs never contain a colon.
                    let legacy = working_state.primary_sentry_project.as_deref() == Some(project);
                    let prefix = if legacy {
                        String::new()
                    } else {
                        format!("{project}:")
                    };
                    if want_unresolved {
                        let known_ids: BTreeSet<_> = working_state
                            .open_issue_ids
                            .iter()
                            .chain(working_state.synced_issues.keys())
                            .chain(&working_state.pending_issue_ids)
                            .filter(|key| {
                                if legacy {
                                    !key.contains(':')
                                } else {
                                    key.starts_with(&prefix)
                                }
                            })
                            .cloned()
                            .collect();
                        let mut current_ids = BTreeSet::new();

                        for issue in &page.issues {
                            let key = format!("{prefix}{}", issue.id);
                            current_ids.insert(key.clone());
                            let marker = format!(
                                "{}|{}|{}",
                                issue.last_seen.as_deref().unwrap_or(""),
                                issue.count.as_deref().unwrap_or(""),
                                issue.status
                            );
                            let unchanged = working_state.synced_issues.get(&key) == Some(&marker)
                                && !working_state.pending_issue_ids.contains(&key);
                            if !unchanged {
                                rows.push(json!({
                                    "timestamp": now,
                                    "severity": "ERROR",
                                    "event.name": "sentry.issue.observed",
                                    "service.name": sentry.project(),
                                    "project": self.prism_config.project.id,
                                    "host.name": self.bridge_config.host_name,
                                    "sentry.org": sentry.org(),
                                    "sentry.project": sentry.project(),
                                    "sentry.issue_id": issue.id,
                                    "sentry.short_id": issue.short_id,
                                    "sentry.level": issue.level,
                                    "sentry.status": issue.status,
                                    "sentry.count": issue.count,
                                    "sentry.first_seen": issue.first_seen,
                                    "sentry.last_seen": issue.last_seen,
                                    "sentry.permalink": issue.permalink,
                                    "message": self.scrubber.scrub_text(&issue.title),
                                    "metadata": self.scrubber.scrub_json(&issue.metadata),
                                    "signature": format!("sentry-issue:{project}:{}", issue.id),
                                }));
                                working_state.pending_issue_ids.remove(&key);
                                working_state.synced_issues.insert(key.clone(), marker);
                                reconciliation_pending_ids.insert(key);
                                pushed_observations += 1;
                            }
                        }
                        let complete = !page.truncated_by_limit && !page.rate_limit.rate_limited;
                        let current_ids = still_open(current_ids, &known_ids, complete);
                        for key in known_ids.difference(&current_ids) {
                            let resolved_id = &key[prefix.len()..];
                            rows.push(json!({
                                "timestamp": now,
                                "severity": "INFO",
                                "event.name": "sentry.issue.resolved",
                                "service.name": sentry.project(),
                                "project": self.prism_config.project.id,
                                "host.name": self.bridge_config.host_name,
                                "sentry.org": sentry.org(),
                                "sentry.project": sentry.project(),
                                "sentry.issue_id": resolved_id,
                                "sentry.status": "resolved",
                                "message": format!("Sentry issue {resolved_id} resolved"),
                                "signature": format!("sentry-issue:{project}:{resolved_id}"),
                            }));
                            working_state.open_issue_ids.remove(key);
                            working_state.synced_issues.remove(key);
                            working_state.pending_issue_ids.remove(key);
                            reconciliation_pending_ids.insert(key.clone());
                            pushed_resolutions += 1;
                        }
                        working_state.open_issue_ids.extend(current_ids);
                    }

                    if want_events {
                        for issue in &page.issues {
                            if staged_events >= 100 {
                                break;
                            }
                            match sentry.list_issue_events(&issue.id, 10).await {
                                Ok(events) => {
                                    for ev in events {
                                        if staged_events >= 100 {
                                            break;
                                        }
                                        let sig = format!("sentry-event:{prefix}{}", ev.event_id);
                                        if !working_state.is_duplicate(
                                            &sig,
                                            now,
                                            DEDUP_WINDOW_SECONDS,
                                        ) && working_state.remaining_hourly_budget(
                                            self.bridge_config.max_events_per_hour,
                                            now,
                                        ) > 0
                                        {
                                            working_state
                                                .recent_signatures
                                                .insert(sig.clone(), now);
                                            working_state.hourly_error_timestamps.push(now);
                                            staged_events += 1;
                                            pushed_observations += 1;
                                            let sev = ev
                                                .level
                                                .as_deref()
                                                .unwrap_or("ERROR")
                                                .to_ascii_uppercase();
                                            rows.push(json!({
                                                "timestamp": now,
                                                "severity": sev,
                                                "event.name": "sentry.issue.event",
                                                "service.name": sentry.project(),
                                                "project": self.prism_config.project.id,
                                                "host.name": self.bridge_config.host_name,
                                                "sentry.org": sentry.org(),
                                                "sentry.project": sentry.project(),
                                                "sentry.issue_id": ev
                                                    .issue_id
                                                    .as_deref()
                                                    .unwrap_or(issue.id.as_str()),
                                                "sentry.event_id": ev.event_id,
                                                "sentry.release": ev.release,
                                                "sentry.trace_id": ev.trace_id,
                                                "sentry.span_id": ev.span_id,
                                                "sentry.level": ev.level,
                                                "sentry.timestamp": ev.timestamp,
                                                "fingerprint": ev.fingerprint,
                                                "tags": ev.tags,
                                                "signature": sig,
                                                "message": self.scrubber.scrub_text(&ev.message),
                                            }));
                                        }
                                    }
                                }
                                Err(err) => {
                                    errors.push(self.scrubber.scrub_text(&format!(
                                        "sentry {project} issue {} events sync failed: {err}",
                                        issue.id
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Optional OpenObserve health source
        if self.bridge_config.sources.openobserve_health
            && let Some(oo) = openobserve_client
        {
            let trouble = match oo.healthz().await {
                Ok(h) if h.healthy => None,
                Ok(h) => Some((
                    "openobserve.unhealthy",
                    format!("OpenObserve healthz returned {}", h.status),
                )),
                Err(err) => Some((
                    "openobserve.unreachable",
                    self.scrubber
                        .scrub_text(&format!("OpenObserve unreachable: {err}")),
                )),
            };
            const SIGNATURE: &str = "openobserve-unhealthy";
            if let Some((event, reason)) = trouble {
                if let Some(duration) = working_state.trouble_to_tell(SIGNATURE, now) {
                    let message = if duration == 0 {
                        reason
                    } else {
                        format!("{reason}, for {}", duration_text(duration))
                    };
                    rows.push(self.host_row(
                        event,
                        "CRITICAL",
                        "openobserve",
                        &message,
                        SIGNATURE,
                        now,
                    ));
                    host_alerts += 1;
                }
            } else if let Some(duration) = working_state.trouble_is_over(SIGNATURE, now) {
                let message = format!(
                    "OpenObserve answers again after {}",
                    duration_text(duration)
                );
                rows.push(self.host_row(
                    "openobserve.recovered",
                    "INFO",
                    "openobserve",
                    &message,
                    SIGNATURE,
                    now,
                ));
                host_alerts += 1;
            }
        }

        // 3. Optional host disk + journald source
        if self.bridge_config.sources.host.enabled {
            let host_cfg = &self.bridge_config.sources.host;
            for mount in &host_cfg.disk_mounts {
                let pct = match disk_probe(&mount.path) {
                    Ok(pct) => {
                        host_alerts += self.push_source_is_back(
                            &mut rows,
                            &mut working_state,
                            &format!("disk:{}", mount.label),
                            now,
                        );
                        pct
                    }
                    Err(err) => {
                        host_alerts += self.push_source_unavailable(
                            &mut rows,
                            &mut errors,
                            &mut working_state,
                            &format!("disk:{}", mount.label),
                            &err,
                            now,
                        );
                        continue;
                    }
                };
                if pct >= host_cfg.disk_warn_percent {
                    let (sev, event_name) = if pct >= host_cfg.disk_crit_percent {
                        ("CRITICAL", "host.disk.critical")
                    } else {
                        ("WARN", "host.disk.warning")
                    };
                    let sig = format!("disk:{}:{sev}", mount.label);
                    if !working_state.is_duplicate(&sig, now, DEDUP_WINDOW_SECONDS) {
                        working_state.recent_signatures.insert(sig.clone(), now);
                        host_alerts += 1;
                        let mut row = json!({
                            "timestamp": now,
                            "severity": sev,
                            "event.name": event_name,
                            "host.name": self.bridge_config.host_name,
                            "mount": mount.label,
                            "message": format!("Mount {} usage {:.1}%", mount.label, pct),
                            "signature": sig,
                        });
                        attach_stable_fingerprint(
                            &mut row,
                            &self.bridge_config.host_name,
                            &self.scrubber,
                            &self.bridge_config.fingerprint_rules,
                        );
                        rows.push(row);
                    }
                }
            }
            let journal = if host_cfg.journald {
                journal_probe(working_state.journal_cursor.as_deref(), 200)
            } else {
                JournalRead::default()
            };
            // The position moves only over what was read, also when the read stopped in the middle.
            if journal.position.cursor.is_some() {
                working_state.journal_cursor = journal.position.cursor;
            }
            if journal.position.read_until.is_some() {
                working_state.last_journal_poll_unix_secs = journal.position.read_until;
            }
            match &journal.error {
                Some(reason) => {
                    host_alerts += self.push_source_unavailable(
                        &mut rows,
                        &mut errors,
                        &mut working_state,
                        "journald",
                        reason,
                        now,
                    );
                }
                None if host_cfg.journald => {
                    host_alerts +=
                        self.push_source_is_back(&mut rows, &mut working_state, "journald", now);
                }
                None => {}
            }
            for entry in journal.entries {
                if should_ignore_journal_unit(&entry.unit, &host_cfg.ignore_units)
                    || should_ignore_journal_message_with_extra(
                        &entry.message,
                        &host_cfg.ignore_messages,
                    )
                    || is_prism_self_journal_entry(
                        &entry.unit,
                        &entry.message,
                        &host_cfg.self_units,
                    )
                {
                    continue;
                }
                let scrubbed_message = self.scrubber.scrub_text(&entry.message);
                let mut row = json!({
                    "timestamp": now,
                    "severity": "ERROR",
                    "event.name": "host.journald.error",
                    "host.name": self.bridge_config.host_name,
                    "systemd.unit": entry.unit,
                    "journal.priority": entry.priority,
                    "message": scrubbed_message,
                });
                let fp = build_stable_alert_fingerprint_with_rules(
                    &row,
                    &self.bridge_config.host_name,
                    &self.scrubber,
                    &self.bridge_config.fingerprint_rules,
                );
                let sig = format!("journal:{}", short_sha256(&fp.join("|")));
                // A check that finds the same trouble every minute writes the same line every minute.
                let repeated = extract_alert_code(&scrubbed_message)
                    .filter(|code| code.ends_with(REPEATED_ALERT_SUFFIX));
                if let Some(code) = &repeated {
                    let seen = entry
                        .cursor
                        .as_deref()
                        .and_then(parse_cursor_realtime_secs)
                        .unwrap_or(now);
                    let to_tell = names_to_tell(
                        &mut working_state,
                        &sig,
                        code,
                        alert_names(code, &entry.message, &self.scrubber),
                        seen,
                        now,
                    );
                    if to_tell.is_empty() {
                        continue;
                    }
                    if working_state.is_duplicate(&sig, now, DEDUP_WINDOW_SECONDS) {
                        // Sentry has the alert. All other places hear of the new name at once.
                        for message in in_one_message_when_many(code, to_tell) {
                            let mut row = self.host_row(
                                "host.journald.error",
                                "ERROR",
                                "journald",
                                &message,
                                &sig,
                                now,
                            );
                            row["known_to_sentry"] = json!(true);
                            rows.push(row);
                            host_alerts += 1;
                        }
                        continue;
                    }
                    let lasts = to_tell
                        .iter()
                        .filter(|told| told.duration >= 60)
                        .map(ToldName::lasting)
                        .collect::<Vec<_>>();
                    if !lasts.is_empty() {
                        row["message"] =
                            json!(format!("{scrubbed_message} ({})", lasts.join(", ")));
                    }
                }
                // An error of a known activity with a new reason: Sentry has the alert, the others
                // hear of the reason.
                let reason_sig = extract_alert_code(&scrubbed_message)
                    .filter(|_| repeated.is_none())
                    .and_then(|code| error_reason_key(&code, &entry.message, &self.scrubber))
                    .map(|reason| format!("{sig}:{reason}"));
                let mut sig = sig;
                if working_state.is_duplicate(&sig, now, DEDUP_WINDOW_SECONDS) {
                    match &reason_sig {
                        Some(reason)
                            if !working_state.is_duplicate(reason, now, DEDUP_WINDOW_SECONDS) =>
                        {
                            row["known_to_sentry"] = json!(true);
                            sig.clone_from(reason);
                        }
                        _ => continue,
                    }
                }
                // Its names count as told now, so the limit must not hold a repeated alert back.
                let limit = self.bridge_config.max_events_per_hour;
                if repeated.is_none() && !working_state.may_forward(&entry.unit, limit, now) {
                    working_state.alerts_over_limit += 1;
                    *working_state
                        .over_limit_by_unit
                        .entry(entry.unit)
                        .or_default() += 1;
                } else {
                    if let Some(reason) = reason_sig {
                        working_state.recent_signatures.insert(reason, now);
                    }
                    working_state.recent_signatures.insert(sig.clone(), now);
                    working_state.hourly_error_timestamps.push(now);
                    working_state
                        .hourly_by_unit
                        .entry(entry.unit)
                        .or_default()
                        .push(now);
                    host_alerts += 1;
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert("signature".to_string(), Value::String(sig));
                        obj.insert(
                            "fingerprint".to_string(),
                            Value::Array(fp.into_iter().map(Value::String).collect()),
                        );
                    }
                    rows.push(row);
                }
            }
        }

        // Only what was read can show that the reports stopped.
        if let Some(read_until) = working_state.last_journal_poll_unix_secs {
            let stopped: Vec<ToldName> = working_state
                .reports_that_stopped(read_until, REPORT_QUIET_SECS)
                .into_iter()
                .map(|(_, name, duration)| ToldName {
                    name,
                    reason: None,
                    duration,
                })
                .collect();
            let messages = if stopped.len() > MAX_SINGLE_NAMES {
                let all: Vec<String> = stopped.iter().map(ToldName::lasting).collect();
                vec![format!(
                    "{} troubles are over: {}",
                    stopped.len(),
                    all.join(", ")
                )]
            } else {
                stopped
                    .iter()
                    .map(|over| {
                        format!(
                            "{} is over after {}",
                            over.name,
                            duration_text(over.duration)
                        )
                    })
                    .collect()
            };
            for message in messages {
                rows.push(self.host_row(
                    "host.trouble.over",
                    "INFO",
                    "journald",
                    &message,
                    "trouble-over",
                    now,
                ));
                host_alerts += 1;
            }
        }
        host_alerts += self.push_alerts_over_limit(&mut rows, &mut working_state, now);

        // Persist pending Sentry reconciliation IDs before sink delivery for crash safety.
        if !reconciliation_pending_ids.is_empty() {
            // The reconciled working copy only commits after successful delivery.
            self.state
                .pending_issue_ids
                .extend(reconciliation_pending_ids);
            self.state.schema = ALERT_BRIDGE_STATE_SCHEMA;
            save_state_file_locked(&self.state_path, &self.state)?;
        }

        let mut stdout_events = Vec::new();
        let mut webhook_events = 0usize;
        let mut sentry_events = 0usize;

        let mut sink_failed = false;
        if !rows.is_empty() || sentry_unavailable.is_some() {
            let dispatch = self
                .dispatch_to_sinks_with_forwarder(
                    &rows,
                    &working_state,
                    now,
                    &env_lookup,
                    sentry_forwarder.as_ref(),
                    sentry_unavailable.as_deref(),
                )
                .await;
            stdout_events = dispatch.stdout_events;
            webhook_events = dispatch.webhook_events;
            sentry_events = dispatch.sentry_events;
            for _ in 0..sentry_events {
                working_state.sentry_sink_hourly_timestamps.push(now);
            }
            if !dispatch.failures.is_empty() {
                // Undelivered rows (journal cursor, Sentry reconciliation) retry next cycle; a sink
                // failure on a quiet cycle leaves nothing undelivered, so state still persists.
                sink_failed = !rows.is_empty();
                pushed_observations = 0;
                pushed_resolutions = 0;
                for failure in &dispatch.failures {
                    errors.push(format!("{} sink: {}", failure.sink, failure.reason));
                }
            }
        }

        if let (Some(fwd), Some((cid, slug))) = (sentry_forwarder.as_ref(), cron_checkin_id) {
            let status = if errors.is_empty() {
                CronCheckInStatus::Ok
            } else {
                CronCheckInStatus::Error
            };
            let _ = fwd
                .send_cron_checkin(
                    &cid,
                    &slug,
                    status,
                    self.bridge_config.interval_seconds,
                    Some(started.elapsed().as_secs_f64()),
                    now,
                )
                .await;
        }

        // Persist the journal cursor and dedup windows whenever every sink accepted the rows, so a
        // persistently failing source does not replay old rows each cycle; only an error-free
        // cycle counts as a success.
        if !sink_failed {
            working_state.schema = ALERT_BRIDGE_STATE_SCHEMA;
            if errors.is_empty() {
                working_state.last_success_unix_secs = Some(now);
            }
            save_state_file_locked(&self.state_path, &working_state)?;
            self.state = working_state;
        } else if sentry_events + webhook_events > 0 {
            // One sink is down but another one took the rows: do not tell the same trouble again
            // in every cycle. The position in the journal stays, so nothing is lost for the rest.
            self.state.open_troubles = working_state.open_troubles;
            self.state.sentry_sink_hourly_timestamps = working_state.sentry_sink_hourly_timestamps;
            save_state_file_locked(&self.state_path, &self.state)?;
        }

        Ok(AlertBridgeCycleReport {
            schema: ALERT_BRIDGE_REPORT_SCHEMA,
            ok: errors.is_empty(),
            observed_unresolved,
            pushed_observations,
            pushed_resolutions,
            pending_count: self.state.pending_issue_ids.len(),
            host_alerts,
            webhook_events,
            sentry_events,
            state_file: self.state_path.display().to_string(),
            errors,
            last_success_unix_secs: self.state.last_success_unix_secs,
            stdout_events,
        })
    }

    /// Tells that a source of the host can not be read: at once, then every hour with the
    /// duration. It goes straight to the sinks and is not part of the hourly limit. Every cycle
    /// counts as failed meanwhile, so the cron check-in and the health page never say `ok`.
    /// Returns the number of alert rows added.
    fn push_source_unavailable(
        &self,
        rows: &mut Vec<Value>,
        errors: &mut Vec<String>,
        working_state: &mut AlertBridgeState,
        source: &str,
        reason: &str,
        now: u64,
    ) -> usize {
        let reason = self.scrubber.scrub_text(reason);
        let sig = format!("source-unavailable:{source}");
        // Without the duration: checks that read the health page compare this text.
        errors.push(format!("host source {source} unavailable: {reason}"));
        let Some(duration) = working_state.trouble_to_tell(&sig, now) else {
            return 0;
        };
        let message = if duration == 0 {
            format!("Host source {source} unavailable: {reason}")
        } else {
            let lasts = duration_text(duration);
            format!("Host source {source} still unavailable for {lasts}: {reason}")
        };
        let severity = if duration == 0 { "ERROR" } else { "CRITICAL" };
        rows.push(self.host_row(
            "host.source.unavailable",
            severity,
            source,
            &message,
            &sig,
            now,
        ));
        1
    }

    /// Tells once that a source can be read again.
    fn push_source_is_back(
        &self,
        rows: &mut Vec<Value>,
        working_state: &mut AlertBridgeState,
        source: &str,
        now: u64,
    ) -> usize {
        let sig = format!("source-unavailable:{source}");
        let Some(duration) = working_state.trouble_is_over(&sig, now) else {
            return 0;
        };
        let message = format!(
            "Host source {source} is read again after {}",
            duration_text(duration)
        );
        rows.push(self.host_row("host.source.recovered", "INFO", source, &message, &sig, now));
        1
    }

    /// Tells at most once an hour how many alerts the hourly limit held back.
    fn push_alerts_over_limit(
        &self,
        rows: &mut Vec<Value>,
        working_state: &mut AlertBridgeState,
        now: u64,
    ) -> usize {
        const SIGNATURE: &str = "alerts-over-limit";
        if working_state.alerts_over_limit == 0
            || working_state.is_duplicate(SIGNATURE, now, DEDUP_WINDOW_SECONDS)
        {
            return 0;
        }
        let held_back = std::mem::take(&mut working_state.alerts_over_limit);
        let mut units: Vec<(String, u64)> = std::mem::take(&mut working_state.over_limit_by_unit)
            .into_iter()
            .collect();
        units.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let units: Vec<String> = units
            .iter()
            .take(3)
            .map(|(unit, count)| format!("{unit} {count}"))
            .collect();
        working_state
            .recent_signatures
            .insert(SIGNATURE.to_owned(), now);
        let message = format!(
            "{held_back} alerts were not forwarded, the limit is {} an hour. Most are from: {}. They are in the system log",
            self.bridge_config.max_events_per_hour,
            units.join(", ")
        );
        rows.push(self.host_row(
            "host.alerts.over_limit",
            "CRITICAL",
            "alert_bridge",
            &message,
            SIGNATURE,
            now,
        ));
        1
    }

    fn host_row(
        &self,
        event: &str,
        severity: &str,
        source: &str,
        message: &str,
        signature: &str,
        now: u64,
    ) -> Value {
        let mut row = json!({
            "timestamp": now,
            "severity": severity,
            "event.name": event,
            "host.name": self.bridge_config.host_name,
            "source": source,
            "message": message,
            "signature": signature,
        });
        attach_stable_fingerprint(
            &mut row,
            &self.bridge_config.host_name,
            &self.scrubber,
            &self.bridge_config.fingerprint_rules,
        );
        row
    }

    fn build_sentry_forwarder<F>(
        &self,
        env_lookup: &F,
    ) -> Result<AsyncSentryForwarder, AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let ss = &self.bridge_config.sinks.sentry;
        let source = ss
            .secret_source()?
            .ok_or_else(|| AlertBridgeError::InvalidConfiguration {
                reason: "sinks.sentry DSN source missing".to_string(),
            })?;
        let secret = load_secret_with_env(&source, env_lookup).map_err(|err| {
            AlertBridgeError::SinkDelivery {
                reason: err.to_string(),
            }
        })?;
        let dsn = ParsedDsn::parse(secret.expose())?;
        let extra_ca = match ss.ca_cert_file_env.as_deref() {
            Some(env_var) => load_ca_certs_from_file_env(env_var, env_lookup)?,
            None => Vec::new(),
        };
        Ok(AsyncSentryForwarder::new(AsyncSentryForwarderConfig {
            dsn,
            release: ss
                .release
                .clone()
                .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string()),
            environment: self.prism_config.project.environment.clone(),
            server_name: self.bridge_config.host_name.clone(),
            max_events_per_hour: ss
                .max_events_per_hour
                .unwrap_or(self.bridge_config.max_events_per_hour),
            timeout: Duration::from_secs(ss.timeout_seconds),
            max_attempts: ss.max_attempts,
            extra_ca_der: extra_ca,
            scrubber: self.scrubber.clone(),
        })?)
    }

    async fn dispatch_to_sinks<F>(
        &self,
        rows: &[Value],
        working_state: &AlertBridgeState,
        now_unix_secs: u64,
        env_lookup: &F,
    ) -> SinkDispatch
    where
        F: Fn(&str) -> Option<String>,
    {
        // A Sentry forwarder that cannot be built is one failed sink, never a reason to skip the
        // others.
        let (fwd, sentry_unavailable) = if self.bridge_config.sinks.sentry.enabled {
            match self.build_sentry_forwarder(env_lookup) {
                Ok(fwd) => (Some(fwd), None),
                Err(err) => (None, Some(self.scrubber.scrub_text(&err.to_string()))),
            }
        } else {
            (None, None)
        };
        self.dispatch_to_sinks_with_forwarder(
            rows,
            working_state,
            now_unix_secs,
            env_lookup,
            fwd.as_ref(),
            sentry_unavailable.as_deref(),
        )
        .await
    }

    /// Deliver `rows` to every enabled sink independently: one failing sink never blocks the
    /// others. Each sink failure is then reported as a `CRITICAL` `alert_bridge.sink.failed` row
    /// through the sinks that did accept the batch (stdout always), so an outage of one sink
    /// (for example OpenObserve) still leaves the hub through another (for example Sentry).
    ///
    /// `sentry_unavailable` carries the reason when the Sentry sink is enabled but its forwarder
    /// could not be built; it is reported as a Sentry sink failure.
    async fn dispatch_to_sinks_with_forwarder<F>(
        &self,
        rows: &[Value],
        working_state: &AlertBridgeState,
        now_unix_secs: u64,
        env_lookup: &F,
        sentry_forwarder: Option<&AsyncSentryForwarder>,
        sentry_unavailable: Option<&str>,
    ) -> SinkDispatch
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut dispatch = SinkDispatch::default();
        if self.bridge_config.sinks.sentry.enabled
            && sentry_forwarder.is_none()
            && let Some(reason) = sentry_unavailable
        {
            dispatch.failures.push(SinkFailure {
                sink: SINK_SENTRY,
                reason: self.scrubber.scrub_text(reason),
            });
        }
        if !rows.is_empty() {
            self.deliver_to_sinks(
                rows,
                working_state,
                now_unix_secs,
                env_lookup,
                sentry_forwarder,
                &mut dispatch,
            )
            .await;
        }

        if dispatch.failures.is_empty() {
            return dispatch;
        }
        let failure_rows: Vec<Value> = dispatch
            .failures
            .iter()
            .map(|failure| {
                let mut row = json!({
                    "timestamp": now_unix_secs,
                    "severity": "CRITICAL",
                    "event.name": "alert_bridge.sink.failed",
                    "host.name": self.bridge_config.host_name,
                    "sink": failure.sink,
                    "message": format!("Alert sink {} failed: {}", failure.sink, failure.reason),
                    "signature": format!("sink-failed:{}", failure.sink),
                });
                attach_stable_fingerprint(
                    &mut row,
                    &self.bridge_config.host_name,
                    &self.scrubber,
                    &self.bridge_config.fingerprint_rules,
                );
                row
            })
            .collect();
        let mut report = SinkDispatch {
            failures: dispatch.failures.clone(),
            sentry_events: dispatch.sentry_events,
            ..SinkDispatch::default()
        };
        self.deliver_to_sinks(
            &failure_rows,
            working_state,
            now_unix_secs,
            env_lookup,
            sentry_forwarder,
            &mut report,
        )
        .await;
        dispatch.stdout_events.extend(report.stdout_events);
        dispatch.webhook_events += report.webhook_events;
        dispatch.sentry_events = report.sentry_events;
        dispatch
    }

    /// Attempt every enabled sink not already recorded in `dispatch.failures`, recording each
    /// new failure there instead of returning early.
    async fn deliver_to_sinks<F>(
        &self,
        rows: &[Value],
        working_state: &AlertBridgeState,
        now_unix_secs: u64,
        env_lookup: &F,
        sentry_forwarder: Option<&AsyncSentryForwarder>,
        dispatch: &mut SinkDispatch,
    ) where
        F: Fn(&str) -> Option<String>,
    {
        let failed =
            |dispatch: &SinkDispatch, sink: &str| dispatch.failures.iter().any(|f| f.sink == sink);

        if self.bridge_config.sinks.stdout.enabled {
            for row in rows {
                let sev = row
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("INFO");
                let ev = row
                    .get("event.name")
                    .and_then(Value::as_str)
                    .unwrap_or("alert");
                let msg = row.get("message").and_then(Value::as_str).unwrap_or(ev);
                dispatch.stdout_events.push(emit_alert_event_json(
                    &self.scrubber,
                    sev,
                    ev,
                    msg,
                    &self.bridge_config.host_name,
                    row.clone(),
                ));
            }
        }

        if self.bridge_config.sinks.openobserve.enabled
            && !failed(dispatch, SINK_OPENOBSERVE)
            && let Err(err) = self.send_to_openobserve(rows, env_lookup).await
        {
            dispatch.failures.push(SinkFailure {
                sink: SINK_OPENOBSERVE,
                reason: self.scrubber.scrub_text(&err.to_string()),
            });
        }

        if self.bridge_config.sinks.webhook.enabled && !failed(dispatch, SINK_WEBHOOK) {
            match self.send_to_webhook(rows, env_lookup).await {
                Ok(()) => dispatch.webhook_events += rows.len(),
                Err(err) => dispatch.failures.push(SinkFailure {
                    sink: SINK_WEBHOOK,
                    reason: self.scrubber.scrub_text(&err.to_string()),
                }),
            }
        }

        if let Some(forwarder) = sentry_forwarder
            && !failed(dispatch, SINK_SENTRY)
        {
            let already_sent =
                working_state.sentry_sink_hourly_timestamps.len() + dispatch.sentry_events;
            match forwarder.send_rows(rows, already_sent, now_unix_secs).await {
                Ok(sent) => dispatch.sentry_events += sent,
                Err((sent, err)) => {
                    dispatch.sentry_events += sent;
                    dispatch.failures.push(SinkFailure {
                        sink: SINK_SENTRY,
                        reason: self.scrubber.scrub_text(&err.to_string()),
                    });
                }
            }
        }
    }

    async fn send_to_openobserve<F>(
        &self,
        rows: &[Value],
        env_lookup: &F,
    ) -> Result<(), AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let oo_write = AsyncOpenObserveClient::from_write_sink_config(
            &self.prism_config,
            Duration::from_secs(10),
            env_lookup,
        )?;
        let stream = &self.bridge_config.sinks.openobserve.stream;
        let body = oo_write.ingest_json_array(stream, rows).await?;
        validate_issue_ingest_receipt(&body, stream, rows.len(), &self.scrubber)?;
        Ok(())
    }

    async fn send_to_webhook<F>(
        &self,
        rows: &[Value],
        env_lookup: &F,
    ) -> Result<(), AlertBridgeError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let wh = &self.bridge_config.sinks.webhook;
        let ep = wh
            .endpoint
            .as_ref()
            .ok_or_else(|| AlertBridgeError::InvalidConfiguration {
                reason: "webhook sink endpoint missing".to_string(),
            })?;
        let extra_ca = match wh.ca_cert_file_env.as_deref() {
            Some(env_var) => load_ca_certs_from_file_env(env_var, env_lookup)?,
            None => Vec::new(),
        };
        let auth_header = match wh.auth_file_env.as_deref() {
            Some(env_var) => {
                let secret = load_secret_with_env(
                    &SecretSource::FilePathEnvVar(env_var.to_string()),
                    env_lookup,
                )
                .map_err(|err| AlertBridgeError::Webhook {
                    reason: err.to_string(),
                })?;
                Some(format!("Bearer {}", secret.expose()))
            }
            None => None,
        };
        let timeout = Duration::from_secs(wh.timeout_seconds);
        let client = build_hardened_async_client_with_extra_ca_der(
            DEFAULT_CONNECT_TIMEOUT.min(timeout),
            timeout,
            &extra_ca,
        )
        .map_err(|reason| AlertBridgeError::Webhook { reason })?;

        let batch_payload = json!({
            "schema": ALERT_BRIDGE_REPORT_SCHEMA,
            "project": self.prism_config.project.id,
            "environment": self.prism_config.project.environment,
            "host": self.bridge_config.host_name,
            "events": rows,
        });
        let mut delivered = false;
        let mut last_err = String::new();
        for attempt in 0..wh.max_attempts {
            let mut req = client
                .post(&ep.url)
                .header(CONTENT_TYPE, "application/json")
                .json(&batch_payload);
            if let Some(ref hdr) = auth_header {
                req = req.header(AUTHORIZATION, hdr);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    delivered = true;
                    break;
                }
                Ok(resp) => {
                    let st = resp.status();
                    let body = read_bounded_response_bytes(resp, 16 * 1024)
                        .await
                        .unwrap_or_default();
                    last_err = format!(
                        "webhook HTTP {}: {}",
                        st.as_u16(),
                        format_scrubbed_excerpt(&self.scrubber, &body)
                    );
                    if st.is_client_error() {
                        return Err(AlertBridgeError::Webhook { reason: last_err });
                    }
                }
                Err(err) => {
                    last_err = self.scrubber.scrub_text(&err.to_string());
                }
            }
            if attempt + 1 < wh.max_attempts {
                tokio::time::sleep(Duration::from_millis(150 * u64::from(attempt + 1))).await;
            }
        }
        if !delivered {
            return Err(AlertBridgeError::Webhook { reason: last_err });
        }
        Ok(())
    }
}

fn is_prism_self_journal_entry(unit: &str, message: &str, self_units: &[String]) -> bool {
    let unit_lower = unit.trim().to_ascii_lowercase();
    let unit_norm = unit_lower.strip_suffix(".service").unwrap_or(&unit_lower);
    if unit_norm == "oxi-prism"
        || unit_norm.starts_with("oxi-prism@")
        || unit_norm == "oxi-prism-alert-bridge"
        || unit_matches_any_pattern(unit, self_units)
    {
        return true;
    }
    let msg_lower = message.to_ascii_lowercase();
    msg_lower.contains("prism.probe.failed")
        || (msg_lower.contains("probe execution failed")
            && (msg_lower.contains("oxi-prism")
                || msg_lower.contains("probe_kind")
                || msg_lower.contains("probe_id")
                || msg_lower.contains("consecutive_failures")))
}

fn attach_stable_fingerprint(
    row: &mut Value,
    host_name: &str,
    scrubber: &Scrubber,
    rules: &[AlertBridgeFingerprintRule],
) {
    let fp = build_stable_alert_fingerprint_with_rules(row, host_name, scrubber, rules);
    if let Some(obj) = row.as_object_mut() {
        obj.insert(
            "fingerprint".to_string(),
            Value::Array(fp.into_iter().map(Value::String).collect()),
        );
    }
}

fn load_state_file(path: &Path) -> Result<AlertBridgeState, AlertBridgeError> {
    if !path.exists() {
        return Ok(AlertBridgeState {
            schema: ALERT_BRIDGE_STATE_SCHEMA,
            ..Default::default()
        });
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| AlertBridgeError::StateIo {
        reason: format!("stat state file failed: {}", err.kind()),
    })?;
    if meta.file_type().is_symlink() {
        return Err(AlertBridgeError::StateIo {
            reason: "state file must not be a symlink".to_string(),
        });
    }
    if meta.len() as usize > MAX_BRIDGE_STATE_BYTES {
        return Err(AlertBridgeError::StateIo {
            reason: "state file exceeds maximum byte cap".to_string(),
        });
    }
    let raw = std::fs::read_to_string(path).map_err(|err| AlertBridgeError::StateIo {
        reason: format!("read state file failed: {}", err.kind()),
    })?;
    let val = parse_strict_json(&raw).map_err(|err| AlertBridgeError::StateIo {
        reason: err.to_string(),
    })?;
    serde_json::from_value(val).map_err(|err| AlertBridgeError::StateIo {
        reason: err.to_string(),
    })
}

fn save_state_file_locked(path: &Path, state: &AlertBridgeState) -> Result<(), AlertBridgeError> {
    let lock_path = path.with_extension("lock");
    let _lock = acquire_exclusive_lock(&lock_path).map_err(|err| AlertBridgeError::StateIo {
        reason: err.to_string(),
    })?;
    let bytes = serde_json::to_vec_pretty(state).map_err(|err| AlertBridgeError::StateIo {
        reason: err.to_string(),
    })?;
    atomic_write_private(path, &bytes).map_err(|err| AlertBridgeError::StateIo {
        reason: err.to_string(),
    })
}

async fn probe_disk_usage_percent(mount_path: &str) -> Result<f64, String> {
    // Verify the path is actually mounted (not an empty directory on `/`) before calling `df`.
    crate::probes::verify_mounted_filesystem_path(Path::new(mount_path))?;
    let mut cmd = Command::new("df");
    cmd.args(["-P", "--", mount_path]).kill_on_drop(true);
    let out = tokio::time::timeout(COMMAND_TIMEOUT, cmd.output())
        .await
        .map_err(|_| "df timed out".to_string())?
        .map_err(|err| err.to_string())?;
    if !out.status.success() {
        return Err("df exited non-zero".to_string());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .nth(1)
        .ok_or_else(|| "df output missing data line".to_string())?;
    let pct_field = line
        .split_whitespace()
        .nth(4)
        .ok_or_else(|| "df output missing capacity column".to_string())?;
    pct_field
        .trim_end_matches('%')
        .parse::<f64>()
        .map_err(|_| "df capacity not numeric".to_string())
}

/// A name of a repeated alert that has to be told now.
#[derive(Debug)]
struct ToldName {
    name: String,
    reason: Option<String>,
    duration: u64,
}

impl ToldName {
    fn lasting(&self) -> String {
        format!("{} lasts {}", self.name, duration_text(self.duration))
    }
}

fn names_to_tell(
    state: &mut AlertBridgeState,
    signature: &str,
    code: &str,
    names: std::collections::BTreeMap<String, Option<String>>,
    seen: u64,
    now: u64,
) -> Vec<ToldName> {
    names
        .into_iter()
        .filter_map(|(name, reason)| {
            let full = format!("{code} {name}").trim_end().to_owned();
            let key = format!("{signature}:{name}");
            let duration = state.report_to_tell(&key, &full, seen, now)?;
            Some(ToldName {
                name: full,
                reason,
                duration,
            })
        })
        .collect()
}

/// One message for each name, or one for all when many come at once.
fn in_one_message_when_many(code: &str, names: Vec<ToldName>) -> Vec<String> {
    let text = |told: &ToldName| {
        let reason = told
            .reason
            .as_ref()
            .map_or_else(String::new, |reason| format!(": {reason}"));
        let lasts = if told.duration >= 60 {
            format!(" (lasts {})", duration_text(told.duration))
        } else {
            String::new()
        };
        format!("{}{reason}{lasts}", told.name)
    };
    if names.len() > MAX_SINGLE_NAMES {
        let all: Vec<&str> = names
            .iter()
            .map(|told| told.name.trim_start_matches(code).trim_start())
            .collect();
        return vec![format!("{code}, {} at once: {}", all.len(), all.join(", "))];
    }
    names.iter().map(text).collect()
}

fn duration_text(secs: u64) -> String {
    let minutes = secs / 60;
    match (minutes / 60, minutes % 60) {
        (0, minutes) => format!("{minutes} min"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// Return the timestamp of the last successful journald poll, falling back to legacy
/// `last_success_unix_secs` only when upgrading from an older state file that lacked
/// `last_journal_poll_unix_secs`.
fn effective_journal_poll_unix_secs(state: &AlertBridgeState) -> Option<u64> {
    state
        .last_journal_poll_unix_secs
        .or(state.last_success_unix_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journald_source_skips_oxi_prism_self_probe_errors_while_forwarding_other_units() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test tokio runtime");
        rt.block_on(async {
            let state_path = std::env::temp_dir().join(format!(
                "oxi-prism-m3-self-journald-{}.json",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&state_path);
            let cfg = PrismConfig::parse_toml(&format!(
                r#"
schema = 1
[project]
id = "prism-self-journal-filter"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-01"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = true
"#,
                state_path.display()
            ))
            .expect("parse config");

            let mut bridge = AsyncAlertBridge::load(&cfg, None).expect("load bridge");
            let report = bridge
                .run_cycle_with_env_and_probes(
                    None,
                    None,
                    1_797_490_000,
                    |_| None,
                    |_| Ok(10.0),
                    |_cursor, _limit| {
                        Ok(vec![
                            JournalEntry {
                                cursor: Some("c1".to_string()),
                                unit: "oxi-prism.service".to_string(),
                                priority: "3".to_string(),
                                message: r#"{"timestamp":1797490000,"severity":"ERROR","event.name":"prism.probe.failed","host_id":"node-01","probe_id":"api-healthz","probe_kind":"http","consecutive_failures":1,"detail":"HTTP 500","message":"probe execution failed: host=node-01 probe=api-healthz kind=http consecutive_failures=1 detail=HTTP 500"}"#.to_string(),
                            },
                            JournalEntry {
                                cursor: Some("c2".to_string()),
                                unit: "oxi-prism".to_string(),
                                priority: "3".to_string(),
                                message: r#"{"level":"ERROR","message":"probe execution failed","host_id":"node-01","probe_id":"api-healthz","probe_kind":"http","ok":false}"#.to_string(),
                            },
                            JournalEntry {
                                cursor: Some("c3".to_string()),
                                unit: "unknown".to_string(),
                                priority: "3".to_string(),
                                message: r#"{"event.name":"prism.probe.failed","probe_id":"disk-root","message":"probe execution failed"}"#.to_string(),
                            },
                            JournalEntry {
                                cursor: Some("c4".to_string()),
                                unit: "worker-app.service".to_string(),
                                priority: "3".to_string(),
                                message: "database connection pool exhausted".to_string(),
                            },
                        ])
                    },
                )
                .await
                .expect("run cycle");

            assert!(report.ok, "errors={:?}", report.errors);
            assert_eq!(
                report.host_alerts, 1,
                "only the external worker-app.service error should forward, stdout={:?}",
                report.stdout_events
            );
            assert_eq!(report.stdout_events.len(), 1);
            assert!(report.stdout_events[0].contains("worker-app.service"));
            assert!(!report.stdout_events[0].contains("prism.probe.failed"));
            assert_eq!(bridge.state().journal_cursor.as_deref(), Some("c4"));

            let _ = std::fs::remove_file(&state_path);
            let _ = std::fs::remove_file(state_path.with_extension("lock"));
        });
    }

    fn read_until(now: u64) -> JournalRead {
        JournalRead {
            position: Position {
                cursor: None,
                read_until: Some(now),
            },
            ..JournalRead::default()
        }
    }

    fn not_read(error: &str) -> JournalRead {
        JournalRead {
            error: Some(error.to_owned()),
            ..JournalRead::default()
        }
    }

    fn test_journald_bridge_config(state_path: &Path) -> PrismConfig {
        PrismConfig::parse_toml(&format!(
            r#"
schema = 1
[project]
id = "prism-journald-regression"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-01"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = true
"#,
            state_path.display()
        ))
        .expect("parse journald bridge config")
    }

    #[test]
    fn receive_alert_does_not_advance_last_journal_poll_or_skip_journald_errors() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test tokio runtime");
        rt.block_on(async {
            let state_path = std::env::temp_dir().join(format!(
                "oxi-prism-w19-1-journal-poll-{}.json",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&state_path);
            let _ = std::fs::remove_file(state_path.with_extension("lock"));

            // Seed a legacy state file without `last_journal_poll_unix_secs` to verify fallback.
            let t0 = 1_797_822_900u64;
            let legacy_state = json!({
                "schema": ALERT_BRIDGE_STATE_SCHEMA,
                "journal_cursor": null,
                "recent_signatures": {},
                "hourly_error_timestamps": [],
                "synced_issues": {},
                "open_issue_ids": [],
                "pending_issue_ids": [],
                "last_success_unix_secs": t0
            });
            std::fs::write(
                &state_path,
                serde_json::to_vec_pretty(&legacy_state).expect("encode legacy state"),
            )
            .expect("write legacy state");

            let cfg = test_journald_bridge_config(&state_path);
            let mut bridge = AsyncAlertBridge::load(&cfg, None).expect("load legacy bridge");
            assert_eq!(bridge.state().last_journal_poll_unix_secs, None);
            assert_eq!(effective_journal_poll_unix_secs(bridge.state()), Some(t0));

            // 1. Journald poll succeeds at T=1000 -> advances last_journal_poll_unix_secs.
            let t1 = 1_797_823_000u64;
            let report = bridge
                .run_cycle_internal(
                    None,
                    None,
                    t1,
                    |_| None,
                    |_| Ok(10.0),
                    |_cursor, _limit| read_until(t1),
                )
                .await
                .expect("cycle 1");
            assert!(report.ok);
            assert_eq!(bridge.state().last_journal_poll_unix_secs, Some(t1));
            assert_eq!(bridge.state().last_success_unix_secs, Some(t1));

            // 2. Webhook alert via deliver_received_rows at T+55 advances last_success_unix_secs
            //    but MUST NOT advance last_journal_poll_unix_secs.
            let t_webhook = t1 + 55;
            let receive_out = bridge
                .deliver_received_rows(
                    vec![json!({
                        "timestamp": t_webhook,
                        "severity": "ERROR",
                        "event.name": "webhook.test.alert",
                        "message": "external webhook alert",
                        "signature": "webhook-alert-1"
                    })],
                    t_webhook,
                    |_| None,
                )
                .await
                .expect("deliver webhook alert");
            assert_eq!(receive_out.forwarded, 1);
            assert_eq!(bridge.state().last_success_unix_secs, Some(t_webhook));
            assert_eq!(bridge.state().last_journal_poll_unix_secs, Some(t1));

            // Reload from disk to prove durability of both timestamps.
            let reloaded = AsyncAlertBridge::load(&cfg, None).expect("reload bridge");
            assert_eq!(reloaded.state().last_success_unix_secs, Some(t_webhook));
            assert_eq!(reloaded.state().last_journal_poll_unix_secs, Some(t1));
            assert_eq!(effective_journal_poll_unix_secs(reloaded.state()), Some(t1));

            let t2 = t1 + 60;
            // 3. Failed journald poll at T+60 must NOT advance last_journal_poll_unix_secs.
            let failed_report = bridge
                .run_cycle_internal(
                    None,
                    None,
                    t2,
                    |_| None,
                    |_| Ok(10.0),
                    |_cursor, _limit| not_read("journalctl timed out"),
                )
                .await
                .expect("failed journal cycle");
            assert!(!failed_report.ok);
            assert_eq!(bridge.state().last_journal_poll_unix_secs, Some(t1));

            let _ = std::fs::remove_file(&state_path);
            let _ = std::fs::remove_file(state_path.with_extension("lock"));
        });
    }

    fn bridge_for(name: &str, limit: u32) -> (AsyncAlertBridge, PathBuf) {
        let path =
            std::env::temp_dir().join(format!("oxi-prism-{name}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut config = test_journald_bridge_config(&path);
        config.modules.alert_bridge.max_events_per_hour = limit;
        (
            AsyncAlertBridge::load(&config, None).expect("load bridge"),
            path,
        )
    }

    /// One cycle at `now`. Returns `(event, message)` of every row that went out.
    fn cycle(bridge: &mut AsyncAlertBridge, now: u64, read: &JournalRead) -> Vec<(String, String)> {
        let report = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(bridge.run_cycle_internal(
                None,
                None,
                now,
                |_| None,
                |_| Ok(10.0),
                |_, _| read.clone(),
            ))
            .expect("cycle");
        report
            .stdout_events
            .iter()
            .map(|line| {
                let row: Value = serde_json::from_str(line).expect("row");
                let text = |name: &str| row[name].as_str().unwrap_or_default().to_owned();
                (text("event.name"), text("message"))
            })
            .collect()
    }

    fn errors_at(now: u64, messages: &[&str]) -> JournalRead {
        JournalRead {
            entries: messages
                .iter()
                .map(|message| JournalEntry {
                    cursor: Some(format!("s=1;t={:x}", now * 1_000_000)),
                    unit: "app.service".to_owned(),
                    priority: "3".to_owned(),
                    message: (*message).to_owned(),
                })
                .collect(),
            ..read_until(now)
        }
    }

    #[test]
    fn a_log_that_can_not_be_read_is_told_at_once_every_hour_and_when_it_is_over() {
        let (mut bridge, path) = bridge_for("blind", 30);
        let start = 1_797_940_620;
        let mut told = Vec::new();
        for round in 0..90 {
            let now = start + round * 120;
            for (event, message) in cycle(&mut bridge, now, &not_read("journalctl timed out")) {
                told.push((round * 2, event, message));
            }
        }
        told.extend(
            cycle(&mut bridge, start + 10_800, &read_until(start + 10_800))
                .into_iter()
                .map(|(event, message)| (180, event, message)),
        );
        let summary: Vec<(u64, &str)> = told
            .iter()
            .map(|(at, event, _)| (*at, event.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                (0, "host.source.unavailable"),
                (60, "host.source.unavailable"),
                (120, "host.source.unavailable"),
                (180, "host.source.recovered"),
            ]
        );
        assert!(
            told[2].2.contains("for 2 h 0 min: journalctl timed out"),
            "{told:?}"
        );
        assert!(told[3].2.contains("after 3 h 0 min"), "{told:?}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn the_same_alert_every_minute_is_told_at_once_every_hour_and_when_it_stops() {
        let (mut bridge, path) = bridge_for("repeated", 30);
        let start = 1_797_940_620;
        let line = r#"FLEET_HEALTH_ALERT {"kind":"fleet_health","unhealthy_endpoints":["prism"]}"#;
        let mut told = Vec::new();
        for minute in 0..150 {
            let now = start + minute * 60;
            let read = if minute < 125 {
                errors_at(now, &[line])
            } else {
                read_until(now)
            };
            for (event, message) in cycle(&mut bridge, now, &read) {
                told.push((minute, event, message));
            }
        }
        let summary: Vec<(u64, &str)> = told
            .iter()
            .map(|(at, event, _)| (*at, event.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                (0, "host.journald.error"),
                (60, "host.journald.error"),
                (120, "host.journald.error"),
                (135, "host.trouble.over"),
            ]
        );
        assert!(
            told[1]
                .2
                .ends_with("(FLEET_HEALTH_ALERT prism lasts 1 h 0 min)"),
            "{told:?}"
        );
        assert_eq!(
            told[3].2,
            "FLEET_HEALTH_ALERT prism is over after 2 h 4 min"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn an_issue_missing_in_a_part_of_the_list_is_still_open() {
        let ids = |ids: &[&str]| {
            ids.iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<String>>()
        };
        let known = ids(&["1", "2"]);
        assert_eq!(still_open(ids(&["2", "3"]), &known, true), ids(&["2", "3"]));
        assert_eq!(
            still_open(ids(&["3"]), &known, false),
            ids(&["1", "2", "3"])
        );
    }

    #[test]
    fn alerts_above_the_limit_are_counted_and_told() {
        let (mut bridge, path) = bridge_for("limit", 2);
        let now = 1_797_940_620;
        let kinds = [
            "disk is broken",
            "network is gone",
            "database is down",
            "backup is missing",
            "clock is wrong",
        ];
        let told = cycle(&mut bridge, now, &errors_at(now, &kinds));
        assert_eq!(told.len(), 3);
        assert_eq!(told[2].0, "host.alerts.over_limit");
        assert!(
            told[2]
                .1
                .starts_with("3 alerts were not forwarded, the limit is 2")
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_unit_that_floods_the_log_does_not_hide_the_others() {
        let (mut bridge, path) = bridge_for("flood", 40);
        let now = 1_797_940_620;
        // Words and no numbers, because numbers do not make an alert a new one.
        let word = |number: u8| {
            let letter = |part: u8| char::from(b'a' + part);
            format!("broken {}{}x", letter(number / 26), letter(number % 26))
        };
        let flood: Vec<String> = (0..60).map(word).collect();
        let mut lines: Vec<&str> = flood.iter().map(String::as_str).collect();
        lines.push("the database is gone");
        let mut read = errors_at(now, &lines);
        let last = read.entries.len() - 1;
        for entry in &mut read.entries[..last] {
            entry.unit = "noisy.service".to_owned();
        }
        read.entries[last].unit = "quiet.service".to_owned();
        let told = cycle(&mut bridge, now, &read);
        assert_eq!(told.len(), 10 + 1 + 1, "{told:?}");
        assert!(
            told.iter()
                .any(|(_, message)| message == "the database is gone")
        );
        assert!(
            told[11].1.starts_with("50 alerts were not forwarded")
                && told[11].1.contains("noisy.service 50"),
            "{told:?}"
        );
        let _ = std::fs::remove_file(path);
    }

    fn fleet(names: &[&str]) -> String {
        let reasons: serde_json::Map<String, Value> = names
            .iter()
            .map(|name| ((*name).to_owned(), json!(format!("{name} does not answer"))))
            .collect();
        let payload =
            json!({"kind": "fleet_health", "unhealthy_endpoints": names, "reasons": reasons});
        format!("FLEET_HEALTH_ALERT {payload}")
    }

    #[test]
    fn a_new_name_is_told_at_once_and_has_its_own_hour_and_its_own_end() {
        let (mut bridge, path) = bridge_for("names", 30);
        let start = 1_797_937_860;
        let mut told = Vec::new();
        for minute in 0..100 {
            let now = start + minute * 60;
            let names: &[&str] = match minute {
                0..45 => &["prism"],
                45..50 => &["openobserve", "prism"],
                50..80 => &["prism"],
                _ => &[],
            };
            let read = if names.is_empty() {
                read_until(now)
            } else {
                errors_at(now, &[&fleet(names)])
            };
            for (_, message) in cycle(&mut bridge, now, &read) {
                told.push((minute, message));
            }
        }
        let of = |minute: u64| -> Vec<&str> {
            told.iter()
                .filter(|(at, _)| *at == minute)
                .map(|(_, message)| message.as_str())
                .collect()
        };
        assert_eq!(
            told.iter().map(|(at, _)| *at).collect::<Vec<_>>(),
            [0, 45, 60, 60, 90]
        );
        assert!(of(0)[0].contains("prism does not answer"));
        assert_eq!(
            of(45),
            ["FLEET_HEALTH_ALERT openobserve: openobserve does not answer"]
        );
        assert!(
            of(60)[0].contains("(FLEET_HEALTH_ALERT prism lasts 1 h 0 min)"),
            "{told:?}"
        );
        assert_eq!(
            of(60)[1],
            "FLEET_HEALTH_ALERT openobserve is over after 4 min"
        );
        assert_eq!(
            of(90),
            ["FLEET_HEALTH_ALERT prism is over after 1 h 19 min"]
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn six_new_names_in_one_round_are_one_message_and_five_are_five() {
        for (count, messages) in [(5, 5), (6, 1)] {
            let (mut bridge, path) = bridge_for(&format!("flood-{count}"), 30);
            let start = 1_797_937_860;
            cycle(&mut bridge, start, &errors_at(start, &[&fleet(&["prism"])]));
            let new = ["a", "b", "c", "d", "e", "f"];
            let told = cycle(
                &mut bridge,
                start + 60,
                &errors_at(start + 60, &[&fleet(&new[..count])]),
            );
            assert_eq!(told.len(), messages, "{told:?}");
            assert!(
                told.iter()
                    .all(|(_, message)| message.starts_with("FLEET_HEALTH_ALERT"))
            );
            if messages == 1 {
                assert_eq!(told[0].1, "FLEET_HEALTH_ALERT, 6 at once: a, b, c, d, e, f");
            }
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn an_error_with_a_new_reason_is_told_and_the_same_reason_is_not() {
        let (mut bridge, path) = bridge_for("reasons", 30);
        let line = |detail: &str| {
            let payload = json!({"activity_type": "worker.bundle.deploy", "detail": detail,
                                 "event": "activity_execution_failed"});
            format!("WORKER_DELIVERY_ERROR {payload}")
        };
        let start = 1_797_925_140;
        let mut told = Vec::new();
        for (minute, detail) in [
            (0, "size mismatch: expected 615819074 bytes, got 142573568"),
            (1, "size mismatch: expected 615819074 bytes, got 142573999"),
            (21, "zstd decompression failed"),
            (22, "zstd decompression failed"),
            (28, "maintenance_lock_acquire_failed host=node-02"),
            (30, "registry answers HTTP 403"),
            (31, "registry answers HTTP 500"),
        ] {
            let now = start + minute * 60;
            for (event, message) in cycle(&mut bridge, now, &errors_at(now, &[&line(detail)])) {
                assert_eq!(event, "host.journald.error");
                assert!(message.contains(detail), "{message}");
                told.push(minute);
            }
        }
        assert_eq!(told, [0, 21, 28, 30, 31]);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn custom_self_units_prevent_self_loop_in_journal_ingestion() {
        let self_units = vec!["custom-observer@*.service".to_string()];
        assert!(is_prism_self_journal_entry(
            "custom-observer@prod.service",
            "ERROR transient timeout",
            &self_units
        ));
        assert!(!is_prism_self_journal_entry(
            "app-worker.service",
            "ERROR transient timeout",
            &self_units
        ));
    }
}
