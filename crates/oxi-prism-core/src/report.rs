//! Pure, deterministic report evaluator with intermittent host (`sleeping`) classification
//! and collector-outage (`unknown`) handling.
//!
//! Zero network or env I/O in this module. Live snapshot fetching lives in
//! `oxi-prism-adapters::report`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::PrismError;
use crate::alert_bridge::extract_alert_code;
use crate::config::PrismConfig;
use crate::inventory::{HostAvailability, InventoryDocument};
use crate::modules::ModuleId;
use crate::openobserve::{
    AlertSummary, DEFAULT_CONNECT_TIMEOUT, DEFAULT_OPENOBSERVE_ORG, DEFAULT_REQUEST_TIMEOUT,
    DashboardSummary, HealthzResponse, LogSearchResponse, PromQueryResponse, StreamSummary,
};
use crate::probe::{ProbeKind, ProbeProvider, ResolvedHost, generate_probe_plan, resolve_hosts};
use crate::scrub::{ScrubProfile, Scrubber};
use crate::sentry_read::{SentryIssue, parse_rfc3339_unix_secs};
use crate::signal_schema::{
    DEFAULT_CONSECUTIVE_FAILURES_METRIC, DEFAULT_ERROR_LOG_LIMIT, DEFAULT_FAILURE_METRIC,
    ResolvedSignalSchema,
};

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_FRESHNESS_MULTIPLIER: u64 = 3;
pub const SENTRY_RECENT_WINDOW_SECS: u64 = 86_400;
pub const DEFAULT_ERROR_LOG_SQL: &str = "SELECT _timestamp, host_id, probe_id, level, message FROM \"prism_logs\" WHERE UPPER(level) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') ORDER BY _timestamp DESC LIMIT 50";
pub const DEFAULT_FRESHNESS_PROMQL: &str = "prism_probe_last_success_timestamp_seconds";

const DEFAULT_FALLBACK_WINDOW_END_US: i64 = 1_700_000_000_000_000;
const MICROSECOND_THRESHOLD: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Ok,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenObserveHealthState {
    Disabled,
    Healthy,
    Unhealthy,
    Unreachable,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostHealthState {
    #[default]
    Healthy,
    /// Personal/intermittent device is currently offline: zero red alerts, never degrades report!
    Sleeping,
    Degraded,
    /// Collector-wide outage prevents distinguishing host state; emit one collector alert.
    Unknown,
    /// Inventory host with zero planned probes: nothing observes it, so it is never `Healthy`
    /// and always degrades `PrismReport.status`.
    Unmonitored,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFreshnessState {
    Fresh,
    /// Probe reported a failure newer than its last success or has active consecutive failures.
    Failing,
    Stale,
    Missing,
    Sleeping,
    Unknown,
    Disabled,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportHostSummary {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub availability: HostAvailability,
    #[serde(default)]
    pub health: HostHealthState,
    pub planned_probe_count: usize,
    pub fresh_probe_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub failing_probe_count: usize,
    pub stale_probe_count: usize,
    pub missing_probe_count: usize,
    #[serde(default)]
    pub sleeping_probe_count: usize,
    #[serde(default)]
    pub unknown_probe_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportStreamItem {
    pub name: String,
    pub stream_type: String,
    pub doc_num: u64,
    pub doc_time_max_unix_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportAlertItem {
    pub id: String,
    pub name: String,
    pub stream_name: Option<String>,
    pub stream_type: Option<String>,
    pub enabled: bool,
    pub is_real_time: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportDashboardItem {
    pub dashboard_id: String,
    pub title: String,
    pub folder_id: Option<String>,
    pub version: Option<u64>,
}

/// Several lines of one query of `digest_queries` below their title.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestBlock {
    pub title: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenObserveReportSummary {
    pub enabled: bool,
    pub org: String,
    pub health: OpenObserveHealthState,
    pub stream_count: usize,
    pub total_documents: u64,
    pub streams: Vec<ReportStreamItem>,
    pub alert_count: usize,
    pub enabled_alert_count: usize,
    pub alerts: Vec<ReportAlertItem>,
    pub dashboard_count: usize,
    pub dashboards: Vec<ReportDashboardItem>,
    pub recent_error_log_hits: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firing_alerts: Vec<String>,
    pub prom_metric_series_count: usize,
    pub errors: Vec<String>,
    /// Finished lines of `digest_queries`, filled only for the morning digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_blocks: Vec<DigestBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFreshnessEntry {
    pub host_id: String,
    pub probe_id: String,
    pub module: ModuleId,
    pub kind: ProbeKind,
    pub interval_seconds: u64,
    pub state: ProbeFreshnessState,
    pub last_seen_unix_secs: Option<i64>,
    pub lag_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failure_unix_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub consecutive_failures: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeFreshnessSummary {
    pub reference_time_unix_secs: Option<i64>,
    pub total_planned: usize,
    pub fresh: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub failing: usize,
    pub stale: usize,
    pub missing: usize,
    #[serde(default)]
    pub sleeping: usize,
    #[serde(default)]
    pub unknown: usize,
    pub disabled: usize,
    pub entries: Vec<ProbeFreshnessEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSentryIssueItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_id: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentryReportSummary {
    pub enabled: bool,
    pub org: Option<String>,
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    pub unresolved_issue_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub new_24h_issue_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub active_24h_issue_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_issues: Vec<ReportSentryIssueItem>,
    pub sampled_event_count: usize,
    pub correlated_incident_count: usize,
    pub uncorrelated_event_count: usize,
    pub rate_limited: bool,
    pub errors: Vec<String>,
}

impl SentryReportSummary {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            org: None,
            project: None,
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
        }
    }
}

/// Count unresolved Sentry issues whose RFC 3339 `first_seen` (`new_24h`) or `last_seen`
/// (`active_24h`) falls within the 24-hour window ending at `reference_time_unix_secs`.
/// Missing or unparseable timestamps are skipped cleanly without panicking.
pub fn count_recent_sentry_issues_24h(
    issues: &[SentryIssue],
    reference_time_unix_secs: u64,
) -> (usize, usize) {
    if reference_time_unix_secs == 0 {
        return (0, 0);
    }
    let cutoff = reference_time_unix_secs.saturating_sub(SENTRY_RECENT_WINDOW_SECS);
    let mut new_24h = 0usize;
    let mut active_24h = 0usize;
    for issue in issues {
        if issue
            .first_seen
            .as_deref()
            .and_then(parse_rfc3339_unix_secs)
            .is_some_and(|ts| ts >= cutoff)
        {
            new_24h += 1;
        }
        if issue
            .last_seen
            .as_deref()
            .and_then(parse_rfc3339_unix_secs)
            .is_some_and(|ts| ts >= cutoff)
        {
            active_24h += 1;
        }
    }
    (new_24h, active_24h)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrismReport {
    pub schema: u32,
    pub status: ReportStatus,
    pub project_id: String,
    pub environment: String,
    pub scrub_profile: ScrubProfile,
    pub active_modules: Vec<ModuleId>,
    pub disabled_modules: Vec<ModuleId>,
    pub hosts: Vec<ReportHostSummary>,
    pub openobserve: OpenObserveReportSummary,
    #[serde(default = "SentryReportSummary::disabled")]
    pub sentry: SentryReportSummary,
    pub probe_freshness: ProbeFreshnessSummary,
}

#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub reference_time_unix_secs: Option<i64>,
    pub freshness_multiplier: u64,
    pub error_log_limit: u64,
    pub signal_schema: Option<ResolvedSignalSchema>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            reference_time_unix_secs: None,
            freshness_multiplier: DEFAULT_FRESHNESS_MULTIPLIER,
            error_log_limit: DEFAULT_ERROR_LOG_LIMIT,
            signal_schema: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

impl ReportOptions {
    pub fn from_config(config: &PrismConfig) -> Result<Self, PrismError> {
        Ok(Self {
            signal_schema: Some(config.modules.openobserve.resolved_signal_schema()?),
            ..Self::default()
        })
    }
}

/// Raw OpenObserve telemetry snapshot fed into the pure report evaluator by adapters.
#[derive(Debug, Clone)]
pub struct OpenObserveSnapshotInput {
    pub healthz: Result<HealthzResponse, String>,
    pub streams: Result<Vec<StreamSummary>, String>,
    pub alerts: Result<Vec<AlertSummary>, String>,
    pub dashboards: Result<Vec<DashboardSummary>, String>,
    pub error_logs: Vec<Result<LogSearchResponse, String>>,
    pub prom_freshness: Result<PromQueryResponse, String>,
    /// Optional `prism_probe_last_failure_timestamp_seconds` query result for immediate failure
    /// detection without waiting 3x freshness interval.
    pub prom_failures: Option<Result<PromQueryResponse, String>>,
    /// Optional `prism_probe_consecutive_failures` query result surfacing active failure streaks.
    pub prom_consecutive_failures: Option<Result<PromQueryResponse, String>>,
    /// Per-metric host liveness for `telemetry` probes: the result of
    /// `max by (<metric_host_label>) (timestamp(<metric>{<declared hosts>}))`, keyed by metric.
    pub telemetry_freshness: BTreeMap<String, Result<PromQueryResponse, String>>,
}

/// Pure, deterministic report evaluation over prefetched OpenObserve and Sentry snapshots.
///
/// Key availability invariants:
/// - Offline `intermittent` host (all planned probes stale/missing) => `HostHealthState::Sleeping`
///   and `ProbeFreshnessState::Sleeping` (zero red alerts, NEVER degrades `PrismReport.status`).
/// - Awake `intermittent` host (at least one fresh probe, plus a stale/missing probe) =>
///   `HostHealthState::Degraded` (alerts cleanly on failing services while awake!).
/// - Offline `always_on` host => `HostHealthState::Degraded` (degrades `PrismReport.status`).
/// - Collector-wide outage (`Unreachable` / `Unhealthy`) => `HostHealthState::Unknown` and
///   `ProbeFreshnessState::Unknown` with a single collector outage diagnostic!
pub fn evaluate_report_pure(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
    options: &ReportOptions,
    openobserve_snapshot: Option<OpenObserveSnapshotInput>,
    sentry_summary: Option<SentryReportSummary>,
) -> Result<PrismReport, PrismError> {
    let scrubber = config.scrubber()?;
    let resolved_hosts = resolve_hosts(config, inventory)?;
    let plan = generate_probe_plan(config, inventory, providers)?;
    let declared_host_ids: BTreeSet<String> = resolved_hosts.iter().map(|h| h.id.clone()).collect();
    let org = config
        .modules
        .openobserve
        .org
        .clone()
        .unwrap_or_else(|| DEFAULT_OPENOBSERVE_ORG.to_string());

    let mut report = match openobserve_snapshot {
        None => {
            let entries: Vec<ProbeFreshnessEntry> = plan
                .probes
                .iter()
                .map(|p| ProbeFreshnessEntry {
                    host_id: p.host_id.clone(),
                    probe_id: p.probe_id.clone(),
                    module: p.module,
                    kind: p.kind,
                    interval_seconds: p.interval_seconds,
                    state: ProbeFreshnessState::Disabled,
                    last_seen_unix_secs: None,
                    lag_seconds: None,
                    last_failure_unix_secs: None,
                    consecutive_failures: 0,
                })
                .collect();
            let hosts = build_host_summaries(&resolved_hosts, &entries, false);
            let disabled_count = entries.len();
            PrismReport {
                schema: REPORT_SCHEMA_VERSION,
                status: ReportStatus::Ok,
                project_id: config.project.id.clone(),
                environment: config.project.environment.clone(),
                scrub_profile: config.scrub.profile,
                active_modules: plan.active_modules.clone(),
                disabled_modules: plan.disabled_modules.clone(),
                hosts,
                openobserve: OpenObserveReportSummary {
                    enabled: false,
                    org,
                    health: OpenObserveHealthState::Disabled,
                    stream_count: 0,
                    total_documents: 0,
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
                sentry: SentryReportSummary::disabled(),
                probe_freshness: ProbeFreshnessSummary {
                    reference_time_unix_secs: options.reference_time_unix_secs,
                    total_planned: entries.len(),
                    fresh: 0,
                    failing: 0,
                    stale: 0,
                    missing: 0,
                    sleeping: 0,
                    unknown: 0,
                    disabled: disabled_count,
                    entries,
                },
            }
        }
        Some(snapshot) => {
            let signal_schema = match &options.signal_schema {
                Some(schema) => {
                    schema.validate()?;
                    schema.clone()
                }
                None => config.modules.openobserve.resolved_signal_schema()?,
            };
            evaluate_openobserve_snapshot(
                &OpenObserveEvalCtx {
                    config,
                    scrubber: &scrubber,
                    resolved_hosts: &resolved_hosts,
                    declared_host_ids: &declared_host_ids,
                    plan: &plan,
                    signal_schema: &signal_schema,
                    options,
                },
                snapshot,
            )
        }
    };

    if let Some(sentry) = sentry_summary {
        if !sentry.errors.is_empty()
            || sentry.rate_limited
            || sentry.unresolved_issue_count > 0
            || !sentry.unresolved_issues.is_empty()
        {
            report.status = ReportStatus::Degraded;
        }
        report.sentry = sentry;
    }

    // A declared host that nothing observes, or whose probes cannot be evaluated, is uncertainty,
    // never a green report.
    if report.hosts.iter().any(|h| {
        matches!(
            h.health,
            HostHealthState::Unmonitored | HostHealthState::Unknown
        )
    }) {
        report.status = ReportStatus::Degraded;
    }

    Ok(report)
}

struct OpenObserveEvalCtx<'a> {
    config: &'a PrismConfig,
    scrubber: &'a Scrubber,
    resolved_hosts: &'a [ResolvedHost],
    declared_host_ids: &'a BTreeSet<String>,
    plan: &'a crate::probe::ProbePlan,
    signal_schema: &'a ResolvedSignalSchema,
    options: &'a ReportOptions,
}

fn evaluate_openobserve_snapshot(
    ctx: &OpenObserveEvalCtx<'_>,
    snapshot: OpenObserveSnapshotInput,
) -> PrismReport {
    let config = ctx.config;
    let scrubber = ctx.scrubber;
    let resolved_hosts = ctx.resolved_hosts;
    let declared_host_ids = ctx.declared_host_ids;
    let plan = ctx.plan;
    let signal_schema = ctx.signal_schema;
    let options = ctx.options;
    let org = config
        .modules
        .openobserve
        .org
        .clone()
        .unwrap_or_else(|| DEFAULT_OPENOBSERVE_ORG.to_string());
    let mut errors = Vec::new();

    let health = match snapshot.healthz {
        Ok(h) if h.healthy => OpenObserveHealthState::Healthy,
        Ok(h) => {
            errors.push(scrubber.scrub_text(&format!("openobserve unhealthy: {}", h.status)));
            OpenObserveHealthState::Unhealthy
        }
        Err(err) => {
            errors.push(scrubber.scrub_text(&format!("openobserve healthz failed: {err}")));
            OpenObserveHealthState::Unreachable
        }
    };

    let collector_outage = matches!(
        health,
        OpenObserveHealthState::Unreachable | OpenObserveHealthState::Unhealthy
    );

    let streams = match snapshot.streams {
        Ok(list) => list
            .into_iter()
            .map(|s| ReportStreamItem {
                name: s.name,
                stream_type: s.stream_type,
                doc_num: s.doc_num,
                doc_time_max_unix_secs: s.doc_time_max.map(normalize_unix_timestamp_secs),
            })
            .collect(),
        Err(err) => {
            errors.push(scrubber.scrub_text(&format!("list_streams failed: {err}")));
            Vec::new()
        }
    };
    let total_documents = streams.iter().map(|s| s.doc_num).sum();

    let alerts: Vec<ReportAlertItem> = match snapshot.alerts {
        Ok(list) => list
            .into_iter()
            .map(|a| ReportAlertItem {
                id: a.id,
                name: a.name,
                stream_name: a.stream_name,
                stream_type: a.stream_type,
                enabled: a.enabled,
                is_real_time: a.is_real_time,
            })
            .collect(),
        Err(err) => {
            errors.push(scrubber.scrub_text(&format!("list_alerts failed: {err}")));
            Vec::new()
        }
    };
    let enabled_alert_count = alerts.iter().filter(|a| a.enabled).count();

    let dashboards: Vec<ReportDashboardItem> = match snapshot.dashboards {
        Ok(list) => list
            .into_iter()
            .map(|d| ReportDashboardItem {
                dashboard_id: d.dashboard_id,
                title: d.title,
                folder_id: d.folder_id,
                version: d.version,
            })
            .collect(),
        Err(err) => {
            errors.push(scrubber.scrub_text(&format!("list_dashboards failed: {err}")));
            Vec::new()
        }
    };

    let mut recent_error_log_hits = 0u64;
    let mut firing_alerts_set: BTreeSet<String> = BTreeSet::new();
    let mut log_failure_by_host_probe: BTreeMap<(String, String), i64> = BTreeMap::new();
    for res in snapshot.error_logs {
        match res {
            Ok(resp) => {
                recent_error_log_hits = recent_error_log_hits.saturating_add(resp.total);
                for hit in &resp.hits {
                    record_probe_failure_from_log_hit(
                        hit,
                        declared_host_ids,
                        &mut log_failure_by_host_probe,
                    );
                    collect_firing_alert_from_log_hit(hit, scrubber, &mut firing_alerts_set);
                }
            }
            Err(err) => {
                errors.push(scrubber.scrub_text(&format!("error log search failed: {err}")));
            }
        }
    }
    let firing_alerts: Vec<String> = firing_alerts_set.into_iter().take(10).collect();

    let mut prom_series_count = 0usize;
    let mut last_seen_by_host_probe: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut last_seen_by_host: BTreeMap<String, i64> = BTreeMap::new();
    let mut last_failure_by_host_probe: BTreeMap<(String, String), i64> = log_failure_by_host_probe;
    let mut consecutive_failures_by_host_probe: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut max_observed_ts: Option<i64> = streams
        .iter()
        .filter_map(|s| s.doc_time_max_unix_secs)
        .max();

    match snapshot.prom_freshness {
        Ok(resp) => {
            for series in &resp.result {
                let Some(host_id) = series
                    .metric
                    .get(&signal_schema.freshness_host_label)
                    .or_else(|| series.metric.get(&signal_schema.metric_host_label))
                    .or_else(|| series.metric.get("host_id"))
                    .or_else(|| series.metric.get("host"))
                else {
                    continue;
                };
                if !declared_host_ids.is_empty() && !declared_host_ids.contains(host_id) {
                    continue;
                }
                prom_series_count += 1;
                let observed_ts = parse_prom_timestamp_value(&series.value)
                    .or(series.timestamp_seconds)
                    .map(normalize_unix_timestamp_secs);
                let Some(ts) = observed_ts else {
                    continue;
                };
                max_observed_ts = Some(max_observed_ts.map_or(ts, |prev| prev.max(ts)));
                if let Some(probe_id) = series
                    .metric
                    .get(&signal_schema.freshness_probe_label)
                    .or_else(|| series.metric.get("probe_id"))
                {
                    last_seen_by_host_probe
                        .entry((host_id.clone(), probe_id.clone()))
                        .and_modify(|e| *e = (*e).max(ts))
                        .or_insert(ts);
                } else {
                    last_seen_by_host
                        .entry(host_id.clone())
                        .and_modify(|e| *e = (*e).max(ts))
                        .or_insert(ts);
                }
            }
        }
        Err(err) => {
            errors.push(scrubber.scrub_text(&format!("prom freshness query failed: {err}")));
        }
    }

    if let Some(prom_failures_res) = snapshot.prom_failures {
        match prom_failures_res {
            Ok(resp) => {
                for series in &resp.result {
                    if let Some(name) = series.metric.get("__name__")
                        && name != DEFAULT_FAILURE_METRIC
                    {
                        continue;
                    }
                    let Some(host_id) = series
                        .metric
                        .get(&signal_schema.freshness_host_label)
                        .or_else(|| series.metric.get(&signal_schema.metric_host_label))
                        .or_else(|| series.metric.get("host_id"))
                        .or_else(|| series.metric.get("host"))
                    else {
                        continue;
                    };
                    if !declared_host_ids.is_empty() && !declared_host_ids.contains(host_id) {
                        continue;
                    }
                    let Some(probe_id) = series
                        .metric
                        .get(&signal_schema.freshness_probe_label)
                        .or_else(|| series.metric.get("probe_id"))
                    else {
                        continue;
                    };
                    let Some(ts) = parse_prom_timestamp_value(&series.value)
                        .or(series.timestamp_seconds)
                        .map(normalize_unix_timestamp_secs)
                    else {
                        continue;
                    };
                    last_failure_by_host_probe
                        .entry((host_id.clone(), probe_id.clone()))
                        .and_modify(|e| *e = (*e).max(ts))
                        .or_insert(ts);
                }
            }
            Err(err) => {
                errors.push(scrubber.scrub_text(&format!("prom failure query failed: {err}")));
            }
        }
    }

    if let Some(prom_consec_res) = snapshot.prom_consecutive_failures {
        match prom_consec_res {
            Ok(resp) => {
                for series in &resp.result {
                    if let Some(name) = series.metric.get("__name__")
                        && name != DEFAULT_CONSECUTIVE_FAILURES_METRIC
                    {
                        continue;
                    }
                    let Some(host_id) = series
                        .metric
                        .get(&signal_schema.freshness_host_label)
                        .or_else(|| series.metric.get(&signal_schema.metric_host_label))
                        .or_else(|| series.metric.get("host_id"))
                        .or_else(|| series.metric.get("host"))
                    else {
                        continue;
                    };
                    if !declared_host_ids.is_empty() && !declared_host_ids.contains(host_id) {
                        continue;
                    }
                    let Some(probe_id) = series
                        .metric
                        .get(&signal_schema.freshness_probe_label)
                        .or_else(|| series.metric.get("probe_id"))
                    else {
                        continue;
                    };
                    let Some(count) = parse_prom_timestamp_value(&series.value)
                        .and_then(|v| u64::try_from(v).ok())
                    else {
                        continue;
                    };
                    consecutive_failures_by_host_probe
                        .entry((host_id.clone(), probe_id.clone()))
                        .and_modify(|e| *e = (*e).max(count))
                        .or_insert(count);
                }
            }
            Err(err) => {
                errors.push(
                    scrubber.scrub_text(&format!("prom consecutive failures query failed: {err}")),
                );
            }
        }
    }

    // Host liveness for passive `telemetry` probes: last sample timestamp per (metric, host).
    let mut telemetry_last_seen: BTreeMap<(String, String), i64> = BTreeMap::new();
    let mut telemetry_failed: BTreeSet<String> = BTreeSet::new();
    let telemetry_queried: BTreeSet<String> =
        snapshot.telemetry_freshness.keys().cloned().collect();
    for (metric, result) in snapshot.telemetry_freshness {
        match result {
            Ok(resp) => {
                for series in &resp.result {
                    let Some(host_id) = series.metric.get(&signal_schema.metric_host_label) else {
                        continue;
                    };
                    if !declared_host_ids.is_empty() && !declared_host_ids.contains(host_id) {
                        continue;
                    }
                    let Some(ts) = parse_prom_timestamp_value(&series.value)
                        .or(series.timestamp_seconds)
                        .map(normalize_unix_timestamp_secs)
                    else {
                        continue;
                    };
                    max_observed_ts = Some(max_observed_ts.map_or(ts, |prev| prev.max(ts)));
                    telemetry_last_seen
                        .entry((metric.clone(), host_id.clone()))
                        .and_modify(|e| *e = (*e).max(ts))
                        .or_insert(ts);
                }
            }
            Err(err) => {
                errors.push(scrubber.scrub_text(&format!(
                    "telemetry freshness query for '{metric}' failed: {err}"
                )));
                telemetry_failed.insert(metric);
            }
        }
    }
    for metric in plan
        .probes
        .iter()
        .filter(|p| p.kind == ProbeKind::Telemetry)
        .map(|p| p.target.as_str())
        .collect::<BTreeSet<_>>()
    {
        if !telemetry_queried.contains(metric) {
            errors.push(format!(
                "telemetry freshness for '{metric}' was not queried"
            ));
            telemetry_failed.insert(metric.to_string());
        }
    }

    let reference_time = options
        .reference_time_unix_secs
        .or(max_observed_ts)
        .or(Some(DEFAULT_FALLBACK_WINDOW_END_US / 1_000_000));

    let availability_by_host: BTreeMap<&str, HostAvailability> = resolved_hosts
        .iter()
        .map(|h| (h.id.as_str(), h.availability))
        .collect();

    // First pass: determine per-probe raw freshness (Fresh / Failing / Stale / Missing / Unknown).
    let mut entries = Vec::with_capacity(plan.probes.len());
    for probe in &plan.probes {
        let is_telemetry = probe.kind == ProbeKind::Telemetry;
        let last_seen = if is_telemetry {
            telemetry_last_seen
                .get(&(probe.target.clone(), probe.host_id.clone()))
                .copied()
        } else {
            last_seen_by_host_probe
                .get(&(probe.host_id.clone(), probe.probe_id.clone()))
                .copied()
                .or_else(|| last_seen_by_host.get(&probe.host_id).copied())
        };
        let last_failure = if is_telemetry {
            None
        } else {
            last_failure_by_host_probe
                .get(&(probe.host_id.clone(), probe.probe_id.clone()))
                .copied()
        };
        let raw_consecutive_failures = if is_telemetry {
            0
        } else {
            consecutive_failures_by_host_probe
                .get(&(probe.host_id.clone(), probe.probe_id.clone()))
                .copied()
                .unwrap_or(0)
        };
        let threshold = probe
            .interval_seconds
            .saturating_mul(options.freshness_multiplier.max(1));
        let is_intermittent = availability_by_host
            .get(probe.host_id.as_str())
            .is_some_and(|a| a.is_intermittent());

        let (mut state, lag_seconds) =
            if collector_outage || (is_telemetry && telemetry_failed.contains(&probe.target)) {
                // A failed liveness query is uncertainty: never `Missing` (and never `Sleeping`).
                (ProbeFreshnessState::Unknown, None)
            } else {
                match (reference_time, last_seen) {
                    (Some(ref_ts), Some(seen_ts)) => {
                        let lag = ref_ts.saturating_sub(seen_ts).max(0) as u64;
                        if lag <= threshold {
                            (ProbeFreshnessState::Fresh, Some(lag))
                        } else {
                            (ProbeFreshnessState::Stale, Some(lag))
                        }
                    }
                    (_, None) => (ProbeFreshnessState::Missing, None),
                    (None, Some(_)) => (ProbeFreshnessState::Fresh, Some(0)),
                }
            };

        let mut consecutive_failures = 0u64;
        if !collector_outage && !is_telemetry {
            let recovered_since_failure = matches!((last_seen, last_failure), (Some(seen), Some(fail)) if seen > fail)
                && raw_consecutive_failures == 0;
            let failure_newer_than_success = match (last_seen, last_failure) {
                (Some(seen), Some(fail)) => fail >= seen,
                (None, Some(_)) => true,
                _ => false,
            };
            let failure_is_stale_on_offline_intermittent = is_intermittent
                && raw_consecutive_failures == 0
                && state != ProbeFreshnessState::Fresh
                && matches!((reference_time, last_failure), (Some(ref_ts), Some(fail)) if ref_ts.saturating_sub(fail).max(0) as u64 > threshold);

            if !recovered_since_failure
                && !failure_is_stale_on_offline_intermittent
                && (raw_consecutive_failures > 0 || failure_newer_than_success)
            {
                state = ProbeFreshnessState::Failing;
                consecutive_failures = raw_consecutive_failures.max(1);
            }
        }

        entries.push(ProbeFreshnessEntry {
            host_id: probe.host_id.clone(),
            probe_id: probe.probe_id.clone(),
            module: probe.module,
            kind: probe.kind,
            interval_seconds: probe.interval_seconds,
            state,
            last_seen_unix_secs: last_seen,
            lag_seconds,
            last_failure_unix_secs: last_failure,
            consecutive_failures,
        });
    }

    // Second pass: classify offline intermittent hosts as `Sleeping`.
    // An intermittent host is `Sleeping` iff it has ZERO fresh probes (i.e. device is offline).
    // If an intermittent host IS awake (has >= 1 fresh probe), any stale/missing probe on it
    // remains Stale/Missing so real service failures while awake are NEVER hidden!
    if !collector_outage {
        let awake_hosts: BTreeSet<String> = entries
            .iter()
            .filter(|entry| entry.state == ProbeFreshnessState::Fresh)
            .map(|entry| entry.host_id.clone())
            .collect();
        for entry in &mut entries {
            let is_intermittent = availability_by_host
                .get(entry.host_id.as_str())
                .is_some_and(|a| a.is_intermittent());
            let awake = awake_hosts.contains(&entry.host_id);
            if is_intermittent
                && !awake
                && matches!(
                    entry.state,
                    ProbeFreshnessState::Stale | ProbeFreshnessState::Missing
                )
            {
                entry.state = ProbeFreshnessState::Sleeping;
            }
        }
    }

    let fresh = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Fresh)
        .count();
    let failing = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Failing)
        .count();
    let stale = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Stale)
        .count();
    let missing = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Missing)
        .count();
    let sleeping = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Sleeping)
        .count();
    let unknown = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Unknown)
        .count();
    let disabled = entries
        .iter()
        .filter(|e| e.state == ProbeFreshnessState::Disabled)
        .count();

    let hosts = build_host_summaries(resolved_hosts, &entries, collector_outage);

    // Sleeping intermittent hosts NEVER degrade `PrismReport.status`; firing alerts, error logs,
    // failing/stale/missing/unknown probes, and collector errors always degrade it.
    let status = if collector_outage
        || !errors.is_empty()
        || recent_error_log_hits > 0
        || !firing_alerts.is_empty()
        || failing > 0
        || stale > 0
        || missing > 0
        || unknown > 0
    {
        ReportStatus::Degraded
    } else {
        ReportStatus::Ok
    };

    PrismReport {
        schema: REPORT_SCHEMA_VERSION,
        status,
        project_id: config.project.id.clone(),
        environment: config.project.environment.clone(),
        scrub_profile: config.scrub.profile,
        active_modules: plan.active_modules.clone(),
        disabled_modules: plan.disabled_modules.clone(),
        hosts,
        openobserve: OpenObserveReportSummary {
            enabled: true,
            org,
            health,
            stream_count: streams.len(),
            total_documents,
            streams,
            alert_count: alerts.len(),
            enabled_alert_count,
            alerts,
            dashboard_count: dashboards.len(),
            dashboards,
            recent_error_log_hits,
            firing_alerts,
            prom_metric_series_count: prom_series_count,
            errors,
            digest_lines: Vec::new(),
            digest_warnings: Vec::new(),
            digest_blocks: Vec::new(),
        },
        sentry: SentryReportSummary::disabled(),
        probe_freshness: ProbeFreshnessSummary {
            reference_time_unix_secs: reference_time,
            total_planned: entries.len(),
            fresh,
            failing,
            stale,
            missing,
            sleeping,
            unknown,
            disabled,
            entries,
        },
    }
}

fn build_host_summaries(
    resolved_hosts: &[ResolvedHost],
    entries: &[ProbeFreshnessEntry],
    collector_outage: bool,
) -> Vec<ReportHostSummary> {
    resolved_hosts
        .iter()
        .map(|h| {
            let mut planned = 0usize;
            let mut fresh = 0usize;
            let mut failing = 0usize;
            let mut stale = 0usize;
            let mut missing = 0usize;
            let mut sleeping = 0usize;
            let mut unknown = 0usize;
            let mut disabled = 0usize;
            for entry in entries.iter().filter(|e| e.host_id == h.id) {
                planned += 1;
                match entry.state {
                    ProbeFreshnessState::Fresh => fresh += 1,
                    ProbeFreshnessState::Failing => failing += 1,
                    ProbeFreshnessState::Stale => stale += 1,
                    ProbeFreshnessState::Missing => missing += 1,
                    ProbeFreshnessState::Sleeping => sleeping += 1,
                    ProbeFreshnessState::Unknown => unknown += 1,
                    ProbeFreshnessState::Disabled => disabled += 1,
                }
            }
            let health = if collector_outage {
                HostHealthState::Unknown
            } else if planned == 0 {
                HostHealthState::Unmonitored
            } else if failing > 0 || stale > 0 || missing > 0 {
                HostHealthState::Degraded
            } else if unknown > 0 || disabled > 0 {
                // Probes that cannot be evaluated (OpenObserve disabled) are no evidence of health.
                HostHealthState::Unknown
            } else if h.availability.is_intermittent()
                && planned > 0
                && fresh == 0
                && sleeping == planned
            {
                HostHealthState::Sleeping
            } else {
                HostHealthState::Healthy
            };
            ReportHostSummary {
                id: h.id.clone(),
                role: h.role.clone(),
                availability: h.availability,
                health,
                planned_probe_count: planned,
                fresh_probe_count: fresh,
                failing_probe_count: failing,
                stale_probe_count: stale,
                missing_probe_count: missing,
                sleeping_probe_count: sleeping,
                unknown_probe_count: unknown,
            }
        })
        .collect()
}

fn parse_embedded_log_message_json(
    raw_message: &str,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let trimmed = raw_message.trim();
    let json_slice = if trimmed.starts_with('{') {
        trimmed
    } else {
        let start = trimmed.find('{')?;
        &trimmed[start..]
    };
    let parsed = serde_json::Deserializer::from_str(json_slice)
        .into_iter::<serde_json::Value>()
        .next()?
        .ok()?;
    match parsed {
        serde_json::Value::Object(map) => Some(map),
        _ => None,
    }
}

fn non_empty_str<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Option<&'a str> {
    for key in keys {
        if let Some(val) = map
            .get(*key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val);
        }
    }
    None
}

fn extract_log_timestamp_secs(map: &serde_json::Map<String, serde_json::Value>) -> Option<i64> {
    for key in ["_timestamp", "timestamp"] {
        if let Some(val) = map.get(key) {
            let parsed = val
                .as_i64()
                .or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok()))
                .or_else(|| val.as_str().and_then(|s| s.trim().parse::<i64>().ok()));
            if let Some(raw_ts) = parsed {
                return Some(normalize_unix_timestamp_secs(raw_ts));
            }
        }
    }
    None
}

fn extract_kv_token<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for token in text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        if let Some(rest) = cleaned.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
            let value =
                rest.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn format_firing_alert_event(
    map: &serde_json::Map<String, serde_json::Value>,
    scrubber: &Scrubber,
) -> Option<String> {
    let ev = non_empty_str(map, &["event.name"])?;
    if !matches!(
        ev,
        "openobserve.alert"
            | "openobserve.unhealthy"
            | "openobserve.unreachable"
            | "host.disk.critical"
            | "host.disk.warning"
            | "host.source.unavailable"
            | "prism.probe.failed"
            | "alert_bridge.sink.failed"
    ) {
        return None;
    }
    let suffix = non_empty_str(map, &["probe_id", "mount", "source", "sink"]);
    let label = match suffix {
        Some(s) => format!("{ev}:{s}"),
        None => ev.to_string(),
    };
    Some(scrubber.scrub_text(&label))
}

fn collect_firing_alert_from_log_hit(
    hit: &serde_json::Value,
    scrubber: &Scrubber,
    out: &mut BTreeSet<String>,
) {
    let Some(obj) = hit.as_object() else {
        return;
    };
    if let Some(name) = non_empty_str(obj, &["openobserve.alert_name"]) {
        out.insert(scrubber.scrub_text(name));
        return;
    }
    if let Some(label) = format_firing_alert_event(obj, scrubber) {
        out.insert(label);
        return;
    }
    if let Some(msg) = non_empty_str(obj, &["message", "msg"]) {
        if let Some(embedded) = parse_embedded_log_message_json(msg) {
            if let Some(name) = non_empty_str(&embedded, &["openobserve.alert_name"]) {
                out.insert(scrubber.scrub_text(name));
                return;
            }
            if let Some(label) = format_firing_alert_event(&embedded, scrubber) {
                out.insert(label);
                return;
            }
        }
        if let Some(code) = extract_alert_code(msg) {
            out.insert(scrubber.scrub_text(&code));
        }
    }
}

fn record_probe_failure_from_log_hit(
    hit: &serde_json::Value,
    declared_host_ids: &BTreeSet<String>,
    out: &mut BTreeMap<(String, String), i64>,
) {
    let Some(obj) = hit.as_object() else {
        return;
    };
    let raw_message = non_empty_str(obj, &["message", "msg"]);
    let embedded = raw_message.and_then(parse_embedded_log_message_json);
    let embedded_fields = embedded
        .as_ref()
        .and_then(|m| m.get("fields"))
        .and_then(serde_json::Value::as_object);

    let is_probe_failure = non_empty_str(obj, &["event.name"]) == Some("prism.probe.failed")
        || embedded
            .as_ref()
            .and_then(|m| non_empty_str(m, &["event.name"]))
            == Some("prism.probe.failed")
        || raw_message.is_some_and(|m| {
            m.contains("probe execution failed") || m.contains("prism.probe.failed")
        });
    if !is_probe_failure {
        return;
    }

    let Some(host_id) = non_empty_str(obj, &["host_id", "host.name"])
        .or_else(|| {
            embedded
                .as_ref()
                .and_then(|m| non_empty_str(m, &["host_id", "host.name"]))
        })
        .or_else(|| embedded_fields.and_then(|m| non_empty_str(m, &["host_id", "host.name"])))
        .or_else(|| non_empty_str(obj, &["host_name", "resources_host_name"]))
        .or_else(|| {
            raw_message.and_then(|m| {
                extract_kv_token(m, "host_id").or_else(|| extract_kv_token(m, "host"))
            })
        })
    else {
        return;
    };
    if !declared_host_ids.is_empty() && !declared_host_ids.contains(host_id) {
        return;
    }

    let Some(probe_id) = non_empty_str(obj, &["probe_id"])
        .or_else(|| {
            embedded
                .as_ref()
                .and_then(|m| non_empty_str(m, &["probe_id"]))
        })
        .or_else(|| embedded_fields.and_then(|m| non_empty_str(m, &["probe_id"])))
        .or_else(|| {
            raw_message.and_then(|m| {
                extract_kv_token(m, "probe_id").or_else(|| extract_kv_token(m, "probe"))
            })
        })
    else {
        return;
    };

    let Some(ts) = extract_log_timestamp_secs(obj)
        .or_else(|| embedded.as_ref().and_then(extract_log_timestamp_secs))
    else {
        return;
    };

    out.entry((host_id.to_string(), probe_id.to_string()))
        .and_modify(|e| *e = (*e).max(ts))
        .or_insert(ts);
}

pub fn normalize_unix_timestamp_secs(raw: i64) -> i64 {
    if raw.unsigned_abs() >= MICROSECOND_THRESHOLD {
        raw / 1_000_000
    } else {
        raw
    }
}

fn parse_prom_timestamp_value(raw: &str) -> Option<i64> {
    if let Ok(i) = raw.trim().parse::<i64>() {
        return Some(i);
    }
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
        .map(|f| f as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openobserve::PromQuerySeries;

    fn sample_config_and_inventory() -> (PrismConfig, InventoryDocument) {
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
id = "disk-root"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
[[probes]]
id = "svc-health"
kind = "http"
target = "http://127.0.0.1:8080/healthz"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();

        let inv = InventoryDocument::parse_json(
            r#"{
            "schema": 1,
            "hosts": [
                {"id": "hub-01", "role": "hub", "availability": "always_on"},
                {"id": "workstation-01", "role": "workstation", "availability": "intermittent"},
                {"id": "workstation-02", "role": "workstation", "availability": "intermittent"}
            ]
        }"#,
        )
        .unwrap();
        (cfg, inv)
    }

    fn healthy_snapshot(series: Vec<PromQuerySeries>) -> OpenObserveSnapshotInput {
        OpenObserveSnapshotInput {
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
                result: series,
            }),
            prom_failures: None,
            prom_consecutive_failures: None,
            telemetry_freshness: BTreeMap::new(),
        }
    }

    fn series_point(host: &str, probe: &str, ts: i64) -> PromQuerySeries {
        let mut metric = BTreeMap::new();
        metric.insert("host_id".to_string(), host.to_string());
        metric.insert("probe_id".to_string(), probe.to_string());
        PromQuerySeries {
            metric,
            timestamp_seconds: Some(ts),
            value: ts.to_string(),
        }
    }

    #[test]
    fn offline_intermittent_hosts_evaluate_as_sleeping_and_keep_report_ok() {
        let (cfg, inv) = sample_config_and_inventory();
        let ref_ts = 1_797_444_000;
        let snapshot = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 10),
            series_point("hub-01", "svc-health", ref_ts - 10),
            // workstation-01 has stale timestamps from yesterday; workstation-02 has none at all.
            series_point("workstation-01", "disk-root", ref_ts - 36_000),
            series_point("workstation-01", "svc-health", ref_ts - 36_000),
        ]);
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(report.status, ReportStatus::Ok);
        assert_eq!(report.probe_freshness.fresh, 2);
        assert_eq!(report.probe_freshness.sleeping, 4);
        assert_eq!(report.probe_freshness.stale, 0);
        assert_eq!(report.probe_freshness.missing, 0);

        let hub = report.hosts.iter().find(|h| h.id == "hub-01").unwrap();
        let ws1 = report
            .hosts
            .iter()
            .find(|h| h.id == "workstation-01")
            .unwrap();
        let ws2 = report
            .hosts
            .iter()
            .find(|h| h.id == "workstation-02")
            .unwrap();
        assert_eq!(hub.health, HostHealthState::Healthy);
        assert_eq!(ws1.health, HostHealthState::Sleeping);
        assert_eq!(ws2.health, HostHealthState::Sleeping);
    }

    #[test]
    fn awake_intermittent_host_with_failing_probe_still_alerts_and_always_on_down_degrades() {
        let (cfg, inv) = sample_config_and_inventory();
        let ref_ts = 1_797_444_000;
        // hub-01 healthy, workstation-01 awake (disk-root fresh) but svc-health stale!
        let snapshot = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 10),
            series_point("hub-01", "svc-health", ref_ts - 10),
            series_point("workstation-01", "disk-root", ref_ts - 10),
            series_point("workstation-01", "svc-health", ref_ts - 600),
        ]);
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(report.status, ReportStatus::Degraded);
        let ws1 = report
            .hosts
            .iter()
            .find(|h| h.id == "workstation-01")
            .unwrap();
        let ws2 = report
            .hosts
            .iter()
            .find(|h| h.id == "workstation-02")
            .unwrap();
        assert_eq!(ws1.health, HostHealthState::Degraded);
        assert_eq!(ws1.stale_probe_count, 1);
        assert_eq!(ws2.health, HostHealthState::Sleeping);

        // Collector-wide outage -> hosts become Unknown with single collector alert.
        let outage = OpenObserveSnapshotInput {
            healthz: Err("connection refused".to_string()),
            streams: Err("connection refused".to_string()),
            alerts: Err("connection refused".to_string()),
            dashboards: Err("connection refused".to_string()),
            error_logs: Vec::new(),
            prom_freshness: Err("connection refused".to_string()),
            prom_failures: None,
            prom_consecutive_failures: None,
            telemetry_freshness: BTreeMap::new(),
        };
        let report_outage =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(outage), None).unwrap();
        assert_eq!(report_outage.status, ReportStatus::Degraded);
        assert_eq!(
            report_outage.openobserve.health,
            OpenObserveHealthState::Unreachable
        );
        assert!(
            report_outage
                .hosts
                .iter()
                .all(|h| h.health == HostHealthState::Unknown)
        );
    }

    fn fleet_inventory() -> InventoryDocument {
        InventoryDocument::parse_json(
            r#"{
            "schema": 1,
            "hosts": [
                {"id": "hub-01", "role": "hub", "availability": "always_on"},
                {"id": "runner-01", "role": "ci", "availability": "always_on"},
                {"id": "edge-01", "role": "hosting", "availability": "always_on"},
                {"id": "workstation-01", "role": "workstation", "availability": "intermittent"},
                {"id": "workstation-02", "role": "workstation", "availability": "intermittent"}
            ]
        }"#,
        )
        .unwrap()
    }

    fn telemetry_config() -> PrismConfig {
        PrismConfig::parse_toml(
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
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[[probes]]
id = "host-telemetry"
kind = "telemetry"
target = "host_memory_total_bytes"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap()
    }

    fn host_sample(host: &str, ts: i64) -> PromQuerySeries {
        let mut metric = BTreeMap::new();
        metric.insert("host".to_string(), host.to_string());
        PromQuerySeries {
            metric,
            timestamp_seconds: Some(ts),
            value: ts.to_string(),
        }
    }

    fn telemetry_snapshot(
        result: Result<Vec<PromQuerySeries>, String>,
    ) -> OpenObserveSnapshotInput {
        let mut snapshot = healthy_snapshot(Vec::new());
        snapshot.telemetry_freshness.insert(
            "host_memory_total_bytes".to_string(),
            result.map(|series| PromQueryResponse {
                status: "success".to_string(),
                result_type: "vector".to_string(),
                result: series,
            }),
        );
        snapshot
    }

    fn health_of(report: &PrismReport, id: &str) -> HostHealthState {
        report.hosts.iter().find(|h| h.id == id).unwrap().health
    }

    #[test]
    fn host_with_zero_planned_probes_is_unmonitored_and_never_healthy() {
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
id = "disk-root"
kind = "filesystem"
target = "/"
host_id = "hub-01"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();
        let inv = fleet_inventory();
        let ref_ts = 1_797_444_000;
        let snapshot = healthy_snapshot(vec![series_point("hub-01", "disk-root", ref_ts - 10)]);
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();

        assert_eq!(health_of(&report, "hub-01"), HostHealthState::Healthy);
        for id in ["runner-01", "edge-01", "workstation-01", "workstation-02"] {
            assert_eq!(health_of(&report, id), HostHealthState::Unmonitored, "{id}");
        }
        assert_eq!(report.status, ReportStatus::Degraded);

        // Same without any OpenObserve snapshot: still unmonitored, still degraded.
        let offline = evaluate_report_pure(&cfg, Some(&inv), &[], &opts, None, None).unwrap();
        assert_eq!(
            health_of(&offline, "runner-01"),
            HostHealthState::Unmonitored
        );
        assert_eq!(offline.status, ReportStatus::Degraded);
    }

    #[test]
    fn telemetry_probe_covers_every_host_red_for_silent_always_on_sleeping_for_intermittent() {
        let cfg = telemetry_config();
        let inv = fleet_inventory();
        let ref_ts = 1_797_444_000;
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };

        // hub fresh, runner-01 last sample 10 minutes ago, edge-01 absent, workstation-01 absent, workstation-02 fresh.
        let snapshot = telemetry_snapshot(Ok(vec![
            host_sample("hub-01", ref_ts - 10),
            host_sample("runner-01", ref_ts - 600),
            host_sample("workstation-02", ref_ts - 20),
            host_sample("undeclared-ghost", ref_ts),
        ]));
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(report.probe_freshness.total_planned, 5);
        assert!(report.hosts.iter().all(|h| h.planned_probe_count == 1));
        assert_eq!(health_of(&report, "hub-01"), HostHealthState::Healthy);
        assert_eq!(health_of(&report, "runner-01"), HostHealthState::Degraded);
        assert_eq!(health_of(&report, "edge-01"), HostHealthState::Degraded);
        assert_eq!(
            health_of(&report, "workstation-01"),
            HostHealthState::Sleeping
        );
        assert_eq!(
            health_of(&report, "workstation-02"),
            HostHealthState::Healthy
        );
        assert_eq!(report.status, ReportStatus::Degraded);

        // All always_on hosts fresh and a sleeping workstation: the report is OK.
        let snapshot = telemetry_snapshot(Ok(vec![
            host_sample("hub-01", ref_ts - 10),
            host_sample("runner-01", ref_ts - 30),
            host_sample("edge-01", ref_ts - 170),
            host_sample("workstation-02", ref_ts - 20),
        ]));
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(health_of(&report, "edge-01"), HostHealthState::Healthy);
        assert_eq!(
            health_of(&report, "workstation-01"),
            HostHealthState::Sleeping
        );
        assert_eq!(report.status, ReportStatus::Ok);
    }

    #[test]
    fn failed_or_missing_telemetry_query_is_unknown_never_sleeping_or_healthy() {
        let cfg = telemetry_config();
        let inv = fleet_inventory();
        let opts = ReportOptions {
            reference_time_unix_secs: Some(1_797_444_000),
            ..Default::default()
        };

        let failed = telemetry_snapshot(Err("promql 500".to_string()));
        let not_queried = healthy_snapshot(Vec::new());
        for snapshot in [failed, not_queried] {
            let report =
                evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
            assert_eq!(report.status, ReportStatus::Degraded);
            assert!(!report.openobserve.errors.is_empty());
            assert_eq!(report.probe_freshness.unknown, 5);
            assert!(
                report
                    .hosts
                    .iter()
                    .all(|h| h.health == HostHealthState::Unknown),
                "{:?}",
                report.hosts
            );
        }
    }

    #[test]
    fn probes_that_cannot_be_evaluated_are_unknown_never_healthy() {
        // OpenObserve disabled: planned probes exist but nothing can evaluate them.
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "fleet-demo"
environment = "production"
[modules.host_probes]
enabled = true
[[probes]]
id = "disk-root"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();
        let inv = fleet_inventory();
        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &ReportOptions::default(), None, None)
                .unwrap();
        assert_eq!(report.probe_freshness.disabled, 5);
        assert!(
            report
                .hosts
                .iter()
                .all(|h| h.health == HostHealthState::Unknown),
            "{:?}",
            report.hosts
        );
        assert_eq!(report.status, ReportStatus::Degraded);
    }

    #[test]
    fn probe_failure_surfaces_immediately_in_report_without_waiting_freshness_multiplier() {
        let (cfg, inv) = sample_config_and_inventory();
        let ref_ts = 1_797_444_000;
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };

        // hub-01 succeeded 20s ago (well within 3x60s=180s freshness window), then FAILED 5s ago!
        let mut fail_metric = BTreeMap::new();
        fail_metric.insert("__name__".to_string(), DEFAULT_FAILURE_METRIC.to_string());
        fail_metric.insert("host_id".to_string(), "hub-01".to_string());
        fail_metric.insert("probe_id".to_string(), "svc-health".to_string());

        let mut streak_metric = BTreeMap::new();
        streak_metric.insert(
            "__name__".to_string(),
            DEFAULT_CONSECUTIVE_FAILURES_METRIC.to_string(),
        );
        streak_metric.insert("host_id".to_string(), "hub-01".to_string());
        streak_metric.insert("probe_id".to_string(), "svc-health".to_string());

        let mut snapshot = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 10),
            series_point("hub-01", "svc-health", ref_ts - 20),
        ]);
        snapshot.prom_failures = Some(Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![PromQuerySeries {
                metric: fail_metric.clone(),
                timestamp_seconds: Some(ref_ts - 5),
                value: (ref_ts - 5).to_string(),
            }],
        }));
        snapshot.prom_consecutive_failures = Some(Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![PromQuerySeries {
                metric: streak_metric.clone(),
                timestamp_seconds: Some(ref_ts - 5),
                value: "2".to_string(),
            }],
        }));

        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(report.status, ReportStatus::Degraded);
        assert_eq!(report.probe_freshness.failing, 1);
        assert_eq!(report.probe_freshness.fresh, 1);
        let hub = report.hosts.iter().find(|h| h.id == "hub-01").unwrap();
        assert_eq!(hub.health, HostHealthState::Degraded);
        assert_eq!(hub.failing_probe_count, 1);
        let svc_entry = report
            .probe_freshness
            .entries
            .iter()
            .find(|e| e.host_id == "hub-01" && e.probe_id == "svc-health")
            .unwrap();
        assert_eq!(svc_entry.state, ProbeFreshnessState::Failing);
        assert_eq!(svc_entry.last_failure_unix_secs, Some(ref_ts - 5));
        assert_eq!(svc_entry.consecutive_failures, 2);

        // Once the probe recovers (last_success newer than last_failure and consecutive_failures=0),
        // it returns cleanly to Fresh / Healthy / Ok.
        let mut recovered = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 2),
            series_point("hub-01", "svc-health", ref_ts - 1),
        ]);
        recovered.prom_failures = Some(Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![PromQuerySeries {
                metric: fail_metric,
                timestamp_seconds: Some(ref_ts - 5),
                value: (ref_ts - 5).to_string(),
            }],
        }));
        recovered.prom_consecutive_failures = Some(Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![PromQuerySeries {
                metric: streak_metric,
                timestamp_seconds: Some(ref_ts - 1),
                value: "0".to_string(),
            }],
        }));
        let rep_ok =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(recovered), None).unwrap();
        assert_eq!(rep_ok.status, ReportStatus::Ok);
        assert_eq!(rep_ok.probe_freshness.failing, 0);
        assert_eq!(rep_ok.probe_freshness.fresh, 2);
        assert_eq!(health_of(&rep_ok, "hub-01"), HostHealthState::Healthy);
    }

    #[test]
    fn report_degrades_on_unresolved_sentry_issues_or_recent_error_logs_even_when_probes_fresh() {
        let (cfg, inv) = sample_config_and_inventory();
        let ref_ts = 1_797_444_000;
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            ..Default::default()
        };

        // 1. All always_on probes fresh, intermittent hosts sleeping, but Sentry has 2 unresolved issues -> Degraded!
        let snapshot = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 10),
            series_point("hub-01", "svc-health", ref_ts - 10),
        ]);
        let sentry = SentryReportSummary {
            enabled: true,
            org: Some("org".to_string()),
            project: Some("proj".to_string()),
            projects: Vec::new(),
            unresolved_issue_count: 2,
            new_24h_issue_count: 1,
            active_24h_issue_count: 2,
            unresolved_issues: vec![ReportSentryIssueItem {
                project: None,
                id: "1001".to_string(),
                short_id: Some("PROJ-1".to_string()),
                title: "Upstream timeout".to_string(),
                level: Some("error".to_string()),
                count: Some("5".to_string()),
            }],
            sampled_event_count: 2,
            correlated_incident_count: 0,
            uncorrelated_event_count: 2,
            rate_limited: false,
            errors: Vec::new(),
        };
        let rep_sentry = evaluate_report_pure(
            &cfg,
            Some(&inv),
            &[],
            &opts,
            Some(snapshot.clone()),
            Some(sentry),
        )
        .unwrap();
        assert_eq!(rep_sentry.status, ReportStatus::Degraded);

        // 2. All probes fresh, Sentry disabled, but OpenObserve has error logs / firing alert -> Degraded!
        let mut oo_err_snapshot = snapshot;
        oo_err_snapshot.error_logs = vec![Ok(LogSearchResponse {
            took: Some(1),
            total: 3,
            hits: vec![serde_json::json!({
                "_timestamp": ref_ts,
                "host_id": "hub-01",
                "message": "FLEET_HEALTH_ALERT failed_units=worker.service"
            })],
        })];
        let rep_logs =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(oo_err_snapshot), None)
                .unwrap();
        assert_eq!(rep_logs.status, ReportStatus::Degraded);
        assert_eq!(rep_logs.openobserve.recent_error_log_hits, 3);
        assert_eq!(
            rep_logs.openobserve.firing_alerts,
            vec!["FLEET_HEALTH_ALERT".to_string()]
        );
    }

    #[test]
    fn log_based_probe_failure_fallback_parses_json_message_from_host_metrics_logs_v1_columns() {
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "fleet-log-fallback"
environment = "production"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_env = "OO_TOKEN"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[[probes]]
id = "disk-root"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
[[probes]]
id = "svc-health"
kind = "http"
target = "http://127.0.0.1:8080/healthz"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();
        let inv = InventoryDocument::parse_json(
            r#"{
            "schema": 1,
            "hosts": [
                {"id": "hub-01", "role": "hub", "availability": "always_on"}
            ]
        }"#,
        )
        .unwrap();

        // Confirm build_error_log_sql selects the exact 5 columns exercised below.
        let schema = cfg.modules.openobserve.resolved_signal_schema().unwrap();
        let sql = schema
            .build_error_log_sql("system_logs", &["hub-01".to_string()], 50)
            .unwrap();
        assert!(
            sql.starts_with(
                "SELECT _timestamp, host_name, service_name, severity, message FROM \"system_logs\""
            ),
            "unexpected SQL columns: {sql}"
        );

        let ref_ts = 1_797_444_000;
        let opts = ReportOptions {
            reference_time_unix_secs: Some(ref_ts),
            signal_schema: Some(schema),
            ..Default::default()
        };

        // Failure metrics are absent (prom_failures=None, prom_consecutive_failures=None) and last
        // success is fresh (20s ago < 3x60s=180s), so ONLY the 5-column log fallback can detect
        // the failure immediately!
        let mut snapshot = healthy_snapshot(vec![
            series_point("hub-01", "disk-root", ref_ts - 10),
            series_point("hub-01", "svc-health", ref_ts - 20),
        ]);
        let fail_ts = ref_ts - 5;
        let embedded_msg = serde_json::json!({
            "timestamp": fail_ts,
            "severity": "ERROR",
            "event.name": "prism.probe.failed",
            "host_id": "hub-01",
            "probe_id": "svc-health",
            "probe_kind": "http",
            "consecutive_failures": 2,
            "detail": "HTTP 500",
            "message": "probe execution failed: host=hub-01 probe=svc-health kind=http consecutive_failures=2 detail=HTTP 500"
        })
        .to_string();
        let undeclared_msg = serde_json::json!({
            "timestamp": fail_ts,
            "severity": "ERROR",
            "event.name": "prism.probe.failed",
            "host_id": "ghost-node",
            "probe_id": "disk-root",
            "message": "probe execution failed: host=ghost-node probe=disk-root"
        })
        .to_string();

        // EXACT 5 columns returned by build_error_log_sql: _timestamp, host_name, service_name, severity, message.
        snapshot.error_logs = vec![Ok(LogSearchResponse {
            took: Some(2),
            total: 2,
            hits: vec![
                serde_json::json!({
                    "_timestamp": fail_ts * 1_000_000,
                    "host_name": "hub-01",
                    "service_name": "oxi-prism",
                    "severity": "ERROR",
                    "message": embedded_msg,
                }),
                serde_json::json!({
                    "_timestamp": fail_ts * 1_000_000,
                    "host_name": "ghost-node",
                    "service_name": "oxi-prism",
                    "severity": "ERROR",
                    "message": undeclared_msg,
                }),
            ],
        })];

        let report =
            evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None).unwrap();
        assert_eq!(report.status, ReportStatus::Degraded);
        assert_eq!(report.probe_freshness.failing, 1);
        assert_eq!(report.probe_freshness.fresh, 1);
        assert!(
            report
                .openobserve
                .firing_alerts
                .contains(&"prism.probe.failed:svc-health".to_string()),
            "firing_alerts={:?}",
            report.openobserve.firing_alerts
        );

        let hub = report.hosts.iter().find(|h| h.id == "hub-01").unwrap();
        assert_eq!(hub.health, HostHealthState::Degraded);
        assert_eq!(hub.failing_probe_count, 1);

        let svc = report
            .probe_freshness
            .entries
            .iter()
            .find(|e| e.host_id == "hub-01" && e.probe_id == "svc-health")
            .unwrap();
        assert_eq!(svc.state, ProbeFreshnessState::Failing);
        assert_eq!(svc.last_failure_unix_secs, Some(fail_ts));
        assert_eq!(svc.consecutive_failures, 1);

        let disk = report
            .probe_freshness
            .entries
            .iter()
            .find(|e| e.host_id == "hub-01" && e.probe_id == "disk-root")
            .unwrap();
        assert_eq!(disk.state, ProbeFreshnessState::Fresh);
        assert_eq!(disk.last_failure_unix_secs, None);
    }

    #[test]
    fn sentry_24h_counts_classify_new_active_backlog_and_malformed_timestamps_safely() {
        let make_issue = |id: &str, first: Option<&str>, last: Option<&str>| SentryIssue {
            id: id.to_string(),
            short_id: Some(format!("PROJ-{id}")),
            title: format!("Issue {id}"),
            culprit: None,
            level: Some("error".to_string()),
            status: "unresolved".to_string(),
            count: Some("1".to_string()),
            first_seen: first.map(str::to_string),
            last_seen: last.map(str::to_string),
            permalink: None,
            metadata: serde_json::Value::Null,
        };

        // Reference time: 2026-12-25T04:00:00Z
        let ref_secs = parse_rfc3339_unix_secs("2026-12-25T04:00:00Z").unwrap();
        let issues = vec![
            // Brand new within 24h (both first_seen and last_seen in window)
            make_issue(
                "1",
                Some("2026-12-24T12:00:00Z"),
                Some("2026-12-25T03:30:00Z"),
            ),
            // Carried-over issue that fired again within 24h (active only, not new)
            make_issue(
                "2",
                Some("2026-12-10T01:00:00Z"),
                Some("2026-12-24T04:00:00Z"), // exact 24h boundary -> included
            ),
            // Pure carried-over backlog (older than 24h by 1 second)
            make_issue(
                "3",
                Some("2026-12-01T00:00:00Z"),
                Some("2026-12-24T03:59:59Z"),
            ),
            // Missing / unparseable / non-ASCII timestamps must never panic
            make_issue("4", None, Some("not-a-timestamp")),
            make_issue("5", Some("2026-12-24T04:00:🔥0Z"), None),
        ];

        assert_eq!(count_recent_sentry_issues_24h(&issues, ref_secs), (1, 2));
        assert_eq!(count_recent_sentry_issues_24h(&issues, 0), (0, 0));

        // Legacy JSON without new_24h_issue_count / active_24h_issue_count deserializes cleanly.
        let legacy = r#"{
            "enabled": true,
            "org": "demo",
            "project": "app",
            "unresolved_issue_count": 3,
            "sampled_event_count": 0,
            "correlated_incident_count": 0,
            "uncorrelated_event_count": 0,
            "rate_limited": false,
            "errors": []
        }"#;
        let decoded: SentryReportSummary = serde_json::from_str(legacy).unwrap();
        assert_eq!(decoded.new_24h_issue_count, 0);
        assert_eq!(decoded.active_24h_issue_count, 0);
    }
}
