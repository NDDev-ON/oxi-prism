use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::alert_bridge::normalize_volatile_alert_text;
use crate::config::{ConfigError, PrismConfig};
use crate::openobserve::OpenObserveError;
use crate::scrub::{ScrubError, Scrubber};
use crate::sentry_read::{SentryIssueEvent, SentryReadError, validate_hex_id_32};
use crate::signal_schema::ResolvedSignalSchema;

pub const CORRELATION_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_CORRELATION_WINDOW_SECONDS: u64 = 900;
pub const MAX_CORRELATION_WINDOW_SECONDS: u64 = 3600;
pub const MIN_CORRELATION_WINDOW_SECONDS: u64 = 60;
pub const MAX_CORRELATION_LOG_HITS: u64 = 500;
pub const MAX_CORRELATION_EVENTS: usize = 200;
pub const EVENTS_PER_ISSUE_CAP: u32 = 3;

const MAX_EXCERPTS_PER_INCIDENT: usize = 5;
const MAX_EXCERPT_CHARS: usize = 256;
const MICROSECOND_THRESHOLD: u64 = 1_000_000_000_000;

#[derive(Debug, Error)]
pub enum CorrelationError {
    #[error("correlation requires both openobserve and sentry read modules enabled")]
    ModulesDisabled,
    #[error(transparent)]
    OpenObserve(#[from] OpenObserveError),
    #[error(transparent)]
    SentryRead(#[from] SentryReadError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Scrub(#[from] ScrubError),
    #[error(transparent)]
    ProbePlan(#[from] crate::probe::ProbePlanError),
    #[error(transparent)]
    SignalSchema(#[from] crate::signal_schema::SignalSchemaError),
    #[error("invalid trace id '{value}' (must be 32 lowercase hex chars)")]
    InvalidTraceId { value: String },
    #[error("invalid correlation window: {reason}")]
    InvalidWindow { reason: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationConfidence {
    ExactTrace,
    ExactSentryEventId,
    ReleaseFingerprint,
    LowConfidenceHostService,
}

impl CorrelationConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactTrace => "exact_trace",
            Self::ExactSentryEventId => "exact_sentry_event_id",
            Self::ReleaseFingerprint => "release_fingerprint",
            Self::LowConfidenceHostService => "low_confidence_host_service",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedIncident {
    pub incident_id: String,
    pub confidence: CorrelationConfidence,
    pub trace_id: Option<String>,
    pub sentry_event_ids: Vec<String>,
    pub sentry_issue_ids: Vec<String>,
    pub openobserve_streams: Vec<String>,
    pub release: Option<String>,
    pub fingerprint: Option<String>,
    pub host_ids: Vec<String>,
    pub service: Option<String>,
    pub first_seen_unix_secs: Option<i64>,
    pub last_seen_unix_secs: Option<i64>,
    pub sentry_messages: Vec<String>,
    pub log_excerpts: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationWindowExclusions {
    pub sentry_outside_window: usize,
    pub sentry_unknown_timestamp: usize,
    pub logs_outside_window: usize,
    pub logs_unknown_timestamp: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationReport {
    pub schema: u32,
    pub project_id: String,
    pub environment: String,
    pub generated_at_unix_secs: u64,
    pub window_seconds: u64,
    pub trace_filter: Option<String>,
    pub confidence_counts: BTreeMap<String, usize>,
    pub incidents: Vec<CorrelatedIncident>,
    pub correlated_sentry_event_ids: Vec<String>,
    pub uncorrelated_sentry_event_ids: Vec<String>,
    #[serde(default)]
    pub window_exclusions: CorrelationWindowExclusions,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelationInput {
    pub trace_filter: Option<String>,
    pub window_seconds: u64,
    pub now_unix_secs: u64,
    pub sentry_events: Vec<SentryIssueEvent>,
    pub openobserve_hits: Vec<Value>,
    pub declared_host_ids: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationQueryOptions {
    pub trace_filter: Option<String>,
    pub window_seconds: u64,
    pub now_unix_secs: Option<u64>,
}

impl Default for CorrelationQueryOptions {
    fn default() -> Self {
        Self {
            trace_filter: None,
            window_seconds: DEFAULT_CORRELATION_WINDOW_SECONDS,
            now_unix_secs: None,
        }
    }
}

pub fn validate_correlation_options(
    trace_filter: Option<&str>,
    window_seconds: u64,
) -> Result<(), CorrelationError> {
    if !(MIN_CORRELATION_WINDOW_SECONDS..=MAX_CORRELATION_WINDOW_SECONDS).contains(&window_seconds)
    {
        return Err(CorrelationError::InvalidWindow {
            reason: "window_seconds must be in 60..=3600",
        });
    }
    if let Some(trace) = trace_filter
        && validate_hex_id_32(trace).is_err()
    {
        return Err(CorrelationError::InvalidTraceId {
            value: trace.to_string(),
        });
    }
    Ok(())
}

fn within_report_window(
    timestamp: Option<i64>,
    start: i64,
    end: i64,
    outside: &mut usize,
    unknown: &mut usize,
) -> bool {
    match timestamp {
        Some(t) if (start..=end).contains(&t) => true,
        Some(_) => {
            *outside += 1;
            false
        }
        None => {
            *unknown += 1;
            false
        }
    }
}

/// Pure, in-memory deterministic cross-signal correlation engine.
pub fn correlate_inputs(
    config: &PrismConfig,
    input: &CorrelationInput,
) -> Result<CorrelationReport, CorrelationError> {
    validate_correlation_options(input.trace_filter.as_deref(), input.window_seconds)?;
    let scrubber = config.scrubber()?;
    let signal_schema = config.modules.openobserve.resolved_signal_schema()?;
    let declared_hosts: BTreeSet<String> = input.declared_host_ids.iter().cloned().collect();
    let allowed_services: BTreeSet<String> = input
        .services
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // The log search itself is time-bounded, but Sentry returns recent events for all listed
    // issues, including old ones. Both sides must obey the report window before matching or
    // calculating coverage. Unknown timestamps are reported separately, not fabricated.
    let end = i64::try_from(input.now_unix_secs).unwrap_or(i64::MAX);
    let start = end.saturating_sub(input.window_seconds as i64);
    let mut window_exclusions = CorrelationWindowExclusions::default();

    let norm_events: Vec<NormalizedEvent> = input
        .sentry_events
        .iter()
        .take(MAX_CORRELATION_EVENTS)
        .map(|e| normalize_sentry_event(e, &scrubber))
        .filter(|e| {
            within_report_window(
                e.timestamp_unix_secs,
                start,
                end,
                &mut window_exclusions.sentry_outside_window,
                &mut window_exclusions.sentry_unknown_timestamp,
            )
        })
        .filter(|e| {
            if let Some(tf) = input.trace_filter.as_deref()
                && e.trace_id.as_deref() != Some(tf)
            {
                return false;
            }
            if !allowed_services.is_empty()
                && let Some(svc) = e.service.as_deref()
                && !allowed_services.contains(&svc.to_ascii_lowercase())
            {
                return false;
            }
            true
        })
        .collect();

    let norm_hits: Vec<NormalizedLogHit> = input
        .openobserve_hits
        .iter()
        .take(MAX_CORRELATION_LOG_HITS as usize)
        .filter_map(|v| normalize_log_hit(v, &signal_schema, &scrubber))
        .filter(|h| {
            within_report_window(
                h.timestamp_unix_secs,
                start,
                end,
                &mut window_exclusions.logs_outside_window,
                &mut window_exclusions.logs_unknown_timestamp,
            )
        })
        .filter(|h| {
            if !declared_hosts.is_empty()
                && let Some(host) = h.host_id.as_deref()
                && !declared_hosts.contains(host)
            {
                return false;
            }
            if let Some(tf) = input.trace_filter.as_deref()
                && h.trace_id.as_deref() != Some(tf)
            {
                return false;
            }
            if !allowed_services.is_empty()
                && let Some(svc) = h.service.as_deref()
                && !allowed_services.contains(&svc.to_ascii_lowercase())
            {
                return false;
            }
            true
        })
        .collect();

    let mut builders: BTreeMap<String, IncidentBuilder> = BTreeMap::new();
    let mut correlated_event_ids = BTreeSet::new();
    let mut all_event_ids = BTreeSet::new();

    for ev in &norm_events {
        all_event_ids.insert(ev.event_id.clone());
        let mut matched_higher = false;

        // Pass 1..3: ExactTrace -> ExactSentryEventId -> ReleaseFingerprint
        for hit in &norm_hits {
            if let Some(tf) = input.trace_filter.as_deref() {
                if ev.trace_id.as_deref() == Some(tf) && hit.trace_id.as_deref() == Some(tf) {
                    let key = format!("exact_trace:{tf}");
                    builders
                        .entry(key.clone())
                        .or_insert_with(|| {
                            IncidentBuilder::new(key, CorrelationConfidence::ExactTrace)
                        })
                        .record(ev, hit);
                    correlated_event_ids.insert(ev.event_id.clone());
                    matched_higher = true;
                }
                continue;
            }

            if let (Some(et), Some(ht)) = (ev.trace_id.as_deref(), hit.trace_id.as_deref())
                && et == ht
            {
                let key = format!("exact_trace:{et}");
                builders
                    .entry(key.clone())
                    .or_insert_with(|| IncidentBuilder::new(key, CorrelationConfidence::ExactTrace))
                    .record(ev, hit);
                correlated_event_ids.insert(ev.event_id.clone());
                matched_higher = true;
                continue;
            }

            if hit.sentry_event_id.as_deref() == Some(ev.event_id.as_str()) {
                let key = format!("exact_sentry_event_id:{}", ev.event_id);
                builders
                    .entry(key.clone())
                    .or_insert_with(|| {
                        IncidentBuilder::new(key, CorrelationConfidence::ExactSentryEventId)
                    })
                    .record(ev, hit);
                correlated_event_ids.insert(ev.event_id.clone());
                matched_higher = true;
                continue;
            }

            if matches_release_fingerprint(ev, hit, input.window_seconds) {
                let release = ev.release.as_deref().unwrap_or("");
                let service = ev
                    .service
                    .as_deref()
                    .or(hit.service.as_deref())
                    .unwrap_or("unknown");
                let fp = ev.fingerprint.as_deref().unwrap_or("");
                let key = format!("release_fingerprint:{release}|{service}|{fp}");
                builders
                    .entry(key.clone())
                    .or_insert_with(|| {
                        IncidentBuilder::new(key, CorrelationConfidence::ReleaseFingerprint)
                    })
                    .record(ev, hit);
                correlated_event_ids.insert(ev.event_id.clone());
                matched_higher = true;
            }
        }

        // Pass 4: LowConfidenceHostService only when no higher-confidence match occurred.
        if !matched_higher && input.trace_filter.is_none() {
            for hit in &norm_hits {
                if matches_low_confidence_host_service(
                    ev,
                    hit,
                    &declared_hosts,
                    input.window_seconds,
                ) {
                    let host = ev.host_id.as_deref().unwrap_or("unknown");
                    let service = ev.service.as_deref().unwrap_or("unknown");
                    let severity = ev.severity.as_deref().unwrap_or("error");
                    let ts = ev
                        .timestamp_unix_secs
                        .or(hit.timestamp_unix_secs)
                        .unwrap_or(input.now_unix_secs as i64);
                    let window_i64 = input.window_seconds.max(1) as i64;
                    let bucket_start = (ts / window_i64) * window_i64;
                    let key = format!(
                        "low_confidence_host_service:{host}|{service}|{severity}|{bucket_start}"
                    );
                    builders
                        .entry(key.clone())
                        .or_insert_with(|| {
                            IncidentBuilder::new(
                                key,
                                CorrelationConfidence::LowConfidenceHostService,
                            )
                        })
                        .record(ev, hit);
                    correlated_event_ids.insert(ev.event_id.clone());
                }
            }
        }
    }

    let mut incidents: Vec<CorrelatedIncident> = builders
        .into_values()
        .map(|b| b.finish(&scrubber))
        .collect();
    incidents.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then(a.incident_id.cmp(&b.incident_id))
            .then(a.first_seen_unix_secs.cmp(&b.first_seen_unix_secs))
    });

    let mut confidence_counts = BTreeMap::new();
    for c in [
        CorrelationConfidence::ExactTrace,
        CorrelationConfidence::ExactSentryEventId,
        CorrelationConfidence::ReleaseFingerprint,
        CorrelationConfidence::LowConfidenceHostService,
    ] {
        confidence_counts.insert(c.as_str().to_string(), 0usize);
    }
    for inc in &incidents {
        *confidence_counts
            .entry(inc.confidence.as_str().to_string())
            .or_insert(0) += 1;
    }

    let correlated_vec: Vec<String> = correlated_event_ids.iter().cloned().collect();
    let uncorrelated_vec: Vec<String> = all_event_ids
        .difference(&correlated_event_ids)
        .cloned()
        .collect();

    Ok(CorrelationReport {
        schema: CORRELATION_SCHEMA_VERSION,
        project_id: config.project.id.clone(),
        environment: config.project.environment.clone(),
        generated_at_unix_secs: input.now_unix_secs,
        window_seconds: input.window_seconds,
        trace_filter: input.trace_filter.clone(),
        confidence_counts,
        incidents,
        correlated_sentry_event_ids: correlated_vec,
        uncorrelated_sentry_event_ids: uncorrelated_vec,
        window_exclusions,
        errors: Vec::new(),
    })
}

pub fn build_correlation_log_queries(
    schema: &ResolvedSignalSchema,
    declared_hosts: &[String],
    trace_filter: Option<&str>,
    total_cap: u64,
) -> Result<Vec<(String, String, u64)>, CorrelationError> {
    schema.validate()?;
    let per_stream_limit = (total_cap.max(1) / schema.log_streams.len() as u64).clamp(1, 200);
    let quoted_hosts = if declared_hosts.is_empty() {
        None
    } else {
        let mut quoted = Vec::with_capacity(declared_hosts.len());
        for host in declared_hosts {
            crate::config::validate_identifier("hosts[].id", host)?;
            quoted.push(format!("'{host}'"));
        }
        Some(quoted.join(", "))
    };

    let mut out = Vec::with_capacity(schema.log_streams.len());
    for stream in &schema.log_streams {
        let fields = schema.resolved_log_fields(stream)?;
        let host_filter = match quoted_hosts.as_deref() {
            Some(hosts) => format!(" AND {} IN ({hosts})", fields.host_field),
            None => String::new(),
        };
        let sql = if let Some(trace_id) = trace_filter {
            format!(
                "SELECT * FROM \"{stream}\" WHERE trace_id = '{trace_id}'{host_filter} ORDER BY _timestamp DESC LIMIT {per_stream_limit}"
            )
        } else {
            format!(
                "SELECT * FROM \"{stream}\" WHERE UPPER({}) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL','WARN','WARNING'){host_filter} ORDER BY _timestamp DESC LIMIT {per_stream_limit}",
                fields.severity_field
            )
        };
        out.push((stream.clone(), sql, per_stream_limit));
    }
    Ok(out)
}

struct NormalizedEvent {
    event_id: String,
    issue_id: Option<String>,
    trace_id: Option<String>,
    release: Option<String>,
    fingerprint: Option<String>,
    service: Option<String>,
    host_id: Option<String>,
    severity: Option<String>,
    timestamp_unix_secs: Option<i64>,
    message: String,
}

struct NormalizedLogHit {
    stream: String,
    trace_id: Option<String>,
    sentry_event_id: Option<String>,
    release: Option<String>,
    fingerprint: Option<String>,
    service: Option<String>,
    host_id: Option<String>,
    severity: Option<String>,
    timestamp_unix_secs: Option<i64>,
    excerpt: String,
}

fn normalize_sentry_event(ev: &SentryIssueEvent, scrubber: &Scrubber) -> NormalizedEvent {
    let message = truncate_chars(&scrubber.scrub_text(&ev.message), MAX_EXCERPT_CHARS);
    let fingerprint = if !ev.fingerprint.is_empty() {
        let joined = ev.fingerprint.join("|");
        let norm = Scrubber::normalize_fingerprint(&normalize_volatile_alert_text(
            &scrubber.scrub_text(&joined),
        ));
        (!norm.is_empty()).then_some(norm)
    } else if !message.is_empty() {
        let norm = Scrubber::normalize_fingerprint(&normalize_volatile_alert_text(&message));
        (!norm.is_empty()).then_some(norm)
    } else {
        None
    };
    let service = ev
        .tags
        .get("service")
        .or_else(|| ev.tags.get("service_name"))
        .or_else(|| ev.tags.get("service.name"))
        .map(|s| scrubber.scrub_text(s.trim()))
        .filter(|s| !s.is_empty());
    let host_id = ev
        .tags
        .get("host_id")
        .or_else(|| ev.tags.get("host"))
        .or_else(|| ev.tags.get("server_name"))
        .map(|s| scrubber.scrub_text(s.trim()))
        .filter(|s| !s.is_empty());
    let severity = ev
        .level
        .as_deref()
        .or_else(|| ev.tags.get("level").map(String::as_str))
        .and_then(normalize_severity);
    let trace_id = ev
        .trace_id
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| validate_hex_id_32(s).is_ok());
    let release = ev
        .release
        .as_deref()
        .map(|s| scrubber.scrub_text(s.trim()))
        .filter(|s| !s.is_empty());
    let timestamp_unix_secs = ev.timestamp.as_deref().and_then(parse_timestamp_unix_secs);

    NormalizedEvent {
        event_id: ev.event_id.to_ascii_lowercase(),
        issue_id: ev.issue_id.clone(),
        trace_id,
        release,
        fingerprint,
        service,
        host_id,
        severity,
        timestamp_unix_secs,
        message,
    }
}

fn normalize_log_hit(
    val: &Value,
    schema: &ResolvedSignalSchema,
    scrubber: &Scrubber,
) -> Option<NormalizedLogHit> {
    let obj = val.as_object()?;
    let stream = obj
        .get("_prism_stream")
        .or_else(|| obj.get("stream"))
        .and_then(Value::as_str)
        .map(|s| scrubber.scrub_text(s))
        .unwrap_or_else(|| {
            schema
                .log_streams
                .first()
                .cloned()
                .unwrap_or_else(|| "logs".to_string())
        });
    let fields = schema
        .resolved_log_fields(&stream)
        .unwrap_or_else(|_| schema.default_log_fields());

    let trace_id = lookup_str(obj, &["trace_id", "traceId", "trace.id"])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| validate_hex_id_32(s).is_ok());

    let sentry_event_id = lookup_str(obj, &["sentry_event_id", "event_id", "sentry.event_id"])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| validate_hex_id_32(s).is_ok());

    let release = lookup_str(obj, &["release", "sentry_release"])
        .map(|s| scrubber.scrub_text(s.trim()))
        .filter(|s| !s.is_empty());

    let raw_message = lookup_str(
        obj,
        &[
            fields.message_field.as_str(),
            schema.log_message_field.as_str(),
            "message",
            "msg",
        ],
    )
    .unwrap_or_default();
    let excerpt = truncate_chars(&scrubber.scrub_text(&raw_message), MAX_EXCERPT_CHARS);

    let fingerprint = lookup_str(obj, &["fingerprint", "error_fingerprint"])
        .map(|s| {
            Scrubber::normalize_fingerprint(&normalize_volatile_alert_text(
                &scrubber.scrub_text(s.trim()),
            ))
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            (!excerpt.is_empty())
                .then(|| Scrubber::normalize_fingerprint(&normalize_volatile_alert_text(&excerpt)))
        });

    let service = lookup_str(
        obj,
        &[
            fields.service_field.as_str(),
            schema.log_service_field.as_str(),
            "resources_service_name",
            "service_name",
            "service",
        ],
    )
    .map(|s| scrubber.scrub_text(s.trim()))
    .filter(|s| !s.is_empty());

    let host_id = lookup_str(
        obj,
        &[
            fields.host_field.as_str(),
            schema.log_host_field.as_str(),
            "resources_host_name",
            "host_id",
            "host_name",
            "host",
        ],
    )
    .map(|s| scrubber.scrub_text(s.trim()))
    .filter(|s| !s.is_empty());

    let severity = lookup_str(
        obj,
        &[
            fields.severity_field.as_str(),
            schema.log_severity_field.as_str(),
            "severity_text",
            "severity",
            "level",
        ],
    )
    .and_then(|s| normalize_severity(&s));

    let timestamp_unix_secs = obj
        .get("_timestamp")
        .or_else(|| obj.get("timestamp"))
        .and_then(parse_timestamp_value);

    Some(NormalizedLogHit {
        stream,
        trace_id,
        sentry_event_id,
        release,
        fingerprint,
        service,
        host_id,
        severity,
        timestamp_unix_secs,
        excerpt,
    })
}

fn lookup_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(s) = obj.get(key).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Some(s.to_string());
        }
    }
    for container_key in ["tags", "attributes"] {
        if let Some(nested) = obj.get(container_key).and_then(Value::as_object) {
            for &key in keys {
                if let Some(s) = nested.get(key).and_then(Value::as_str)
                    && !s.trim().is_empty()
                {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn normalize_severity(raw: &str) -> Option<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fatal" | "critical" | "crit" | "emerg" | "emergency" | "alert" => {
            Some("fatal".to_string())
        }
        "error" | "err" => Some("error".to_string()),
        "warn" | "warning" => Some("warning".to_string()),
        "info" => Some("info".to_string()),
        "debug" | "trace" => Some("debug".to_string()),
        _ => None,
    }
}

fn within_window(a: Option<i64>, b: Option<i64>, window_seconds: u64) -> bool {
    match (a, b) {
        (Some(ta), Some(tb)) => ta.abs_diff(tb) <= window_seconds,
        _ => true,
    }
}

fn matches_release_fingerprint(
    ev: &NormalizedEvent,
    hit: &NormalizedLogHit,
    window_seconds: u64,
) -> bool {
    let (Some(er), Some(hr)) = (ev.release.as_deref(), hit.release.as_deref()) else {
        return false;
    };
    if er != hr {
        return false;
    }
    let (Some(ef), Some(hf)) = (ev.fingerprint.as_deref(), hit.fingerprint.as_deref()) else {
        return false;
    };
    if ef != hf {
        return false;
    }
    if let (Some(es), Some(hs)) = (ev.service.as_deref(), hit.service.as_deref())
        && es != hs
    {
        return false;
    }
    within_window(
        ev.timestamp_unix_secs,
        hit.timestamp_unix_secs,
        window_seconds,
    )
}

fn matches_low_confidence_host_service(
    ev: &NormalizedEvent,
    hit: &NormalizedLogHit,
    declared_hosts: &BTreeSet<String>,
    window_seconds: u64,
) -> bool {
    let (Some(eh), Some(hh)) = (ev.host_id.as_deref(), hit.host_id.as_deref()) else {
        return false;
    };
    if eh != hh {
        return false;
    }
    if !declared_hosts.is_empty() && !declared_hosts.contains(eh) {
        return false;
    }
    let (Some(es), Some(hs)) = (ev.service.as_deref(), hit.service.as_deref()) else {
        return false;
    };
    if es != hs {
        return false;
    }
    let (Some(esev), Some(hsev)) = (ev.severity.as_deref(), hit.severity.as_deref()) else {
        return false;
    };
    if esev != hsev {
        return false;
    }
    within_window(
        ev.timestamp_unix_secs,
        hit.timestamp_unix_secs,
        window_seconds,
    )
}

struct IncidentBuilder {
    incident_id: String,
    confidence: CorrelationConfidence,
    trace_id: Option<String>,
    sentry_event_ids: BTreeSet<String>,
    sentry_issue_ids: BTreeSet<String>,
    openobserve_streams: BTreeSet<String>,
    release: Option<String>,
    fingerprint: Option<String>,
    host_ids: BTreeSet<String>,
    service: Option<String>,
    first_seen: Option<i64>,
    last_seen: Option<i64>,
    sentry_messages: BTreeSet<String>,
    log_excerpts: BTreeSet<String>,
}

impl IncidentBuilder {
    fn new(incident_id: String, confidence: CorrelationConfidence) -> Self {
        Self {
            incident_id,
            confidence,
            trace_id: None,
            sentry_event_ids: BTreeSet::new(),
            sentry_issue_ids: BTreeSet::new(),
            openobserve_streams: BTreeSet::new(),
            release: None,
            fingerprint: None,
            host_ids: BTreeSet::new(),
            service: None,
            first_seen: None,
            last_seen: None,
            sentry_messages: BTreeSet::new(),
            log_excerpts: BTreeSet::new(),
        }
    }

    fn record(&mut self, ev: &NormalizedEvent, hit: &NormalizedLogHit) {
        if self.trace_id.is_none() {
            self.trace_id = ev.trace_id.clone().or_else(|| hit.trace_id.clone());
        }
        self.sentry_event_ids.insert(ev.event_id.clone());
        if let Some(ref iid) = ev.issue_id {
            self.sentry_issue_ids.insert(iid.clone());
        }
        self.openobserve_streams.insert(hit.stream.clone());
        if self.release.is_none() {
            self.release = ev.release.clone().or_else(|| hit.release.clone());
        }
        if self.fingerprint.is_none() {
            self.fingerprint = ev.fingerprint.clone().or_else(|| hit.fingerprint.clone());
        }
        if let Some(ref host) = ev.host_id {
            self.host_ids.insert(host.clone());
        }
        if let Some(ref host) = hit.host_id {
            self.host_ids.insert(host.clone());
        }
        if self.service.is_none() {
            self.service = ev.service.clone().or_else(|| hit.service.clone());
        }
        for ts in [ev.timestamp_unix_secs, hit.timestamp_unix_secs]
            .into_iter()
            .flatten()
        {
            self.first_seen = Some(self.first_seen.map_or(ts, |cur| cur.min(ts)));
            self.last_seen = Some(self.last_seen.map_or(ts, |cur| cur.max(ts)));
        }
        if !ev.message.is_empty() {
            self.sentry_messages.insert(ev.message.clone());
        }
        if !hit.excerpt.is_empty() {
            self.log_excerpts.insert(hit.excerpt.clone());
        }
    }

    fn finish(self, scrubber: &Scrubber) -> CorrelatedIncident {
        let sentry_messages = self
            .sentry_messages
            .into_iter()
            .take(MAX_EXCERPTS_PER_INCIDENT)
            .map(|m| truncate_chars(&scrubber.scrub_text(&m), MAX_EXCERPT_CHARS))
            .collect();
        let log_excerpts = self
            .log_excerpts
            .into_iter()
            .take(MAX_EXCERPTS_PER_INCIDENT)
            .map(|m| truncate_chars(&scrubber.scrub_text(&m), MAX_EXCERPT_CHARS))
            .collect();

        CorrelatedIncident {
            incident_id: scrubber.scrub_text(&self.incident_id),
            confidence: self.confidence,
            trace_id: self.trace_id,
            sentry_event_ids: self.sentry_event_ids.into_iter().collect(),
            sentry_issue_ids: self.sentry_issue_ids.into_iter().collect(),
            openobserve_streams: self.openobserve_streams.into_iter().collect(),
            release: self.release.map(|r| scrubber.scrub_text(&r)),
            fingerprint: self.fingerprint.map(|f| scrubber.scrub_text(&f)),
            host_ids: self.host_ids.into_iter().collect(),
            service: self.service.map(|s| scrubber.scrub_text(&s)),
            first_seen_unix_secs: self.first_seen,
            last_seen_unix_secs: self.last_seen,
            sentry_messages,
            log_excerpts,
        }
    }
}

fn parse_timestamp_value(val: &Value) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        return Some(normalize_unix_seconds(i));
    }
    if let Some(f) = val.as_f64()
        && f.is_finite()
    {
        return Some(normalize_unix_seconds(f as i64));
    }
    val.as_str().and_then(parse_timestamp_unix_secs)
}

pub(crate) fn parse_timestamp_unix_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if let Ok(i) = trimmed.parse::<i64>() {
        return Some(normalize_unix_seconds(i));
    }
    if let Ok(f) = trimmed.parse::<f64>()
        && f.is_finite()
    {
        return Some(normalize_unix_seconds(f as i64));
    }
    parse_rfc3339_utc_secs(trimmed)
}

fn parse_ascii_digits_i64(slice: &str) -> Option<i64> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

fn parse_ascii_digits_u32(slice: &str) -> Option<u32> {
    if slice.is_empty() || !slice.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    slice.parse::<u32>().ok()
}

fn parse_rfc3339_utc_secs(raw: &str) -> Option<i64> {
    // Expected prefix: YYYY-MM-DDTHH:MM:SS (with optional .fraction and Z or +HH:MM/-HH:MM)
    if !raw.is_ascii() || raw.len() < 19 {
        return None;
    }
    let bytes = raw.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_ascii_digits_i64(&raw[0..4])?;
    let month = parse_ascii_digits_u32(&raw[5..7])?;
    let day = parse_ascii_digits_u32(&raw[8..10])?;
    let hour = parse_ascii_digits_i64(&raw[11..13])?;
    let minute = parse_ascii_digits_i64(&raw[14..16])?;
    let second = parse_ascii_digits_i64(&raw[17..19])?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let rest = &raw[19..];
    let tz_part = if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if frac_end == 0 {
            return None;
        }
        &after_dot[frac_end..]
    } else {
        rest
    };
    let offset_secs: i64 = if tz_part.is_empty() || tz_part == "Z" || tz_part == "z" {
        0
    } else if tz_part.len() == 6 {
        let tz_bytes = tz_part.as_bytes();
        let sign = match tz_bytes[0] {
            b'+' => 1i64,
            b'-' => -1i64,
            _ => return None,
        };
        if tz_bytes[3] != b':' {
            return None;
        }
        let oh = parse_ascii_digits_i64(&tz_part[1..3])?;
        let om = parse_ascii_digits_i64(&tz_part[4..6])?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn normalize_unix_seconds(raw: i64) -> i64 {
    if raw.unsigned_abs() >= MICROSECOND_THRESHOLD {
        raw / 1_000_000
    } else {
        raw
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> PrismConfig {
        PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "corr-demo"
environment = "staging"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = false
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
"#,
        )
        .unwrap()
    }

    #[test]
    fn deterministic_correlation_ranks_all_four_confidence_levels_and_scrubs_strict_pii() {
        let cfg = test_config();
        let trace_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ev_trace = SentryIssueEvent {
            event_id: "11111111111111111111111111111111".to_string(),
            issue_id: Some("101".to_string()),
            release: Some("api@1.0.0".to_string()),
            fingerprint: vec!["db-pool-exhausted".to_string()],
            trace_id: Some(trace_a.to_string()),
            span_id: None,
            level: Some("error".to_string()),
            message: "DB pool exhausted for card=4000-0000-0000-0002".to_string(),
            timestamp: Some("2026-12-16T18:00:00Z".to_string()),
            tags: BTreeMap::from([
                ("service".to_string(), "catalog-api".to_string()),
                ("host_id".to_string(), "node-app-1".to_string()),
            ]),
        };
        let ev_exact_id = SentryIssueEvent {
            event_id: "22222222222222222222222222222222".to_string(),
            issue_id: Some("102".to_string()),
            release: Some("api@1.0.0".to_string()),
            fingerprint: vec!["auth-fail".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("error".to_string()),
            message: "Auth fail for email ops@example.invalid".to_string(),
            timestamp: Some("2026-12-16T18:01:00Z".to_string()),
            tags: BTreeMap::from([("service".to_string(), "auth-api".to_string())]),
        };
        let ev_release_fp = SentryIssueEvent {
            event_id: "33333333333333333333333333333333".to_string(),
            issue_id: Some("103".to_string()),
            release: Some("worker@2.3.1".to_string()),
            fingerprint: vec!["queue-stall".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("error".to_string()),
            message: "Worker queue stalled pid=441".to_string(),
            timestamp: Some("2026-12-16T18:02:00Z".to_string()),
            tags: BTreeMap::from([("service".to_string(), "sync-worker".to_string())]),
        };
        let ev_low_conf = SentryIssueEvent {
            event_id: "44444444444444444444444444444444".to_string(),
            issue_id: Some("104".to_string()),
            release: None,
            fingerprint: vec!["unrelated-fp".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("warning".to_string()),
            message: "Disk latency elevated on 192.0.2.40".to_string(),
            timestamp: Some("2026-12-16T18:03:00Z".to_string()),
            tags: BTreeMap::from([
                ("service".to_string(), "storage-svc".to_string()),
                ("host_id".to_string(), "node-app-2".to_string()),
            ]),
        };
        let ev_uncorrelated = SentryIssueEvent {
            event_id: "55555555555555555555555555555555".to_string(),
            issue_id: Some("105".to_string()),
            release: Some("other@9.9.9".to_string()),
            fingerprint: vec!["orphan".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("error".to_string()),
            message: "Orphan sentry event".to_string(),
            timestamp: Some("2026-12-16T18:04:00Z".to_string()),
            tags: BTreeMap::from([
                ("service".to_string(), "orphan-svc".to_string()),
                ("host_id".to_string(), "node-app-1".to_string()),
            ]),
        };

        let hits = vec![
            serde_json::json!({
                "_prism_stream": "otlp_logs",
                "_timestamp": 1_797_444_005_000_000_i64,
                "trace_id": trace_a,
                "host_name": "node-app-1",
                "service_name": "catalog-api",
                "severity": "error",
                "message": "upstream DB pool exhausted phone=+1 (555) 010-9988"
            }),
            serde_json::json!({
                "_prism_stream": "container_logs",
                "_timestamp": 1_797_444_065_000_000_i64,
                "sentry_event_id": "22222222222222222222222222222222",
                "host_name": "node-app-1",
                "service_name": "auth-api",
                "severity": "error",
                "message": "auth handler failed"
            }),
            serde_json::json!({
                "_prism_stream": "container_logs",
                "_timestamp": 1_797_444_130_000_000_i64,
                "release": "worker@2.3.1",
                "fingerprint": "queue-stall",
                "host_name": "node-app-1",
                "service_name": "sync-worker",
                "severity": "error",
                "message": "queue stalled"
            }),
            serde_json::json!({
                "_prism_stream": "system_logs",
                "_timestamp": 1_797_444_190_000_000_i64,
                "host_name": "node-app-2",
                "service_name": "storage-svc",
                "severity": "WARN",
                "message": "io wait spike"
            }),
            // Ghost host must be ignored
            serde_json::json!({
                "_prism_stream": "system_logs",
                "_timestamp": 1_797_444_240_000_000_i64,
                "host_name": "undeclared-ghost-99",
                "service_name": "orphan-svc",
                "severity": "error",
                "message": "ghost error"
            }),
        ];

        let input = CorrelationInput {
            trace_filter: None,
            window_seconds: 900,
            now_unix_secs: 1_797_444_300,
            sentry_events: vec![
                ev_low_conf,
                ev_uncorrelated,
                ev_release_fp,
                ev_exact_id,
                ev_trace,
            ],
            openobserve_hits: hits,
            declared_host_ids: vec!["node-app-1".to_string(), "node-app-2".to_string()],
            services: Vec::new(),
        };

        let first = correlate_inputs(&cfg, &input).expect("correlate #1");
        let second = correlate_inputs(&cfg, &input).expect("correlate #2");
        assert_eq!(first, second);
        assert_eq!(first.incidents.len(), 4);
        assert_eq!(
            first
                .incidents
                .iter()
                .map(|i| i.confidence)
                .collect::<Vec<_>>(),
            vec![
                CorrelationConfidence::ExactTrace,
                CorrelationConfidence::ExactSentryEventId,
                CorrelationConfidence::ReleaseFingerprint,
                CorrelationConfidence::LowConfidenceHostService,
            ]
        );
        assert_eq!(first.confidence_counts["exact_trace"], 1);
        assert_eq!(first.confidence_counts["exact_sentry_event_id"], 1);
        assert_eq!(first.confidence_counts["release_fingerprint"], 1);
        assert_eq!(first.confidence_counts["low_confidence_host_service"], 1);
        assert_eq!(first.correlated_sentry_event_ids.len(), 4);
        assert_eq!(
            first.uncorrelated_sentry_event_ids,
            vec!["55555555555555555555555555555555"]
        );

        let serialized = serde_json::to_string(&first).unwrap();
        assert!(!serialized.contains("4000-0000-0000-0002"));
        assert!(!serialized.contains("010-9988"));
        assert!(!serialized.contains("ops@example.invalid"));
        assert!(!serialized.contains("192.0.2.40"));
        assert!(!serialized.contains("undeclared-ghost-99"));

        // Events outside the queried hour (even with the same exact trace or release) are
        // neither incidents nor uncorrelated events within that hour. Missing times are explicit.
        let mut bounded = input.clone();
        let base = bounded.sentry_events.last().unwrap().clone();
        for (id, timestamp) in [
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Some("2026-12-16T17:30:00Z"),
            ),
            (
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                Some("2026-12-16T18:10:00Z"),
            ),
            ("cccccccccccccccccccccccccccccccc", None),
        ] {
            let mut event = base.clone();
            event.event_id = id.to_string();
            event.timestamp = timestamp.map(str::to_owned);
            bounded.sentry_events.push(event);
        }
        let mut old_hit = bounded.openobserve_hits[0].clone();
        old_hit["_timestamp"] = serde_json::json!(1_797_440_000_000_000_i64);
        bounded.openobserve_hits.push(old_hit);
        let mut unknown_hit = bounded.openobserve_hits[0].clone();
        unknown_hit.as_object_mut().unwrap().remove("_timestamp");
        bounded.openobserve_hits.push(unknown_hit);
        let report = correlate_inputs(&cfg, &bounded).expect("bounded correlation");
        assert_eq!(
            report.correlated_sentry_event_ids,
            first.correlated_sentry_event_ids
        );
        assert_eq!(
            report.uncorrelated_sentry_event_ids,
            first.uncorrelated_sentry_event_ids
        );
        assert_eq!(report.window_exclusions.sentry_outside_window, 2);
        assert_eq!(report.window_exclusions.sentry_unknown_timestamp, 1);
        assert_eq!(report.window_exclusions.logs_outside_window, 1);
        assert_eq!(report.window_exclusions.logs_unknown_timestamp, 1);

        // Trace filter narrows strictly to matching trace.
        let mut filtered_input = input;
        filtered_input.trace_filter = Some(trace_a.to_string());
        let filtered = correlate_inputs(&cfg, &filtered_input).expect("trace filtered");
        assert_eq!(filtered.incidents.len(), 1);
        assert_eq!(filtered.incidents[0].trace_id.as_deref(), Some(trace_a));
    }

    #[test]
    fn rfc3339_timestamp_parser_is_accurate() {
        assert_eq!(parse_timestamp_unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_timestamp_unix_secs("2026-12-16T18:00:00Z"),
            Some(1_797_444_000)
        );
        assert_eq!(
            parse_timestamp_unix_secs("2026-12-16T23:00:00+05:00"),
            Some(1_797_444_000)
        );
        assert_eq!(
            parse_timestamp_unix_secs("2026-12-16T18:00:00.123456Z"),
            Some(1_797_444_000)
        );
        assert_eq!(
            parse_timestamp_unix_secs("1970-01-01T23:59:00+23:59"),
            Some(0)
        );
        assert_eq!(
            parse_timestamp_unix_secs("1970-01-01T00:00:00-23:59"),
            Some(23 * 3600 + 59 * 60)
        );

        // Non-ASCII UTF-8 timestamps must return None without panicking on slice boundaries.
        for bad in [
            "2026-12-16T18:00:0\u{00E9}",
            "202\u{0410}-12-16T18:00:00Z",
            "2026-12-16T18:00:00\u{042F}",
            "2026-12-16T18:00:00+05:0\u{00E9}",
            "2026-12-16T18:00:00+0\u{00E9}:00",
            "2026-12-16T18:00:00.\u{0410}Z",
            // Invalid timezone separator or out-of-range tz hour/minute
            "2026-12-16T18:00:00+0500",
            "2026-12-16T18:00:00+05x00",
            "2026-12-16T18:00:00+24:00",
            "2026-12-16T18:00:00-25:00",
            "2026-12-16T18:00:00+05:60",
            "2026-12-16T18:00:00+99:99",
            "2026-12-16T18:00:00++5:00",
            "2026-12-16T18:00:00+05:-1",
            "2026-+1-16T18:00:00Z",
            "2026-12-16T18:00:00.Z",
        ] {
            assert_eq!(
                parse_timestamp_unix_secs(bad),
                None,
                "malformed timestamp '{bad}' must return None"
            );
        }
    }

    #[test]
    fn correlation_queries_and_hit_normalization_honor_per_stream_otlp_and_custom_fields() {
        let cfg = test_config();
        let schema = cfg.modules.openobserve.resolved_signal_schema().unwrap();
        let hosts = vec!["node-app-1".to_string(), "node-app-2".to_string()];

        // Severity-filtered queries use per-stream host and severity fields.
        let sev_queries = build_correlation_log_queries(&schema, &hosts, None, 300).unwrap();
        assert_eq!(sev_queries.len(), 3);
        assert_eq!(sev_queries[0].0, "system_logs");
        assert!(sev_queries[0].1.contains("WHERE UPPER(severity) IN ("));
        assert!(
            sev_queries[0]
                .1
                .contains("AND host_name IN ('node-app-1', 'node-app-2')")
        );
        assert_eq!(sev_queries[1].0, "container_logs");
        assert!(sev_queries[1].1.contains("WHERE UPPER(severity) IN ("));
        assert!(
            sev_queries[1]
                .1
                .contains("AND host_name IN ('node-app-1', 'node-app-2')")
        );
        assert_eq!(sev_queries[2].0, "otlp_logs");
        assert!(sev_queries[2].1.contains("WHERE UPPER(severity_text) IN ("));
        assert!(
            sev_queries[2]
                .1
                .contains("AND resources_host_name IN ('node-app-1', 'node-app-2')")
        );
        assert!(!sev_queries[2].1.contains("WHERE UPPER(severity) IN ("));
        assert!(!sev_queries[2].1.contains("AND host_name IN ("));

        // Trace-filtered queries also use per-stream host fields.
        let trace_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let trace_queries =
            build_correlation_log_queries(&schema, &hosts, Some(trace_id), 300).unwrap();
        assert_eq!(trace_queries.len(), 3);
        assert!(
            trace_queries[0]
                .1
                .contains("WHERE trace_id = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' AND host_name IN ('node-app-1', 'node-app-2')")
        );
        assert!(
            trace_queries[2]
                .1
                .contains("WHERE trace_id = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' AND resources_host_name IN ('node-app-1', 'node-app-2')")
        );

        // OTLP log hits with flattened resources_host_name/resources_service_name/severity_text
        // normalize and correlate accurately, while undeclared ghost hosts are filtered out.
        let ev_otlp_host_service = SentryIssueEvent {
            event_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            issue_id: Some("201".to_string()),
            release: None,
            fingerprint: vec!["otlp-timeout".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("error".to_string()),
            message: "Upstream timeout in OTLP service".to_string(),
            timestamp: Some("2026-12-16T18:05:00Z".to_string()),
            tags: BTreeMap::from([
                ("service".to_string(), "orders-api".to_string()),
                ("host_id".to_string(), "node-app-1".to_string()),
            ]),
        };
        let otlp_hits = vec![
            serde_json::json!({
                "_prism_stream": "otlp_logs",
                "_timestamp": 1_797_444_310_000_000_i64,
                "resources_host_name": "node-app-1",
                "resources_service_name": "orders-api",
                "severity_text": "ERROR",
                "message": "orders backend timed out"
            }),
            serde_json::json!({
                "_prism_stream": "otlp_logs",
                "_timestamp": 1_797_444_312_000_000_i64,
                "resources_host_name": "undeclared-ghost-42",
                "resources_service_name": "orders-api",
                "severity_text": "ERROR",
                "message": "ghost otlp entry must be excluded"
            }),
        ];
        let input = CorrelationInput {
            trace_filter: None,
            window_seconds: 900,
            now_unix_secs: 1_797_444_400,
            sentry_events: vec![ev_otlp_host_service],
            openobserve_hits: otlp_hits,
            declared_host_ids: hosts.clone(),
            services: Vec::new(),
        };
        let report = correlate_inputs(&cfg, &input).expect("correlate otlp_logs");
        assert_eq!(report.incidents.len(), 1);
        assert_eq!(
            report.incidents[0].confidence,
            CorrelationConfidence::LowConfidenceHostService
        );
        assert_eq!(report.incidents[0].host_ids, vec!["node-app-1"]);
        assert_eq!(report.incidents[0].service.as_deref(), Some("orders-api"));
        assert_eq!(report.incidents[0].openobserve_streams, vec!["otlp_logs"]);
        assert_eq!(
            report.incidents[0].log_excerpts,
            vec!["orders backend timed out"]
        );
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("undeclared-ghost-42"));

        // Explicit custom per-stream field overrides also flow through both SQL and hit normalization.
        let custom_cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "custom-stream-corr"
environment = "staging"
[modules.openobserve]
enabled = false
[modules.openobserve.signal_schema]
profile = "prism_native_v1"
log_host_field = "host"
log_service_field = "service"
log_severity_field = "severity"
log_streams = ["host_logs", "custom_otlp"]
[modules.openobserve.signal_schema.log_stream_fields.custom_otlp]
host_field = "node_label"
service_field = "app_unit"
severity_field = "sev_code"
message_field = "body_text"
"#,
        )
        .unwrap();
        let custom_schema = custom_cfg
            .modules
            .openobserve
            .resolved_signal_schema()
            .unwrap();
        let custom_queries =
            build_correlation_log_queries(&custom_schema, &hosts, None, 100).unwrap();
        assert_eq!(custom_queries.len(), 2);
        assert!(custom_queries[0].1.contains("WHERE UPPER(severity) IN ("));
        assert!(
            custom_queries[0]
                .1
                .contains("AND host IN ('node-app-1', 'node-app-2')")
        );
        assert!(custom_queries[1].1.contains("WHERE UPPER(sev_code) IN ("));
        assert!(
            custom_queries[1]
                .1
                .contains("AND node_label IN ('node-app-1', 'node-app-2')")
        );

        let custom_ev = SentryIssueEvent {
            event_id: "cccccccccccccccccccccccccccccccc".to_string(),
            issue_id: Some("202".to_string()),
            release: None,
            fingerprint: vec!["custom-fp".to_string()],
            trace_id: None,
            span_id: None,
            level: Some("warning".to_string()),
            message: "Custom warning event".to_string(),
            timestamp: Some("2026-12-16T18:05:00Z".to_string()),
            tags: BTreeMap::from([
                ("service".to_string(), "billing-worker".to_string()),
                ("host_id".to_string(), "node-app-2".to_string()),
            ]),
        };
        let custom_hits = vec![serde_json::json!({
            "_prism_stream": "custom_otlp",
            "_timestamp": 1_797_444_305_000_000_i64,
            "node_label": "node-app-2",
            "app_unit": "billing-worker",
            "sev_code": "WARN",
            "body_text": "custom stream retry backoff"
        })];
        let custom_report = correlate_inputs(
            &custom_cfg,
            &CorrelationInput {
                trace_filter: None,
                window_seconds: 900,
                now_unix_secs: 1_797_444_400,
                sentry_events: vec![custom_ev],
                openobserve_hits: custom_hits,
                declared_host_ids: hosts,
                services: Vec::new(),
            },
        )
        .expect("correlate custom per-stream fields");
        assert_eq!(custom_report.incidents.len(), 1);
        assert_eq!(
            custom_report.incidents[0].openobserve_streams,
            vec!["custom_otlp"]
        );
        assert_eq!(custom_report.incidents[0].host_ids, vec!["node-app-2"]);
        assert_eq!(
            custom_report.incidents[0].service.as_deref(),
            Some("billing-worker")
        );
        assert_eq!(
            custom_report.incidents[0].log_excerpts,
            vec!["custom stream retry backoff"]
        );
    }
}
