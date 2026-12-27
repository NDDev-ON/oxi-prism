//! Pure versioned `deploy-watch` contract (v2 + backward-compatible v1 adapter),
//! half-open SQL query builder, allowlisted smoke URL resolver, and deterministic verdict evaluator.
//!
//! Zero network, filesystem, or clock I/O in this module. All concurrent execution lives in
//! `oxi-prism-adapters::deploy_watch`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::{ConfigError, DeployWatchOpenObserveConfig, EndpointConfig, PrismConfig};
use crate::inventory::InventoryDocument;
use crate::signal_schema::{validate_sql_column_name, validate_stream_name};

pub const DEPLOY_WATCH_SCHEMA_VERSION_V1: u32 = 1;
pub const DEPLOY_WATCH_SCHEMA_VERSION_V2: u32 = 2;
pub const MIN_WINDOW_SECONDS: u64 = 10;
pub const MAX_WINDOW_SECONDS: u64 = 3600;
pub const DEFAULT_REQUEST_BUDGET_MS: u64 = 4500;
pub const DEFAULT_SOURCE_TIMEOUT_MS: u64 = 2500;

const MAX_ERROR_CHARS: usize = 256;

#[derive(Debug, Error)]
pub enum DeployWatchError {
    #[error("deploy_watch module is disabled in prism.toml")]
    ModuleDisabled,
    #[error("invalid deploy-watch options: {reason}")]
    InvalidOptions { reason: String },
    #[error("unsupported deploy-watch schema version {found}; expected 1 or 2")]
    UnsupportedSchema { found: u32 },
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    OpenObserve(#[from] crate::openobserve::OpenObserveError),
    #[error(transparent)]
    SentryRead(#[from] crate::sentry_read::SentryReadError),
    #[error(transparent)]
    Scrub(#[from] crate::scrub::ScrubError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployWatchVerdict {
    Healthy,
    Degraded,
    Inconclusive,
    Rollback,
}

impl DeployWatchVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Inconclusive => "inconclusive",
            Self::Rollback => "rollback",
        }
    }

    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 2,
            Self::Rollback => 3,
            Self::Inconclusive => 4,
        }
    }

    /// Warnings (`Degraded`) and missing telemetry proof (`Inconclusive`) NEVER auto-trigger rollback.
    pub const fn should_rollback(self) -> bool {
        matches!(self, Self::Rollback)
    }

    pub const fn is_proven_healthy(self) -> bool {
        matches!(self, Self::Healthy | Self::Degraded)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployWatchReason {
    #[serde(rename = "openobserve_unavailable")]
    OpenObserveUnavailable,
    #[serde(rename = "openobserve_stream_absent")]
    OpenObserveStreamAbsent,
    #[serde(rename = "openobserve_timeout")]
    OpenObserveTimeout,
    SentryUnavailable,
    SentryOptionalWarning,
    SmokeProbeFailed,
    SmokeReleaseMismatch,
    SmokeNoTargetsConfigured,
    FiveXxRateExceeded,
    SentryEventsExceeded,
    NoHttpRequests,
    FiveXxRateWarning,
    SentryEventsWarning,
    InconsistentMetrics,
}

impl DeployWatchReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenObserveUnavailable => "openobserve_unavailable",
            Self::OpenObserveStreamAbsent => "openobserve_stream_absent",
            Self::OpenObserveTimeout => "openobserve_timeout",
            Self::SentryUnavailable => "sentry_unavailable",
            Self::SentryOptionalWarning => "sentry_optional_warning",
            Self::SmokeProbeFailed => "smoke_probe_failed",
            Self::SmokeReleaseMismatch => "smoke_release_mismatch",
            Self::SmokeNoTargetsConfigured => "smoke_no_targets_configured",
            Self::FiveXxRateExceeded => "five_xx_rate_exceeded",
            Self::SentryEventsExceeded => "sentry_events_exceeded",
            Self::NoHttpRequests => "no_http_requests",
            Self::FiveXxRateWarning => "five_xx_rate_warning",
            Self::SentryEventsWarning => "sentry_events_warning",
            Self::InconsistentMetrics => "inconsistent_metrics",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceRequirement {
    Disabled,
    #[default]
    Optional,
    Required,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceObservationStatus {
    Disabled,
    Healthy,
    Warning,
    Unavailable,
    Timeout,
}

impl SourceObservationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchSourcePolicy {
    #[serde(default = "default_required")]
    pub openobserve: SourceRequirement,
    #[serde(default)]
    pub sentry: SourceRequirement,
    #[serde(default = "default_optional")]
    pub smoke: SourceRequirement,
}

fn default_required() -> SourceRequirement {
    SourceRequirement::Required
}

fn default_optional() -> SourceRequirement {
    SourceRequirement::Optional
}

impl Default for DeployWatchSourcePolicy {
    fn default() -> Self {
        Self {
            openobserve: SourceRequirement::Required,
            sentry: SourceRequirement::Optional,
            smoke: SourceRequirement::Optional,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchThresholds {
    pub max_5xx_rate: f64,
    pub max_sentry_events: u64,
    #[serde(default = "default_request_budget_ms")]
    pub request_budget_ms: u64,
    #[serde(default = "default_source_timeout_ms")]
    pub smoke_timeout_ms: u64,
}

fn default_request_budget_ms() -> u64 {
    DEFAULT_REQUEST_BUDGET_MS
}

fn default_source_timeout_ms() -> u64 {
    DEFAULT_SOURCE_TIMEOUT_MS
}

/// Immutable deployment identity + bounded half-open observation window `[cutover_us, observation_end_us)`.
///
/// Strictly rejects raw caller URLs and raw SQL (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchRequestV2 {
    #[serde(default = "default_schema_v2")]
    pub schema: u32,
    pub deployment_id: String,
    pub service_name: String,
    pub environment: String,
    pub slot: String,
    pub release_digest: String,
    pub cutover_us: i64,
    pub observation_end_us: i64,
    pub thresholds: DeployWatchThresholds,
    #[serde(default)]
    pub source_policy: DeployWatchSourcePolicy,
}

fn default_schema_v2() -> u32 {
    DEPLOY_WATCH_SCHEMA_VERSION_V2
}

/// Legacy v1 options retained for backward-compatible CLI / `GET /v1/deploy-watch` callers.
#[derive(Debug, Clone, PartialEq)]
pub struct DeployWatchOptions {
    pub service: String,
    pub window_seconds: u64,
    pub max_5xx_rate: f64,
    pub max_sentry_events: u64,
    pub now_unix_secs: u64,
}

impl DeployWatchOptions {
    pub fn into_v2_request(
        self,
        environment: &str,
        sentry_policy: SourceRequirement,
        smoke_policy: SourceRequirement,
        request_budget_ms: u64,
        smoke_timeout_ms: u64,
    ) -> Result<DeployWatchRequestV2, DeployWatchError> {
        let end_us = i64::try_from(self.now_unix_secs.saturating_mul(1_000_000)).map_err(|_| {
            DeployWatchError::InvalidOptions {
                reason: "now_unix_secs overflows microsecond timestamp".to_string(),
            }
        })?;
        let start_unix = self.now_unix_secs.saturating_sub(self.window_seconds);
        let cutover_us = i64::try_from(start_unix.saturating_mul(1_000_000)).map_err(|_| {
            DeployWatchError::InvalidOptions {
                reason: "start_unix overflows microsecond timestamp".to_string(),
            }
        })?;
        Ok(DeployWatchRequestV2 {
            schema: DEPLOY_WATCH_SCHEMA_VERSION_V2,
            deployment_id: format!("v1-{}-{}", self.service, self.now_unix_secs),
            service_name: self.service,
            environment: environment.to_string(),
            slot: "active".to_string(),
            release_digest: "unspecified".to_string(),
            cutover_us,
            observation_end_us: end_us,
            thresholds: DeployWatchThresholds {
                max_5xx_rate: self.max_5xx_rate,
                max_sentry_events: self.max_sentry_events,
                request_budget_ms,
                smoke_timeout_ms,
            },
            source_policy: DeployWatchSourcePolicy {
                openobserve: SourceRequirement::Required,
                sentry: sentry_policy,
                smoke: smoke_policy,
            },
        })
    }
}

/// Resolved allowlisted smoke probe target derived strictly from config/inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSmokeTarget {
    pub endpoint: EndpointConfig,
    pub expected_status: u16,
    pub expected_release_header: Option<String>,
    pub expected_body_substring: Option<String>,
    pub ca_cert_file_env: Option<String>,
}

/// Individual active synthetic smoke probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeProbeResult {
    pub target_url: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub release_matched: bool,
    pub tls_verified: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpWindowMetricsV2 {
    pub organic_requests: u64,
    pub organic_server_errors: u64,
    pub synthetic_requests: u64,
    pub synthetic_server_errors: u64,
    pub stream_absent: bool,
}

impl HttpWindowMetricsV2 {
    pub const fn total_requests(self) -> u64 {
        self.organic_requests
            .saturating_add(self.synthetic_requests)
    }

    pub const fn total_server_errors(self) -> u64 {
        self.organic_server_errors
            .saturating_add(self.synthetic_server_errors)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenObserveObservation {
    Disabled,
    Observed(HttpWindowMetricsV2),
    Timeout(String),
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentryObservation {
    Disabled,
    Observed(u64),
    Timeout(String),
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeObservation {
    pub executed: bool,
    pub results: Vec<SmokeProbeResult>,
}

impl SmokeObservation {
    pub fn disabled() -> Self {
        Self {
            executed: false,
            results: Vec::new(),
        }
    }

    pub fn all_passed(&self) -> bool {
        self.executed && !self.results.is_empty() && self.results.iter().all(|r| r.ok)
    }

    pub fn any_failed(&self) -> bool {
        self.results.iter().any(|r| !r.ok)
    }

    pub fn any_release_mismatch(&self) -> bool {
        self.results.iter().any(|r| !r.release_matched)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployWatchMetricsV2 {
    pub total_requests: u64,
    pub server_errors: u64,
    pub organic_requests: u64,
    pub organic_server_errors: u64,
    pub synthetic_requests: u64,
    pub synthetic_server_errors: u64,
    pub rate_5xx: f64,
    pub sentry_events: u64,
    pub openobserve_ok: bool,
    pub sentry_ok: bool,
    pub openobserve_status: SourceObservationStatus,
    pub sentry_status: SourceObservationStatus,
    pub smoke_status: SourceObservationStatus,
    pub stream_absent: bool,
    pub smoke_probes: Vec<SmokeProbeResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openobserve_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sentry_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployWatchReportV2 {
    pub schema: u32,
    pub deployment_id: String,
    pub service: String,
    pub environment: String,
    pub slot: String,
    pub release_digest: String,
    pub cutover_us: i64,
    pub observation_end_us: i64,
    pub window_seconds: u64,
    pub evaluated_at_unix_secs: u64,
    pub elapsed_ms: u64,
    pub verdict: DeployWatchVerdict,
    pub should_rollback: bool,
    pub proof_complete: bool,
    /// Explicit string state for Sentry (`"disabled"`, `"healthy"`, `"warning"`, `"unavailable"`, `"timeout"`).
    pub sentry: String,
    pub reasons: Vec<DeployWatchReason>,
    pub thresholds: DeployWatchThresholds,
    pub metrics: DeployWatchMetricsV2,
}

pub fn validate_service_name(service: &str) -> Result<(), DeployWatchError> {
    let valid = !service.is_empty()
        && service.len() <= 64
        && service
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && service.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if !valid {
        return Err(DeployWatchError::InvalidOptions {
            reason: format!(
                "invalid service name '{service}': must match [a-z0-9][a-z0-9._-]{{0,63}}"
            ),
        });
    }
    Ok(())
}

pub fn validate_safe_dimension_token(field: &str, value: &str) -> Result<(), DeployWatchError> {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@'));
    if !valid {
        return Err(DeployWatchError::InvalidOptions {
            reason: format!(
                "invalid {field} '{value}': must be 1..=128 chars matching [A-Za-z0-9._:@-]"
            ),
        });
    }
    Ok(())
}

pub fn validate_request_v2(req: &DeployWatchRequestV2) -> Result<(), DeployWatchError> {
    if req.schema != DEPLOY_WATCH_SCHEMA_VERSION_V2 && req.schema != DEPLOY_WATCH_SCHEMA_VERSION_V1
    {
        return Err(DeployWatchError::UnsupportedSchema { found: req.schema });
    }
    validate_safe_dimension_token("deployment_id", &req.deployment_id)?;
    validate_service_name(&req.service_name)?;
    validate_safe_dimension_token("environment", &req.environment)?;
    validate_safe_dimension_token("slot", &req.slot)?;
    validate_safe_dimension_token("release_digest", &req.release_digest)?;

    if req.cutover_us <= 0 || req.observation_end_us <= req.cutover_us {
        return Err(DeployWatchError::InvalidOptions {
            reason: "observation_end_us must be strictly greater than positive cutover_us"
                .to_string(),
        });
    }
    let window_secs = ((req.observation_end_us - req.cutover_us) as u64).div_ceil(1_000_000);
    if !(MIN_WINDOW_SECONDS..=MAX_WINDOW_SECONDS).contains(&window_secs) {
        return Err(DeployWatchError::InvalidOptions {
            reason: format!(
                "observation window ({window_secs}s) must be in {MIN_WINDOW_SECONDS}..={MAX_WINDOW_SECONDS}s"
            ),
        });
    }
    if !req.thresholds.max_5xx_rate.is_finite()
        || !(0.0..=1.0).contains(&req.thresholds.max_5xx_rate)
    {
        return Err(DeployWatchError::InvalidOptions {
            reason: "thresholds.max_5xx_rate must be a finite number in 0.0..=1.0".to_string(),
        });
    }
    if req.thresholds.request_budget_ms == 0 || req.thresholds.request_budget_ms > 60_000 {
        return Err(DeployWatchError::InvalidOptions {
            reason: "thresholds.request_budget_ms must be in 1..=60000".to_string(),
        });
    }
    if req.thresholds.smoke_timeout_ms == 0
        || req.thresholds.smoke_timeout_ms > req.thresholds.request_budget_ms
    {
        return Err(DeployWatchError::InvalidOptions {
            reason: "thresholds.smoke_timeout_ms must be in 1..=request_budget_ms".to_string(),
        });
    }
    Ok(())
}

/// Resolve allowlisted `smoke_urls` strictly from `prism.toml` target config and/or opaque inventory.
/// Never accepts raw caller URLs.
pub fn resolve_allowlisted_smoke_targets(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    service_name: &str,
) -> Vec<ResolvedSmokeTarget> {
    let mut targets = Vec::new();
    if let Some(target_cfg) = config.modules.deploy_watch.targets.get(service_name) {
        for ep in &target_cfg.smoke_urls {
            targets.push(ResolvedSmokeTarget {
                endpoint: ep.clone(),
                expected_status: target_cfg.expected_status,
                expected_release_header: target_cfg.expected_release_header.clone(),
                expected_body_substring: target_cfg.expected_body_substring.clone(),
                ca_cert_file_env: target_cfg.ca_cert_file_env.clone(),
            });
        }
    }
    if targets.is_empty()
        && let Some(inv) = inventory
        && let Some(urls) = inv.service_smoke_urls.get(service_name)
    {
        for url in urls {
            targets.push(ResolvedSmokeTarget {
                endpoint: EndpointConfig {
                    url: url.clone(),
                    insecure_scope: None,
                },
                expected_status: 200,
                expected_release_header: None,
                expected_body_substring: None,
                ca_cert_file_env: None,
            });
        }
    }
    targets
}

/// Resolve effective Sentry requirement:
/// When `modules.sentry` or `modules.sentry.api` is disabled in `prism.toml`, Sentry is strictly
/// `SourceRequirement::Disabled` (zero client constructed, zero calls, `sentry: "disabled"`),
/// unless the request explicitly marks `source_policy.sentry = Required` (which fails closed).
pub fn resolve_effective_sentry_policy(
    config: &PrismConfig,
    requested: SourceRequirement,
) -> SourceRequirement {
    let module_active = config.modules.sentry.enabled && config.modules.sentry.api.enabled;
    match requested {
        SourceRequirement::Disabled => SourceRequirement::Disabled,
        SourceRequirement::Optional => {
            if module_active {
                SourceRequirement::Optional
            } else {
                SourceRequirement::Disabled
            }
        }
        SourceRequirement::Required => SourceRequirement::Required,
    }
}

/// Build strictly bounded half-open OpenObserve SQL `[cutover_us, observation_end_us)` filtering by
/// `service_name`, `environment`, `slot`, and `deployment_id`/`release_digest` (when non-default)
/// while separating organic vs synthetic request denominators!
pub fn build_deploy_watch_sql_v2(
    dw_oo: &DeployWatchOpenObserveConfig,
    req: &DeployWatchRequestV2,
) -> Result<String, DeployWatchError> {
    validate_request_v2(req)?;
    validate_stream_name("modules.deploy_watch.openobserve.stream", &dw_oo.stream)
        .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.service_field",
        &dw_oo.service_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.status_field",
        &dw_oo.status_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.environment_field",
        &dw_oo.environment_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.slot_field",
        &dw_oo.slot_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.deployment_id_field",
        &dw_oo.deployment_id_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.release_digest_field",
        &dw_oo.release_digest_field,
    )
    .map_err(ConfigError::from)?;
    validate_sql_column_name(
        "modules.deploy_watch.openobserve.synthetic_field",
        &dw_oo.synthetic_field,
    )
    .map_err(ConfigError::from)?;

    let mut predicates = vec![
        format!("_timestamp >= {}", req.cutover_us),
        format!("_timestamp < {}", req.observation_end_us),
        format!("\"{}\" = '{}'", dw_oo.service_field, req.service_name),
    ];

    if dw_oo.filter_by_deployment_dimensions {
        predicates.push(format!(
            "\"{}\" = '{}'",
            dw_oo.environment_field, req.environment
        ));
        if req.slot != "active" && !req.slot.is_empty() {
            predicates.push(format!("\"{}\" = '{}'", dw_oo.slot_field, req.slot));
        }
        if req.release_digest != "unspecified" {
            predicates.push(format!(
                "(\"{}\" = '{}' OR \"{}\" = '{}')",
                dw_oo.deployment_id_field,
                req.deployment_id,
                dw_oo.release_digest_field,
                req.release_digest
            ));
        }
    }

    let syn_col = &dw_oo.synthetic_field;
    let status_col = &dw_oo.status_field;
    let sql = format!(
        "SELECT \
         SUM(CASE WHEN COALESCE(CAST(\"{syn_col}\" AS VARCHAR), 'false') NOT IN ('true', '1') THEN 1 ELSE 0 END) AS organic_requests, \
         SUM(CASE WHEN COALESCE(CAST(\"{syn_col}\" AS VARCHAR), 'false') NOT IN ('true', '1') AND \"{status_col}\" >= 500 THEN 1 ELSE 0 END) AS organic_server_errors, \
         SUM(CASE WHEN COALESCE(CAST(\"{syn_col}\" AS VARCHAR), 'false') IN ('true', '1') THEN 1 ELSE 0 END) AS synthetic_requests, \
         SUM(CASE WHEN COALESCE(CAST(\"{syn_col}\" AS VARCHAR), 'false') IN ('true', '1') AND \"{status_col}\" >= 500 THEN 1 ELSE 0 END) AS synthetic_server_errors \
         FROM \"{}\" WHERE {}",
        dw_oo.stream,
        predicates.join(" AND ")
    );
    Ok(sql)
}

/// Parse an OpenObserve aggregate hit into [`HttpWindowMetricsV2`], supporting both v2 split columns
/// (`organic_requests`/`synthetic_requests`) and legacy `total_requests`/`server_errors` hits.
///
/// An empty `hits` slice on a valid HTTP 200 OpenObserve search response represents an existing
/// stream with zero matching rows or partitions in the window and yields zero-count metrics
/// (`stream_absent: false`). Non-object hit elements fail closed.
pub fn parse_http_window_hit_v2(hits: &[Value]) -> Result<HttpWindowMetricsV2, String> {
    let Some(first_val) = hits.first() else {
        return Ok(HttpWindowMetricsV2::default());
    };
    let first = first_val
        .as_object()
        .ok_or_else(|| "openobserve aggregate hit is not a JSON object".to_string())?;

    if first.contains_key("organic_requests") || first.contains_key("synthetic_requests") {
        let organic_requests = parse_nullable_u64(first.get("organic_requests"))
            .ok_or_else(|| "missing or invalid 'organic_requests' in aggregate hit".to_string())?;
        let organic_server_errors = parse_nullable_u64(first.get("organic_server_errors"))
            .ok_or_else(|| {
                "missing or invalid 'organic_server_errors' in aggregate hit".to_string()
            })?;
        let synthetic_requests =
            parse_nullable_u64(first.get("synthetic_requests")).ok_or_else(|| {
                "missing or invalid 'synthetic_requests' in aggregate hit".to_string()
            })?;
        let synthetic_server_errors = parse_nullable_u64(first.get("synthetic_server_errors"))
            .ok_or_else(|| {
                "missing or invalid 'synthetic_server_errors' in aggregate hit".to_string()
            })?;

        if organic_server_errors > organic_requests {
            return Err(format!(
                "invalid aggregate hit: organic_server_errors ({organic_server_errors}) > organic_requests ({organic_requests})"
            ));
        }
        if synthetic_server_errors > synthetic_requests {
            return Err(format!(
                "invalid aggregate hit: synthetic_server_errors ({synthetic_server_errors}) > synthetic_requests ({synthetic_requests})"
            ));
        }
        return Ok(HttpWindowMetricsV2 {
            organic_requests,
            organic_server_errors,
            synthetic_requests,
            synthetic_server_errors,
            stream_absent: false,
        });
    }

    let total_requests = parse_u64_from_number_or_string(first.get("total_requests"))
        .ok_or_else(|| "missing or invalid 'total_requests' in aggregate hit".to_string())?;
    let server_errors = match first.get("server_errors") {
        Some(Value::Null) | None if total_requests == 0 => 0,
        other => parse_u64_from_number_or_string(other)
            .ok_or_else(|| "missing or invalid 'server_errors' in aggregate hit".to_string())?,
    };
    if server_errors > total_requests {
        return Err(format!(
            "invalid aggregate hit: server_errors ({server_errors}) > total_requests ({total_requests})"
        ));
    }
    Ok(HttpWindowMetricsV2 {
        organic_requests: total_requests,
        organic_server_errors: server_errors,
        synthetic_requests: 0,
        synthetic_server_errors: 0,
        stream_absent: false,
    })
}

pub fn absent_stream_matches_expected(
    reported_stream: Option<&str>,
    expected_stream: &str,
    expected_org: &str,
) -> bool {
    match reported_stream {
        None => true,
        Some(reported) => {
            reported == expected_stream
                || reported == format!("{expected_org}/{expected_stream}")
                || reported == format!("{expected_org}/logs/{expected_stream}")
        }
    }
}

fn parse_nullable_u64(val: Option<&Value>) -> Option<u64> {
    match val {
        None | Some(Value::Null) => Some(0),
        other => parse_u64_from_number_or_string(other),
    }
}

fn parse_u64_from_number_or_string(val: Option<&Value>) -> Option<u64> {
    match val? {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(u)
            } else if let Some(f) = n.as_f64()
                && f.is_finite()
                && f >= 0.0
                && f.fract() == 0.0
                && f <= (u64::MAX as f64)
            {
                Some(f as u64)
            } else {
                None
            }
        }
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Pure, deterministic v2 deploy-watch verdict evaluator:
///
/// 1. Disabled Sentry -> zero errors, `sentry: "disabled"`, never fails!
/// 2. Zero organic traffic + passing active synthetic `smoke_urls` + live log ingestion -> **`Healthy`**!
/// 3. Missing mandatory stream or ingestion timeout -> typed **`Inconclusive`** (distinct from `Healthy` and `Rollback`)!
/// 4. Warnings alone (near-threshold 5xx or optional Sentry failure) -> **`Degraded`** with `should_rollback = false`!
/// 5. Real failures (failed smoke probe, release mismatch, 5xx breach, required Sentry error spike, impossible metrics) -> **`Rollback`**!
pub fn evaluate_deploy_watch_v2(
    req: &DeployWatchRequestV2,
    openobserve: OpenObserveObservation,
    sentry: SentryObservation,
    smoke: SmokeObservation,
    evaluated_at_unix_secs: u64,
    elapsed_ms: u64,
) -> DeployWatchReportV2 {
    let mut rollback_reasons = Vec::new();
    let mut inconclusive_reasons = Vec::new();
    let mut warning_reasons = Vec::new();

    // 1. Evaluate OpenObserve observation
    let (oo_metrics, openobserve_ok, openobserve_status, openobserve_error) = match openobserve {
        OpenObserveObservation::Disabled => (
            HttpWindowMetricsV2::default(),
            true,
            SourceObservationStatus::Disabled,
            None,
        ),
        OpenObserveObservation::Observed(m) => {
            let status = if m.stream_absent {
                SourceObservationStatus::Warning
            } else {
                SourceObservationStatus::Healthy
            };
            (m, true, status, None)
        }
        OpenObserveObservation::Timeout(err) => (
            HttpWindowMetricsV2::default(),
            false,
            SourceObservationStatus::Timeout,
            Some(truncate_chars(&err, MAX_ERROR_CHARS)),
        ),
        OpenObserveObservation::Unavailable(err) => (
            HttpWindowMetricsV2::default(),
            false,
            SourceObservationStatus::Unavailable,
            Some(truncate_chars(&err, MAX_ERROR_CHARS)),
        ),
    };

    match req.source_policy.openobserve {
        SourceRequirement::Disabled => {}
        SourceRequirement::Required => match openobserve_status {
            SourceObservationStatus::Timeout => {
                inconclusive_reasons.push(DeployWatchReason::OpenObserveTimeout);
            }
            SourceObservationStatus::Unavailable => {
                inconclusive_reasons.push(DeployWatchReason::OpenObserveUnavailable);
            }
            SourceObservationStatus::Warning if oo_metrics.stream_absent => {
                inconclusive_reasons.push(DeployWatchReason::OpenObserveStreamAbsent);
            }
            _ => {}
        },
        SourceRequirement::Optional => match openobserve_status {
            SourceObservationStatus::Timeout => {
                warning_reasons.push(DeployWatchReason::OpenObserveTimeout);
            }
            SourceObservationStatus::Unavailable => {
                warning_reasons.push(DeployWatchReason::OpenObserveUnavailable);
            }
            SourceObservationStatus::Warning if oo_metrics.stream_absent => {
                warning_reasons.push(DeployWatchReason::OpenObserveStreamAbsent);
            }
            _ => {}
        },
    }

    // 2. Evaluate Sentry observation (disabled -> zero error, explicit "disabled")
    let (sentry_events, sentry_ok, sentry_status, sentry_error) = match sentry {
        SentryObservation::Disabled => (0, true, SourceObservationStatus::Disabled, None),
        SentryObservation::Observed(count) => (count, true, SourceObservationStatus::Healthy, None),
        SentryObservation::Timeout(err) => (
            0,
            false,
            SourceObservationStatus::Timeout,
            Some(truncate_chars(&err, MAX_ERROR_CHARS)),
        ),
        SentryObservation::Unavailable(err) => (
            0,
            false,
            SourceObservationStatus::Unavailable,
            Some(truncate_chars(&err, MAX_ERROR_CHARS)),
        ),
    };

    match req.source_policy.sentry {
        SourceRequirement::Disabled => {}
        SourceRequirement::Required => {
            if matches!(
                sentry_status,
                SourceObservationStatus::Unavailable
                    | SourceObservationStatus::Timeout
                    | SourceObservationStatus::Disabled
            ) {
                inconclusive_reasons.push(DeployWatchReason::SentryUnavailable);
            }
        }
        SourceRequirement::Optional => {
            if matches!(
                sentry_status,
                SourceObservationStatus::Unavailable | SourceObservationStatus::Timeout
            ) {
                warning_reasons.push(DeployWatchReason::SentryOptionalWarning);
            }
        }
    }

    // 3. Evaluate active synthetic smoke probes
    let smoke_status = if req.source_policy.smoke == SourceRequirement::Disabled {
        SourceObservationStatus::Disabled
    } else if !smoke.executed || smoke.results.is_empty() {
        if req.source_policy.smoke == SourceRequirement::Required {
            inconclusive_reasons.push(DeployWatchReason::SmokeNoTargetsConfigured);
            SourceObservationStatus::Unavailable
        } else {
            SourceObservationStatus::Disabled
        }
    } else if smoke.any_failed() {
        if smoke.any_release_mismatch() {
            rollback_reasons.push(DeployWatchReason::SmokeReleaseMismatch);
        }
        rollback_reasons.push(DeployWatchReason::SmokeProbeFailed);
        SourceObservationStatus::Unavailable
    } else {
        SourceObservationStatus::Healthy
    };

    // 4. Separate synthetic vs organic error-rate evaluation (never corrupt organic denominator!)
    let inconsistent_organic = oo_metrics.organic_server_errors > oo_metrics.organic_requests;
    let inconsistent_synthetic = oo_metrics.synthetic_server_errors > oo_metrics.synthetic_requests;
    if openobserve_ok && (inconsistent_organic || inconsistent_synthetic) {
        rollback_reasons.push(DeployWatchReason::InconsistentMetrics);
    }

    // Primary error rate uses organic traffic when present, otherwise synthetic traffic.
    let (denom_requests, denom_errors) = if oo_metrics.organic_requests > 0 {
        (
            oo_metrics.organic_requests,
            oo_metrics.organic_server_errors,
        )
    } else {
        (
            oo_metrics.synthetic_requests,
            oo_metrics.synthetic_server_errors,
        )
    };
    let rate_5xx = if denom_requests == 0 {
        if denom_errors > 0 { 1.0 } else { 0.0 }
    } else {
        denom_errors as f64 / denom_requests as f64
    };

    let invalid_threshold = !req.thresholds.max_5xx_rate.is_finite()
        || !(0.0..=1.0).contains(&req.thresholds.max_5xx_rate);
    if invalid_threshold
        || (openobserve_ok && !oo_metrics.stream_absent && rate_5xx > req.thresholds.max_5xx_rate)
    {
        rollback_reasons.push(DeployWatchReason::FiveXxRateExceeded);
    }

    // Synthetic server errors also fail closed if any synthetic log recorded 5xx.
    if openobserve_ok
        && oo_metrics.synthetic_server_errors > 0
        && !rollback_reasons.contains(&DeployWatchReason::FiveXxRateExceeded)
    {
        let syn_rate =
            oo_metrics.synthetic_server_errors as f64 / oo_metrics.synthetic_requests.max(1) as f64;
        if syn_rate > req.thresholds.max_5xx_rate {
            rollback_reasons.push(DeployWatchReason::FiveXxRateExceeded);
        }
    }

    if sentry_status == SourceObservationStatus::Healthy
        && sentry_events > req.thresholds.max_sentry_events
    {
        rollback_reasons.push(DeployWatchReason::SentryEventsExceeded);
    }

    // 5. Compute warnings (NEVER trigger rollback!)
    let total_requests = oo_metrics.total_requests();
    let total_server_errors = oo_metrics.total_server_errors();

    // Zero organic traffic + passing active synthetic smoke probes + live ingestion => HEALTHY!
    // Only warn `NoHttpRequests` when there is zero traffic AND no passing active smoke proof!
    if openobserve_status == SourceObservationStatus::Healthy
        && !oo_metrics.stream_absent
        && total_requests == 0
        && !smoke.all_passed()
    {
        warning_reasons.push(DeployWatchReason::NoHttpRequests);
    }

    if openobserve_ok
        && !oo_metrics.stream_absent
        && req.thresholds.max_5xx_rate > 0.0
        && rate_5xx > 0.0
        && rate_5xx <= req.thresholds.max_5xx_rate
        && rate_5xx >= 0.5 * req.thresholds.max_5xx_rate
    {
        warning_reasons.push(DeployWatchReason::FiveXxRateWarning);
    }

    if sentry_status == SourceObservationStatus::Healthy
        && req.thresholds.max_sentry_events > 0
        && sentry_events > 0
        && sentry_events <= req.thresholds.max_sentry_events
        && (sentry_events as f64) >= (req.thresholds.max_sentry_events as f64 / 2.0).ceil()
    {
        warning_reasons.push(DeployWatchReason::SentryEventsWarning);
    }

    let (verdict, reasons, proof_complete) = if !rollback_reasons.is_empty() {
        (DeployWatchVerdict::Rollback, rollback_reasons, true)
    } else if !inconclusive_reasons.is_empty() {
        (
            DeployWatchVerdict::Inconclusive,
            inconclusive_reasons,
            false,
        )
    } else if !warning_reasons.is_empty() {
        (DeployWatchVerdict::Degraded, warning_reasons, true)
    } else {
        (DeployWatchVerdict::Healthy, Vec::new(), true)
    };

    let window_seconds =
        ((req.observation_end_us - req.cutover_us).max(0) as u64).div_ceil(1_000_000);

    DeployWatchReportV2 {
        schema: DEPLOY_WATCH_SCHEMA_VERSION_V2,
        deployment_id: req.deployment_id.clone(),
        service: req.service_name.clone(),
        environment: req.environment.clone(),
        slot: req.slot.clone(),
        release_digest: req.release_digest.clone(),
        cutover_us: req.cutover_us,
        observation_end_us: req.observation_end_us,
        window_seconds,
        evaluated_at_unix_secs,
        elapsed_ms,
        verdict,
        should_rollback: verdict.should_rollback(),
        proof_complete,
        sentry: sentry_status.as_str().to_string(),
        reasons,
        thresholds: req.thresholds.clone(),
        metrics: DeployWatchMetricsV2 {
            total_requests,
            server_errors: total_server_errors,
            organic_requests: oo_metrics.organic_requests,
            organic_server_errors: oo_metrics.organic_server_errors,
            synthetic_requests: oo_metrics.synthetic_requests,
            synthetic_server_errors: oo_metrics.synthetic_server_errors,
            rate_5xx,
            sentry_events,
            openobserve_ok,
            sentry_ok,
            openobserve_status,
            sentry_status,
            smoke_status,
            stream_absent: oo_metrics.stream_absent,
            smoke_probes: smoke.results,
            openobserve_error,
            sentry_error,
        },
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

    fn sample_req() -> DeployWatchRequestV2 {
        DeployWatchRequestV2 {
            schema: DEPLOY_WATCH_SCHEMA_VERSION_V2,
            deployment_id: "dep-20261217-01".to_string(),
            service_name: "catalog-api".to_string(),
            environment: "production".to_string(),
            slot: "green".to_string(),
            release_digest: "sha256:abcdef0123456789".to_string(),
            cutover_us: 1_797_443_900_000_000,
            observation_end_us: 1_797_444_000_000_000,
            thresholds: DeployWatchThresholds {
                max_5xx_rate: 0.01,
                max_sentry_events: 5,
                request_budget_ms: 4500,
                smoke_timeout_ms: 2000,
            },
            source_policy: DeployWatchSourcePolicy {
                openobserve: SourceRequirement::Required,
                sentry: SourceRequirement::Disabled,
                smoke: SourceRequirement::Required,
            },
        }
    }

    fn passing_smoke() -> SmokeObservation {
        SmokeObservation {
            executed: true,
            results: vec![SmokeProbeResult {
                target_url: "https://catalog.example.test/healthz".to_string(),
                ok: true,
                status_code: Some(200),
                release_matched: true,
                tls_verified: true,
                latency_ms: 14,
                error: None,
            }],
        }
    }

    #[test]
    fn zero_organic_traffic_plus_passing_smoke_and_live_ingestion_is_healthy_with_disabled_sentry()
    {
        let req = sample_req();
        let report = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Observed(HttpWindowMetricsV2 {
                organic_requests: 0,
                organic_server_errors: 0,
                synthetic_requests: 2,
                synthetic_server_errors: 0,
                stream_absent: false,
            }),
            SentryObservation::Disabled,
            passing_smoke(),
            1_797_444_000,
            42,
        );
        assert_eq!(report.verdict, DeployWatchVerdict::Healthy);
        assert!(!report.should_rollback);
        assert!(report.proof_complete);
        assert_eq!(report.sentry, "disabled");
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn missing_mandatory_stream_or_timeout_is_typed_inconclusive_not_healthy_or_rollback() {
        let req = sample_req();
        let absent = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Observed(HttpWindowMetricsV2 {
                stream_absent: true,
                ..Default::default()
            }),
            SentryObservation::Disabled,
            passing_smoke(),
            1_797_444_000,
            30,
        );
        assert_eq!(absent.verdict, DeployWatchVerdict::Inconclusive);
        assert!(!absent.should_rollback);
        assert!(!absent.proof_complete);
        assert_eq!(
            absent.reasons,
            vec![DeployWatchReason::OpenObserveStreamAbsent]
        );

        let timeout = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Timeout("timed out after 2500ms".to_string()),
            SentryObservation::Disabled,
            passing_smoke(),
            1_797_444_000,
            2500,
        );
        assert_eq!(timeout.verdict, DeployWatchVerdict::Inconclusive);
        assert!(!timeout.should_rollback);
        assert!(!timeout.proof_complete);
        assert_eq!(timeout.reasons, vec![DeployWatchReason::OpenObserveTimeout]);
    }

    #[test]
    fn warnings_alone_never_trigger_rollback_while_smoke_failure_or_5xx_breach_triggers_rollback() {
        let mut req = sample_req();
        req.source_policy.sentry = SourceRequirement::Optional;

        // Near-threshold 5xx + optional Sentry failure -> Degraded, should_rollback = false.
        let warn = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Observed(HttpWindowMetricsV2 {
                organic_requests: 200,
                organic_server_errors: 1, // 0.005 >= 0.5 * 0.01, <= 0.01
                synthetic_requests: 2,
                synthetic_server_errors: 0,
                stream_absent: false,
            }),
            SentryObservation::Unavailable("sentry 429".to_string()),
            passing_smoke(),
            1_797_444_000,
            100,
        );
        assert_eq!(warn.verdict, DeployWatchVerdict::Degraded);
        assert!(!warn.should_rollback);
        assert!(warn.reasons.contains(&DeployWatchReason::FiveXxRateWarning));
        assert!(
            warn.reasons
                .contains(&DeployWatchReason::SentryOptionalWarning)
        );

        // Failed smoke probe (wrong release header) -> Rollback!
        let bad_smoke = SmokeObservation {
            executed: true,
            results: vec![SmokeProbeResult {
                target_url: "https://catalog.example.test/healthz".to_string(),
                ok: false,
                status_code: Some(200),
                release_matched: false,
                tls_verified: true,
                latency_ms: 12,
                error: Some("release header mismatch".to_string()),
            }],
        };
        let rollback = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Observed(HttpWindowMetricsV2 {
                organic_requests: 200,
                organic_server_errors: 0,
                synthetic_requests: 1,
                synthetic_server_errors: 0,
                stream_absent: false,
            }),
            SentryObservation::Observed(0),
            bad_smoke,
            1_797_444_000,
            80,
        );
        assert_eq!(rollback.verdict, DeployWatchVerdict::Rollback);
        assert!(rollback.should_rollback);
        assert!(
            rollback
                .reasons
                .contains(&DeployWatchReason::SmokeReleaseMismatch)
        );
    }

    #[test]
    fn sql_v2_enforces_half_open_window_dimensions_and_synthetic_split() {
        let dw_oo = DeployWatchOpenObserveConfig::default();
        let req = sample_req();
        let sql = build_deploy_watch_sql_v2(&dw_oo, &req).unwrap();
        assert!(sql.contains("_timestamp >= 1797443900000000"));
        assert!(sql.contains("_timestamp < 1797444000000000"));
        assert!(!sql.contains("_timestamp <="));
        assert!(sql.contains("\"service_name\" = 'catalog-api'"));
        assert!(sql.contains("\"environment\" = 'production'"));
        assert!(sql.contains("\"slot\" = 'green'"));
        assert!(sql.contains("dep-20261217-01"));
        assert!(sql.contains("sha256:abcdef0123456789"));
        assert!(sql.contains("AS organic_requests"));
        assert!(sql.contains("AS synthetic_requests"));
    }

    #[test]
    fn v1_bridged_request_omits_slot_and_release_digest_predicates() {
        let dw_oo = DeployWatchOpenObserveConfig::default();
        let v1_opts = DeployWatchOptions {
            service: "catalog-api".to_string(),
            window_seconds: 90,
            max_5xx_rate: 0.01,
            max_sentry_events: 5,
            now_unix_secs: 1_797_444_000,
        };
        let req = v1_opts
            .into_v2_request(
                "production",
                SourceRequirement::Optional,
                SourceRequirement::Optional,
                5_000,
                2_000,
            )
            .expect("convert v1 options");
        let sql = build_deploy_watch_sql_v2(&dw_oo, &req).expect("build v1-bridged sql");
        assert!(sql.contains("_timestamp >= 1797443910000000"), "sql={sql}");
        assert!(sql.contains("_timestamp < 1797444000000000"), "sql={sql}");
        assert!(
            sql.contains("\"service_name\" = 'catalog-api'"),
            "sql={sql}"
        );
        assert!(sql.contains("\"environment\" = 'production'"), "sql={sql}");
        assert!(
            !sql.contains("\"slot\" ="),
            "v1-bridged SQL must omit slot predicate: {sql}"
        );
        assert!(
            !sql.contains("\"release_digest\" ="),
            "v1-bridged SQL must omit release_digest predicate: {sql}"
        );
    }

    #[test]
    fn empty_hits_on_http_200_parses_to_zero_counts_and_evaluates_healthy_with_passing_smoke() {
        let scrubber = crate::scrub::Scrubber::new(crate::scrub::ScrubProfile::SecretsDefault);
        let decoded = crate::openobserve::decode_log_search_response(
            br#"{"hits": [], "total": 0}"#,
            "POST /api/default/_search?type=logs",
            &scrubber,
        )
        .expect("decode valid empty-hits HTTP 200 response");
        assert_eq!(decoded.total, 0);
        assert!(decoded.hits.is_empty());

        let metrics = parse_http_window_hit_v2(&decoded.hits)
            .expect("empty hits on HTTP 200 must yield zero-count metrics");
        assert_eq!(metrics, HttpWindowMetricsV2::default());
        assert!(!metrics.stream_absent);

        let req = sample_req();
        let report = evaluate_deploy_watch_v2(
            &req,
            OpenObserveObservation::Observed(metrics),
            SentryObservation::Disabled,
            passing_smoke(),
            1_797_444_000,
            25,
        );
        assert_eq!(report.verdict, DeployWatchVerdict::Healthy);
        assert!(!report.should_rollback);
        assert!(report.proof_complete);
        assert!(report.reasons.is_empty());
        assert_eq!(
            report.metrics.openobserve_status,
            SourceObservationStatus::Healthy
        );
        assert!(!report.metrics.stream_absent);
        assert_eq!(report.metrics.total_requests, 0);
    }

    #[test]
    fn malformed_or_stream_absent_openobserve_responses_remain_fail_closed() {
        let scrubber = crate::scrub::Scrubber::new(crate::scrub::ScrubProfile::SecretsDefault);

        // Non-object hit element fails closed.
        let err = parse_http_window_hit_v2(&[Value::Null]).expect_err("non-object hit must fail");
        assert!(err.contains("not a JSON object"), "err={err}");

        // HTTP 200 JSON missing 'hits' array fails closed as ResponseDecode (not empty hits).
        let missing_hits = crate::openobserve::decode_log_search_response(
            br#"{"error": "sql execution failed"}"#,
            "POST /api/default/_search?type=logs",
            &scrubber,
        );
        assert!(
            matches!(
                missing_hits,
                Err(crate::openobserve::OpenObserveError::ResponseDecode { .. })
            ),
            "missing hits array must fail closed: {missing_hits:?}"
        );

        // Malformed JSON fails closed as ResponseDecode.
        let bad_json = crate::openobserve::decode_log_search_response(
            br#"{"hits": ["#,
            "POST /api/default/_search?type=logs",
            &scrubber,
        );
        assert!(
            matches!(
                bad_json,
                Err(crate::openobserve::OpenObserveError::ResponseDecode { .. })
            ),
            "malformed JSON must fail closed: {bad_json:?}"
        );

        // Stream-not-found (code 20002) remains SearchStreamNotFound.
        let absent = crate::openobserve::decode_log_search_response(
            br#"{"code": 20002, "message": "Search stream not found: app_http_logs"}"#,
            "POST /api/default/_search?type=logs",
            &scrubber,
        );
        assert!(
            matches!(
                absent,
                Err(crate::openobserve::OpenObserveError::SearchStreamNotFound { .. })
            ),
            "stream absent must stay SearchStreamNotFound: {absent:?}"
        );
    }

    #[test]
    fn http_200_error_fields_nonzero_code_or_stream_absent_with_empty_hits_fail_closed() {
        let scrubber = crate::scrub::Scrubber::new(crate::scrub::ScrubProfile::SecretsDefault);
        let label = "POST /api/default/_search?type=logs";

        // 1. HTTP 200 with empty hits AND non-empty "error" must fail closed as ResponseDecode.
        let err_with_hits = crate::openobserve::decode_log_search_response(
            br#"{"hits":[],"total":0,"error":"query engine failure"}"#,
            label,
            &scrubber,
        );
        assert!(
            matches!(
                err_with_hits,
                Err(crate::openobserve::OpenObserveError::ResponseDecode { .. })
            ),
            "HTTP 200 error with hits:[] must fail closed: {err_with_hits:?}"
        );

        // 2. HTTP 200 with empty hits AND non-empty "error_detail" fails closed and scrubs secrets.
        let secret_token = "ghp_123456789012345678901234567890123456";
        let payload = format!(r#"{{"hits":[],"total":0,"error_detail":"failed {secret_token}"}}"#);
        let detail_err =
            crate::openobserve::decode_log_search_response(payload.as_bytes(), label, &scrubber)
                .expect_err("non-empty error_detail with hits:[] must fail closed");
        match detail_err {
            crate::openobserve::OpenObserveError::ResponseDecode { detail, .. } => {
                assert!(
                    !detail.contains(secret_token),
                    "error_detail must be scrubbed: {detail}"
                );
            }
            other => panic!("expected ResponseDecode, got {other:?}"),
        }

        // 3. HTTP 200 with empty hits AND numeric code neither 0 nor 200 fails closed.
        let nonzero_code = crate::openobserve::decode_log_search_response(
            br#"{"hits":[],"total":0,"code":10001,"message":"sql execution error"}"#,
            label,
            &scrubber,
        );
        assert!(
            matches!(
                nonzero_code,
                Err(crate::openobserve::OpenObserveError::ResponseDecode { .. })
            ),
            "non-0/200 code with hits:[] must fail closed: {nonzero_code:?}"
        );

        // 4. HTTP 200 with code 20002 AND empty hits still returns SearchStreamNotFound (StreamAbsent).
        let absent_with_hits = crate::openobserve::decode_log_search_response(
            br#"{"code":20002,"message":"Search stream not found: app_http_logs","hits":[]}"#,
            label,
            &scrubber,
        );
        match absent_with_hits {
            Err(crate::openobserve::OpenObserveError::SearchStreamNotFound { stream, .. }) => {
                assert_eq!(stream.as_deref(), Some("app_http_logs"));
            }
            other => panic!("expected SearchStreamNotFound, got {other:?}"),
        }

        // 5. Normal HTTP 200 responses with code=200 or code=0 and null/empty error fields still pass.
        for ok_body in [
            br#"{"hits":[],"total":0,"code":200,"error":null,"error_detail":""}"#.as_slice(),
            br#"{"hits":[],"total":0,"code":0}"#.as_slice(),
        ] {
            let decoded = crate::openobserve::decode_log_search_response(ok_body, label, &scrubber)
                .expect("valid success code / null error must decode");
            let metrics = parse_http_window_hit_v2(&decoded.hits).expect("zero-count metrics");
            assert_eq!(metrics, HttpWindowMetricsV2::default());
        }
    }
}
