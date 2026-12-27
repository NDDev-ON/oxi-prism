use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{is_valid_systemd_unit_pattern, validate_identifier};

pub const MAX_LOG_STREAMS: usize = 16;
pub const MAX_SCHEMA_IDENTIFIER_LEN: usize = 128;
pub const MAX_IGNORED_LOG_SERVICES: usize = 128;
pub const DEFAULT_ERROR_LOG_LIMIT: u64 = 50;
pub const ERROR_LOG_SEVERITIES: &[&str] = &["ERROR", "CRITICAL", "ALERT", "EMERGENCY", "FATAL"];

const NON_SERVICE_SYSTEMD_SUFFIXES: &[&str] = &[
    ".socket",
    ".timer",
    ".scope",
    ".slice",
    ".mount",
    ".automount",
    ".swap",
    ".target",
    ".path",
    ".device",
];

pub const NATIVE_METRIC_HOST_LABEL: &str = "host_id";
pub const NATIVE_LOG_HOST_FIELD: &str = "host_id";
pub const NATIVE_LOG_STREAM: &str = "prism_logs";
pub const NATIVE_LOG_SERVICE_FIELD: &str = "probe_id";
pub const NATIVE_LOG_SEVERITY_FIELD: &str = "level";
pub const NATIVE_LOG_MESSAGE_FIELD: &str = "message";
pub const NATIVE_FRESHNESS_METRIC: &str = "prism_probe_last_success_timestamp_seconds";
pub const DEFAULT_FAILURE_METRIC: &str = "prism_probe_last_failure_timestamp_seconds";
pub const DEFAULT_CONSECUTIVE_FAILURES_METRIC: &str = "prism_probe_consecutive_failures";
pub const NATIVE_FRESHNESS_PROBE_LABEL: &str = "probe_id";

pub const HOST_METRICS_LOGS_METRIC_HOST_LABEL: &str = "host";
pub const HOST_METRICS_LOGS_LOG_HOST_FIELD: &str = "host_name";
pub const HOST_METRICS_LOGS_LOG_STREAMS: &[&str] = &["system_logs", "container_logs", "otlp_logs"];
pub const HOST_METRICS_LOGS_LOG_SERVICE_FIELD: &str = "service_name";
pub const HOST_METRICS_LOGS_LOG_SEVERITY_FIELD: &str = "severity";
pub const HOST_METRICS_LOGS_LOG_MESSAGE_FIELD: &str = "message";
pub const HOST_METRICS_LOGS_OTLP_LOG_STREAM: &str = "otlp_logs";
pub const HOST_METRICS_LOGS_OTLP_LOG_HOST_FIELD: &str = "resources_host_name";
pub const HOST_METRICS_LOGS_OTLP_LOG_SERVICE_FIELD: &str = "resources_service_name";
pub const HOST_METRICS_LOGS_OTLP_LOG_SEVERITY_FIELD: &str = "severity_text";
pub const HOST_METRICS_LOGS_FRESHNESS_METRIC: &str = "prism_probe_last_success_timestamp_seconds";
pub const HOST_METRICS_LOGS_FRESHNESS_PROBE_LABEL: &str = "probe_id";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignalSchemaError {
    #[error("invalid signal schema identifier for '{field}': {reason}")]
    InvalidIdentifier { field: String, reason: &'static str },
    #[error("modules.openobserve.signal_schema.log_streams must contain at least one stream")]
    EmptyLogStreams,
    #[error(
        "modules.openobserve.signal_schema.log_streams exceeds maximum of {max} streams (found {found})"
    )]
    TooManyLogStreams { found: usize, max: usize },
    #[error("duplicate log stream '{stream}' in modules.openobserve.signal_schema.log_streams")]
    DuplicateLogStream { stream: String },
    #[error(
        "per-stream log field override references undeclared stream '{stream}' not in modules.openobserve.signal_schema.log_streams"
    )]
    UndeclaredLogStreamOverride { stream: String },
    #[error("invalid declared host identifier '{host}' while building scoped query")]
    InvalidDeclaredHost { host: String },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalSchemaProfile {
    #[default]
    #[serde(rename = "prism_native_v1")]
    PrismNativeV1,
    #[serde(rename = "host_metrics_logs_v1")]
    HostMetricsLogsV1,
}

impl SignalSchemaProfile {
    pub const ALL: &'static [Self] = &[Self::PrismNativeV1, Self::HostMetricsLogsV1];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrismNativeV1 => "prism_native_v1",
            Self::HostMetricsLogsV1 => "host_metrics_logs_v1",
        }
    }
}

impl fmt::Display for SignalSchemaProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Optional per-stream SQL column overrides configured under
/// `[modules.openobserve.signal_schema.log_stream_fields.<stream>]` in `prism.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogStreamFieldOverride {
    #[serde(default)]
    pub host_field: Option<String>,
    #[serde(default)]
    pub service_field: Option<String>,
    #[serde(default)]
    pub severity_field: Option<String>,
    #[serde(default)]
    pub message_field: Option<String>,
}

/// Concrete, validated SQL column names resolved for a single log stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLogFields {
    pub host_field: String,
    pub service_field: String,
    pub severity_field: String,
    pub message_field: String,
}

/// Declarative, consumer-neutral OpenObserve signal-schema binding configured
/// under `[modules.openobserve.signal_schema]` in `prism.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalSchemaConfig {
    #[serde(default)]
    pub profile: SignalSchemaProfile,
    #[serde(default)]
    pub metric_host_label: Option<String>,
    #[serde(default)]
    pub log_host_field: Option<String>,
    #[serde(default)]
    pub log_streams: Option<Vec<String>>,
    #[serde(default)]
    pub log_stream_fields: BTreeMap<String, LogStreamFieldOverride>,
    #[serde(default)]
    pub log_service_field: Option<String>,
    #[serde(default)]
    pub log_severity_field: Option<String>,
    #[serde(default)]
    pub log_message_field: Option<String>,
    #[serde(default)]
    pub freshness_metric: Option<String>,
    #[serde(default)]
    pub freshness_host_label: Option<String>,
    #[serde(default)]
    pub freshness_probe_label: Option<String>,
}

impl SignalSchemaConfig {
    pub fn resolve(&self) -> Result<ResolvedSignalSchema, SignalSchemaError> {
        let (
            default_metric_host_label,
            default_log_host_field,
            default_log_streams,
            default_log_service_field,
            default_log_severity_field,
            default_log_message_field,
            default_freshness_metric,
            default_freshness_probe_label,
        ) = match self.profile {
            SignalSchemaProfile::PrismNativeV1 => (
                NATIVE_METRIC_HOST_LABEL,
                NATIVE_LOG_HOST_FIELD,
                vec![NATIVE_LOG_STREAM.to_string()],
                NATIVE_LOG_SERVICE_FIELD,
                NATIVE_LOG_SEVERITY_FIELD,
                NATIVE_LOG_MESSAGE_FIELD,
                NATIVE_FRESHNESS_METRIC,
                NATIVE_FRESHNESS_PROBE_LABEL,
            ),
            SignalSchemaProfile::HostMetricsLogsV1 => (
                HOST_METRICS_LOGS_METRIC_HOST_LABEL,
                HOST_METRICS_LOGS_LOG_HOST_FIELD,
                HOST_METRICS_LOGS_LOG_STREAMS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                HOST_METRICS_LOGS_LOG_SERVICE_FIELD,
                HOST_METRICS_LOGS_LOG_SEVERITY_FIELD,
                HOST_METRICS_LOGS_LOG_MESSAGE_FIELD,
                HOST_METRICS_LOGS_FRESHNESS_METRIC,
                HOST_METRICS_LOGS_FRESHNESS_PROBE_LABEL,
            ),
        };

        let metric_host_label = self
            .metric_host_label
            .clone()
            .unwrap_or_else(|| default_metric_host_label.to_string());
        let log_host_field = self
            .log_host_field
            .clone()
            .unwrap_or_else(|| default_log_host_field.to_string());
        let log_streams = self.log_streams.clone().unwrap_or(default_log_streams);
        let log_service_field = self
            .log_service_field
            .clone()
            .unwrap_or_else(|| default_log_service_field.to_string());
        let log_severity_field = self
            .log_severity_field
            .clone()
            .unwrap_or_else(|| default_log_severity_field.to_string());
        let log_message_field = self
            .log_message_field
            .clone()
            .unwrap_or_else(|| default_log_message_field.to_string());
        let freshness_metric = self
            .freshness_metric
            .clone()
            .unwrap_or_else(|| default_freshness_metric.to_string());
        let freshness_host_label = self
            .freshness_host_label
            .clone()
            .unwrap_or_else(|| metric_host_label.clone());
        let freshness_probe_label = self
            .freshness_probe_label
            .clone()
            .unwrap_or_else(|| default_freshness_probe_label.to_string());

        let mut log_stream_fields = BTreeMap::new();
        if matches!(self.profile, SignalSchemaProfile::HostMetricsLogsV1)
            && log_streams
                .iter()
                .any(|stream| stream == HOST_METRICS_LOGS_OTLP_LOG_STREAM)
        {
            log_stream_fields.insert(
                HOST_METRICS_LOGS_OTLP_LOG_STREAM.to_string(),
                LogStreamFieldOverride {
                    host_field: Some(HOST_METRICS_LOGS_OTLP_LOG_HOST_FIELD.to_string()),
                    service_field: Some(HOST_METRICS_LOGS_OTLP_LOG_SERVICE_FIELD.to_string()),
                    severity_field: Some(HOST_METRICS_LOGS_OTLP_LOG_SEVERITY_FIELD.to_string()),
                    message_field: None,
                },
            );
        }
        for (stream, override_cfg) in &self.log_stream_fields {
            let entry = log_stream_fields.entry(stream.clone()).or_default();
            if let Some(host_field) = &override_cfg.host_field {
                entry.host_field = Some(host_field.clone());
            }
            if let Some(service_field) = &override_cfg.service_field {
                entry.service_field = Some(service_field.clone());
            }
            if let Some(severity_field) = &override_cfg.severity_field {
                entry.severity_field = Some(severity_field.clone());
            }
            if let Some(message_field) = &override_cfg.message_field {
                entry.message_field = Some(message_field.clone());
            }
        }

        let resolved = ResolvedSignalSchema {
            profile: self.profile,
            metric_host_label,
            log_host_field,
            log_streams,
            log_stream_fields,
            log_service_field,
            log_severity_field,
            log_message_field,
            freshness_metric,
            freshness_host_label,
            freshness_probe_label,
        };
        resolved.validate()?;
        Ok(resolved)
    }
}

/// Validated, concrete signal-schema bindings used to generate deterministic SQL
/// and PromQL queries without accepting free-form queries in config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSignalSchema {
    pub profile: SignalSchemaProfile,
    pub metric_host_label: String,
    pub log_host_field: String,
    pub log_streams: Vec<String>,
    #[serde(default)]
    pub log_stream_fields: BTreeMap<String, LogStreamFieldOverride>,
    pub log_service_field: String,
    pub log_severity_field: String,
    pub log_message_field: String,
    pub freshness_metric: String,
    pub freshness_host_label: String,
    pub freshness_probe_label: String,
}

impl Default for ResolvedSignalSchema {
    fn default() -> Self {
        Self::for_profile(SignalSchemaProfile::PrismNativeV1)
    }
}

impl ResolvedSignalSchema {
    pub fn for_profile(profile: SignalSchemaProfile) -> Self {
        let mut log_stream_fields = BTreeMap::new();
        match profile {
            SignalSchemaProfile::PrismNativeV1 => Self {
                profile,
                metric_host_label: NATIVE_METRIC_HOST_LABEL.to_string(),
                log_host_field: NATIVE_LOG_HOST_FIELD.to_string(),
                log_streams: vec![NATIVE_LOG_STREAM.to_string()],
                log_stream_fields,
                log_service_field: NATIVE_LOG_SERVICE_FIELD.to_string(),
                log_severity_field: NATIVE_LOG_SEVERITY_FIELD.to_string(),
                log_message_field: NATIVE_LOG_MESSAGE_FIELD.to_string(),
                freshness_metric: NATIVE_FRESHNESS_METRIC.to_string(),
                freshness_host_label: NATIVE_METRIC_HOST_LABEL.to_string(),
                freshness_probe_label: NATIVE_FRESHNESS_PROBE_LABEL.to_string(),
            },
            SignalSchemaProfile::HostMetricsLogsV1 => {
                log_stream_fields.insert(
                    HOST_METRICS_LOGS_OTLP_LOG_STREAM.to_string(),
                    LogStreamFieldOverride {
                        host_field: Some(HOST_METRICS_LOGS_OTLP_LOG_HOST_FIELD.to_string()),
                        service_field: Some(HOST_METRICS_LOGS_OTLP_LOG_SERVICE_FIELD.to_string()),
                        severity_field: Some(HOST_METRICS_LOGS_OTLP_LOG_SEVERITY_FIELD.to_string()),
                        message_field: None,
                    },
                );
                Self {
                    profile,
                    metric_host_label: HOST_METRICS_LOGS_METRIC_HOST_LABEL.to_string(),
                    log_host_field: HOST_METRICS_LOGS_LOG_HOST_FIELD.to_string(),
                    log_streams: HOST_METRICS_LOGS_LOG_STREAMS
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect(),
                    log_stream_fields,
                    log_service_field: HOST_METRICS_LOGS_LOG_SERVICE_FIELD.to_string(),
                    log_severity_field: HOST_METRICS_LOGS_LOG_SEVERITY_FIELD.to_string(),
                    log_message_field: HOST_METRICS_LOGS_LOG_MESSAGE_FIELD.to_string(),
                    freshness_metric: HOST_METRICS_LOGS_FRESHNESS_METRIC.to_string(),
                    freshness_host_label: HOST_METRICS_LOGS_METRIC_HOST_LABEL.to_string(),
                    freshness_probe_label: HOST_METRICS_LOGS_FRESHNESS_PROBE_LABEL.to_string(),
                }
            }
        }
    }

    pub fn validate(&self) -> Result<(), SignalSchemaError> {
        validate_promql_label_name(
            "modules.openobserve.signal_schema.metric_host_label",
            &self.metric_host_label,
        )?;
        validate_sql_column_name(
            "modules.openobserve.signal_schema.log_host_field",
            &self.log_host_field,
        )?;
        validate_sql_column_name(
            "modules.openobserve.signal_schema.log_service_field",
            &self.log_service_field,
        )?;
        validate_sql_column_name(
            "modules.openobserve.signal_schema.log_severity_field",
            &self.log_severity_field,
        )?;
        validate_sql_column_name(
            "modules.openobserve.signal_schema.log_message_field",
            &self.log_message_field,
        )?;
        validate_promql_metric_name(
            "modules.openobserve.signal_schema.freshness_metric",
            &self.freshness_metric,
        )?;
        validate_promql_label_name(
            "modules.openobserve.signal_schema.freshness_host_label",
            &self.freshness_host_label,
        )?;
        validate_promql_label_name(
            "modules.openobserve.signal_schema.freshness_probe_label",
            &self.freshness_probe_label,
        )?;

        if self.log_streams.is_empty() {
            return Err(SignalSchemaError::EmptyLogStreams);
        }
        if self.log_streams.len() > MAX_LOG_STREAMS {
            return Err(SignalSchemaError::TooManyLogStreams {
                found: self.log_streams.len(),
                max: MAX_LOG_STREAMS,
            });
        }

        let mut seen = BTreeSet::new();
        for (idx, stream) in self.log_streams.iter().enumerate() {
            let field = format!("modules.openobserve.signal_schema.log_streams[{idx}]");
            validate_stream_name(&field, stream)?;
            if !seen.insert(stream.as_str()) {
                return Err(SignalSchemaError::DuplicateLogStream {
                    stream: stream.clone(),
                });
            }
        }

        for (stream, overrides) in &self.log_stream_fields {
            validate_stream_name(
                "modules.openobserve.signal_schema.log_stream_fields key",
                stream,
            )?;
            if !seen.contains(stream.as_str()) {
                return Err(SignalSchemaError::UndeclaredLogStreamOverride {
                    stream: stream.clone(),
                });
            }
            if let Some(host_field) = overrides.host_field.as_deref() {
                let field = format!(
                    "modules.openobserve.signal_schema.log_stream_fields.{stream}.host_field"
                );
                validate_sql_column_name(&field, host_field)?;
            }
            if let Some(service_field) = overrides.service_field.as_deref() {
                let field = format!(
                    "modules.openobserve.signal_schema.log_stream_fields.{stream}.service_field"
                );
                validate_sql_column_name(&field, service_field)?;
            }
            if let Some(severity_field) = overrides.severity_field.as_deref() {
                let field = format!(
                    "modules.openobserve.signal_schema.log_stream_fields.{stream}.severity_field"
                );
                validate_sql_column_name(&field, severity_field)?;
            }
            if let Some(message_field) = overrides.message_field.as_deref() {
                let field = format!(
                    "modules.openobserve.signal_schema.log_stream_fields.{stream}.message_field"
                );
                validate_sql_column_name(&field, message_field)?;
            }
        }

        Ok(())
    }

    /// Return global default log SQL column names without per-stream overrides.
    pub fn default_log_fields(&self) -> ResolvedLogFields {
        ResolvedLogFields {
            host_field: self.log_host_field.clone(),
            service_field: self.log_service_field.clone(),
            severity_field: self.log_severity_field.clone(),
            message_field: self.log_message_field.clone(),
        }
    }

    /// Resolve effective validated SQL column names for a single log stream by
    /// overlaying any configured per-stream override onto the global defaults.
    pub fn resolved_log_fields(
        &self,
        stream: &str,
    ) -> Result<ResolvedLogFields, SignalSchemaError> {
        self.validate()?;
        validate_stream_name("modules.openobserve.signal_schema.log_streams[]", stream)?;
        let mut fields = self.default_log_fields();
        if let Some(overrides) = self.log_stream_fields.get(stream) {
            if let Some(host_field) = &overrides.host_field {
                fields.host_field = host_field.clone();
            }
            if let Some(service_field) = &overrides.service_field {
                fields.service_field = service_field.clone();
            }
            if let Some(severity_field) = &overrides.severity_field {
                fields.severity_field = severity_field.clone();
            }
            if let Some(message_field) = &overrides.message_field {
                fields.message_field = message_field.clone();
            }
        }
        Ok(fields)
    }

    /// Build a deterministic error-log SQL query for a single validated stream.
    pub fn build_error_log_sql(
        &self,
        stream: &str,
        declared_hosts: &[String],
        limit: u64,
    ) -> Result<String, SignalSchemaError> {
        self.build_error_log_sql_with_ignored_services(stream, declared_hosts, &[], limit)
    }

    /// Build a deterministic error-log SQL query for a single validated stream,
    /// optionally excluding validated unit/service names (matching both bare and `.service`
    /// forms while preserving rows where the service column is `NULL`).
    pub fn build_error_log_sql_with_ignored_services(
        &self,
        stream: &str,
        declared_hosts: &[String],
        ignored_services: &[String],
        limit: u64,
    ) -> Result<String, SignalSchemaError> {
        let fields = self.resolved_log_fields(stream)?;
        let capped_limit = limit.max(1);
        let severity_predicate = build_sql_error_severity_predicate(&fields.severity_field)?;
        let host_filter = build_sql_host_filter(&fields.host_field, declared_hosts)?;
        let ignored_filter =
            build_sql_ignored_services_filter(&fields.service_field, ignored_services)?;
        Ok(format!(
            "SELECT _timestamp, {}, {}, {}, {} FROM \"{}\" WHERE {}{}{} ORDER BY _timestamp DESC LIMIT {}",
            fields.host_field,
            fields.service_field,
            fields.severity_field,
            fields.message_field,
            stream,
            severity_predicate,
            host_filter,
            ignored_filter,
            capped_limit
        ))
    }

    /// Build deterministic, bounded error-log SQL queries across every declared log stream.
    /// Returns `(stream_name, sql, per_stream_limit)` entries in declared stream order.
    pub fn build_error_log_queries(
        &self,
        declared_hosts: &[String],
        total_cap: u64,
    ) -> Result<Vec<(String, String, u64)>, SignalSchemaError> {
        self.build_error_log_queries_with_ignored_services(declared_hosts, &[], total_cap)
    }

    /// Build deterministic, bounded error-log SQL queries across every declared log stream,
    /// applying `ignored_services` exclusions to host system log streams (`system_logs`,
    /// `host_logs`).
    /// Returns `(stream_name, sql, per_stream_limit)` entries in declared stream order.
    pub fn build_error_log_queries_with_ignored_services(
        &self,
        declared_hosts: &[String],
        ignored_services: &[String],
        total_cap: u64,
    ) -> Result<Vec<(String, String, u64)>, SignalSchemaError> {
        self.validate()?;
        let _ = expand_validated_ignored_services(ignored_services)?;
        let per_stream_limit = (total_cap.max(1) / self.log_streams.len() as u64).max(1);
        let mut queries = Vec::with_capacity(self.log_streams.len());
        for stream in &self.log_streams {
            let stream_ignored: &[String] = if is_host_system_log_stream(stream) {
                ignored_services
            } else {
                &[]
            };
            let sql = self.build_error_log_sql_with_ignored_services(
                stream,
                declared_hosts,
                stream_ignored,
                per_stream_limit,
            )?;
            queries.push((stream.clone(), sql, per_stream_limit));
        }
        Ok(queries)
    }

    /// Build the deterministic PromQL freshness query, optionally scoped to declared host IDs.
    pub fn build_freshness_promql(
        &self,
        declared_hosts: &[String],
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        let selector = build_promql_selector(&self.freshness_host_label, declared_hosts, None)?;
        Ok(format!("{}{selector}", self.freshness_metric))
    }

    /// Build the deterministic PromQL last-failure timestamp query scoped to declared host IDs.
    pub fn build_failure_promql(
        &self,
        declared_hosts: &[String],
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        let selector = build_promql_selector(&self.freshness_host_label, declared_hosts, None)?;
        Ok(format!("{DEFAULT_FAILURE_METRIC}{selector}"))
    }

    /// Build the deterministic PromQL consecutive-failures gauge query scoped to declared host IDs.
    pub fn build_consecutive_failures_promql(
        &self,
        declared_hosts: &[String],
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        let selector = build_promql_selector(&self.freshness_host_label, declared_hosts, None)?;
        Ok(format!("{DEFAULT_CONSECUTIVE_FAILURES_METRIC}{selector}"))
    }

    /// Build the host-liveness PromQL for a `telemetry` probe metric: the timestamp of each
    /// declared host's last sample, grouped by `metric_host_label`.
    pub fn build_telemetry_freshness_promql(
        &self,
        metric: &str,
        declared_hosts: &[String],
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        validate_promql_metric_name("probes[].target", metric)?;
        let selector = build_promql_selector(&self.metric_host_label, declared_hosts, None)?;
        Ok(format!(
            "max by ({}) (timestamp({metric}{selector}))",
            self.metric_host_label
        ))
    }

    /// Build a PromQL label selector scoped to declared hosts using `metric_host_label`.
    ///
    /// Optional `extra_matcher` is strictly typed as a validated `(label_key, label_value)` exact
    /// equality matcher and cannot override the host scope label.
    pub fn build_metric_host_selector(
        &self,
        declared_hosts: &[String],
        extra_matcher: Option<(&str, &str)>,
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        build_promql_selector(&self.metric_host_label, declared_hosts, extra_matcher)
    }

    /// Build a PromQL label selector scoped to declared hosts using `freshness_host_label`.
    ///
    /// Optional `extra_matcher` is strictly typed as a validated `(label_key, label_value)` exact
    /// equality matcher and cannot override the host scope label.
    pub fn build_freshness_host_selector(
        &self,
        declared_hosts: &[String],
        extra_matcher: Option<(&str, &str)>,
    ) -> Result<String, SignalSchemaError> {
        self.validate()?;
        build_promql_selector(&self.freshness_host_label, declared_hosts, extra_matcher)
    }
}

fn build_promql_selector(
    host_label: &str,
    declared_hosts: &[String],
    extra_matcher: Option<(&str, &str)>,
) -> Result<String, SignalSchemaError> {
    let mut matchers = Vec::new();
    if let Some((label_key, label_value)) = extra_matcher {
        validate_promql_label_name("promql_selector.label_key", label_key)?;
        if label_key == host_label {
            return Err(SignalSchemaError::InvalidIdentifier {
                field: "promql_selector.label_key".to_string(),
                reason: "extra matcher cannot override the host scope label",
            });
        }
        validate_promql_label_value("promql_selector.label_value", label_value)?;
        matchers.push(format!("{label_key}=\"{label_value}\""));
    }
    if !declared_hosts.is_empty() {
        let mut escaped = Vec::with_capacity(declared_hosts.len());
        for host in declared_hosts {
            validate_identifier("hosts[].id", host)
                .map_err(|_| SignalSchemaError::InvalidDeclaredHost { host: host.clone() })?;
            escaped.push(host.replace('.', "\\."));
        }
        matchers.push(format!("{host_label}=~\"{}\"", escaped.join("|")));
    }
    if matchers.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("{{{}}}", matchers.join(",")))
    }
}

/// Return `true` when `severity` matches the case-insensitive error-log SQL predicate.
pub fn matches_error_severity(severity: &str) -> bool {
    let upper = severity.to_ascii_uppercase();
    ERROR_LOG_SEVERITIES.contains(&upper.as_str())
}

/// Build the case-insensitive SQL error-severity predicate for a validated column name.
pub fn build_sql_error_severity_predicate(
    severity_field: &str,
) -> Result<String, SignalSchemaError> {
    validate_sql_column_name(
        "modules.openobserve.signal_schema.log_severity_field",
        severity_field,
    )?;
    let quoted: Vec<String> = ERROR_LOG_SEVERITIES
        .iter()
        .map(|lvl| format!("'{lvl}'"))
        .collect();
    Ok(format!("UPPER({severity_field}) IN ({})", quoted.join(",")))
}

fn build_sql_host_filter(
    host_field: &str,
    declared_hosts: &[String],
) -> Result<String, SignalSchemaError> {
    if declared_hosts.is_empty() {
        return Ok(String::new());
    }
    let mut quoted = Vec::with_capacity(declared_hosts.len());
    for host in declared_hosts {
        validate_identifier("hosts[].id", host)
            .map_err(|_| SignalSchemaError::InvalidDeclaredHost { host: host.clone() })?;
        quoted.push(format!("'{host}'"));
    }
    Ok(format!(" AND {host_field} IN ({})", quoted.join(", ")))
}

fn is_host_system_log_stream(stream: &str) -> bool {
    matches!(stream, "system_logs" | "host_logs")
}

fn expand_validated_ignored_services(
    ignored_services: &[String],
) -> Result<BTreeSet<String>, SignalSchemaError> {
    if ignored_services.len() > MAX_IGNORED_LOG_SERVICES {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: "modules.alert_bridge.sources.host.ignore_units".to_string(),
            reason: "exceeds maximum of 128 ignored unit patterns",
        });
    }
    let mut candidates = BTreeSet::new();
    for (idx, raw) in ignored_services.iter().enumerate() {
        if !is_valid_systemd_unit_pattern(raw) {
            return Err(SignalSchemaError::InvalidIdentifier {
                field: format!("modules.alert_bridge.sources.host.ignore_units[{idx}]"),
                reason: "must be a valid systemd unit name or bounded wildcard pattern",
            });
        }
        // Wildcard patterns (e.g. `session-*.scope`) are valid for journald alert_bridge rules
        // but cannot be matched cleanly via exact SQL `NOT IN` literals; skip them cleanly.
        if raw.contains('*') {
            continue;
        }
        if let Some(bare) = raw.strip_suffix(".service") {
            if !bare.is_empty() {
                candidates.insert(bare.to_string());
                candidates.insert(raw.clone());
            }
        } else {
            candidates.insert(raw.clone());
            let has_other_unit_suffix = NON_SERVICE_SYSTEMD_SUFFIXES
                .iter()
                .any(|suffix| raw.ends_with(suffix));
            if !has_other_unit_suffix {
                candidates.insert(format!("{raw}.service"));
            }
        }
    }
    Ok(candidates)
}

fn build_sql_ignored_services_filter(
    service_field: &str,
    ignored_services: &[String],
) -> Result<String, SignalSchemaError> {
    if ignored_services.is_empty() {
        return Ok(String::new());
    }
    validate_sql_column_name(
        "modules.openobserve.signal_schema.log_service_field",
        service_field,
    )?;
    let candidates = expand_validated_ignored_services(ignored_services)?;
    if candidates.is_empty() {
        return Ok(String::new());
    }
    let quoted: Vec<String> = candidates
        .into_iter()
        .map(|unit| format!("'{}'", unit.replace('\'', "''")))
        .collect();
    Ok(format!(
        " AND ({service_field} IS NULL OR {service_field} NOT IN ({}))",
        quoted.join(", ")
    ))
}

pub fn validate_promql_label_name(field: &str, value: &str) -> Result<(), SignalSchemaError> {
    if value.is_empty() || value.len() > MAX_SCHEMA_IDENTIFIER_LEN {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must be 1..=128 ASCII characters",
        });
    }
    if value.starts_with("__") {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not start with reserved '__' prefix",
        });
    }
    let valid = value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must match [a-zA-Z_][a-zA-Z0-9_]*",
        });
    }
    Ok(())
}

pub fn validate_promql_label_value(field: &str, value: &str) -> Result<(), SignalSchemaError> {
    if value.is_empty() || value.len() > MAX_SCHEMA_IDENTIFIER_LEN {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must be 1..=128 ASCII characters",
        });
    }
    let valid = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'));
    if !valid {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must contain only [a-zA-Z0-9_.:/-] characters",
        });
    }
    Ok(())
}

pub fn validate_promql_metric_name(field: &str, value: &str) -> Result<(), SignalSchemaError> {
    if value.is_empty() || value.len() > MAX_SCHEMA_IDENTIFIER_LEN {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must be 1..=128 ASCII characters",
        });
    }
    let valid = value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':'));
    if !valid {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must match [a-zA-Z_][a-zA-Z0-9_:]*",
        });
    }
    Ok(())
}

pub fn validate_sql_column_name(field: &str, value: &str) -> Result<(), SignalSchemaError> {
    if value.is_empty() || value.len() > MAX_SCHEMA_IDENTIFIER_LEN {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must be 1..=128 ASCII characters",
        });
    }
    let valid = value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must match [a-zA-Z_][a-zA-Z0-9_]*",
        });
    }
    Ok(())
}

pub fn validate_stream_name(field: &str, value: &str) -> Result<(), SignalSchemaError> {
    if value.is_empty() || value.len() > MAX_SCHEMA_IDENTIFIER_LEN {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must be 1..=128 ASCII characters",
        });
    }
    if value.contains("--") {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must not contain '--'",
        });
    }
    let valid = value
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(SignalSchemaError::InvalidIdentifier {
            field: field.to_string(),
            reason: "must match [a-zA-Z0-9_][a-zA-Z0-9_-]*",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_prism_native_profile_matches_phase1_queries_exactly() {
        let resolved = SignalSchemaConfig::default().resolve().unwrap();
        assert_eq!(resolved.profile, SignalSchemaProfile::PrismNativeV1);
        assert_eq!(resolved.metric_host_label, "host_id");
        assert_eq!(resolved.log_host_field, "host_id");
        assert_eq!(resolved.log_streams, vec!["prism_logs"]);
        assert_eq!(resolved.log_service_field, "probe_id");
        assert_eq!(resolved.log_severity_field, "level");
        assert_eq!(resolved.log_message_field, "message");
        assert_eq!(
            resolved.freshness_metric,
            "prism_probe_last_success_timestamp_seconds"
        );
        assert_eq!(resolved.freshness_host_label, "host_id");
        assert_eq!(resolved.freshness_probe_label, "probe_id");

        let sql = resolved
            .build_error_log_sql("prism_logs", &[], DEFAULT_ERROR_LOG_LIMIT)
            .unwrap();
        assert_eq!(
            sql,
            "SELECT _timestamp, host_id, probe_id, level, message FROM \"prism_logs\" WHERE UPPER(level) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') ORDER BY _timestamp DESC LIMIT 50"
        );
        assert_eq!(
            resolved.build_freshness_promql(&[]).unwrap(),
            "prism_probe_last_success_timestamp_seconds"
        );
    }

    #[test]
    fn host_metrics_logs_v1_profile_resolves_defaults_and_builds_bounded_queries() {
        let cfg = SignalSchemaConfig {
            profile: SignalSchemaProfile::HostMetricsLogsV1,
            ..SignalSchemaConfig::default()
        };
        let resolved = cfg.resolve().unwrap();
        assert_eq!(resolved.profile, SignalSchemaProfile::HostMetricsLogsV1);
        assert_eq!(resolved.metric_host_label, "host");
        assert_eq!(resolved.log_host_field, "host_name");
        assert_eq!(
            resolved.log_streams,
            vec!["system_logs", "container_logs", "otlp_logs"]
        );
        assert_eq!(resolved.log_service_field, "service_name");
        assert_eq!(resolved.log_severity_field, "severity");
        assert_eq!(resolved.log_message_field, "message");
        assert_eq!(resolved.log_stream_fields.len(), 1);
        assert_eq!(
            resolved.resolved_log_fields("otlp_logs").unwrap(),
            ResolvedLogFields {
                host_field: "resources_host_name".to_string(),
                service_field: "resources_service_name".to_string(),
                severity_field: "severity_text".to_string(),
                message_field: "message".to_string(),
            }
        );
        assert_eq!(resolved.freshness_host_label, "host");
        assert_eq!(resolved.freshness_probe_label, "probe_id");

        let hosts = vec!["node-exec-1".to_string(), "node-hub".to_string()];
        let queries = resolved.build_error_log_queries(&hosts, 50).unwrap();
        assert_eq!(queries.len(), 3);
        assert_eq!(queries[0].0, "system_logs");
        assert_eq!(queries[0].2, 16);
        assert_eq!(
            queries[0].1,
            "SELECT _timestamp, host_name, service_name, severity, message FROM \"system_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host_name IN ('node-exec-1', 'node-hub') ORDER BY _timestamp DESC LIMIT 16"
        );
        assert_eq!(queries[1].0, "container_logs");
        assert_eq!(
            queries[1].1,
            "SELECT _timestamp, host_name, service_name, severity, message FROM \"container_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host_name IN ('node-exec-1', 'node-hub') ORDER BY _timestamp DESC LIMIT 16"
        );
        assert_eq!(queries[2].0, "otlp_logs");
        assert_eq!(
            queries[2].1,
            "SELECT _timestamp, resources_host_name, resources_service_name, severity_text, message FROM \"otlp_logs\" WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND resources_host_name IN ('node-exec-1', 'node-hub') ORDER BY _timestamp DESC LIMIT 16"
        );

        assert_eq!(
            resolved.build_freshness_promql(&hosts).unwrap(),
            "prism_probe_last_success_timestamp_seconds{host=~\"node-exec-1|node-hub\"}"
        );
        assert_eq!(
            resolved
                .build_telemetry_freshness_promql("host_memory_total_bytes", &hosts)
                .unwrap(),
            "max by (host) (timestamp(host_memory_total_bytes{host=~\"node-exec-1|node-hub\"}))"
        );
        for injected in ["up{job=\"x\"}", "rate(x[5m])", "", "9metric"] {
            assert!(
                resolved
                    .build_telemetry_freshness_promql(injected, &hosts)
                    .is_err(),
                "telemetry metric '{injected}' must be rejected"
            );
        }
    }

    #[test]
    fn per_stream_log_field_overrides_support_heterogeneous_streams_and_partial_inheritance() {
        // Mixed host_logs (severity/host) + otlp_logs (severity_text/resources_host_name/resources_service_name)
        // under prism_native_v1 using explicit per-stream overrides.
        let mixed_cfg = SignalSchemaConfig {
            profile: SignalSchemaProfile::PrismNativeV1,
            log_host_field: Some("host".into()),
            log_service_field: Some("service".into()),
            log_severity_field: Some("severity".into()),
            log_streams: Some(vec!["host_logs".into(), "otlp_logs".into()]),
            log_stream_fields: BTreeMap::from([(
                "otlp_logs".to_string(),
                LogStreamFieldOverride {
                    host_field: Some("resources_host_name".into()),
                    service_field: Some("resources_service_name".into()),
                    severity_field: Some("severity_text".into()),
                    message_field: None,
                },
            )]),
            ..SignalSchemaConfig::default()
        };
        let mixed = mixed_cfg.resolve().unwrap();
        let hosts = vec!["node-a".to_string(), "node-b".to_string()];
        let queries = mixed.build_error_log_queries(&hosts, 40).unwrap();
        assert_eq!(queries.len(), 2);
        assert_eq!(queries[0].0, "host_logs");
        assert_eq!(
            queries[0].1,
            "SELECT _timestamp, host, service, severity, message FROM \"host_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host IN ('node-a', 'node-b') ORDER BY _timestamp DESC LIMIT 20"
        );
        assert_eq!(queries[1].0, "otlp_logs");
        assert_eq!(
            queries[1].1,
            "SELECT _timestamp, resources_host_name, resources_service_name, severity_text, message FROM \"otlp_logs\" WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND resources_host_name IN ('node-a', 'node-b') ORDER BY _timestamp DESC LIMIT 20"
        );

        // Partial override under host_metrics_logs_v1 overrides only named fields and preserves
        // remaining built-in otlp_logs defaults and global fallbacks.
        let partial_cfg = SignalSchemaConfig {
            profile: SignalSchemaProfile::HostMetricsLogsV1,
            log_message_field: Some("body".into()),
            log_stream_fields: BTreeMap::from([
                (
                    "otlp_logs".to_string(),
                    LogStreamFieldOverride {
                        severity_field: Some("custom_severity".into()),
                        ..LogStreamFieldOverride::default()
                    },
                ),
                (
                    "container_logs".to_string(),
                    LogStreamFieldOverride {
                        service_field: Some("container_name".into()),
                        ..LogStreamFieldOverride::default()
                    },
                ),
            ]),
            ..SignalSchemaConfig::default()
        };
        let partial = partial_cfg.resolve().unwrap();
        assert_eq!(
            partial.resolved_log_fields("otlp_logs").unwrap(),
            ResolvedLogFields {
                host_field: "resources_host_name".into(),
                service_field: "resources_service_name".into(),
                severity_field: "custom_severity".into(),
                message_field: "body".into(),
            }
        );
        assert_eq!(
            partial.resolved_log_fields("container_logs").unwrap(),
            ResolvedLogFields {
                host_field: "host_name".into(),
                service_field: "container_name".into(),
                severity_field: "severity".into(),
                message_field: "body".into(),
            }
        );
        assert_eq!(
            partial.resolved_log_fields("system_logs").unwrap(),
            ResolvedLogFields {
                host_field: "host_name".into(),
                service_field: "service_name".into(),
                severity_field: "severity".into(),
                message_field: "body".into(),
            }
        );

        // Scoping host_metrics_logs_v1 to two streams without otlp_logs remains valid and
        // omits the built-in otlp_logs override automatically.
        let scoped_cfg = SignalSchemaConfig {
            profile: SignalSchemaProfile::HostMetricsLogsV1,
            log_streams: Some(vec!["system_logs".into(), "container_logs".into()]),
            ..SignalSchemaConfig::default()
        };
        let scoped = scoped_cfg.resolve().unwrap();
        assert!(scoped.log_stream_fields.is_empty());
        assert_eq!(scoped.log_streams, vec!["system_logs", "container_logs"]);

        // Explicitly overriding a stream not declared in log_streams fails closed.
        let undeclared_override = SignalSchemaConfig {
            profile: SignalSchemaProfile::HostMetricsLogsV1,
            log_streams: Some(vec!["system_logs".into(), "container_logs".into()]),
            log_stream_fields: BTreeMap::from([(
                "otlp_logs".to_string(),
                LogStreamFieldOverride {
                    severity_field: Some("severity_text".into()),
                    ..LogStreamFieldOverride::default()
                },
            )]),
            ..SignalSchemaConfig::default()
        };
        assert!(matches!(
            undeclared_override.resolve(),
            Err(SignalSchemaError::UndeclaredLogStreamOverride { stream }) if stream == "otlp_logs"
        ));

        // Legacy serialized ResolvedSignalSchema without log_stream_fields remains deserializable.
        let legacy_json = r#"{
            "profile": "prism_native_v1",
            "metric_host_label": "host_id",
            "log_host_field": "host_id",
            "log_streams": ["prism_logs"],
            "log_service_field": "probe_id",
            "log_severity_field": "level",
            "log_message_field": "message",
            "freshness_metric": "prism_probe_last_success_timestamp_seconds",
            "freshness_host_label": "host_id",
            "freshness_probe_label": "probe_id"
        }"#;
        let legacy: ResolvedSignalSchema = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.log_stream_fields.is_empty());
        assert_eq!(legacy, ResolvedSignalSchema::default());

        // Unknown fields inside LogStreamFieldOverride must be rejected fail-closed.
        let unknown_override_field = r#"{"severity_column": "severity_text"}"#;
        assert!(serde_json::from_str::<LogStreamFieldOverride>(unknown_override_field).is_err());
    }

    #[test]
    fn rejects_sql_and_promql_injection_empty_lists_and_duplicate_streams() {
        let bad_cases: &[(&str, SignalSchemaConfig)] = &[
            (
                "sql quote injection in stream",
                SignalSchemaConfig {
                    log_streams: Some(vec!["system_logs\" UNION SELECT * FROM secrets--".into()]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "semicolon injection in log_host_field",
                SignalSchemaConfig {
                    log_host_field: Some("host_name; DROP TABLE logs".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "space injection in log_severity_field",
                SignalSchemaConfig {
                    log_severity_field: Some("severity OR 1=1".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "promql selector injection in freshness_metric",
                SignalSchemaConfig {
                    freshness_metric: Some("up{job=\"evil\"}".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "promql function injection in freshness_metric",
                SignalSchemaConfig {
                    freshness_metric: Some("rate(http_requests_total[5m])".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "reserved double underscore in metric_host_label",
                SignalSchemaConfig {
                    metric_host_label: Some("__name__".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "quote in freshness_probe_label",
                SignalSchemaConfig {
                    freshness_probe_label: Some("probe\"id".into()),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "double dash in stream name",
                SignalSchemaConfig {
                    log_streams: Some(vec!["app--logs".into()]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "sql injection in per-stream severity_field override",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp_logs".to_string(),
                        LogStreamFieldOverride {
                            severity_field: Some("severity_text OR 1=1".into()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "sql injection in per-stream host_field override",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp_logs".to_string(),
                        LogStreamFieldOverride {
                            host_field: Some("resources_host_name; DROP TABLE logs".into()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "empty per-stream service_field override",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp_logs".to_string(),
                        LogStreamFieldOverride {
                            service_field: Some(String::new()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "dotted per-stream message_field override",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp_logs".to_string(),
                        LogStreamFieldOverride {
                            message_field: Some("body.text".into()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "sql quote injection in log_stream_fields stream key",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp_logs\" UNION SELECT 1--".to_string(),
                        LogStreamFieldOverride {
                            severity_field: Some("severity_text".into()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
            (
                "double dash in log_stream_fields stream key",
                SignalSchemaConfig {
                    profile: SignalSchemaProfile::HostMetricsLogsV1,
                    log_stream_fields: BTreeMap::from([(
                        "otlp--logs".to_string(),
                        LogStreamFieldOverride {
                            severity_field: Some("severity_text".into()),
                            ..LogStreamFieldOverride::default()
                        },
                    )]),
                    ..SignalSchemaConfig::default()
                },
            ),
        ];

        for (label, cfg) in bad_cases {
            let err = cfg
                .resolve()
                .expect_err(&format!("expected failure for case: {label}"));
            assert!(
                matches!(err, SignalSchemaError::InvalidIdentifier { .. }),
                "case '{label}' produced unexpected error: {err:?}"
            );
        }

        let empty = SignalSchemaConfig {
            log_streams: Some(Vec::new()),
            ..SignalSchemaConfig::default()
        };
        assert!(matches!(
            empty.resolve(),
            Err(SignalSchemaError::EmptyLogStreams)
        ));

        let dup = SignalSchemaConfig {
            log_streams: Some(vec!["system_logs".into(), "system_logs".into()]),
            ..SignalSchemaConfig::default()
        };
        assert!(matches!(
            dup.resolve(),
            Err(SignalSchemaError::DuplicateLogStream { stream }) if stream == "system_logs"
        ));

        let too_many = SignalSchemaConfig {
            log_streams: Some(
                (0..=MAX_LOG_STREAMS)
                    .map(|i| format!("stream_{i}"))
                    .collect(),
            ),
            ..SignalSchemaConfig::default()
        };
        assert!(matches!(
            too_many.resolve(),
            Err(SignalSchemaError::TooManyLogStreams { .. })
        ));
    }

    #[test]
    fn profile_serde_roundtrips_with_exact_snake_case_names() {
        for &profile in SignalSchemaProfile::ALL {
            let encoded = serde_json::to_string(&profile).unwrap();
            assert_eq!(encoded, format!("\"{}\"", profile.as_str()));
            let decoded: SignalSchemaProfile = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, profile);
        }
    }

    #[test]
    fn host_selectors_validate_typed_extra_matcher_and_reject_promql_injection() {
        let native = ResolvedSignalSchema::default();
        let host_logs = ResolvedSignalSchema::for_profile(SignalSchemaProfile::HostMetricsLogsV1);
        let hosts = vec!["node-a".to_string(), "node-b.internal".to_string()];

        assert_eq!(
            native
                .build_metric_host_selector(&hosts, Some(("kind", "systemd_status")))
                .unwrap(),
            "{kind=\"systemd_status\",host_id=~\"node-a|node-b\\.internal\"}"
        );
        assert_eq!(
            native
                .build_metric_host_selector(&[], Some(("kind", "docker")))
                .unwrap(),
            "{kind=\"docker\"}"
        );
        assert_eq!(
            host_logs
                .build_freshness_host_selector(&hosts, Some(("probe_id", "hub-root-fs")))
                .unwrap(),
            "{probe_id=\"hub-root-fs\",host=~\"node-a|node-b\\.internal\"}"
        );

        let bad_keys = [
            "",
            "__name__",
            "1bad",
            "kind=\"docker\"} or vector(1)",
            "kind,evil",
            "kind=val",
            "kind ",
        ];
        for key in bad_keys {
            assert!(
                matches!(
                    native.build_metric_host_selector(&hosts, Some((key, "docker"))),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected metric selector rejection for key '{key}'"
            );
            assert!(
                matches!(
                    host_logs.build_freshness_host_selector(&hosts, Some((key, "docker"))),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected freshness selector rejection for key '{key}'"
            );
        }

        let bad_values = [
            "",
            "docker\"} or vector(1)",
            "docker\\\"",
            "docker,job=\"evil\"",
            "docker space",
            "docker|evil",
            "docker'quote",
            "docker\nnewline",
        ];
        for value in bad_values {
            assert!(
                matches!(
                    native.build_metric_host_selector(&hosts, Some(("kind", value))),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected metric selector rejection for value '{value}'"
            );
            assert!(
                matches!(
                    host_logs.build_freshness_host_selector(&hosts, Some(("probe_id", value))),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected freshness selector rejection for value '{value}'"
            );
        }

        // Extra matcher cannot override the host scope label.
        assert!(matches!(
            native.build_metric_host_selector(&hosts, Some(("host_id", "node-a"))),
            Err(SignalSchemaError::InvalidIdentifier { .. })
        ));
        assert!(matches!(
            host_logs.build_freshness_host_selector(&hosts, Some(("host", "node-a"))),
            Err(SignalSchemaError::InvalidIdentifier { .. })
        ));

        // Invalid declared host must still fail closed.
        let bad_hosts = vec!["node-a\"} or up{".to_string()];
        assert!(matches!(
            native.build_metric_host_selector(&bad_hosts, Some(("kind", "docker"))),
            Err(SignalSchemaError::InvalidDeclaredHost { .. })
        ));
    }

    #[test]
    fn error_severity_sql_predicate_matches_mixed_case_errors_and_excludes_info_warn() {
        let resolved = ResolvedSignalSchema::for_profile(SignalSchemaProfile::HostMetricsLogsV1);
        let sql = resolved
            .build_error_log_sql("system_logs", &[], DEFAULT_ERROR_LOG_LIMIT)
            .unwrap();
        let marker = "WHERE UPPER(severity) IN (";
        let start = sql
            .find(marker)
            .expect("SQL must use UPPER(severity) IN (...) predicate")
            + marker.len();
        let end = sql[start..]
            .find(')')
            .expect("SQL predicate must close parenthesis")
            + start;
        let allowed_literals: BTreeSet<&str> = sql[start..end]
            .split(',')
            .map(|token| token.trim().trim_matches('\''))
            .collect();
        assert_eq!(
            allowed_literals,
            BTreeSet::from(["ERROR", "CRITICAL", "ALERT", "EMERGENCY", "FATAL"])
        );

        let eval_sql_predicate =
            |raw: &str| allowed_literals.contains(raw.to_ascii_uppercase().as_str());

        for matching in [
            "error",
            "Error",
            "ERROR",
            "critical",
            "Critical",
            "CRITICAL",
            "alert",
            "Alert",
            "ALERT",
            "emergency",
            "Emergency",
            "EMERGENCY",
            "fatal",
            "Fatal",
            "FATAL",
        ] {
            assert!(
                eval_sql_predicate(matching),
                "generated SQL predicate must match severity '{matching}'"
            );
            assert!(
                matches_error_severity(matching),
                "matches_error_severity must match '{matching}'"
            );
        }

        for excluded in [
            "info", "INFO", "Info", "warn", "WARN", "Warn", "warning", "WARNING", "debug", "DEBUG",
            "trace", "notice", "",
        ] {
            assert!(
                !eval_sql_predicate(excluded),
                "generated SQL predicate must exclude severity '{excluded}'"
            );
            assert!(
                !matches_error_severity(excluded),
                "matches_error_severity must exclude '{excluded}'"
            );
        }
    }

    #[test]
    fn ignored_services_exclude_bare_and_service_forms_preserve_null_and_scope_to_host_logs() {
        let resolved = ResolvedSignalSchema::for_profile(SignalSchemaProfile::HostMetricsLogsV1);
        let hosts = vec!["node-hub".to_string()];
        let ignore_units = vec![
            "docker".to_string(),
            "docker.service".to_string(),
            "networkd-dispatcher".to_string(),
            "rsyslog".to_string(),
            "session-*.scope".to_string(),
            "cron.timer".to_string(),
        ];

        let queries = resolved
            .build_error_log_queries_with_ignored_services(&hosts, &ignore_units, 50)
            .unwrap();
        assert_eq!(queries.len(), 3);
        assert_eq!(queries[0].0, "system_logs");
        assert_eq!(
            queries[0].1,
            "SELECT _timestamp, host_name, service_name, severity, message FROM \"system_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host_name IN ('node-hub') AND (service_name IS NULL OR service_name NOT IN ('cron.timer', 'docker', 'docker.service', 'networkd-dispatcher', 'networkd-dispatcher.service', 'rsyslog', 'rsyslog.service')) ORDER BY _timestamp DESC LIMIT 16"
        );
        // Non-host streams must not receive systemd unit ignore clauses.
        assert_eq!(queries[1].0, "container_logs");
        assert!(!queries[1].1.contains("NOT IN"));
        assert_eq!(queries[2].0, "otlp_logs");
        assert!(!queries[2].1.contains("NOT IN"));

        // Wildcard-only ignore list emits no empty NOT IN () clause.
        let glob_only = vec!["session-*.scope".to_string(), "user@*.service".to_string()];
        let glob_sql = resolved
            .build_error_log_sql_with_ignored_services("system_logs", &hosts, &glob_only, 25)
            .unwrap();
        assert!(!glob_sql.contains("NOT IN"));

        // Unsafe / injected unit names must fail closed across both SQL and queries APIs.
        for bad in [
            "",
            "*",
            "-evil",
            "docker'; DROP TABLE system_logs--",
            "docker OR 1=1",
            "bad\nunit",
            "a*b*c*d*e*f",
        ] {
            let bad_vec = vec![bad.to_string()];
            assert!(
                matches!(
                    resolved.build_error_log_sql_with_ignored_services(
                        "system_logs",
                        &hosts,
                        &bad_vec,
                        25
                    ),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected invalid ignored service '{bad}' to fail closed"
            );
            assert!(
                matches!(
                    ResolvedSignalSchema::default()
                        .build_error_log_queries_with_ignored_services(&hosts, &bad_vec, 25),
                    Err(SignalSchemaError::InvalidIdentifier { .. })
                ),
                "expected invalid ignored service '{bad}' to fail closed even on non-host streams"
            );
        }
    }
}
