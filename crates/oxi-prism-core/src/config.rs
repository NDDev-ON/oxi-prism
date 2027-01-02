use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

use crate::PRISM_CONFIG_SCHEMA_VERSION;
use crate::deploy_watch::{
    DEFAULT_REQUEST_BUDGET_MS, DEFAULT_SOURCE_TIMEOUT_MS, SourceRequirement,
};
use crate::inventory::HostAvailability;
use crate::modules::{ModuleGraph, ModuleGraphError, ModuleId};
use crate::probe::ProbeKind;
use crate::scrub::{ScrubError, ScrubProfile, Scrubber, TelemetryPerimeter};
use crate::secrets::{SecretError, SecretSource, validate_env_var_name};
use crate::signal_schema::{
    ResolvedSignalSchema, SignalSchemaConfig, SignalSchemaError, validate_sql_column_name,
    validate_stream_name,
};
use crate::telegram::{
    DEFAULT_DIGEST_SCHEDULE_UTC_HHMM, DEFAULT_TELEGRAM_API_BASE, DigestLocale, TelegramMode,
    TelegramRouteConfig, validate_hhmm,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse prism.toml: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("unsupported prism.toml schema version {found}; expected {expected}")]
    UnsupportedSchema { found: u32, expected: u32 },
    #[error("invalid identifier for '{field}': '{value}'")]
    InvalidIdentifier { field: String, value: String },
    #[error("duplicate host id '{id}' in prism.toml")]
    DuplicateHost { id: String },
    #[error("duplicate project '{project}' in modules.sentry.api.projects")]
    DuplicateSentryProject { project: String },
    #[error("duplicate probe id '{id}' in prism.toml")]
    DuplicateProbe { id: String },
    #[error("secret-looking literal rejected in '{field}' (detected {kind})")]
    SecretLiteralDetected { field: String, kind: &'static str },
    #[error("invalid environment variable name in '{field}': must match [A-Z_][A-Z0-9_]*")]
    InvalidEnvVarReference { field: String },
    #[error("invalid endpoint URL in '{field}': {reason}")]
    InvalidEndpointUrl { field: String, reason: String },
    #[error("unsupported endpoint scheme '{scheme}' in '{field}'; only http and https are allowed")]
    UnsupportedEndpointScheme { field: String, scheme: String },
    #[error(
        "insecure non-loopback endpoint rejected in '{field}' (host '{host}'): use https:// or configure an explicit insecure_scope"
    )]
    InsecureNonLoopbackEndpoint { field: String, host: String },
    #[error("invalid insecure_scope in '{field}': {reason}")]
    InvalidInsecureScope { field: String, reason: String },
    #[error(
        "insecure_scope.allowed_host '{allowed}' does not match endpoint host '{actual}' in '{field}'"
    )]
    InsecureScopeHostMismatch {
        field: String,
        allowed: String,
        actual: String,
    },
    #[error("enabled module '{module}' is missing required configuration: {reason}")]
    MissingModuleConfiguration {
        module: ModuleId,
        reason: &'static str,
    },
    #[error("module '{module}' is disabled in prism.toml")]
    ModuleDisabled { module: ModuleId },
    #[error("invalid configuration for module '{module}': {reason}")]
    InvalidModuleConfiguration { module: ModuleId, reason: String },
    #[error(
        "invalid non-loopback http_bind '{value}' in '{field}': only loopback addresses are allowed"
    )]
    NonLoopbackHttpBind { field: String, value: String },
    #[error(
        "sentry read API client requires https:// endpoint in '{field}' (got scheme '{scheme}')"
    )]
    SentryHttpsRequired { field: String, scheme: String },
    #[error(
        "sentry read token source must be a dedicated auth_file_env or auth_env; dsn_env and dsn_file_env are never accepted for read access"
    )]
    SentryReadTokenSourceInvalid,
    #[error(
        "conflicting auth configuration for module '{module}': configure either auth_env or auth_file_env, never both"
    )]
    ConflictingAuthConfiguration { module: ModuleId },
    #[error("invalid probe '{probe_id}': {reason}")]
    InvalidProbe { probe_id: String, reason: String },
    #[error(transparent)]
    Scrub(#[from] ScrubError),
    #[error(transparent)]
    SignalSchema(#[from] SignalSchemaError),
    #[error(transparent)]
    ModuleGraph(#[from] ModuleGraphError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EndpointSecurityPosture {
    Tls,
    LoopbackHttp,
    ScopedInsecureHttp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrismConfig {
    pub schema: u32,
    pub project: ProjectConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub scrub: ScrubConfig,
    #[serde(default)]
    pub modules: ModulesConfig,
    #[serde(default)]
    pub hosts: Vec<HostConfig>,
    #[serde(default)]
    pub probes: Vec<ProbeConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub local_host_id: Option<String>,
    /// Optional read-only HTTP bind address; loopback only. None disables the listener.
    #[serde(default)]
    pub http_bind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    pub id: String,
    pub environment: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub perimeter: TelemetryPerimeter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScrubConfig {
    #[serde(default)]
    pub profile: ScrubProfile,
    #[serde(default)]
    pub extra_keys: Vec<String>,
    #[serde(default)]
    pub extra_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InsecureEndpointScope {
    pub allowed_host: String,
    pub justification: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    pub url: String,
    #[serde(default)]
    pub insecure_scope: Option<InsecureEndpointScope>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimpleModuleConfig {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<EndpointConfig>,
}

pub const MAX_DIGEST_QUERIES: usize = 12;
pub const MAX_DIGEST_QUERY_SQL_BYTES: usize = 2000;

/// One line of the morning digest: the column `line` of the newest record the query finds.
/// `{yesterday}` in the query becomes the UTC day before the digest, for example `2026-12-21`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DigestQueryConfig {
    pub title: String,
    pub sql: String,
    /// A warning: it stands right below the status, and only when the query finds a record.
    #[serde(default)]
    pub warning: bool,
    /// Several lines, separated by line breaks. They stand near the top, below the warnings.
    #[serde(default)]
    pub block: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenObserveModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<EndpointConfig>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub auth_env: Option<String>,
    #[serde(default)]
    pub auth_file_env: Option<String>,
    /// Optional environment variable pointing to a private CA PEM bundle for HTTPS OpenObserve
    /// endpoints (when set, trusts only the configured CA bundle).
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
    #[serde(default)]
    pub signal_schema: SignalSchemaConfig,
    /// Optional custom title for rendered OpenObserve dashboards.
    #[serde(default)]
    pub dashboard_title: Option<String>,
    /// Lines a consumer adds to the morning digest, each from one query of its own.
    #[serde(default)]
    pub digest_queries: Vec<DigestQueryConfig>,
}

impl OpenObserveModuleConfig {
    pub fn secret_source(&self) -> Result<Option<SecretSource>, ConfigError> {
        SecretSource::from_env_or_file_env(
            "modules.openobserve",
            self.auth_env.as_deref(),
            self.auth_file_env.as_deref(),
        )
        .map_err(|err| match err {
            SecretError::InvalidEnvVarName { field } => {
                ConfigError::InvalidEnvVarReference { field }
            }
            SecretError::ConflictingSources { .. } => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::OpenObserve,
            },
            _ => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::OpenObserve,
            },
        })
    }

    pub fn resolved_signal_schema(&self) -> Result<ResolvedSignalSchema, ConfigError> {
        Ok(self.signal_schema.resolve()?)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtelModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<EndpointConfig>,
    #[serde(default)]
    pub service_name: Option<String>,
}

fn default_sentry_page_size() -> u32 {
    100
}

fn default_sentry_max_pages() -> u32 {
    5
}

fn default_sentry_max_issues() -> u32 {
    2000
}

fn default_sentry_max_bytes() -> usize {
    4 * 1024 * 1024
}

fn default_sentry_timeout() -> u64 {
    15
}

fn default_dw_window() -> u64 {
    90
}

fn default_dw_max_5xx_rate() -> f64 {
    0.01
}

fn default_dw_max_sentry_events() -> u64 {
    5
}

fn default_dw_stream() -> String {
    "app_http_logs".to_string()
}

fn default_dw_service_field() -> String {
    "service_name".to_string()
}

fn default_dw_status_field() -> String {
    "http_status".to_string()
}

fn default_dw_environment_field() -> String {
    "environment".to_string()
}

fn default_dw_slot_field() -> String {
    "slot".to_string()
}

fn default_dw_deployment_id_field() -> String {
    "deployment_id".to_string()
}

fn default_dw_release_digest_field() -> String {
    "release_digest".to_string()
}

fn default_dw_synthetic_field() -> String {
    "synthetic".to_string()
}

fn default_dw_request_budget_ms() -> u64 {
    DEFAULT_REQUEST_BUDGET_MS
}

fn default_dw_source_timeout_ms() -> u64 {
    DEFAULT_SOURCE_TIMEOUT_MS
}

fn default_dw_expected_status() -> u16 {
    200
}

fn default_tg_schedule_utc_hhmm() -> String {
    DEFAULT_DIGEST_SCHEDULE_UTC_HHMM.to_string()
}

fn default_tg_timeout() -> u64 {
    10
}

fn default_tg_attempts() -> u32 {
    3
}

fn default_ab_interval() -> u64 {
    120
}

fn default_ab_host() -> String {
    "observer".to_string()
}

fn default_ab_max_events() -> u32 {
    30
}

fn default_ab_true() -> bool {
    true
}

fn default_ab_stream() -> String {
    "sentry_issues".to_string()
}

fn default_ab_timeout() -> u64 {
    10
}

fn default_ab_attempts() -> u32 {
    3
}

fn default_ab_disk_warn() -> f64 {
    80.0
}

fn default_ab_disk_crit() -> f64 {
    90.0
}

pub const DEFAULT_ALERT_RECEIVER_MAX_BODY_BYTES: usize = 65_536;
pub const MAX_ALERT_RECEIVER_BODY_BYTES: usize = 1024 * 1024;

fn default_ab_receiver_max_body_bytes() -> usize {
    DEFAULT_ALERT_RECEIVER_MAX_BODY_BYTES
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentryModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub dsn_env: Option<String>,
    /// Environment variable containing an absolute path to a strictly-permissioned file holding the Sentry DSN.
    #[serde(default)]
    pub dsn_file_env: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub max_errors_per_hour: Option<u32>,
    /// Read-only Sentry Cloud API client. Uses a dedicated read token, never dsn_env or dsn_file_env.
    #[serde(default)]
    pub api: SentryApiConfig,
}

impl SentryModuleConfig {
    pub fn secret_source(&self) -> Result<Option<SecretSource>, ConfigError> {
        if let Some(name) = self.dsn_env.as_deref() {
            validate_env_var("modules.sentry.dsn_env", name)?;
        }
        if let Some(name) = self.dsn_file_env.as_deref() {
            validate_env_var("modules.sentry.dsn_file_env", name)?;
        }
        SecretSource::from_env_or_file_env(
            "modules.sentry",
            self.dsn_env.as_deref(),
            self.dsn_file_env.as_deref(),
        )
        .map_err(|err| match err {
            SecretError::InvalidEnvVarName { field } => {
                ConfigError::InvalidEnvVarReference { field }
            }
            SecretError::ConflictingSources { .. } => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::Sentry,
            },
            _ => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::Sentry,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SentryApiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    #[serde(default)]
    pub region: Option<String>,
    /// Must use `https://`; defaults to `https://{region}.sentry.io` when absent.
    #[serde(default)]
    pub endpoint: Option<EndpointConfig>,
    /// Environment variable containing an absolute path to the read token file (0600/0440).
    #[serde(default)]
    pub auth_file_env: Option<String>,
    /// Optional environment variable containing the read token directly (mutually exclusive with auth_file_env; never DSN).
    #[serde(default)]
    pub auth_env: Option<String>,
    /// Optional environment variable containing an absolute path to a PEM root CA bundle.
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
    #[serde(default = "default_sentry_page_size")]
    pub page_size: u32,
    #[serde(default = "default_sentry_max_pages")]
    pub max_pages: u32,
    #[serde(default = "default_sentry_max_issues")]
    pub max_issues: u32,
    #[serde(default = "default_sentry_max_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_sentry_timeout")]
    pub request_timeout_seconds: u64,
}

impl Default for SentryApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            org: None,
            project: None,
            projects: Vec::new(),
            region: None,
            endpoint: None,
            auth_file_env: None,
            auth_env: None,
            ca_cert_file_env: None,
            page_size: default_sentry_page_size(),
            max_pages: default_sentry_max_pages(),
            max_issues: default_sentry_max_issues(),
            max_response_bytes: default_sentry_max_bytes(),
            request_timeout_seconds: default_sentry_timeout(),
        }
    }
}

impl SentryApiConfig {
    pub fn primary_project(&self) -> Option<&str> {
        self.project
            .as_ref()
            .or_else(|| self.projects.first())
            .map(String::as_str)
    }

    /// In validated configs the legacy project always comes first, even if also listed.
    pub fn effective_projects(&self) -> Vec<String> {
        self.project
            .iter()
            .chain(
                self.projects
                    .iter()
                    .filter(|p| Some(*p) != self.project.as_ref()),
            )
            .cloned()
            .collect()
    }

    fn validate_projects(&self) -> Result<(), ConfigError> {
        if let Some(project) = &self.project {
            validate_identifier("modules.sentry.api.project", project)?;
        } else if self.enabled && self.projects.is_empty() {
            return Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::SentryRead,
                reason: "project is required when modules.sentry.api.enabled = true",
            });
        }
        let mut seen = BTreeSet::new();
        for project in &self.projects {
            validate_identifier("modules.sentry.api.projects", project)?;
            if !seen.insert(project) {
                return Err(ConfigError::DuplicateSentryProject {
                    project: project.clone(),
                });
            }
        }
        Ok(())
    }

    pub fn secret_source(&self) -> Result<Option<SecretSource>, ConfigError> {
        SecretSource::from_env_or_file_env(
            "modules.sentry.api",
            self.auth_env.as_deref(),
            self.auth_file_env.as_deref(),
        )
        .map_err(|err| match err {
            SecretError::InvalidEnvVarName { field } => {
                ConfigError::InvalidEnvVarReference { field }
            }
            SecretError::ConflictingSources { .. } => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::SentryRead,
            },
            _ => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::SentryRead,
            },
        })
    }

    pub fn effective_region(&self) -> &str {
        self.region.as_deref().unwrap_or("us")
    }

    pub fn effective_endpoint(&self) -> EndpointConfig {
        self.endpoint.clone().unwrap_or_else(|| EndpointConfig {
            url: format!("https://{}.sentry.io", self.effective_region()),
            insecure_scope: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchTargetConfig {
    pub smoke_urls: Vec<EndpointConfig>,
    #[serde(default = "default_dw_expected_status")]
    pub expected_status: u16,
    #[serde(default)]
    pub expected_release_header: Option<String>,
    #[serde(default)]
    pub expected_body_substring: Option<String>,
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_dw_window")]
    pub default_window_seconds: u64,
    #[serde(default = "default_dw_max_5xx_rate")]
    pub default_max_5xx_rate: f64,
    #[serde(default = "default_dw_max_sentry_events")]
    pub default_max_sentry_events: u64,
    #[serde(default)]
    pub sentry_policy: SourceRequirement,
    #[serde(default)]
    pub smoke_policy: SourceRequirement,
    #[serde(default = "default_dw_request_budget_ms")]
    pub request_budget_ms: u64,
    #[serde(default = "default_dw_source_timeout_ms")]
    pub openobserve_timeout_ms: u64,
    #[serde(default = "default_dw_source_timeout_ms")]
    pub sentry_timeout_ms: u64,
    #[serde(default = "default_dw_source_timeout_ms")]
    pub smoke_timeout_ms: u64,
    #[serde(default)]
    pub openobserve: DeployWatchOpenObserveConfig,
    /// Allowlisted synthetic smoke targets keyed by service_name (never raw caller URLs).
    #[serde(default)]
    pub targets: BTreeMap<String, DeployWatchTargetConfig>,
    /// Optional non-secret extra HTTP headers attached to synthetic smoke requests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

impl Default for DeployWatchModuleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_window_seconds: default_dw_window(),
            default_max_5xx_rate: default_dw_max_5xx_rate(),
            default_max_sentry_events: default_dw_max_sentry_events(),
            sentry_policy: SourceRequirement::Optional,
            smoke_policy: SourceRequirement::Optional,
            request_budget_ms: default_dw_request_budget_ms(),
            openobserve_timeout_ms: default_dw_source_timeout_ms(),
            sentry_timeout_ms: default_dw_source_timeout_ms(),
            smoke_timeout_ms: default_dw_source_timeout_ms(),
            openobserve: DeployWatchOpenObserveConfig::default(),
            targets: BTreeMap::new(),
            extra_headers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployWatchOpenObserveConfig {
    #[serde(default = "default_dw_stream")]
    pub stream: String,
    #[serde(default = "default_dw_service_field")]
    pub service_field: String,
    #[serde(default = "default_dw_status_field")]
    pub status_field: String,
    #[serde(default = "default_dw_environment_field")]
    pub environment_field: String,
    #[serde(default = "default_dw_slot_field")]
    pub slot_field: String,
    #[serde(default = "default_dw_deployment_id_field")]
    pub deployment_id_field: String,
    #[serde(default = "default_dw_release_digest_field")]
    pub release_digest_field: String,
    #[serde(default = "default_dw_synthetic_field")]
    pub synthetic_field: String,
    #[serde(default = "default_ab_true")]
    pub filter_by_deployment_dimensions: bool,
}

impl Default for DeployWatchOpenObserveConfig {
    fn default() -> Self {
        Self {
            stream: default_dw_stream(),
            service_field: default_dw_service_field(),
            status_field: default_dw_status_field(),
            environment_field: default_dw_environment_field(),
            slot_field: default_dw_slot_field(),
            deployment_id_field: default_dw_deployment_id_field(),
            release_digest_field: default_dw_release_digest_field(),
            synthetic_field: default_dw_synthetic_field(),
            filter_by_deployment_dimensions: true,
        }
    }
}

/// Declarative JSON payload fingerprinting rule for structured alert codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeFingerprintRule {
    /// Exact uppercase alert code to match (mutually exclusive with `code_prefix`).
    #[serde(default)]
    pub code: Option<String>,
    /// Uppercase alert code prefix to match (mutually exclusive with `code`).
    #[serde(default)]
    pub code_prefix: Option<String>,
    /// Ordered JSON object keys to extract as stable fingerprint segments.
    #[serde(default)]
    pub keys: Vec<String>,
    /// Optional fallback fingerprint segment when none of `keys` match.
    #[serde(default)]
    pub fallback: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeModuleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub state_file: Option<String>,
    #[serde(default = "default_ab_interval")]
    pub interval_seconds: u64,
    #[serde(default = "default_ab_host")]
    pub host_name: String,
    #[serde(default = "default_ab_max_events")]
    pub max_events_per_hour: u32,
    #[serde(default)]
    pub sources: AlertBridgeSourcesConfig,
    #[serde(default)]
    pub sinks: AlertBridgeSinksConfig,
    #[serde(default)]
    pub receiver: AlertBridgeReceiverConfig,
    /// Optional declarative grouping rules for structured JSON alert payloads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_rules: Vec<AlertBridgeFingerprintRule>,
}

impl Default for AlertBridgeModuleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            state_file: None,
            interval_seconds: default_ab_interval(),
            host_name: default_ab_host(),
            max_events_per_hour: default_ab_max_events(),
            sources: AlertBridgeSourcesConfig::default(),
            sinks: AlertBridgeSinksConfig::default(),
            receiver: AlertBridgeReceiverConfig::default(),
            fingerprint_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeReceiverConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Environment variable containing an absolute path to a strictly-permissioned bearer token file.
    #[serde(default)]
    pub auth_file_env: Option<String>,
    /// Maximum accepted webhook request body size in bytes (default 65536, valid range 1..=1048576).
    #[serde(default = "default_ab_receiver_max_body_bytes")]
    pub max_body_bytes: usize,
}

impl Default for AlertBridgeReceiverConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth_file_env: None,
            max_body_bytes: default_ab_receiver_max_body_bytes(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeSourcesConfig {
    #[serde(default)]
    pub sentry: AlertBridgeSentrySourceConfig,
    #[serde(default)]
    pub host: AlertBridgeHostSourceConfig,
    #[serde(default)]
    pub openobserve_health: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeSentrySourceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ab_true")]
    pub unresolved_issues: bool,
    #[serde(default)]
    pub issue_events: bool,
}

impl Default for AlertBridgeSentrySourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            unresolved_issues: default_ab_true(),
            issue_events: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeHostSourceConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub journald: bool,
    #[serde(default)]
    pub ignore_units: Vec<String>,
    /// Additional systemd unit names/patterns identifying this daemon so it never self-loops.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub self_units: Vec<String>,
    #[serde(default)]
    pub ignore_messages: Vec<String>,
    #[serde(default = "default_ab_disk_warn")]
    pub disk_warn_percent: f64,
    #[serde(default = "default_ab_disk_crit")]
    pub disk_crit_percent: f64,
    #[serde(default)]
    pub disk_mounts: Vec<AlertBridgeDiskMount>,
}

impl Default for AlertBridgeHostSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            journald: false,
            ignore_units: Vec::new(),
            self_units: Vec::new(),
            ignore_messages: Vec::new(),
            disk_warn_percent: default_ab_disk_warn(),
            disk_crit_percent: default_ab_disk_crit(),
            disk_mounts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeDiskMount {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeSinksConfig {
    #[serde(default)]
    pub stdout: AlertBridgeStdoutSinkConfig,
    #[serde(default)]
    pub openobserve: AlertBridgeOpenObserveSinkConfig,
    #[serde(default)]
    pub webhook: AlertBridgeWebhookSinkConfig,
    #[serde(default)]
    pub sentry: AlertBridgeSentrySinkConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeStdoutSinkConfig {
    #[serde(default = "default_ab_true")]
    pub enabled: bool,
}

impl Default for AlertBridgeStdoutSinkConfig {
    fn default() -> Self {
        Self {
            enabled: default_ab_true(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeOpenObserveSinkConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ab_stream")]
    pub stream: String,
    /// Separate write-capable auth file env; never reuse the read-only OpenObserve token.
    #[serde(default)]
    pub auth_file_env: Option<String>,
    /// Optional separate write-capable auth env (mutually exclusive with auth_file_env).
    #[serde(default)]
    pub auth_env: Option<String>,
}

impl Default for AlertBridgeOpenObserveSinkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stream: default_ab_stream(),
            auth_file_env: None,
            auth_env: None,
        }
    }
}

impl AlertBridgeOpenObserveSinkConfig {
    pub fn secret_source(&self) -> Result<Option<SecretSource>, ConfigError> {
        SecretSource::from_env_or_file_env(
            "modules.alert_bridge.sinks.openobserve",
            self.auth_env.as_deref(),
            self.auth_file_env.as_deref(),
        )
        .map_err(|err| match err {
            SecretError::InvalidEnvVarName { field } => {
                ConfigError::InvalidEnvVarReference { field }
            }
            SecretError::ConflictingSources { .. } => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::AlertBridge,
            },
            _ => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::AlertBridge,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeWebhookSinkConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<EndpointConfig>,
    #[serde(default)]
    pub auth_file_env: Option<String>,
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
    #[serde(default = "default_ab_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_ab_attempts")]
    pub max_attempts: u32,
}

impl Default for AlertBridgeWebhookSinkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            auth_file_env: None,
            ca_cert_file_env: None,
            timeout_seconds: default_ab_timeout(),
            max_attempts: default_ab_attempts(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertBridgeSentrySinkConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Environment variable containing a Sentry DSN directly (mutually exclusive with dsn_file_env).
    #[serde(default)]
    pub dsn_env: Option<String>,
    /// Environment variable containing an absolute path to a strictly-permissioned file holding the Sentry DSN.
    #[serde(default)]
    pub dsn_file_env: Option<String>,
    /// Optional environment variable containing an absolute path to a PEM root CA bundle.
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
    /// Optional Sentry release label; defaults to crate version. Never a secret.
    #[serde(default)]
    pub release: Option<String>,
    /// Optional per-sink hourly cap; defaults to modules.alert_bridge.max_events_per_hour.
    #[serde(default)]
    pub max_events_per_hour: Option<u32>,
    /// Optional Sentry cron monitor slug for cycle check-ins; omitted disables check-ins.
    #[serde(default)]
    pub cron_monitor_slug: Option<String>,
    #[serde(default = "default_ab_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_ab_attempts")]
    pub max_attempts: u32,
}

impl Default for AlertBridgeSentrySinkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dsn_env: None,
            dsn_file_env: None,
            ca_cert_file_env: None,
            release: None,
            max_events_per_hour: None,
            cron_monitor_slug: None,
            timeout_seconds: default_ab_timeout(),
            max_attempts: default_ab_attempts(),
        }
    }
}

impl AlertBridgeSentrySinkConfig {
    pub fn secret_source(&self) -> Result<Option<SecretSource>, ConfigError> {
        if let Some(name) = self.dsn_env.as_deref() {
            validate_env_var("modules.alert_bridge.sinks.sentry.dsn_env", name)?;
        }
        if let Some(name) = self.dsn_file_env.as_deref() {
            validate_env_var("modules.alert_bridge.sinks.sentry.dsn_file_env", name)?;
        }
        SecretSource::from_env_or_file_env(
            "modules.alert_bridge.sinks.sentry",
            self.dsn_env.as_deref(),
            self.dsn_file_env.as_deref(),
        )
        .map_err(|err| match err {
            SecretError::InvalidEnvVarName { field } => {
                ConfigError::InvalidEnvVarReference { field }
            }
            SecretError::ConflictingSources { .. } => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::AlertBridge,
            },
            _ => ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::AlertBridge,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramModuleConfig {
    #[serde(default)]
    pub mode: TelegramMode,
    #[serde(default)]
    pub locale: DigestLocale,
    #[serde(default = "default_tg_schedule_utc_hhmm")]
    pub schedule_utc_hhmm: String,
    /// Environment variable containing an absolute path to a 0600 tmpfs file holding the bot token.
    #[serde(default)]
    pub bot_token_file_env: Option<String>,
    /// Environment variable containing an absolute path to a 0600 tmpfs file holding the chat ID.
    #[serde(default)]
    pub chat_id_file_env: Option<String>,
    /// Durable atomic UTC-day claim/outcome ledger path.
    #[serde(default)]
    pub ledger_path: Option<String>,
    /// Optional HTTPS Bot API base URL override (defaults to <https://api.telegram.org>).
    #[serde(default)]
    pub api_endpoint: Option<EndpointConfig>,
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
    #[serde(default = "default_tg_attempts")]
    pub max_attempts: u32,
    #[serde(default = "default_tg_timeout")]
    pub request_timeout_seconds: u64,
    #[serde(default)]
    pub routes: Vec<TelegramRouteConfig>,
    /// What the reader of the digest calls a host or a probe. With names the digest shows no ids.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<String, String>,
}

impl Default for TelegramModuleConfig {
    fn default() -> Self {
        Self {
            mode: TelegramMode::Off,
            locale: DigestLocale::En,
            schedule_utc_hhmm: default_tg_schedule_utc_hhmm(),
            bot_token_file_env: None,
            chat_id_file_env: None,
            ledger_path: None,
            api_endpoint: None,
            ca_cert_file_env: None,
            max_attempts: default_tg_attempts(),
            request_timeout_seconds: default_tg_timeout(),
            routes: Vec::new(),
            names: BTreeMap::new(),
        }
    }
}

impl TelegramModuleConfig {
    pub fn is_enabled(&self) -> bool {
        self.mode.is_enabled()
    }

    pub fn effective_api_endpoint(&self) -> EndpointConfig {
        self.api_endpoint.clone().unwrap_or_else(|| EndpointConfig {
            url: DEFAULT_TELEGRAM_API_BASE.to_string(),
            insecure_scope: None,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulesConfig {
    #[serde(default)]
    pub vector: VectorModuleConfig,
    #[serde(default)]
    pub openobserve: OpenObserveModuleConfig,
    #[serde(default)]
    pub otel: OtelModuleConfig,
    #[serde(default)]
    pub sentry: SentryModuleConfig,
    #[serde(default)]
    pub host_probes: SimpleModuleConfig,
    #[serde(default)]
    pub docker: SimpleModuleConfig,
    #[serde(default)]
    pub systemd: SimpleModuleConfig,
    #[serde(default)]
    pub telegram: TelegramModuleConfig,
    #[serde(default)]
    pub custom_probes: SimpleModuleConfig,
    #[serde(default)]
    pub deploy_watch: DeployWatchModuleConfig,
    #[serde(default)]
    pub alert_bridge: AlertBridgeModuleConfig,
}

impl ModulesConfig {
    pub fn enabled_set(&self) -> BTreeSet<ModuleId> {
        let mut set = BTreeSet::new();
        if self.host_probes.enabled {
            set.insert(ModuleId::HostProbes);
        }
        if self.docker.enabled {
            set.insert(ModuleId::Docker);
        }
        if self.systemd.enabled {
            set.insert(ModuleId::Systemd);
        }
        if self.custom_probes.enabled {
            set.insert(ModuleId::CustomProbes);
        }
        if self.otel.enabled {
            set.insert(ModuleId::Otel);
        }
        if self.vector.enabled {
            set.insert(ModuleId::Vector);
        }
        if self.openobserve.enabled {
            set.insert(ModuleId::OpenObserve);
        }
        if self.sentry.enabled {
            set.insert(ModuleId::Sentry);
        }
        if self.sentry.api.enabled {
            set.insert(ModuleId::SentryRead);
        }
        if self.alert_bridge.enabled {
            set.insert(ModuleId::AlertBridge);
        }
        if self.deploy_watch.enabled {
            set.insert(ModuleId::DeployWatch);
        }
        if self.telegram.is_enabled() {
            set.insert(ModuleId::Telegram);
        }
        set
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub availability: HostAvailability,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

fn default_interval_seconds() -> u64 {
    60
}

fn default_timeout_seconds() -> u64 {
    5
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeConfig {
    pub id: String,
    pub kind: ProbeKind,
    pub target: String,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub host_role: Option<String>,
    #[serde(default)]
    pub host_labels: BTreeMap<String, String>,
    #[serde(default = "default_interval_seconds")]
    pub interval_seconds: u64,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default)]
    pub insecure_scope: Option<InsecureEndpointScope>,
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional expected HTTP status code for `external_http` probes (default 200).
    #[serde(default)]
    pub expected_status: Option<u16>,
    /// Optional body substring assertion for `external_http` probes.
    #[serde(default)]
    pub expected_body_contains: Option<String>,
    /// Optional minimum remaining certificate validity days for `tls_cert` probes (default 14).
    #[serde(default)]
    pub min_cert_expiry_days: Option<u32>,
    /// Optional environment variable pointing to a private CA PEM bundle for `http`,
    /// `external_http`, and `tls_cert` probes (when set, trusts only the configured CA bundle).
    #[serde(default)]
    pub ca_cert_file_env: Option<String>,
}

impl PrismConfig {
    pub fn parse_toml(raw: &str) -> Result<Self, ConfigError> {
        let raw_val: toml::Value = toml::from_str(raw)?;
        scan_toml_for_secrets("", &raw_val)?;
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn scrubber(&self) -> Result<Scrubber, ScrubError> {
        Scrubber::with_extensions(
            self.scrub.profile,
            self.scrub.extra_keys.clone(),
            self.scrub.extra_patterns.clone(),
        )
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema != PRISM_CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedSchema {
                found: self.schema,
                expected: PRISM_CONFIG_SCHEMA_VERSION,
            });
        }

        validate_identifier("project.id", &self.project.id)?;
        validate_identifier("project.environment", &self.project.environment)?;
        if let Some(region) = self.project.region.as_deref() {
            validate_identifier("project.region", region)?;
        }
        if let Some(local_host_id) = self.runtime.local_host_id.as_deref() {
            validate_identifier("runtime.local_host_id", local_host_id)?;
        }
        if let Some(bind) = self.runtime.http_bind.as_deref() {
            let _ = validate_http_bind("runtime.http_bind", bind)?;
        }

        let scrubber = self.scrubber()?;

        // Validate environment-variable references (never inline secrets) and auth exclusivity.
        let openobserve_secret_source = self.modules.openobserve.secret_source()?;
        let sentry_dsn_secret_source = self.modules.sentry.secret_source()?;
        let sentry_api_secret_source = self.modules.sentry.api.secret_source()?;
        let ab_openobserve_secret_source = self
            .modules
            .alert_bridge
            .sinks
            .openobserve
            .secret_source()?;
        let ab_sentry_secret_source = self.modules.alert_bridge.sinks.sentry.secret_source()?;
        if let Some(env_name) = self.modules.openobserve.ca_cert_file_env.as_deref() {
            validate_env_var("modules.openobserve.ca_cert_file_env", env_name)?;
        }
        if let Some(env_name) = self.modules.sentry.api.ca_cert_file_env.as_deref() {
            validate_env_var("modules.sentry.api.ca_cert_file_env", env_name)?;
        }
        if let Some(env_name) = self
            .modules
            .alert_bridge
            .sinks
            .webhook
            .auth_file_env
            .as_deref()
        {
            validate_env_var("modules.alert_bridge.sinks.webhook.auth_file_env", env_name)?;
        }
        if let Some(env_name) = self
            .modules
            .alert_bridge
            .sinks
            .webhook
            .ca_cert_file_env
            .as_deref()
        {
            validate_env_var(
                "modules.alert_bridge.sinks.webhook.ca_cert_file_env",
                env_name,
            )?;
        }
        if let Some(env_name) = self
            .modules
            .alert_bridge
            .sinks
            .sentry
            .ca_cert_file_env
            .as_deref()
        {
            validate_env_var(
                "modules.alert_bridge.sinks.sentry.ca_cert_file_env",
                env_name,
            )?;
        }
        if let Some(env_name) = self.modules.alert_bridge.receiver.auth_file_env.as_deref() {
            validate_env_var("modules.alert_bridge.receiver.auth_file_env", env_name)?;
        }
        if let Some(env_name) = self.modules.telegram.bot_token_file_env.as_deref() {
            validate_env_var("modules.telegram.bot_token_file_env", env_name)?;
        }
        if let Some(env_name) = self.modules.telegram.chat_id_file_env.as_deref() {
            validate_env_var("modules.telegram.chat_id_file_env", env_name)?;
        }
        if let Some(env_name) = self.modules.telegram.ca_cert_file_env.as_deref() {
            validate_env_var("modules.telegram.ca_cert_file_env", env_name)?;
        }
        for (svc, target) in &self.modules.deploy_watch.targets {
            validate_identifier("modules.deploy_watch.targets", svc)?;
            if let Some(env_name) = target.ca_cert_file_env.as_deref() {
                validate_env_var(
                    &format!("modules.deploy_watch.targets.{svc}.ca_cert_file_env"),
                    env_name,
                )?;
            }
        }

        // Validate OpenObserve org, optional dashboard_title, and typed signal-schema bindings unconditionally.
        if let Some(org) = self.modules.openobserve.org.as_deref() {
            validate_identifier("modules.openobserve.org", org)?;
        }
        if let Some(title) = self.modules.openobserve.dashboard_title.as_deref() {
            let trimmed = title.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > 160
                || title.contains('\r')
                || title.contains('\n')
                || title.contains('\0')
            {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::OpenObserve,
                    reason:
                        "modules.openobserve.dashboard_title must be 1..=160 non-control characters"
                            .to_string(),
                });
            }
        }
        let _ = self.modules.openobserve.resolved_signal_schema()?;
        validate_digest_queries(&self.modules.openobserve.digest_queries)?;
        validate_deploy_watch_extra_headers(&self.modules.deploy_watch.extra_headers, &scrubber)?;
        validate_alert_bridge_fingerprint_rules(&self.modules.alert_bridge.fingerprint_rules)?;
        validate_alert_bridge_self_units(&self.modules.alert_bridge.sources.host.self_units)?;
        let name_fits = |name: &String| !name.trim().is_empty() && name.chars().count() <= 60;
        if !self.modules.telegram.names.values().all(name_fits) {
            return Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::Telegram,
                reason: "names: a name must have 1 to 60 characters",
            });
        }

        // Audit every configured endpoint (module endpoints + HTTP probes) before checking
        // module completeness so insecure non-loopback endpoints always fail closed explicitly.
        let _ = self.audit_endpoints()?;

        // Validate module-specific contracts when enabled.
        if self.modules.openobserve.enabled {
            if self.modules.openobserve.endpoint.is_none() {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::OpenObserve,
                    reason: "endpoint is required when modules.openobserve.enabled = true",
                });
            }
            if openobserve_secret_source.is_none() {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::OpenObserve,
                    reason: "either auth_env or auth_file_env is required when modules.openobserve.enabled = true",
                });
            }
            if let Some(days) = self.modules.openobserve.retention_days
                && days == 0
            {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::OpenObserve,
                    reason: "retention_days must be >= 1",
                });
            }
        }
        if self.modules.otel.enabled {
            if self.modules.otel.endpoint.is_none() {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::Otel,
                    reason: "endpoint is required when modules.otel.enabled = true",
                });
            }
            if let Some(name) = self.modules.otel.service_name.as_deref() {
                validate_identifier("modules.otel.service_name", name)?;
            }
        }
        if self.modules.sentry.enabled {
            let mode = self.modules.sentry.mode.as_deref();
            if let Some(m) = mode
                && !matches!(m, "readonly" | "full" | "trial" | "capture")
            {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::Sentry,
                    reason: format!(
                        "unsupported modules.sentry.mode '{m}' (allowed: readonly, full, trial, capture)"
                    ),
                });
            }
            if mode == Some("readonly") {
                if sentry_dsn_secret_source.is_some() {
                    return Err(ConfigError::SentryReadTokenSourceInvalid);
                }
            } else {
                if sentry_dsn_secret_source.is_none() {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::Sentry,
                        reason: "either dsn_env or dsn_file_env is required when modules.sentry.enabled = true",
                    });
                }
                if let Some(limit) = self.modules.sentry.max_errors_per_hour
                    && limit == 0
                {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::Sentry,
                        reason: "max_errors_per_hour must be >= 1",
                    });
                }
            }
        }
        self.modules.sentry.api.validate_projects()?;
        if self.modules.sentry.api.enabled {
            if !self.modules.sentry.enabled {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "modules.sentry.enabled must be true when modules.sentry.api.enabled = true",
                });
            }
            let api = &self.modules.sentry.api;
            let Some(org) = api.org.as_deref() else {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "org is required when modules.sentry.api.enabled = true",
                });
            };
            validate_identifier("modules.sentry.api.org", org)?;
            if let Some(region) = api.region.as_deref() {
                if region.len() > 32 {
                    return Err(ConfigError::InvalidIdentifier {
                        field: "modules.sentry.api.region".to_string(),
                        value: region.to_string(),
                    });
                }
                validate_identifier("modules.sentry.api.region", region)?;
            }
            let Some(ref read_source) = sentry_api_secret_source else {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "auth_file_env (or auth_env) is required when modules.sentry.api.enabled = true",
                });
            };
            if let Some(ref dsn_source) = sentry_dsn_secret_source
                && read_source.env_var() == dsn_source.env_var()
            {
                return Err(ConfigError::SentryReadTokenSourceInvalid);
            }
            if !(1..=100).contains(&api.page_size) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "page_size must be in 1..=100".to_string(),
                });
            }
            if !(1..=20).contains(&api.max_pages) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "max_pages must be in 1..=20".to_string(),
                });
            }
            if !(1..=2000).contains(&api.max_issues) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "max_issues must be in 1..=2000".to_string(),
                });
            }
            if api.max_response_bytes == 0 || api.max_response_bytes > 4 * 1024 * 1024 {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "max_response_bytes must be in 1..=4194304".to_string(),
                });
            }
            if !(1..=30).contains(&api.request_timeout_seconds) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::SentryRead,
                    reason: "request_timeout_seconds must be in 1..=30".to_string(),
                });
            }
        }
        if self.modules.deploy_watch.enabled {
            if !self.modules.openobserve.enabled || openobserve_secret_source.is_none() {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::DeployWatch,
                    reason: "modules.openobserve.enabled with credentials is required when modules.deploy_watch.enabled = true",
                });
            }
            let dw = &self.modules.deploy_watch;
            if dw.sentry_policy == SourceRequirement::Required
                && (!self.modules.sentry.enabled || !self.modules.sentry.api.enabled)
            {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::DeployWatch,
                    reason: "modules.sentry.enabled and modules.sentry.api.enabled are required when modules.deploy_watch.sentry_policy = 'required'",
                });
            }
            if !(60..=120).contains(&dw.default_window_seconds) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::DeployWatch,
                    reason: "default_window_seconds must be in 60..=120".to_string(),
                });
            }
            if !dw.default_max_5xx_rate.is_finite()
                || !(0.0..=1.0).contains(&dw.default_max_5xx_rate)
            {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::DeployWatch,
                    reason: "default_max_5xx_rate must be a finite number in 0.0..=1.0".to_string(),
                });
            }
            if !(100..=60_000).contains(&dw.request_budget_ms) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::DeployWatch,
                    reason: "request_budget_ms must be in 100..=60000".to_string(),
                });
            }
            for (name, val) in [
                ("openobserve_timeout_ms", dw.openobserve_timeout_ms),
                ("sentry_timeout_ms", dw.sentry_timeout_ms),
                ("smoke_timeout_ms", dw.smoke_timeout_ms),
            ] {
                if val == 0 || val > dw.request_budget_ms {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::DeployWatch,
                        reason: format!("{name} must be in 1..=request_budget_ms"),
                    });
                }
            }
            validate_stream_name(
                "modules.deploy_watch.openobserve.stream",
                &dw.openobserve.stream,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.service_field",
                &dw.openobserve.service_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.status_field",
                &dw.openobserve.status_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.environment_field",
                &dw.openobserve.environment_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.slot_field",
                &dw.openobserve.slot_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.deployment_id_field",
                &dw.openobserve.deployment_id_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.release_digest_field",
                &dw.openobserve.release_digest_field,
            )?;
            validate_sql_column_max_64(
                "modules.deploy_watch.openobserve.synthetic_field",
                &dw.openobserve.synthetic_field,
            )?;
            for (svc, target) in &dw.targets {
                if target.smoke_urls.is_empty() {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::DeployWatch,
                        reason: format!("targets.{svc}.smoke_urls must not be empty"),
                    });
                }
                if !(100..=599).contains(&target.expected_status) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::DeployWatch,
                        reason: format!("targets.{svc}.expected_status must be in 100..=599"),
                    });
                }
            }
        }
        if self.modules.alert_bridge.receiver.enabled && !self.modules.alert_bridge.enabled {
            return Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::AlertBridge,
                reason: "modules.alert_bridge.enabled must be true when alert_bridge.receiver.enabled = true",
            });
        }
        if self.modules.alert_bridge.enabled {
            let ab = &self.modules.alert_bridge;
            let any_source = ab.sources.sentry.enabled
                || ab.sources.host.enabled
                || ab.sources.openobserve_health
                || ab.receiver.enabled;
            if !any_source {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "at least one alert_bridge source must be enabled",
                });
            }
            let any_sink = ab.sinks.stdout.enabled
                || ab.sinks.openobserve.enabled
                || ab.sinks.webhook.enabled
                || ab.sinks.sentry.enabled;
            if !any_sink {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "at least one alert_bridge sink must be enabled",
                });
            }
            if let Some(path) = ab.state_file.as_deref() {
                validate_absolute_neutral_path(
                    ModuleId::AlertBridge,
                    "modules.alert_bridge.state_file",
                    path,
                )?;
            }
            if !(10..=3600).contains(&ab.interval_seconds) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "interval_seconds must be in 10..=3600".to_string(),
                });
            }
            if !is_valid_bridge_host_name(&ab.host_name) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "host_name must match [a-zA-Z0-9._-]{1,64}".to_string(),
                });
            }
            if !(1..=1000).contains(&ab.max_events_per_hour) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "max_events_per_hour must be in 1..=1000".to_string(),
                });
            }
            if ab.sources.sentry.enabled {
                if !self.modules.sentry.enabled || !self.modules.sentry.api.enabled {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "modules.sentry.api.enabled is required when alert_bridge.sources.sentry.enabled = true",
                    });
                }
                if !ab.sources.sentry.unresolved_issues && !ab.sources.sentry.issue_events {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "alert_bridge.sources.sentry requires unresolved_issues = true or issue_events = true",
                    });
                }
            }
            if ab.sources.openobserve_health && !self.modules.openobserve.enabled {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: "modules.openobserve.enabled is required when alert_bridge.sources.openobserve_health = true",
                });
            }
            if ab.sources.host.enabled {
                let host = &ab.sources.host;
                if !host.journald && host.disk_mounts.is_empty() {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "alert_bridge.sources.host requires journald = true or at least one disk_mounts entry",
                    });
                }
                if !host.disk_warn_percent.is_finite()
                    || !(0.0..=100.0).contains(&host.disk_warn_percent)
                {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sources.host.disk_warn_percent must be finite in 0.0..=100.0"
                            .to_string(),
                    });
                }
                if !host.disk_crit_percent.is_finite()
                    || !(host.disk_warn_percent..=100.0).contains(&host.disk_crit_percent)
                {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sources.host.disk_crit_percent must be finite in disk_warn_percent..=100.0"
                            .to_string(),
                    });
                }
                for mount in &host.disk_mounts {
                    if !is_valid_bridge_host_name(&mount.label) {
                        return Err(ConfigError::InvalidModuleConfiguration {
                            module: ModuleId::AlertBridge,
                            reason: format!(
                                "invalid disk_mounts label '{}': must match [a-zA-Z0-9._-]{{1,64}}",
                                mount.label
                            ),
                        });
                    }
                    validate_absolute_neutral_path(
                        ModuleId::AlertBridge,
                        "modules.alert_bridge.sources.host.disk_mounts[].path",
                        &mount.path,
                    )?;
                }
                if host.ignore_units.len() > 128 {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason:
                            "alert_bridge.sources.host.ignore_units exceeds maximum of 128 patterns"
                                .to_string(),
                    });
                }
                for unit in &host.ignore_units {
                    if !is_valid_systemd_unit_pattern(unit) {
                        return Err(ConfigError::InvalidModuleConfiguration {
                            module: ModuleId::AlertBridge,
                            reason: format!(
                                "invalid systemd unit pattern '{unit}' in alert_bridge.sources.host.ignore_units"
                            ),
                        });
                    }
                }
                if host.ignore_messages.len() > 64 {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "alert_bridge.sources.host.ignore_messages exceeds maximum of 64 entries"
                            .to_string(),
                    });
                }
                for pattern in &host.ignore_messages {
                    let trimmed = pattern.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > 256
                        || pattern.contains('\0')
                        || pattern.contains('\r')
                        || pattern.contains('\n')
                    {
                        return Err(ConfigError::InvalidModuleConfiguration {
                            module: ModuleId::AlertBridge,
                            reason: "alert_bridge.sources.host.ignore_messages entries must be 1..=256 non-control characters"
                                .to_string(),
                        });
                    }
                }
            }
            if ab.sinks.openobserve.enabled {
                if !self.modules.openobserve.enabled {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "modules.openobserve.enabled is required when alert_bridge.sinks.openobserve.enabled = true",
                    });
                }
                let Some(ref write_source) = ab_openobserve_secret_source else {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.openobserve.auth_file_env (or auth_env) is required when alert_bridge.sinks.openobserve.enabled = true",
                    });
                };
                if let Some(ref read_source) = openobserve_secret_source
                    && write_source.env_var() == read_source.env_var()
                {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.openobserve must use a separate write credential env var from modules.openobserve"
                            .to_string(),
                    });
                }
                validate_stream_name(
                    "modules.alert_bridge.sinks.openobserve.stream",
                    &ab.sinks.openobserve.stream,
                )?;
            }
            if ab.sinks.webhook.enabled {
                let Some(ref ep) = ab.sinks.webhook.endpoint else {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.webhook.endpoint is required when alert_bridge.sinks.webhook.enabled = true",
                    });
                };
                let posture = validate_endpoint("modules.alert_bridge.sinks.webhook.endpoint", ep)?;
                if posture != EndpointSecurityPosture::LoopbackHttp
                    && ab.sinks.webhook.auth_file_env.is_none()
                {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.webhook.auth_file_env is required for non-loopback webhook endpoints",
                    });
                }
                if !(1..=30).contains(&ab.sinks.webhook.timeout_seconds) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.webhook.timeout_seconds must be in 1..=30".to_string(),
                    });
                }
                if !(1..=5).contains(&ab.sinks.webhook.max_attempts) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.webhook.max_attempts must be in 1..=5".to_string(),
                    });
                }
            }
            if ab.sinks.sentry.enabled {
                if ab_sentry_secret_source.is_none() {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.sentry.dsn_file_env (or dsn_env) is required when alert_bridge.sinks.sentry.enabled = true",
                    });
                }
                if let Some(limit) = ab.sinks.sentry.max_events_per_hour
                    && !(1..=1000).contains(&limit)
                {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.sentry.max_events_per_hour must be in 1..=1000".to_string(),
                    });
                }
                if !(1..=30).contains(&ab.sinks.sentry.timeout_seconds) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.sentry.timeout_seconds must be in 1..=30".to_string(),
                    });
                }
                if !(1..=5).contains(&ab.sinks.sentry.max_attempts) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.sentry.max_attempts must be in 1..=5".to_string(),
                    });
                }
                if let Some(slug) = ab.sinks.sentry.cron_monitor_slug.as_deref()
                    && !is_valid_bridge_host_name(slug)
                {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "sinks.sentry.cron_monitor_slug must match [a-zA-Z0-9._-]{1,64}"
                            .to_string(),
                    });
                }
                if let Some(release) = ab.sinks.sentry.release.as_deref() {
                    let trimmed = release.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > 128
                        || trimmed.contains('\r')
                        || trimmed.contains('\n')
                        || trimmed.contains('\0')
                    {
                        return Err(ConfigError::InvalidModuleConfiguration {
                            module: ModuleId::AlertBridge,
                            reason: "sinks.sentry.release must be 1..=128 non-control characters"
                                .to_string(),
                        });
                    }
                }
            }
            if ab.receiver.enabled {
                if ab.receiver.auth_file_env.is_none() {
                    return Err(ConfigError::MissingModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: "receiver.auth_file_env is required when alert_bridge.receiver.enabled = true",
                    });
                }
                if !(1..=MAX_ALERT_RECEIVER_BODY_BYTES).contains(&ab.receiver.max_body_bytes) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: format!(
                            "receiver.max_body_bytes must be in 1..={MAX_ALERT_RECEIVER_BODY_BYTES}"
                        ),
                    });
                }
            }
        }
        if self.modules.telegram.is_enabled() {
            let tg = &self.modules.telegram;
            if tg.bot_token_file_env.is_none() || tg.chat_id_file_env.is_none() {
                return Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::Telegram,
                    reason: "bot_token_file_env and chat_id_file_env are required when modules.telegram.mode != 'off'",
                });
            }
            validate_hhmm(&tg.schedule_utc_hhmm).map_err(|reason| {
                ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::Telegram,
                    reason,
                }
            })?;
            if let Some(path) = tg.ledger_path.as_deref() {
                validate_absolute_neutral_path(
                    ModuleId::Telegram,
                    "modules.telegram.ledger_path",
                    path,
                )?;
            }
            if !(1..=5).contains(&tg.max_attempts) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::Telegram,
                    reason: "modules.telegram.max_attempts must be in 1..=5".to_string(),
                });
            }
            if !(1..=30).contains(&tg.request_timeout_seconds) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::Telegram,
                    reason: "modules.telegram.request_timeout_seconds must be in 1..=30"
                        .to_string(),
                });
            }
            if tg.mode == TelegramMode::DigestOnly && !tg.routes.is_empty() {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::Telegram,
                    reason: "modules.telegram.routes must be empty when mode = 'digest_only'"
                        .to_string(),
                });
            }
            for (idx, route) in tg.routes.iter().enumerate() {
                validate_identifier(
                    &format!("modules.telegram.routes[{idx}].project"),
                    &route.project,
                )?;
                validate_identifier(
                    &format!("modules.telegram.routes[{idx}].environment"),
                    &route.environment,
                )?;
                if route.severities.is_empty() {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::Telegram,
                        reason: format!(
                            "modules.telegram.routes[{idx}].severities must not be empty"
                        ),
                    });
                }
                for sev in &route.severities {
                    let lower = sev.trim().to_ascii_lowercase();
                    if !matches!(
                        lower.as_str(),
                        "info" | "warning" | "error" | "critical" | "fatal"
                    ) {
                        return Err(ConfigError::InvalidModuleConfiguration {
                            module: ModuleId::Telegram,
                            reason: format!(
                                "modules.telegram.routes[{idx}] has unsupported severity '{sev}'"
                            ),
                        });
                    }
                }
                if !(1..=500).contains(&route.max_per_hour) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::Telegram,
                        reason: format!(
                            "modules.telegram.routes[{idx}].max_per_hour must be in 1..=500"
                        ),
                    });
                }
            }
        }

        let enabled = self.modules.enabled_set();
        let _ = ModuleGraph::default_prism_graph().resolve_active_order(&enabled)?;

        // Reject duplicate inline hosts.
        let mut seen_hosts = BTreeSet::new();
        for host in &self.hosts {
            validate_identifier("hosts[].id", &host.id)?;
            validate_identifier("hosts[].role", &host.role)?;
            if !seen_hosts.insert(host.id.clone()) {
                return Err(ConfigError::DuplicateHost {
                    id: host.id.clone(),
                });
            }
        }

        // Reject duplicate probes and validate each probe spec.
        let mut seen_probes = BTreeSet::new();
        for probe in &self.probes {
            validate_identifier("probes[].id", &probe.id)?;
            if !seen_probes.insert(probe.id.clone()) {
                return Err(ConfigError::DuplicateProbe {
                    id: probe.id.clone(),
                });
            }
            if probe.target.trim().is_empty() {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "target must not be empty".to_string(),
                });
            }
            if probe.interval_seconds == 0 {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "interval_seconds must be > 0".to_string(),
                });
            }
            if probe.timeout_seconds == 0 || probe.timeout_seconds > probe.interval_seconds {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "timeout_seconds must be in 1..=interval_seconds".to_string(),
                });
            }
            if let Some(host_id) = probe.host_id.as_deref() {
                validate_identifier("probes[].host_id", host_id)?;
            }
            if let Some(host_role) = probe.host_role.as_deref() {
                validate_identifier("probes[].host_role", host_role)?;
            }
            if let Some(env_name) = probe.ca_cert_file_env.as_deref() {
                if !matches!(
                    probe.kind,
                    ProbeKind::Http | ProbeKind::ExternalHttp | ProbeKind::TlsCert
                ) {
                    return Err(ConfigError::InvalidProbe {
                        probe_id: probe.id.clone(),
                        reason: "ca_cert_file_env is only valid for http, external_http, and tls_cert probes"
                            .to_string(),
                    });
                }
                validate_env_var(&format!("probes[{}].ca_cert_file_env", probe.id), env_name)?;
            }
            validate_probe_target(probe)?;
        }

        Ok(())
    }

    pub fn audit_endpoints(&self) -> Result<Vec<(String, EndpointSecurityPosture)>, ConfigError> {
        let mut audits = Vec::new();
        if let Some(ep) = &self.modules.vector.endpoint {
            audits.push((
                "modules.vector.endpoint".to_string(),
                validate_endpoint("modules.vector.endpoint", ep)?,
            ));
        }
        if let Some(ep) = &self.modules.openobserve.endpoint {
            audits.push((
                "modules.openobserve.endpoint".to_string(),
                validate_endpoint("modules.openobserve.endpoint", ep)?,
            ));
        }
        if let Some(ep) = &self.modules.otel.endpoint {
            audits.push((
                "modules.otel.endpoint".to_string(),
                validate_endpoint("modules.otel.endpoint", ep)?,
            ));
        }
        if let Some(ep) = &self.modules.sentry.api.endpoint {
            let field = "modules.sentry.api.endpoint";
            let posture = validate_sentry_https_endpoint(field, ep)?;
            audits.push((field.to_string(), posture));
        }
        if let Some(ep) = &self.modules.alert_bridge.sinks.webhook.endpoint {
            audits.push((
                "modules.alert_bridge.sinks.webhook.endpoint".to_string(),
                validate_endpoint("modules.alert_bridge.sinks.webhook.endpoint", ep)?,
            ));
        }
        if let Some(ep) = &self.modules.telegram.api_endpoint {
            let field = "modules.telegram.api_endpoint";
            let posture = validate_sentry_https_endpoint(field, ep)?;
            audits.push((field.to_string(), posture));
        }
        for (svc, target) in &self.modules.deploy_watch.targets {
            for (idx, ep) in target.smoke_urls.iter().enumerate() {
                let field = format!("modules.deploy_watch.targets.{svc}.smoke_urls[{idx}]");
                audits.push((field.clone(), validate_endpoint(&field, ep)?));
            }
        }
        for probe in &self.probes {
            if matches!(probe.kind, ProbeKind::Http | ProbeKind::ExternalHttp) {
                let field = format!("probes[{}].target", probe.id);
                let ep = EndpointConfig {
                    url: probe.target.clone(),
                    insecure_scope: probe.insecure_scope.clone(),
                };
                audits.push((field.clone(), validate_endpoint(&field, &ep)?));
            }
        }
        Ok(audits)
    }
}

pub fn validate_http_bind(field: &str, bind: &str) -> Result<std::net::SocketAddr, ConfigError> {
    let trimmed = bind.trim();
    let parsed: std::net::SocketAddr =
        trimmed
            .parse()
            .map_err(|_| ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                reason: format!("{field} '{trimmed}' must be a socket address host:port"),
            })?;
    if !parsed.ip().is_loopback() {
        return Err(ConfigError::NonLoopbackHttpBind {
            field: field.to_string(),
            value: trimmed.to_string(),
        });
    }
    Ok(parsed)
}

pub fn validate_sentry_https_endpoint(
    field: &str,
    endpoint: &EndpointConfig,
) -> Result<EndpointSecurityPosture, ConfigError> {
    let url = Url::parse(endpoint.url.trim()).map_err(|err| ConfigError::InvalidEndpointUrl {
        field: field.to_string(),
        reason: err.to_string(),
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::SecretLiteralDetected {
            field: field.to_string(),
            kind: "url_userinfo",
        });
    }
    if url.scheme() != "https" {
        return Err(ConfigError::SentryHttpsRequired {
            field: field.to_string(),
            scheme: url.scheme().to_string(),
        });
    }
    if url.host().is_none() {
        return Err(ConfigError::InvalidEndpointUrl {
            field: field.to_string(),
            reason: "endpoint URL is missing a host".to_string(),
        });
    }
    if endpoint.insecure_scope.is_some() {
        return Err(ConfigError::InvalidModuleConfiguration {
            module: ModuleId::SentryRead,
            reason: "sentry read API endpoint does not permit insecure_scope exceptions"
                .to_string(),
        });
    }
    Ok(EndpointSecurityPosture::Tls)
}

fn validate_sql_column_max_64(field: &str, value: &str) -> Result<(), ConfigError> {
    if value.len() > 64 {
        return Err(ConfigError::InvalidIdentifier {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    validate_sql_column_name(field, value)?;
    Ok(())
}

fn validate_absolute_neutral_path(
    module: ModuleId,
    field: &str,
    raw: &str,
) -> Result<(), ConfigError> {
    if raw.is_empty() || raw.len() > 256 {
        return Err(ConfigError::InvalidModuleConfiguration {
            module,
            reason: format!("{field} must be 1..=256 bytes"),
        });
    }
    if raw.contains('\0') || raw.contains('\r') || raw.contains('\n') {
        return Err(ConfigError::InvalidModuleConfiguration {
            module,
            reason: format!("{field} must not contain control characters"),
        });
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err(ConfigError::InvalidModuleConfiguration {
            module,
            reason: format!("{field} must be an absolute path"),
        });
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ConfigError::InvalidModuleConfiguration {
            module,
            reason: format!("{field} must not contain parent directory '..' segments"),
        });
    }
    Ok(())
}

fn is_valid_bridge_host_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn validate_endpoint(
    field: &str,
    endpoint: &EndpointConfig,
) -> Result<EndpointSecurityPosture, ConfigError> {
    let url = Url::parse(endpoint.url.trim()).map_err(|err| ConfigError::InvalidEndpointUrl {
        field: field.to_string(),
        reason: err.to_string(),
    })?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::SecretLiteralDetected {
            field: field.to_string(),
            kind: "url_userinfo",
        });
    }

    match url.scheme() {
        "https" => Ok(EndpointSecurityPosture::Tls),
        "http" => {
            let Some(host) = url.host() else {
                return Err(ConfigError::InvalidEndpointUrl {
                    field: field.to_string(),
                    reason: "endpoint URL is missing a host".to_string(),
                });
            };
            if is_loopback_host(&host) {
                return Ok(EndpointSecurityPosture::LoopbackHttp);
            }
            let actual_host = normalize_host(&host);
            let Some(scope) = endpoint.insecure_scope.as_ref() else {
                return Err(ConfigError::InsecureNonLoopbackEndpoint {
                    field: field.to_string(),
                    host: actual_host,
                });
            };
            let allowed = scope
                .allowed_host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if allowed.is_empty() || allowed.contains('*') {
                return Err(ConfigError::InvalidInsecureScope {
                    field: field.to_string(),
                    reason: "allowed_host must be an explicit non-wildcard host".to_string(),
                });
            }
            if scope.justification.trim().is_empty() {
                return Err(ConfigError::InvalidInsecureScope {
                    field: field.to_string(),
                    reason: "justification must not be empty".to_string(),
                });
            }
            if !allowed.eq_ignore_ascii_case(&actual_host) {
                return Err(ConfigError::InsecureScopeHostMismatch {
                    field: field.to_string(),
                    allowed: allowed.to_string(),
                    actual: actual_host,
                });
            }
            Ok(EndpointSecurityPosture::ScopedInsecureHttp)
        }
        other => Err(ConfigError::UnsupportedEndpointScheme {
            field: field.to_string(),
            scheme: other.to_string(),
        }),
    }
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

fn normalize_host(host: &Host<&str>) -> String {
    match host {
        Host::Domain(d) => d.to_ascii_lowercase(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    }
}

fn validate_probe_target(probe: &ProbeConfig) -> Result<(), ConfigError> {
    if probe.kind.is_local_builtin()
        && let Some(provider) = probe.provider.as_deref()
        && provider != "builtin"
    {
        return Err(ConfigError::InvalidProbe {
            probe_id: probe.id.clone(),
            reason: format!(
                "builtin probe kind cannot set custom provider '{provider}'; omit 'provider' or use 'builtin'"
            ),
        });
    }

    match probe.kind {
        ProbeKind::Http | ProbeKind::ExternalHttp => {
            if let Some(status) = probe.expected_status
                && !(100..=599).contains(&status)
            {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "expected_status must be in 100..=599".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::TlsCert => {
            let trimmed = probe.target.trim();
            let Some((host, port_str)) = trimmed.rsplit_once(':') else {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "tls_cert target must be formatted as hostname:port".to_string(),
                });
            };
            let port: u16 = port_str.parse().map_err(|_| ConfigError::InvalidProbe {
                probe_id: probe.id.clone(),
                reason: "tls_cert target port must be a valid u16".to_string(),
            })?;
            if host.trim().is_empty() || host.contains("://") || port == 0 {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "tls_cert target requires valid hostname and port >= 1".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::Tcp => {
            let trimmed = probe.target.trim();
            let Some((host, port_str)) = trimmed.rsplit_once(':') else {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "tcp target must be formatted as host:port".to_string(),
                });
            };
            let port: u16 = port_str.parse().map_err(|_| ConfigError::InvalidProbe {
                probe_id: probe.id.clone(),
                reason: "tcp target port must be a valid u16".to_string(),
            })?;
            if host.trim().is_empty() || port == 0 {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "tcp target requires non-empty host and port >= 1".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::Filesystem => {
            if probe.target.contains('\0') {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "filesystem target cannot contain NUL bytes".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::SystemdStatus => {
            if probe.target.starts_with('-') {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "systemd_status target must not start with '-'".to_string(),
                });
            }
            if !is_valid_systemd_unit_target(&probe.target) {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "systemd_status target contains invalid unit characters".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::Docker => {
            if probe.target.starts_with('-') {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "docker target must not start with '-'".to_string(),
                });
            }
            if !is_valid_docker_container_target(&probe.target) {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "docker target contains invalid characters".to_string(),
                });
            }
            Ok(())
        }
        ProbeKind::Telemetry => {
            if let Some(provider) = probe.provider.as_deref()
                && provider != "builtin"
            {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: format!(
                        "telemetry probe cannot set custom provider '{provider}'; omit 'provider' or use 'builtin'"
                    ),
                });
            }
            crate::signal_schema::validate_promql_metric_name("probes[].target", &probe.target)
                .map_err(|err| ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: format!("telemetry target must be a bare PromQL metric name: {err}"),
                })
        }
        ProbeKind::Custom => {
            let Some(provider) = probe.provider.as_deref() else {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "custom probe requires a non-empty 'provider' field".to_string(),
                });
            };
            if provider == "builtin" {
                return Err(ConfigError::InvalidProbe {
                    probe_id: probe.id.clone(),
                    reason: "custom probe provider cannot use reserved 'builtin'".to_string(),
                });
            }
            validate_identifier("probes[].provider", provider)
        }
    }
}

pub fn is_valid_systemd_unit_target(target: &str) -> bool {
    !target.is_empty()
        && !target.starts_with('-')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b':'))
}

/// Validate a systemd unit name or bounded `*` wildcard pattern for alert-bridge unit ignore rules.
pub fn is_valid_systemd_unit_pattern(pattern: &str) -> bool {
    let wildcard_count = pattern.bytes().filter(|&b| b == b'*').count();
    !pattern.is_empty()
        && pattern.len() <= 128
        && !pattern.starts_with('-')
        && wildcard_count <= 4
        && pattern.bytes().any(|b| b != b'*')
        && pattern.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@' | b':' | b'*')
        })
}

pub fn is_valid_docker_container_target(target: &str) -> bool {
    !target.is_empty()
        && !target.starts_with('-')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':'))
}

pub(crate) fn validate_identifier(field: &str, value: &str) -> Result<(), ConfigError> {
    let valid = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
    if !valid {
        return Err(ConfigError::InvalidIdentifier {
            field: field.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

fn validate_deploy_watch_extra_headers(
    headers: &BTreeMap<String, String>,
    scrubber: &Scrubber,
) -> Result<(), ConfigError> {
    if headers.len() > 16 {
        return Err(ConfigError::InvalidModuleConfiguration {
            module: ModuleId::DeployWatch,
            reason: "modules.deploy_watch.extra_headers exceeds maximum of 16 headers".to_string(),
        });
    }
    for (name, value) in headers {
        let trimmed_name = name.trim();
        let valid_name = !trimmed_name.is_empty()
            && trimmed_name.len() <= 64
            && trimmed_name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            });
        if !valid_name {
            return Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                reason: format!(
                    "invalid HTTP header name '{name}' in modules.deploy_watch.extra_headers"
                ),
            });
        }
        let lower = trimmed_name.to_ascii_lowercase();
        let forbidden = matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "api-key"
                | "x-auth-token"
                | "x-access-token"
                | "x-sentry-auth"
                | "host"
                | "content-length"
                | "transfer-encoding"
                | "connection"
                | "user-agent"
        ) || scrubber.is_sensitive_key(&lower);
        if forbidden {
            return Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                reason: format!(
                    "header '{name}' is forbidden in modules.deploy_watch.extra_headers (credentials and hop-by-hop headers are not allowed)"
                ),
            });
        }
        let trimmed_value = value.trim();
        if trimmed_value.is_empty()
            || trimmed_value.len() > 256
            || value.contains('\r')
            || value.contains('\n')
            || value.contains('\0')
        {
            return Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                reason: format!(
                    "header '{name}' value must be 1..=256 non-control bytes in modules.deploy_watch.extra_headers"
                ),
            });
        }
        if let Some(kind) = Scrubber::contains_secret_literal(trimmed_value) {
            return Err(ConfigError::SecretLiteralDetected {
                field: format!("modules.deploy_watch.extra_headers.{name}"),
                kind,
            });
        }
    }
    Ok(())
}

fn validate_alert_bridge_fingerprint_rules(
    rules: &[AlertBridgeFingerprintRule],
) -> Result<(), ConfigError> {
    if rules.len() > 64 {
        return Err(ConfigError::InvalidModuleConfiguration {
            module: ModuleId::AlertBridge,
            reason: "modules.alert_bridge.fingerprint_rules exceeds maximum of 64 rules"
                .to_string(),
        });
    }
    let is_valid_code = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    };
    let is_valid_key = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    for (idx, rule) in rules.iter().enumerate() {
        match (&rule.code, &rule.code_prefix) {
            (Some(code), None) => {
                if !is_valid_code(code) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: format!(
                            "fingerprint_rules[{idx}].code must match [A-Z0-9_]{{1,64}}"
                        ),
                    });
                }
            }
            (None, Some(prefix)) => {
                if !is_valid_code(prefix) {
                    return Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        reason: format!(
                            "fingerprint_rules[{idx}].code_prefix must match [A-Z0-9_]{{1,64}}"
                        ),
                    });
                }
            }
            _ => {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: format!(
                        "fingerprint_rules[{idx}] must set exactly one of 'code' or 'code_prefix'"
                    ),
                });
            }
        }
        if rule.keys.is_empty() || rule.keys.len() > 16 {
            return Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                reason: format!("fingerprint_rules[{idx}].keys must contain 1..=16 entries"),
            });
        }
        for key in &rule.keys {
            if !is_valid_key(key) {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: format!("fingerprint_rules[{idx}].keys contains invalid key '{key}'"),
                });
            }
        }
        if let Some(fb) = rule.fallback.as_deref() {
            let trimmed = fb.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || fb.contains('\r')
                || fb.contains('\n')
                || fb.contains('\0')
            {
                return Err(ConfigError::InvalidModuleConfiguration {
                    module: ModuleId::AlertBridge,
                    reason: format!(
                        "fingerprint_rules[{idx}].fallback must be 1..=64 non-control bytes"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_alert_bridge_self_units(units: &[String]) -> Result<(), ConfigError> {
    if units.len() > 64 {
        return Err(ConfigError::InvalidModuleConfiguration {
            module: ModuleId::AlertBridge,
            reason: "alert_bridge.sources.host.self_units exceeds maximum of 64 patterns"
                .to_string(),
        });
    }
    for unit in units {
        if !is_valid_systemd_unit_pattern(unit) {
            return Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                reason: format!(
                    "invalid systemd unit pattern '{unit}' in alert_bridge.sources.host.self_units"
                ),
            });
        }
    }
    Ok(())
}

fn validate_digest_queries(queries: &[DigestQueryConfig]) -> Result<(), ConfigError> {
    let invalid = |reason: &'static str| {
        Err(ConfigError::MissingModuleConfiguration {
            module: ModuleId::OpenObserve,
            reason,
        })
    };
    if queries.len() > MAX_DIGEST_QUERIES {
        return invalid("digest_queries: at most 12 queries are allowed");
    }
    for query in queries {
        if query.title.trim().is_empty() || query.title.chars().count() > 60 {
            return invalid("digest_queries: title must have 1 to 60 characters");
        }
        if query.warning && query.block {
            return invalid("digest_queries: a query is a warning or a block, not both");
        }
        if !query.sql.starts_with("SELECT ") || query.sql.len() > MAX_DIGEST_QUERY_SQL_BYTES {
            return invalid("digest_queries: sql must be one SELECT of at most 2000 bytes");
        }
    }
    Ok(())
}

fn validate_env_var(field: &str, name: &str) -> Result<(), ConfigError> {
    validate_env_var_name(field, name).map_err(|_| ConfigError::InvalidEnvVarReference {
        field: field.to_string(),
    })
}

fn scan_toml_for_secrets(path: &str, value: &toml::Value) -> Result<(), ConfigError> {
    match value {
        toml::Value::String(s) => {
            if let Some(kind) = Scrubber::contains_secret_literal(s) {
                let allow_regex_pattern = path.starts_with("scrub.extra_patterns[")
                    && matches!(kind, "kv_secret_literal" | "auth_header_token");
                if !allow_regex_pattern {
                    return Err(ConfigError::SecretLiteralDetected {
                        field: if path.is_empty() {
                            "<root>".to_string()
                        } else {
                            path.to_string()
                        },
                        kind,
                    });
                }
            }
            Ok(())
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child = format!("{path}[{idx}]");
                scan_toml_for_secrets(&child, item)?;
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (k, v) in table {
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(kind) = Scrubber::contains_secret_literal(k) {
                    return Err(ConfigError::SecretLiteralDetected { field: child, kind });
                }
                scan_toml_for_secrets(&child, v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_MINIMAL: &str = r#"
schema = 1

[project]
id = "demo-service"
environment = "staging"

[scrub]
profile = "secrets-default"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = false

[[probes]]
id = "root-disk"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
"#;

    #[test]
    fn parses_valid_minimal_config() {
        let cfg = PrismConfig::parse_toml(VALID_MINIMAL).unwrap();
        assert_eq!(cfg.schema, 1);
        assert_eq!(cfg.project.id, "demo-service");
        assert!(cfg.modules.host_probes.enabled);
        assert!(!cfg.modules.openobserve.enabled);
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = format!("{VALID_MINIMAL}\nunknown_top_level = true\n");
        let err = PrismConfig::parse_toml(&raw).expect_err("unknown field must fail");
        assert!(matches!(err, ConfigError::TomlParse(_)));
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let raw = VALID_MINIMAL.replace("schema = 1", "schema = 2");
        let err = PrismConfig::parse_toml(&raw).expect_err("schema 2 must fail");
        assert!(matches!(
            err,
            ConfigError::UnsupportedSchema {
                found: 2,
                expected: 1
            }
        ));
    }

    #[test]
    fn rejects_duplicate_hosts_and_probes() {
        let dup_hosts = format!(
            "{VALID_MINIMAL}\n[[hosts]]\nid = \"node-1\"\nrole = \"app\"\n[[hosts]]\nid = \"node-1\"\nrole = \"app\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&dup_hosts),
            Err(ConfigError::DuplicateHost { .. })
        ));

        let dup_probes = format!(
            "{VALID_MINIMAL}\n[[probes]]\nid = \"root-disk\"\nkind = \"filesystem\"\ntarget = \"/var\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&dup_probes),
            Err(ConfigError::DuplicateProbe { .. })
        ));
    }

    #[test]
    fn rejects_secret_literals_and_invalid_env_var_refs() {
        let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let with_token = format!(
            "{VALID_MINIMAL}\n[[hosts]]\nid = \"node-1\"\nrole = \"app\"\n[hosts.labels]\nnote = \"{synthetic_tok}\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&with_token),
            Err(ConfigError::SecretLiteralDetected { .. })
        ));

        let with_bad_env = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.sentry]
enabled = true
dsn_env = "https://example.invalid/1"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(with_bad_env),
            Err(ConfigError::InvalidEnvVarReference { .. })
        ));
    }

    #[test]
    fn fails_closed_on_non_loopback_insecure_endpoint_unless_explicitly_scoped() {
        let unscoped = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.openobserve]
enabled = true
[modules.openobserve.endpoint]
url = "http://10.50.0.10:5080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(unscoped),
            Err(ConfigError::InsecureNonLoopbackEndpoint { .. })
        ));

        let wildcard_scope = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.openobserve]
enabled = true
[modules.openobserve.endpoint]
url = "http://10.50.0.10:5080"
insecure_scope = { allowed_host = "*", justification = "mesh" }
"#;
        assert!(matches!(
            PrismConfig::parse_toml(wildcard_scope),
            Err(ConfigError::InvalidInsecureScope { .. })
        ));

        let mismatched_scope = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.openobserve]
enabled = true
[modules.openobserve.endpoint]
url = "http://10.50.0.10:5080"
insecure_scope = { allowed_host = "10.50.0.11", justification = "private-mesh" }
"#;
        assert!(matches!(
            PrismConfig::parse_toml(mismatched_scope),
            Err(ConfigError::InsecureScopeHostMismatch { .. })
        ));

        let scoped_ok = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.openobserve]
enabled = true
auth_env = "PRISM_TEST_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://10.50.0.10:5080"
insecure_scope = { allowed_host = "10.50.0.10", justification = "wireguard-private-mesh" }
"#;
        let cfg = PrismConfig::parse_toml(scoped_ok).unwrap();
        let audits = cfg.audit_endpoints().unwrap();
        assert_eq!(
            audits,
            vec![(
                "modules.openobserve.endpoint".to_string(),
                EndpointSecurityPosture::ScopedInsecureHttp
            )]
        );
    }

    #[test]
    fn allows_loopback_http_and_https_without_insecure_scope() {
        let raw = r#"
schema = 1

[project]
id = "demo-service"
environment = "prod"

[modules.openobserve]
enabled = true
auth_file_env = "PRISM_TEST_OO_AUTH_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"

[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "https://otel.example.internal:4318"
"#;
        let cfg = PrismConfig::parse_toml(raw).unwrap();
        let audits = cfg.audit_endpoints().unwrap();
        assert_eq!(
            audits,
            vec![
                (
                    "modules.openobserve.endpoint".to_string(),
                    EndpointSecurityPosture::LoopbackHttp
                ),
                (
                    "modules.otel.endpoint".to_string(),
                    EndpointSecurityPosture::Tls
                ),
            ]
        );
    }

    #[test]
    fn validates_openobserve_org_toml_keys_and_required_module_env_vars() {
        let bad_org = r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.openobserve]
enabled = true
org = "../escape"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(bad_org),
            Err(ConfigError::InvalidIdentifier { .. })
        ));

        let missing_sentry_dsn = r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.sentry]
enabled = true
"#;
        assert!(matches!(
            PrismConfig::parse_toml(missing_sentry_dsn),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::Sentry,
                ..
            })
        ));

        let missing_telegram_env = r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.host_probes]
enabled = true
[modules.telegram]
mode = "digest_only"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(missing_telegram_env),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::Telegram,
                ..
            })
        ));

        let dw_without_sentry_is_valid = r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.openobserve]
enabled = true
auth_file_env = "PRISM_OO_READ_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.sentry]
enabled = false
[modules.deploy_watch]
enabled = true
"#;
        assert!(
            PrismConfig::parse_toml(dw_without_sentry_is_valid).is_ok(),
            "deploy_watch must validate cleanly when modules.sentry is disabled"
        );

        let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let secret_in_key = format!(
            "{VALID_MINIMAL}\n[[hosts]]\nid = \"node-1\"\nrole = \"app\"\n[hosts.labels]\n\"{synthetic_tok}\" = \"ok\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&secret_in_key),
            Err(ConfigError::SecretLiteralDetected { .. })
        ));

        let custom_regex_ok = format!("{VALID_MINIMAL}\n").replace(
            "profile = \"secrets-default\"",
            "profile = \"secrets-default\"\nextra_patterns = [\"token=[A-Z0-9]{6}\"]",
        );
        assert!(
            PrismConfig::parse_toml(&custom_regex_ok).is_ok(),
            "custom scrub regex patterns must not trip kv_secret_literal guard"
        );
    }

    #[test]
    fn rejects_leading_dash_in_systemd_and_docker_probe_targets() {
        for bad_unit in ["-q", "--host=evil", "--property=ExecStart"] {
            let raw = format!(
                r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.systemd]
enabled = true
[[probes]]
id = "unit-check"
kind = "systemd_status"
target = "{bad_unit}"
"#
            );
            let err = PrismConfig::parse_toml(&raw)
                .expect_err("leading dash in systemd_status target must fail closed");
            assert!(
                matches!(err, ConfigError::InvalidProbe { ref probe_id, .. } if probe_id == "unit-check"),
                "unexpected error for '{bad_unit}': {err:?}"
            );
        }

        for bad_container in ["-f", "--format={{.Config.Env}}", "--all"] {
            let raw = format!(
                r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.docker]
enabled = true
[[probes]]
id = "container-check"
kind = "docker"
target = "{bad_container}"
"#
            );
            let err = PrismConfig::parse_toml(&raw)
                .expect_err("leading dash in docker target must fail closed");
            assert!(
                matches!(err, ConfigError::InvalidProbe { ref probe_id, .. } if probe_id == "container-check"),
                "unexpected error for '{bad_container}': {err:?}"
            );
        }

        let valid_targets = r#"
schema = 1
[project]
id = "demo-service"
environment = "prod"
[modules.systemd]
enabled = true
[modules.docker]
enabled = true
[[probes]]
id = "unit-ok"
kind = "systemd_status"
target = "oxi-prism@prod.service"
[[probes]]
id = "container-ok"
kind = "docker"
target = "/app-service_1.0"
"#;
        assert!(
            PrismConfig::parse_toml(valid_targets).is_ok(),
            "valid non-leading-dash systemd and docker targets must remain accepted"
        );
    }

    #[test]
    fn validates_runtime_local_host_id_auth_exclusivity_and_signal_schema() {
        let valid = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[runtime]
local_host_id = "node-hub"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_OPENOBSERVE_AUTH_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
metric_host_label = "host"
log_host_field = "host_name"
log_streams = ["system_logs", "container_logs", "otlp_logs"]
freshness_metric = "prism_probe_last_success_timestamp_seconds"
"#;
        let parsed = PrismConfig::parse_toml(valid).expect("valid config must parse");
        assert_eq!(parsed.runtime.local_host_id.as_deref(), Some("node-hub"));
        let schema = parsed
            .modules
            .openobserve
            .resolved_signal_schema()
            .expect("resolve schema");
        assert_eq!(
            schema.profile,
            crate::signal_schema::SignalSchemaProfile::HostMetricsLogsV1
        );
        assert_eq!(schema.metric_host_label, "host");
        assert_eq!(schema.log_host_field, "host_name");
        assert_eq!(schema.freshness_host_label, "host");
        let otlp_fields = schema.resolved_log_fields("otlp_logs").unwrap();
        assert_eq!(otlp_fields.host_field, "resources_host_name");
        assert_eq!(otlp_fields.service_field, "resources_service_name");
        assert_eq!(otlp_fields.severity_field, "severity_text");
        assert_eq!(otlp_fields.message_field, "message");
        let sys_fields = schema.resolved_log_fields("system_logs").unwrap();
        assert_eq!(sys_fields.host_field, "host_name");
        assert_eq!(sys_fields.service_field, "service_name");
        assert_eq!(sys_fields.severity_field, "severity");
        assert_eq!(sys_fields.message_field, "message");

        let explicit_overrides = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "prism_native_v1"
log_host_field = "host"
log_service_field = "service"
log_severity_field = "severity"
log_streams = ["host_logs", "otlp_logs"]
[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
host_field = "resources_host_name"
service_field = "resources_service_name"
severity_field = "severity_text"
message_field = "message"
"#;
        let parsed_explicit =
            PrismConfig::parse_toml(explicit_overrides).expect("explicit per-stream override");
        let explicit_schema = parsed_explicit
            .modules
            .openobserve
            .resolved_signal_schema()
            .unwrap();
        assert_eq!(
            explicit_schema
                .resolved_log_fields("host_logs")
                .unwrap()
                .severity_field,
            "severity"
        );
        assert_eq!(
            explicit_schema
                .resolved_log_fields("host_logs")
                .unwrap()
                .host_field,
            "host"
        );
        assert_eq!(
            explicit_schema
                .resolved_log_fields("otlp_logs")
                .unwrap()
                .severity_field,
            "severity_text"
        );
        assert_eq!(
            explicit_schema
                .resolved_log_fields("otlp_logs")
                .unwrap()
                .host_field,
            "resources_host_name"
        );
        assert_eq!(
            explicit_schema
                .resolved_log_fields("otlp_logs")
                .unwrap()
                .service_field,
            "resources_service_name"
        );

        let bad_local_host = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[runtime]
local_host_id = "../escape"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(bad_local_host),
            Err(ConfigError::InvalidIdentifier { ref field, .. }) if field == "runtime.local_host_id"
        ));

        let both_auth = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "PRISM_OO_AUTH"
auth_file_env = "PRISM_OO_AUTH_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(both_auth),
            Err(ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::OpenObserve
            })
        ));

        let neither_auth = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(neither_auth),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::OpenObserve,
                ..
            })
        ));

        let bad_auth_file_env = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_file_env = "/run/secrets/oo-token"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(bad_auth_file_env),
            Err(ConfigError::InvalidEnvVarReference { ref field }) if field == "modules.openobserve.auth_file_env"
        ));

        let injected_schema = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "PRISM_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
log_host_field = "host_name; DROP TABLE logs"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(injected_schema),
            Err(ConfigError::SignalSchema(_))
        ));

        let injected_stream_override = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "PRISM_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
severity_field = "severity_text OR 1=1"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(injected_stream_override),
            Err(ConfigError::SignalSchema(_))
        ));

        let undeclared_stream_override = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "PRISM_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
log_streams = ["system_logs", "container_logs"]
[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
severity_field = "severity_text"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(undeclared_stream_override),
            Err(ConfigError::SignalSchema(_))
        ));

        let unknown_override_field = r#"
schema = 1
[project]
id = "hub-observer"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "PRISM_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
level_field = "severity_text"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(unknown_override_field),
            Err(ConfigError::TomlParse(_))
        ));
    }

    #[test]
    fn rejects_custom_provider_on_all_builtin_probe_kinds_and_reserved_builtin_on_custom() {
        for (kind, target, module_block) in [
            ("filesystem", "/", "[modules.host_probes]\nenabled = true"),
            (
                "tcp",
                "127.0.0.1:4318",
                "[modules.host_probes]\nenabled = true",
            ),
            (
                "http",
                "http://127.0.0.1:5080/healthz",
                "[modules.host_probes]\nenabled = true",
            ),
            (
                "systemd_status",
                "demo.service",
                "[modules.systemd]\nenabled = true",
            ),
            (
                "docker",
                "demo-container",
                "[modules.docker]\nenabled = true",
            ),
        ] {
            let bad_cfg = format!(
                r#"
schema = 1
[project]
id = "provider-guard"
environment = "prod"
[runtime]
local_host_id = "node-hub"
{module_block}
[[probes]]
id = "remote-{kind}"
kind = "{kind}"
target = "{target}"
host_id = "node-mac-1"
provider = "custom"
"#
            );
            let err = PrismConfig::parse_toml(&bad_cfg)
                .expect_err("builtin probe kind with custom provider must fail closed");
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidProbe { ref reason, .. }
                        if reason.contains("cannot set custom provider")
                ),
                "unexpected error for kind {kind}: {err:?}"
            );

            let explicit_builtin =
                bad_cfg.replace("provider = \"custom\"", "provider = \"builtin\"");
            assert!(
                PrismConfig::parse_toml(&explicit_builtin).is_ok(),
                "explicit provider = 'builtin' must remain allowed for kind {kind}"
            );
        }

        let custom_with_builtin_provider = r#"
schema = 1
[project]
id = "provider-guard"
environment = "prod"
[modules.custom_probes]
enabled = true
[[probes]]
id = "custom-check"
kind = "custom"
target = "custom://check"
provider = "builtin"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(custom_with_builtin_provider),
            Err(ConfigError::InvalidProbe { ref reason, .. })
                if reason.contains("reserved 'builtin'")
        ));

        let custom_valid = custom_with_builtin_provider
            .replace("provider = \"builtin\"", "provider = \"ext-agent\"");
        assert!(PrismConfig::parse_toml(&custom_valid).is_ok());
    }

    #[test]
    fn sentry_projects_are_validated_and_ordered_with_legacy_primary() {
        let parse = |fields: &str| {
            PrismConfig::parse_toml(&format!(
                r#"
schema = 1
[project]
id = "demo"
environment = "test"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
auth_env = "PRISM_READ_TOKEN"
{fields}
"#
            ))
            .map(|cfg| cfg.modules.sentry.api.effective_projects())
        };
        assert_eq!(parse(r#"project = "a""#).unwrap(), ["a"]);
        assert_eq!(parse(r#"projects = ["c", "b"]"#).unwrap(), ["c", "b"]);
        for list in ["[]", r#"["a"]"#] {
            assert_eq!(
                parse(&format!("project = 'a'\nprojects = {list}")).unwrap(),
                ["a"]
            );
        }
        for list in [r#"["c", "b"]"#, r#"["c", "a", "b"]"#] {
            assert_eq!(
                parse(&format!("project = 'a'\nprojects = {list}")).unwrap(),
                ["a", "c", "b"]
            );
        }
        for empty in ["", "projects = []"] {
            assert!(matches!(
                parse(empty),
                Err(ConfigError::MissingModuleConfiguration {
                    module: ModuleId::SentryRead,
                    ..
                })
            ));
        }
        assert!(matches!(
            parse("project = 'a'\nprojects = ['a', 'a']"),
            Err(ConfigError::DuplicateSentryProject { .. })
        ));
        for fields in [
            "projects = ['']",
            "projects = ['a', 'b/c']",
            "project = ''\nprojects = ['a']",
        ] {
            assert!(matches!(
                parse(fields),
                Err(ConfigError::InvalidIdentifier { .. })
            ));
        }
    }

    #[test]
    fn validates_phase2_http_bind_sentry_api_deploy_watch_and_alert_bridge() {
        let non_loopback_bind = r#"
schema = 1
[project]
id = "bind-guard"
environment = "prod"
[runtime]
http_bind = "0.0.0.0:8080"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(non_loopback_bind),
            Err(ConfigError::NonLoopbackHttpBind { ref field, .. }) if field == "runtime.http_bind"
        ));

        let loopback_bind_ok = non_loopback_bind.replace("0.0.0.0:8080", "127.0.0.1:8080");
        assert!(PrismConfig::parse_toml(&loopback_bind_ok).is_ok());

        let sentry_http_loopback = r#"
schema = 1
[project]
id = "sentry-https"
environment = "prod"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_SENTRY_READ_TOKEN_FILE"
[modules.sentry.api.endpoint]
url = "http://127.0.0.1:9443"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_http_loopback),
            Err(ConfigError::SentryHttpsRequired { ref scheme, .. }) if scheme == "http"
        ));

        let sentry_readonly_with_dsn = r#"
schema = 1
[project]
id = "sentry-ro"
environment = "prod"
[modules.sentry]
enabled = true
mode = "readonly"
dsn_env = "PRISM_SENTRY_DSN"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_readonly_with_dsn),
            Err(ConfigError::SentryReadTokenSourceInvalid)
        ));

        let sentry_api_missing_auth = r#"
schema = 1
[project]
id = "sentry-ro"
environment = "prod"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_api_missing_auth),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::SentryRead,
                ..
            })
        ));

        let sentry_api_conflicting_auth = r#"
schema = 1
[project]
id = "sentry-ro"
environment = "prod"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_env = "PRISM_SENTRY_READ_TOKEN"
auth_file_env = "PRISM_SENTRY_READ_TOKEN_FILE"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_api_conflicting_auth),
            Err(ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::SentryRead
            })
        ));

        let sentry_api_dsn_reuse = r#"
schema = 1
[project]
id = "sentry-reuse"
environment = "prod"
[modules.sentry]
enabled = true
dsn_env = "PRISM_SENTRY_SHARED"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_env = "PRISM_SENTRY_SHARED"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_api_dsn_reuse),
            Err(ConfigError::SentryReadTokenSourceInvalid)
        ));

        let dw_bad_window = r#"
schema = 1
[project]
id = "dw-test"
environment = "prod"
[modules.openobserve]
enabled = true
auth_file_env = "PRISM_OO_READ_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_SENTRY_READ_FILE"
[modules.deploy_watch]
enabled = true
default_window_seconds = 30
"#;
        assert!(matches!(
            PrismConfig::parse_toml(dw_bad_window),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                ..
            })
        ));

        let dw_bad_rate = dw_bad_window.replace(
            "default_window_seconds = 30",
            "default_window_seconds = 90\ndefault_max_5xx_rate = 1.5",
        );
        assert!(matches!(
            PrismConfig::parse_toml(&dw_bad_rate),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::DeployWatch,
                ..
            })
        ));

        let full_valid_phase2 = r#"
schema = 1
[project]
id = "phase2-valid"
environment = "staging"
[runtime]
local_host_id = "node-hub"
http_bind = "127.0.0.1:8080"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_OO_READ_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.sentry]
enabled = true
mode = "readonly"
max_errors_per_hour = 0
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_SENTRY_READ_FILE"
[modules.deploy_watch]
enabled = true
default_window_seconds = 90
default_max_5xx_rate = 0.01
default_max_sentry_events = 5
[modules.alert_bridge]
enabled = true
state_file = "/var/lib/oxi-prism/alert-bridge-state.json"
interval_seconds = 120
host_name = "observer-01"
max_events_per_hour = 30
[modules.alert_bridge.sources.sentry]
enabled = true
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "sentry_issues"
auth_file_env = "PRISM_OO_WRITE_FILE"
"#;
        let parsed = PrismConfig::parse_toml(full_valid_phase2).expect("valid phase2 config");
        let enabled = parsed.modules.enabled_set();
        assert!(enabled.contains(&ModuleId::SentryRead));
        assert!(enabled.contains(&ModuleId::DeployWatch));
        assert!(enabled.contains(&ModuleId::AlertBridge));

        let reused_oo_write_token = full_valid_phase2.replace(
            "auth_file_env = \"PRISM_OO_WRITE_FILE\"",
            "auth_file_env = \"PRISM_OO_READ_FILE\"",
        );
        assert!(matches!(
            PrismConfig::parse_toml(&reused_oo_write_token),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));

        let sentry_both_flags_off = full_valid_phase2.replace(
            "[modules.alert_bridge.sources.sentry]\nenabled = true",
            "[modules.alert_bridge.sources.sentry]\nenabled = true\nunresolved_issues = false\nissue_events = false",
        );
        assert!(matches!(
            PrismConfig::parse_toml(&sentry_both_flags_off),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));

        let sentry_events_only = full_valid_phase2.replace(
            "[modules.alert_bridge.sources.sentry]\nenabled = true",
            "[modules.alert_bridge.sources.sentry]\nenabled = true\nunresolved_issues = false\nissue_events = true",
        );
        let events_only_cfg =
            PrismConfig::parse_toml(&sentry_events_only).expect("events-only sentry source valid");
        assert!(
            !events_only_cfg
                .modules
                .alert_bridge
                .sources
                .sentry
                .unresolved_issues
        );
        assert!(
            events_only_cfg
                .modules
                .alert_bridge
                .sources
                .sentry
                .issue_events
        );
    }

    #[test]
    fn validates_otel_endpoint_sentry_sink_and_alert_receiver_contracts() {
        let otel_missing_ep = r#"
schema = 1
[project]
id = "otel-check"
environment = "staging"
[modules.otel]
enabled = true
"#;
        assert!(matches!(
            PrismConfig::parse_toml(otel_missing_ep),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::Otel,
                ..
            })
        ));

        let otel_valid = r#"
schema = 1
[project]
id = "otel-check"
environment = "staging"
[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "http://127.0.0.1:4318"
"#;
        assert!(PrismConfig::parse_toml(otel_valid).is_ok());

        // Sentry sink enabled without dsn_env or dsn_file_env fails closed.
        let sentry_sink_missing_dsn = r#"
schema = 1
[project]
id = "ab-sentry-cfg"
environment = "staging"
[modules.alert_bridge]
enabled = true
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
"#;
        assert!(matches!(
            PrismConfig::parse_toml(sentry_sink_missing_dsn),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::AlertBridge,
                reason,
            }) if reason.contains("sinks.sentry.dsn_file_env")
        ));

        // Conflicting dsn_env and dsn_file_env fails closed.
        let sentry_sink_conflict = format!(
            "{sentry_sink_missing_dsn}dsn_env = \"PRISM_SENTRY_DSN\"\ndsn_file_env = \"PRISM_SENTRY_DSN_FILE\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&sentry_sink_conflict),
            Err(ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::AlertBridge
            })
        ));

        // Sentry-only sink satisfies any_sink.
        let sentry_only_valid = format!(
            "{sentry_sink_missing_dsn}dsn_file_env = \"PRISM_SENTRY_DSN_FILE\"\nmax_events_per_hour = 25\ncron_monitor_slug = \"hub-system-check\"\ntimeout_seconds = 10\nmax_attempts = 3\n"
        );
        let parsed_sentry =
            PrismConfig::parse_toml(&sentry_only_valid).expect("sentry-only sink must validate");
        assert!(parsed_sentry.modules.alert_bridge.sinks.sentry.enabled);
        assert_eq!(
            parsed_sentry
                .modules
                .alert_bridge
                .sinks
                .sentry
                .max_events_per_hour,
            Some(25)
        );

        // Invalid Sentry sink bounds fail closed.
        for bad_line in [
            "max_events_per_hour = 0",
            "max_events_per_hour = 1001",
            "timeout_seconds = 0",
            "timeout_seconds = 31",
            "max_attempts = 0",
            "max_attempts = 6",
            "cron_monitor_slug = \"bad slug!\"",
            "release = \"\"",
        ] {
            let bad = format!(
                "{sentry_sink_missing_dsn}dsn_file_env = \"PRISM_SENTRY_DSN_FILE\"\n{bad_line}\n"
            );
            assert!(
                matches!(
                    PrismConfig::parse_toml(&bad),
                    Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        ..
                    })
                ),
                "expected InvalidModuleConfiguration for '{bad_line}'"
            );
        }

        // Receiver requires alert_bridge.enabled and auth_file_env.
        let receiver_without_bridge = r#"
schema = 1
[project]
id = "ab-recv-cfg"
environment = "staging"
[modules.alert_bridge]
enabled = false
[modules.alert_bridge.receiver]
enabled = true
auth_file_env = "PRISM_ALERT_WEBHOOK_TOKEN_FILE"
"#;
        assert!(matches!(
            PrismConfig::parse_toml(receiver_without_bridge),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));

        let receiver_missing_auth = r#"
schema = 1
[project]
id = "ab-recv-cfg"
environment = "staging"
[modules.alert_bridge]
enabled = true
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.receiver]
enabled = true
"#;
        assert!(matches!(
            PrismConfig::parse_toml(receiver_missing_auth),
            Err(ConfigError::MissingModuleConfiguration {
                module: ModuleId::AlertBridge,
                reason,
            }) if reason.contains("receiver.auth_file_env")
        ));

        let receiver_valid = format!(
            "{receiver_missing_auth}auth_file_env = \"PRISM_ALERT_WEBHOOK_TOKEN_FILE\"\nmax_body_bytes = 65536\n"
        );
        let parsed_recv = PrismConfig::parse_toml(&receiver_valid)
            .expect("receiver-only source with auth_file_env must validate");
        assert!(parsed_recv.modules.alert_bridge.receiver.enabled);
        assert_eq!(
            parsed_recv.modules.alert_bridge.receiver.max_body_bytes,
            65_536
        );

        let receiver_oversized_cap = receiver_valid.replace("65536", "2097152");
        assert!(matches!(
            PrismConfig::parse_toml(&receiver_oversized_cap),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));

        // Unknown fields rejected by deny_unknown_fields on sentry sink and receiver.
        let unknown_sentry_field = format!("{sentry_only_valid}bogus_field = true\n");
        assert!(matches!(
            PrismConfig::parse_toml(&unknown_sentry_field),
            Err(ConfigError::TomlParse(_))
        ));
        let unknown_recv_field = format!("{receiver_valid}bogus_field = true\n");
        assert!(matches!(
            PrismConfig::parse_toml(&unknown_recv_field),
            Err(ConfigError::TomlParse(_))
        ));
    }

    #[test]
    fn validates_modules_sentry_dsn_file_env_and_alert_bridge_noise_filters() {
        // Outbound Sentry accepts dsn_file_env cleanly.
        let sentry_dsn_file_ok = r#"
schema = 1
[project]
id = "sentry-dsn-file"
environment = "prod"
[modules.sentry]
enabled = true
mode = "full"
dsn_file_env = "PRISM_SENTRY_DSN_FILE"
"#;
        let parsed = PrismConfig::parse_toml(sentry_dsn_file_ok).expect("dsn_file_env valid");
        assert_eq!(
            parsed.modules.sentry.secret_source().unwrap(),
            Some(SecretSource::FilePathEnvVar(
                "PRISM_SENTRY_DSN_FILE".to_string()
            ))
        );

        // Conflicting dsn_env and dsn_file_env fails closed.
        let sentry_dsn_conflict = format!("{sentry_dsn_file_ok}dsn_env = \"PRISM_SENTRY_DSN\"\n");
        assert!(matches!(
            PrismConfig::parse_toml(&sentry_dsn_conflict),
            Err(ConfigError::ConflictingAuthConfiguration {
                module: ModuleId::Sentry
            })
        ));

        // Readonly Sentry rejects dsn_file_env so readonly mode never sends outbound events.
        let readonly_dsn_file =
            sentry_dsn_file_ok.replace("mode = \"full\"", "mode = \"readonly\"");
        assert!(matches!(
            PrismConfig::parse_toml(&readonly_dsn_file),
            Err(ConfigError::SentryReadTokenSourceInvalid)
        ));

        // Sentry read API must not reuse modules.sentry.dsn_file_env.
        let api_reuses_dsn_file = format!(
            "{sentry_dsn_file_ok}[modules.sentry.api]\nenabled = true\norg = \"demo\"\nproject = \"app\"\nauth_file_env = \"PRISM_SENTRY_DSN_FILE\"\n"
        );
        assert!(matches!(
            PrismConfig::parse_toml(&api_reuses_dsn_file),
            Err(ConfigError::SentryReadTokenSourceInvalid)
        ));

        // Raw file path instead of env var name in dsn_file_env fails closed.
        let bad_dsn_file_env = sentry_dsn_file_ok.replace(
            "dsn_file_env = \"PRISM_SENTRY_DSN_FILE\"",
            "dsn_file_env = \"/run/secrets/sentry-dsn\"",
        );
        assert!(matches!(
            PrismConfig::parse_toml(&bad_dsn_file_env),
            Err(ConfigError::InvalidEnvVarReference { ref field })
                if field == "modules.sentry.dsn_file_env"
        ));

        // Alert-bridge host source accepts wildcard unit patterns and custom message substrings.
        let noise_cfg_ok = r#"
schema = 1
[project]
id = "noise-cfg"
environment = "prod"
[modules.alert_bridge]
enabled = true
[modules.alert_bridge.sources.host]
enabled = true
journald = true
ignore_units = ["session-*.scope", "user@*.service", "noisy-desktop"]
ignore_messages = ["checkpoint starting", "checkpoint complete", "routine vacuum"]
[modules.alert_bridge.sinks.stdout]
enabled = true
"#;
        let parsed_noise = PrismConfig::parse_toml(noise_cfg_ok).expect("valid noise filters");
        assert_eq!(
            parsed_noise.modules.alert_bridge.sources.host.ignore_units,
            vec!["session-*.scope", "user@*.service", "noisy-desktop"]
        );
        assert_eq!(
            parsed_noise
                .modules
                .alert_bridge
                .sources
                .host
                .ignore_messages,
            vec![
                "checkpoint starting",
                "checkpoint complete",
                "routine vacuum"
            ]
        );

        // Reject bare '*', leading '-', whitespace in ignore_units, and empty/control ignore_messages.
        for bad_unit in ["*", "-evil", "bad unit", "a*b*c*d*e*f"] {
            let bad = noise_cfg_ok.replace("session-*.scope", bad_unit);
            assert!(
                matches!(
                    PrismConfig::parse_toml(&bad),
                    Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::AlertBridge,
                        ..
                    })
                ),
                "expected invalid ignore_units pattern '{bad_unit}' to fail closed"
            );
        }
        let empty_msg = noise_cfg_ok.replace("\"routine vacuum\"", "\"   \"");
        assert!(matches!(
            PrismConfig::parse_toml(&empty_msg),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));
    }

    #[test]
    fn telemetry_probe_requires_bare_metric_target_and_builtin_provider() {
        let base = r#"
schema = 1
[project]
id = "fleet-demo"
environment = "production"
[[probes]]
id = "host-telemetry"
kind = "telemetry"
target = "TARGET"
interval_seconds = 60
timeout_seconds = 5
"#;
        assert!(
            PrismConfig::parse_toml(&base.replace("TARGET", "host_memory_total_bytes")).is_ok()
        );
        for bad in ["rate(x[5m])", "up{job=\\\"x\\\"}", "9metric", ""] {
            assert!(
                PrismConfig::parse_toml(&base.replace("TARGET", bad)).is_err(),
                "telemetry target '{bad}' must be rejected"
            );
        }
        let custom_provider = base.replace(
            "target = \"TARGET\"",
            "target = \"host_memory_total_bytes\"\nprovider = \"ext-agent\"",
        );
        assert!(PrismConfig::parse_toml(&custom_provider).is_err());
    }

    #[test]
    fn digest_queries_allow_up_to_twelve_and_reject_thirteen_or_oversized_sql() {
        let build_cfg = |count: usize, sql: &str| {
            let mut out = String::from(
                r#"
schema = 1
[project]
id = "digest-limit-demo"
environment = "production"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "OO_TOKEN"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#,
            );
            for i in 1..=count {
                out.push_str(&format!(
                    "\n[[modules.openobserve.digest_queries]]\ntitle = \"Query {i}\"\nsql = \"{sql}\"\n"
                ));
            }
            out
        };

        // 7 queries (real-world consumer count) and 12 queries (MAX_DIGEST_QUERIES) succeed.
        let seven = PrismConfig::parse_toml(&build_cfg(7, "SELECT line FROM metrics_daily"))
            .expect("7 digest_queries must be accepted");
        assert_eq!(seven.modules.openobserve.digest_queries.len(), 7);

        let twelve = PrismConfig::parse_toml(&build_cfg(12, "SELECT line FROM metrics_daily"))
            .expect("12 digest_queries must be accepted");
        assert_eq!(twelve.modules.openobserve.digest_queries.len(), 12);

        // 13 queries exceed MAX_DIGEST_QUERIES and fail closed.
        let err = PrismConfig::parse_toml(&build_cfg(13, "SELECT line FROM metrics_daily"))
            .expect_err("13 digest_queries must fail closed");
        assert!(
            err.to_string()
                .contains("digest_queries: at most 12 queries are allowed"),
            "unexpected error: {err}"
        );

        // SQL byte cap (2000 bytes) remains enforced.
        let oversized_sql = format!("SELECT '{}' AS line FROM t", "a".repeat(2000));
        assert!(oversized_sql.len() > MAX_DIGEST_QUERY_SQL_BYTES);
        let err_sql = PrismConfig::parse_toml(&build_cfg(1, &oversized_sql))
            .expect_err("oversized digest query SQL must fail closed");
        assert!(
            err_sql.to_string().contains("at most 2000 bytes"),
            "unexpected error: {err_sql}"
        );
    }

    #[test]
    fn validates_deploy_watch_extra_headers_fingerprint_rules_self_units_and_locale() {
        let valid = r#"
schema = 1
[project]
id = "oss-features"
environment = "production"
[modules.openobserve]
enabled = true
auth_env = "OO_TOKEN"
dashboard_title = "Custom Fleet Overview"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.deploy_watch]
enabled = true
[modules.deploy_watch.extra_headers]
X-Smoke-Channel = "canary"
[modules.alert_bridge]
enabled = true
[modules.alert_bridge.sources.host]
enabled = true
journald = true
self_units = ["custom-observer.service", "custom-observer@*.service"]
[[modules.alert_bridge.fingerprint_rules]]
code = "POLICY_DRIFT_ALERT"
keys = ["kind", "org"]
fallback = "policy_drift"
[[modules.alert_bridge.fingerprint_rules]]
code_prefix = "CUSTOM_"
keys = ["site", "event"]
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.telegram]
mode = "digest_only"
locale = "ru"
bot_token_file_env = "TG_BOT_FILE"
chat_id_file_env = "TG_CHAT_FILE"
"#;
        let parsed = PrismConfig::parse_toml(valid).expect("valid oss extensions");
        assert_eq!(
            parsed.modules.openobserve.dashboard_title.as_deref(),
            Some("Custom Fleet Overview")
        );
        assert_eq!(
            parsed
                .modules
                .deploy_watch
                .extra_headers
                .get("X-Smoke-Channel")
                .map(String::as_str),
            Some("canary")
        );
        assert_eq!(parsed.modules.alert_bridge.fingerprint_rules.len(), 2);
        assert_eq!(
            parsed.modules.alert_bridge.sources.host.self_units,
            vec!["custom-observer.service", "custom-observer@*.service"]
        );
        assert_eq!(parsed.modules.telegram.locale, DigestLocale::Ru);

        for forbidden_header in ["Authorization", "Cookie", "X-Api-Key", "Host"] {
            let bad = valid.replace(
                "X-Smoke-Channel = \"canary\"",
                &format!("{forbidden_header} = \"value\""),
            );
            assert!(
                matches!(
                    PrismConfig::parse_toml(&bad),
                    Err(ConfigError::InvalidModuleConfiguration {
                        module: ModuleId::DeployWatch,
                        ..
                    })
                ),
                "header '{forbidden_header}' must fail closed"
            );
        }

        let both_code_and_prefix = valid.replace(
            "code = \"POLICY_DRIFT_ALERT\"",
            "code = \"POLICY_DRIFT_ALERT\"\ncode_prefix = \"POLICY_\"",
        );
        assert!(matches!(
            PrismConfig::parse_toml(&both_code_and_prefix),
            Err(ConfigError::InvalidModuleConfiguration {
                module: ModuleId::AlertBridge,
                ..
            })
        ));
    }

    #[test]
    fn validates_openobserve_and_probe_ca_cert_file_env_rules() {
        let valid = r#"
schema = 1
[project]
id = "private-ca-demo"
environment = "production"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
auth_file_env = "PRISM_OO_AUTH_FILE"
ca_cert_file_env = "PRISM_OO_CA_FILE"
[modules.openobserve.endpoint]
url = "https://127.0.0.1:5080"
[[probes]]
id = "oo-https"
kind = "http"
target = "https://127.0.0.1:5080/healthz"
ca_cert_file_env = "PRISM_HTTP_PROBE_CA_FILE"
[[probes]]
id = "ext-https"
kind = "external_http"
target = "https://127.0.0.1:8443/health"
ca_cert_file_env = "PRISM_EXT_PROBE_CA_FILE"
[[probes]]
id = "tls-edge"
kind = "tls_cert"
target = "127.0.0.1:8443"
ca_cert_file_env = "PRISM_TLS_PROBE_CA_FILE"
"#;
        let parsed = PrismConfig::parse_toml(valid).expect("valid private CA config");
        assert_eq!(
            parsed.modules.openobserve.ca_cert_file_env.as_deref(),
            Some("PRISM_OO_CA_FILE")
        );
        assert_eq!(
            parsed.probes[0].ca_cert_file_env.as_deref(),
            Some("PRISM_HTTP_PROBE_CA_FILE")
        );
        assert_eq!(
            parsed.probes[1].ca_cert_file_env.as_deref(),
            Some("PRISM_EXT_PROBE_CA_FILE")
        );
        assert_eq!(
            parsed.probes[2].ca_cert_file_env.as_deref(),
            Some("PRISM_TLS_PROBE_CA_FILE")
        );

        let bad_oo_env = valid.replace("PRISM_OO_CA_FILE", "/etc/ssl/ca.pem");
        assert!(matches!(
            PrismConfig::parse_toml(&bad_oo_env),
            Err(ConfigError::InvalidEnvVarReference { ref field })
                if field == "modules.openobserve.ca_cert_file_env"
        ));

        let bad_probe_env = valid.replace("PRISM_HTTP_PROBE_CA_FILE", "lowercase_env");
        assert!(matches!(
            PrismConfig::parse_toml(&bad_probe_env),
            Err(ConfigError::InvalidEnvVarReference { ref field })
                if field == "probes[oo-https].ca_cert_file_env"
        ));

        for (kind, target) in [
            ("tcp", "127.0.0.1:5080"),
            ("filesystem", "/"),
            ("systemd_status", "demo.service"),
            ("docker", "demo-container"),
            ("telemetry", "memory_available_bytes"),
            ("custom", "custom://check"),
        ] {
            let bad_kind = format!(
                r#"
schema = 1
[project]
id = "private-ca-bad-kind"
environment = "staging"
[modules.host_probes]
enabled = true
[[probes]]
id = "bad-probe"
kind = "{kind}"
target = "{target}"
ca_cert_file_env = "PRISM_PROBE_CA_FILE"
"#
            );
            assert!(
                matches!(
                    PrismConfig::parse_toml(&bad_kind),
                    Err(ConfigError::InvalidProbe { ref probe_id, .. }) if probe_id == "bad-probe"
                ),
                "probe kind '{kind}' must reject ca_cert_file_env"
            );
        }
    }
}
