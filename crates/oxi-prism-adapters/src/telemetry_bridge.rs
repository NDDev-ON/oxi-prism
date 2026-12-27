//! Bridge converting pure `oxi-prism-core` configuration into `crate::telemetry::TelemetryConfig`
//! without introducing any circular dependency.

use crate::telemetry::{OTLP_METRICS_EXPORT_INTERVAL, TelemetryConfig, TelemetryInsecureScope};
use oxi_prism_core::config::{PrismConfig, ScrubConfig};

pub fn offline_telemetry_config(service_name: &str, scrub: &ScrubConfig) -> TelemetryConfig {
    TelemetryConfig::offline_with_extensions(
        service_name,
        scrub.profile,
        scrub.extra_keys.clone(),
        scrub.extra_patterns.clone(),
    )
}

pub fn telemetry_config_from_prism(
    config: &PrismConfig,
    enable_network: bool,
    sentry_dsn: Option<String>,
) -> TelemetryConfig {
    let service_name = config
        .modules
        .otel
        .service_name
        .clone()
        .unwrap_or_else(|| format!("oxi-prism-{}", config.project.id));
    let signal_schema = config
        .modules
        .openobserve
        .resolved_signal_schema()
        .unwrap_or_default();
    let sentry_outbound_enabled =
        config.modules.sentry.enabled && config.modules.sentry.mode.as_deref() != Some("readonly");

    TelemetryConfig {
        service_name,
        service_version: env!("CARGO_PKG_VERSION").to_string(),
        enable_network: enable_network && (config.modules.otel.enabled || sentry_outbound_enabled),
        perimeter: config.project.perimeter.clone(),
        otlp_enabled: config.modules.otel.enabled,
        otlp_endpoint: config.modules.otel.endpoint.as_ref().map(|e| e.url.clone()),
        otlp_insecure_scope: config
            .modules
            .otel
            .endpoint
            .as_ref()
            .and_then(|e| e.insecure_scope.as_ref())
            .map(|s| TelemetryInsecureScope {
                allowed_host: s.allowed_host.clone(),
                justification: s.justification.clone(),
            }),
        otlp_metrics_export_interval: OTLP_METRICS_EXPORT_INTERVAL,
        freshness_host_label: signal_schema.freshness_host_label,
        freshness_probe_label: signal_schema.freshness_probe_label,
        sentry_enabled: sentry_outbound_enabled,
        sentry_dsn: if sentry_outbound_enabled {
            sentry_dsn
        } else {
            None
        },
        scrub_profile: config.scrub.profile,
        extra_scrub_keys: config.scrub.extra_keys.clone(),
        extra_scrub_patterns: config.scrub.extra_patterns.clone(),
    }
}
