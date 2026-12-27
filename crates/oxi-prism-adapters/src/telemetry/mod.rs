//! Prism runtime telemetry adapter built on top of Layer-0 `oxi-telemetry`.
//!
//! Layer-0 `oxi-telemetry` supplies the process-wide AWS-LC `rustls` provider and client
//! TLS configuration (`install_aws_lc_provider`, `build_aws_lc_client_config`), the
//! allowlist-projecting stderr layer (`ProjectingStderrLayer`, `AllowlistProjection`), and
//! core secret and strict PII scrubbing (`Scrubber`, `ScrubProfile`, `ScrubError`).
//!
//! Prism-specific runtime adapters live in submodules here:
//! - `otlp`: OTLP HTTP/protobuf trace & metric exporters (`POST /v1/traces`, `/v1/metrics`)
//!   with pre-export span/resource scrubbing (Layer-0 `otlp` is gRPC-only).
//! - `sentry`: pure-async `PrismSentryTransport` backed by Layer-0 AWS-LC TLS and
//!   `before_send`/`before_breadcrumb` sanitizers (avoiding `sentry/reqwest` → `reqwest/blocking`).
//! - `metrics`: `ProbeMetricsRecorder` and `emit_scrubbed_probe_telemetry` for Prism probes.

mod metrics;
mod otlp;
mod sentry;
#[cfg(test)]
mod tests;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use opentelemetry::trace::TracerProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use oxi_prism_core::scrub::{
    AllowlistProjection, ScrubError, ScrubProfile, Scrubber, TelemetryPerimeter, is_strict_profile,
};
use oxi_telemetry::{
    AllowlistProjection as Layer0Projection, ProjectingStderrLayer, build_aws_lc_client_config,
    install_aws_lc_provider,
};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub use metrics::{
    DEFAULT_FRESHNESS_HOST_LABEL, DEFAULT_FRESHNESS_PROBE_LABEL, METRIC_PROBE_CONSECUTIVE_FAILURES,
    METRIC_PROBE_EXECUTIONS_TOTAL, METRIC_PROBE_LAST_FAILURE_TIMESTAMP_SECONDS,
    METRIC_PROBE_LAST_SUCCESS_TIMESTAMP_SECONDS, ProbeMetricsRecorder, ProbeTelemetryRecord,
    emit_scrubbed_probe_telemetry,
};
pub use otlp::{
    OTLP_CONNECT_TIMEOUT, OTLP_METRICS_EXPORT_INTERVAL, OTLP_REQUEST_TIMEOUT,
    OTLP_SHUTDOWN_TIMEOUT, ScrubbingSpanProcessor, build_otlp_meter_provider,
    build_otlp_tracer_provider, scrub_otel_key_value, scrub_otel_resource, scrub_span_data,
};
pub use sentry::{
    PrismSentryTransport, SENTRY_TRANSPORT_CONNECT_TIMEOUT, SENTRY_TRANSPORT_REQUEST_TIMEOUT,
    parse_valid_dsn, scrub_sentry_breadcrumb, scrub_sentry_event,
};

pub(crate) const USER_AGENT: &str = concat!("oxi-prism/", env!("CARGO_PKG_VERSION"));
const PROXY_ENV_VARS: [&str; 6] = [
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// Single shared background Tokio runtime for OTLP HTTP/protobuf and Sentry async transports.
/// Lives for `'static` so dropping a [`TelemetryGuard`] inside an async context never panics.
pub(crate) fn shared_telemetry_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("oxi-prism-telemetry-io")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|err| format!("failed to build shared telemetry Tokio runtime: {err}"))
    })
    .as_ref()
    .map_err(Clone::clone)
}

pub(crate) fn build_hardened_async_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let tls = build_aws_lc_client_config(&[b"http/1.1"]).map_err(|err| err.to_string())?;
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(USER_AGENT)
        .build()
        .map_err(|err| format!("failed to build async rustls client: {err}"))
}

pub(crate) fn check_project_isolated_proxy_env_with<F>(
    perimeter: &TelemetryPerimeter,
    env_lookup: F,
) -> Result<(), String>
where
    F: Fn(&str) -> Option<String>,
{
    if matches!(perimeter, TelemetryPerimeter::ProjectIsolated { .. }) {
        for var in PROXY_ENV_VARS {
            if let Some(val) = env_lookup(var)
                && !val.trim().is_empty()
            {
                return Err(format!(
                    "ambient proxy environment variable '{var}' is forbidden on project_isolated perimeter"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryInsecureScope {
    pub allowed_host: String,
    pub justification: String,
}

#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    pub service_name: String,
    pub service_version: String,
    pub enable_network: bool,
    pub perimeter: TelemetryPerimeter,
    pub otlp_enabled: bool,
    pub otlp_endpoint: Option<String>,
    pub otlp_insecure_scope: Option<TelemetryInsecureScope>,
    pub otlp_metrics_export_interval: Duration,
    pub freshness_host_label: String,
    pub freshness_probe_label: String,
    pub sentry_enabled: bool,
    pub sentry_dsn: Option<String>,
    pub scrub_profile: ScrubProfile,
    pub extra_scrub_keys: Vec<String>,
    pub extra_scrub_patterns: Vec<String>,
}

impl TelemetryConfig {
    #[must_use]
    pub fn offline(service_name: impl Into<String>, scrub_profile: ScrubProfile) -> Self {
        Self {
            service_name: service_name.into(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            enable_network: false,
            perimeter: TelemetryPerimeter::SharedInfra,
            otlp_enabled: false,
            otlp_endpoint: None,
            otlp_insecure_scope: None,
            otlp_metrics_export_interval: OTLP_METRICS_EXPORT_INTERVAL,
            freshness_host_label: DEFAULT_FRESHNESS_HOST_LABEL.to_string(),
            freshness_probe_label: DEFAULT_FRESHNESS_PROBE_LABEL.to_string(),
            sentry_enabled: false,
            sentry_dsn: None,
            scrub_profile,
            extra_scrub_keys: Vec::new(),
            extra_scrub_patterns: Vec::new(),
        }
    }

    #[must_use]
    pub fn offline_with_extensions(
        service_name: impl Into<String>,
        scrub_profile: ScrubProfile,
        extra_scrub_keys: Vec<String>,
        extra_scrub_patterns: Vec<String>,
    ) -> Self {
        let mut cfg = Self::offline(service_name, scrub_profile);
        cfg.extra_scrub_keys = extra_scrub_keys;
        cfg.extra_scrub_patterns = extra_scrub_patterns;
        cfg
    }

    /// Strictly compile the active scrubber. Invalid custom patterns fail closed
    /// without silent fallback so strict scrub rules can never be bypassed.
    pub fn try_build_scrubber(&self) -> Result<Scrubber, ScrubError> {
        Scrubber::with_extensions(
            self.scrub_profile,
            self.extra_scrub_keys.clone(),
            self.extra_scrub_patterns.clone(),
        )
    }
}

pub struct TelemetryGuard {
    _sentry: Option<::sentry::ClientInitGuard>,
    tracer_provider: Option<SdkTracerProvider>,
    meter_provider: Option<SdkMeterProvider>,
    probe_metrics: Option<ProbeMetricsRecorder>,
    network_enabled: bool,
    otlp_active: bool,
    otlp_metrics_active: bool,
    sentry_active: bool,
    scrub_valid: bool,
    subscriber_installed: bool,
    init_errors: Vec<String>,
    scrub_profile: ScrubProfile,
}

impl TelemetryGuard {
    #[must_use]
    pub const fn network_enabled(&self) -> bool {
        self.network_enabled
    }

    #[must_use]
    pub const fn otlp_active(&self) -> bool {
        self.otlp_active
    }

    #[must_use]
    pub const fn otlp_metrics_active(&self) -> bool {
        self.otlp_metrics_active
    }

    #[must_use]
    pub const fn sentry_active(&self) -> bool {
        self.sentry_active
    }

    #[must_use]
    pub const fn scrub_valid(&self) -> bool {
        self.scrub_valid
    }

    #[must_use]
    pub const fn subscriber_installed(&self) -> bool {
        self.subscriber_installed
    }

    #[must_use]
    pub fn init_errors(&self) -> &[String] {
        &self.init_errors
    }

    #[must_use]
    pub const fn scrub_profile(&self) -> ScrubProfile {
        self.scrub_profile
    }

    #[must_use]
    pub fn probe_metrics(&self) -> Option<&ProbeMetricsRecorder> {
        self.probe_metrics.as_ref()
    }

    pub fn record_probe_completion(&self, record: &ProbeTelemetryRecord<'_>) {
        if let Some(metrics) = &self.probe_metrics {
            metrics.record_probe_completion(record);
        }
    }

    pub fn record_probe_completion_at(
        &self,
        record: &ProbeTelemetryRecord<'_>,
        timestamp_unix_secs: u64,
    ) {
        if let Some(metrics) = &self.probe_metrics {
            metrics.record_probe_completion_at(record, timestamp_unix_secs);
        }
    }

    pub fn force_flush_metrics(&self) {
        if let Some(provider) = &self.meter_provider {
            let _ = provider.force_flush();
        }
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.meter_provider.take() {
            let _ = provider.shutdown_with_timeout(OTLP_SHUTDOWN_TIMEOUT);
        }
        if let Some(provider) = self.tracer_provider.take() {
            let _ = provider.shutdown_with_timeout(OTLP_SHUTDOWN_TIMEOUT);
        }
    }
}

/// Initialize offline-safe, fail-closed telemetry backed by Layer-0 [`ProjectingStderrLayer`].
#[must_use]
pub fn init(config: &TelemetryConfig) -> TelemetryGuard {
    let mut init_errors = Vec::new();
    let projection = Arc::new(AllowlistProjection::technical_default());
    let strict_projection = is_strict_profile(config.scrub_profile);

    let scrubber = match config.try_build_scrubber() {
        Ok(scrubber) => Arc::new(scrubber),
        Err(err) => {
            let safe_msg = format!(
                "invalid scrub configuration halted network telemetry initialization: {err}"
            );
            init_errors.push(safe_msg);
            let fallback_scrubber = Scrubber::new(config.scrub_profile);
            let subscriber_installed = match fallback_scrubber.inner().cloned() {
                Some(inner) => {
                    let fallback_layer0_projection = Arc::new(Layer0Projection::new(inner));
                    let stderr_layer = ProjectingStderrLayer::stderr(
                        fallback_layer0_projection,
                        strict_projection,
                    );
                    tracing_subscriber::registry()
                        .with(
                            EnvFilter::try_from_default_env()
                                .unwrap_or_else(|_| EnvFilter::new("warn")),
                        )
                        .with(stderr_layer)
                        .try_init()
                        .is_ok()
                }
                None => false,
            };
            return TelemetryGuard {
                _sentry: None,
                tracer_provider: None,
                meter_provider: None,
                probe_metrics: None,
                network_enabled: false,
                otlp_active: false,
                otlp_metrics_active: false,
                sentry_active: false,
                scrub_valid: false,
                subscriber_installed,
                init_errors,
                scrub_profile: config.scrub_profile,
            };
        }
    };

    if config.enable_network
        && let Err(err) = install_aws_lc_provider()
    {
        init_errors.push(scrubber.scrub_text(&format!("AWS-LC TLS provider error: {err}")));
    }

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));

    let sentry_guard = if config.enable_network && config.sentry_enabled {
        match parse_valid_dsn(config.sentry_dsn.as_deref()) {
            Some(dsn) => {
                let perimeter_check =
                    check_project_isolated_proxy_env_with(&config.perimeter, |var| {
                        std::env::var(var).ok()
                    })
                    .and_then(|()| {
                        config
                            .perimeter
                            .verify_destination_for_profile(dsn.host(), config.scrub_profile)
                    });
                match perimeter_check {
                    Ok(()) => match PrismSentryTransport::new() {
                        Ok(transport) => Some(::sentry::init((
                            dsn,
                            sentry::build_sentry_options(
                                transport,
                                Arc::clone(&scrubber),
                                Arc::clone(&projection),
                            ),
                        ))),
                        Err(err) => {
                            init_errors.push(
                                scrubber
                                    .scrub_text(&format!("sentry transport init failed: {err}")),
                            );
                            None
                        }
                    },
                    Err(err) => {
                        init_errors.push(scrubber.scrub_text(&format!(
                            "sentry exporter blocked by telemetry perimeter: {err}"
                        )));
                        None
                    }
                }
            }
            None => None,
        }
    } else {
        None
    };

    let stderr_layer = scrubber.inner().cloned().map(|inner| {
        let layer0_projection = Arc::new(Layer0Projection::new(inner));
        ProjectingStderrLayer::stderr(layer0_projection, strict_projection)
    });

    let mut provider_opt = None;
    let subscriber_installed = match build_otlp_tracer_provider(config, Arc::clone(&scrubber)) {
        Ok(Some(provider)) => {
            let tracer = provider.tracer("oxi-prism");
            let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
            let otel_filter = EnvFilter::new(
                "oxi_prism=info,oxi_prism_core=info,oxi_prism_adapters=info,oxi_telemetry=info,warn",
            );
            let installed = tracing_subscriber::registry()
                .with(stderr_layer.with_filter(filter))
                .with(otel_layer.with_filter(otel_filter))
                .try_init()
                .is_ok();
            provider_opt = Some(provider);
            installed
        }
        Ok(None) => tracing_subscriber::registry()
            .with(filter)
            .with(stderr_layer)
            .try_init()
            .is_ok(),
        Err(err) => {
            let safe = scrubber.scrub_text(&format!("OTLP trace exporter disabled: {err}"));
            eprintln!("oxi-prism-telemetry: {safe}");
            init_errors.push(safe);
            tracing_subscriber::registry()
                .with(filter)
                .with(stderr_layer)
                .try_init()
                .is_ok()
        }
    };

    let mut meter_provider_opt = None;
    let mut probe_metrics = None;
    match build_otlp_meter_provider(config, Arc::clone(&scrubber)) {
        Ok(Some(provider)) => {
            let recorder = ProbeMetricsRecorder::from_meter_provider_with_labels(
                &provider,
                Arc::clone(&scrubber),
                config.freshness_host_label.clone(),
                config.freshness_probe_label.clone(),
            );
            probe_metrics = Some(recorder);
            meter_provider_opt = Some(provider);
        }
        Ok(None) => {}
        Err(err) => {
            let safe = scrubber.scrub_text(&format!("OTLP metrics exporter disabled: {err}"));
            eprintln!("oxi-prism-telemetry: {safe}");
            init_errors.push(safe);
        }
    }

    let otlp_active = provider_opt.is_some();
    let otlp_metrics_active = meter_provider_opt.is_some();
    let sentry_active = sentry_guard.is_some();
    TelemetryGuard {
        _sentry: sentry_guard,
        tracer_provider: provider_opt,
        meter_provider: meter_provider_opt,
        probe_metrics,
        network_enabled: config.enable_network,
        otlp_active,
        otlp_metrics_active,
        sentry_active,
        scrub_valid: true,
        subscriber_installed,
        init_errors,
        scrub_profile: config.scrub_profile,
    }
}
