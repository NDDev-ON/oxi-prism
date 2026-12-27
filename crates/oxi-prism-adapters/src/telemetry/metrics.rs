use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter, MeterProvider as _};
use opentelemetry_sdk::metrics::SdkMeterProvider;
use oxi_prism_core::scrub::Scrubber;

use super::otlp::scrub_otel_key_value;

pub const METRIC_PROBE_LAST_SUCCESS_TIMESTAMP_SECONDS: &str =
    "prism_probe_last_success_timestamp_seconds";
pub const METRIC_PROBE_LAST_FAILURE_TIMESTAMP_SECONDS: &str =
    "prism_probe_last_failure_timestamp_seconds";
pub const METRIC_PROBE_CONSECUTIVE_FAILURES: &str = "prism_probe_consecutive_failures";
pub const METRIC_PROBE_EXECUTIONS_TOTAL: &str = "prism_probe_executions_total";
pub const DEFAULT_FRESHNESS_HOST_LABEL: &str = "host_id";
pub const DEFAULT_FRESHNESS_PROBE_LABEL: &str = "probe_id";

fn is_valid_promql_label_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn sanitize_metric_label(raw: String, fallback: &'static str) -> String {
    if is_valid_promql_label_name(&raw) {
        raw
    } else {
        fallback.to_string()
    }
}

/// Structured probe execution payload passed to the self-telemetry hook.
#[derive(Debug, Clone, Copy)]
pub struct ProbeTelemetryRecord<'a> {
    pub project_id: &'a str,
    pub host_id: &'a str,
    pub probe_id: &'a str,
    pub probe_kind: &'a str,
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: &'a str,
}

/// Emit a scrubbed self-telemetry tracing span for a completed probe execution.
pub fn emit_scrubbed_probe_telemetry(scrubber: &Scrubber, record: &ProbeTelemetryRecord<'_>) {
    let scrubbed_detail = scrubber.scrub_text(record.detail);
    let span = tracing::info_span!(
        "prism.probe.execute",
        project_id = record.project_id,
        host_id = record.host_id,
        probe_id = record.probe_id,
        probe_kind = record.probe_kind,
        ok = record.ok,
        latency_ms = record.latency_ms,
        detail = scrubbed_detail.as_str(),
    );
    let _entered = span.enter();
    if record.ok {
        tracing::info!(
            project_id = record.project_id,
            host_id = record.host_id,
            probe_id = record.probe_id,
            probe_kind = record.probe_kind,
            ok = true,
            latency_ms = record.latency_ms,
            detail = scrubbed_detail.as_str(),
            "probe execution completed"
        );
    } else {
        tracing::error!(
            project_id = record.project_id,
            host_id = record.host_id,
            probe_id = record.probe_id,
            probe_kind = record.probe_kind,
            ok = false,
            latency_ms = record.latency_ms,
            detail = scrubbed_detail.as_str(),
            "probe execution failed"
        );
    }
}

/// Records scrubbed probe completion metrics onto an OpenTelemetry `Meter`.
#[derive(Clone)]
pub struct ProbeMetricsRecorder {
    scrubber: Arc<Scrubber>,
    host_label: String,
    probe_label: String,
    last_success_timestamp_seconds: Gauge<u64>,
    last_failure_timestamp_seconds: Gauge<u64>,
    consecutive_failures: Gauge<u64>,
    executions_total: Counter<u64>,
    failure_streaks: Arc<Mutex<BTreeMap<(String, String), u64>>>,
}

impl ProbeMetricsRecorder {
    #[must_use]
    pub fn new(meter: &Meter, scrubber: Arc<Scrubber>) -> Self {
        Self::with_labels(
            meter,
            scrubber,
            DEFAULT_FRESHNESS_HOST_LABEL.to_string(),
            DEFAULT_FRESHNESS_PROBE_LABEL.to_string(),
        )
    }

    #[must_use]
    pub fn with_labels(
        meter: &Meter,
        scrubber: Arc<Scrubber>,
        host_label: String,
        probe_label: String,
    ) -> Self {
        let host_label = sanitize_metric_label(host_label, DEFAULT_FRESHNESS_HOST_LABEL);
        let probe_label = sanitize_metric_label(probe_label, DEFAULT_FRESHNESS_PROBE_LABEL);
        let last_success_timestamp_seconds = meter
            .u64_gauge(METRIC_PROBE_LAST_SUCCESS_TIMESTAMP_SECONDS)
            .with_description("Unix timestamp in seconds of the last successful probe execution")
            .with_unit("s")
            .build();
        let last_failure_timestamp_seconds = meter
            .u64_gauge(METRIC_PROBE_LAST_FAILURE_TIMESTAMP_SECONDS)
            .with_description("Unix timestamp in seconds of the last failed probe execution")
            .with_unit("s")
            .build();
        let consecutive_failures = meter
            .u64_gauge(METRIC_PROBE_CONSECUTIVE_FAILURES)
            .with_description("Current consecutive failure count for a probe (0 when healthy)")
            .build();
        let executions_total = meter
            .u64_counter(METRIC_PROBE_EXECUTIONS_TOTAL)
            .with_description("Total number of completed probe executions")
            .build();
        Self {
            scrubber,
            host_label,
            probe_label,
            last_success_timestamp_seconds,
            last_failure_timestamp_seconds,
            consecutive_failures,
            executions_total,
            failure_streaks: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    #[must_use]
    pub fn from_meter_provider(provider: &SdkMeterProvider, scrubber: Arc<Scrubber>) -> Self {
        let meter = provider.meter("oxi-prism");
        Self::new(&meter, scrubber)
    }

    #[must_use]
    pub fn from_meter_provider_with_labels(
        provider: &SdkMeterProvider,
        scrubber: Arc<Scrubber>,
        host_label: String,
        probe_label: String,
    ) -> Self {
        let meter = provider.meter("oxi-prism");
        Self::with_labels(&meter, scrubber, host_label, probe_label)
    }

    #[must_use]
    pub fn host_label(&self) -> &str {
        &self.host_label
    }

    #[must_use]
    pub fn probe_label(&self) -> &str {
        &self.probe_label
    }

    pub fn record_probe_completion(&self, record: &ProbeTelemetryRecord<'_>) {
        let now_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.record_probe_completion_at(record, now_unix_secs);
    }

    pub fn record_probe_completion_at(
        &self,
        record: &ProbeTelemetryRecord<'_>,
        timestamp_unix_secs: u64,
    ) {
        let status = if record.ok { "ok" } else { "failed" };
        let base_attrs = [
            scrub_otel_key_value(
                KeyValue::new(self.host_label.clone(), record.host_id.to_string()),
                &self.scrubber,
            ),
            scrub_otel_key_value(
                KeyValue::new(self.probe_label.clone(), record.probe_id.to_string()),
                &self.scrubber,
            ),
            scrub_otel_key_value(
                KeyValue::new("project_id", record.project_id.to_string()),
                &self.scrubber,
            ),
        ];
        let attrs = [
            base_attrs[0].clone(),
            base_attrs[1].clone(),
            base_attrs[2].clone(),
            scrub_otel_key_value(KeyValue::new("status", status), &self.scrubber),
        ];
        self.executions_total.add(1, &attrs);
        let key = (record.host_id.to_string(), record.probe_id.to_string());
        if record.ok {
            if let Ok(mut streaks) = self.failure_streaks.lock() {
                streaks.insert(key, 0);
            }
            self.last_success_timestamp_seconds
                .record(timestamp_unix_secs, &attrs);
            self.consecutive_failures.record(0, &base_attrs);
        } else {
            let streak = if let Ok(mut streaks) = self.failure_streaks.lock() {
                let entry = streaks.entry(key).or_insert(0);
                *entry = entry.saturating_add(1);
                *entry
            } else {
                1
            };
            self.last_failure_timestamp_seconds
                .record(timestamp_unix_secs, &attrs);
            self.consecutive_failures.record(streak, &base_attrs);
        }
    }
}
