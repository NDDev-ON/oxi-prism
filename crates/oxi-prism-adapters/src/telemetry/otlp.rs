use std::borrow::Cow;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use opentelemetry::trace::Status;
use opentelemetry::{Array, Context as OtelContext, KeyValue, Value as OtelValue};
use opentelemetry_http::{HttpClient, HttpError};
use opentelemetry_otlp::{Protocol, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, SdkTracerProvider, Span, SpanData, SpanLinks,
    SpanProcessor,
};
use oxi_prism_core::ports::BoxFuture;
use oxi_prism_core::scrub::{
    AllowlistProjection, ScrubProfile, Scrubber, TelemetryPerimeter, is_strict_profile,
};
use url::{Host, Url};

use super::{
    TelemetryConfig, TelemetryInsecureScope, build_hardened_async_client,
    check_project_isolated_proxy_env_with, shared_telemetry_runtime,
};

pub const OTLP_CONNECT_TIMEOUT: Duration = Duration::from_millis(800);
pub const OTLP_REQUEST_TIMEOUT: Duration = Duration::from_millis(1200);
pub const OTLP_METRICS_EXPORT_INTERVAL: Duration = Duration::from_secs(30);
pub const OTLP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_OTLP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Async OTLP HTTP client adapter backed by `reqwest::Client` (rustls+AWS-LC, `.no_proxy()`,
/// zero blocking reqwest) sharing the single static telemetry runtime.
#[derive(Debug)]
struct TokioOtlpHttpClient {
    client: reqwest::Client,
    rt_handle: tokio::runtime::Handle,
}

impl TokioOtlpHttpClient {
    fn new(connect_timeout: Duration, request_timeout: Duration) -> Result<Self, String> {
        let client = build_hardened_async_client(connect_timeout, request_timeout)?;
        let rt_handle = shared_telemetry_runtime()?.handle().clone();
        Ok(Self { client, rt_handle })
    }

    async fn execute_request(
        client: reqwest::Client,
        request: Request<Bytes>,
    ) -> Result<Response<Bytes>, HttpError> {
        let (parts, body) = request.into_parts();
        let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
            .map_err(|err| Box::new(err) as HttpError)?;
        let url = parts.uri.to_string();
        let mut req_builder = client.request(method, url).body(body);
        for (name, val) in &parts.headers {
            req_builder = req_builder.header(name, val);
        }
        let mut resp = req_builder
            .send()
            .await
            .map_err(|err| Box::new(err) as HttpError)?;
        let status = resp.status();
        let headers = resp.headers().clone();
        if let Some(len) = resp.content_length()
            && len > MAX_OTLP_RESPONSE_BYTES as u64
        {
            return Err(Box::new(std::io::Error::other(
                "OTLP response exceeded 4 MiB cap",
            )));
        }
        let mut resp_body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| Box::new(err) as HttpError)?
        {
            if resp_body.len().saturating_add(chunk.len()) > MAX_OTLP_RESPONSE_BYTES {
                return Err(Box::new(std::io::Error::other(
                    "OTLP response exceeded 4 MiB cap",
                )));
            }
            resp_body.extend_from_slice(&chunk);
        }
        let mut builder = Response::builder().status(status);
        if let Some(hdrs) = builder.headers_mut() {
            *hdrs = headers;
        }
        builder
            .body(Bytes::from(resp_body))
            .map_err(|err| Box::new(err) as HttpError)
    }
}

impl HttpClient for TokioOtlpHttpClient {
    fn send_bytes<'a, 'b>(
        &'a self,
        request: Request<Bytes>,
    ) -> BoxFuture<'b, Result<Response<Bytes>, HttpError>>
    where
        'a: 'b,
        Self: 'b,
    {
        let client = self.client.clone();
        let rt_handle = self.rt_handle.clone();
        Box::pin(async move {
            if tokio::runtime::Handle::try_current().is_ok() {
                Self::execute_request(client, request).await
            } else {
                rt_handle
                    .spawn(Self::execute_request(client, request))
                    .await
                    .map_err(|err| Box::new(err) as HttpError)?
            }
        })
    }
}

/// Scrub a single OpenTelemetry `KeyValue` attribute before export.
#[must_use]
pub fn scrub_otel_key_value(kv: KeyValue, scrubber: &Scrubber) -> KeyValue {
    let key = kv.key.as_str();
    if scrubber.is_sensitive_key(key) {
        return KeyValue::new(kv.key, "[REDACTED]");
    }
    let cleaned_val = match kv.value {
        OtelValue::String(s) => OtelValue::String(scrubber.scrub_text(s.as_str()).into()),
        OtelValue::Array(Array::String(items)) => OtelValue::Array(Array::String(
            items
                .into_iter()
                .map(|s| scrubber.scrub_text(s.as_str()).into())
                .collect(),
        )),
        other => other,
    };
    let scrubbed_kv = KeyValue::new(kv.key, cleaned_val);
    if scrubber.inner().is_some() {
        scrubbed_kv
    } else {
        KeyValue::new(scrubbed_kv.key, "[REDACTED]")
    }
}

/// Scrub an OpenTelemetry `Resource` using [`Resource::builder_empty()`] (zero ambient env attrs).
#[must_use]
pub fn scrub_otel_resource(resource: &Resource, scrubber: &Scrubber) -> Resource {
    let mut builder = Resource::builder_empty();
    for (k, v) in resource.iter() {
        let cleaned = scrub_otel_key_value(KeyValue::new(k.clone(), v.clone()), scrubber);
        builder = builder.with_attribute(cleaned);
    }
    builder.build()
}

fn project_otel_attribute(
    kv: KeyValue,
    scrubber: &Scrubber,
    projection: &AllowlistProjection,
) -> Option<KeyValue> {
    if !is_strict_profile(scrubber.profile()) {
        return Some(scrub_otel_key_value(kv, scrubber));
    }
    let key = kv.key.as_str();
    if !projection.is_allowed_field(key) || scrubber.is_sensitive_key(key) {
        return None;
    }
    match kv.value {
        OtelValue::String(raw) => projection
            .validate_field(key, raw.as_str(), scrubber)
            .map(|clean| KeyValue::new(kv.key, clean)),
        OtelValue::Bool(b) => Some(KeyValue::new(kv.key, b)),
        OtelValue::I64(n) => Some(KeyValue::new(kv.key, n)),
        OtelValue::F64(f) => Some(KeyValue::new(kv.key, f)),
        OtelValue::Array(_) => None,
        _ => None,
    }
}

/// Scrub all attributes, events, error status, and strip span links on a [`SpanData`].
#[must_use]
pub fn scrub_span_data(mut span: SpanData, scrubber: &Scrubber) -> SpanData {
    let projection = AllowlistProjection::technical_default();
    span.name = Cow::Owned(scrubber.scrub_text(&span.name));
    span.attributes = span
        .attributes
        .into_iter()
        .filter_map(|kv| project_otel_attribute(kv, scrubber, &projection))
        .collect();
    for event in &mut span.events.events {
        event.name = Cow::Owned(scrubber.scrub_text(&event.name));
        event.attributes = std::mem::take(&mut event.attributes)
            .into_iter()
            .filter_map(|kv| project_otel_attribute(kv, scrubber, &projection))
            .collect();
    }
    span.links = SpanLinks::default();
    if let Status::Error { description } = &span.status {
        span.status = Status::Error {
            description: Cow::Owned(scrubber.scrub_text(description)),
        };
    }
    span
}

#[derive(Debug)]
pub struct ScrubbingSpanProcessor<P> {
    scrubber: Arc<Scrubber>,
    next: P,
}

impl<P> ScrubbingSpanProcessor<P> {
    #[must_use]
    pub fn new(scrubber: Arc<Scrubber>, next: P) -> Self {
        Self { scrubber, next }
    }
}

impl<P: SpanProcessor> SpanProcessor for ScrubbingSpanProcessor<P> {
    fn on_start(&self, span: &mut Span, cx: &OtelContext) {
        self.next.on_start(span, cx);
    }

    fn on_end(&self, span: SpanData) {
        let cleaned = scrub_span_data(span, &self.scrubber);
        self.next.on_end(cleaned);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.next.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.next.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        let cleaned = scrub_otel_resource(resource, &self.scrubber);
        self.next.set_resource(&cleaned);
    }
}

pub(crate) fn build_otel_resource(config: &TelemetryConfig, scrubber: &Scrubber) -> Resource {
    Resource::builder_empty()
        .with_attribute(KeyValue::new(
            "service.name",
            scrubber.scrub_text(&config.service_name),
        ))
        .with_attribute(KeyValue::new(
            "service.version",
            scrubber.scrub_text(&config.service_version),
        ))
        .with_attribute(KeyValue::new(
            "telemetry.perimeter",
            config.perimeter.label(),
        ))
        .build()
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn validate_otlp_endpoint_url(
    raw_url: &str,
    insecure_scope: Option<&TelemetryInsecureScope>,
    perimeter: &TelemetryPerimeter,
    profile: ScrubProfile,
) -> Result<Url, String> {
    check_project_isolated_proxy_env_with(perimeter, |var| std::env::var(var).ok())?;
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("otlp_endpoint must not be empty".to_string());
    }
    let url = Url::parse(trimmed).map_err(|err| format!("invalid otlp_endpoint URL: {err}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("otlp_endpoint must not embed URL credentials".to_string());
    }
    let host = url
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "otlp_endpoint is missing host".to_string())?;
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    let _ = IpAddr::from_str(host_unbracketed);

    perimeter.verify_destination_for_profile(host_unbracketed, profile)?;

    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            if is_loopback_host(&url) {
                Ok(url)
            } else {
                let Some(scope) = insecure_scope else {
                    return Err(format!(
                        "insecure non-loopback OTLP endpoint host '{host_unbracketed}' rejected without explicit insecure_scope"
                    ));
                };
                if scope.justification.trim().len() < 8 {
                    return Err("insecure_scope.justification must be at least 8 chars".to_string());
                }
                if !scope
                    .allowed_host
                    .trim()
                    .eq_ignore_ascii_case(host_unbracketed)
                {
                    return Err(format!(
                        "insecure_scope.allowed_host '{}' does not match OTLP host '{host_unbracketed}'",
                        scope.allowed_host
                    ));
                }
                Ok(url)
            }
        }
        other => Err(format!("unsupported OTLP endpoint scheme '{other}'")),
    }
}

fn resolve_validated_otlp_signal_url(
    config: &TelemetryConfig,
    signal_suffix: &str,
) -> Result<String, String> {
    let Some(raw_endpoint) = config.otlp_endpoint.as_deref() else {
        return Err(
            "otlp_endpoint is required when otlp_enabled = true (no implicit loopback fallback)"
                .to_string(),
        );
    };
    let _ = validate_otlp_endpoint_url(
        raw_endpoint,
        config.otlp_insecure_scope.as_ref(),
        &config.perimeter,
        config.scrub_profile,
    )?;

    let trimmed = raw_endpoint.trim().trim_end_matches('/');
    let base = trimmed
        .strip_suffix("/v1/traces")
        .or_else(|| trimmed.strip_suffix("/v1/metrics"))
        .or_else(|| trimmed.strip_suffix("/v1/logs"))
        .unwrap_or(trimmed);
    Ok(format!("{base}{signal_suffix}"))
}

/// Build an OTLP HTTP/protobuf tracer provider wrapped in [`ScrubbingSpanProcessor`]
/// and async [`BatchSpanProcessor`] sharing the single telemetry Tokio runtime.
pub fn build_otlp_tracer_provider(
    config: &TelemetryConfig,
    scrubber: Arc<Scrubber>,
) -> Result<Option<SdkTracerProvider>, String> {
    if !config.enable_network || !config.otlp_enabled {
        return Ok(None);
    }
    let traces_url = resolve_validated_otlp_signal_url(config, "/v1/traces")?;
    let http_client = TokioOtlpHttpClient::new(OTLP_CONNECT_TIMEOUT, OTLP_REQUEST_TIMEOUT)?;
    let rt = shared_telemetry_runtime()?;

    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(traces_url)
        .with_timeout(OTLP_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| err.to_string())?;

    let resource = build_otel_resource(config, &scrubber);
    let batch_cfg = BatchConfigBuilder::default()
        .with_max_queue_size(2048)
        .with_max_export_batch_size(512)
        .with_scheduled_delay(Duration::from_millis(250))
        .build();
    let _entered = rt.enter();
    let batch = BatchSpanProcessor::builder(exporter)
        .with_batch_config(batch_cfg)
        .build();
    let processor = ScrubbingSpanProcessor::new(scrubber, batch);
    let provider = SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_resource(resource)
        .build();
    Ok(Some(provider))
}

/// Build an offline-safe OTLP HTTP/protobuf meter provider using a hardened async
/// rustls/AWS-LC client with explicit timeouts, `.no_proxy()`, and perimeter validation.
pub fn build_otlp_meter_provider(
    config: &TelemetryConfig,
    scrubber: Arc<Scrubber>,
) -> Result<Option<SdkMeterProvider>, String> {
    if !config.enable_network || !config.otlp_enabled {
        return Ok(None);
    }
    let metrics_url = resolve_validated_otlp_signal_url(config, "/v1/metrics")?;
    let http_client = TokioOtlpHttpClient::new(OTLP_CONNECT_TIMEOUT, OTLP_REQUEST_TIMEOUT)?;
    let rt = shared_telemetry_runtime()?;

    let exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_http()
        .with_http_client(http_client)
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(metrics_url)
        .with_timeout(OTLP_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| err.to_string())?;

    let interval = if config.otlp_metrics_export_interval.is_zero() {
        OTLP_METRICS_EXPORT_INTERVAL
    } else {
        config.otlp_metrics_export_interval
    };
    let _entered = rt.enter();
    let reader = PeriodicReader::builder(exporter)
        .with_interval(interval)
        .build();
    let resource = build_otel_resource(config, &scrubber);
    let provider = SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(resource)
        .build();
    Ok(Some(provider))
}
