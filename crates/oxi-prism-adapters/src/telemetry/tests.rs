use std::borrow::Cow;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use opentelemetry::trace::{
    Link, SpanContext, SpanId, SpanKind, Status, TraceFlags, TraceId, TraceState,
};
use opentelemetry::{Context as OtelContext, InstrumentationScope, KeyValue};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{Span, SpanData, SpanEvents, SpanLinks, SpanProcessor};
use oxi_prism_core::scrub::{AllowlistProjection, ScrubProfile, Scrubber, TelemetryPerimeter};
use oxi_telemetry::{AllowlistProjection as Layer0Projection, ProjectingStderrLayer};
use sentry::protocol::{Breadcrumb, Exception, Frame, Request, Stacktrace, Thread, User};
use tracing_subscriber::layer::SubscriberExt;
use url::Url;

use super::otlp::build_otel_resource;
use super::{
    ScrubbingSpanProcessor, TelemetryConfig, build_otlp_tracer_provider,
    check_project_isolated_proxy_env_with, init, scrub_sentry_breadcrumb, scrub_sentry_event,
};

#[derive(Debug, Default)]
struct CapturingProcessor {
    captured: Arc<Mutex<Vec<SpanData>>>,
    captured_resource: Arc<Mutex<Option<Resource>>>,
}

impl SpanProcessor for CapturingProcessor {
    fn on_start(&self, _span: &mut Span, _cx: &OtelContext) {}

    fn on_end(&self, span: SpanData) {
        self.captured.lock().expect("lock").push(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }

    fn set_resource(&mut self, resource: &Resource) {
        *self.captured_resource.lock().expect("lock") = Some(resource.clone());
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);
struct BufWriter(Arc<Mutex<Vec<u8>>>);

impl Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
    type Writer = BufWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BufWriter(Arc::clone(&self.0))
    }
}

#[test]
fn offline_init_produces_zero_network_activity_and_drops_cleanly() {
    let mut cfg = TelemetryConfig::offline("oxi-prism-test", ScrubProfile::Strict);
    cfg.otlp_enabled = true;
    cfg.sentry_enabled = true;
    cfg.sentry_dsn = Some("not-a-dsn".to_string());
    let guard = init(&cfg);
    assert!(!guard.network_enabled());
    assert!(!guard.otlp_active());
    assert!(!guard.otlp_metrics_active());
    assert!(!guard.sentry_active());
    assert!(guard.scrub_valid());
    assert_eq!(guard.scrub_profile(), ScrubProfile::Strict);
}

#[test]
fn invalid_scrub_pattern_fails_closed_and_halts_exporters() {
    let mut cfg = TelemetryConfig::offline_with_extensions(
        "oxi-prism-test",
        ScrubProfile::Strict,
        vec![],
        vec!["[unclosed-regex".to_string()],
    );
    cfg.enable_network = true;
    cfg.otlp_enabled = true;
    cfg.otlp_endpoint = Some("http://127.0.0.1:4318".to_string());
    let guard = init(&cfg);
    assert!(!guard.scrub_valid());
    assert!(!guard.otlp_active());
    assert!(!guard.otlp_metrics_active());
    assert!(!guard.sentry_active());
    assert!(!guard.init_errors().is_empty());
}

#[test]
fn missing_otlp_endpoint_fails_closed_without_loopback_fallback() {
    let mut cfg = TelemetryConfig::offline("oxi-prism-test", ScrubProfile::SecretsDefault);
    cfg.enable_network = true;
    cfg.otlp_enabled = true;
    cfg.otlp_endpoint = None;
    let scrubber = Arc::new(Scrubber::new(ScrubProfile::SecretsDefault));
    let err = build_otlp_tracer_provider(&cfg, scrubber)
        .expect_err("missing otlp_endpoint must fail closed");
    assert!(err.contains("no implicit loopback fallback"), "err={err}");
}

#[test]
fn perimeter_enforces_isolation_denied_hosts_and_proxy_guards_under_strict_profile() {
    let err = TelemetryPerimeter::SharedInfra
        .verify_destination_for_profile("o123.ingest.us.sentry.io", ScrubProfile::Strict)
        .expect_err("foreign host on SharedInfra under Strict must fail");
    assert!(err.contains("shared_infra"), "err={err}");

    let isolated = TelemetryPerimeter::ProjectIsolated {
        project_id: "demo-app".to_string(),
        region: "eu-central".to_string(),
        allowed_hosts: vec!["otel.eu.example.invalid".to_string()],
        denied_hosts: vec!["shared.example.invalid".to_string()],
    };
    assert!(
        isolated
            .verify_destination_for_profile("otel.eu.example.invalid", ScrubProfile::Strict)
            .is_ok()
    );
    assert!(
        isolated
            .verify_destination_for_profile("hub.shared.example.invalid", ScrubProfile::Strict)
            .is_err()
    );
    assert!(
        isolated
            .verify_destination_for_profile("unlisted.example.invalid", ScrubProfile::Strict)
            .is_err()
    );

    let proxy_err = check_project_isolated_proxy_env_with(&isolated, |var| {
        (var == "HTTPS_PROXY").then(|| "http://proxy.example.invalid:8080".to_string())
    })
    .expect_err("ambient HTTPS_PROXY must fail on ProjectIsolated");
    assert!(proxy_err.contains("HTTPS_PROXY"), "err={proxy_err}");
}

#[test]
fn sentry_before_send_scrubs_all_exception_thread_frame_and_context_fields() {
    let scrubber = Scrubber::new(ScrubProfile::Strict);
    let projection = AllowlistProjection::technical_default();
    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");

    let mut ev = sentry::protocol::Event::new();
    ev.user = Some(User {
        email: Some("user@example.invalid".to_string()),
        ..Default::default()
    });
    ev.server_name = Some("srv-192.0.2.5".to_string().into());
    ev.transaction = Some(format!("/users/card/4000-0000-0000-0002/{raw_tok}"));
    ev.fingerprint = vec![Cow::Owned(format!("fp-4000-0000-0000-0002-{raw_tok}"))].into();
    ev.message = Some(format!("failure card=4000-0000-0000-0002 {raw_tok}"));
    ev.request = Some(Request {
        url: Url::parse("https://user:pass@192.0.2.1/api?token=abc").ok(),
        cookies: Some("session=secret".to_string()),
        ..Default::default()
    });

    let dirty_frame = Frame {
        filename: Some(format!("/var/app/{raw_tok}/app.rs")),
        abs_path: Some(format!("/var/app/{raw_tok}/app.rs")),
        function: Some(format!("crate::handle::{raw_tok}")),
        module: Some(format!("crate::mod::{raw_tok}")),
        context_line: Some(format!("let secret = \"{raw_tok}\";")),
        pre_context: vec!["// card 4000-0000-0000-0002".to_string()],
        post_context: vec!["// phone +1-555-010-9988".to_string()],
        ..Default::default()
    };
    ev.exception.values.push(Exception {
        ty: format!("Panic::{raw_tok}"),
        value: Some("panic for card=4000-0000-0000-0002".to_string()),
        stacktrace: Some(Stacktrace {
            frames: vec![dirty_frame.clone()],
            ..Default::default()
        }),
        raw_stacktrace: Some(Stacktrace {
            frames: vec![dirty_frame.clone()],
            ..Default::default()
        }),
        ..Default::default()
    });
    ev.threads.values.push(Thread {
        name: Some(format!("worker-{raw_tok}")),
        stacktrace: Some(Stacktrace {
            frames: vec![dirty_frame.clone()],
            ..Default::default()
        }),
        raw_stacktrace: Some(Stacktrace {
            frames: vec![dirty_frame],
            ..Default::default()
        }),
        ..Default::default()
    });
    ev.breadcrumbs.values.push(Breadcrumb {
        message: Some(format!("crumb {raw_tok}")),
        ..Default::default()
    });

    let cleaned = scrub_sentry_event(ev, &scrubber).expect("event preserved");
    assert!(cleaned.user.is_none());
    assert!(cleaned.breadcrumbs.values.is_empty());
    let json = serde_json::to_string(&cleaned).expect("serialize cleaned event");
    for leaked in [
        raw_tok,
        "4000-0000-0000-0002",
        "010-9988",
        "user@example.invalid",
        "192.0.2.5",
        "192.0.2.1",
        "session=secret",
    ] {
        assert!(!json.contains(leaked), "leaked '{leaked}' in {json}");
    }

    let cleaned_crumb = scrub_sentry_breadcrumb(
        Breadcrumb {
            message: Some(format!("crumb {raw_tok}")),
            ..Default::default()
        },
        &scrubber,
        &projection,
    )
    .expect("crumb");
    assert!(!cleaned_crumb.message.unwrap().contains(raw_tok));
}

#[test]
fn projecting_stderr_layer_scrubs_and_drops_unapproved_fields_under_strict_profile() {
    let buf = SharedBuf::default();
    let prism_scrubber = Scrubber::new(ScrubProfile::Strict);
    let layer0_scrubber = prism_scrubber.inner().cloned().expect("layer0 scrubber");
    let projection = Arc::new(Layer0Projection::new(layer0_scrubber));
    let layer = ProjectingStderrLayer::with_writer(projection, true, buf.clone());
    let subscriber = tracing_subscriber::registry().with(layer);
    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");

    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            service_alias = "catalog-api",
            raw_customer_name = "Jane Doe",
            "request failed for card=4000-0000-0000-0002 {raw_tok}"
        );
    });

    let output = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
    assert!(
        output.contains("\"service_alias\":\"catalog-api\""),
        "out={output}"
    );
    assert!(
        !output.contains("raw_customer_name"),
        "unapproved field must be dropped: {output}"
    );
    assert!(!output.contains("Jane Doe"), "PII leaked: {output}");
    assert!(
        !output.contains("4000-0000-0000-0002"),
        "card leaked: {output}"
    );
    assert!(!output.contains(raw_tok), "token leaked: {output}");
}

#[test]
fn projecting_stderr_layer_redacts_telegram_bot_url_under_secrets_default() {
    let buf = SharedBuf::default();
    let prism_scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
    let layer0_scrubber = prism_scrubber.inner().cloned().expect("layer0 scrubber");
    let projection = Arc::new(Layer0Projection::new(layer0_scrubber));
    let layer = ProjectingStderrLayer::with_writer(projection, false, buf.clone());
    let subscriber = tracing_subscriber::registry().with(layer);
    let bot_secret = concat!("123456789:", "AAFakeTelegramBotTokenValue0123456789");
    let url = format!("https://api.telegram.org/bot{bot_secret}/sendMessage");

    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(
            endpoint = url.as_str(),
            "telegram webhook delivery failed for {url}"
        );
    });

    let output = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
    assert!(
        !output.contains(bot_secret),
        "telegram bot token leaked through ProjectingStderrLayer: {output}"
    );
    assert!(
        !output.contains("AAFakeTelegramBotTokenValue"),
        "telegram bot token suffix leaked through ProjectingStderrLayer: {output}"
    );
    assert!(
        output.contains("api.telegram.org"),
        "non-secret host context should remain visible: {output}"
    );
}

#[test]
fn scrubbing_span_processor_strips_links_and_scrubs_attributes_and_resources() {
    let scrubber = Arc::new(Scrubber::new(ScrubProfile::Strict));
    let inner = CapturingProcessor::default();
    let captured = Arc::clone(&inner.captured);
    let captured_res = Arc::clone(&inner.captured_resource);
    let mut proc = ScrubbingSpanProcessor::new(Arc::clone(&scrubber), inner);

    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let dirty_res = Resource::builder_empty()
        .with_attribute(KeyValue::new("service.name", format!("svc-{raw_tok}")))
        .with_attribute(KeyValue::new("api_key", "super-secret-val"))
        .build();
    proc.set_resource(&dirty_res);

    let link_ctx = SpanContext::new(
        TraceId::from_bytes([1; 16]),
        SpanId::from_bytes([2; 8]),
        TraceFlags::SAMPLED,
        false,
        TraceState::default(),
    );
    let mut links = SpanLinks::default();
    links.links.push(Link::new(
        link_ctx,
        vec![KeyValue::new(
            "note",
            format!("card=4000-0000-0000-0002 {raw_tok}"),
        )],
        0,
    ));

    let mut events = SpanEvents::default();
    events.events.push(opentelemetry::trace::Event::new(
        format!("evt-{raw_tok}"),
        SystemTime::UNIX_EPOCH,
        vec![
            KeyValue::new("host_id", format!("node-1-{raw_tok}")),
            KeyValue::new("user_email", "user@example.invalid"),
            KeyValue::new("detail", "card=4000-0000-0000-0002"),
        ],
        0,
    ));

    let span = SpanData {
        span_context: SpanContext::empty_context(),
        parent_span_id: SpanId::INVALID,
        parent_span_is_remote: false,
        span_kind: SpanKind::Internal,
        name: Cow::Owned(format!("op-{raw_tok}")),
        start_time: SystemTime::UNIX_EPOCH,
        end_time: SystemTime::UNIX_EPOCH,
        attributes: vec![
            KeyValue::new("host_id", format!("node-1-{raw_tok}")),
            KeyValue::new("detail", "card=4000-0000-0000-0002".to_string()),
            KeyValue::new("raw_payload", "phone +1-555-010-9988"),
        ],
        dropped_attributes_count: 0,
        events,
        links,
        status: Status::error(format!("err {raw_tok}")),
        instrumentation_scope: InstrumentationScope::builder("test").build(),
    };
    proc.on_end(span);

    let spans = captured.lock().expect("lock");
    assert_eq!(spans.len(), 1);
    assert!(
        spans[0].links.links.is_empty(),
        "span links must be stripped"
    );
    assert!(!spans[0].name.contains(raw_tok));

    assert_eq!(spans[0].attributes.len(), 1);
    assert_eq!(spans[0].attributes[0].key.as_str(), "host_id");
    assert!(
        !spans[0].attributes[0].value.as_str().contains(raw_tok),
        "allowlisted span attribute must still be scrubbed"
    );
    assert_eq!(spans[0].events.events.len(), 1);
    assert_eq!(spans[0].events.events[0].attributes.len(), 1);
    assert_eq!(
        spans[0].events.events[0].attributes[0].key.as_str(),
        "host_id"
    );

    let res = captured_res.lock().expect("lock");
    let res_str = format!("{:?}", res.as_ref().expect("resource"));
    assert!(!res_str.contains(raw_tok));
    assert!(!res_str.contains("super-secret-val"));

    let mut version_cfg = TelemetryConfig::offline("svc-demo", ScrubProfile::Strict);
    version_cfg.service_version = format!("1.2.3+{raw_tok}");
    let built_res = build_otel_resource(&version_cfg, &scrubber);
    let built_res_str = format!("{built_res:?}");
    assert!(
        !built_res_str.contains(raw_tok),
        "service.version in OTel resource must be scrubbed: {built_res_str}"
    );
    assert!(built_res_str.contains("[REDACTED_TOKEN]"));
}
