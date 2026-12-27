use std::borrow::Cow;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use oxi_prism_core::scrub::{AllowlistProjection, Scrubber, is_strict_profile};
use reqwest::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use sentry::protocol::{
    Breadcrumb, Context as SentryContext, Event, Map as SentryMap, Stacktrace, Value as SentryValue,
};
use tokio::sync::{mpsc, oneshot};
use url::{Host, Url};

use super::{USER_AGENT, build_hardened_async_client, shared_telemetry_runtime};

pub const SENTRY_TRANSPORT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const SENTRY_TRANSPORT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

const SENTRY_QUEUE_CAPACITY: usize = 64;

/// Safely parse a Sentry DSN without panicking. Returns `None` on empty or malformed input.
#[must_use]
pub fn parse_valid_dsn(raw: Option<&str>) -> Option<sentry::types::Dsn> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    match sentry::types::Dsn::from_str(trimmed) {
        Ok(dsn) => Some(dsn),
        Err(err) => {
            eprintln!("oxi-prism-telemetry: ignoring malformed Sentry DSN ({err})");
            None
        }
    }
}

enum SentryTransportCmd {
    Envelope(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

/// Custom pure-async Sentry [`sentry::Transport`] backed directly by `reqwest::Client`
/// (`rustls` + AWS-LC from Layer-0 `oxi-telemetry`, `.no_proxy()`, zero redirects,
/// ZERO `sentry/reqwest` / `reqwest::blocking`).
struct AsyncReqwestSentryTransport {
    tx: mpsc::Sender<SentryTransportCmd>,
}

impl AsyncReqwestSentryTransport {
    fn spawn(
        dsn: &sentry::types::Dsn,
        client: reqwest::Client,
        rt_handle: tokio::runtime::Handle,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel::<SentryTransportCmd>(SENTRY_QUEUE_CAPACITY);
        let url = dsn.envelope_api_url().to_string();
        let auth_header = dsn.to_auth(Some(USER_AGENT)).to_string();

        rt_handle.spawn(async move {
            let auth_name = HeaderName::from_static("x-sentry-auth");
            let auth_val = HeaderValue::from_str(&auth_header).ok();
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    SentryTransportCmd::Envelope(body) => {
                        let mut req = client
                            .post(&url)
                            .header(CONTENT_TYPE, "application/x-sentry-envelope")
                            .body(body);
                        if let Some(ref hdr) = auth_val {
                            req = req.header(auth_name.clone(), hdr.clone());
                        }
                        let _ = req.send().await;
                    }
                    SentryTransportCmd::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });

        Self { tx }
    }
}

impl sentry::Transport for AsyncReqwestSentryTransport {
    fn send_envelope(&self, envelope: sentry::Envelope) {
        let mut buf = Vec::new();
        if envelope.to_writer(&mut buf).is_ok() {
            let _ = self.tx.try_send(SentryTransportCmd::Envelope(buf));
        }
    }

    fn flush(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.try_send(SentryTransportCmd::Flush(ack_tx)).is_err() {
            return false;
        }
        if tokio::runtime::Handle::try_current().is_ok() {
            return true;
        }
        if let Ok(rt) = shared_telemetry_runtime() {
            rt.block_on(async { tokio::time::timeout(timeout, ack_rx).await.is_ok() })
        } else {
            false
        }
    }
}

/// Hardened Sentry transport factory backed by pre-built async `reqwest::Client` (zero blocking).
#[derive(Clone)]
pub struct PrismSentryTransport {
    client: reqwest::Client,
    rt_handle: tokio::runtime::Handle,
}

impl PrismSentryTransport {
    pub fn new() -> Result<Self, String> {
        let client = build_hardened_async_client(
            SENTRY_TRANSPORT_CONNECT_TIMEOUT,
            SENTRY_TRANSPORT_REQUEST_TIMEOUT,
        )?;
        let rt_handle = shared_telemetry_runtime()?.handle().clone();
        Ok(Self { client, rt_handle })
    }
}

impl sentry::TransportFactory for PrismSentryTransport {
    fn create_transport_with_options(
        &self,
        options: sentry::TransportOptions,
    ) -> Arc<dyn sentry::Transport> {
        Arc::new(AsyncReqwestSentryTransport::spawn(
            &options.dsn,
            self.client.clone(),
            self.rt_handle.clone(),
        ))
    }
}

fn scrub_sentry_value(val: SentryValue, scrubber: &Scrubber) -> SentryValue {
    match val {
        SentryValue::String(s) => SentryValue::String(scrubber.scrub_text(&s)),
        SentryValue::Array(items) => SentryValue::Array(
            items
                .into_iter()
                .map(|item| scrub_sentry_value(item, scrubber))
                .collect(),
        ),
        SentryValue::Object(map) => {
            let cleaned = map
                .into_iter()
                .map(|(k, v)| {
                    if scrubber.is_sensitive_key(&k) {
                        (k, SentryValue::String("[REDACTED]".to_string()))
                    } else {
                        (k, scrub_sentry_value(v, scrubber))
                    }
                })
                .collect();
            SentryValue::Object(cleaned)
        }
        other => other,
    }
}

fn scrub_sentry_map(
    map: SentryMap<String, SentryValue>,
    scrubber: &Scrubber,
) -> SentryMap<String, SentryValue> {
    map.into_iter()
        .map(|(k, v)| {
            if scrubber.is_sensitive_key(&k) {
                (k, SentryValue::String("[REDACTED]".to_string()))
            } else {
                (k, scrub_sentry_value(v, scrubber))
            }
        })
        .collect()
}

fn sanitize_stacktrace(st: &mut Stacktrace, scrubber: &Scrubber) {
    for frame in &mut st.frames {
        frame.vars.clear();
        frame.pre_context.clear();
        frame.post_context.clear();
        frame.context_line = None;
        if let Some(p) = frame.abs_path.take() {
            frame.abs_path = Some(scrubber.scrub_text(&p));
        }
        if let Some(f) = frame.filename.take() {
            frame.filename = Some(scrubber.scrub_text(&f));
        }
        if let Some(func) = frame.function.take() {
            frame.function = Some(scrubber.scrub_text(&func));
        }
        if let Some(module) = frame.module.take() {
            frame.module = Some(scrubber.scrub_text(&module));
        }
    }
}

/// Scrub and project a Sentry [`Breadcrumb`] before it enters the ring buffer.
pub fn scrub_sentry_breadcrumb(
    mut crumb: Breadcrumb,
    scrubber: &Scrubber,
    projection: &AllowlistProjection,
) -> Option<Breadcrumb> {
    let strict = is_strict_profile(scrubber.profile());
    if let Some(msg) = crumb.message.take() {
        crumb.message = Some(scrubber.scrub_free_text(&msg));
    }
    let old_data = std::mem::take(&mut crumb.data);
    if strict {
        let mut projected = SentryMap::new();
        for (k, v) in old_data {
            if let SentryValue::String(raw) = v
                && let Some(valid) = projection.validate_field(&k, &raw, scrubber)
            {
                projected.insert(k, SentryValue::String(valid));
            }
        }
        crumb.data = projected;
    } else {
        crumb.data = scrub_sentry_map(old_data, scrubber);
    }
    Some(crumb)
}

/// Mandatory `before_send` sanitizer running [`AllowlistProjection`] + [`Scrubber`] on every
/// outbound Sentry event before serialization/export.
pub fn scrub_sentry_event(
    mut event: Event<'static>,
    scrubber: &Scrubber,
) -> Option<Event<'static>> {
    let projection = AllowlistProjection::technical_default();
    let strict = is_strict_profile(scrubber.profile());

    event.user = None;
    event.server_name = event
        .server_name
        .take()
        .map(|s| scrubber.scrub_text(&s).into());
    if let Some(tx) = event.transaction.take() {
        event.transaction = Some(scrubber.scrub_text(&tx));
    }
    if !event.fingerprint.is_empty() {
        let cleaned: Vec<Cow<'static, str>> = event
            .fingerprint
            .iter()
            .map(|item| {
                let raw = item.as_ref();
                if raw == "{{ default }}" {
                    Cow::Borrowed("{{ default }}")
                } else {
                    Cow::Owned(scrubber.scrub_free_text(raw))
                }
            })
            .collect();
        event.fingerprint = Cow::Owned(cleaned);
    }
    if let Some(msg) = event.message.take() {
        event.message = Some(scrubber.scrub_free_text(&msg));
    }
    if let Some(logentry) = event.logentry.as_mut() {
        logentry.message = scrubber.scrub_free_text(&logentry.message);
        if strict {
            logentry.params.clear();
        } else {
            let old_params = std::mem::take(&mut logentry.params);
            logentry.params = old_params
                .into_iter()
                .map(|param| scrub_sentry_value(param, scrubber))
                .collect();
        }
    }
    if let Some(req) = event.request.as_mut() {
        req.cookies = None;
        req.data = None;
        req.query_string = None;
        req.headers.clear();
        req.env.clear();
        if let Some(url) = req.url.take() {
            req.url = scrub_sentry_url(url, scrubber, strict);
        }
    }
    for exc in &mut event.exception.values {
        exc.ty = scrubber.scrub_text(&exc.ty);
        if let Some(v) = exc.value.take() {
            exc.value = Some(scrubber.scrub_free_text(&v));
        }
        if let Some(st) = exc.stacktrace.as_mut() {
            sanitize_stacktrace(st, scrubber);
        }
        if let Some(raw_st) = exc.raw_stacktrace.as_mut() {
            sanitize_stacktrace(raw_st, scrubber);
        }
    }
    for thread in &mut event.threads.values {
        if let Some(name) = thread.name.take() {
            thread.name = Some(scrubber.scrub_text(&name));
        }
        if let Some(st) = thread.stacktrace.as_mut() {
            sanitize_stacktrace(st, scrubber);
        }
        if let Some(raw_st) = thread.raw_stacktrace.as_mut() {
            sanitize_stacktrace(raw_st, scrubber);
        }
    }

    let old_extra = std::mem::take(&mut event.extra);
    if strict {
        let mut projected_extra = SentryMap::new();
        for (k, v) in old_extra {
            if let SentryValue::String(raw) = v
                && let Some(valid) = projection.validate_field(&k, &raw, scrubber)
            {
                projected_extra.insert(k, SentryValue::String(valid));
            }
        }
        event.extra = projected_extra;
    } else {
        event.extra = scrub_sentry_map(old_extra, scrubber);
    }

    let old_tags = std::mem::take(&mut event.tags);
    for (k, v) in old_tags {
        if strict {
            if let Some(valid) = projection.validate_field(&k, &v, scrubber) {
                event.tags.insert(k, valid);
            }
        } else {
            event.tags.insert(k.clone(), scrubber.scrub_kv(&k, &v));
        }
    }

    let old_contexts = std::mem::take(&mut event.contexts);
    for (k, ctx) in old_contexts {
        match ctx {
            SentryContext::Other(map) => {
                if strict {
                    let mut clean = SentryMap::new();
                    for (mk, mv) in map {
                        if let SentryValue::String(raw) = mv
                            && let Some(valid) = projection.validate_field(&mk, &raw, scrubber)
                        {
                            clean.insert(mk, SentryValue::String(valid));
                        }
                    }
                    if !clean.is_empty() {
                        event.contexts.insert(k, SentryContext::Other(clean));
                    }
                } else {
                    event
                        .contexts
                        .insert(k, SentryContext::Other(scrub_sentry_map(map, scrubber)));
                }
            }
            other if !strict => {
                event.contexts.insert(k, other);
            }
            _ => {}
        }
    }

    let old_crumbs = std::mem::take(&mut event.breadcrumbs.values);
    if strict {
        event.breadcrumbs.values.clear();
    } else {
        event.breadcrumbs.values = old_crumbs
            .into_iter()
            .filter_map(|c| scrub_sentry_breadcrumb(c, scrubber, &projection))
            .collect();
    }
    Some(event)
}

fn scrub_sentry_url(mut url: Url, scrubber: &Scrubber, strict_projection: bool) -> Option<Url> {
    if url.cannot_be_a_base() {
        return None;
    }
    if !url.username().is_empty() && url.set_username("").is_err() {
        return None;
    }
    if url.password().is_some() && url.set_password(None).is_err() {
        return None;
    }

    let redact_host = matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
        || url.host_str().is_some_and(|h| scrubber.scrub_text(h) != h);
    if redact_host {
        url.set_host(Some("redacted.invalid")).ok()?;
    }

    if strict_projection {
        url.set_path("/<redacted>");
        url.set_query(None);
        url.set_fragment(None);
    } else {
        let clean_path = scrubber.scrub_text(url.path());
        url.set_path(&clean_path);
        if let Some(query) = url.query().map(str::to_string) {
            let clean_query = scrubber.scrub_query_string(&query);
            url.set_query(Some(&clean_query));
        }
        if let Some(frag) = url.fragment().map(str::to_string) {
            let clean_frag = scrubber.scrub_text(&frag);
            url.set_fragment(Some(&clean_frag));
        }
    }
    Some(url)
}

pub(crate) fn build_sentry_options(
    transport: PrismSentryTransport,
    scrubber: Arc<Scrubber>,
    projection: Arc<AllowlistProjection>,
) -> sentry::ClientOptions {
    let before_send_scrubber = Arc::clone(&scrubber);
    let before_crumb_scrubber = scrubber;
    sentry::ClientOptions::new()
        .transport(transport)
        .send_default_pii(false)
        .maybe_release(sentry::release_name!())
        .traces_sample_rate(0.0)
        .shutdown_timeout(Duration::from_millis(500))
        .before_send(move |event| scrub_sentry_event(event, &before_send_scrubber))
        .before_breadcrumb(move |crumb| {
            scrub_sentry_breadcrumb(crumb, &before_crumb_scrubber, &projection)
        })
}
