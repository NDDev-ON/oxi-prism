//! Async Sentry Envelope and Cron Monitor check-in forwarder using `reqwest` (rustls+AWS-LC).

use std::time::Duration;

use oxi_prism_core::openobserve::{DEFAULT_CONNECT_TIMEOUT, format_scrubbed_excerpt};
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::sentry_sink::{
    CronCheckInStatus, ParsedDsn, SENTRY_ENVELOPE_CONTENT_TYPE, SentryEnvelopeBuilder,
    SentrySinkError,
};
use reqwest::Client;
use reqwest::header::CONTENT_TYPE;
use serde_json::Value;

use crate::http_client::{
    build_hardened_async_client_with_extra_ca_der, read_bounded_response_bytes,
};

const MAX_SENTRY_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_SENTRY_ERROR_CHARS: usize = 256;

#[derive(Debug, Clone)]
pub struct AsyncSentryForwarderConfig {
    pub dsn: ParsedDsn,
    pub release: String,
    pub environment: String,
    pub server_name: String,
    pub max_events_per_hour: u32,
    pub timeout: Duration,
    pub max_attempts: u32,
    pub extra_ca_der: Vec<Vec<u8>>,
    pub scrubber: Scrubber,
}

#[derive(Debug, Clone)]
pub struct AsyncSentryForwarder {
    builder: SentryEnvelopeBuilder,
    max_events_per_hour: u32,
    timeout: Duration,
    max_attempts: u32,
    http: Client,
}

impl AsyncSentryForwarder {
    pub fn new(cfg: AsyncSentryForwarderConfig) -> Result<Self, SentrySinkError> {
        let timeout = Duration::from_secs(cfg.timeout.as_secs().clamp(1, 30));
        let http = build_hardened_async_client_with_extra_ca_der(
            DEFAULT_CONNECT_TIMEOUT.min(timeout),
            timeout,
            &cfg.extra_ca_der,
        )
        .map_err(|reason| SentrySinkError::HttpClient {
            reason: cfg.dsn.redact_from_text(&cfg.scrubber.scrub_text(&reason)),
        })?;
        let builder = SentryEnvelopeBuilder {
            dsn: cfg.dsn,
            release: cfg.release,
            environment: cfg.environment,
            server_name: cfg.server_name,
            scrubber: cfg.scrubber,
        };
        Ok(Self {
            builder,
            max_events_per_hour: cfg.max_events_per_hour.clamp(1, 1000),
            timeout,
            max_attempts: cfg.max_attempts.clamp(1, 5),
            http,
        })
    }

    pub fn max_events_per_hour(&self) -> u32 {
        self.max_events_per_hour
    }

    pub async fn send_rows(
        &self,
        rows: &[Value],
        already_sent_this_hour: usize,
        now_unix_secs: u64,
    ) -> Result<usize, (usize, SentrySinkError)> {
        let forwardable: Vec<&Value> = rows
            .iter()
            .filter(|row| SentryEnvelopeBuilder::should_forward_row(row))
            .collect();
        if forwardable.is_empty() {
            return Ok(0);
        }
        let remaining_budget =
            (self.max_events_per_hour as usize).saturating_sub(already_sent_this_hour);
        if remaining_budget == 0 {
            return Ok(0);
        }
        let mut sent = 0usize;
        for row in forwardable.into_iter().take(remaining_budget) {
            let envelope = self.builder.build_event_envelope(row, now_unix_secs);
            if let Err(error) = self.post_envelope(&envelope).await {
                return Err((sent, error));
            }
            sent = sent.saturating_add(1);
        }
        Ok(sent)
    }

    pub async fn send_cron_checkin(
        &self,
        check_in_id: &str,
        monitor_slug: &str,
        status: CronCheckInStatus,
        interval_seconds: u64,
        duration_seconds: Option<f64>,
        now_unix_secs: u64,
    ) -> Result<(), SentrySinkError> {
        let envelope = self.builder.build_cron_checkin_envelope(
            check_in_id,
            monitor_slug,
            status,
            interval_seconds,
            duration_seconds,
            now_unix_secs,
        );
        self.post_envelope(&envelope).await
    }

    async fn post_envelope(&self, envelope_body: &str) -> Result<(), SentrySinkError> {
        let url = self.builder.dsn.envelope_url();
        let auth_header = self.builder.dsn.auth_header_value();
        let mut last_err = String::new();

        for attempt in 0..self.max_attempts {
            let resp_res = self
                .http
                .post(&url)
                .header(CONTENT_TYPE, SENTRY_ENVELOPE_CONTENT_TYPE)
                .header("X-Sentry-Auth", &auth_header)
                .body(envelope_body.to_string())
                .send()
                .await;

            match resp_res {
                Ok(resp) => {
                    let status = resp.status();
                    let body = read_bounded_response_bytes(resp, MAX_SENTRY_ERROR_BODY_BYTES)
                        .await
                        .unwrap_or_default();
                    if status.is_success() {
                        return Ok(());
                    }
                    let excerpt = self
                        .builder
                        .dsn
                        .redact_from_text(&format_scrubbed_excerpt(&self.builder.scrubber, &body));
                    last_err = format!("sentry envelope HTTP {}: {excerpt}", status.as_u16());
                    if status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS
                    {
                        return Err(SentrySinkError::DeliveryFailed { reason: last_err });
                    }
                }
                Err(err) => {
                    let sanitized = self
                        .builder
                        .dsn
                        .redact_from_text(&self.builder.scrubber.scrub_text(&err.to_string()));
                    let truncated: String =
                        sanitized.chars().take(MAX_SENTRY_ERROR_CHARS).collect();
                    last_err = format!(
                        "sentry envelope transport error ({}ms): {truncated}",
                        self.timeout.as_millis()
                    );
                }
            }
            if attempt + 1 < self.max_attempts {
                tokio::time::sleep(Duration::from_millis(200u64 * u64::from(attempt + 1))).await;
            }
        }

        Err(SentrySinkError::DeliveryFailed { reason: last_err })
    }
}
