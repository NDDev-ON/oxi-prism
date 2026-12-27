//! Async cross-signal correlation orchestrator bridging Sentry + OpenObserve into pure `correlate_inputs`.

use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::correlation::{
    CorrelationError, CorrelationInput, CorrelationQueryOptions, CorrelationReport,
    EVENTS_PER_ISSUE_CAP, MAX_CORRELATION_EVENTS, MAX_CORRELATION_LOG_HITS,
    build_correlation_log_queries, correlate_inputs, validate_correlation_options,
};
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::openobserve::LogSearchRequest;
use oxi_prism_core::ports::{OpenObservePort, SentryReadPort};
use oxi_prism_core::probe::resolve_hosts;
use oxi_prism_core::sentry_read::SentryIssue;
use serde_json::Value;

use crate::clock::SystemClock;
use crate::openobserve::AsyncOpenObserveClient;
use crate::sentry_read::AsyncSentryReadClient;

const MAX_EXCERPT_CHARS: usize = 256;

pub async fn correlate_with_env_async<F, G>(
    config: &PrismConfig,
    options: &CorrelationQueryOptions,
    inventory: Option<&InventoryDocument>,
    sentry_env: F,
    oo_env: G,
    now_override: Option<u64>,
) -> Result<CorrelationReport, CorrelationError>
where
    F: Fn(&str) -> Option<String>,
    G: Fn(&str) -> Option<String>,
{
    if !config.modules.openobserve.enabled
        || !config.modules.sentry.enabled
        || !config.modules.sentry.api.enabled
    {
        return Err(CorrelationError::ModulesDisabled);
    }
    validate_correlation_options(options.trace_filter.as_deref(), options.window_seconds)?;
    let sentry = AsyncSentryReadClient::from_prism_config_with_env(config, sentry_env)?;
    let openobserve = AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
        config,
        oxi_prism_core::openobserve::DEFAULT_CONNECT_TIMEOUT,
        oxi_prism_core::openobserve::DEFAULT_REQUEST_TIMEOUT,
        oo_env,
    )?;
    let issues_page = sentry.list_unresolved_issues().await?;
    correlate_with_prefetched_issues_async(
        config,
        options,
        inventory,
        &issues_page.issues,
        &sentry,
        &openobserve,
        now_override,
    )
    .await
}

pub async fn correlate_with_prefetched_issues_async(
    config: &PrismConfig,
    options: &CorrelationQueryOptions,
    inventory: Option<&InventoryDocument>,
    issues: &[SentryIssue],
    sentry: &dyn SentryReadPort,
    openobserve: &dyn OpenObservePort,
    now_override: Option<u64>,
) -> Result<CorrelationReport, CorrelationError> {
    validate_correlation_options(options.trace_filter.as_deref(), options.window_seconds)?;
    let scrubber = config.scrubber()?;
    let signal_schema = config.modules.openobserve.resolved_signal_schema()?;
    let resolved_hosts = resolve_hosts(config, inventory)?;
    let declared_host_ids: Vec<String> = resolved_hosts.into_iter().map(|h| h.id).collect();
    let now_unix_secs = now_override
        .or(options.now_unix_secs)
        .unwrap_or_else(SystemClock::current_unix_secs);

    let mut errors = Vec::new();
    let mut sentry_events = Vec::new();
    for issue in issues {
        if sentry_events.len() >= MAX_CORRELATION_EVENTS {
            break;
        }
        match sentry
            .list_issue_events(&issue.id, EVENTS_PER_ISSUE_CAP)
            .await
        {
            Ok(mut events) => {
                let remaining = MAX_CORRELATION_EVENTS.saturating_sub(sentry_events.len());
                events.truncate(remaining);
                sentry_events.extend(events);
            }
            Err(err) => {
                let msg = scrubber.scrub_text(&format!("sentry issue {}: {err}", issue.id));
                errors.push(msg.chars().take(MAX_EXCERPT_CHARS).collect());
            }
        }
    }

    let end_us = (now_unix_secs as i64).saturating_mul(1_000_000);
    let start_us =
        (now_unix_secs.saturating_sub(options.window_seconds) as i64).saturating_mul(1_000_000);

    let queries = build_correlation_log_queries(
        &signal_schema,
        &declared_host_ids,
        options.trace_filter.as_deref(),
        MAX_CORRELATION_LOG_HITS,
    )?;

    let mut openobserve_hits = Vec::new();
    for (stream_name, sql, per_stream_limit) in queries {
        if openobserve_hits.len() >= MAX_CORRELATION_LOG_HITS as usize {
            break;
        }
        let req = LogSearchRequest {
            sql,
            start_time: start_us,
            end_time: end_us,
            from: 0,
            size: per_stream_limit.min(200),
        };
        match openobserve.search_logs(&req).await {
            Ok(resp) => {
                for mut hit in resp.hits {
                    if openobserve_hits.len() >= MAX_CORRELATION_LOG_HITS as usize {
                        break;
                    }
                    if let Some(obj) = hit.as_object_mut() {
                        obj.entry("_prism_stream".to_string())
                            .or_insert_with(|| Value::String(stream_name.clone()));
                    }
                    openobserve_hits.push(scrubber.scrub_json(&hit));
                }
            }
            Err(err) => {
                let msg =
                    scrubber.scrub_text(&format!("openobserve stream '{stream_name}': {err}"));
                errors.push(msg.chars().take(MAX_EXCERPT_CHARS).collect());
            }
        }
    }

    let input = CorrelationInput {
        trace_filter: options.trace_filter.clone(),
        window_seconds: options.window_seconds,
        now_unix_secs,
        sentry_events,
        openobserve_hits,
        declared_host_ids,
        services: Vec::new(),
    };
    let mut report = correlate_inputs(config, &input)?;
    report.errors = errors;
    Ok(report)
}
