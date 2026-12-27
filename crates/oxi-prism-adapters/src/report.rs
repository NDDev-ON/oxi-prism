//! Concurrent async report orchestrator bridging `AsyncOpenObserveClient` + `AsyncSentryReadClient`
//! into pure `oxi_prism_core::report::evaluate_report_pure`.

use futures_util::StreamExt;
use oxi_prism_core::PrismError;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::correlation::CorrelationQueryOptions;
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::openobserve::{
    DEFAULT_PROMQL_TIMEOUT_SECONDS, LogSearchRequest, OpenObserveError, PromQueryResponse,
};
use oxi_prism_core::ports::{OpenObservePort, SentryReadPort};
use oxi_prism_core::probe::{ProbeKind, ProbeProvider, generate_probe_plan, resolve_hosts};
use oxi_prism_core::report::{
    OpenObserveSnapshotInput, PrismReport, ReportOptions, ReportSentryIssueItem,
    SentryReportSummary, count_recent_sentry_issues_24h, evaluate_report_pure,
};
use oxi_prism_core::sentry_read::SentryReadError;

use std::collections::{BTreeMap, BTreeSet};

use crate::clock::SystemClock;
use crate::correlation::correlate_with_prefetched_issues_async;
use crate::openobserve::AsyncOpenObserveClient;
use crate::sentry_read::AsyncSentryReadClient;

const SEARCH_LOOKBACK_US: i64 = 3_600_000_000;

pub async fn generate_report_async(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
    options: &ReportOptions,
) -> Result<PrismReport, PrismError> {
    generate_report_with_env_async(config, inventory, providers, options, |k| {
        std::env::var(k).ok()
    })
    .await
}

pub async fn generate_report_with_env_async<F>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
    options: &ReportOptions,
    env_lookup: F,
) -> Result<PrismReport, PrismError>
where
    F: Fn(&str) -> Option<String>,
{
    let scrubber = config.scrubber()?;
    let resolved_hosts = resolve_hosts(config, inventory)?;
    let declared_hosts: Vec<String> = resolved_hosts.iter().map(|h| h.id.clone()).collect();

    let oo_client = if config.modules.openobserve.enabled {
        Some(
            AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
                config,
                options.connect_timeout,
                options.request_timeout,
                &env_lookup,
            )?,
        )
    } else {
        None
    };

    let sentry_client = if config.modules.sentry.enabled && config.modules.sentry.api.enabled {
        Some(AsyncSentryReadClient::from_prism_config_with_env(
            config,
            &env_lookup,
        )?)
    } else {
        None
    };

    let reference_unix_secs = options
        .reference_time_unix_secs
        .unwrap_or_else(|| SystemClock::current_unix_secs() as i64);

    let oo_snapshot = if let Some(client) = oo_client.as_ref() {
        let signal_schema = match &options.signal_schema {
            Some(schema) => {
                schema.validate()?;
                schema.clone()
            }
            None => config.modules.openobserve.resolved_signal_schema()?,
        };
        let end_us = reference_unix_secs.saturating_mul(1_000_000);
        let start_us = end_us.saturating_sub(SEARCH_LOOKBACK_US);

        let promql = signal_schema.build_freshness_promql(&declared_hosts)?;
        let failure_promql = signal_schema.build_failure_promql(&declared_hosts)?;
        let consecutive_failures_promql =
            signal_schema.build_consecutive_failures_promql(&declared_hosts)?;
        let error_queries = signal_schema.build_error_log_queries_with_ignored_services(
            &declared_hosts,
            &config.modules.alert_bridge.sources.host.ignore_units,
            options.error_log_limit,
        )?;

        let (healthz, streams, alerts, dashboards, prom_freshness) = futures_util::future::join5(
            async { client.healthz().await.map_err(|e| e.to_string()) },
            async { client.list_streams().await.map_err(|e| e.to_string()) },
            async { client.list_alerts().await.map_err(|e| e.to_string()) },
            async { client.list_dashboards().await.map_err(|e| e.to_string()) },
            async {
                client
                    .query_promql(&promql, Some(DEFAULT_PROMQL_TIMEOUT_SECONDS))
                    .await
                    .map_err(|e| e.to_string())
            },
        )
        .await;

        let (prom_failures, prom_consecutive_failures) = futures_util::future::join(
            query_optional_failure_promql(client, &failure_promql),
            query_optional_failure_promql(client, &consecutive_failures_promql),
        )
        .await;

        // One host-liveness query per distinct `telemetry` probe metric.
        let plan = generate_probe_plan(config, inventory, providers)?;
        let telemetry_metrics: BTreeSet<String> = plan
            .probes
            .iter()
            .filter(|p| p.kind == ProbeKind::Telemetry)
            .map(|p| p.target.clone())
            .collect();
        let mut telemetry_queries = Vec::with_capacity(telemetry_metrics.len());
        for metric in telemetry_metrics {
            let promql =
                signal_schema.build_telemetry_freshness_promql(&metric, &declared_hosts)?;
            telemetry_queries.push((metric, promql));
        }
        let telemetry_freshness: BTreeMap<_, _> =
            futures_util::future::join_all(telemetry_queries.into_iter().map(
                |(metric, promql)| async move {
                    let result = client
                        .query_promql(&promql, Some(DEFAULT_PROMQL_TIMEOUT_SECONDS))
                        .await
                        .map_err(|e| e.to_string());
                    (metric, result)
                },
            ))
            .await
            .into_iter()
            .collect();

        let error_log_futs = error_queries.into_iter().map(|(_stream, sql, limit)| {
            let req = LogSearchRequest {
                sql,
                start_time: start_us,
                end_time: end_us,
                from: 0,
                size: limit,
            };
            async move { client.search_logs(&req).await.map_err(|e| e.to_string()) }
        });
        let error_logs = futures_util::future::join_all(error_log_futs).await;

        Some(OpenObserveSnapshotInput {
            healthz,
            streams,
            alerts,
            dashboards,
            error_logs,
            prom_freshness,
            prom_failures: Some(prom_failures),
            prom_consecutive_failures: Some(prom_consecutive_failures),
            telemetry_freshness,
        })
    } else {
        None
    };

    let sentry_summary = if let Some(sentry) = sentry_client.as_ref() {
        let projects = config.modules.sentry.api.effective_projects();
        let multi = projects.len() > 1;
        let mut pages = sentry.project_issues(projects);
        let mut summary = SentryReportSummary {
            enabled: true,
            org: Some(sentry.org().to_string()),
            project: Some(sentry.project().to_string()),
            ..SentryReportSummary::disabled()
        };
        let mut samples = Vec::new();
        while let Some((sentry, result)) = pages.next().await {
            if multi {
                summary.projects.push(sentry.project().to_string());
            }
            let first_error = summary.errors.len();
            match result {
                Ok(page) => {
                    let reference_secs_u64 = u64::try_from(reference_unix_secs).unwrap_or(0);
                    let (new_24h, active_24h) =
                        count_recent_sentry_issues_24h(&page.issues, reference_secs_u64);
                    summary.unresolved_issue_count += page.issues.len();
                    summary.new_24h_issue_count += new_24h;
                    summary.active_24h_issue_count += active_24h;
                    samples.extend(page.issues.iter().take(10).enumerate().map(
                        |(index, issue)| {
                            (
                                index,
                                ReportSentryIssueItem {
                                    project: multi.then(|| sentry.project().to_string()),
                                    id: issue.id.clone(),
                                    short_id: issue
                                        .short_id
                                        .clone()
                                        .map(|s| scrubber.scrub_text(&s)),
                                    title: scrubber.scrub_text(&issue.title),
                                    level: issue.level.clone(),
                                    count: issue.count.clone(),
                                },
                            )
                        },
                    ));
                    summary.rate_limited |= page.rate_limit.rate_limited;
                    if page.truncated_by_limit {
                        let reason = "only a part of the unresolved issues was read";
                        summary.errors.push(reason.to_string());
                    }
                    if let Some(oo) = oo_client.as_ref() {
                        let corr_opts = CorrelationQueryOptions {
                            now_unix_secs: options
                                .reference_time_unix_secs
                                .and_then(|t| u64::try_from(t).ok()),
                            ..Default::default()
                        };
                        match correlate_with_prefetched_issues_async(
                            config,
                            &corr_opts,
                            inventory,
                            &page.issues,
                            &sentry,
                            oo,
                            corr_opts.now_unix_secs,
                        )
                        .await
                        {
                            Ok(corr) => {
                                summary.correlated_incident_count += corr.incidents.len();
                                summary.sampled_event_count +=
                                    corr.correlated_sentry_event_ids.len()
                                        + corr.uncorrelated_sentry_event_ids.len();
                                summary.uncorrelated_event_count +=
                                    corr.uncorrelated_sentry_event_ids.len();
                                for err in corr.errors {
                                    summary.errors.push(scrubber.scrub_text(&err));
                                }
                            }
                            Err(err) => {
                                summary.errors.push(scrubber.scrub_text(&err.to_string()));
                            }
                        }
                    }
                }
                Err(SentryReadError::RateLimited {
                    endpoint,
                    retry_after_secs,
                    reset_unix_secs,
                    excerpt,
                }) => {
                    summary.rate_limited = true;
                    summary.errors.push(scrubber.scrub_text(&format!(
                        "sentry rate limited on {endpoint} (retry_after={retry_after_secs:?}s, reset={reset_unix_secs:?}): {excerpt}"
                    )));
                }
                Err(err) => {
                    summary.errors.push(scrubber.scrub_text(&err.to_string()));
                }
            }
            if multi {
                for err in &mut summary.errors[first_error..] {
                    *err = scrubber.scrub_text(&format!("{}: {err}", sentry.project()));
                }
            }
        }
        // Interleave projects so a busy first project cannot fill the entire report or digest.
        samples.sort_by_key(|(index, _)| *index);
        summary.unresolved_issues = samples
            .into_iter()
            .take(10)
            .map(|(_, issue)| issue)
            .collect();
        Some(summary)
    } else {
        None
    };

    evaluate_report_pure(
        config,
        inventory,
        providers,
        options,
        oo_snapshot,
        sentry_summary,
    )
}

async fn query_optional_failure_promql(
    client: &AsyncOpenObserveClient,
    promql: &str,
) -> Result<PromQueryResponse, String> {
    match client
        .query_promql(promql, Some(DEFAULT_PROMQL_TIMEOUT_SECONDS))
        .await
    {
        Ok(resp) => Ok(resp),
        Err(OpenObserveError::HttpStatus { status: 404, .. }) => Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: Vec::new(),
        }),
        Err(err) => Err(err.to_string()),
    }
}
