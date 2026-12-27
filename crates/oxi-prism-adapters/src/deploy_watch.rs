//! Concurrent async `deploy-watch` v2 orchestrator with bounded monotonic timeouts.
//!
//! Runs active allowlisted `smoke_urls` probes, bounded half-open OpenObserve SQL, and
//! (ONLY when enabled!) scoped Sentry attribution concurrently via `join3`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::deploy_watch::{
    DeployWatchError, DeployWatchReportV2, DeployWatchRequestV2, HttpWindowMetricsV2,
    OpenObserveObservation, SentryObservation, SmokeObservation, SourceRequirement,
    absent_stream_matches_expected, build_deploy_watch_sql_v2, evaluate_deploy_watch_v2,
    parse_http_window_hit_v2, resolve_allowlisted_smoke_targets, resolve_effective_sentry_policy,
    validate_request_v2,
};
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::openobserve::{LogSearchRequest, OpenObserveError};
use oxi_prism_core::ports::{OpenObservePort, SentryReadPort, SmokeProbePort};
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::sentry_read::SentryDeployScopeFilter;

use crate::clock::SystemClock;
use crate::openobserve::AsyncOpenObserveClient;
use crate::probes::AsyncSmokeProber;
use crate::sentry_read::AsyncSentryReadClient;

type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Execute a versioned v2 deploy-watch evaluation concurrently within bounded monotonic timeouts.
pub async fn run_deploy_watch_v2_with_env<F>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    req: &DeployWatchRequestV2,
    env_lookup: F,
    now_override: Option<u64>,
) -> Result<DeployWatchReportV2, DeployWatchError>
where
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    if !config.modules.deploy_watch.enabled {
        return Err(DeployWatchError::ModuleDisabled);
    }
    validate_request_v2(req)?;
    let scrubber = config.scrubber()?;
    let dw = &config.modules.deploy_watch;
    let env_arc: EnvLookupFn = Arc::new(env_lookup);

    let effective_sentry_policy = resolve_effective_sentry_policy(config, req.source_policy.sentry);
    let mut effective_req = req.clone();
    effective_req.source_policy.sentry = effective_sentry_policy;

    let total_budget = Duration::from_millis(
        req.thresholds
            .request_budget_ms
            .min(dw.request_budget_ms)
            .max(100),
    );
    let oo_timeout = Duration::from_millis(dw.openobserve_timeout_ms).min(total_budget);
    let sentry_timeout = Duration::from_millis(dw.sentry_timeout_ms).min(total_budget);

    // Construct OpenObserve client only if OpenObserve is not disabled.
    let oo_client: Option<AsyncOpenObserveClient> =
        if effective_req.source_policy.openobserve != SourceRequirement::Disabled {
            Some(
                AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
                    config,
                    oo_timeout.min(Duration::from_secs(2)),
                    oo_timeout,
                    |k| env_arc(k),
                )?,
            )
        } else {
            None
        };

    // CRITICAL FIX: When `modules.sentry` or `modules.sentry.api` is disabled, construct ZERO
    // Sentry client and make ZERO calls!
    let sentry_client: Option<Result<AsyncSentryReadClient, String>> =
        if effective_sentry_policy != SourceRequirement::Disabled {
            if config.modules.sentry.enabled && config.modules.sentry.api.enabled {
                Some(
                    AsyncSentryReadClient::from_prism_config_with_env(config, |k| env_arc(k))
                        .map_err(|err| scrubber.scrub_text(&err.to_string())),
                )
            } else {
                Some(Err(
                    "sentry required by request source_policy but modules.sentry.api is disabled"
                        .to_string(),
                ))
            }
        } else {
            None
        };

    let smoke_targets =
        resolve_allowlisted_smoke_targets(config, inventory, &effective_req.service_name);
    let env_for_smoke = Arc::clone(&env_arc);
    let smoke_prober =
        AsyncSmokeProber::with_env_lookup(scrubber.clone(), move |k| env_for_smoke(k))
            .with_extra_headers(dw.extra_headers.clone());

    let ctx = DeployWatchPortsCtx {
        config,
        req: &effective_req,
        smoke_targets: &smoke_targets,
        oo_port: oo_client.as_ref().map(|c| c as &dyn OpenObservePort),
        sentry_client: sentry_client.as_ref(),
        smoke_port: &smoke_prober,
        scrubber: &scrubber,
        now_override,
        oo_timeout,
        sentry_timeout,
        total_budget,
    };
    execute_concurrent_deploy_watch(&ctx).await
}

struct DeployWatchPortsCtx<'a> {
    config: &'a PrismConfig,
    req: &'a DeployWatchRequestV2,
    smoke_targets: &'a [oxi_prism_core::deploy_watch::ResolvedSmokeTarget],
    oo_port: Option<&'a dyn OpenObservePort>,
    sentry_client: Option<&'a Result<AsyncSentryReadClient, String>>,
    smoke_port: &'a dyn SmokeProbePort,
    scrubber: &'a Scrubber,
    now_override: Option<u64>,
    oo_timeout: Duration,
    sentry_timeout: Duration,
    total_budget: Duration,
}

async fn execute_concurrent_deploy_watch(
    ctx: &DeployWatchPortsCtx<'_>,
) -> Result<DeployWatchReportV2, DeployWatchError> {
    let start = Instant::now();
    let dw_oo = &ctx.config.modules.deploy_watch.openobserve;
    let sql = build_deploy_watch_sql_v2(dw_oo, ctx.req)?;

    let oo_fut = async {
        let Some(client) = ctx.oo_port else {
            return OpenObserveObservation::Disabled;
        };
        let search_req = LogSearchRequest {
            sql,
            start_time: ctx.req.cutover_us,
            end_time: ctx.req.observation_end_us,
            from: 0,
            size: 10,
        };
        match tokio::time::timeout(ctx.oo_timeout, client.search_logs(&search_req)).await {
            Err(_) => OpenObserveObservation::Timeout(format!(
                "openobserve query timed out after {}ms",
                ctx.oo_timeout.as_millis()
            )),
            Ok(Ok(resp)) => match parse_http_window_hit_v2(&resp.hits) {
                Ok(metrics) => OpenObserveObservation::Observed(metrics),
                Err(err) => OpenObserveObservation::Unavailable(ctx.scrubber.scrub_text(&err)),
            },
            Ok(Err(OpenObserveError::SearchStreamNotFound { stream, .. }))
                if absent_stream_matches_expected(
                    stream.as_deref(),
                    &dw_oo.stream,
                    client.org(),
                ) =>
            {
                OpenObserveObservation::Observed(HttpWindowMetricsV2 {
                    stream_absent: true,
                    ..Default::default()
                })
            }
            Ok(Err(OpenObserveError::Timeout { timeout_ms, .. })) => {
                OpenObserveObservation::Timeout(format!(
                    "openobserve request timed out after {timeout_ms}ms"
                ))
            }
            Ok(Err(err)) => {
                OpenObserveObservation::Unavailable(ctx.scrubber.scrub_text(&err.to_string()))
            }
        }
    };

    let sentry_fut = async {
        let Some(client_res) = ctx.sentry_client else {
            return SentryObservation::Disabled;
        };
        let client = match client_res {
            Ok(c) => c,
            Err(err) => return SentryObservation::Unavailable(err.clone()),
        };
        let filter = SentryDeployScopeFilter {
            service_name: ctx.req.service_name.clone(),
            environment: ctx.req.environment.clone(),
            release_digest: ctx.req.release_digest.clone(),
            slot: Some(ctx.req.slot.clone()),
            deployment_id: Some(ctx.req.deployment_id.clone()),
            start_unix_secs: (ctx.req.cutover_us.max(0) as u64) / 1_000_000,
            end_unix_secs: (ctx.req.observation_end_us.max(0) as u64).div_ceil(1_000_000),
        };
        match tokio::time::timeout(
            ctx.sentry_timeout,
            client.count_scoped_deploy_events(&filter),
        )
        .await
        {
            Err(_) => SentryObservation::Timeout(format!(
                "sentry query timed out after {}ms",
                ctx.sentry_timeout.as_millis()
            )),
            Ok(Ok(count)) => SentryObservation::Observed(count),
            Ok(Err(oxi_prism_core::sentry_read::SentryReadError::Timeout {
                timeout_ms, ..
            })) => SentryObservation::Timeout(format!("sentry timed out after {timeout_ms}ms")),
            Ok(Err(err)) => {
                SentryObservation::Unavailable(ctx.scrubber.scrub_text(&err.to_string()))
            }
        }
    };

    let smoke_fut = async {
        if ctx.req.source_policy.smoke == SourceRequirement::Disabled
            || ctx.smoke_targets.is_empty()
        {
            return SmokeObservation::disabled();
        }
        let smoke_budget =
            Duration::from_millis(ctx.req.thresholds.smoke_timeout_ms).min(ctx.total_budget);
        match tokio::time::timeout(
            smoke_budget,
            ctx.smoke_port
                .execute_smoke_probes(ctx.req, ctx.smoke_targets),
        )
        .await
        {
            Ok(results) => SmokeObservation {
                executed: true,
                results,
            },
            Err(_) => SmokeObservation {
                executed: true,
                results: ctx
                    .smoke_targets
                    .iter()
                    .map(|t| oxi_prism_core::deploy_watch::SmokeProbeResult {
                        target_url: ctx.scrubber.scrub_text(&t.endpoint.url),
                        ok: false,
                        status_code: None,
                        release_matched: false,
                        tls_verified: false,
                        latency_ms: smoke_budget.as_millis() as u64,
                        error: Some(format!(
                            "smoke probe exceeded budget ({}ms)",
                            smoke_budget.as_millis()
                        )),
                    })
                    .collect(),
            },
        }
    };

    let (oo_obs, sentry_obs, smoke_obs) = match tokio::time::timeout(
        ctx.total_budget,
        futures_util::future::join3(oo_fut, sentry_fut, smoke_fut),
    )
    .await
    {
        Ok(triple) => triple,
        Err(_) => (
            OpenObserveObservation::Timeout(format!(
                "deploy-watch total budget ({}ms) exceeded",
                ctx.total_budget.as_millis()
            )),
            if ctx.sentry_client.is_some() {
                SentryObservation::Timeout("deploy-watch total budget exceeded".to_string())
            } else {
                SentryObservation::Disabled
            },
            if ctx.req.source_policy.smoke != SourceRequirement::Disabled
                && !ctx.smoke_targets.is_empty()
            {
                SmokeObservation {
                    executed: true,
                    results: ctx
                        .smoke_targets
                        .iter()
                        .map(|t| oxi_prism_core::deploy_watch::SmokeProbeResult {
                            target_url: ctx.scrubber.scrub_text(&t.endpoint.url),
                            ok: false,
                            status_code: None,
                            release_matched: false,
                            tls_verified: false,
                            latency_ms: ctx.total_budget.as_millis() as u64,
                            error: Some(format!(
                                "smoke probe exceeded total budget ({}ms)",
                                ctx.total_budget.as_millis()
                            )),
                        })
                        .collect(),
                }
            } else {
                SmokeObservation::disabled()
            },
        ),
    };

    let evaluated_at = ctx
        .now_override
        .unwrap_or_else(SystemClock::current_unix_secs);
    let elapsed_ms = start.elapsed().as_millis() as u64;

    Ok(evaluate_deploy_watch_v2(
        ctx.req,
        oo_obs,
        sentry_obs,
        smoke_obs,
        evaluated_at,
        elapsed_ms,
    ))
}
