use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use oxi_prism_adapters::clock::SystemClock;
use oxi_prism_adapters::deploy_watch::run_deploy_watch_v2_with_env;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::deploy_watch::{
    DEPLOY_WATCH_SCHEMA_VERSION_V2, DeployWatchOptions, DeployWatchRequestV2,
    DeployWatchSourcePolicy, DeployWatchThresholds, SourceRequirement,
};
use oxi_prism_core::scrub::Scrubber;

use crate::cli::load_inputs;
use crate::runtime;

pub struct DeployWatchCliArgs<'a> {
    pub config_path: &'a Path,
    pub inventory_path: Option<&'a Path>,
    pub service: String,
    pub deployment_id: Option<String>,
    pub environment: Option<String>,
    pub slot: Option<String>,
    pub release_digest: Option<String>,
    pub cutover_us: Option<i64>,
    pub observation_end_us: Option<i64>,
    pub window_seconds: Option<u64>,
    pub max_5xx_rate: Option<f64>,
    pub max_sentry_events: Option<u64>,
    pub now_unix_secs: Option<u64>,
    pub as_json: bool,
}

pub fn run_deploy_watch_command(args: DeployWatchCliArgs<'_>) -> Result<ExitCode> {
    let (config, inventory) = load_inputs(args.config_path, args.inventory_path)?;
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));

    if !config.modules.deploy_watch.enabled {
        bail!("deploy_watch module is disabled in prism.toml");
    }

    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));

    let dw = &config.modules.deploy_watch;
    let now_unix = args
        .now_unix_secs
        .unwrap_or_else(SystemClock::current_unix_secs);
    let max_5xx_rate = args.max_5xx_rate.unwrap_or(dw.default_max_5xx_rate);
    let max_sentry_events = args
        .max_sentry_events
        .unwrap_or(dw.default_max_sentry_events);

    let req = if let (Some(cutover_us), Some(observation_end_us)) =
        (args.cutover_us, args.observation_end_us)
    {
        DeployWatchRequestV2 {
            schema: DEPLOY_WATCH_SCHEMA_VERSION_V2,
            deployment_id: args
                .deployment_id
                .unwrap_or_else(|| format!("dep-{}-{now_unix}", args.service)),
            service_name: args.service,
            environment: args
                .environment
                .unwrap_or_else(|| config.project.environment.clone()),
            slot: args.slot.unwrap_or_else(|| "active".to_string()),
            release_digest: args
                .release_digest
                .unwrap_or_else(|| "unspecified".to_string()),
            cutover_us,
            observation_end_us,
            thresholds: DeployWatchThresholds {
                max_5xx_rate,
                max_sentry_events,
                request_budget_ms: dw.request_budget_ms,
                smoke_timeout_ms: dw.smoke_timeout_ms,
            },
            source_policy: DeployWatchSourcePolicy {
                openobserve: SourceRequirement::Required,
                sentry: dw.sentry_policy,
                smoke: dw.smoke_policy,
            },
        }
    } else {
        let mut req = DeployWatchOptions {
            service: args.service,
            window_seconds: args.window_seconds.unwrap_or(dw.default_window_seconds),
            max_5xx_rate,
            max_sentry_events,
            now_unix_secs: now_unix,
        }
        .into_v2_request(
            args.environment
                .as_deref()
                .unwrap_or(&config.project.environment),
            dw.sentry_policy,
            dw.smoke_policy,
            dw.request_budget_ms,
            dw.smoke_timeout_ms,
        )?;
        if let Some(dep_id) = args.deployment_id {
            req.deployment_id = dep_id;
        }
        if let Some(slot) = args.slot {
            req.slot = slot;
        }
        if let Some(digest) = args.release_digest {
            req.release_digest = digest;
        }
        req
    };

    let report = runtime::try_block_on(run_deploy_watch_v2_with_env(
        &config,
        inventory.as_ref(),
        &req,
        |k| std::env::var(k).ok(),
        args.now_unix_secs,
    ))?
    .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?;

    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let reasons = if report.reasons.is_empty() {
            "none".to_string()
        } else {
            report
                .reasons
                .iter()
                .map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "deployment_id={} service={} slot={} verdict={} should_rollback={} 5xx_rate={:.6} sentry={} sentry_events={} reasons={}",
            report.deployment_id,
            report.service,
            report.slot,
            report.verdict.as_str(),
            report.should_rollback,
            report.metrics.rate_5xx,
            report.sentry,
            report.metrics.sentry_events,
            reasons
        );
    }

    Ok(ExitCode::from(report.verdict.exit_code()))
}
