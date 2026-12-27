use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow};
use oxi_prism_adapters::correlation::correlate_with_env_async;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::correlation::{
    CorrelationQueryOptions, CorrelationReport, DEFAULT_CORRELATION_WINDOW_SECONDS,
};
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::scrub::Scrubber;

use crate::cli::load_inputs;
use crate::runtime;

pub fn execute_correlate(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    options: &CorrelationQueryOptions,
) -> Result<CorrelationReport> {
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));
    runtime::try_block_on(correlate_with_env_async(
        config,
        options,
        inventory,
        |k| std::env::var(k).ok(),
        |k| std::env::var(k).ok(),
        options.now_unix_secs,
    ))?
    .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))
}

pub fn run_correlate_command(
    config_path: &Path,
    inventory_path: Option<&Path>,
    trace: Option<String>,
    window_seconds: Option<u64>,
    as_json: bool,
) -> Result<ExitCode> {
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));

    let options = CorrelationQueryOptions {
        trace_filter: trace,
        window_seconds: window_seconds.unwrap_or(DEFAULT_CORRELATION_WINDOW_SECONDS),
        now_unix_secs: None,
    };
    let report = execute_correlate(&config, inventory.as_ref(), &options)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "project={} env={} window={}s incidents={} correlated_events={} uncorrelated_events={} exact_trace={} exact_sentry_event_id={} release_fingerprint={} low_confidence={}",
            report.project_id,
            report.environment,
            report.window_seconds,
            report.incidents.len(),
            report.correlated_sentry_event_ids.len(),
            report.uncorrelated_sentry_event_ids.len(),
            report
                .confidence_counts
                .get("exact_trace")
                .copied()
                .unwrap_or(0),
            report
                .confidence_counts
                .get("exact_sentry_event_id")
                .copied()
                .unwrap_or(0),
            report
                .confidence_counts
                .get("release_fingerprint")
                .copied()
                .unwrap_or(0),
            report
                .confidence_counts
                .get("low_confidence_host_service")
                .copied()
                .unwrap_or(0),
        );
        for inc in &report.incidents {
            println!(
                "  [{}] id={} service={} hosts={} events={}",
                inc.confidence.as_str(),
                inc.incident_id,
                inc.service.as_deref().unwrap_or("unknown"),
                inc.host_ids.join(","),
                inc.sentry_event_ids.len()
            );
        }
        for err in &report.errors {
            eprintln!("  [partial-error] {err}");
        }
    }

    Ok(ExitCode::SUCCESS)
}
