use std::path::Path;

use anyhow::Result;
use oxi_prism_adapters::clock::SystemClock;
use oxi_prism_adapters::report::generate_report_async;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::report::{PrismReport, ReportOptions};

use crate::cli::load_inputs;
use crate::runtime;

/// Freshness is judged against the wall clock (or an explicit override), never against the
/// newest observed sample: a frozen telemetry pipeline must turn stale, not stay green.
pub fn execute_report(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    now_unix_secs: Option<u64>,
) -> Result<PrismReport> {
    let now = now_unix_secs.unwrap_or_else(SystemClock::current_unix_secs);
    let options = ReportOptions {
        reference_time_unix_secs: Some(i64::try_from(now)?),
        ..ReportOptions::default()
    };
    Ok(runtime::try_block_on(generate_report_async(
        config,
        inventory,
        &[],
        &options,
    ))??)
}

pub fn run_report_command(
    config_path: &Path,
    inventory_path: Option<&Path>,
    now_unix_secs: Option<u64>,
    as_json: bool,
) -> Result<()> {
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));
    let report = execute_report(&config, inventory.as_ref(), now_unix_secs)?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "project={} env={} status={:?} scrub={} hosts={} oo_health={:?} streams={} alerts={}/{} dashboards={} sentry_enabled={} sentry_unresolved={} probes=fresh:{}/failing:{}/stale:{}/missing:{}/sleeping:{}/unknown:{}/disabled:{}",
            report.project_id,
            report.environment,
            report.status,
            report.scrub_profile.as_str(),
            report.hosts.len(),
            report.openobserve.health,
            report.openobserve.stream_count,
            report.openobserve.enabled_alert_count,
            report.openobserve.alert_count,
            report.openobserve.dashboard_count,
            report.sentry.enabled,
            report.sentry.unresolved_issue_count,
            report.probe_freshness.fresh,
            report.probe_freshness.failing,
            report.probe_freshness.stale,
            report.probe_freshness.missing,
            report.probe_freshness.sleeping,
            report.probe_freshness.unknown,
            report.probe_freshness.disabled,
        );
        for err in &report.openobserve.errors {
            println!("  [openobserve] {err}");
        }
        for err in &report.sentry.errors {
            println!("  [sentry] {err}");
        }
    }

    Ok(())
}
