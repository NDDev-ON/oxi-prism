use std::path::Path;

use anyhow::Result;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::dashboard::{DashboardRenderOutput, render_dashboard};
use oxi_prism_core::inventory::InventoryDocument;

use crate::cli::load_inputs;

pub fn execute_dashboard_render(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
) -> Result<DashboardRenderOutput> {
    Ok(render_dashboard(config, inventory)?)
}

pub fn run_dashboard_render_command(
    config_path: &Path,
    inventory_path: Option<&Path>,
    as_json: bool,
) -> Result<()> {
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));
    let rendered = execute_dashboard_render(&config, inventory.as_ref())?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&rendered)?);
    } else {
        let panel_count: usize = rendered.dashboard.tabs.iter().map(|t| t.panels.len()).sum();
        println!(
            "project={} env={} org={} dashboard_id={} panels={} hosts={} live_import={}",
            rendered.project_id,
            rendered.environment,
            rendered.org,
            rendered.dashboard.dashboard_id,
            panel_count,
            rendered.hosts.len(),
            rendered.live_import_enabled
        );
    }

    Ok(())
}
