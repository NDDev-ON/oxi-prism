use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use oxi_prism_adapters::alert_bridge::AsyncAlertBridge;
use oxi_prism_adapters::fs::load_prism_config;
use oxi_prism_adapters::openobserve::AsyncOpenObserveClient;
use oxi_prism_adapters::sentry_read::AsyncSentryReadClient;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::scrub::Scrubber;

use crate::runtime;

const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STOP_FILE_ENV: &str = "PRISM_ALERT_BRIDGE_STOP_FILE";

pub fn run_alert_bridge_command(
    config_path: &Path,
    state_override: Option<&Path>,
    once: bool,
    as_json: bool,
) -> Result<ExitCode> {
    let config = load_prism_config(config_path)
        .with_context(|| format!("load prism config '{}'", config_path.display()))?;
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));

    if !config.modules.alert_bridge.enabled {
        bail!("alert_bridge module is disabled in prism.toml");
    }

    let _telemetry = oxi_prism_adapters::telemetry::init(&offline_telemetry_config(
        "oxi-prism-alert-bridge",
        &config.scrub,
    ));

    let mut bridge = AsyncAlertBridge::load(&config, state_override)
        .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?;

    let sentry_client = if config.modules.alert_bridge.sources.sentry.enabled {
        Some(
            AsyncSentryReadClient::from_prism_config(&config)
                .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?,
        )
    } else {
        None
    };

    let openobserve_client = if config.modules.alert_bridge.sources.openobserve_health {
        Some(
            AsyncOpenObserveClient::from_prism_config(&config)
                .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?,
        )
    } else {
        None
    };

    if once {
        let report = runtime::try_block_on(bridge.run_cycle(
            sentry_client.as_ref(),
            openobserve_client.as_ref(),
            |k| std::env::var(k).ok(),
        ))?
        .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?;

        if as_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            for line in &report.stdout_events {
                println!("{line}");
            }
            if report.stdout_events.is_empty() {
                println!(
                    "alert_bridge ok={} observed={} pushed_obs={} pushed_res={} pending={} host_alerts={} webhook_events={} sentry_events={}",
                    report.ok,
                    report.observed_unresolved,
                    report.pushed_observations,
                    report.pushed_resolutions,
                    report.pending_count,
                    report.host_alerts,
                    report.webhook_events,
                    report.sentry_events
                );
            }
        }

        if report.ok {
            return Ok(ExitCode::SUCCESS);
        }
        for err in &report.errors {
            eprintln!("alert_bridge error: {}", scrubber.scrub_text(err));
        }
        return Ok(ExitCode::FAILURE);
    }

    let stop = Arc::new(AtomicBool::new(false));
    register_shutdown_signals(&stop)?;
    let stop_file = std::env::var(STOP_FILE_ENV).ok();
    let interval = Duration::from_secs(config.modules.alert_bridge.interval_seconds.max(10));

    loop {
        if stop.load(Ordering::Acquire) || stop_file_exists(stop_file.as_deref()) {
            break;
        }
        match runtime::try_block_on(bridge.run_cycle(
            sentry_client.as_ref(),
            openobserve_client.as_ref(),
            |k| std::env::var(k).ok(),
        )) {
            Ok(Ok(report)) => {
                if as_json {
                    println!("{}", serde_json::to_string(&report)?);
                } else {
                    for line in &report.stdout_events {
                        println!("{line}");
                    }
                }
                for err in &report.errors {
                    eprintln!("alert_bridge cycle error: {}", scrubber.scrub_text(err));
                }
            }
            Ok(Err(err)) => {
                eprintln!(
                    "alert_bridge cycle failed: {}",
                    scrubber.scrub_text(&err.to_string())
                );
            }
            Err(err) => {
                eprintln!(
                    "alert_bridge runtime failed: {}",
                    scrubber.scrub_text(&err.to_string())
                );
            }
        }

        let deadline = Instant::now() + interval;
        while Instant::now() < deadline {
            if stop.load(Ordering::Acquire) || stop_file_exists(stop_file.as_deref()) {
                break;
            }
            std::thread::sleep(SIGNAL_POLL_INTERVAL);
        }
    }

    eprintln!("oxi-prism alert-bridge received shutdown signal; exiting cleanly");
    Ok(ExitCode::SUCCESS)
}

fn stop_file_exists(path: Option<&str>) -> bool {
    path.is_some_and(|p| !p.trim().is_empty() && Path::new(p.trim()).exists())
}

#[cfg(unix)]
fn register_shutdown_signals(stop: &Arc<AtomicBool>) -> Result<()> {
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(stop))
        .context("register SIGTERM handler")?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(stop))
        .context("register SIGINT handler")?;
    Ok(())
}

#[cfg(not(unix))]
fn register_shutdown_signals(_stop: &Arc<AtomicBool>) -> Result<()> {
    Ok(())
}
