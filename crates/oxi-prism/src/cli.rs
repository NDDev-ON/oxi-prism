use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use oxi_prism_adapters::fs::{load_inventory, load_prism_config};
use oxi_prism_adapters::secrets::probe_secret_with_env;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::doctor::run_doctor_with_secrets;
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::probe::generate_probe_plan;

use crate::alert_bridge;
use crate::correlate;
use crate::dashboard;
use crate::deploy_watch::{self, DeployWatchCliArgs};
use crate::digest::{self, DigestCliArgs};
use crate::mcp;
use crate::report;
use crate::serve;

#[derive(Debug, Parser)]
#[command(
    name = "oxi-prism",
    version,
    about = "Standalone pure-Rust modular observability control plane"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run deterministic offline configuration, endpoint, and inventory diagnostics.
    Doctor {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Generate the deterministic zero-cost probe plan for active modules.
    ProbePlan {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Generate a deterministic, secret-free observability and probe freshness report.
    Report {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        /// Deterministic clock override for testing and auditing (freshness is judged against now).
        #[arg(long)]
        now_unix_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Render or deliver the daily Telegram morning digest (`--preview` and `--json` are side-effect-free).
    Digest {
        #[arg(
            long,
            env = "PRISM_CONFIG",
            default_value = "/etc/oxi-prism/prism.toml"
        )]
        config: PathBuf,
        #[arg(long, env = "PRISM_INVENTORY")]
        inventory: Option<PathBuf>,
        /// Preview the morning digest without sending or mutating the ledger.
        #[arg(long)]
        preview: bool,
        /// Deliver the digest via `[modules.telegram]` with atomic UTC-day ledger deduplication.
        #[arg(long)]
        send: bool,
        /// Deterministic clock override for testing and auditing.
        #[arg(long)]
        now_unix_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Correlate read-only Sentry issues/events with OpenObserve log telemetry in memory.
    Correlate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long)]
        trace: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=3600))]
        window_seconds: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Summarize correlated cross-signal incidents across Sentry and OpenObserve.
    Incidents {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(60..=3600))]
        window_seconds: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Evaluate deploy-watch v2 (active smoke probes + bounded OpenObserve SQL + optional Sentry).
    DeployWatch {
        #[arg(
            long,
            env = "PRISM_CONFIG",
            default_value = "/etc/oxi-prism/prism.toml"
        )]
        config: PathBuf,
        #[arg(long, env = "PRISM_INVENTORY")]
        inventory: Option<PathBuf>,
        #[arg(long)]
        service: String,
        #[arg(long)]
        deployment_id: Option<String>,
        #[arg(long)]
        environment: Option<String>,
        #[arg(long)]
        slot: Option<String>,
        #[arg(long)]
        release_digest: Option<String>,
        #[arg(long)]
        cutover_us: Option<i64>,
        #[arg(long)]
        observation_end_us: Option<i64>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(10..=3600))]
        window_seconds: Option<u64>,
        #[arg(long)]
        max_5xx_rate: Option<f64>,
        #[arg(long)]
        max_sentry_events: Option<u64>,
        /// Deterministic clock override for testing and auditing.
        #[arg(long)]
        now_unix_secs: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Run the separate consumer-neutral alert bridge with dedicated write credentials.
    AlertBridge {
        #[arg(
            long,
            env = "PRISM_CONFIG",
            default_value = "/etc/oxi-prism/prism.toml"
        )]
        config: PathBuf,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        once: bool,
        #[arg(long)]
        json: bool,
    },
    /// Render deterministic observability dashboard definitions (pure output, zero live import).
    Dashboard {
        #[command(subcommand)]
        command: DashboardCommand,
    },
    /// Run the read-only Model Context Protocol server.
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
    },
    /// Run the native Rust daemon entrypoint (no shell wrapper).
    Serve {
        #[arg(
            long,
            env = "PRISM_CONFIG",
            default_value = "/etc/oxi-prism/prism.toml"
        )]
        config: PathBuf,
        #[arg(long, env = "PRISM_INVENTORY")]
        inventory: Option<PathBuf>,
        /// Optional loopback-only bind address for the HTTP server.
        #[arg(long)]
        http_bind: Option<String>,
        /// Validate configuration, run one probe cycle, emit readiness state, and exit cleanly.
        #[arg(long)]
        once: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DashboardCommand {
    /// Render deterministic OpenObserve dashboard JSON without live import.
    Render {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Serve strictly read-only MCP JSON-RPC 2.0 over stdio.
    Serve {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        inventory: Option<PathBuf>,
        #[arg(long)]
        stdio: bool,
    },
}

pub fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Command::Doctor {
            config,
            inventory,
            json: as_json,
        } => {
            cmd_doctor(&config, inventory.as_deref(), as_json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::ProbePlan {
            config,
            inventory,
            json: as_json,
        } => {
            cmd_probe_plan(&config, inventory.as_deref(), as_json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Report {
            config,
            inventory,
            now_unix_secs,
            json: as_json,
        } => {
            report::run_report_command(&config, inventory.as_deref(), now_unix_secs, as_json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Digest {
            config,
            inventory,
            preview,
            send,
            now_unix_secs,
            json: as_json,
        } => digest::run_digest_command(DigestCliArgs {
            config_path: &config,
            inventory_path: inventory.as_deref(),
            preview,
            send,
            now_unix_secs,
            as_json,
        }),
        Command::Correlate {
            config,
            inventory,
            trace,
            window_seconds,
            json: as_json,
        } => correlate::run_correlate_command(
            &config,
            inventory.as_deref(),
            trace,
            window_seconds,
            as_json,
        ),
        Command::Incidents {
            config,
            inventory,
            window_seconds,
            json: as_json,
        } => correlate::run_correlate_command(
            &config,
            inventory.as_deref(),
            None,
            window_seconds,
            as_json,
        ),
        Command::DeployWatch {
            config,
            inventory,
            service,
            deployment_id,
            environment,
            slot,
            release_digest,
            cutover_us,
            observation_end_us,
            window_seconds,
            max_5xx_rate,
            max_sentry_events,
            now_unix_secs,
            json: as_json,
        } => deploy_watch::run_deploy_watch_command(DeployWatchCliArgs {
            config_path: &config,
            inventory_path: inventory.as_deref(),
            service,
            deployment_id,
            environment,
            slot,
            release_digest,
            cutover_us,
            observation_end_us,
            window_seconds,
            max_5xx_rate,
            max_sentry_events,
            now_unix_secs,
            as_json,
        }),
        Command::AlertBridge {
            config,
            state,
            once,
            json: as_json,
        } => alert_bridge::run_alert_bridge_command(&config, state.as_deref(), once, as_json),
        Command::Dashboard { command } => match command {
            DashboardCommand::Render {
                config,
                inventory,
                json: as_json,
            } => {
                dashboard::run_dashboard_render_command(&config, inventory.as_deref(), as_json)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Mcp { command } => match command {
            McpCommand::Serve {
                config,
                inventory,
                stdio,
            } => {
                cmd_mcp_serve(&config, inventory.as_deref(), stdio)?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Serve {
            config,
            inventory,
            http_bind,
            once,
            json: as_json,
        } => {
            serve::run_serve_command(
                &config,
                inventory.as_deref(),
                http_bind.as_deref(),
                once,
                as_json,
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

pub(crate) fn load_inputs(
    config_path: &Path,
    inventory_path: Option<&Path>,
) -> Result<(PrismConfig, Option<InventoryDocument>)> {
    let config = load_prism_config(config_path)
        .with_context(|| format!("load prism config '{}'", config_path.display()))?;
    let inventory = match inventory_path {
        Some(path) => Some(
            load_inventory(path).with_context(|| format!("load inventory '{}'", path.display()))?,
        ),
        None => None,
    };
    Ok((config, inventory))
}

fn cmd_doctor(config_path: &Path, inventory_path: Option<&Path>, as_json: bool) -> Result<()> {
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));
    let env_lookup = |k: &str| std::env::var(k).ok();
    let report = run_doctor_with_secrets(&config, inventory.as_ref(), &[], |src| {
        probe_secret_with_env(src, &env_lookup)
    })?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "project={} env={} status={:?} scrub={} active_modules={} hosts={} probes={}",
            report.project_id,
            report.environment,
            report.status,
            report.scrub_profile.as_str(),
            report.active_modules.len(),
            report.host_count,
            report.planned_probe_count
        );
        for check in &report.checks {
            println!("  [{}] {}: {}", check.status, check.id, check.detail);
        }
    }
    Ok(())
}

fn cmd_probe_plan(config_path: &Path, inventory_path: Option<&Path>, as_json: bool) -> Result<()> {
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));
    let plan = generate_probe_plan(&config, inventory.as_ref(), &[])?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&plan)?);
    } else {
        println!(
            "project={} active_modules={} hosts={} planned_probes={} skipped_disabled={}",
            plan.project_id,
            plan.active_modules.len(),
            plan.hosts.len(),
            plan.probes.len(),
            plan.skipped_disabled_probe_count
        );
        for probe in &plan.probes {
            println!(
                "  [{}] host={} id={} kind={:?} target={} interval={}s",
                probe.module,
                probe.host_id,
                probe.probe_id,
                probe.kind,
                probe.target,
                probe.interval_seconds
            );
        }
    }
    Ok(())
}

fn cmd_mcp_serve(config_path: &Path, inventory_path: Option<&Path>, stdio: bool) -> Result<()> {
    if !stdio {
        bail!("oxi-prism mcp serve currently requires --stdio");
    }
    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let _telemetry = oxi_prism_adapters::telemetry::init(&offline_telemetry_config(
        "oxi-prism-mcp",
        &config.scrub,
    ));
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    mcp::serve_stdio(&config, inventory.as_ref(), stdin.lock(), &mut out)
}
