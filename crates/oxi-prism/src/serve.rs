use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use oxi_prism_adapters::alert_bridge::AsyncAlertBridge;
use oxi_prism_adapters::clock::SystemClock;
use oxi_prism_adapters::openobserve::AsyncOpenObserveClient;
use oxi_prism_adapters::probes::execute_planned_probe;
use oxi_prism_adapters::secrets::load_secret_with_env;
use oxi_prism_adapters::sentry_read::AsyncSentryReadClient;
use oxi_prism_adapters::telemetry::{
    ProbeMetricsRecorder, ProbeTelemetryRecord, emit_scrubbed_probe_telemetry,
};
use oxi_prism_adapters::telemetry_bridge::telemetry_config_from_prism;
use oxi_prism_core::alert_bridge::build_stable_alert_fingerprint;
use oxi_prism_core::config::{PrismConfig, validate_http_bind};
use oxi_prism_core::probe::{
    PlannedProbe, ProbeExecutionScope, ProbeKind, effective_local_host_id,
    generate_local_serve_plan,
};
use oxi_prism_core::scrub::Scrubber;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cli::load_inputs;
use crate::http::{self, EnvLookup, RuntimeHealthState, SharedAlertBridge, SharedRuntimeHealth};
use crate::runtime;

const SIGNAL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const ALERT_BRIDGE_STOP_FILE_ENV: &str = "PRISM_ALERT_BRIDGE_STOP_FILE";
const PROBE_ALERT_QUEUE_CAPACITY: usize = 64;
const PROBE_ALERT_COOLDOWN: Duration = Duration::from_secs(300);
const MAX_COOLDOWN_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeExecutionResult {
    pub module: oxi_prism_core::modules::ModuleId,
    pub host_id: String,
    pub probe_id: String,
    pub kind: ProbeKind,
    pub ok: bool,
    pub executed: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCycleSummary {
    pub executed_probes: usize,
    pub passed_probes: usize,
    pub failed_probes: usize,
    pub skipped_probes: usize,
    pub results: Vec<ProbeExecutionResult>,
}

pub fn run_serve_command(
    config_path: &Path,
    inventory_path: Option<&Path>,
    http_bind_override: Option<&str>,
    once: bool,
    as_json: bool,
) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    if !once {
        register_shutdown_signals(&stop)?;
    }

    let (config, inventory) = load_inputs(config_path, inventory_path)?;
    let scrubber = config.scrubber()?;
    let plan = generate_local_serve_plan(&config, inventory.as_ref(), &[])?;
    let local_host_id = effective_local_host_id(&config, inventory.as_ref()).map(str::to_string);

    let effective_http_bind = http_bind_override.or(config.runtime.http_bind.as_deref());
    if let Some(bind) = effective_http_bind {
        let _ = validate_http_bind("http_bind", bind)?;
    }

    let sentry_dsn = if !once {
        resolve_serve_sentry_dsn(&config, |var| std::env::var(var).ok())
            .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?
    } else {
        None
    };

    let telemetry_cfg = telemetry_config_from_prism(&config, !once, sentry_dsn);
    let telemetry_guard = oxi_prism_adapters::telemetry::init(&telemetry_cfg);

    let shared_alert_bridge: Option<SharedAlertBridge> =
        if !once && config.modules.alert_bridge.enabled {
            let bridge = AsyncAlertBridge::load(&config, None)
                .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?;
            Some(Arc::new(tokio::sync::Mutex::new(bridge)))
        } else {
            None
        };

    let alert_bridge_poll_clients = if shared_alert_bridge.is_some() {
        let sources = &config.modules.alert_bridge.sources;
        let has_polling_sources =
            sources.sentry.enabled || sources.openobserve_health || sources.host.enabled;
        if has_polling_sources {
            let sentry_client = if sources.sentry.enabled {
                Some(
                    AsyncSentryReadClient::from_prism_config(&config)
                        .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?,
                )
            } else {
                None
            };
            let openobserve_client = if sources.openobserve_health {
                Some(
                    AsyncOpenObserveClient::from_prism_config(&config)
                        .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?,
                )
            } else {
                None
            };
            Some((sentry_client, openobserve_client))
        } else {
            None
        }
    } else {
        None
    };

    let runtime_health: SharedRuntimeHealth = Arc::new(Mutex::new(RuntimeHealthState::default()));

    let http_server = if !once {
        match effective_http_bind {
            Some(bind) => Some(http::start_loopback_http_with_health(
                bind,
                Arc::new(config.clone()),
                inventory.clone().map(Arc::new),
                Arc::clone(&stop),
                shared_alert_bridge.clone(),
                Some(Arc::clone(&runtime_health)),
            )?),
            None => None,
        }
    } else {
        None
    };
    let bound_http_addr = http_server.as_ref().map(|s| s.local_addr().to_string());

    let alert_bridge_handle: Option<JoinHandle<()>> =
        if let (Some(bridge), Some((sentry_client, openobserve_client))) =
            (shared_alert_bridge.as_ref(), alert_bridge_poll_clients)
        {
            let bridge_bg = Arc::clone(bridge);
            let stop_bg = Arc::clone(&stop);
            let scrubber_bg = scrubber.clone();
            let health_bg = Arc::clone(&runtime_health);
            let interval =
                Duration::from_secs(config.modules.alert_bridge.interval_seconds.max(10));
            let stop_file = std::env::var(ALERT_BRIDGE_STOP_FILE_ENV).ok();
            let handle = match thread::Builder::new()
                .name("oxi-prism-alert-bridge-loop".to_string())
                .spawn(move || {
                    run_serve_alert_bridge_loop(AlertBridgeLoopConfig {
                        bridge: bridge_bg,
                        sentry_client,
                        openobserve_client,
                        scrubber: scrubber_bg,
                        interval,
                        stop: stop_bg,
                        stop_file,
                        runtime_health: health_bg,
                    });
                }) {
                Ok(handle) => handle,
                Err(err) => {
                    stop.store(true, Ordering::Release);
                    if let Some(server) = http_server {
                        server.join();
                    }
                    return Err(err).context("spawn serve alert-bridge background loop");
                }
            };
            Some(handle)
        } else {
            None
        };

    let probe_alert_dispatcher: Option<ProbeAlertDispatcher> = if let Some(bridge) =
        shared_alert_bridge.as_ref()
    {
        match ProbeAlertDispatcher::start(Arc::clone(bridge), scrubber.clone(), Arc::clone(&stop)) {
            Ok(dispatcher) => Some(dispatcher),
            Err(err) => {
                stop.store(true, Ordering::Release);
                if let Some(server) = http_server {
                    server.join();
                }
                if let Some(handle) = alert_bridge_handle {
                    let _ = handle.join();
                }
                return Err(err).context("spawn serve probe alert dispatcher");
            }
        }
    } else {
        None
    };

    let initial_cycle = run_probe_cycle_with_metrics(
        &config,
        local_host_id.as_deref(),
        &plan.probes,
        &scrubber,
        telemetry_guard.probe_metrics(),
        &stop,
    );
    for result in &initial_cycle.results {
        if result.executed {
            record_probe_visibility(
                result,
                &scrubber,
                &runtime_health,
                if !once {
                    probe_alert_dispatcher.as_ref()
                } else {
                    None
                },
            );
        }
    }
    if !once {
        telemetry_guard.force_flush_metrics();
    }
    let summary = json!({
        "status": "ready",
        "project_id": plan.project_id,
        "local_host_id": local_host_id,
        "http_bind": bound_http_addr,
        "alert_bridge_active": shared_alert_bridge.is_some(),
        "active_modules": plan.active_modules,
        "planned_probes": plan.probes.len(),
        "once": once,
        "telemetry": {
            "otlp_active": telemetry_guard.otlp_active(),
            "otlp_metrics_active": telemetry_guard.otlp_metrics_active(),
            "sentry_active": telemetry_guard.sentry_active(),
            "scrub_profile": telemetry_guard.scrub_profile().as_str()
        },
        "cycle": initial_cycle
    });

    if once {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            eprintln!("oxi-prism serve --once ready: {summary}");
        }
        return Ok(());
    }

    eprintln!("oxi-prism serve running: {summary}");

    let mut schedule: Vec<(PlannedProbe, Instant)> = plan
        .probes
        .into_iter()
        .map(|probe| {
            let next_run = Instant::now() + Duration::from_secs(probe.interval_seconds);
            (probe, next_run)
        })
        .collect();

    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        for (probe, next_run) in &mut schedule {
            if stop.load(Ordering::Acquire) {
                break;
            }
            if now >= *next_run {
                let result = execute_single_probe_with_metrics(
                    &config.project.id,
                    local_host_id.as_deref(),
                    probe,
                    &scrubber,
                    telemetry_guard.probe_metrics(),
                );
                if result.executed {
                    record_probe_visibility(
                        &result,
                        &scrubber,
                        &runtime_health,
                        probe_alert_dispatcher.as_ref(),
                    );
                }
                *next_run = Instant::now() + Duration::from_secs(probe.interval_seconds);
            }
        }
        if stop.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(SIGNAL_POLL_INTERVAL);
    }

    if let Some(dispatcher) = probe_alert_dispatcher {
        dispatcher.shutdown();
    }
    if let Some(server) = http_server {
        server.join();
    }
    if let Some(handle) = alert_bridge_handle {
        let _ = handle.join();
    }
    tracing::info!(
        project_id = config.project.id.as_str(),
        "oxi-prism serve shutting down cleanly"
    );
    drop(telemetry_guard);
    eprintln!("oxi-prism serve received shutdown signal; exiting cleanly");
    Ok(())
}

pub fn resolve_serve_sentry_dsn<F>(config: &PrismConfig, env_lookup: F) -> Result<Option<String>>
where
    F: Fn(&str) -> Option<String>,
{
    let sentry_outbound_enabled =
        config.modules.sentry.enabled && config.modules.sentry.mode.as_deref() != Some("readonly");
    if !sentry_outbound_enabled {
        return Ok(None);
    }
    let Some(source) = config.modules.sentry.secret_source()? else {
        return Ok(None);
    };
    if env_lookup(source.env_var()).is_none() {
        return Ok(None);
    }
    let secret = load_secret_with_env(&source, &env_lookup)?;
    Ok(Some(secret.expose().to_string()))
}

struct PendingProbeAlert {
    signature: String,
    row: Value,
    now_unix_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeAlertEnqueueStatus {
    Enqueued,
    CooldownSkipped,
    QueueFull,
    Closed,
}

/// Bounded, non-blocking dispatcher that decouples probe failure alert delivery from the
/// single-threaded probe scheduler loop and enforces a per-signature cooldown so a downed or
/// slow sink can never stall probe scheduling or `/healthz` updates.
struct ProbeAlertDispatcher {
    tx: tokio::sync::mpsc::Sender<PendingProbeAlert>,
    cooldowns: Mutex<BTreeMap<String, Instant>>,
    cooldown: Duration,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProbeAlertDispatcher {
    fn start(bridge: SharedAlertBridge, scrubber: Scrubber, stop: Arc<AtomicBool>) -> Result<Self> {
        Self::start_with_config(
            bridge,
            scrubber,
            stop,
            PROBE_ALERT_QUEUE_CAPACITY,
            PROBE_ALERT_COOLDOWN,
            Arc::new(|k| std::env::var(k).ok()),
        )
    }

    fn start_with_config(
        bridge: SharedAlertBridge,
        scrubber: Scrubber,
        stop: Arc<AtomicBool>,
        capacity: usize,
        cooldown: Duration,
        env_lookup: EnvLookup,
    ) -> Result<Self> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<PendingProbeAlert>(capacity.max(1));
        let task = runtime::try_spawn(async move {
            while let Some(item) = rx.recv().await {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut guard = bridge.lock().await;
                if let Err(err) = guard
                    .deliver_received_rows(vec![item.row], item.now_unix_secs, |k| (env_lookup)(k))
                    .await
                {
                    eprintln!(
                        "probe alert delivery failed ({}): {}",
                        scrubber.scrub_text(&item.signature),
                        scrubber.scrub_text(&err.to_string())
                    );
                }
            }
        })?;
        Ok(Self {
            tx,
            cooldowns: Mutex::new(BTreeMap::new()),
            cooldown,
            task: Some(task),
        })
    }

    fn enqueue(
        &self,
        signature: String,
        row: Value,
        now_unix_secs: u64,
    ) -> ProbeAlertEnqueueStatus {
        let now = Instant::now();
        if let Ok(mut map) = self.cooldowns.lock() {
            if map.len() > MAX_COOLDOWN_ENTRIES {
                map.retain(|_, last| now.saturating_duration_since(*last) < self.cooldown);
            }
            if map
                .get(&signature)
                .is_some_and(|last| now.saturating_duration_since(*last) < self.cooldown)
            {
                return ProbeAlertEnqueueStatus::CooldownSkipped;
            }
            match self.tx.try_send(PendingProbeAlert {
                signature: signature.clone(),
                row,
                now_unix_secs,
            }) {
                Ok(()) => {
                    map.insert(signature, now);
                    ProbeAlertEnqueueStatus::Enqueued
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    ProbeAlertEnqueueStatus::QueueFull
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    ProbeAlertEnqueueStatus::Closed
                }
            }
        } else {
            match self.tx.try_send(PendingProbeAlert {
                signature,
                row,
                now_unix_secs,
            }) {
                Ok(()) => ProbeAlertEnqueueStatus::Enqueued,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    ProbeAlertEnqueueStatus::QueueFull
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    ProbeAlertEnqueueStatus::Closed
                }
            }
        }
    }

    fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for ProbeAlertDispatcher {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn record_probe_visibility(
    result: &ProbeExecutionResult,
    scrubber: &Scrubber,
    runtime_health: &SharedRuntimeHealth,
    probe_alert_dispatcher: Option<&ProbeAlertDispatcher>,
) {
    if !result.executed {
        return;
    }

    let now = SystemClock::current_unix_secs();
    let consecutive_failures = if let Ok(mut guard) = runtime_health.lock() {
        guard.record_probe_result(
            &result.host_id,
            &result.probe_id,
            result.ok,
            &result.detail,
            now,
        )
    } else if result.ok {
        0
    } else {
        1
    };

    if result.ok {
        return;
    }

    let kind_label = probe_kind_str(result.kind);
    let scrubbed_detail = scrubber.scrub_text(&result.detail);
    let err_log = json!({
        "timestamp": now,
        "severity": "ERROR",
        "event.name": "prism.probe.failed",
        "host_id": scrubber.scrub_text(&result.host_id),
        "probe_id": scrubber.scrub_text(&result.probe_id),
        "probe_kind": kind_label,
        "consecutive_failures": consecutive_failures,
        "detail": scrubbed_detail,
        "message": format!(
            "probe execution failed: host={} probe={} kind={} consecutive_failures={} detail={}",
            scrubber.scrub_text(&result.host_id),
            scrubber.scrub_text(&result.probe_id),
            kind_label,
            consecutive_failures,
            scrubbed_detail
        ),
    });
    eprintln!("{err_log}");

    if let Some(dispatcher) = probe_alert_dispatcher {
        let mut row = json!({
            "timestamp": now,
            "severity": "ERROR",
            "event.name": "prism.probe.failed",
            "host.name": scrubber.scrub_text(&result.host_id),
            "probe_id": scrubber.scrub_text(&result.probe_id),
            "probe_kind": kind_label,
            "consecutive_failures": consecutive_failures,
            "message": format!(
                "Probe '{}' ({}) failed on {} ({} consecutive): {}",
                scrubber.scrub_text(&result.probe_id),
                kind_label,
                scrubber.scrub_text(&result.host_id),
                consecutive_failures,
                scrubbed_detail
            ),
        });
        let fp = build_stable_alert_fingerprint(&row, &result.host_id, scrubber);
        let sig = format!("probe-failed:{}", fp.join("|"));
        if let Some(obj) = row.as_object_mut() {
            obj.insert("signature".to_string(), Value::String(sig.clone()));
            obj.insert(
                "fingerprint".to_string(),
                Value::Array(fp.into_iter().map(Value::String).collect()),
            );
        }
        match dispatcher.enqueue(sig, row, now) {
            ProbeAlertEnqueueStatus::Enqueued
            | ProbeAlertEnqueueStatus::CooldownSkipped
            | ProbeAlertEnqueueStatus::Closed => {}
            ProbeAlertEnqueueStatus::QueueFull => {
                eprintln!(
                    "probe alert queue full; dropping alert for {}:{}",
                    scrubber.scrub_text(&result.host_id),
                    scrubber.scrub_text(&result.probe_id),
                );
            }
        }
    }
}

struct AlertBridgeLoopConfig {
    bridge: SharedAlertBridge,
    sentry_client: Option<AsyncSentryReadClient>,
    openobserve_client: Option<AsyncOpenObserveClient>,
    scrubber: Scrubber,
    interval: Duration,
    stop: Arc<AtomicBool>,
    stop_file: Option<String>,
    runtime_health: SharedRuntimeHealth,
}

fn run_serve_alert_bridge_loop(cfg: AlertBridgeLoopConfig) {
    let AlertBridgeLoopConfig {
        bridge,
        sentry_client,
        openobserve_client,
        scrubber,
        interval,
        stop,
        stop_file,
        runtime_health,
    } = cfg;
    while !stop.load(Ordering::Acquire) && !alert_bridge_stop_file_exists(stop_file.as_deref()) {
        let cycle_res = runtime::try_block_on(async {
            let mut guard = bridge.lock().await;
            guard
                .run_cycle(sentry_client.as_ref(), openobserve_client.as_ref(), |k| {
                    std::env::var(k).ok()
                })
                .await
        });

        match cycle_res {
            Ok(Ok(report)) => {
                if let Ok(mut health) = runtime_health.lock() {
                    health.record_alert_bridge_cycle(report.ok, report.errors.clone());
                }
                for line in &report.stdout_events {
                    println!("{line}");
                }
                for err in &report.errors {
                    eprintln!("alert_bridge cycle error: {}", scrubber.scrub_text(err));
                }
            }
            Ok(Err(err)) => {
                let msg = scrubber.scrub_text(&err.to_string());
                if let Ok(mut health) = runtime_health.lock() {
                    health.record_alert_bridge_cycle(false, vec![msg.clone()]);
                }
                eprintln!("alert_bridge cycle failed: {msg}");
            }
            Err(err) => {
                let msg = scrubber.scrub_text(&err.to_string());
                if let Ok(mut health) = runtime_health.lock() {
                    health.record_alert_bridge_cycle(false, vec![msg.clone()]);
                }
                eprintln!("alert_bridge runtime failed: {msg}");
            }
        }

        let deadline = Instant::now() + interval;
        while Instant::now() < deadline {
            if stop.load(Ordering::Acquire) || alert_bridge_stop_file_exists(stop_file.as_deref()) {
                break;
            }
            thread::sleep(SIGNAL_POLL_INTERVAL);
        }
    }
}

fn alert_bridge_stop_file_exists(path: Option<&str>) -> bool {
    path.is_some_and(|p| !p.trim().is_empty() && Path::new(p.trim()).exists())
}

pub fn run_probe_cycle(
    config: &PrismConfig,
    expected_local_host_id: Option<&str>,
    probes: &[PlannedProbe],
    scrubber: &Scrubber,
    stop: &AtomicBool,
) -> ProbeCycleSummary {
    run_probe_cycle_with_metrics(config, expected_local_host_id, probes, scrubber, None, stop)
}

pub fn run_probe_cycle_with_metrics(
    config: &PrismConfig,
    expected_local_host_id: Option<&str>,
    probes: &[PlannedProbe],
    scrubber: &Scrubber,
    metrics: Option<&ProbeMetricsRecorder>,
    stop: &AtomicBool,
) -> ProbeCycleSummary {
    let mut results = Vec::with_capacity(probes.len());
    let mut executed_probes = 0usize;
    let mut passed_probes = 0usize;
    let mut failed_probes = 0usize;
    let mut skipped_probes = 0usize;

    for probe in probes {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let outcome = execute_single_probe_with_metrics(
            &config.project.id,
            expected_local_host_id,
            probe,
            scrubber,
            metrics,
        );
        if outcome.executed {
            executed_probes += 1;
            if outcome.ok {
                passed_probes += 1;
            } else {
                failed_probes += 1;
            }
        } else if probe.kind.is_delegated() {
            skipped_probes += 1;
        } else {
            failed_probes += 1;
        }
        results.push(outcome);
    }

    ProbeCycleSummary {
        executed_probes,
        passed_probes,
        failed_probes,
        skipped_probes,
        results,
    }
}

pub fn execute_single_probe(
    project_id: &str,
    expected_local_host_id: Option<&str>,
    probe: &PlannedProbe,
    scrubber: &Scrubber,
) -> ProbeExecutionResult {
    execute_single_probe_with_metrics(project_id, expected_local_host_id, probe, scrubber, None)
}

pub fn execute_single_probe_with_metrics(
    project_id: &str,
    expected_local_host_id: Option<&str>,
    probe: &PlannedProbe,
    scrubber: &Scrubber,
    metrics: Option<&ProbeMetricsRecorder>,
) -> ProbeExecutionResult {
    let started = Instant::now();
    let (ok, executed, raw_detail) = if probe.kind.is_external_untrusted() {
        if probe.execution_scope != ProbeExecutionScope::ExternalUntrusted {
            (
                false,
                false,
                format!(
                    "refused to execute external probe '{}' with unexpected scope {:?}",
                    probe.probe_id, probe.execution_scope
                ),
            )
        } else {
            match runtime::try_block_on(execute_planned_probe(probe, scrubber)) {
                Ok(outcome) => (outcome.ok, outcome.executed, outcome.detail),
                Err(err) => (false, false, format!("async runtime error: {err}")),
            }
        }
    } else if probe.kind.is_local_builtin() {
        if probe.execution_scope != ProbeExecutionScope::LocalBuiltin {
            (
                false,
                false,
                format!(
                    "refused to execute nonlocal builtin probe '{}' for host '{}' (scope {:?})",
                    probe.probe_id, probe.host_id, probe.execution_scope
                ),
            )
        } else {
            match expected_local_host_id {
                Some(expected) if probe.host_id == expected => {
                    match runtime::try_block_on(execute_planned_probe(probe, scrubber)) {
                        Ok(outcome) => (outcome.ok, outcome.executed, outcome.detail),
                        Err(err) => (false, false, format!("async runtime error: {err}")),
                    }
                }
                Some(expected) => (
                    false,
                    false,
                    format!(
                        "refused to execute nonlocal builtin probe '{}' for host '{}' on local host '{expected}'",
                        probe.probe_id, probe.host_id
                    ),
                ),
                None => (
                    false,
                    false,
                    format!(
                        "refused to execute nonlocal builtin probe '{}' for host '{}' without verified local_host_id",
                        probe.probe_id, probe.host_id
                    ),
                ),
            }
        }
    } else if probe.kind == ProbeKind::Telemetry {
        (
            false,
            false,
            format!(
                "telemetry probe '{}' is evaluated from OpenObserve by report/digest (not executed locally)",
                probe.probe_id
            ),
        )
    } else {
        (
            false,
            false,
            format!(
                "delegated to external custom provider '{}' (not executed locally)",
                probe.provider
            ),
        )
    };
    let latency_ms = started.elapsed().as_millis() as u64;
    let detail = scrubber.scrub_text(&raw_detail);

    if executed {
        let kind_label = probe_kind_str(probe.kind);
        let record = ProbeTelemetryRecord {
            project_id,
            host_id: &probe.host_id,
            probe_id: &probe.probe_id,
            probe_kind: kind_label,
            ok,
            latency_ms,
            detail: &detail,
        };
        emit_scrubbed_probe_telemetry(scrubber, &record);
        if let Some(recorder) = metrics {
            recorder.record_probe_completion(&record);
        }
    } else if probe.kind.is_local_builtin() || probe.kind.is_external_untrusted() {
        let kind_label = probe_kind_str(probe.kind);
        let record = ProbeTelemetryRecord {
            project_id,
            host_id: &probe.host_id,
            probe_id: &probe.probe_id,
            probe_kind: kind_label,
            ok: false,
            latency_ms,
            detail: &detail,
        };
        emit_scrubbed_probe_telemetry(scrubber, &record);
    } else {
        tracing::debug!(
            project_id = project_id,
            host_id = probe.host_id.as_str(),
            probe_id = probe.probe_id.as_str(),
            provider = probe.provider.as_str(),
            detail = detail.as_str(),
            "skipping local execution and freshness metrics for delegated custom probe"
        );
    }

    ProbeExecutionResult {
        module: probe.module,
        host_id: probe.host_id.clone(),
        probe_id: probe.probe_id.clone(),
        kind: probe.kind,
        ok,
        executed,
        latency_ms,
        detail,
    }
}

const fn probe_kind_str(kind: ProbeKind) -> &'static str {
    match kind {
        ProbeKind::Filesystem => "filesystem",
        ProbeKind::Http => "http",
        ProbeKind::Tcp => "tcp",
        ProbeKind::SystemdStatus => "systemd_status",
        ProbeKind::Docker => "docker",
        ProbeKind::ExternalHttp => "external_http",
        ProbeKind::TlsCert => "tls_cert",
        ProbeKind::Telemetry => "telemetry",
        ProbeKind::Custom => "custom",
    }
}

#[cfg(unix)]
fn register_shutdown_signals(stop: &Arc<AtomicBool>) -> Result<()> {
    use anyhow::Context;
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

#[cfg(test)]
mod tests {
    use oxi_prism_core::modules::ModuleId;
    use oxi_prism_core::scrub::ScrubProfile;

    use super::*;

    fn sample_probe(kind: ProbeKind, target: &str) -> PlannedProbe {
        PlannedProbe {
            module: kind.required_module(),
            host_id: "node-1".to_string(),
            probe_id: "probe-1".to_string(),
            kind,
            target: target.to_string(),
            interval_seconds: 30,
            timeout_seconds: 2,
            provider: "builtin".to_string(),
            execution_scope: ProbeExecutionScope::LocalBuiltin,
            expected_status: None,
            expected_body_contains: None,
            min_cert_expiry_days: None,
            ca_cert_file_env: None,
        }
    }

    #[test]
    fn direct_library_calls_reject_leading_dash_and_invalid_probe_targets() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

        for bad_unit in ["-q", "--host=evil", "--property=ExecStart"] {
            let probe = sample_probe(ProbeKind::SystemdStatus, bad_unit);
            assert_eq!(probe.module, ModuleId::Systemd);
            let res = execute_single_probe("demo", Some("node-1"), &probe, &scrubber);
            assert!(!res.ok, "leading-dash unit '{bad_unit}' must fail closed");
            assert!(res.executed);
            assert!(
                res.detail.contains("must not start with '-'"),
                "detail={}",
                res.detail
            );
        }

        for invalid_unit in ["", "unit with space", "unit;id"] {
            let probe = sample_probe(ProbeKind::SystemdStatus, invalid_unit);
            let res = execute_single_probe("demo", Some("node-1"), &probe, &scrubber);
            assert!(!res.ok, "invalid unit '{invalid_unit}' must fail closed");
            assert!(res.executed);
            assert!(
                res.detail.contains("invalid unit characters"),
                "detail={}",
                res.detail
            );
        }

        for bad_container in ["-f", "--format={{.Config.Env}}", "--all"] {
            let probe = sample_probe(ProbeKind::Docker, bad_container);
            assert_eq!(probe.module, ModuleId::Docker);
            let res = execute_single_probe("demo", Some("node-1"), &probe, &scrubber);
            assert!(
                !res.ok,
                "leading-dash container '{bad_container}' must fail closed"
            );
            assert!(res.executed);
            assert!(
                res.detail.contains("must not start with '-'"),
                "detail={}",
                res.detail
            );
        }

        for invalid_container in ["", "bad container", "app;id"] {
            let probe = sample_probe(ProbeKind::Docker, invalid_container);
            let res = execute_single_probe("demo", Some("node-1"), &probe, &scrubber);
            assert!(
                !res.ok,
                "invalid container '{invalid_container}' must fail closed"
            );
            assert!(res.executed);
            assert!(
                res.detail.contains("invalid characters"),
                "detail={}",
                res.detail
            );
        }

        let mut remote_probe = sample_probe(ProbeKind::Filesystem, "/");
        remote_probe.host_id = "node-remote-1".to_string();
        remote_probe.execution_scope = ProbeExecutionScope::NonLocalBuiltin;
        let res = execute_single_probe("demo", Some("node-1"), &remote_probe, &scrubber);
        assert!(!res.ok, "nonlocal builtin probe must fail closed");
        assert!(!res.executed);
        assert!(
            res.detail.contains("nonlocal builtin probe"),
            "detail={}",
            res.detail
        );
    }

    #[test]
    fn execute_single_probe_fails_closed_on_scope_bypass_host_mismatch_or_missing_local_host() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

        // 1. Builtin Filesystem probe spoofed as CustomProvider must fail closed.
        let mut spoofed = sample_probe(ProbeKind::Filesystem, "/");
        spoofed.host_id = "node-remote-1".to_string();
        spoofed.provider = "custom".to_string();
        spoofed.execution_scope = ProbeExecutionScope::CustomProvider;
        let res = execute_single_probe("demo", Some("node-hub"), &spoofed, &scrubber);
        assert!(!res.ok);
        assert!(!res.executed);
        assert!(
            res.detail.contains("nonlocal builtin probe"),
            "{}",
            res.detail
        );

        // 2. Builtin Filesystem probe marked LocalBuiltin but with mismatched host_id must fail closed.
        let mut mismatched = sample_probe(ProbeKind::Filesystem, "/");
        mismatched.host_id = "node-remote-1".to_string();
        mismatched.execution_scope = ProbeExecutionScope::LocalBuiltin;
        let res = execute_single_probe("demo", Some("node-hub"), &mismatched, &scrubber);
        assert!(!res.ok);
        assert!(!res.executed);
        assert!(
            res.detail.contains("on local host 'node-hub'"),
            "{}",
            res.detail
        );

        // 3. Builtin Filesystem probe without verified expected_local_host_id must fail closed.
        let mut local_probe = sample_probe(ProbeKind::Filesystem, "/");
        local_probe.host_id = "node-hub".to_string();
        local_probe.execution_scope = ProbeExecutionScope::LocalBuiltin;
        let res = execute_single_probe("demo", None, &local_probe, &scrubber);
        assert!(!res.ok);
        assert!(!res.executed);
        assert!(
            res.detail.contains("without verified local_host_id"),
            "{}",
            res.detail
        );

        // 4. Matching local host + LocalBuiltin scope executes and succeeds.
        let ok_res = execute_single_probe("demo", Some("node-hub"), &local_probe, &scrubber);
        assert!(ok_res.ok, "detail={}", ok_res.detail);
        assert!(ok_res.executed);
    }

    #[test]
    fn custom_probe_stub_never_records_synthetic_ok_or_freshness_metrics() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        use oxi_prism_adapters::telemetry::{
            METRIC_PROBE_LAST_SUCCESS_TIMESTAMP_SECONDS, OTLP_SHUTDOWN_TIMEOUT,
            build_otlp_meter_provider,
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback OTLP metrics");
        let addr = listener.local_addr().expect("local addr");
        let (tx, rx) = mpsc::channel::<Vec<u8>>();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept OTLP metrics connection");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;

            loop {
                let n = stream.read(&mut chunk).expect("read OTLP metrics request");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&req_buf[..end]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && req_buf.len() >= end + content_length
                {
                    break;
                }
            }

            let response = "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
            let _ = tx.send(req_buf);
        });

        let cfg = PrismConfig::parse_toml(&format!(
            r#"
schema = 1
[project]
id = "custom-metrics-guard"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[modules.custom_probes]
enabled = true
[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "http://{addr}"
"#
        ))
        .unwrap();
        let mut tel_cfg = telemetry_config_from_prism(&cfg, true, None);
        tel_cfg.otlp_metrics_export_interval = Duration::from_secs(60);
        let tel_scrubber = Arc::new(tel_cfg.try_build_scrubber().expect("build tel scrubber"));
        let core_scrubber = cfg.scrubber().expect("build core scrubber");
        let provider = build_otlp_meter_provider(&tel_cfg, Arc::clone(&tel_scrubber))
            .expect("build meter provider")
            .expect("meter provider enabled");
        let recorder = ProbeMetricsRecorder::from_meter_provider_with_labels(
            &provider,
            Arc::clone(&tel_scrubber),
            tel_cfg.freshness_host_label.clone(),
            tel_cfg.freshness_probe_label.clone(),
        );

        let custom_probe = PlannedProbe {
            module: ModuleId::CustomProbes,
            host_id: "node-remote-custom".to_string(),
            probe_id: "unexecuted-custom-stub".to_string(),
            kind: ProbeKind::Custom,
            target: "custom://remote-check".to_string(),
            interval_seconds: 60,
            timeout_seconds: 5,
            provider: "ext-provider".to_string(),
            execution_scope: ProbeExecutionScope::CustomProvider,
            expected_status: None,
            expected_body_contains: None,
            min_cert_expiry_days: None,
            ca_cert_file_env: None,
        };
        let mut real_probe = sample_probe(ProbeKind::Filesystem, "/");
        real_probe.host_id = "node-hub".to_string();
        real_probe.probe_id = "real-local-fs".to_string();

        let stop = AtomicBool::new(false);
        let summary = run_probe_cycle_with_metrics(
            &cfg,
            Some("node-hub"),
            &[custom_probe, real_probe],
            &core_scrubber,
            Some(&recorder),
            &stop,
        );

        assert_eq!(summary.executed_probes, 1);
        assert_eq!(summary.passed_probes, 1);
        assert_eq!(summary.failed_probes, 0);
        assert_eq!(summary.skipped_probes, 1);
        assert!(!summary.results[0].ok);
        assert!(!summary.results[0].executed);
        assert!(summary.results[1].ok);
        assert!(summary.results[1].executed);

        let _ = provider.shutdown_with_timeout(OTLP_SHUTDOWN_TIMEOUT);

        let captured = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("receive OTLP metrics HTTP request");
        server.join().expect("join OTLP metrics server");

        let wire_text = String::from_utf8_lossy(&captured);
        assert!(wire_text.contains(METRIC_PROBE_LAST_SUCCESS_TIMESTAMP_SECONDS));
        assert!(wire_text.contains("real-local-fs"));
        assert!(wire_text.contains("node-hub"));
        assert!(
            !wire_text.contains("unexecuted-custom-stub"),
            "unexecuted custom probe stub must never emit freshness or completion metrics"
        );
        assert!(
            !wire_text.contains("node-remote-custom"),
            "unexecuted custom probe host must never appear in OTLP freshness metrics"
        );
    }

    #[cfg(unix)]
    mod unix_tests {
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;
        use std::process::{Command, Stdio};
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;

        use super::*;

        static SCRIPT_EXEC_LOCK: Mutex<()> = Mutex::new(());

        struct TempPath {
            path: PathBuf,
        }

        impl TempPath {
            fn unique(prefix: &str) -> Self {
                static COUNTER: AtomicUsize = AtomicUsize::new(0);
                let id = COUNTER.fetch_add(1, Ordering::SeqCst);
                let path = std::env::temp_dir().join(format!(
                    "oxi-prism-serve-{}-{}-{prefix}",
                    std::process::id(),
                    id
                ));
                Self { path }
            }

            fn write_executable(prefix: &str, body: &str) -> Self {
                let item = Self::unique(prefix);
                std::fs::write(&item.path, body).expect("write mock probe script");
                let mut perms = std::fs::metadata(&item.path)
                    .expect("script metadata")
                    .permissions();
                perms.set_mode(0o700);
                std::fs::set_permissions(&item.path, perms).expect("chmod mock probe script");
                item
            }

            fn as_str(&self) -> &str {
                self.path.to_str().expect("utf-8 temp path")
            }
        }

        impl Drop for TempPath {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        #[test]
        fn systemd_and_docker_probes_pass_end_of_options_separator() {
            let _guard = SCRIPT_EXEC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

            let sys_args = TempPath::unique("sys-args.txt");
            let sys_script = TempPath::write_executable(
                "mock-systemctl.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
                    sys_args.as_str()
                ),
            );
            let (ok, detail) = crate::runtime::try_block_on(
                oxi_prism_adapters::probes::execute_systemd_probe_with_binary(
                    sys_script.as_str(),
                    "demo-app.service",
                    Duration::from_secs(2),
                    &scrubber,
                ),
            )
            .expect("runtime");
            assert!(ok, "detail={detail}");
            assert_eq!(detail, "systemd unit active");
            let recorded_sys: Vec<String> = std::fs::read_to_string(&sys_args.path)
                .expect("read recorded systemctl args")
                .lines()
                .map(str::to_string)
                .collect();
            assert_eq!(
                recorded_sys,
                vec!["is-active", "--quiet", "--", "demo-app.service"]
            );

            let docker_args = TempPath::unique("docker-args.txt");
            let docker_running = TempPath::write_executable(
                "mock-docker-running.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nprintf 'running\\n'\nexit 0\n",
                    docker_args.as_str()
                ),
            );
            let (ok, detail) = crate::runtime::try_block_on(
                oxi_prism_adapters::probes::execute_docker_probe_with_binary(
                    docker_running.as_str(),
                    "demo-container",
                    Duration::from_secs(2),
                    &scrubber,
                ),
            )
            .expect("runtime");
            assert!(ok, "detail={detail}");
            assert_eq!(detail, "docker container state=running");
            let recorded_docker: Vec<String> = std::fs::read_to_string(&docker_args.path)
                .expect("read recorded docker args")
                .lines()
                .map(str::to_string)
                .collect();
            assert_eq!(
                recorded_docker,
                vec![
                    "inspect",
                    "--format",
                    "{{.State.Status}}",
                    "--",
                    "demo-container"
                ]
            );

            let docker_stopped = TempPath::write_executable(
                "mock-docker-exited.sh",
                "#!/bin/sh\nprintf 'exited\\n'\nexit 0\n",
            );
            let (ok, detail) = crate::runtime::try_block_on(
                oxi_prism_adapters::probes::execute_docker_probe_with_binary(
                    docker_stopped.as_str(),
                    "demo-container",
                    Duration::from_secs(2),
                    &scrubber,
                ),
            )
            .expect("runtime");
            assert!(!ok);
            assert_eq!(detail, "docker container state=exited");
        }

        #[test]
        fn systemd_and_docker_probes_enforce_timeout_and_reap_hung_children() {
            let _guard = SCRIPT_EXEC_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);

            let sys_pid_file = TempPath::unique("sys-hung.pid");
            let sys_hung = TempPath::write_executable(
                "mock-systemctl-hang.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"{}\"\nexec sleep 30\n",
                    sys_pid_file.as_str()
                ),
            );
            let started = Instant::now();
            let (ok, detail) = crate::runtime::try_block_on(
                oxi_prism_adapters::probes::execute_systemd_probe_with_binary(
                    sys_hung.as_str(),
                    "hung.service",
                    Duration::from_millis(1000),
                    &scrubber,
                ),
            )
            .expect("runtime");
            assert!(!ok);
            assert!(detail.contains("timed out"), "detail={detail}");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "systemctl timeout exceeded bound: {:?}",
                started.elapsed()
            );
            let sys_pid = std::fs::read_to_string(&sys_pid_file.path)
                .expect("read hung systemctl pid")
                .trim()
                .to_string();
            assert!(!sys_pid.is_empty());
            let sys_alive = Command::new("kill")
                .args(["-0", &sys_pid])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("probe hung systemctl pid");
            assert!(
                !sys_alive.success(),
                "timed-out systemctl child (pid={sys_pid}) must be killed and reaped"
            );

            let docker_pid_file = TempPath::unique("docker-hung.pid");
            let docker_hung = TempPath::write_executable(
                "mock-docker-hang.sh",
                &format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$$\" > \"{}\"\nexec sleep 30\n",
                    docker_pid_file.as_str()
                ),
            );
            let started = Instant::now();
            let (ok, detail) = crate::runtime::try_block_on(
                oxi_prism_adapters::probes::execute_docker_probe_with_binary(
                    docker_hung.as_str(),
                    "hung-container",
                    Duration::from_millis(1000),
                    &scrubber,
                ),
            )
            .expect("runtime");
            assert!(!ok);
            assert!(detail.contains("timed out"), "detail={detail}");
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "docker timeout exceeded bound: {:?}",
                started.elapsed()
            );
            let docker_pid = std::fs::read_to_string(&docker_pid_file.path)
                .expect("read hung docker pid")
                .trim()
                .to_string();
            assert!(!docker_pid.is_empty());
            let docker_alive = Command::new("kill")
                .args(["-0", &docker_pid])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("probe hung docker pid");
            assert!(
                !docker_alive.success(),
                "timed-out docker child (pid={docker_pid}) must be killed and reaped"
            );
        }

        #[test]
        fn resolve_serve_sentry_dsn_supports_dsn_file_env_and_respects_readonly_mode() {
            use std::os::unix::fs::PermissionsExt;
            use std::sync::atomic::AtomicUsize;

            let dsn = "https://0123456789abcdef0123456789abcdef@o123.ingest.sentry.io/42";
            let ok_file = TempPath::unique("serve-dsn.ok");
            std::fs::write(&ok_file.path, format!("{dsn}\n")).expect("write dsn file");
            std::fs::set_permissions(&ok_file.path, std::fs::Permissions::from_mode(0o400))
                .expect("chmod 0400");

            let bad_file = TempPath::unique("serve-dsn.world");
            std::fs::write(&bad_file.path, format!("{dsn}\n")).expect("write bad perms dsn file");
            std::fs::set_permissions(&bad_file.path, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 0644");

            let cfg_file = PrismConfig::parse_toml(
                r#"
schema = 1
[project]
id = "serve-dsn-test"
environment = "prod"
[modules.sentry]
enabled = true
mode = "full"
dsn_file_env = "PRISM_TEST_SENTRY_DSN_FILE"
"#,
            )
            .expect("parse dsn_file_env config");

            let resolved = resolve_serve_sentry_dsn(&cfg_file, |var| {
                (var == "PRISM_TEST_SENTRY_DSN_FILE")
                    .then(|| ok_file.path.to_string_lossy().into_owned())
            })
            .expect("0400 dsn_file_env must load");
            assert_eq!(resolved.as_deref(), Some(dsn));

            // Missing runtime env returns Ok(None) cleanly.
            let unset = resolve_serve_sentry_dsn(&cfg_file, |_| None)
                .expect("unset dsn_file_env should return None");
            assert_eq!(unset, None);

            // World-readable file fails closed without leaking the DSN.
            let err = resolve_serve_sentry_dsn(&cfg_file, |var| {
                (var == "PRISM_TEST_SENTRY_DSN_FILE")
                    .then(|| bad_file.path.to_string_lossy().into_owned())
            })
            .expect_err("0644 dsn_file_env must fail closed");
            assert!(!err.to_string().contains("0123456789abcdef"));

            // Readonly mode never reads env or returns an outbound DSN.
            let cfg_readonly = PrismConfig::parse_toml(
                r#"
schema = 1
[project]
id = "serve-dsn-readonly"
environment = "prod"
[modules.sentry]
enabled = true
mode = "readonly"
"#,
            )
            .expect("parse readonly sentry config");
            let lookups = AtomicUsize::new(0);
            let ro = resolve_serve_sentry_dsn(&cfg_readonly, |_| {
                lookups.fetch_add(1, Ordering::SeqCst);
                Some(dsn.to_string())
            })
            .expect("readonly sentry must succeed with None");
            assert_eq!(ro, None);
            assert_eq!(lookups.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn telemetry_probe_is_skipped_by_serve_never_counted_failed() {
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "demo"
environment = "test"
"#,
        )
        .unwrap();
        let scrubber = cfg.scrubber().expect("scrubber");
        let mut telemetry = sample_probe(ProbeKind::Telemetry, "host_memory_total_bytes");
        telemetry.host_id = "node-remote".to_string();
        telemetry.execution_scope = ProbeExecutionScope::CustomProvider;

        let single = execute_single_probe("demo", Some("node-1"), &telemetry, &scrubber);
        assert!(!single.executed);
        assert!(single.detail.contains("evaluated from OpenObserve"));

        let stop = AtomicBool::new(false);
        let summary = run_probe_cycle(&cfg, Some("node-1"), &[telemetry], &scrubber, &stop);
        assert_eq!(summary.executed_probes, 0);
        assert_eq!(summary.failed_probes, 0);
        assert_eq!(summary.skipped_probes, 1);
    }

    #[test]
    fn refused_non_executed_probe_never_degrades_healthz_or_enqueues_alert() {
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let runtime_health: SharedRuntimeHealth =
            Arc::new(Mutex::new(RuntimeHealthState::default()));
        let refused = ProbeExecutionResult {
            module: ModuleId::HostProbes,
            host_id: "node-remote".to_string(),
            probe_id: "remote-fs".to_string(),
            kind: ProbeKind::Filesystem,
            ok: false,
            executed: false,
            latency_ms: 0,
            detail: "refused to execute nonlocal builtin probe".to_string(),
        };

        record_probe_visibility(&refused, &scrubber, &runtime_health, None);

        let guard = runtime_health.lock().expect("lock health");
        assert!(
            !guard.is_degraded(),
            "refused non-executed probe must not permanently stick /healthz at 503"
        );
        assert!(guard.probes.is_empty());
    }

    #[test]
    fn probe_visibility_never_blocks_scheduler_when_sink_hangs_and_delivers_when_healthy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;

        // 1. Blackhole sink: accepts connections and never replies, with 5s timeout x 2 attempts
        //    (would stall synchronous probe delivery for 10s+ per failed probe!).
        let blackhole = TcpListener::bind("127.0.0.1:0").expect("bind blackhole sink");
        blackhole
            .set_nonblocking(true)
            .expect("nonblocking blackhole");
        let blackhole_addr = blackhole.local_addr().expect("blackhole addr");
        let stop_blackhole = Arc::new(AtomicBool::new(false));
        let stop_bh_thread = Arc::clone(&stop_blackhole);
        let bh_handle = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop_bh_thread.load(Ordering::Acquire) {
                if let Ok((stream, _)) = blackhole.accept() {
                    held.push(stream);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(held);
        });

        let state_hang =
            std::env::temp_dir().join(format!("oxi-prism-m4-hang-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_hang);
        let cfg_hang = PrismConfig::parse_toml(&format!(
            r#"
schema = 1
[project]
id = "m4-nonblocking"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-hub"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.webhook]
enabled = true
timeout_seconds = 5
max_attempts = 2
[modules.alert_bridge.sinks.webhook.endpoint]
url = "http://{blackhole_addr}/alerts"
"#,
            state_hang.display()
        ))
        .expect("parse hang config");
        let scrubber = cfg_hang.scrubber().expect("scrubber");
        let bridge_hang = Arc::new(tokio::sync::Mutex::new(
            AsyncAlertBridge::load(&cfg_hang, None).expect("load hang bridge"),
        ));
        let stop_disp = Arc::new(AtomicBool::new(false));
        let dispatcher = ProbeAlertDispatcher::start_with_config(
            bridge_hang,
            scrubber.clone(),
            Arc::clone(&stop_disp),
            4,
            Duration::from_secs(60),
            Arc::new(|_| None),
        )
        .expect("start probe alert dispatcher");

        let runtime_health: SharedRuntimeHealth =
            Arc::new(Mutex::new(RuntimeHealthState::default()));
        let fail_a = ProbeExecutionResult {
            module: ModuleId::HostProbes,
            host_id: "node-hub".to_string(),
            probe_id: "api-healthz".to_string(),
            kind: ProbeKind::Http,
            ok: false,
            executed: true,
            latency_ms: 12,
            detail: "HTTP 500".to_string(),
        };
        let fail_b = ProbeExecutionResult {
            module: ModuleId::HostProbes,
            host_id: "node-hub".to_string(),
            probe_id: "disk-root".to_string(),
            kind: ProbeKind::Filesystem,
            ok: false,
            executed: true,
            latency_ms: 4,
            detail: "mount missing".to_string(),
        };
        let ok_a = ProbeExecutionResult {
            ok: true,
            detail: "HTTP 200 ok".to_string(),
            ..fail_a.clone()
        };

        let started = Instant::now();
        for _ in 0..5 {
            record_probe_visibility(&fail_a, &scrubber, &runtime_health, Some(&dispatcher));
        }
        record_probe_visibility(&fail_b, &scrubber, &runtime_health, Some(&dispatcher));
        let repeat_status = dispatcher.enqueue(
            "probe-failed:prism-alert|prism.probe.failed|node-hub|api-healthz".to_string(),
            json!({"event.name": "prism.probe.failed"}),
            1_797_490_001,
        );
        assert_eq!(repeat_status, ProbeAlertEnqueueStatus::CooldownSkipped);
        record_probe_visibility(&ok_a, &scrubber, &runtime_health, Some(&dispatcher));
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(500),
            "record_probe_visibility must stay non-blocking even when sink hangs (took {elapsed:?})"
        );
        {
            let guard = runtime_health.lock().expect("lock health");
            assert!(guard.is_degraded(), "disk-root is still failing");
            let failing = guard.failing_probes();
            assert_eq!(failing.len(), 1);
            assert_eq!(failing[0].probe_id, "disk-root");
            assert!(
                guard
                    .probes
                    .get(&("node-hub".to_string(), "api-healthz".to_string()))
                    .is_some_and(|p| p.ok && p.consecutive_failures == 0)
            );
        }

        stop_disp.store(true, Ordering::Release);
        dispatcher.shutdown();
        stop_blackhole.store(true, Ordering::Release);
        let _ = bh_handle.join();
        let _ = std::fs::remove_file(&state_hang);
        let _ = std::fs::remove_file(state_hang.with_extension("lock"));

        // 2. Healthy sink: enqueued probe failure delivers asynchronously with stable fingerprint.
        let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind healthy webhook");
        let ok_addr = ok_listener.local_addr().expect("ok addr");
        let (body_tx, body_rx) = mpsc::channel::<String>();
        let ok_server = std::thread::spawn(move || {
            let (mut stream, _) = ok_listener.accept().expect("accept webhook POST");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;
            loop {
                let n = stream.read(&mut chunk).expect("read webhook");
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let end = pos + 4;
                    header_end = Some(end);
                    let headers = String::from_utf8_lossy(&req_buf[..end]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && req_buf.len() >= end + content_length
                {
                    break;
                }
            }
            let body = header_end
                .map(|end| String::from_utf8_lossy(&req_buf[end..]).into_owned())
                .unwrap_or_default();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
            let _ = body_tx.send(body);
        });

        let state_ok =
            std::env::temp_dir().join(format!("oxi-prism-m4-ok-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&state_ok);
        let cfg_ok = PrismConfig::parse_toml(&format!(
            r#"
schema = 1
[project]
id = "m4-healthy"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-hub"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.webhook]
enabled = true
timeout_seconds = 5
max_attempts = 1
[modules.alert_bridge.sinks.webhook.endpoint]
url = "http://{ok_addr}/alerts"
"#,
            state_ok.display()
        ))
        .expect("parse healthy config");
        let bridge_ok = Arc::new(tokio::sync::Mutex::new(
            AsyncAlertBridge::load(&cfg_ok, None).expect("load ok bridge"),
        ));
        let stop_ok = Arc::new(AtomicBool::new(false));
        let disp_ok = ProbeAlertDispatcher::start_with_config(
            bridge_ok,
            scrubber.clone(),
            Arc::clone(&stop_ok),
            4,
            Duration::from_secs(60),
            Arc::new(|_| None),
        )
        .expect("start healthy dispatcher");

        let health_ok: SharedRuntimeHealth = Arc::new(Mutex::new(RuntimeHealthState::default()));
        record_probe_visibility(&fail_a, &scrubber, &health_ok, Some(&disp_ok));

        let delivered_body = body_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("receive async webhook delivery");
        let delivered_json: Value = serde_json::from_str(&delivered_body).expect("webhook json");
        assert_eq!(
            delivered_json["events"][0]["event.name"],
            "prism.probe.failed"
        );
        assert_eq!(delivered_json["events"][0]["probe_id"], "api-healthz");
        assert_eq!(
            delivered_json["events"][0]["fingerprint"],
            json!([
                "prism-alert",
                "prism.probe.failed",
                "node-hub",
                "api-healthz"
            ])
        );

        stop_ok.store(true, Ordering::Release);
        disp_ok.shutdown();
        let _ = ok_server.join();
        let _ = std::fs::remove_file(&state_ok);
        let _ = std::fs::remove_file(state_ok.with_extension("lock"));
    }
}
