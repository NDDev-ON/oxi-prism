use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use oxi_prism::runtime;
use oxi_prism_adapters::alert_bridge::AsyncAlertBridge;
use oxi_prism_adapters::correlation::correlate_with_env_async;
use oxi_prism_adapters::deploy_watch::run_deploy_watch_v2_with_env;
use oxi_prism_adapters::openobserve::AsyncOpenObserveClient;
use oxi_prism_adapters::report::generate_report_with_env_async;
use oxi_prism_adapters::secrets::probe_secret_with_env;
use oxi_prism_adapters::sentry_read::AsyncSentryReadClient;
use oxi_prism_adapters::telemetry_bridge::telemetry_config_from_prism;
use oxi_prism_core::alert_bridge::AlertBridgeError;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::correlation::{CorrelationError, CorrelationQueryOptions};
use oxi_prism_core::deploy_watch::{DeployWatchError, DeployWatchOptions, SourceRequirement};
use oxi_prism_core::doctor::{DoctorStatus, run_doctor_with_secrets};
use oxi_prism_core::openobserve::OpenObserveError;
use oxi_prism_core::report::{OpenObserveHealthState, ReportOptions};
use oxi_prism_core::sentry_read::SentryReadError;
use serde_json::Value;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-prism")
}

fn unique_path(label: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "oxi-prism-zero-overhead-{}-{id}-{label}",
        std::process::id()
    ))
}

#[test]
fn disabled_modules_perform_zero_env_lookups_zero_state_io_and_zero_network_io() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind spy loopback listener");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let network_hits = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let hits_bg = Arc::clone(&network_hits);
    let spy = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((_stream, _)) => {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let unused_state_path = unique_path("unused-ab-state.json");
    let raw_cfg = format!(
        r#"
schema = 1

[project]
id = "all-disabled-proof"
environment = "test"

[scrub]
profile = "strict"

[modules.vector]
enabled = false

[modules.openobserve]
enabled = false
auth_env = "PRISM_SHOULD_NEVER_BE_READ_OO"
[modules.openobserve.endpoint]
url = "http://{addr}"

[modules.otel]
enabled = false
[modules.otel.endpoint]
url = "http://{addr}"

[modules.sentry]
enabled = false
dsn_env = "PRISM_SHOULD_NEVER_BE_READ_DSN"

[modules.sentry.api]
enabled = false
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_SHOULD_NEVER_BE_READ_SENTRY"

[modules.alert_bridge]
enabled = false
state_file = "{}"

[modules.deploy_watch]
enabled = false

[modules.host_probes]
enabled = false

[modules.docker]
enabled = false

[modules.systemd]
enabled = false

[modules.telegram]
mode = "off"

[modules.custom_probes]
enabled = false
"#,
        unused_state_path.display()
    );

    let cfg = PrismConfig::parse_toml(&raw_cfg).expect("all-disabled config must validate");
    assert!(cfg.modules.enabled_set().is_empty());

    let env_calls = Arc::new(AtomicUsize::new(0));
    let env_calls_ref = Arc::clone(&env_calls);
    let counting_env = move |_: &str| -> Option<String> {
        env_calls_ref.fetch_add(1, Ordering::SeqCst);
        None
    };

    assert!(matches!(
        AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
            &cfg,
            Duration::from_secs(2),
            Duration::from_secs(5),
            &counting_env,
        ),
        Err(OpenObserveError::ModuleDisabled)
    ));
    assert!(matches!(
        AsyncSentryReadClient::from_prism_config_with_env(&cfg, &counting_env),
        Err(SentryReadError::ModuleDisabled)
    ));
    assert!(matches!(
        AsyncAlertBridge::load(&cfg, None).err(),
        Some(AlertBridgeError::ModuleDisabled)
    ));
    assert!(matches!(
        runtime::try_block_on(correlate_with_env_async(
            &cfg,
            &CorrelationQueryOptions::default(),
            None,
            &counting_env,
            &counting_env,
            Some(1_797_444_000),
        ))
        .expect("runtime"),
        Err(CorrelationError::ModulesDisabled)
    ));
    let dw_req = DeployWatchOptions {
        service: "catalog-api".to_string(),
        window_seconds: 90,
        max_5xx_rate: 0.01,
        max_sentry_events: 5,
        now_unix_secs: 1_797_444_000,
    }
    .into_v2_request(
        &cfg.project.environment,
        SourceRequirement::Disabled,
        SourceRequirement::Disabled,
        2_000,
        1_000,
    )
    .expect("build v2 req");
    let dw_env_calls = Arc::clone(&env_calls);
    assert!(matches!(
        runtime::try_block_on(run_deploy_watch_v2_with_env(
            &cfg,
            None,
            &dw_req,
            move |_| {
                dw_env_calls.fetch_add(1, Ordering::SeqCst);
                None
            },
            Some(1_797_444_000),
        ))
        .expect("runtime"),
        Err(DeployWatchError::ModuleDisabled)
    ));

    let telemetry_cfg = telemetry_config_from_prism(&cfg, true, None);
    assert!(!telemetry_cfg.enable_network);
    assert!(!telemetry_cfg.otlp_enabled);
    assert!(!telemetry_cfg.sentry_enabled);
    let guard = oxi_prism_adapters::telemetry::init(&telemetry_cfg);
    assert!(!guard.otlp_active());
    assert!(!guard.otlp_metrics_active());
    assert!(!guard.sentry_active());
    drop(guard);

    let report = runtime::try_block_on(generate_report_with_env_async(
        &cfg,
        None,
        &[],
        &ReportOptions::default(),
        &counting_env,
    ))
    .expect("runtime")
    .expect("offline report must succeed");
    assert!(!report.openobserve.enabled);
    assert_eq!(report.openobserve.health, OpenObserveHealthState::Disabled);
    assert!(!report.sentry.enabled);
    assert_eq!(report.sentry.unresolved_issue_count, 0);

    let doctor = run_doctor_with_secrets(&cfg, None, &[], |source| {
        probe_secret_with_env(source, &counting_env)
    })
    .expect("doctor must succeed");
    assert_eq!(doctor.status, DoctorStatus::Ok);
    assert!(
        doctor
            .checks
            .iter()
            .any(|c| c.id == "sentry.read.config" && c.detail.contains("zero runtime work"))
    );
    assert!(
        doctor
            .checks
            .iter()
            .any(|c| c.id == "deploy_watch.config" && c.detail.contains("zero runtime work"))
    );
    assert!(
        doctor
            .checks
            .iter()
            .any(|c| c.id == "alert_bridge.config" && c.detail.contains("zero runtime work"))
    );

    assert_eq!(
        env_calls.load(Ordering::SeqCst),
        0,
        "disabled modules must make strictly zero env lookups"
    );
    assert!(
        !unused_state_path.exists(),
        "disabled alert_bridge must never create state file"
    );

    // CLI invocations with all modules disabled also perform zero network work.
    let cfg_path = unique_path("all-disabled.toml");
    std::fs::write(&cfg_path, &raw_cfg).expect("write temp config");

    let serve_out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve --once");
    assert!(serve_out.status.success());
    let serve_json: Value = serde_json::from_slice(&serve_out.stdout).expect("serve json");
    assert_eq!(serve_json["http_bind"], Value::Null);
    assert_eq!(serve_json["telemetry"]["otlp_active"], false);
    assert_eq!(serve_json["telemetry"]["sentry_active"], false);

    let dw_out = Command::new(bin_path())
        .args([
            "deploy-watch",
            "--config",
            cfg_path.to_str().unwrap(),
            "--service",
            "catalog-api",
            "--json",
        ])
        .output()
        .expect("run disabled deploy-watch");
    assert_eq!(dw_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dw_out.stderr).contains("deploy_watch module is disabled"));

    let ab_out = Command::new(bin_path())
        .args([
            "alert-bridge",
            "--config",
            cfg_path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run disabled alert-bridge");
    assert_eq!(ab_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&ab_out.stderr).contains("alert_bridge module is disabled"));

    let corr_out = Command::new(bin_path())
        .args([
            "correlate",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run disabled correlate");
    assert_eq!(corr_out.status.code(), Some(1));

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = spy.join();
    let _ = std::fs::remove_file(&cfg_path);

    // Subtract at most 1 for our own shutdown wake-up connect.
    assert!(
        network_hits.load(Ordering::SeqCst) <= 1,
        "disabled modules must not initiate outbound requests (observed {})",
        network_hits.load(Ordering::SeqCst)
    );
}

#[test]
fn enabled_modules_missing_credentials_fail_closed_naming_only_env_var() {
    let cfg_path = unique_path("missing-creds.toml");
    std::fs::write(
        &cfg_path,
        r#"
schema = 1
[project]
id = "missing-creds"
environment = "staging"
[modules.openobserve]
enabled = true
auth_env = "PRISM_MISSING_OO_CRED"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
"#,
    )
    .expect("write missing-creds config");

    let out = Command::new(bin_path())
        .args(["report", "--config", cfg_path.to_str().unwrap(), "--json"])
        .env_remove("PRISM_MISSING_OO_CRED")
        .output()
        .expect("run report without creds");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("PRISM_MISSING_OO_CRED"), "stderr={stderr}");

    let _ = std::fs::remove_file(&cfg_path);
}
