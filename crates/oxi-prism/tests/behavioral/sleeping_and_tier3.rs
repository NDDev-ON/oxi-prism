//! Real behavioral tests for:
//! 1. Intermittent host (`sleeping`) hysteresis (`always_on` vs `intermittent`, awake failure
//!    alerting, offline intermittent zero red alerts, collector outage -> `unknown`).
//! 2. Tier-3 untrusted-client outside-in probes (`ExternalHttp`, `TlsCert`) verifying real HTTP
//!    status/body/no-redirects/zero-credentials and real rustls SNI/chain/hostname/X.509 DER expiry.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::fakes::{EdgeResponseAction, ExternalHttpsEdge};
use oxi_prism::runtime;
use oxi_prism_adapters::probes::{execute_external_http_probe, execute_tls_cert_probe};
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::inventory::{HostAvailability, InventoryDocument};
use oxi_prism_core::openobserve::{
    HealthzResponse, PromQueryResponse, PromQuerySeries, StreamSummary,
};
use oxi_prism_core::probe::{ProbeExecutionScope, ProbeKind, generate_probe_plan};
use oxi_prism_core::report::{
    HostHealthState, OpenObserveSnapshotInput, ProbeFreshnessState, ReportOptions, ReportStatus,
    evaluate_report_pure,
};
use oxi_prism_core::scrub::{ScrubProfile, Scrubber};

fn make_prom_series(host_id: &str, probe_id: &str, ts_unix: i64) -> PromQuerySeries {
    let mut metric = BTreeMap::new();
    metric.insert("host_id".to_string(), host_id.to_string());
    metric.insert("probe_id".to_string(), probe_id.to_string());
    PromQuerySeries {
        metric,
        timestamp_seconds: Some(ts_unix),
        value: ts_unix.to_string(),
    }
}

fn multi_host_config_and_inventory() -> (PrismConfig, InventoryDocument) {
    let cfg = PrismConfig::parse_toml(
        r#"
schema = 1
[project]
id = "fleet-availability"
environment = "prod"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_FLEET_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[[probes]]
id = "root-fs"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
[[probes]]
id = "local-http"
kind = "http"
target = "http://127.0.0.1:8080/healthz"
interval_seconds = 60
timeout_seconds = 5
"#,
    )
    .expect("parse fleet config");

    let inv = InventoryDocument::parse_json(
        r#"{
            "schema": 1,
            "hosts": [
                {"id": "hub-01", "role": "hub", "availability": "always_on"},
                {"id": "workstation-01", "role": "workstation", "availability": "intermittent"},
                {"id": "workstation-02", "role": "workstation", "availability": "intermittent"},
                {"id": "workstation-03", "role": "workstation", "availability": "intermittent"},
                {"id": "workstation-04", "role": "workstation", "availability": "intermittent"}
            ]
        }"#,
    )
    .expect("parse fleet inventory");

    (cfg, inv)
}

#[test]
fn intermittent_offline_hosts_evaluate_as_sleeping_with_zero_red_alerts() {
    let (cfg, inv) = multi_host_config_and_inventory();
    let now = 1_797_500_000_i64;
    let opts = ReportOptions {
        reference_time_unix_secs: Some(now),
        ..ReportOptions::default()
    };

    // Always-on hub-01 is fresh; all 4 intermittent hosts are offline (stale/missing).
    let snapshot = OpenObserveSnapshotInput {
        healthz: Ok(HealthzResponse {
            status: "ok".to_string(),
            healthy: true,
        }),
        streams: Ok(vec![StreamSummary {
            name: "prism_logs".to_string(),
            stream_type: "logs".to_string(),
            doc_num: 100,
            storage_size: Some(1024.0),
            compressed_size: Some(256.0),
            doc_time_min: Some(now - 3600),
            doc_time_max: Some(now),
        }]),
        alerts: Ok(vec![]),
        dashboards: Ok(vec![]),
        error_logs: vec![],
        prom_freshness: Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![
                make_prom_series("hub-01", "root-fs", now - 10),
                make_prom_series("hub-01", "local-http", now - 10),
                // workstation-01 was last seen 6 hours ago -> sleeping!
                make_prom_series("workstation-01", "root-fs", now - 21_600),
                make_prom_series("workstation-01", "local-http", now - 21_600),
                // workstation-02, workstation-03, workstation-04 have zero recent series -> sleeping!
            ],
        }),
        prom_failures: None,
        prom_consecutive_failures: None,
        telemetry_freshness: BTreeMap::new(),
    };

    let report = evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(snapshot), None)
        .expect("evaluate report");

    assert_eq!(
        report.status,
        ReportStatus::Ok,
        "offline intermittent personal hosts must NEVER degrade overall PrismReport.status"
    );
    assert_eq!(report.probe_freshness.fresh, 2);
    assert_eq!(report.probe_freshness.stale, 0);
    assert_eq!(report.probe_freshness.missing, 0);
    assert_eq!(report.probe_freshness.sleeping, 8);

    for host in &report.hosts {
        if host.id == "hub-01" {
            assert_eq!(host.availability, HostAvailability::AlwaysOn);
            assert_eq!(host.health, HostHealthState::Healthy);
        } else {
            assert_eq!(host.availability, HostAvailability::Intermittent);
            assert_eq!(
                host.health,
                HostHealthState::Sleeping,
                "intermittent host '{}' should be sleeping",
                host.id
            );
            assert_eq!(host.sleeping_probe_count, 2);
            assert_eq!(host.stale_probe_count, 0);
            assert_eq!(host.missing_probe_count, 0);
        }
    }
}

#[test]
fn awake_intermittent_host_with_failing_probe_and_always_on_outage_both_alert_cleanly() {
    let (cfg, inv) = multi_host_config_and_inventory();
    let now = 1_797_500_000_i64;
    let opts = ReportOptions {
        reference_time_unix_secs: Some(now),
        ..ReportOptions::default()
    };

    // Case 1: hub-01 healthy, workstation-01 is AWAKE (`root-fs` fresh) but its `local-http` probe is missing -> DEGRADED!
    let awake_fail_snapshot = OpenObserveSnapshotInput {
        healthz: Ok(HealthzResponse {
            status: "ok".to_string(),
            healthy: true,
        }),
        streams: Ok(vec![]),
        alerts: Ok(vec![]),
        dashboards: Ok(vec![]),
        error_logs: vec![],
        prom_freshness: Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![
                make_prom_series("hub-01", "root-fs", now - 10),
                make_prom_series("hub-01", "local-http", now - 10),
                make_prom_series("workstation-01", "root-fs", now - 15),
                // workstation-01 local-http missing while workstation-01 is awake!
            ],
        }),
        prom_failures: None,
        prom_consecutive_failures: None,
        telemetry_freshness: BTreeMap::new(),
    };
    let rep1 = evaluate_report_pure(
        &cfg,
        Some(&inv),
        &[],
        &opts,
        Some(awake_fail_snapshot),
        None,
    )
    .expect("evaluate awake fail report");
    assert_eq!(rep1.status, ReportStatus::Degraded);
    let ws1 = rep1
        .hosts
        .iter()
        .find(|h| h.id == "workstation-01")
        .unwrap();
    assert_eq!(ws1.health, HostHealthState::Degraded);
    assert_eq!(ws1.fresh_probe_count, 1);
    assert_eq!(ws1.missing_probe_count, 1);
    // Other offline intermittent hosts remain sleeping!
    let ws4 = rep1
        .hosts
        .iter()
        .find(|h| h.id == "workstation-04")
        .unwrap();
    assert_eq!(ws4.health, HostHealthState::Sleeping);

    // Case 2: always_on hub-01 is offline -> DEGRADED!
    let always_on_down = OpenObserveSnapshotInput {
        healthz: Ok(HealthzResponse {
            status: "ok".to_string(),
            healthy: true,
        }),
        streams: Ok(vec![]),
        alerts: Ok(vec![]),
        dashboards: Ok(vec![]),
        error_logs: vec![],
        prom_freshness: Ok(PromQueryResponse {
            status: "success".to_string(),
            result_type: "vector".to_string(),
            result: vec![],
        }),
        prom_failures: None,
        prom_consecutive_failures: None,
        telemetry_freshness: BTreeMap::new(),
    };
    let rep2 = evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(always_on_down), None)
        .expect("evaluate always_on down");
    assert_eq!(rep2.status, ReportStatus::Degraded);
    let hub = rep2.hosts.iter().find(|h| h.id == "hub-01").unwrap();
    assert_eq!(hub.health, HostHealthState::Degraded);
    assert_eq!(hub.missing_probe_count, 2);

    // Case 3: Collector itself unreachable -> all hosts marked Unknown (single collector outage, no per-host false alerts).
    let collector_outage = OpenObserveSnapshotInput {
        healthz: Err("connection refused".to_string()),
        streams: Err("connection refused".to_string()),
        alerts: Err("connection refused".to_string()),
        dashboards: Err("connection refused".to_string()),
        error_logs: vec![],
        prom_freshness: Err("connection refused".to_string()),
        prom_failures: None,
        prom_consecutive_failures: None,
        telemetry_freshness: BTreeMap::new(),
    };
    let rep3 = evaluate_report_pure(&cfg, Some(&inv), &[], &opts, Some(collector_outage), None)
        .expect("evaluate collector outage");
    assert_eq!(rep3.status, ReportStatus::Degraded);
    assert_eq!(rep3.probe_freshness.unknown, 10);
    assert!(
        rep3.hosts
            .iter()
            .all(|h| h.health == HostHealthState::Unknown)
    );
    assert!(
        rep3.probe_freshness
            .entries
            .iter()
            .all(|e| e.state == ProbeFreshnessState::Unknown)
    );
}

#[test]
fn tier3_external_http_and_tls_cert_probes_verify_sni_chain_expiry_and_zero_credentials() {
    let target_edge = ExternalHttpsEdge::start_with_validity_days(
        Arc::new(|req, _addr| match req.target.as_str() {
            "/public-health" => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"public":"healthy"}"#.to_vec(),
            },
            "/redirect" => EdgeResponseAction::Reply {
                status: 302,
                reason: "Found",
                headers: vec![("Location".to_string(), "/public-health".to_string())],
                body: b"redirect".to_vec(),
            },
            _ => EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"nope".to_vec(),
            },
        }),
        20, // Leaf cert valid for 20 days!
    );

    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
    let ca_ders = vec![target_edge.ca_der().to_vec()];

    // 1. Verify ProbePlan classifies Tier-3 probes as ExternalUntrusted.
    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "tier3-plan"
environment = "prod"
[modules.host_probes]
enabled = true
[[probes]]
id = "public-web"
kind = "external_http"
target = "{}/public-health"
expected_status = 200
expected_body_contains = "healthy"
[[probes]]
id = "public-tls"
kind = "tls_cert"
target = "localhost:{}"
min_cert_expiry_days = 14
"#,
        target_edge.base_url(),
        target_edge.addr().port()
    ))
    .expect("parse tier3 config");
    let plan = generate_probe_plan(&cfg, None, &[]).expect("generate tier3 plan");
    assert_eq!(plan.probes.len(), 2);
    for p in &plan.probes {
        assert_eq!(p.execution_scope, ProbeExecutionScope::ExternalUntrusted);
        assert!(matches!(
            p.kind,
            ProbeKind::ExternalHttp | ProbeKind::TlsCert
        ));
    }

    // 2. Real Tier-3 ExternalHttp probe passes on 200 + matching body, sends ZERO credentials!
    let ok_msg = runtime::try_block_on(execute_external_http_probe(
        &format!("{}/public-health", target_edge.base_url()),
        200,
        Some("healthy"),
        Duration::from_secs(3),
        &ca_ders,
        &scrubber,
    ))
    .expect("runtime")
    .expect("external_http should pass");
    assert!(ok_msg.contains("200"), "msg={ok_msg}");

    let recorded = target_edge.recorded();
    assert_eq!(recorded.len(), 1);
    assert!(!recorded[0].headers.contains_key("authorization"));
    assert!(!recorded[0].headers.contains_key("cookie"));

    // 3. ExternalHttp rejects redirects (no open-redirect / SSRF pivot).
    let redir_err = runtime::try_block_on(execute_external_http_probe(
        &format!("{}/redirect", target_edge.base_url()),
        200,
        None,
        Duration::from_secs(3),
        &ca_ders,
        &scrubber,
    ))
    .expect("runtime")
    .expect_err("external_http must reject 302 redirect");
    assert!(redir_err.contains("redirect rejected"), "err={redir_err}");

    // 4. Real Tier-3 TlsCert probe verifies SNI ("localhost"), rustls chain, and X.509 DER expiry!
    let now_unix = oxi_prism_adapters::clock::SystemClock::current_unix_secs() as i64;
    let host_port = format!("localhost:{}", target_edge.addr().port());
    let insp = runtime::try_block_on(execute_tls_cert_probe(
        &host_port,
        14,
        Duration::from_secs(3),
        &ca_ders,
        now_unix,
    ))
    .expect("runtime")
    .expect("tls_cert probe must pass when 20d cert >= 14d threshold");
    assert_eq!(insp.hostname, "localhost");
    assert!(insp.chain_len >= 1);
    assert!(insp.remaining_days >= 18 && insp.remaining_days <= 21);

    // 5. Same 20-day cert FAILS when min_cert_expiry_days = 25!
    let expiry_err = runtime::try_block_on(execute_tls_cert_probe(
        &host_port,
        25,
        Duration::from_secs(3),
        &ca_ders,
        now_unix,
    ))
    .expect("runtime")
    .expect_err("tls_cert probe must fail when cert expires sooner than min_expiry_days");
    assert!(expiry_err.contains("expires in"), "err={expiry_err}");

    // 6. Without trusting the CA, rustls chain verification FAILS closed!
    let untrusted_err = runtime::try_block_on(execute_tls_cert_probe(
        &host_port,
        1,
        Duration::from_secs(3),
        &[],
        now_unix,
    ))
    .expect("runtime")
    .expect_err("tls_cert must fail closed on untrusted CA chain");
    assert!(
        untrusted_err.contains("TLS handshake/verification"),
        "err={untrusted_err}"
    );
}
