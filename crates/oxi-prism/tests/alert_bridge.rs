mod support;

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;

use support::{
    SyntheticHttpServer, SyntheticHttpsServer, TempFileGuard, bin_path, repo_root, unique_temp_path,
};

#[test]
fn multi_project_sync_preserves_legacy_keys_and_isolates_failures_and_resolutions() {
    let phase = Arc::new(AtomicUsize::new(0));
    let server_phase = phase.clone();
    let sentry = SyntheticHttpsServer::start(Arc::new(move |req, _| {
        let project = req
            .target
            .split('?')
            .next()
            .unwrap()
            .strip_prefix("/api/0/projects/demo-org/")
            .unwrap()
            .strip_suffix("/issues/")
            .unwrap();
        let cycle = server_phase.load(Ordering::SeqCst);
        // Every project has issue 7 with the same marker. Only the primary has issue 8.
        let issues = match (project, cycle) {
            ("core-service", 1) => return (500, "Error", vec![], b"user@example.invalid".to_vec()),
            ("core-service", _) => serde_json::json!([{"id":"7"}, {"id":"8"}]),
            ("health-service", 1) => serde_json::json!([]),
            ("worker-service", 2) => {
                return (
                    429,
                    "Too Many Requests",
                    vec![],
                    b"user@example.invalid".to_vec(),
                );
            }
            ("worker-service", 1..) => serde_json::json!([{"id":"7", "count":"2"}]),
            ("health-service" | "worker-service", _) => serde_json::json!([{"id":"7"}]),
            _ => return (404, "Not Found", vec![], vec![]),
        };
        (200, "OK", vec![], issues.to_string().into_bytes())
    }));
    let oo = SyntheticHttpServer::start(Arc::new(move |req, _| {
        assert_eq!(req.target, "/api/default/sentry_issues/_json");
        let rows: Vec<Value> = serde_json::from_slice(&req.body).unwrap();
        let receipt = serde_json::json!({"code":200, "status":[{
            "name":"sentry_issues","successful":rows.len(),"failed":0
        }]});
        (200, "OK", vec![], receipt.to_string().into_bytes())
    }));
    let state = TempFileGuard::new(
        "legacy-state.json",
        r#"{
        "schema":1, "open_issue_ids":["7"], "synced_issues":{"7":"||unresolved"}
    }"#,
    );
    let run = |cycle: usize, projects: &[&str]| {
        phase.store(cycle, Ordering::SeqCst);
        let cfg = TempFileGuard::new(
            "multi-bridge.toml",
            &format!(
                r#"
schema = 1
[project]
id = "bridge"
environment = "test"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_OO_READ"
[modules.openobserve.endpoint]
url = "{}"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
projects = {projects:?}
auth_env = "PRISM_SENTRY_READ"
ca_cert_file_env = "PRISM_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
host_name = "test-node"
[modules.alert_bridge.sources.sentry]
enabled = true
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "sentry_issues"
auth_env = "PRISM_OO_WRITE"
"#,
                oo.base_url(),
                sentry.base_url(),
                state.path.display()
            ),
        );
        let out = Command::new(bin_path())
            .args(["alert-bridge", "--once", "--json", "--config"])
            .arg(&cfg.path)
            .env("PRISM_OO_READ", "reader:test")
            .env("PRISM_OO_WRITE", "writer:test")
            .env("PRISM_SENTRY_READ", "test")
            .env("PRISM_SENTRY_CA", sentry.ca_cert_path())
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.success(), !matches!(cycle, 1 | 2), "{stderr}");
        assert!(!stderr.contains("user@example.invalid"));
        let report: Value =
            serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{stderr}"));
        assert!(!report.to_string().contains("user@example.invalid"));
        report
    };
    let projects = ["core-service", "health-service", "worker-service"];
    let assert_rows = |index: usize, expected: &[(&str, &str, &str)]| {
        let requests = oo.recorded();
        assert_eq!(requests.len(), index + 1);
        let rows: Vec<Value> = serde_json::from_slice(&requests[index].body).unwrap();
        assert_eq!(rows.len(), expected.len(), "{rows:?}");
        for (row, &(project, id, action)) in rows.iter().zip(expected) {
            assert!(!oxi_prism_core::sentry_sink::SentryEnvelopeBuilder::should_forward_row(row));
            assert_eq!(row["event.name"], format!("sentry.issue.{action}"));
            assert_eq!(row["sentry.project"], project);
            assert_eq!(row["service.name"], project);
            assert_eq!(row["sentry.issue_id"], id);
            assert_eq!(row["signature"], format!("sentry-issue:{project}:{id}"));
        }
    };
    let initial = run(0, &projects);
    assert_eq!(initial["observed_unresolved"], 4);
    assert_rows(
        0,
        &[
            ("core-service", "8", "observed"),
            ("health-service", "7", "observed"),
            ("worker-service", "7", "observed"),
        ],
    );
    let outage = run(1, &projects);
    assert!(
        outage["errors"][0]
            .as_str()
            .unwrap()
            .contains("core-service")
    );
    assert_rows(
        1,
        &[
            ("health-service", "7", "resolved"),
            ("worker-service", "7", "observed"),
        ],
    );
    let limited = run(2, &projects);
    assert!(
        limited["errors"][0]
            .as_str()
            .unwrap()
            .contains("worker-service")
    );
    assert_rows(2, &[("health-service", "7", "observed")]);
    // Restart with another first project. Failed reads retained their markers, too.
    let recovered = run(3, &["worker-service", "core-service", "health-service"]);
    assert_eq!(recovered["observed_unresolved"], 4);
    assert_eq!(oo.recorded().len(), 3);
    let mut saved: Value = serde_json::from_slice(&std::fs::read(&state.path).unwrap()).unwrap();
    assert_eq!(
        saved["open_issue_ids"],
        serde_json::json!(["7", "8", "health-service:7", "worker-service:7"])
    );
    assert_eq!(saved["pending_issue_ids"], serde_json::json!([]));
    assert_eq!(saved["synced_issues"]["7"], "||unresolved");
    assert_eq!(saved["synced_issues"]["worker-service:7"], "|2|unresolved");

    // Simulate a crash with one undelivered observation. Only its own project retries.
    saved["pending_issue_ids"] = serde_json::json!(["health-service:7"]);
    std::fs::write(&state.path, saved.to_string()).unwrap();
    assert_eq!(run(4, &projects)["pending_count"], 0);
    assert_rows(3, &[("health-service", "7", "observed")]);
}

#[test]
fn alert_bridge_reconciles_issues_resolutions_dedup_pending_retries_and_scrubs_secrets() {
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_sentry = Arc::clone(&phase);

    let page1_raw = std::fs::read_to_string(repo_root().join("fixtures/sentry/issues-page-1.json"))
        .expect("read sentry page 1");
    let page2_raw = std::fs::read_to_string(repo_root().join("fixtures/sentry/issues-page-2.json"))
        .expect("read sentry page 2");

    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, addr| {
        let current_phase = phase_sentry.load(Ordering::SeqCst);
        let path_only = req.target.split('?').next().unwrap_or(&req.target);
        assert!(
            !req.target.contains("//"),
            "Sentry request target must never contain double slash '//': {}",
            req.target
        );
        if path_only != "/api/0/projects/demo-org/demo-project/issues/" {
            return (404, "Not Found", vec![], b"{}".to_vec());
        }
        match current_phase {
            // Phase 0 & 1: 2 unresolved issues across 2 pages (issue 1001 and 1002)
            0 | 1 => {
                if req.target.contains("cursor=page2") {
                    let link = format!(
                        "<https://{addr}/api/0/projects/demo-org/demo-project/issues/?cursor=page3>; rel=\"next\"; results=\"false\""
                    );
                    (
                        200,
                        "OK",
                        vec![("Link".to_string(), link)],
                        page2_raw.as_bytes().to_vec(),
                    )
                } else {
                    let link = format!(
                        "<https://{addr}/api/0/projects/demo-org/demo-project/issues/?cursor=page2>; rel=\"next\"; results=\"true\""
                    );
                    (
                        200,
                        "OK",
                        vec![("Link".to_string(), link)],
                        page1_raw.as_bytes().to_vec(),
                    )
                }
            }
            // Phase 2: partial/broken pagination (page 2 returns 500) -> zero OO writes!
            2 => {
                if req.target.contains("cursor=page2") {
                    (
                        500,
                        "Internal Server Error",
                        vec![],
                        b"upstream boom".to_vec(),
                    )
                } else {
                    let link = format!(
                        "<https://{addr}/api/0/projects/demo-org/demo-project/issues/?cursor=page2>; rel=\"next\"; results=\"true\""
                    );
                    (
                        200,
                        "OK",
                        vec![("Link".to_string(), link)],
                        page1_raw.as_bytes().to_vec(),
                    )
                }
            }
            // Phase 3 & 4: issue 1002 resolved, only issue 1001 remains unresolved
            _ => (200, "OK", vec![], page1_raw.as_bytes().to_vec()),
        }
    }));

    let oo_fail_receipt = Arc::new(AtomicUsize::new(0));
    let oo_fail_bg = Arc::clone(&oo_fail_receipt);
    let oo_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let oo_payloads_bg = Arc::clone(&oo_payloads);

    let oo_server = SyntheticHttpServer::start(Arc::new(move |req, _addr| {
        if req.method == "POST" && req.target == "/api/default/sentry_issues/_json" {
            let parsed: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let count = parsed.as_array().map_or(0, Vec::len);
            oo_payloads_bg.lock().unwrap().push(parsed);
            if oo_fail_bg.load(Ordering::SeqCst) == 1 {
                let bad = serde_json::json!({
                    "code": 200,
                    "status": [{
                        "name": "sentry_issues",
                        "successful": 0,
                        "failed": count,
                        "error": "transient write refusal"
                    }]
                });
                return (200, "OK", vec![], bad.to_string().into_bytes());
            }
            let ok = serde_json::json!({
                "code": 200,
                "status": [{
                    "name": "sentry_issues",
                    "successful": count,
                    "failed": 0
                }]
            });
            return (200, "OK", vec![], ok.to_string().into_bytes());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));

    let webhook_attempts = Arc::new(AtomicUsize::new(0));
    let wh_attempts_bg = Arc::clone(&webhook_attempts);
    let webhook_server = SyntheticHttpServer::start(Arc::new(move |_req, _addr| {
        let n = wh_attempts_bg.fetch_add(1, Ordering::SeqCst);
        // Fail first attempt with 503 to prove retry succeeds on attempt 2.
        if n == 0 {
            (503, "Service Unavailable", vec![], b"retry me".to_vec())
        } else {
            (200, "OK", vec![], br#"{"ok":true}"#.to_vec())
        }
    }));

    let sentry_token = "sntryu_bridge_read_secret_443322";
    let oo_read_token = "reader:oo-read-only-secret-1111";
    let oo_write_token = "writer:oo-write-only-secret-9999";
    let wh_token = "wh-bearer-secret-7777";

    let sentry_tok_file = TempFileGuard::new_secret("ab-sentry-tok", &format!("{sentry_token}\n"));
    let oo_read_file = TempFileGuard::new_secret("ab-oo-read", &format!("{oo_read_token}\n"));
    let oo_write_file = TempFileGuard::new_secret("ab-oo-write", &format!("{oo_write_token}\n"));
    let wh_tok_file = TempFileGuard::new_secret("ab-wh-tok", &format!("{wh_token}\n"));
    let state_path = unique_temp_path("bridge-state.json");

    let cfg = TempFileGuard::new(
        "alert-bridge.toml",
        &format!(
            r#"
schema = 1
[project]
id = "bridge-demo"
environment = "staging"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_AB_OO_READ_FILE"
[modules.openobserve.endpoint]
url = "{}"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_AB_SENTRY_FILE"
ca_cert_file_env = "PRISM_AB_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "observer-node"
max_events_per_hour = 30
[modules.alert_bridge.sources.sentry]
enabled = true
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "sentry_issues"
auth_file_env = "PRISM_AB_OO_WRITE_FILE"
[modules.alert_bridge.sinks.webhook]
enabled = true
auth_file_env = "PRISM_AB_WH_FILE"
timeout_seconds = 5
max_attempts = 3
[modules.alert_bridge.sinks.webhook.endpoint]
url = "{}/alerts"
"#,
            oo_server.base_url(),
            sentry_server.base_url(),
            state_path.display(),
            webhook_server.base_url()
        ),
    );

    let run_once = || {
        Command::new(bin_path())
            .args([
                "alert-bridge",
                "--config",
                cfg.path.to_str().unwrap(),
                "--once",
                "--json",
            ])
            .env("PRISM_AB_OO_READ_FILE", &oo_read_file.path)
            .env("PRISM_AB_OO_WRITE_FILE", &oo_write_file.path)
            .env("PRISM_AB_SENTRY_FILE", &sentry_tok_file.path)
            .env("PRISM_AB_SENTRY_CA", sentry_server.ca_cert_path())
            .env("PRISM_AB_WH_FILE", &wh_tok_file.path)
            .output()
            .expect("run alert-bridge --once")
    };

    // Cycle 1 (phase 0): ingests 2 observations, retries webhook 503->200, scrubs strict PII.
    let out1 = run_once();
    assert!(
        out1.status.success(),
        "cycle 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8(out1.stdout).expect("utf8");
    let rep1: Value = serde_json::from_str(&stdout1).expect("cycle 1 json");
    assert_eq!(rep1["ok"], true);
    assert_eq!(rep1["observed_unresolved"], 2);
    assert_eq!(rep1["pushed_observations"], 2);
    assert_eq!(rep1["pushed_resolutions"], 0);
    assert_eq!(rep1["pending_count"], 0);
    assert_eq!(rep1["webhook_events"], 2);
    assert_eq!(webhook_attempts.load(Ordering::SeqCst), 2);

    // Check OpenObserve received scrubbed rows using ONLY the write credential,
    // and webhook received Bearer auth from its dedicated auth file.
    let oo_reqs_after_1 = oo_server.recorded();
    assert_eq!(oo_reqs_after_1.len(), 1);
    assert!(
        oo_reqs_after_1[0]
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Basic ")),
        "expected Basic auth on OpenObserve write ingest"
    );
    let wh_reqs = webhook_server.recorded();
    assert_eq!(wh_reqs.len(), 2);
    assert!(wh_reqs.iter().all(|r| {
        r.headers.get("authorization").map(String::as_str) == Some(&format!("Bearer {wh_token}"))
    }));
    let ingested_str = oo_payloads.lock().unwrap()[0].to_string();
    assert!(ingested_str.contains("sentry.issue.observed"));
    assert!(ingested_str.contains("observer-node"));
    for forbidden in [
        "4000-0000-0000-0002",
        "010-9988",
        "user@example.invalid",
        "raw-user@example.invalid",
        "192.0.2.40",
        sentry_token,
        oo_read_token,
        oo_write_token,
        wh_token,
    ] {
        assert!(
            !ingested_str.contains(forbidden),
            "ingested leaked '{forbidden}'"
        );
        assert!(!stdout1.contains(forbidden), "stdout leaked '{forbidden}'");
    }

    // Cycle 2 (phase 1): unchanged markers => 0 duplicate observations, 0 OpenObserve writes!
    phase.store(1, Ordering::SeqCst);
    let out2 = run_once();
    assert!(out2.status.success());
    let rep2: Value = serde_json::from_slice(&out2.stdout).expect("cycle 2 json");
    assert_eq!(rep2["ok"], true);
    assert_eq!(rep2["pushed_observations"], 0);
    assert_eq!(rep2["pushed_resolutions"], 0);
    assert_eq!(oo_server.recorded().len(), 1);

    // Cycle 3 (phase 2): incomplete Sentry pagination => 0 OpenObserve writes, exit 1!
    phase.store(2, Ordering::SeqCst);
    let out3 = run_once();
    assert_eq!(out3.status.code(), Some(1));
    assert_eq!(oo_server.recorded().len(), 1);

    // Cycle 4 (phase 3, bad OO receipt): resolution for 1002 stays pending, exit 1!
    phase.store(3, Ordering::SeqCst);
    oo_fail_receipt.store(1, Ordering::SeqCst);
    let out4 = run_once();
    assert_eq!(out4.status.code(), Some(1));
    let rep4: Value = serde_json::from_slice(&out4.stdout).expect("cycle 4 json");
    assert_eq!(rep4["ok"], false);
    assert_eq!(rep4["pending_count"], 1);

    // Cycle 5 (phase 4, OO receipt succeeds): pending resolution reconciled, pending_count=0!
    oo_fail_receipt.store(0, Ordering::SeqCst);
    let out5 = run_once();
    assert!(
        out5.status.success(),
        "cycle 5 failed: stderr={}",
        String::from_utf8_lossy(&out5.stderr)
    );
    let rep5: Value = serde_json::from_slice(&out5.stdout).expect("cycle 5 json");
    assert_eq!(rep5["ok"], true);
    assert_eq!(rep5["pushed_resolutions"], 1);
    assert_eq!(rep5["pending_count"], 0);

    let last_ingested = oo_payloads.lock().unwrap().last().unwrap().to_string();
    assert!(last_ingested.contains("sentry.issue.resolved"));
    assert!(last_ingested.contains("\"1002\""));

    // State file must never contain any secret values.
    let state_text = std::fs::read_to_string(&state_path).expect("read state file");
    for secret in [sentry_token, oo_read_token, oo_write_token, wh_token] {
        assert!(!state_text.contains(secret), "state file leaked secret");
    }

    // Every request to Sentry was strictly GET, had no '//', and never fetched /events/ since issue_events = false.
    assert!(sentry_server.recorded().iter().all(|r| r.method == "GET"));
    assert!(sentry_server.recorded().iter().all(|r| {
        !r.target.contains("//")
            && r.target.split('?').next() == Some("/api/0/projects/demo-org/demo-project/issues/")
    }));
    assert!(
        sentry_server
            .recorded()
            .iter()
            .all(|r| !r.target.contains("/events/")),
        "issue_events=false must not fetch /events/"
    );

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_honors_sentry_unresolved_issues_and_issue_events_flags() {
    let page1_raw = std::fs::read_to_string(repo_root().join("fixtures/sentry/issues-page-1.json"))
        .expect("read sentry page 1");
    let events_raw = std::fs::read_to_string(repo_root().join("fixtures/sentry/issue-events.json"))
        .expect("read sentry issue events");

    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, _addr| {
        let path_only = req.target.split('?').next().unwrap_or(&req.target);
        assert!(
            !req.target.contains("//"),
            "Sentry request target must never contain double slash '//': {}",
            req.target
        );
        if path_only == "/api/0/projects/demo-org/demo-project/issues/" {
            (200, "OK", vec![], page1_raw.as_bytes().to_vec())
        } else if path_only == "/api/0/issues/1001/events/" {
            (200, "OK", vec![], events_raw.as_bytes().to_vec())
        } else {
            (404, "Not Found", vec![], b"{}".to_vec())
        }
    }));

    let sentry_token = "sntryu_events_only_secret_123456";
    let sentry_tok_file =
        TempFileGuard::new_secret("ab-sentry-events-tok", &format!("{sentry_token}\n"));
    let state_path = unique_temp_path("bridge-events-only-state.json");

    let cfg = TempFileGuard::new(
        "alert-bridge-events-only.toml",
        &format!(
            r#"
schema = 1
[project]
id = "bridge-events-only"
environment = "staging"
[scrub]
profile = "strict"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_AB_EV_SENTRY_FILE"
ca_cert_file_env = "PRISM_AB_EV_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "observer-events"
max_events_per_hour = 30
[modules.alert_bridge.sources.sentry]
enabled = true
unresolved_issues = false
issue_events = true
[modules.alert_bridge.sinks.stdout]
enabled = true
"#,
            sentry_server.base_url(),
            state_path.display()
        ),
    );

    let run_once = || {
        Command::new(bin_path())
            .args([
                "alert-bridge",
                "--config",
                cfg.path.to_str().unwrap(),
                "--once",
                "--json",
            ])
            .env("PRISM_AB_EV_SENTRY_FILE", &sentry_tok_file.path)
            .env("PRISM_AB_EV_SENTRY_CA", sentry_server.ca_cert_path())
            .output()
            .expect("run alert-bridge events-only")
    };

    // Cycle 1: emits sentry.issue.event (NOT sentry.issue.observed), scrubs strict PII.
    let out1 = run_once();
    assert!(
        out1.status.success(),
        "events-only cycle 1 failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let stdout1 = String::from_utf8(out1.stdout).expect("utf8");
    let rep1: Value = serde_json::from_str(&stdout1).expect("cycle 1 json");
    assert_eq!(rep1["ok"], true);
    assert_eq!(rep1["observed_unresolved"], 1);
    assert_eq!(rep1["pushed_observations"], 1);
    assert_eq!(rep1["pushed_resolutions"], 0);
    assert_eq!(rep1["pending_count"], 0);
    assert!(stdout1.contains("sentry.issue.event"), "stdout={stdout1}");
    assert!(
        !stdout1.contains("sentry.issue.observed"),
        "unresolved_issues=false must not emit sentry.issue.observed: {stdout1}"
    );
    for forbidden in [
        sentry_token,
        "jane@example.invalid",
        "4000-0000-0000-0002",
        "sensitive@example.invalid",
        "198.51.100.7",
        "raw-cookie-val",
    ] {
        assert!(
            !stdout1.contains(forbidden),
            "events-only stdout leaked '{forbidden}'"
        );
    }
    let recorded_sentry = sentry_server.recorded();
    assert!(
        recorded_sentry.iter().all(|r| !r.target.contains("//")),
        "Sentry requests must never contain '//': {:?}",
        recorded_sentry
            .iter()
            .map(|r| &r.target)
            .collect::<Vec<_>>()
    );
    assert!(
        recorded_sentry
            .iter()
            .any(|r| r.target.split('?').next() == Some("/api/0/issues/1001/events/")),
        "issue_events=true must fetch exact /api/0/issues/1001/events/ path without double slash"
    );

    // Cycle 2: identical event_id is deduplicated by committed recent_signatures.
    let out2 = run_once();
    assert!(out2.status.success());
    let rep2: Value = serde_json::from_slice(&out2.stdout).expect("cycle 2 json");
    assert_eq!(rep2["ok"], true);
    assert_eq!(rep2["pushed_observations"], 0);

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_webhook_4xx_fails_immediately_without_retry_and_redacts_token() {
    let wh_hits = Arc::new(AtomicUsize::new(0));
    let wh_hits_bg = Arc::clone(&wh_hits);
    let wh_server = SyntheticHttpServer::start(Arc::new(move |_req, _addr| {
        wh_hits_bg.fetch_add(1, Ordering::SeqCst);
        (
            401,
            "Unauthorized",
            vec![],
            b"rejected Bearer wh-4xx-secret-canary-9988".to_vec(),
        )
    }));

    let wh_tok = "wh-4xx-secret-canary-9988";
    let wh_tok_file = TempFileGuard::new_secret("ab-wh-4xx", &format!("{wh_tok}\n"));
    let state_path = unique_temp_path("bridge-4xx-state.json");
    let cfg = TempFileGuard::new(
        "alert-bridge-4xx.toml",
        &format!(
            r#"
schema = 1
[project]
id = "bridge-4xx"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
[modules.alert_bridge.sources.host]
enabled = true
disk_warn_percent = 0.0
disk_crit_percent = 0.0
[[modules.alert_bridge.sources.host.disk_mounts]]
label = "root"
path = "/"
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.webhook]
enabled = true
auth_file_env = "PRISM_AB_WH_4XX_FILE"
timeout_seconds = 5
max_attempts = 4
[modules.alert_bridge.sinks.webhook.endpoint]
url = "{}/hook"
"#,
            state_path.display(),
            wh_server.base_url()
        ),
    );

    let out = Command::new(bin_path())
        .args([
            "alert-bridge",
            "--config",
            cfg.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .env("PRISM_AB_WH_4XX_FILE", &wh_tok_file.path)
        .output()
        .expect("run alert-bridge 4xx");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        wh_hits.load(Ordering::SeqCst),
        1,
        "4xx webhook responses must not retry"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains(wh_tok),
        "leaked webhook token: {combined}"
    );
    assert_eq!(wh_server.recorded().len(), 1);

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_sentry_envelope_sink_scrubs_retries_enforces_loop_guard_rate_limit_and_checkins() {
    let envelope_attempts = Arc::new(AtomicUsize::new(0));
    let envelope_attempts_bg = Arc::clone(&envelope_attempts);
    let page1_raw = std::fs::read_to_string(repo_root().join("fixtures/sentry/issues-page-1.json"))
        .expect("read sentry page 1");

    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, _addr| {
        if req.method == "GET"
            && req
                .target
                .starts_with("/api/0/projects/demo-org/demo-project/issues/")
        {
            return (200, "OK", vec![], page1_raw.as_bytes().to_vec());
        }
        if req.method == "POST" && req.target == "/api/42/envelope/" {
            let body_str = String::from_utf8_lossy(&req.body);
            // Retry the very first event envelope with 503 to verify retry behavior.
            if body_str.contains("\"type\":\"event\"") {
                let n = envelope_attempts_bg.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (
                        503,
                        "Service Unavailable",
                        vec![],
                        b"transient sentry ingest outage".to_vec(),
                    );
                }
            }
            return (200, "OK", vec![], br#"{"id":"ok"}"#.to_vec());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));

    let dsn_key = "0123456789abcdef0123456789abcdef";
    let dsn = format!(
        "https://{dsn_key}@{}/42",
        sentry_server.base_url().trim_start_matches("https://")
    );
    let sentry_read_tok = "sntryu_sentry_sink_read_tok_112233";

    let dsn_file = TempFileGuard::new_secret("ab-sentry-dsn", &format!("{dsn}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dsn_file.path, std::fs::Permissions::from_mode(0o440))
            .expect("chmod 0440 dsn file");
    }
    let read_tok_file =
        TempFileGuard::new_secret("ab-sentry-read-tok", &format!("{sentry_read_tok}\n"));
    let state_path = unique_temp_path("bridge-sentry-sink-state.json");

    let cfg_toml = format!(
        r#"
schema = 1
[project]
id = "bridge-sentry-sink"
environment = "staging"
[scrub]
profile = "strict"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_SS_READ_TOK_FILE"
ca_cert_file_env = "PRISM_SS_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 120
host_name = "observer-sentry"
max_events_per_hour = 30
[modules.alert_bridge.sources.sentry]
enabled = true
unresolved_issues = true
issue_events = false
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_SS_DSN_FILE"
ca_cert_file_env = "PRISM_SS_CA"
release = "oxi-prism@0.1.0-test"
max_events_per_hour = 2
cron_monitor_slug = "hub-system-check"
timeout_seconds = 5
max_attempts = 3
"#,
        sentry_server.base_url(),
        state_path.display()
    );

    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&cfg_toml).expect("parse config");
    let dsn_path_str = dsn_file.path.to_string_lossy().into_owned();
    let read_path_str = read_tok_file.path.to_string_lossy().into_owned();
    let ca_path_str = sentry_server.ca_cert_path().to_string_lossy().into_owned();
    let env_lookup = |name: &str| match name {
        "PRISM_SS_DSN_FILE" => Some(dsn_path_str.clone()),
        "PRISM_SS_READ_TOK_FILE" => Some(read_path_str.clone()),
        "PRISM_SS_CA" => Some(ca_path_str.clone()),
        _ => None,
    };

    let sentry_read_client =
        oxi_prism_adapters::sentry_read::AsyncSentryReadClient::from_prism_config_with_env(
            &cfg, env_lookup,
        )
        .expect("build sentry read client");
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");

    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let report1 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        Some(&sentry_read_client),
        None,
        1_797_490_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("c1".to_string()),
                    unit: "worker-a.service".to_string(),
                    priority: "3".to_string(),
                    message: format!(
                        "crash {raw_tok} card=4000-0000-0000-0002 password=[S3cr3t!] email=ops@example.invalid ip=198.51.100.77"
                    ),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("c2".to_string()),
                    unit: "worker-b.service".to_string(),
                    priority: "3".to_string(),
                    message: "second distinct failure on database pool".to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("c3".to_string()),
                    unit: "worker-c.service".to_string(),
                    priority: "3".to_string(),
                    message: "third distinct failure capped by sentry max_events_per_hour=2"
                        .to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("run cycle 1");

    assert!(report1.ok, "errors={:?}", report1.errors);
    // 1 unresolved Sentry issue observed (NOT echoed back to Sentry envelope!)
    assert_eq!(report1.observed_unresolved, 1);
    assert_eq!(report1.pushed_observations, 1);
    // 3 host alerts staged, Sentry sink capped at max_events_per_hour=2!
    assert_eq!(report1.host_alerts, 3);
    assert_eq!(report1.sentry_events, 2);

    let recorded = sentry_server.recorded();
    let envelope_posts: Vec<_> = recorded
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/api/42/envelope/")
        .collect();
    // 1 in_progress check-in + 1 retried 503 event + 2 accepted events + 1 ok check-in = 5 POSTs
    assert_eq!(
        envelope_posts.len(),
        5,
        "expected 2 check-ins + 3 event attempts (1 retry + 2 ok), got {}",
        envelope_posts.len()
    );
    for req in &envelope_posts {
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/x-sentry-envelope")
        );
        let auth = req
            .headers
            .get("x-sentry-auth")
            .expect("X-Sentry-Auth header must be present");
        assert!(auth.contains("Sentry sentry_version=7"));
        assert!(auth.contains(&format!("sentry_key={dsn_key}")));
    }

    let event_envelopes: Vec<String> = envelope_posts
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|b| b.contains("\"type\":\"event\""))
        .collect();
    assert_eq!(event_envelopes.len(), 3); // 1 initial 503 attempt + 2 successful deliveries
    let combined_event_payloads: String = event_envelopes
        .iter()
        .filter_map(|e| e.lines().nth(2))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !combined_event_payloads.contains("sentry.issue.observed"),
        "loop guard must never echo sentry.issue.* rows back to Sentry"
    );
    assert!(combined_event_payloads.contains("host.journald.error"));
    assert!(combined_event_payloads.contains("[REDACTED_CARD]"));
    assert!(combined_event_payloads.contains("[REDACTED_TOKEN]"));
    for forbidden in [
        raw_tok,
        "4000-0000-0000-0002",
        "[S3cr3t!]",
        "ops@example.invalid",
        "198.51.100.77",
        sentry_read_tok,
    ] {
        assert!(
            !combined_event_payloads.contains(forbidden),
            "Sentry envelope event leaked '{forbidden}'"
        );
    }

    let checkin_envelopes: Vec<String> = envelope_posts
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|b| b.contains("\"type\":\"check_in\""))
        .collect();
    assert_eq!(checkin_envelopes.len(), 2);
    assert!(checkin_envelopes[0].contains("\"status\":\"in_progress\""));
    assert!(checkin_envelopes[0].contains("\"monitor_slug\":\"hub-system-check\""));
    assert!(checkin_envelopes[1].contains("\"status\":\"ok\""));

    // Cycle 2 within the same hour: new distinct alert is still capped by sentry max_events_per_hour=2.
    let before_cycle2 = sentry_server.recorded().len();
    let report2 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        Some(&sentry_read_client),
        None,
        1_797_490_120,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![oxi_prism_core::alert_bridge::JournalEntry {
                cursor: Some("c4".to_string()),
                unit: "worker-d.service".to_string(),
                priority: "3".to_string(),
                message: "fourth distinct failure still within same hour".to_string(),
            }])
        },
    ))
    .expect("runtime")
    .expect("run cycle 2");
    assert!(report2.ok);
    assert_eq!(report2.sentry_events, 0);
    let new_events_in_cycle2 = sentry_server.recorded()[before_cycle2..]
        .iter()
        .filter(|r| {
            r.method == "POST"
                && r.target == "/api/42/envelope/"
                && String::from_utf8_lossy(&r.body).contains("\"type\":\"event\"")
        })
        .count();
    assert_eq!(new_events_in_cycle2, 0);

    // State file must never leak DSN or tokens.
    let state_text = std::fs::read_to_string(&state_path).expect("read state file");
    assert!(!state_text.contains(dsn_key));
    assert!(!state_text.contains(sentry_read_tok));

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_sentry_envelope_sink_4xx_no_retry_and_dsn_file_permissions_fail_closed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let dsn_key = "fedcba9876543210fedcba9876543210";
    let err_body = format!("rejected key {dsn_key} Bearer sentry-4xx-secret");
    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |_req, _addr| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        (401, "Unauthorized", vec![], err_body.as_bytes().to_vec())
    }));

    let dsn = format!(
        "https://{dsn_key}@{}/99",
        sentry_server.base_url().trim_start_matches("https://")
    );
    let dsn_file_400 = TempFileGuard::new_secret("ab-ss-400", &format!("{dsn}\n"));
    let dsn_file_660 = TempFileGuard::new_secret("ab-ss-660", &format!("{dsn}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dsn_file_400.path, std::fs::Permissions::from_mode(0o400))
            .expect("chmod 0400");
        std::fs::set_permissions(&dsn_file_660.path, std::fs::Permissions::from_mode(0o660))
            .expect("chmod 0660");
    }

    let state_path = unique_temp_path("bridge-ss-4xx-state.json");
    let cfg = TempFileGuard::new(
        "alert-bridge-ss-4xx.toml",
        &format!(
            r#"
schema = 1
[project]
id = "bridge-ss-4xx"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
[modules.alert_bridge.sources.host]
enabled = true
disk_warn_percent = 0.0
disk_crit_percent = 0.0
[[modules.alert_bridge.sources.host.disk_mounts]]
label = "root"
path = "/"
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_SS_4XX_DSN_FILE"
ca_cert_file_env = "PRISM_SS_4XX_CA"
timeout_seconds = 5
max_attempts = 4
"#,
            state_path.display()
        ),
    );

    // 1. Mode 0400 loads DSN, gets 401 -> zero retries (hits == 1), zero state commit, zero secret leak.
    let out_4xx = Command::new(bin_path())
        .args([
            "alert-bridge",
            "--config",
            cfg.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .env("PRISM_SS_4XX_DSN_FILE", &dsn_file_400.path)
        .env("PRISM_SS_4XX_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run alert-bridge sentry 4xx");
    assert_eq!(out_4xx.status.code(), Some(1));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "4xx Sentry envelope response must not retry"
    );
    let combined_4xx = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_4xx.stdout),
        String::from_utf8_lossy(&out_4xx.stderr)
    );
    assert!(
        !combined_4xx.contains(dsn_key),
        "leaked DSN key: {combined_4xx}"
    );
    assert!(
        !combined_4xx.contains("sentry-4xx-secret"),
        "leaked error secret: {combined_4xx}"
    );
    assert!(!state_path.exists(), "failed cycle must not persist state");

    // 2. Mode 0660 DSN file rejected fail-closed with zero network hits.
    #[cfg(unix)]
    {
        let out_perm = Command::new(bin_path())
            .args([
                "alert-bridge",
                "--config",
                cfg.path.to_str().unwrap(),
                "--once",
                "--json",
            ])
            .env("PRISM_SS_4XX_DSN_FILE", &dsn_file_660.path)
            .env("PRISM_SS_4XX_CA", sentry_server.ca_cert_path())
            .output()
            .expect("run alert-bridge bad perms");
        assert_eq!(out_perm.status.code(), Some(1));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let combined_perm = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out_perm.stdout),
            String::from_utf8_lossy(&out_perm.stderr)
        );
        assert!(combined_perm.contains("insecure permissions"));
        assert!(!combined_perm.contains(dsn_key));
    }

    // 3. Missing env var fails closed naming ONLY the env var.
    let out_missing = Command::new(bin_path())
        .args([
            "alert-bridge",
            "--config",
            cfg.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .env_remove("PRISM_SS_4XX_DSN_FILE")
        .env("PRISM_SS_4XX_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run alert-bridge missing dsn env");
    assert_eq!(out_missing.status.code(), Some(1));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let combined_missing = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_missing.stdout),
        String::from_utf8_lossy(&out_missing.stderr)
    );
    assert!(
        combined_missing.contains("PRISM_SS_4XX_DSN_FILE"),
        "missing env error must name env var: {combined_missing}"
    );

    let _ = std::fs::remove_file(&state_path);
}

/// Synthetic Sentry ingest that accepts every envelope; returns the server and a DSN file.
fn accepting_sentry_sink(label: &str) -> (SyntheticHttpsServer, TempFileGuard) {
    let server = SyntheticHttpsServer::start(Arc::new(|req, _addr| {
        if req.method == "POST" && req.target == "/api/42/envelope/" {
            return (200, "OK", vec![], br#"{"id":"ok"}"#.to_vec());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));
    let dsn = format!(
        "https://0123456789abcdef0123456789abcdef@{}/42",
        server.base_url().trim_start_matches("https://")
    );
    let dsn_file = TempFileGuard::new_secret(label, &format!("{dsn}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dsn_file.path, std::fs::Permissions::from_mode(0o440))
            .expect("chmod 0440 dsn file");
    }
    (server, dsn_file)
}

fn sentry_envelopes(server: &SyntheticHttpsServer, kind: &str) -> Vec<String> {
    server
        .recorded()
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/api/42/envelope/")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .filter(|b| b.contains(&format!("\"type\":\"{kind}\"")))
        .collect()
}

#[test]
fn alert_bridge_surfaces_disk_and_journald_source_failures_and_never_checks_in_ok() {
    let (sentry_server, dsn_file) = accepting_sentry_sink("ab-src-dsn");
    let state_path = unique_temp_path("bridge-source-failure-state.json");
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-source-failure"
environment = "staging"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 120
host_name = "observer-src"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[[modules.alert_bridge.sources.host.disk_mounts]]
label = "root"
path = "/"
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_SRC_DSN_FILE"
ca_cert_file_env = "PRISM_SRC_CA"
cron_monitor_slug = "hub-system-check"
timeout_seconds = 5
max_attempts = 1
"#,
        state_path.display()
    ))
    .expect("parse config");
    let dsn_path = dsn_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_server.ca_cert_path().to_string_lossy().into_owned();
    let env_lookup = |name: &str| match name {
        "PRISM_SRC_DSN_FILE" => Some(dsn_path.clone()),
        "PRISM_SRC_CA" => Some(ca_path.clone()),
        _ => None,
    };
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");

    let report = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_000,
        env_lookup,
        |_| Err("df timed out".to_string()),
        |_cursor, _limit| Err("journalctl exited non-zero".to_string()),
    ))
    .expect("runtime")
    .expect("run cycle");

    assert!(!report.ok, "a failed source must never report ok");
    assert_eq!(report.host_alerts, 2);
    assert!(report.errors.iter().any(|e| e.contains("disk:root")));
    assert!(report.errors.iter().any(|e| e.contains("journald")));
    assert_eq!(report.last_success_unix_secs, None);
    assert_eq!(report.stdout_events.len(), 2);

    let source_events = sentry_envelopes(&sentry_server, "event")
        .into_iter()
        .filter(|e| e.contains("host.source.unavailable"))
        .count();
    assert_eq!(source_events, 2);
    let checkins = sentry_envelopes(&sentry_server, "check_in");
    assert_eq!(checkins.len(), 2);
    assert!(
        checkins[1].contains("\"status\":\"error\""),
        "{}",
        checkins[1]
    );

    // The same persistent failure is deduplicated (state persisted), yet still errors the cycle.
    let report2 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_120,
        env_lookup,
        |_| Err("df timed out".to_string()),
        |_cursor, _limit| Err("journalctl exited non-zero".to_string()),
    ))
    .expect("runtime")
    .expect("run cycle 2");
    assert!(!report2.ok);
    assert_eq!(report2.host_alerts, 0);
    let checkins = sentry_envelopes(&sentry_server, "check_in");
    assert!(
        checkins[3].contains("\"status\":\"error\""),
        "{}",
        checkins[3]
    );

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_openobserve_outage_still_reaches_sentry_with_sink_failure_row() {
    for budget in [1, 2] {
        openobserve_outage_sentry_budget(budget);
    }
}

fn openobserve_outage_sentry_budget(budget: usize) {
    let (sentry_server, dsn_file) = accepting_sentry_sink("ab-oo-down-dsn");
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("addr").port()
    };
    let oo_write_file = TempFileGuard::new_secret("ab-oo-down-write", "writer:synth-write\n");
    let state_path = unique_temp_path("bridge-oo-down-state.json");
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-oo-down"
environment = "staging"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_OOD_READ"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:{closed_port}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 120
host_name = "observer-oo-down"
max_events_per_hour = 30
[modules.alert_bridge.sources]
openobserve_health = true
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "sentry_issues"
auth_file_env = "PRISM_OOD_WRITE_FILE"
[modules.alert_bridge.sinks.sentry]
enabled = true
max_events_per_hour = {budget}
dsn_file_env = "PRISM_OOD_DSN_FILE"
ca_cert_file_env = "PRISM_OOD_CA"
cron_monitor_slug = "hub-system-check"
timeout_seconds = 5
max_attempts = 1
"#,
        state_path.display()
    ))
    .expect("parse config");
    let dsn_path = dsn_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_server.ca_cert_path().to_string_lossy().into_owned();
    let write_path = oo_write_file.path.to_string_lossy().into_owned();
    let env_lookup = |name: &str| match name {
        "PRISM_OOD_DSN_FILE" => Some(dsn_path.clone()),
        "PRISM_OOD_CA" => Some(ca_path.clone()),
        "PRISM_OOD_WRITE_FILE" => Some(write_path.clone()),
        "PRISM_OOD_READ" => Some("reader:synth-read".to_string()),
        _ => None,
    };
    let oo_client =
        oxi_prism_adapters::openobserve::AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
            &cfg,
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(2),
            env_lookup,
        )
        .expect("build openobserve client");
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");

    let report = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        Some(&oo_client),
        1_797_490_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| Ok(Vec::new()),
    ))
    .expect("runtime")
    .expect("run cycle");

    assert!(!report.ok);
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.starts_with("openobserve sink:")),
        "{:?}",
        report.errors
    );
    // The failure-report dispatch must share the original dispatch's budget.
    assert_eq!(report.sentry_events, budget);
    let events = sentry_envelopes(&sentry_server, "event").join("\n");
    assert!(events.contains("openobserve.unreachable"), "{events}");
    assert_eq!(events.contains("alert_bridge.sink.failed"), budget == 2);
    let checkins = sentry_envelopes(&sentry_server, "check_in");
    assert!(
        checkins[1].contains("\"status\":\"error\""),
        "{}",
        checkins[1]
    );
    assert!(
        report
            .stdout_events
            .iter()
            .any(|e| e.contains("alert_bridge.sink.failed"))
    );

    let _ = std::fs::remove_file(&state_path);
}

/// Alert bridge with Sentry enabled but no loadable DSN, plus stdout and a recording webhook.
fn bridge_with_unloadable_sentry_dsn(
    label: &str,
) -> (
    oxi_prism_adapters::alert_bridge::AsyncAlertBridge,
    SyntheticHttpServer,
    std::path::PathBuf,
) {
    let webhook_server =
        SyntheticHttpServer::start(Arc::new(|_req, _addr| (200, "OK", vec![], b"{}".to_vec())));
    let state_path = unique_temp_path(label);
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-dsn-missing"
environment = "staging"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 120
host_name = "observer-dsn"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = true
[modules.alert_bridge.sinks.webhook]
enabled = true
timeout_seconds = 5
max_attempts = 1
[modules.alert_bridge.sinks.webhook.endpoint]
url = "{}/alerts"
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_DSN_MISSING_FILE"
cron_monitor_slug = "hub-system-check"
"#,
        state_path.display(),
        webhook_server.base_url()
    ))
    .expect("parse config");
    let bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");
    (bridge, webhook_server, state_path)
}

fn webhook_bodies(server: &SyntheticHttpServer) -> Vec<String> {
    server
        .recorded()
        .iter()
        .filter(|r| r.method == "POST")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect()
}

#[test]
fn alert_bridge_unloadable_sentry_dsn_is_reported_even_on_a_quiet_cycle() {
    let (mut bridge, webhook_server, state_path) =
        bridge_with_unloadable_sentry_dsn("bridge-dsn-quiet-state.json");

    // Quiet host source (no mounts, empty journal): the cycle has no rows of its own.
    let report = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_000,
        |_| None,
        |_| Ok(10.0),
        |_cursor, _limit| Ok(Vec::new()),
    ))
    .expect("runtime")
    .expect("run cycle");

    assert!(!report.ok);
    assert!(
        report.errors.iter().any(|e| e.starts_with("sentry sink:")),
        "{:?}",
        report.errors
    );
    assert_eq!(report.last_success_unix_secs, None);
    assert!(
        report
            .stdout_events
            .iter()
            .any(|e| e.contains("alert_bridge.sink.failed"))
    );
    assert_eq!(report.webhook_events, 1);
    let bodies = webhook_bodies(&webhook_server);
    assert_eq!(bodies.len(), 1);
    assert!(
        bodies[0].contains("alert_bridge.sink.failed"),
        "{}",
        bodies[0]
    );
    assert!(bodies[0].contains("\"sink\":\"sentry\""), "{}", bodies[0]);

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_receiver_still_delivers_other_sinks_when_sentry_forwarder_cannot_be_built() {
    let (mut bridge, webhook_server, state_path) =
        bridge_with_unloadable_sentry_dsn("bridge-dsn-receiver-state.json");

    let row = serde_json::json!({
        "severity": "ERROR",
        "event.name": "external.alert",
        "message": "received alert",
        "signature": "external-alert-1",
    });
    let result = oxi_prism::runtime::try_block_on(bridge.deliver_received_rows(
        vec![row],
        1_797_490_000,
        |_| None,
    ))
    .expect("runtime");

    let err = result.expect_err("a failed Sentry sink must still fail the delivery");
    assert!(err.to_string().contains("sentry sink"), "{err}");
    // The webhook got the alert itself and then the Sentry sink-failure row.
    let bodies = webhook_bodies(&webhook_server);
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert!(bodies[0].contains("external.alert"), "{}", bodies[0]);
    assert!(
        bodies[1].contains("alert_bridge.sink.failed"),
        "{}",
        bodies[1]
    );

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_receiver_counts_partial_sentry_acknowledgements_across_reload() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let server = SyntheticHttpsServer::start(Arc::new(move |_req, _addr| {
        if hits_bg.fetch_add(1, Ordering::SeqCst) == 1 {
            (401, "Unauthorized", vec![], b"rejected".to_vec())
        } else {
            (200, "OK", vec![], b"{}".to_vec())
        }
    }));
    let dsn = format!(
        "https://{}@{}/42",
        "0123456789abcdef0123456789abcdef",
        server.base_url().trim_start_matches("https://")
    );
    let dsn_file = TempFileGuard::new_secret("ab-partial-dsn", &format!("{dsn}\n"));
    let state_path = unique_temp_path("bridge-partial-budget-state.json");
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-partial-budget"
environment = "test"
[modules.alert_bridge]
enabled = true
state_file = "{}"
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_PARTIAL_DSN"
ca_cert_file_env = "PRISM_PARTIAL_CA"
max_events_per_hour = 2
max_attempts = 1
"#,
        state_path.display()
    ))
    .expect("config");
    let env = |name: &str| match name {
        "PRISM_PARTIAL_DSN" => Some(dsn_file.path.to_string_lossy().into_owned()),
        "PRISM_PARTIAL_CA" => Some(server.ca_cert_path().to_string_lossy().into_owned()),
        _ => None,
    };
    let row = |sig: &str| {
        serde_json::json!({
            "severity":"ERROR", "event.name":"external.alert",
            "message":sig, "signature":sig,
        })
    };
    let mut bridge =
        oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None).expect("bridge");
    let first = oxi_prism::runtime::try_block_on(bridge.deliver_received_rows(
        vec![row("one"), row("two")],
        1_797_490_000,
        env,
    ))
    .expect("runtime");
    assert!(first.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    drop(bridge);
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("reload persisted budget");
    let second = oxi_prism::runtime::try_block_on(bridge.deliver_received_rows(
        vec![row("three"), row("four")],
        1_797_490_001,
        env,
    ))
    .expect("runtime")
    .expect("delivery");
    assert_eq!(second.sentry_events, 1, "only one remaining accepted event");
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_recurring_structured_alerts_emit_identical_stable_sentry_fingerprint_and_deduplicate()
 {
    let (sentry_server, dsn_file) = accepting_sentry_sink("ab-fp-dsn");
    let state_path = unique_temp_path("bridge-stable-fp-state.json");
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-stable-fp"
environment = "staging"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-01"
max_events_per_hour = 60
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_FP_DSN_FILE"
ca_cert_file_env = "PRISM_FP_CA"
timeout_seconds = 5
max_attempts = 1
"#,
        state_path.display()
    ))
    .expect("parse config");
    let dsn_path = dsn_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_server.ca_cert_path().to_string_lossy().into_owned();
    let env_lookup = |name: &str| match name {
        "PRISM_FP_DSN_FILE" => Some(dsn_path.clone()),
        "PRISM_FP_CA" => Some(ca_path.clone()),
        _ => None,
    };
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");

    let rep1 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f1".to_string()),
                    unit: "fleet-watch.service".to_string(),
                    priority: "3".to_string(),
                    message: "FLEET_HEALTH_ALERT failed_units=svc-b.service,svc-a.service pid=1001 port=8080 ts=1797490000 request_id=req-111 at 2026-12-20T04:00:00Z".to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f2".to_string()),
                    unit: "automation.service".to_string(),
                    priority: "3".to_string(),
                    message: "AUTOMATION_HEALTH_ALERT schedule=daily-digest run_id=550e8400-e29b-41d4-a716-446655440000 epoch=1797490000".to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f3".to_string()),
                    unit: "site-watch.service".to_string(),
                    priority: "3".to_string(),
                    message: "SITE_HEALTH_ALERT sites=https://z.example.invalid:443/health?r=1,https://a.example.invalid:8443/health?r=2 pid=420".to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 1");
    assert!(rep1.ok, "errors={:?}", rep1.errors);
    assert_eq!(rep1.sentry_events, 3);

    let rep2 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_060,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f4".to_string()),
                    unit: "fleet-watch.service".to_string(),
                    priority: "3".to_string(),
                    message: "FLEET_HEALTH_ALERT failed_units=svc-a.service,svc-b.service pid=9999 port=9096 ts=1797490060 request_id=req-222 at 2026-12-20T04:01:00Z".to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f5".to_string()),
                    unit: "automation.service".to_string(),
                    priority: "3".to_string(),
                    message: "AUTOMATION_HEALTH_ALERT schedule=daily-digest run_id=11111111-2222-3333-4444-555555555555 epoch=1797490060".to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f6".to_string()),
                    unit: "site-watch.service".to_string(),
                    priority: "3".to_string(),
                    message: "SITE_HEALTH_ALERT sites=https://a.example.invalid:443/health?r=99,https://z.example.invalid:8443/health?r=88 pid=888".to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 2");
    assert!(rep2.ok, "errors={:?}", rep2.errors);
    assert_eq!(
        rep2.sentry_events, 0,
        "recurring 60s alerts with volatile fields must deduplicate within the dedup window"
    );

    let rep3 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_494_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("f7".to_string()),
                    unit: "fleet-watch.service".to_string(),
                    priority: "3".to_string(),
                    message: "FLEET_HEALTH_ALERT failed_units=svc-a.service,svc-b.service pid=7777 port=7096 ts=1797494000 request_id=req-999 at 2026-12-20T05:06:40Z".to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 3");
    assert!(rep3.ok, "errors={:?}", rep3.errors);
    assert_eq!(rep3.sentry_events, 1);

    let event_envelopes = sentry_envelopes(&sentry_server, "event");
    assert_eq!(event_envelopes.len(), 4);
    let parse_fp = |env: &str| -> Value {
        let payload: Value =
            serde_json::from_str(env.lines().nth(2).expect("event line")).expect("event json");
        payload["fingerprint"].clone()
    };
    let fleet_fp_1 = parse_fp(&event_envelopes[0]);
    let auto_fp_1 = parse_fp(&event_envelopes[1]);
    let site_fp_1 = parse_fp(&event_envelopes[2]);
    let fleet_fp_3 = parse_fp(&event_envelopes[3]);
    assert_eq!(
        fleet_fp_1,
        serde_json::json!([
            "prism-alert",
            "fleet_health_alert",
            "node-01",
            "svc-a.service,svc-b.service"
        ])
    );
    assert_eq!(
        fleet_fp_1, fleet_fp_3,
        "re-emitted alert after dedup expiry must keep identical Sentry fingerprint"
    );
    assert_eq!(
        auto_fp_1,
        serde_json::json!([
            "prism-alert",
            "automation_health_alert",
            "node-01",
            "daily-digest"
        ])
    );
    assert_eq!(
        site_fp_1,
        serde_json::json!([
            "prism-alert",
            "site_health_alert",
            "node-01",
            "https://a.example.invalid/health,https://z.example.invalid/health"
        ])
    );

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn alert_bridge_structured_json_alerts_collapse_into_one_sentry_issue_with_scrubbed_extra() {
    let (sentry_server, dsn_file) = accepting_sentry_sink("ab-json-fp-dsn");
    let state_path = unique_temp_path("bridge-json-fp-state.json");
    let cfg = oxi_prism_core::config::PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "bridge-json-fp"
environment = "production"
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-01"
max_events_per_hour = 60
[modules.alert_bridge.sources.host]
enabled = true
journald = true
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_JSON_FP_DSN_FILE"
ca_cert_file_env = "PRISM_JSON_FP_CA"
timeout_seconds = 5
max_attempts = 1
"#,
        state_path.display()
    ))
    .expect("parse config");
    let dsn_path = dsn_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_server.ca_cert_path().to_string_lossy().into_owned();
    let env_lookup = |name: &str| match name {
        "PRISM_JSON_FP_DSN_FILE" => Some(dsn_path.clone()),
        "PRISM_JSON_FP_CA" => Some(ca_path.clone()),
        _ => None,
    };
    let mut bridge = oxi_prism_adapters::alert_bridge::AsyncAlertBridge::load(&cfg, None)
        .expect("load alert bridge");

    let secret_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let fleet_msg_1 = format!(
        r#"FLEET_HEALTH_ALERT {{"alert_targets":["telegram","sentry"],"checked_at_unix":1797490000,"client_tunnel_failures":["client-a:down","client-b:timeout"],"down_tunnels":[20001],"healthy_count":8,"kind":"fleet_health","sleeping_tunnels":[20002],"total_count":10,"unhealthy_endpoints":["http://127.0.0.1:5080/healthz"],"token":"{secret_tok}"}}"#
    );
    let auto_msg_1 = r#"AUTOMATION_HEALTH_ALERT {"checked_at_unix":1797490000,"kind":"automation_not_working","schedules":[{"id":"fleet-health-probe","state":"failed","last_run_at":"2026-12-20T04:00:00Z","last_status":"failed"}]}"#.to_string();
    let site_msg_1 = r#"SITE_HEALTH_ALERT {"base_url":"https://site-a.example.invalid","build_id":null,"build_ids":[],"failures":["/:http_status"],"ok":false,"pages":[{"http_status":502,"latency_ms":420,"ok":false,"path":"/","reason":"http_status"}],"site":"site-a","via":"edge-01"}"#.to_string();
    let worker_msg_1 = r#"WORKER_DELIVERY_ERROR {"event":"activity_failed","activity_type":"fleet_probe","run_id":"550e8400-e29b-41d4-a716-446655440000","error":"timeout 30001ms"}"#.to_string();

    let rep1 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j1".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: fleet_msg_1.clone(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j2".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: auto_msg_1.clone(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j3".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: site_msg_1.clone(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j4".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: worker_msg_1.clone(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 1");
    assert!(rep1.ok, "errors={:?}", rep1.errors);
    assert_eq!(rep1.sentry_events, 4);

    let rep2 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_490_060,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j5".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"FLEET_HEALTH_ALERT {"alert_targets":["sentry"],"checked_at_unix":1797490060,"client_tunnel_failures":["client-c:refused","client-a:down"],"down_tunnels":[20001,20003],"healthy_count":5,"kind":"fleet_health","sleeping_tunnels":[],"total_count":12,"unhealthy_endpoints":["http://127.0.0.1:8080/healthz","http://127.0.0.1:5080/healthz"]}"#.to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j6".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"AUTOMATION_HEALTH_ALERT {"checked_at_unix":1797490060,"kind":"automation_not_working","schedules":[{"id":"daily-digest","state":"overdue","last_run_at":"2026-12-20T04:01:00Z","last_status":"timed_out"},{"id":"fleet-health-probe","state":"paused","last_run_at":"2026-12-20T04:01:00Z","last_status":"paused"}]}"#.to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j7".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"SITE_HEALTH_ALERT {"base_url":"https://site-a.example.invalid","build_id":null,"build_ids":[],"failures":["/:truncated_body"],"ok":false,"pages":[{"http_status":200,"latency_ms":915,"ok":false,"path":"/","reason":"truncated_body"}],"site":"site-a","via":"edge-01"}"#.to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j8".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"WORKER_DELIVERY_ERROR {"event":"activity_failed","activity_type":"fleet_probe","run_id":"11111111-2222-3333-4444-555555555555","error":"timeout 30455ms"}"#.to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 2");
    assert!(rep2.ok, "errors={:?}", rep2.errors);
    assert_eq!(
        rep2.sentry_events, 0,
        "Sentry has these alerts already, also when names, counts and times change"
    );
    assert!(rep2.host_alerts >= 2, "{}", rep2.host_alerts);

    let rep3 = oxi_prism::runtime::try_block_on(bridge.run_cycle_with_env_and_probes(
        None,
        None,
        1_797_494_000,
        env_lookup,
        |_| Ok(10.0),
        |_cursor, _limit| {
            Ok(vec![
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j9".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"FLEET_HEALTH_ALERT {"alert_targets":[],"checked_at_unix":1797494000,"client_tunnel_failures":["client-z:down"],"down_tunnels":[],"healthy_count":9,"kind":"fleet_health","sleeping_tunnels":[20002],"total_count":10,"unhealthy_endpoints":[]}"#.to_string(),
                },
                oxi_prism_core::alert_bridge::JournalEntry {
                    cursor: Some("j10".to_string()),
                    unit: "delivery-worker.service".to_string(),
                    priority: "3".to_string(),
                    message: r#"AUTOMATION_HEALTH_ALERT {"checked_at_unix":1797494000,"kind":"automation_not_working","schedules":[{"id":"policy-guard","state":"failed","last_run_at":"2026-12-20T05:06:40Z","last_status":"error"}]}"#.to_string(),
                },
            ])
        },
    ))
    .expect("runtime")
    .expect("cycle 3");
    assert!(rep3.ok, "errors={:?}", rep3.errors);
    assert_eq!(rep3.sentry_events, 2);

    let event_envelopes = sentry_envelopes(&sentry_server, "event");
    assert_eq!(event_envelopes.len(), 6);
    let parse_event = |env: &str| -> Value {
        serde_json::from_str(env.lines().nth(2).expect("event line")).expect("event json")
    };
    let fleet_ev_1 = parse_event(&event_envelopes[0]);
    let auto_ev_1 = parse_event(&event_envelopes[1]);
    let site_ev_1 = parse_event(&event_envelopes[2]);
    let worker_ev_1 = parse_event(&event_envelopes[3]);
    let fleet_ev_3 = parse_event(&event_envelopes[4]);
    let auto_ev_3 = parse_event(&event_envelopes[5]);

    assert_eq!(
        fleet_ev_1["fingerprint"],
        serde_json::json!([
            "prism-alert",
            "fleet_health_alert",
            "node-01",
            "fleet_health"
        ])
    );
    assert_eq!(fleet_ev_1["fingerprint"], fleet_ev_3["fingerprint"]);
    assert_eq!(
        auto_ev_1["fingerprint"],
        serde_json::json!([
            "prism-alert",
            "automation_health_alert",
            "node-01",
            "automation_not_working"
        ])
    );
    assert_eq!(auto_ev_1["fingerprint"], auto_ev_3["fingerprint"]);
    assert_eq!(
        site_ev_1["fingerprint"],
        serde_json::json!(["prism-alert", "site_health_alert", "node-01", "site-a"])
    );
    assert_eq!(
        worker_ev_1["fingerprint"],
        serde_json::json!([
            "prism-alert",
            "worker_delivery_error",
            "node-01",
            "activity_failed",
            "fleet_probe"
        ])
    );

    let raw_env_0 = &event_envelopes[0];
    assert!(
        !raw_env_0.contains(secret_tok),
        "secret token leaked into Sentry envelope: {raw_env_0}"
    );
    assert_eq!(fleet_ev_1["extra"]["alert_payload"]["kind"], "fleet_health");
    assert_eq!(fleet_ev_1["extra"]["alert_payload"]["healthy_count"], 8);
    assert_eq!(fleet_ev_1["extra"]["alert_payload"]["total_count"], 10);
    assert_eq!(
        fleet_ev_1["extra"]["alert_payload"]["client_tunnel_failures"],
        serde_json::json!(["client-a:down", "client-b:timeout"])
    );
    assert_eq!(fleet_ev_1["extra"]["alert_payload"]["token"], "[REDACTED]");
    assert_eq!(
        auto_ev_1["extra"]["alert_payload"]["schedules"][0]["id"],
        "fleet-health-probe"
    );

    let _ = std::fs::remove_file(&state_path);
}
