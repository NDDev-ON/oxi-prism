mod support;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use support::{SyntheticHttpServer, SyntheticHttpsServer, TempFileGuard, bin_path, repo_root};

fn load_fixture(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel))
        .unwrap_or_else(|e| panic!("read fixture {rel}: {e}"))
}

fn recent_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 120
}

#[test]
fn doctor_lists_projects_offline_and_report_shares_samples_across_projects() {
    let server = SyntheticHttpsServer::start(Arc::new(|req, _| {
        if req.target.contains("/limited/") {
            return (429, "Too Many Requests", vec![], b"slow down".to_vec());
        }
        let count = if req.target.contains("/primary/") {
            11
        } else {
            1
        };
        let issues: Vec<_> = (1..=count)
            .map(|id| {
                serde_json::json!({
                    "id":id.to_string(), "title":"timeout", "firstSeen":"2026-01-01T00:00:00Z",
                    "lastSeen":"2026-01-01T00:00:00Z"
                })
            })
            .collect();
        (200, "OK", vec![], serde_json::to_vec(&issues).unwrap())
    }));
    let cfg = TempFileGuard::new(
        "multi-report.toml",
        &format!(
            r#"
schema = 1
[project]
id = "demo"
environment = "test"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo"
project = "primary"
projects = ["limited", "primary", "other"]
auth_env = "PRISM_TEST_READ"
ca_cert_file_env = "PRISM_TEST_CA"
[modules.sentry.api.endpoint]
url = "{}"
"#,
            server.base_url()
        ),
    );
    let run = |args: &[&str]| -> Value {
        let out = Command::new(bin_path())
            .args(args)
            .args(["--json", "--config"])
            .arg(&cfg.path)
            .env("PRISM_TEST_READ", "test")
            .env("PRISM_TEST_CA", server.ca_cert_path())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let doctor = run(&["doctor"]);
    assert!(doctor.to_string().contains("primary, limited, other"));
    assert!(server.recorded().is_empty());
    let report = run(&["report", "--now-unix-secs", "1767229200"]);
    assert_eq!(server.recorded().len(), 3);
    let summary = &report["sentry"];
    assert_eq!(summary["project"], "primary");
    assert_eq!(
        summary["projects"],
        serde_json::json!(["primary", "limited", "other"])
    );
    assert_eq!(summary["rate_limited"], true);
    assert!(summary["errors"][0].as_str().unwrap().contains("limited"));
    assert_eq!(summary["unresolved_issue_count"], 12);
    assert_eq!(summary["new_24h_issue_count"], 12);
    assert_eq!(summary["active_24h_issue_count"], 12);
    let sample = summary["unresolved_issues"].as_array().unwrap();
    assert_eq!(sample.len(), 10);
    assert_eq!(sample[0]["project"], "primary");
    assert_eq!(sample[1]["project"], "other");
}

#[test]
fn end_to_end_sentry_pagination_correlation_incidents_report_and_mcp() {
    let now = recent_unix_time();
    let sentry_page1 = load_fixture("fixtures/sentry/issues-page-1.json");
    let sentry_page2 = load_fixture("fixtures/sentry/issues-page-2.json");
    let mut event_fixture: Value =
        serde_json::from_str(&load_fixture("fixtures/sentry/issue-events.json")).unwrap();
    for event in event_fixture.as_array_mut().unwrap() {
        event["dateCreated"] = serde_json::json!(now.to_string());
    }
    let sentry_events = event_fixture.to_string();
    let sentry_token = "sntryu_synth_read_canary_11223344";
    let oo_token = "reader:oo-synth-canary-55667788";

    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, addr| {
        if req
            .target
            .starts_with("/api/0/projects/demo-org/demo-project/issues/")
        {
            if req.target.contains("cursor=page2") {
                let link = format!(
                    "<https://{addr}/api/0/projects/demo-org/demo-project/issues/?cursor=page3>; rel=\"next\"; results=\"false\""
                );
                (
                    200,
                    "OK",
                    vec![
                        ("Link".to_string(), link),
                        ("X-Sentry-Rate-Limit-Limit".to_string(), "100".to_string()),
                        (
                            "X-Sentry-Rate-Limit-Remaining".to_string(),
                            "90".to_string(),
                        ),
                    ],
                    sentry_page2.as_bytes().to_vec(),
                )
            } else {
                let link = format!(
                    "<https://{addr}/api/0/projects/demo-org/demo-project/issues/?query=is:unresolved&limit=50&cursor=page2>; rel=\"next\"; results=\"true\""
                );
                (
                    200,
                    "OK",
                    vec![
                        ("Link".to_string(), link),
                        ("X-Sentry-Rate-Limit-Limit".to_string(), "100".to_string()),
                        (
                            "X-Sentry-Rate-Limit-Remaining".to_string(),
                            "91".to_string(),
                        ),
                    ],
                    sentry_page1.as_bytes().to_vec(),
                )
            }
        } else if req.target.starts_with("/api/0/issues/1001/events/") {
            (200, "OK", vec![], sentry_events.as_bytes().to_vec())
        } else if req.target.starts_with("/api/0/issues/1002/events/") {
            let ev2 = serde_json::json!([
                {
                    "eventID": "fedcba9876543210fedcba9876543210",
                    "groupID": "1002",
                    "release": "gateway@1.5.0",
                    "fingerprints": ["gateway-timeout"],
                    "level": "error",
                    "message": "Gateway timeout waiting for backend",
                    "dateCreated": (now + 60).to_string(),
                    "tags": [
                        {"key": "service", "value": "edge-gateway"},
                        {"key": "host_id", "value": "edge-01"}
                    ]
                }
            ]);
            (200, "OK", vec![], ev2.to_string().into_bytes())
        } else {
            (404, "Not Found", vec![], b"{}".to_vec())
        }
    }));

    let healthz = load_fixture("fixtures/openobserve/healthz.json");
    let streams = load_fixture("fixtures/openobserve/streams.json");
    let alerts = load_fixture("fixtures/openobserve/alerts.json");
    let dashboards = load_fixture("fixtures/openobserve/dashboards.json");
    let prom_query = load_fixture("fixtures/openobserve/prom-query.json");

    let oo_server = SyntheticHttpServer::start(Arc::new(move |req, _addr| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/healthz") => (200, "OK", vec![], healthz.as_bytes().to_vec()),
            ("GET", "/api/default/streams") => (200, "OK", vec![], streams.as_bytes().to_vec()),
            ("GET", "/api/v2/default/alerts") => (200, "OK", vec![], alerts.as_bytes().to_vec()),
            ("GET", "/api/default/dashboards") => {
                (200, "OK", vec![], dashboards.as_bytes().to_vec())
            }
            ("GET", p) if p.starts_with("/api/default/prometheus/api/v1/query?") => {
                (200, "OK", vec![], prom_query.as_bytes().to_vec())
            }
            ("POST", "/api/default/_search?type=logs") => {
                let hits = serde_json::json!({
                    "took": 5,
                    "total": 2,
                    "hits": [
                        {
                            "_timestamp": (now + 6) * 1_000_000,
                            "trace_id": "abcdef0123456789abcdef0123456789",
                            "host_id": "app-01",
                            "probe_id": "catalog-api",
                            "service_name": "catalog-api",
                            "level": "error",
                            "message": "pool exhausted for card=4000-0000-0000-0002 phone=+1 (555) 010-9988"
                        },
                        {
                            "_timestamp": (now + 65) * 1_000_000,
                            "host_id": "edge-01",
                            "probe_id": "edge-gateway",
                            "service_name": "edge-gateway",
                            "release": "gateway@1.5.0",
                            "fingerprint": "gateway-timeout",
                            "level": "error",
                            "message": "gateway timeout"
                        }
                    ]
                });
                (200, "OK", vec![], hits.to_string().into_bytes())
            }
            _ => (404, "Not Found", vec![], b"{}".to_vec()),
        }
    }));

    let sentry_token_file =
        TempFileGuard::new_secret("sentry-read-tok", &format!("{sentry_token}\n"));
    let oo_token_file = TempFileGuard::new_secret("oo-read-tok", &format!("{oo_token}\n"));
    let cfg = TempFileGuard::new(
        "correlate.toml",
        &format!(
            r#"
schema = 1
[project]
id = "phase2-corr"
environment = "staging"
[scrub]
profile = "strict"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_TEST_OO_FILE"
[modules.openobserve.endpoint]
url = "{}"
[modules.sentry]
enabled = true
mode = "readonly"
max_errors_per_hour = 0
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_TEST_SENTRY_FILE"
ca_cert_file_env = "PRISM_TEST_SENTRY_CA"
page_size = 50
max_pages = 5
[modules.sentry.api.endpoint]
url = "{}"
[[probes]]
id = "root-filesystem"
kind = "filesystem"
target = "/"
"#,
            oo_server.base_url(),
            sentry_server.base_url()
        ),
    );
    let inv_path = repo_root().join("fixtures/inventory/three-hosts.v1.json");

    // 1. CLI correlate --trace --json
    let trace_out = Command::new(bin_path())
        .args([
            "correlate",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--trace",
            "abcdef0123456789abcdef0123456789",
            "--json",
        ])
        .env("PRISM_TEST_OO_FILE", &oo_token_file.path)
        .env("PRISM_TEST_SENTRY_FILE", &sentry_token_file.path)
        .env("PRISM_TEST_SENTRY_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run correlate --trace");
    assert!(
        trace_out.status.success(),
        "correlate failed: {}",
        String::from_utf8_lossy(&trace_out.stderr)
    );
    let trace_stdout = String::from_utf8(trace_out.stdout).expect("utf8");
    let trace_json: Value = serde_json::from_str(&trace_stdout).expect("valid json");
    assert_eq!(trace_json["schema"], 1);
    assert_eq!(trace_json["confidence_counts"]["exact_trace"], 1);
    assert_eq!(trace_json["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(
        trace_json["incidents"][0]["trace_id"],
        "abcdef0123456789abcdef0123456789"
    );

    // Verify strict PII and secrets never appear anywhere in CLI output.
    for forbidden in [
        sentry_token,
        oo_token,
        "4000-0000-0000-0002",
        "010-9988",
        "jane@example.invalid",
        "sensitive@example.invalid",
        "198.51.100.7",
        "raw-cookie-val",
    ] {
        assert!(
            !trace_stdout.contains(forbidden),
            "correlate stdout leaked '{forbidden}': {trace_stdout}"
        );
    }

    // 2. CLI incidents --json (unfiltered: exact_trace + release_fingerprint)
    let inc_out = Command::new(bin_path())
        .args([
            "incidents",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_TEST_OO_FILE", &oo_token_file.path)
        .env("PRISM_TEST_SENTRY_FILE", &sentry_token_file.path)
        .env("PRISM_TEST_SENTRY_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run incidents");
    assert!(
        inc_out.status.success(),
        "incidents failed: {}",
        String::from_utf8_lossy(&inc_out.stderr)
    );
    let inc_json: Value = serde_json::from_slice(&inc_out.stdout).expect("incidents json");
    assert_eq!(inc_json["confidence_counts"]["exact_trace"], 1);
    assert_eq!(inc_json["confidence_counts"]["release_fingerprint"], 1);
    assert_eq!(inc_json["incidents"].as_array().unwrap().len(), 2);

    // 3. Enriched report --json includes sentry summary
    let rep_out = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_TEST_OO_FILE", &oo_token_file.path)
        .env("PRISM_TEST_SENTRY_FILE", &sentry_token_file.path)
        .env("PRISM_TEST_SENTRY_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run enriched report");
    assert!(
        rep_out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&rep_out.stderr)
    );
    let rep_json: Value = serde_json::from_slice(&rep_out.stdout).expect("report json");
    assert_eq!(rep_json["sentry"]["enabled"], true);
    assert!(rep_json["sentry"].get("projects").is_none());
    assert!(
        rep_json["sentry"]["unresolved_issues"][0]
            .get("project")
            .is_none()
    );
    assert_eq!(rep_json["sentry"]["unresolved_issue_count"], 2);
    assert_eq!(rep_json["sentry"]["correlated_incident_count"], 2);
    assert_eq!(rep_json["sentry"]["rate_limited"], false);

    // 4. MCP prism_correlate + prism_incidents end-to-end
    let mut child = Command::new(bin_path())
        .args([
            "mcp",
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--stdio",
        ])
        .env("PRISM_TEST_OO_FILE", &oo_token_file.path)
        .env("PRISM_TEST_SENTRY_FILE", &sentry_token_file.path)
        .env("PRISM_TEST_SENTRY_CA", sentry_server.ca_cert_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve");

    let mcp_in = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"prism_correlate","arguments":{"trace":"abcdef0123456789abcdef0123456789","window_seconds":600}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prism_incidents","arguments":{"window_seconds":600}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prism_correlate","arguments":{"trace":"bad-trace"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prism_correlate","arguments":{"unexpected":1}}}"#,
    ]
    .join("\n")
        + "\n";
    child
        .stdin
        .take()
        .unwrap()
        .write_all(mcp_in.as_bytes())
        .unwrap();
    let mcp_out = child.wait_with_output().expect("wait mcp");
    assert!(mcp_out.status.success());
    let mcp_stdout = String::from_utf8(mcp_out.stdout).expect("utf8");
    assert!(!mcp_stdout.contains(sentry_token));
    assert!(!mcp_stdout.contains(oo_token));
    assert!(!mcp_stdout.contains("4000-0000-0000-0002"));
    assert!(!mcp_stdout.contains("010-9988"));
    assert!(!mcp_stdout.contains("user@example.invalid"));
    assert!(!mcp_stdout.contains("192.0.2.40"));
    assert!(!mcp_stdout.contains("192.0.2.41"));
    let frames: Vec<Value> = mcp_stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("frame json"))
        .collect();
    assert_eq!(frames.len(), 5);
    assert_eq!(
        frames[1]["result"]["structuredContent"]["confidence_counts"]["exact_trace"],
        1
    );
    assert_eq!(
        frames[2]["result"]["structuredContent"]["incidents"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(frames[3]["error"]["code"], -32602);
    assert_eq!(frames[4]["error"]["code"], -32602);

    // Every request sent to Sentry MUST be strictly GET with Bearer auth and empty body.
    let sentry_reqs = sentry_server.recorded();
    assert!(!sentry_reqs.is_empty());
    assert!(
        sentry_reqs
            .iter()
            .all(|r| r.method == "GET" && r.body.is_empty())
    );
    assert!(sentry_reqs.iter().all(|r| {
        r.headers.get("authorization").map(String::as_str)
            == Some(&format!("Bearer {sentry_token}"))
    }));
    assert!(!oo_server.recorded().is_empty());
}

#[test]
fn end_to_end_correlation_across_heterogeneous_host_logs_and_otlp_logs() {
    let now = recent_unix_time();
    let sentry_token = "sntryu_synth_hetero_canary_99887766";
    let oo_token = "reader:oo-hetero-canary-44332211";

    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, _addr| {
        if req
            .target
            .starts_with("/api/0/projects/demo-org/demo-project/issues/")
        {
            let issues = serde_json::json!([
                {
                    "id": "3001",
                    "shortId": "DEMO-3001",
                    "title": "OTLP gateway timeout",
                    "culprit": "orders::handle",
                    "level": "error",
                    "status": "unresolved",
                    "count": "4",
                    "userCount": 2,
                    "firstSeen": "2026-12-16T17:55:00Z",
                    "lastSeen": "2026-12-16T18:00:00Z",
                    "permalink": "https://sentry.example/issues/3001/"
                },
                {
                    "id": "3002",
                    "shortId": "DEMO-3002",
                    "title": "Host disk pressure",
                    "culprit": "storage::probe",
                    "level": "warning",
                    "status": "unresolved",
                    "count": "2",
                    "userCount": 1,
                    "firstSeen": "2026-12-16T17:56:00Z",
                    "lastSeen": "2026-12-16T18:01:00Z",
                    "permalink": "https://sentry.example/issues/3002/"
                }
            ]);
            (200, "OK", vec![], issues.to_string().into_bytes())
        } else if req.target.starts_with("/api/0/issues/3001/events/") {
            let events = serde_json::json!([
                {
                    "eventID": "11112222333344445555666677778888",
                    "groupID": "3001",
                    "level": "error",
                    "message": "Orders upstream timeout",
                    "dateCreated": now.to_string(),
                    "tags": [
                        {"key": "service", "value": "orders-api"},
                        {"key": "host_id", "value": "app-01"}
                    ]
                }
            ]);
            (200, "OK", vec![], events.to_string().into_bytes())
        } else if req.target.starts_with("/api/0/issues/3002/events/") {
            let events = serde_json::json!([
                {
                    "eventID": "88887777666655554444333322221111",
                    "groupID": "3002",
                    "level": "warning",
                    "message": "Host storage latency elevated",
                    "dateCreated": (now + 60).to_string(),
                    "tags": [
                        {"key": "service", "value": "storage-agent"},
                        {"key": "host_id", "value": "edge-01"}
                    ]
                }
            ]);
            (200, "OK", vec![], events.to_string().into_bytes())
        } else {
            (404, "Not Found", vec![], b"{}".to_vec())
        }
    }));

    let oo_server = SyntheticHttpServer::start(Arc::new(move |req, _addr| {
        if req.method == "POST" && req.target == "/api/default/_search?type=logs" {
            let payload: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let sql = payload["query"]["sql"].as_str().unwrap_or("");
            if sql.contains("FROM \"host_logs\"") {
                if sql.contains("WHERE UPPER(severity) IN (") && sql.contains("AND host IN (") {
                    let hits = serde_json::json!({
                        "took": 2,
                        "total": 1,
                        "hits": [
                            {
                                "_timestamp": (now + 70) * 1_000_000,
                                "host": "edge-01",
                                "service_name": "storage-agent",
                                "severity": "WARN",
                                "message": "disk queue wait high"
                            }
                        ]
                    });
                    (200, "OK", vec![], hits.to_string().into_bytes())
                } else {
                    (
                        400,
                        "Bad Request",
                        vec![],
                        br#"{"error":"invalid host_logs SQL"}"#.to_vec(),
                    )
                }
            } else if sql.contains("FROM \"otlp_logs\"") {
                if sql.contains("WHERE UPPER(severity_text) IN (")
                    && sql.contains("AND resources_host_name IN (")
                    && !sql.contains("WHERE UPPER(severity) IN (")
                    && !sql.contains("AND host IN (")
                {
                    let hits = serde_json::json!({
                        "took": 2,
                        "total": 1,
                        "hits": [
                            {
                                "_timestamp": (now + 10) * 1_000_000,
                                "resources_host_name": "app-01",
                                "resources_service_name": "orders-api",
                                "severity_text": "ERROR",
                                "message": "orders backend timed out"
                            }
                        ]
                    });
                    (200, "OK", vec![], hits.to_string().into_bytes())
                } else {
                    (
                        400,
                        "Bad Request",
                        vec![],
                        br#"{"error":"invalid otlp_logs SQL"}"#.to_vec(),
                    )
                }
            } else {
                (
                    400,
                    "Bad Request",
                    vec![],
                    br#"{"error":"unexpected stream"}"#.to_vec(),
                )
            }
        } else {
            (404, "Not Found", vec![], b"{}".to_vec())
        }
    }));

    let sentry_token_file =
        TempFileGuard::new_secret("sentry-hetero-tok", &format!("{sentry_token}\n"));
    let oo_token_file = TempFileGuard::new_secret("oo-hetero-tok", &format!("{oo_token}\n"));
    let cfg = TempFileGuard::new(
        "correlate-hetero.toml",
        &format!(
            r#"
schema = 1
[project]
id = "hetero-corr"
environment = "staging"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_HETERO_CORR_OO_FILE"
[modules.openobserve.endpoint]
url = "{}"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
log_host_field = "host"
log_streams = ["host_logs", "otlp_logs"]
[modules.sentry]
enabled = true
mode = "readonly"
max_errors_per_hour = 0
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_HETERO_CORR_SENTRY_FILE"
ca_cert_file_env = "PRISM_HETERO_CORR_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
"#,
            oo_server.base_url(),
            sentry_server.base_url()
        ),
    );
    let inv_path = repo_root().join("fixtures/inventory/three-hosts.v1.json");

    let inc_out = Command::new(bin_path())
        .args([
            "incidents",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_HETERO_CORR_OO_FILE", &oo_token_file.path)
        .env("PRISM_HETERO_CORR_SENTRY_FILE", &sentry_token_file.path)
        .env("PRISM_HETERO_CORR_SENTRY_CA", sentry_server.ca_cert_path())
        .output()
        .expect("run heterogeneous incidents");
    assert!(
        inc_out.status.success(),
        "incidents failed: {}",
        String::from_utf8_lossy(&inc_out.stderr)
    );
    let inc_json: Value = serde_json::from_slice(&inc_out.stdout).expect("incidents json");
    assert_eq!(inc_json["errors"], serde_json::json!([]));
    assert_eq!(
        inc_json["confidence_counts"]["low_confidence_host_service"],
        2
    );
    assert_eq!(inc_json["incidents"].as_array().unwrap().len(), 2);

    let streams: Vec<&str> = inc_json["incidents"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|inc| inc["openobserve_streams"].as_array().unwrap().iter())
        .map(|s| s.as_str().unwrap())
        .collect();
    assert!(streams.contains(&"host_logs"));
    assert!(streams.contains(&"otlp_logs"));

    let oo_reqs = oo_server.recorded();
    assert_eq!(oo_reqs.len(), 2);
}
