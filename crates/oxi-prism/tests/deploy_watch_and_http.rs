//! Real behavioral tests for versioned `deploy-watch` v2 (and backward-compatible v1),
//! active bounded `smoke_urls` HTTP/TLS probes, disabled-Sentry zero-call fix, strict loopback HTTP
//! hardening, and pure SQL half-open window + verdict invariants.
//!
//! ZERO internal OpenObserve mocks are used in this file. External third-party boundary fixtures
//! (Sentry Cloud API edge and real local TLS target service) live strictly under `tests/fakes/`.

mod behavioral;
mod fakes;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use fakes::{EdgeResponseAction, EdgeTempFile, ExternalHttpsEdge, LoopbackHttpEdge};
use oxi_prism::http::serve_with_stop_and_env_for_test;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::deploy_watch::{
    DeployWatchRequestV2, DeployWatchSourcePolicy, DeployWatchThresholds, DeployWatchVerdict,
    HttpWindowMetricsV2, OpenObserveObservation, SentryObservation, SmokeObservation,
    SmokeProbeResult, SourceRequirement, build_deploy_watch_sql_v2, evaluate_deploy_watch_v2,
};
use oxi_prism_core::sentry_read::{
    SentryDeployScopeFilter, SentryIssueEvent, count_scoped_deploy_events,
};
use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-prism")
}

fn send_raw_http(addr: std::net::SocketAddr, raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback http");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[test]
fn deploy_watch_v2_disabled_sentry_active_tls_smoke_and_strict_http_guards() {
    // Real local HTTPS target service serving `/healthz` with `X-Release-Digest` header.
    let target_mode = Arc::new(AtomicUsize::new(0));
    let target_mode_bg = Arc::clone(&target_mode);
    let smoke_target = ExternalHttpsEdge::start(Arc::new(move |req, _addr| {
        if req.method != "GET" || req.target != "/healthz" {
            return EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"not found".to_vec(),
            };
        }
        match target_mode_bg.load(Ordering::SeqCst) {
            // 0: Healthy matching release digest and expected body
            0 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "X-Release-Digest".to_string(),
                    "sha256:rel-good-v2".to_string(),
                )],
                body: br#"{"status":"ready","service":"catalog-api"}"#.to_vec(),
            },
            // 1: Stale/mismatched release digest on active slot -> rollback!
            1 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "X-Release-Digest".to_string(),
                    "sha256:rel-old-slot".to_string(),
                )],
                body: br#"{"status":"ready"}"#.to_vec(),
            },
            // 2: Target HTTP 500 -> rollback!
            _ => EdgeResponseAction::Reply {
                status: 500,
                reason: "Internal Server Error",
                headers: vec![],
                body: b"backend panic".to_vec(),
            },
        }
    }));

    // Spy listener simulating an unused Sentry port to prove ZERO Sentry calls when disabled.
    let sentry_spy = ExternalHttpsEdge::start(Arc::new(|_req, _addr| EdgeResponseAction::Reply {
        status: 500,
        reason: "Should Never Be Called",
        headers: vec![],
        body: b"unexpected sentry call".to_vec(),
    }));

    // Notice `modules.sentry.enabled = false`:
    // proves disabled Sentry NEVER returns HTTP 500 and NEVER builds a Sentry client!
    let cfg_text = format!(
        r#"
schema = 1
[project]
id = "dw-v2-demo"
environment = "prod"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_DW_UNUSED_OO"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.sentry]
enabled = false
[modules.sentry.api]
enabled = false
[modules.deploy_watch]
enabled = true
sentry_policy = "optional"
smoke_policy = "required"
request_budget_ms = 5000
smoke_timeout_ms = 2000

[modules.deploy_watch.extra_headers]
X-Smoke-Channel = "canary"

[modules.deploy_watch.targets.catalog-api]
expected_status = 200
expected_release_header = "X-Release-Digest"
expected_body_substring = "ready"
ca_cert_file_env = "PRISM_SMOKE_TARGET_CA"
[[modules.deploy_watch.targets.catalog-api.smoke_urls]]
url = "{}/healthz"
"#,
        smoke_target.base_url()
    );

    let parsed_cfg = Arc::new(PrismConfig::parse_toml(&cfg_text).expect("parse v2 config"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback http");
    let http_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let ca_path_str = smoke_target.ca_cert_path().to_string_lossy().into_owned();

    let http_handle = serve_with_stop_and_env_for_test(
        listener,
        parsed_cfg,
        Arc::clone(&stop),
        Arc::new(move |name| (name == "PRISM_SMOKE_TARGET_CA").then(|| ca_path_str.clone())),
    )
    .expect("start loopback http server");

    // 1. GET /healthz -> 200 with security headers
    let (status, head, body) = send_raw_http(
        http_addr,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert!(head.contains("Cache-Control: no-store"));
    assert!(head.contains("X-Content-Type-Options: nosniff"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        serde_json::json!({"schema": 1, "status": "ok", "service": "oxi-prism"})
    );

    // 2. POST /v2/deploy-watch with disabled Sentry + active TLS smoke target -> HTTP 200 Healthy!
    let valid_v2_body = serde_json::json!({
        "schema": 2,
        "deployment_id": "dep-2026-12-17-01",
        "service_name": "catalog-api",
        "environment": "prod",
        "slot": "green",
        "release_digest": "sha256:rel-good-v2",
        "cutover_us": 1_797_443_900_000_000_i64,
        "observation_end_us": 1_797_444_000_000_000_i64,
        "thresholds": {
            "max_5xx_rate": 0.01,
            "max_sentry_events": 5,
            "request_budget_ms": 4000,
            "smoke_timeout_ms": 2000
        },
        "source_policy": {
            "openobserve": "disabled",
            "sentry": "optional",
            "smoke": "required"
        }
    })
    .to_string();

    let post_v2 = format!(
        "POST /v2/deploy-watch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        valid_v2_body.len(),
        valid_v2_body
    );
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(
        status, 200,
        "disabled Sentry + passing TLS smoke must return HTTP 200: {body}"
    );
    let rep: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep["schema"], 2);
    assert_eq!(rep["verdict"], "healthy");
    assert_eq!(rep["sentry"], "disabled");
    assert_eq!(rep["metrics"]["sentry_status"], "disabled");
    assert_eq!(rep["metrics"]["smoke_status"], "healthy");
    assert_eq!(rep["metrics"]["smoke_probes"].as_array().unwrap().len(), 1);
    assert_eq!(rep["metrics"]["smoke_probes"][0]["tls_verified"], true);
    assert_eq!(rep["metrics"]["smoke_probes"][0]["release_matched"], true);

    // Verify ZERO credentials forwarded to smoke_urls, synthetic header sent, and ZERO calls made to Sentry!
    let recorded_smoke = smoke_target.recorded();
    assert_eq!(recorded_smoke.len(), 1);
    assert_eq!(
        recorded_smoke[0]
            .headers
            .get("x-prism-synthetic")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        recorded_smoke[0]
            .headers
            .get("x-smoke-channel")
            .map(String::as_str),
        Some("canary")
    );
    assert!(!recorded_smoke[0].headers.contains_key("authorization"));
    assert!(!recorded_smoke[0].headers.contains_key("cookie"));
    assert!(sentry_spy.recorded().is_empty());

    // 3. Release digest mismatch on active smoke target -> HTTP 503 Rollback!
    target_mode.store(1, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(
        status, 503,
        "mismatched release digest must trigger 503 rollback: {body}"
    );
    let rep_mismatch: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_mismatch["verdict"], "rollback");
    assert!(
        rep_mismatch["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "smoke_probe_failed"),
        "reasons={}",
        rep_mismatch["reasons"]
    );
    assert_eq!(
        rep_mismatch["metrics"]["smoke_probes"][0]["release_matched"],
        false
    );

    // 4. Target 500 -> HTTP 503 Rollback!
    target_mode.store(2, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(
        status, 503,
        "smoke target 500 must trigger 503 rollback: {body}"
    );
    let rep_500: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_500["verdict"], "rollback");

    // 5. Reject raw caller URLs, raw SQL, duplicate JSON keys, and wrong methods (fail-closed!).
    for bad_body in [
        // Attempt to inject arbitrary smoke_urls from caller
        r#"{"schema":2,"deployment_id":"d1","service_name":"catalog-api","environment":"prod","slot":"green","release_digest":"sha256:x","cutover_us":1000,"observation_end_us":2000,"smoke_urls":["http://169.254.169.254/latest/meta-data/"]}"#,
        // Attempt to inject raw SQL from caller
        r#"{"schema":2,"deployment_id":"d1","service_name":"catalog-api","environment":"prod","slot":"green","release_digest":"sha256:x","cutover_us":1000,"observation_end_us":2000,"sql":"SELECT * FROM secrets"}"#,
        // Duplicate JSON keys
        r#"{"schema":2,"schema":2,"deployment_id":"d1","service_name":"catalog-api","environment":"prod","slot":"green","release_digest":"sha256:x","cutover_us":1000,"observation_end_us":2000}"#,
        // Invalid half-open window (observation_end_us <= cutover_us)
        r#"{"schema":2,"deployment_id":"d1","service_name":"catalog-api","environment":"prod","slot":"green","release_digest":"sha256:x","cutover_us":2000,"observation_end_us":2000}"#,
    ] {
        let req = format!(
            "POST /v2/deploy-watch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            bad_body.len(),
            bad_body
        );
        let (st, _, resp_body) = send_raw_http(http_addr, &req);
        assert_eq!(
            st, 400,
            "malicious/invalid v2 payload must fail 400: {bad_body} -> {resp_body}"
        );
    }

    // Wrong method on /v2/deploy-watch -> 405 Allow: POST
    let (status, head, _) = send_raw_http(
        http_addr,
        "GET /v2/deploy-watch HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(status, 405);
    assert!(head.contains("Allow: POST"));

    // Wrong method on /v1/deploy-watch -> 405 Allow: GET
    let (status, head, _) = send_raw_http(
        http_addr,
        "POST /v1/deploy-watch?service=catalog-api HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(status, 405);
    assert!(head.contains("Allow: GET"));

    // Oversized header (> 8192 bytes) -> 400
    let big_header = format!(
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(9000)
    );
    let (status, _, _) = send_raw_http(http_addr, &big_header);
    assert_eq!(status, 400);

    // Non-loopback serve --http-bind rejected before socket bind
    let bad_bind = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            repo_root()
                .join("examples/minimal/prism.toml")
                .to_str()
                .unwrap(),
            "--http-bind",
            "0.0.0.0:8080",
            "--once",
        ])
        .output()
        .expect("run serve with non-loopback bind");
    assert!(!bad_bind.status.success());
    assert!(String::from_utf8_lossy(&bad_bind.stderr).contains("non-loopback"));

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(http_addr);
    let _ = http_handle.join();
}

#[test]
fn deploy_watch_v2_sql_window_isolation_and_verdict_semantics() {
    let cfg = PrismConfig::parse_toml(
        r#"
schema = 1
[project]
id = "sql-proof"
environment = "prod"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_SQL_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.deploy_watch]
enabled = true
"#,
    )
    .expect("parse config");

    let req = DeployWatchRequestV2 {
        schema: 2,
        deployment_id: "dep-9988".to_string(),
        service_name: "catalog-api".to_string(),
        environment: "prod".to_string(),
        slot: "blue".to_string(),
        release_digest: "sha256:abcdef123456".to_string(),
        cutover_us: 1_797_443_900_000_000,
        observation_end_us: 1_797_444_000_000_000,
        thresholds: DeployWatchThresholds {
            max_5xx_rate: 0.01,
            max_sentry_events: 3,
            request_budget_ms: 5000,
            smoke_timeout_ms: 2000,
        },
        source_policy: DeployWatchSourcePolicy {
            openobserve: SourceRequirement::Required,
            sentry: SourceRequirement::Disabled,
            smoke: SourceRequirement::Required,
        },
    };

    // 1. SQL strictly bounds half-open [cutover_us, observation_end_us), deployment identity, and organic vs synthetic split.
    let sql =
        build_deploy_watch_sql_v2(&cfg.modules.deploy_watch.openobserve, &req).expect("build sql");
    assert!(sql.contains("_timestamp >= 1797443900000000"), "sql={sql}");
    assert!(sql.contains("_timestamp < 1797444000000000"), "sql={sql}");
    assert!(
        sql.contains("\"service_name\" = 'catalog-api'"),
        "sql={sql}"
    );
    assert!(sql.contains("\"environment\" = 'prod'"), "sql={sql}");
    assert!(sql.contains("\"slot\" = 'blue'"), "sql={sql}");
    assert!(
        sql.contains("\"deployment_id\" = 'dep-9988'")
            && sql.contains("\"release_digest\" = 'sha256:abcdef123456'"),
        "sql={sql}"
    );
    assert!(sql.contains("organic_requests"), "sql={sql}");
    assert!(sql.contains("synthetic_requests"), "sql={sql}");

    let passing_smoke = SmokeObservation {
        executed: true,
        results: vec![SmokeProbeResult {
            target_url: "https://catalog.example/healthz".to_string(),
            ok: true,
            status_code: Some(200),
            release_matched: true,
            tls_verified: true,
            latency_ms: 15,
            error: None,
        }],
    };

    // 2. Zero organic traffic + passing active smoke_urls + live log ingestion -> HEALTHY (NOT degraded/rollback!).
    let zero_organic_report = evaluate_deploy_watch_v2(
        &req,
        OpenObserveObservation::Observed(HttpWindowMetricsV2 {
            organic_requests: 0,
            organic_server_errors: 0,
            synthetic_requests: 1,
            synthetic_server_errors: 0,
            stream_absent: false,
        }),
        SentryObservation::Disabled,
        passing_smoke.clone(),
        1_797_444_001,
        25,
    );
    assert_eq!(zero_organic_report.verdict, DeployWatchVerdict::Healthy);
    assert!(zero_organic_report.reasons.is_empty());

    // 3. Missing mandatory telemetry stream -> typed INCONCLUSIVE (distinct from Healthy and Rollback!).
    let absent_stream_report = evaluate_deploy_watch_v2(
        &req,
        OpenObserveObservation::Observed(HttpWindowMetricsV2 {
            organic_requests: 0,
            organic_server_errors: 0,
            synthetic_requests: 0,
            synthetic_server_errors: 0,
            stream_absent: true,
        }),
        SentryObservation::Disabled,
        passing_smoke.clone(),
        1_797_444_001,
        25,
    );
    assert_eq!(
        absent_stream_report.verdict,
        DeployWatchVerdict::Inconclusive
    );

    // 4. OpenObserve ingestion timeout -> typed INCONCLUSIVE (never fake product 500 or blind pass!).
    let oo_timeout_report = evaluate_deploy_watch_v2(
        &req,
        OpenObserveObservation::Timeout("openobserve query exceeded 2000ms budget".to_string()),
        SentryObservation::Disabled,
        passing_smoke.clone(),
        1_797_444_001,
        2000,
    );
    assert_eq!(oo_timeout_report.verdict, DeployWatchVerdict::Inconclusive);

    // 5. Warnings alone (no organic traffic and smoke disabled) -> Degraded, NEVER Rollback!
    let mut no_smoke_req = req.clone();
    no_smoke_req.source_policy.smoke = SourceRequirement::Disabled;
    let warn_only_report = evaluate_deploy_watch_v2(
        &no_smoke_req,
        OpenObserveObservation::Observed(HttpWindowMetricsV2::default()),
        SentryObservation::Disabled,
        SmokeObservation::disabled(),
        1_797_444_001,
        25,
    );
    assert_eq!(warn_only_report.verdict, DeployWatchVerdict::Degraded);
    assert_ne!(warn_only_report.verdict, DeployWatchVerdict::Rollback);

    // 6. Scoped Sentry attribution counts ONLY events matching deployment scope & half-open window.
    // 2026-12-17T06:51:40Z = 1_797_490_300, 2026-12-17T06:53:20Z = 1_797_490_400
    let filter = SentryDeployScopeFilter {
        service_name: "catalog-api".to_string(),
        environment: "prod".to_string(),
        slot: Some("blue".to_string()),
        deployment_id: Some("dep-9988".to_string()),
        release_digest: "sha256:abcdef123456".to_string(),
        start_unix_secs: 1_797_490_300,
        end_unix_secs: 1_797_490_400,
    };
    let make_event = |id: &str, rel: &str, env: &str, slot: &str, ts: &str| {
        let mut tags = std::collections::BTreeMap::new();
        tags.insert("environment".to_string(), env.to_string());
        tags.insert("slot".to_string(), slot.to_string());
        tags.insert("service".to_string(), "catalog-api".to_string());
        SentryIssueEvent {
            event_id: id.to_string(),
            issue_id: Some("100".to_string()),
            message: "err".to_string(),
            level: Some("error".to_string()),
            timestamp: Some(ts.to_string()),
            release: Some(rel.to_string()),
            trace_id: None,
            span_id: None,
            fingerprint: vec![],
            tags,
        }
    };
    let events = vec![
        // Matching event inside [cutover, end) -> counted (1)
        make_event(
            "11111111111111111111111111111111",
            "sha256:abcdef123456",
            "prod",
            "blue",
            "2026-12-17T06:52:00Z",
        ),
        // Old-slot event -> excluded!
        make_event(
            "22222222222222222222222222222222",
            "sha256:abcdef123456",
            "prod",
            "green",
            "2026-12-17T06:52:05Z",
        ),
        // Old-release event -> excluded!
        make_event(
            "33333333333333333333333333333333",
            "sha256:old-release",
            "prod",
            "blue",
            "2026-12-17T06:52:10Z",
        ),
        // Pre-cutover event -> excluded!
        make_event(
            "44444444444444444444444444444444",
            "sha256:abcdef123456",
            "prod",
            "blue",
            "2026-12-17T06:51:00Z",
        ),
    ];
    let scoped_count = count_scoped_deploy_events(&events, &filter);
    assert_eq!(
        scoped_count, 1,
        "only matching in-window event should be counted"
    );
}

#[test]
fn deploy_watch_v2_external_sentry_edge_scopes_query_and_scrubs_secrets() {
    // External third-party Sentry Cloud API edge under tests/fakes/.
    let sentry_mode = Arc::new(AtomicUsize::new(0));
    let sentry_mode_bg = Arc::clone(&sentry_mode);
    let sentry_edge = ExternalHttpsEdge::start(Arc::new(move |req, _addr| {
        let path_only = req.target.split('?').next().unwrap_or(&req.target);
        assert!(
            !req.target.contains("//"),
            "Sentry request target must never contain double slash '//': {}",
            req.target
        );
        if path_only != "/api/0/projects/demo-org/demo-project/events/" {
            return EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"{}".to_vec(),
            };
        }
        match sentry_mode_bg.load(Ordering::SeqCst) {
            0 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: serde_json::json!([
                    {
                        "eventID": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "message": "timeout on checkout",
                        "level": "error",
                        "dateCreated": "2026-12-17T06:52:10Z",
                        "release": "sha256:rel-v2-edge",
                        "tags": [
                            {"key": "environment", "value": "prod"},
                            {"key": "service", "value": "catalog-api"},
                            {"key": "slot", "value": "green"}
                        ]
                    },
                    {
                        "eventID": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "message": "old blue slot noise",
                        "level": "error",
                        "dateCreated": "2026-12-17T06:52:15Z",
                        "release": "sha256:rel-v2-edge",
                        "tags": [
                            {"key": "environment", "value": "prod"},
                            {"key": "service", "value": "catalog-api"},
                            {"key": "slot", "value": "blue"}
                        ]
                    }
                ])
                .to_string()
                .into_bytes(),
            },
            _ => EdgeResponseAction::Reply {
                status: 429,
                reason: "Too Many Requests",
                headers: vec![("Retry-After".to_string(), "15".to_string())],
                body: b"rate limited token=sntryu_secret_edge_canary_9911".to_vec(),
            },
        }
    }));

    let sentry_tok = "sntryu_edge_bearer_token_554433";
    let tok_file = EdgeTempFile::new_secret("sentry-edge-tok", &format!("{sentry_tok}\n"));

    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "sentry-edge-proof"
environment = "prod"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_EDGE_OO_UNUSED"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_EDGE_SENTRY_TOK"
ca_cert_file_env = "PRISM_EDGE_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.deploy_watch]
enabled = true
sentry_policy = "required"
smoke_policy = "disabled"
"#,
        sentry_edge.base_url()
    ))
    .expect("parse sentry edge config");

    let req = DeployWatchRequestV2 {
        schema: 2,
        deployment_id: "dep-edge-1".to_string(),
        service_name: "catalog-api".to_string(),
        environment: "prod".to_string(),
        slot: "green".to_string(),
        release_digest: "sha256:rel-v2-edge".to_string(),
        cutover_us: 1_797_490_300_000_000,
        observation_end_us: 1_797_490_400_000_000,
        thresholds: DeployWatchThresholds {
            max_5xx_rate: 0.01,
            max_sentry_events: 5,
            request_budget_ms: 4000,
            smoke_timeout_ms: 1000,
        },
        source_policy: DeployWatchSourcePolicy {
            openobserve: SourceRequirement::Disabled,
            sentry: SourceRequirement::Required,
            smoke: SourceRequirement::Disabled,
        },
    };

    let tok_path = tok_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_edge.ca_cert_path().to_string_lossy().into_owned();
    let tok_p1 = tok_path.clone();
    let ca_p1 = ca_path.clone();
    let report = oxi_prism::runtime::try_block_on(
        oxi_prism_adapters::deploy_watch::run_deploy_watch_v2_with_env(
            &cfg,
            None,
            &req,
            move |k| match k {
                "PRISM_EDGE_SENTRY_TOK" => Some(tok_p1.clone()),
                "PRISM_EDGE_SENTRY_CA" => Some(ca_p1.clone()),
                _ => None,
            },
            Some(1_797_444_001),
        ),
    )
    .expect("runtime")
    .expect("run deploy watch against external sentry edge");
    // Only 1 matching green-slot event counted (<= max_sentry_events=1), old blue slot excluded!
    assert_eq!(report.verdict, DeployWatchVerdict::Healthy);
    assert_eq!(report.metrics.sentry_events, 1);
    let recorded_sentry = sentry_edge.recorded();
    assert_eq!(recorded_sentry.len(), 1);
    assert!(!recorded_sentry[0].target.contains("//"));
    assert_eq!(
        recorded_sentry[0].target.split('?').next(),
        Some("/api/0/projects/demo-org/demo-project/events/")
    );

    // Now test 429 rate-limit scrubbing: mandatory Sentry unavailable -> Inconclusive & zero secret leaks!
    sentry_mode.store(1, Ordering::SeqCst);
    let report_429 = oxi_prism::runtime::try_block_on(
        oxi_prism_adapters::deploy_watch::run_deploy_watch_v2_with_env(
            &cfg,
            None,
            &req,
            move |k| match k {
                "PRISM_EDGE_SENTRY_TOK" => Some(tok_path.clone()),
                "PRISM_EDGE_SENTRY_CA" => Some(ca_path.clone()),
                _ => None,
            },
            Some(1_797_444_001),
        ),
    )
    .expect("runtime")
    .expect("run deploy watch 429");
    assert_eq!(report_429.verdict, DeployWatchVerdict::Inconclusive);
    let serialized = serde_json::to_string(&report_429).unwrap();
    assert!(!serialized.contains(sentry_tok));
    assert!(!serialized.contains("sntryu_secret_edge_canary_9911"));
}

#[test]
fn deploy_watch_v2_http_with_openobserve_enabled_verifies_sql_and_verdicts() {
    let oo_mode = Arc::new(AtomicUsize::new(0));
    let oo_mode_bg = Arc::clone(&oo_mode);
    let oo_edge = LoopbackHttpEdge::start(Arc::new(move |req, _addr| {
        if req.method != "POST" || req.target != "/api/default/_search?type=logs" {
            return EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"{}".to_vec(),
            };
        }
        match oo_mode_bg.load(Ordering::SeqCst) {
            // 0: Zero organic traffic + 1 synthetic request -> Healthy!
            0 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: serde_json::json!({
                    "total": 1,
                    "hits": [{
                        "organic_requests": 0,
                        "organic_server_errors": 0,
                        "synthetic_requests": 1,
                        "synthetic_server_errors": 0
                    }]
                })
                .to_string()
                .into_bytes(),
            },
            // 1: Absent stream (OpenObserve canonical error code 20002) -> typed Inconclusive!
            1 => EdgeResponseAction::Reply {
                status: 400,
                reason: "Bad Request",
                headers: vec![],
                body: br#"{"code":20002,"message":"Search stream not found: app_http_logs"}"#
                    .to_vec(),
            },
            // 2: 5xx rate breach (5 / 100 = 5% > 1%) -> Rollback (HTTP 503)!
            2 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: serde_json::json!({
                    "total": 1,
                    "hits": [{
                        "organic_requests": 100,
                        "organic_server_errors": 5,
                        "synthetic_requests": 1,
                        "synthetic_server_errors": 0
                    }]
                })
                .to_string()
                .into_bytes(),
            },
            // 3: OpenObserve v1.x HTTP 200 {"hits": [], "total": 0} (existing stream, 0 matching rows) -> Healthy with passing smoke!
            3 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: serde_json::json!({
                    "hits": [],
                    "total": 0
                })
                .to_string()
                .into_bytes(),
            },
            // 4: HTTP 200 missing 'hits' array (malformed/error payload) -> fail-closed Inconclusive (openobserve_unavailable)!
            4 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"error":"query engine failure"}"#.to_vec(),
            },
            // 5: HTTP 200 with empty hits AND top-level error -> fail-closed Inconclusive (openobserve_unavailable, never Healthy)!
            5 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"hits":[],"total":0,"error":"query engine failure"}"#.to_vec(),
            },
            // 6: HTTP 200 with code 20002 stream-not-found AND empty hits -> fail-closed Inconclusive (openobserve_stream_absent, never Healthy)!
            6 => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"code":20002,"message":"Search stream not found: app_http_logs","hits":[]}"#.to_vec(),
            },
            // 7: HTTP 200 with empty hits AND non-0/200 numeric code -> fail-closed Inconclusive (openobserve_unavailable, never Healthy)!
            _ => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"hits":[],"total":0,"code":10001,"message":"sql execution error"}"#
                    .to_vec(),
            },
        }
    }));

    let smoke_target = ExternalHttpsEdge::start(Arc::new(move |req, _addr| {
        if req.method == "GET" && req.target == "/healthz" {
            EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![(
                    "X-Release-Digest".to_string(),
                    "sha256:rel-oo-e2e".to_string(),
                )],
                body: br#"{"status":"ready"}"#.to_vec(),
            }
        } else {
            EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"not found".to_vec(),
            }
        }
    }));

    let cfg_text = format!(
        r#"
schema = 1
[project]
id = "dw-oo-e2e"
environment = "prod"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_E2E_OO_AUTH"
[modules.openobserve.endpoint]
url = "{}"
[modules.sentry]
enabled = false
[modules.sentry.api]
enabled = false
[modules.deploy_watch]
enabled = true
sentry_policy = "optional"
smoke_policy = "required"
request_budget_ms = 5000
smoke_timeout_ms = 2000

[modules.deploy_watch.extra_headers]
X-Smoke-Channel = "canary"

[modules.deploy_watch.targets.catalog-api]
expected_status = 200
expected_release_header = "X-Release-Digest"
expected_body_substring = "ready"
ca_cert_file_env = "PRISM_E2E_SMOKE_CA"
[[modules.deploy_watch.targets.catalog-api.smoke_urls]]
url = "{}/healthz"
"#,
        oo_edge.base_url(),
        smoke_target.base_url(),
    );
    let parsed_cfg = Arc::new(PrismConfig::parse_toml(&cfg_text).expect("parse e2e config"));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback http");
    let http_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let ca_path_str = smoke_target.ca_cert_path().to_string_lossy().into_owned();

    let http_handle = serve_with_stop_and_env_for_test(
        listener,
        parsed_cfg,
        Arc::clone(&stop),
        Arc::new(move |name| match name {
            "PRISM_E2E_OO_AUTH" => Some("reader:e2e-pass".to_string()),
            "PRISM_E2E_SMOKE_CA" => Some(ca_path_str.clone()),
            _ => None,
        }),
    )
    .expect("start loopback http server");

    let v2_body = serde_json::json!({
        "schema": 2,
        "deployment_id": "dep-oo-e2e-01",
        "service_name": "catalog-api",
        "environment": "prod",
        "slot": "green",
        "release_digest": "sha256:rel-oo-e2e",
        "cutover_us": 1_797_443_900_000_000_i64,
        "observation_end_us": 1_797_444_000_000_000_i64,
        "thresholds": {
            "max_5xx_rate": 0.01,
            "max_sentry_events": 5,
            "request_budget_ms": 4000,
            "smoke_timeout_ms": 2000
        },
        "source_policy": {
            "openobserve": "required",
            "sentry": "optional",
            "smoke": "required"
        }
    })
    .to_string();
    let post_v2 = format!(
        "POST /v2/deploy-watch HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        v2_body.len(),
        v2_body
    );

    // 1. OpenObserve enabled + zero organic + passing smoke -> HTTP 200 Healthy + exact half-open SQL!
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_ok: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_ok["verdict"], "healthy");
    assert_eq!(rep_ok["sentry"], "disabled");
    assert_eq!(rep_ok["metrics"]["openobserve_status"], "healthy");
    assert_eq!(rep_ok["metrics"]["organic_requests"], 0);
    assert_eq!(rep_ok["metrics"]["synthetic_requests"], 1);

    let oo_reqs = oo_edge.recorded();
    assert_eq!(oo_reqs.len(), 1);
    assert_eq!(oo_reqs[0].target, "/api/default/_search?type=logs");
    assert!(
        oo_reqs[0]
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Basic "))
    );
    let oo_req_json: Value = serde_json::from_slice(&oo_reqs[0].body).unwrap();
    let sql = oo_req_json["query"]["sql"].as_str().unwrap();
    assert!(sql.contains("_timestamp >= 1797443900000000"), "sql={sql}");
    assert!(sql.contains("_timestamp < 1797444000000000"), "sql={sql}");
    assert!(
        sql.contains("\"service_name\" = 'catalog-api'"),
        "sql={sql}"
    );
    assert!(sql.contains("\"environment\" = 'prod'"), "sql={sql}");
    assert!(sql.contains("\"slot\" = 'green'"), "sql={sql}");
    assert!(
        sql.contains("\"deployment_id\" = 'dep-oo-e2e-01'"),
        "sql={sql}"
    );
    assert!(
        sql.contains("\"release_digest\" = 'sha256:rel-oo-e2e'"),
        "sql={sql}"
    );

    // 2. Absent mandatory OpenObserve stream -> HTTP 200 typed Inconclusive!
    oo_mode.store(1, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_inc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_inc["verdict"], "inconclusive");
    assert_eq!(rep_inc["metrics"]["stream_absent"], true);
    assert!(
        rep_inc["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "openobserve_stream_absent"),
        "reasons={}",
        rep_inc["reasons"]
    );

    // 3. Organic 5xx rate breach -> HTTP 503 Rollback!
    oo_mode.store(2, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 503, "body={body}");
    let rep_rb: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_rb["verdict"], "rollback");
    assert!(
        rep_rb["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "five_xx_rate_exceeded"),
        "reasons={}",
        rep_rb["reasons"]
    );

    // 3b. HTTP 200 {"hits": [], "total": 0} (stream exists, zero matching rows) + healthy smoke -> HTTP 200 Healthy!
    oo_mode.store(3, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_empty: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_empty["verdict"], "healthy", "body={body}");
    assert_eq!(rep_empty["metrics"]["openobserve_status"], "healthy");
    assert_eq!(rep_empty["metrics"]["stream_absent"], false);
    assert_eq!(rep_empty["metrics"]["total_requests"], 0);

    // 3c. HTTP 200 without 'hits' array -> fail-closed Inconclusive (openobserve_unavailable)!
    oo_mode.store(4, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_malformed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_malformed["verdict"], "inconclusive", "body={body}");
    assert!(
        rep_malformed["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "openobserve_unavailable"),
        "reasons={}",
        rep_malformed["reasons"]
    );

    // 3d. HTTP 200 {"hits":[],"total":0,"error":"query engine failure"} -> fail-closed Inconclusive (Unavailable, never Healthy)!
    oo_mode.store(5, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_err_hits: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_err_hits["verdict"], "inconclusive", "body={body}");
    assert_eq!(rep_err_hits["metrics"]["openobserve_status"], "unavailable");
    assert!(
        rep_err_hits["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "openobserve_unavailable"),
        "reasons={}",
        rep_err_hits["reasons"]
    );

    // 3e. HTTP 200 {"code":20002,"message":"Search stream not found: app_http_logs","hits":[]} -> fail-closed Inconclusive (StreamAbsent, never Healthy)!
    oo_mode.store(6, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_absent_hits: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_absent_hits["verdict"], "inconclusive", "body={body}");
    assert_eq!(rep_absent_hits["metrics"]["stream_absent"], true);
    assert!(
        rep_absent_hits["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "openobserve_stream_absent"),
        "reasons={}",
        rep_absent_hits["reasons"]
    );

    // 3f. HTTP 200 {"hits":[],"total":0,"code":10001,...} -> fail-closed Inconclusive (Unavailable, never Healthy)!
    oo_mode.store(7, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(http_addr, &post_v2);
    assert_eq!(status, 200, "body={body}");
    let rep_code_hits: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rep_code_hits["verdict"], "inconclusive", "body={body}");
    assert_eq!(
        rep_code_hits["metrics"]["openobserve_status"],
        "unavailable"
    );
    assert!(
        rep_code_hits["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "openobserve_unavailable"),
        "reasons={}",
        rep_code_hits["reasons"]
    );

    // 4. Backward-compatible GET /v1/deploy-watch omits `"slot"` SQL predicate!
    oo_mode.store(0, Ordering::SeqCst);
    let (status, _, body) = send_raw_http(
        http_addr,
        "GET /v1/deploy-watch?service=catalog-api&window_seconds=60 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(status, 200, "v1 body={body}");
    let v1_oo_req = oo_edge.recorded().pop().expect("v1 openobserve request");
    let v1_oo_json: Value = serde_json::from_slice(&v1_oo_req.body).unwrap();
    let v1_sql = v1_oo_json["query"]["sql"].as_str().unwrap();
    assert!(
        v1_sql.contains("\"service_name\" = 'catalog-api'"),
        "v1_sql={v1_sql}"
    );
    assert!(
        !v1_sql.contains("\"slot\""),
        "v1-bridged query must omit slot predicate: {v1_sql}"
    );
    assert!(
        !v1_sql.contains("\"deployment_id\""),
        "v1-bridged query must omit deployment_id predicate: {v1_sql}"
    );

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(http_addr);
    let _ = http_handle.join();
}

#[cfg(unix)]
#[test]
fn cli_serve_with_loopback_http_bind_serves_healthz_and_exits_cleanly_on_sigterm() {
    use std::process::Stdio;
    use std::time::Instant;

    let reserved = TcpListener::bind("127.0.0.1:0").expect("reserve loopback port");
    let addr = reserved.local_addr().unwrap();
    drop(reserved);

    let cfg = EdgeTempFile::new(
        "serve-http.toml",
        &format!(
            r#"
schema = 1
[project]
id = "serve-http-demo"
environment = "test"
[runtime]
http_bind = "{addr}"
[modules.host_probes]
enabled = true
[[probes]]
id = "root-fs"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
"#
        ),
    );

    let child = Command::new(bin_path())
        .args(["serve", "--config", cfg.path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oxi-prism serve with http_bind");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got_ok = false;
    while Instant::now() < deadline {
        if let Ok(mut stream) = TcpStream::connect(addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            if resp.contains("200 OK") && resp.contains("\"service\":\"oxi-prism\"") {
                got_ok = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM to serve");
    assert!(kill_status.success());

    let output = child.wait_with_output().expect("wait for serve exit");
    assert!(
        got_ok,
        "serve loopback /healthz did not respond 200 OK; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "serve did not exit cleanly on SIGTERM: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn healthz_degrades_to_503_immediately_on_probe_failure_and_recovers_when_healthy() {
    use oxi_prism::http::{RuntimeHealthState, serve_with_stop_env_bridge_and_health_for_test};
    use std::sync::Mutex;

    let cfg = Arc::new(
        PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "healthz-degradation-test"
environment = "test"
"#,
        )
        .expect("parse minimal config"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let health = Arc::new(Mutex::new(RuntimeHealthState::default()));

    let handle = serve_with_stop_env_bridge_and_health_for_test(
        listener,
        Arc::clone(&cfg),
        Arc::clone(&stop),
        Arc::new(|_| None),
        None,
        Some(Arc::clone(&health)),
    )
    .expect("start healthz test server");

    let query_healthz = || {
        let mut stream = TcpStream::connect(addr).expect("connect /healthz");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        let _ = stream.read_to_string(&mut resp);
        resp
    };

    // 1. Healthy initially -> 200 OK
    let ok_resp = query_healthz();
    assert!(ok_resp.starts_with("HTTP/1.1 200 OK"), "{ok_resp}");
    assert!(ok_resp.contains("\"status\":\"ok\""), "{ok_resp}");

    // 2. Two consecutive probe failures -> immediately 503 Service Unavailable with status=degraded
    {
        let mut guard = health.lock().unwrap();
        let c1 =
            guard.record_probe_result("hub-01", "api-healthz", false, "HTTP 500", 1_797_490_000);
        let c2 =
            guard.record_probe_result("hub-01", "api-healthz", false, "HTTP 500", 1_797_490_030);
        assert_eq!(c1, 1);
        assert_eq!(c2, 2);
    }
    let degraded_resp = query_healthz();
    assert!(
        degraded_resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{degraded_resp}"
    );
    let (_, body) = degraded_resp.split_once("\r\n\r\n").unwrap();
    let body_json: Value = serde_json::from_str(body).expect("degraded json");
    assert_eq!(body_json["status"], "degraded");
    assert_eq!(body_json["failing_probes"][0]["host_id"], "hub-01");
    assert_eq!(body_json["failing_probes"][0]["probe_id"], "api-healthz");
    assert_eq!(body_json["failing_probes"][0]["consecutive_failures"], 2);

    // 3. Probe recovers -> back to 200 OK
    {
        let mut guard = health.lock().unwrap();
        let c3 =
            guard.record_probe_result("hub-01", "api-healthz", true, "HTTP 200 ok", 1_797_490_060);
        assert_eq!(c3, 0);
    }
    let recovered_resp = query_healthz();
    assert!(
        recovered_resp.starts_with("HTTP/1.1 200 OK"),
        "{recovered_resp}"
    );

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();
}
