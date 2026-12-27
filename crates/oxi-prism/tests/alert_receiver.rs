mod support;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxi_prism::http::serve_with_stop_env_and_bridge_for_test;
use oxi_prism_adapters::alert_bridge::AsyncAlertBridge;
use oxi_prism_core::config::PrismConfig;
use serde_json::Value;

use support::{
    SyntheticHttpServer, SyntheticHttpsServer, TempFileGuard, bin_path, repo_root, unique_temp_path,
};

fn send_raw_http(addr: std::net::SocketAddr, raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback http");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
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
fn openobserve_alert_receiver_handles_202_dedup_401_400_413_405_404_503_and_scrubbing() {
    let sentry_fail = Arc::new(AtomicBool::new(false));
    let sentry_fail_bg = Arc::clone(&sentry_fail);
    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, _addr| {
        if req.method == "POST" && req.target == "/api/77/envelope/" {
            if sentry_fail_bg.load(Ordering::Acquire) {
                return (
                    503,
                    "Service Unavailable",
                    vec![],
                    b"sentry sink temporary outage".to_vec(),
                );
            }
            return (200, "OK", vec![], br#"{"id":"accepted"}"#.to_vec());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));

    let oo_server = SyntheticHttpServer::start(Arc::new(move |req, _addr| {
        if req.method == "POST" && req.target == "/api/default/alert_events/_json" {
            let parsed: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let count = parsed.as_array().map_or(0, Vec::len);
            let ok = serde_json::json!({
                "code": 200,
                "status": [{
                    "name": "alert_events",
                    "successful": count,
                    "failed": 0
                }]
            });
            return (200, "OK", vec![], ok.to_string().into_bytes());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));

    let dsn_key = "11223344556677889900aabbccddeeff";
    let dsn = format!(
        "https://{dsn_key}@{}/77",
        sentry_server.base_url().trim_start_matches("https://")
    );
    let recv_token = "prism-receiver-bearer-canary-445566";
    let oo_read_tok = "reader:oo-recv-read-1111";
    let oo_write_tok = "writer:oo-recv-write-2222";

    let dsn_file = TempFileGuard::new_secret("recv-dsn", &format!("{dsn}\n"));
    let recv_tok_file = TempFileGuard::new_secret("recv-tok", &format!("{recv_token}\n"));
    let oo_read_file = TempFileGuard::new_secret("recv-oo-read", &format!("{oo_read_tok}\n"));
    let oo_write_file = TempFileGuard::new_secret("recv-oo-write", &format!("{oo_write_tok}\n"));
    let state_path = unique_temp_path("alert-receiver-state.json");

    let cfg_toml = format!(
        r#"
schema = 1
[project]
id = "receiver-demo"
environment = "staging"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_RCV_OO_READ"
[modules.openobserve.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
state_file = "{}"
host_name = "node-hub"
max_events_per_hour = 30
[modules.alert_bridge.receiver]
enabled = true
auth_file_env = "PRISM_RCV_TOKEN_FILE"
max_body_bytes = 2048
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "alert_events"
auth_file_env = "PRISM_RCV_OO_WRITE"
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_RCV_DSN_FILE"
ca_cert_file_env = "PRISM_RCV_SENTRY_CA"
timeout_seconds = 5
max_attempts = 1
"#,
        oo_server.base_url(),
        state_path.display()
    );

    let cfg = Arc::new(PrismConfig::parse_toml(&cfg_toml).expect("parse receiver config"));
    let bridge = Arc::new(tokio::sync::Mutex::new(
        AsyncAlertBridge::load(&cfg, None).expect("load alert bridge"),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind receiver test listener");
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));

    let dsn_path = dsn_file.path.to_string_lossy().into_owned();
    let tok_path = recv_tok_file.path.to_string_lossy().into_owned();
    let oo_read_path = oo_read_file.path.to_string_lossy().into_owned();
    let oo_write_path = oo_write_file.path.to_string_lossy().into_owned();
    let ca_path = sentry_server.ca_cert_path().to_string_lossy().into_owned();

    let handle = serve_with_stop_env_and_bridge_for_test(
        listener,
        Arc::clone(&cfg),
        Arc::clone(&stop),
        Arc::new(move |name| match name {
            "PRISM_RCV_DSN_FILE" => Some(dsn_path.clone()),
            "PRISM_RCV_TOKEN_FILE" => Some(tok_path.clone()),
            "PRISM_RCV_OO_READ" => Some(oo_read_path.clone()),
            "PRISM_RCV_OO_WRITE" => Some(oo_write_path.clone()),
            "PRISM_RCV_SENTRY_CA" => Some(ca_path.clone()),
            _ => None,
        }),
        Some(Arc::clone(&bridge)),
    )
    .expect("start receiver http server");

    // 1. Valid POST -> 202 Accepted and both Sentry + OpenObserve sinks receive scrubbed payload.
    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let valid_payload = serde_json::json!({
        "alert_name": "error-budget-burn",
        "severity": "critical",
        "stream_name": "system_logs",
        "stream_type": "logs",
        "trigger_type": "real_time",
        "timestamp": "2026-12-17T06:59:51Z",
        "message": format!("Alert saw {raw_tok} card=4000-0000-0000-0002 password=[S3cr3t!] email=ops@example.invalid ip=198.51.100.77"),
        "tags": {"region": "eu-west", "secret": "raw-tag-secret"}
    })
    .to_string();
    let post_valid = format!(
        "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        valid_payload.len(),
        valid_payload
    );
    let (status, _, body) = send_raw_http(addr, &post_valid);
    assert_eq!(status, 202, "body={body}");
    let resp_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp_json["status"], "accepted");
    assert_eq!(resp_json["forwarded"], 1);
    assert_eq!(resp_json["deduplicated"], 0);

    assert_eq!(sentry_server.recorded().len(), 1);
    assert_eq!(oo_server.recorded().len(), 1);
    let sentry_req0 = &sentry_server.recorded()[0];
    assert_eq!(
        sentry_req0.headers.get("content-type").map(String::as_str),
        Some("application/x-sentry-envelope")
    );
    assert!(
        sentry_req0
            .headers
            .get("x-sentry-auth")
            .is_some_and(|v| v.contains("Sentry sentry_version=7"))
    );
    assert!(
        oo_server.recorded()[0]
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Basic "))
    );
    let sentry_event_line = String::from_utf8_lossy(&sentry_req0.body)
        .lines()
        .nth(2)
        .expect("sentry envelope event line")
        .to_string();
    let oo_body = String::from_utf8_lossy(&oo_server.recorded()[0].body).into_owned();
    assert!(sentry_event_line.contains("openobserve.alert"));
    assert!(sentry_event_line.contains("error-budget-burn"));
    assert!(oo_body.contains("openobserve.alert"));
    for leaked in [
        raw_tok,
        "4000-0000-0000-0002",
        "[S3cr3t!]",
        "ops@example.invalid",
        "198.51.100.77",
        "raw-tag-secret",
        recv_token,
    ] {
        assert!(
            !sentry_event_line.contains(leaked),
            "Sentry event leaked '{leaked}'"
        );
        assert!(!oo_body.contains(leaked), "OO row leaked '{leaked}'");
    }

    // 2. Duplicate POST within same hour -> 202 with deduplicated=1, zero additional sink traffic.
    let (status, _, body) = send_raw_http(addr, &post_valid);
    assert_eq!(status, 202, "body={body}");
    let dup_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(dup_json["forwarded"], 0);
    assert_eq!(dup_json["deduplicated"], 1);
    assert_eq!(sentry_server.recorded().len(), 1);
    assert_eq!(oo_server.recorded().len(), 1);

    // 3. Missing / wrong bearer token -> 401 without echoing token.
    let wrong_tok = "wrong-bearer-canary-999";
    for bad_auth_req in [
        format!(
            "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
        format!(
            "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {wrong_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
        format!(
            "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            valid_payload.len(),
            valid_payload
        ),
    ] {
        let (status, _, body) = send_raw_http(addr, &bad_auth_req);
        assert_eq!(status, 401, "expected 401 for bad auth; body={body}");
        assert!(!body.contains(recv_token));
        assert!(!body.contains(wrong_tok));
    }

    // 4. Invalid JSON / duplicate JSON key / non-object / wrong content-type / Transfer-Encoding -> 400.
    for (ct, payload) in [
        ("application/json", r#"{"alert_name":"a","alert_name":"b"}"#),
        ("application/json", "not-json"),
        ("application/json", r#"["array"]"#),
        ("application/json", r#"{"message":"missing name"}"#),
        ("text/plain", r#"{"alert_name":"wrong-ct"}"#),
    ] {
        let req = format!(
            "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{}",
            payload.len(),
            payload
        );
        let (status, _, body) = send_raw_http(addr, &req);
        assert_eq!(
            status, 400,
            "expected 400 for payload={payload} ct={ct}; body={body}"
        );
    }
    let chunked_req = format!(
        "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    let (status, _, _) = send_raw_http(addr, &chunked_req);
    assert_eq!(status, 400);

    // 5. Oversized Content-Length (> 2048 max_body_bytes) -> 413 Payload Too Large.
    let big_body = format!(r#"{{"alert_name":"big","message":"{}"}}"#, "x".repeat(2500));
    let big_req = format!(
        "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        big_body.len(),
        big_body
    );
    let (status, _, _) = send_raw_http(addr, &big_req);
    assert_eq!(status, 413);

    // 6. Wrong method on /v1/alerts/openobserve -> 405 Allow: POST.
    let (status, head, _) = send_raw_http(
        addr,
        "GET /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert_eq!(status, 405);
    assert!(head.contains("Allow: POST"), "head={head}");

    // 7. GET /healthz still 200; GET /healthz with non-zero Content-Length still 400.
    let (status, _, _) = send_raw_http(addr, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert_eq!(status, 200);
    let (status, _, _) = send_raw_http(
        addr,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\nhello",
    );
    assert_eq!(status, 400);

    // 8. Sink failure -> 503 Service Unavailable without committing dedup state; retry -> 202.
    sentry_fail.store(true, Ordering::Release);
    let retry_payload = r#"{"alert_name":"retryable-alert","severity":"error"}"#;
    let retry_req = format!(
        "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        retry_payload.len(),
        retry_payload
    );
    let (status, _, body) = send_raw_http(addr, &retry_req);
    assert_eq!(status, 503, "body={body}");
    assert!(!body.contains(dsn_key));
    assert!(!body.contains(recv_token));

    sentry_fail.store(false, Ordering::Release);
    let (status, _, body) = send_raw_http(addr, &retry_req);
    assert_eq!(
        status, 202,
        "retry after sink recovery must succeed: {body}"
    );
    let recovered: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(recovered["forwarded"], 1);
    assert_eq!(recovered["deduplicated"], 0);

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = handle.join();

    // 9. Disabled receiver -> 404 Not Found with zero sink hits.
    let disabled_cfg = Arc::new(
        PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "recv-disabled"
environment = "test"
[modules.alert_bridge]
enabled = false
"#,
        )
        .unwrap(),
    );
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let sentry_before = sentry_server.recorded().len();
    let handle2 = serve_with_stop_env_and_bridge_for_test(
        listener2,
        disabled_cfg,
        Arc::clone(&stop2),
        Arc::new(|_| None),
        None,
    )
    .unwrap();
    let (status, _, body) = send_raw_http(addr2, &post_valid);
    assert_eq!(status, 404, "disabled receiver must return 404: {body}");
    assert_eq!(sentry_server.recorded().len(), sentry_before);

    stop2.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr2);
    let _ = handle2.join();

    let _ = std::fs::remove_file(&state_path);
}

#[cfg(unix)]
#[test]
fn cli_serve_runs_alert_bridge_background_loop_and_webhook_receiver_with_single_owner_state() {
    let sentry_hits = Arc::new(AtomicUsize::new(0));
    let sentry_hits_bg = Arc::clone(&sentry_hits);
    let sentry_server = SyntheticHttpsServer::start(Arc::new(move |req, _addr| {
        if req.method == "POST" && req.target == "/api/55/envelope/" {
            sentry_hits_bg.fetch_add(1, Ordering::SeqCst);
            return (200, "OK", vec![], br#"{"id":"ok"}"#.to_vec());
        }
        (404, "Not Found", vec![], b"{}".to_vec())
    }));

    let reserved = TcpListener::bind("127.0.0.1:0").expect("reserve serve port");
    let addr = reserved.local_addr().unwrap();
    drop(reserved);

    let dsn_key = "aabbccdd11223344556677889900eeff";
    let dsn = format!(
        "https://{dsn_key}@{}/55",
        sentry_server.base_url().trim_start_matches("https://")
    );
    let recv_token = "serve-daemon-receiver-token-7788";
    let dsn_file = TempFileGuard::new_secret("serve-ab-dsn", &format!("{dsn}\n"));
    let tok_file = TempFileGuard::new_secret("serve-ab-tok", &format!("{recv_token}\n"));
    let state_path = unique_temp_path("serve-single-owner-state.json");

    let cfg = TempFileGuard::new(
        "serve-with-alert-bridge.toml",
        &format!(
            r#"
schema = 1
[project]
id = "serve-ab-demo"
environment = "staging"
[runtime]
local_host_id = "node-local-01"
http_bind = "{addr}"
[modules.host_probes]
enabled = true
[modules.alert_bridge]
enabled = true
state_file = "{}"
interval_seconds = 60
host_name = "node-local-01"
max_events_per_hour = 30
[modules.alert_bridge.sources.host]
enabled = true
disk_warn_percent = 0.0
disk_crit_percent = 0.0
[[modules.alert_bridge.sources.host.disk_mounts]]
label = "root"
path = "/"
[modules.alert_bridge.receiver]
enabled = true
auth_file_env = "PRISM_SRV_RECV_TOK_FILE"
[modules.alert_bridge.sinks.stdout]
enabled = false
[modules.alert_bridge.sinks.sentry]
enabled = true
dsn_file_env = "PRISM_SRV_SENTRY_DSN_FILE"
ca_cert_file_env = "PRISM_SRV_SENTRY_CA"
[[probes]]
id = "root-fs"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5
"#,
            state_path.display()
        ),
    );
    let inv_path = repo_root().join("examples/minimal/inventory.v1.json");

    let child = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
        ])
        .env("PRISM_SRV_RECV_TOK_FILE", &tok_file.path)
        .env("PRISM_SRV_SENTRY_DSN_FILE", &dsn_file.path)
        .env("PRISM_SRV_SENTRY_CA", sentry_server.ca_cert_path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve daemon");

    // Wait for HTTP server readiness AND initial background alert-bridge cycle to fire.
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut webhook_accepted = false;
    while Instant::now() < deadline {
        if sentry_hits.load(Ordering::SeqCst) >= 1 && TcpStream::connect(addr).is_ok() {
            let payload = r#"{"alert_name":"serve-webhook-alert","severity":"error"}"#;
            let req = format!(
                "POST /v1/alerts/openobserve HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {recv_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            let (status, _, body) = send_raw_http(addr, &req);
            if status == 202 && body.contains("\"forwarded\":1") {
                webhook_accepted = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let output = child.wait_with_output().expect("wait serve exit");
    assert!(
        webhook_accepted,
        "serve daemon must handle both background alert-bridge loop and POST /v1/alerts/openobserve; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.status.success(),
        "serve must exit cleanly on SIGTERM: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Both background disk alert AND webhook alert reached Sentry through single-owner state!
    let recorded = sentry_server.recorded();
    assert!(
        recorded.len() >= 2,
        "expected >=2 Sentry envelopes (disk + webhook), got {}",
        recorded.len()
    );
    let all_bodies: String = recorded
        .iter()
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(all_bodies.contains("host.disk.critical"));
    assert!(all_bodies.contains("openobserve.alert"));
    assert!(all_bodies.contains("serve-webhook-alert"));
    assert!(
        state_path.exists(),
        "single-owner state file must be persisted"
    );

    let _ = std::fs::remove_file(&state_path);
}
