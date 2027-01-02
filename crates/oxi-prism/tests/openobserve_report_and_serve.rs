mod support;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use oxi_prism::runtime;
use oxi_prism_adapters::openobserve::{AsyncOpenObserveClient, AsyncOpenObserveClientConfig};
use oxi_prism_adapters::report::generate_report_with_env_async;
use oxi_prism_adapters::telemetry_bridge::telemetry_config_from_prism;
use oxi_prism_core::config::{EndpointConfig, PrismConfig};
use oxi_prism_core::openobserve::{LogSearchRequest, MAX_RESPONSE_BYTES, OpenObserveError};
use oxi_prism_core::ports::OpenObservePort;
use oxi_prism_core::scrub::{ScrubProfile, Scrubber};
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

fn load_fixture(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel))
        .unwrap_or_else(|e| panic!("read fixture {rel}: {e}"))
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(name: &str, contents: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "oxi-prism-oo-test-{}-{}-{name}",
            std::process::id(),
            id
        ));
        std::fs::write(&path, contents).expect("write temp test file");
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let header_text = String::from_utf8_lossy(&buf[..end]);
            for line in header_text.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_length
        {
            break;
        }
    }

    let end = header_end?;
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = header_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = buf[end..].to_vec();
    Some(RecordedRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

struct SyntheticOpenObserveServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: Option<JoinHandle<()>>,
}

impl SyntheticOpenObserveServer {
    fn start(org: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic openobserve");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let healthz = load_fixture("fixtures/openobserve/healthz.json");
        let streams = load_fixture("fixtures/openobserve/streams.json");
        let alerts = load_fixture("fixtures/openobserve/alerts.json");
        let dashboards = load_fixture("fixtures/openobserve/dashboards.json");
        let search_logs = load_fixture("fixtures/openobserve/search-logs.json");
        let prom_query = load_fixture("fixtures/openobserve/prom-query.json");

        let streams_path = format!("/api/{org}/streams");
        let alerts_path = format!("/api/v2/{org}/alerts");
        let dashboards_path = format!("/api/{org}/dashboards");
        let search_path = format!("/api/{org}/_search?type=logs");
        let prom_prefix = format!("/api/{org}/prometheus/api/v1/query?");

        let stop_bg = Arc::clone(&stop);
        let reqs_bg = Arc::clone(&requests);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(req) = read_http_request(&mut stream) {
                            let (status, reason, body) =
                                match (req.method.as_str(), req.target.as_str()) {
                                    ("GET", "/healthz") => (200, "OK", healthz.as_bytes()),
                                    ("GET", p) if p == streams_path => {
                                        (200, "OK", streams.as_bytes())
                                    }
                                    ("GET", p) if p == alerts_path => {
                                        (200, "OK", alerts.as_bytes())
                                    }
                                    ("GET", p) if p == dashboards_path => {
                                        (200, "OK", dashboards.as_bytes())
                                    }
                                    ("POST", p) if p == search_path => {
                                        (200, "OK", search_logs.as_bytes())
                                    }
                                    ("GET", p) if p.starts_with(&prom_prefix) => {
                                        (200, "OK", prom_query.as_bytes())
                                    }
                                    _ => (404, "Not Found", br#"{"error":"not found"}"#.as_slice()),
                                };
                            reqs_bg.lock().expect("lock requests").push(req);
                            write_http_response(
                                &mut stream,
                                status,
                                reason,
                                "application/json",
                                &[],
                                body,
                            );
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            stop,
            requests,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("lock requests").clone()
    }
}

impl Drop for SyntheticOpenObserveServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn openobserve_client_covers_all_six_readonly_endpoints_with_external_auth() {
    let server = SyntheticOpenObserveServer::start("analytics");
    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "oo-client-test"
environment = "staging"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "analytics"
auth_env = "PRISM_SYNTH_OO_TOKEN"
[modules.openobserve.endpoint]
url = "{}"
"#,
        server.base_url()
    ))
    .expect("parse config");

    let client = AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
        &cfg,
        Duration::from_secs(2),
        Duration::from_secs(5),
        |name| (name == "PRISM_SYNTH_OO_TOKEN").then(|| "synth-bearer-token-98765".to_string()),
    )
    .expect("build openobserve client");

    let health = runtime::try_block_on(client.healthz())
        .expect("runtime")
        .expect("healthz");
    assert!(health.healthy);
    assert_eq!(health.status, "ok");

    let streams = runtime::try_block_on(client.list_streams())
        .expect("runtime")
        .expect("list_streams");
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].name, "prism_logs");
    assert_eq!(streams[1].name, "prism_metrics");

    let alerts = runtime::try_block_on(client.list_alerts())
        .expect("runtime")
        .expect("list_alerts");
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].name, "disk-usage-warning");
    assert_eq!(alerts[1].name, "http-probe-down");

    let dashboards = runtime::try_block_on(client.list_dashboards())
        .expect("runtime")
        .expect("list_dashboards");
    assert_eq!(dashboards.len(), 1);
    assert_eq!(dashboards[0].dashboard_id, "dash-core-overview");

    let logs = runtime::try_block_on(client.search_logs(&LogSearchRequest {
        sql: "SELECT * FROM prism_logs LIMIT 10".to_string(),
        start_time: 1_765_890_000_000_000,
        end_time: 1_765_897_200_000_000,
        from: 0,
        size: 10,
    }))
    .expect("runtime")
    .expect("search_logs");
    assert_eq!(logs.total, 2);
    assert_eq!(logs.hits.len(), 2);

    let prom = runtime::try_block_on(
        client.query_promql("prism_probe_last_success_timestamp_seconds", None),
    )
    .expect("runtime")
    .expect("query_promql");
    assert_eq!(prom.status, "success");
    assert_eq!(prom.result_type, "vector");
    assert_eq!(prom.result.len(), 5);

    let recorded = server.recorded();
    assert_eq!(recorded.len(), 6);
    assert_eq!(
        recorded
            .iter()
            .map(|r| (r.method.as_str(), r.target.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("GET", "/healthz"),
            ("GET", "/api/analytics/streams"),
            ("GET", "/api/v2/analytics/alerts"),
            ("GET", "/api/analytics/dashboards"),
            ("POST", "/api/analytics/_search?type=logs"),
            (
                "GET",
                "/api/analytics/prometheus/api/v1/query?query=prism_probe_last_success_timestamp_seconds&timeout=10s"
            ),
        ]
    );
    for req in &recorded {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer synth-bearer-token-98765")
        );
    }
}

#[test]
fn openobserve_client_enforces_timeout_no_redirects_16_mib_cap_and_scrubbed_errors() {
    // 1. Timeout handling
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind timeout listener");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                thread::sleep(Duration::from_millis(600));
            }
        });

        let mut cfg = AsyncOpenObserveClientConfig::new(
            EndpointConfig {
                url: format!("http://{addr}"),
                insecure_scope: None,
            },
            Scrubber::new(ScrubProfile::Strict),
        );
        cfg.connect_timeout = Duration::from_millis(200);
        cfg.request_timeout = Duration::from_millis(150);
        let client = AsyncOpenObserveClient::new(cfg).expect("build timeout client");

        let started = Instant::now();
        let err = runtime::try_block_on(client.healthz())
            .expect("runtime")
            .expect_err("stalled server must time out");
        assert!(
            matches!(err, OpenObserveError::Timeout { .. }),
            "expected Timeout, got {err:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        let _ = server.join();
    }

    // 2. Strict no-redirect enforcement
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect listener");
        let addr = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let loc = format!("http://{addr}/healthz");
                write_http_response(
                    &mut stream,
                    302,
                    "Found",
                    "text/plain",
                    &[("Location", &loc)],
                    b"redirecting",
                );
            }
        });

        let cfg = AsyncOpenObserveClientConfig::new(
            EndpointConfig {
                url: format!("http://{addr}"),
                insecure_scope: None,
            },
            Scrubber::new(ScrubProfile::SecretsDefault),
        );
        let client = AsyncOpenObserveClient::new(cfg).expect("build redirect client");
        let err = runtime::try_block_on(client.healthz())
            .expect("runtime")
            .expect_err("302 redirect must be rejected");
        assert!(
            matches!(err, OpenObserveError::RedirectRejected { status: 302, .. }),
            "expected RedirectRejected(302), got {err:?}"
        );
        let _ = server.join();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "redirect must not be followed"
        );
    }

    // 3a. Hard 16 MiB response cap via Content-Length header
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized header listener");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_RESPONSE_BYTES + 1
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg = AsyncOpenObserveClientConfig::new(
            EndpointConfig {
                url: format!("http://{addr}"),
                insecure_scope: None,
            },
            Scrubber::new(ScrubProfile::SecretsDefault),
        );
        let client = AsyncOpenObserveClient::new(cfg).expect("build cap client");
        let err = runtime::try_block_on(client.list_streams())
            .expect("runtime")
            .expect_err("Content-Length > 16 MiB must fail");
        assert!(
            matches!(
                err,
                OpenObserveError::ResponseTooLarge {
                    limit_bytes: MAX_RESPONSE_BYTES,
                    ..
                }
            ),
            "expected ResponseTooLarge(16 MiB), got {err:?}"
        );
        let _ = server.join();
    }

    // 3b. Hard 16 MiB response cap on streamed body without Content-Length
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized stream listener");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                if stream.write_all(head.as_bytes()).is_ok() {
                    let block = vec![b'a'; 64 * 1024];
                    let mut remaining = MAX_RESPONSE_BYTES + 1024;
                    while remaining > 0 {
                        let to_send = remaining.min(block.len());
                        if stream.write_all(&block[..to_send]).is_err() {
                            break;
                        }
                        remaining -= to_send;
                    }
                    let _ = stream.flush();
                }
            }
        });

        let cfg = AsyncOpenObserveClientConfig::new(
            EndpointConfig {
                url: format!("http://{addr}"),
                insecure_scope: None,
            },
            Scrubber::new(ScrubProfile::SecretsDefault),
        );
        let client = AsyncOpenObserveClient::new(cfg).expect("build stream cap client");
        let err = runtime::try_block_on(client.list_streams())
            .expect("runtime")
            .expect_err("streamed body > 16 MiB must fail");
        assert!(
            matches!(
                err,
                OpenObserveError::ResponseTooLarge {
                    limit_bytes: MAX_RESPONSE_BYTES,
                    ..
                }
            ),
            "expected ResponseTooLarge(16 MiB), got {err:?}"
        );
        let _ = server.join();
    }

    // 4. Scrubbed error excerpts (secrets + strict PII)
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind error listener");
        let addr = listener.local_addr().expect("addr");
        let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let err_body = format!(
            r#"upstream failure Authorization: ApiKey secretApiVal password=[S3cr3t!] tok={raw_tok} email=ops@example.invalid ip=::ffff:192.0.2.1 {{"card":"4000-0000-0000-0002","phone":"+1 (555) 010-9988"}}"#
        );
        let body_bg = err_body.clone();
        let server = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = read_http_request(&mut stream);
                write_http_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    "text/plain",
                    &[],
                    body_bg.as_bytes(),
                );
            }
        });

        let cfg = AsyncOpenObserveClientConfig::new(
            EndpointConfig {
                url: format!("http://{addr}"),
                insecure_scope: None,
            },
            Scrubber::new(ScrubProfile::Strict),
        );
        let client = AsyncOpenObserveClient::new(cfg).expect("build error client");
        let err = runtime::try_block_on(client.list_alerts())
            .expect("runtime")
            .expect_err("500 must error");
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(matches!(
            err,
            OpenObserveError::HttpStatus { status: 500, .. }
        ));
        for leaked in [
            "secretApiVal",
            "[S3cr3t!]",
            raw_tok,
            "ops@example.invalid",
            "192.0.2.1",
            "4000-0000-0000-0002",
            "010-9988",
        ] {
            assert!(!display.contains(leaked), "leaked '{leaked}' in {display}");
            assert!(!debug.contains(leaked), "leaked '{leaked}' in {debug}");
        }
        assert!(display.contains("[REDACTED]"));
        assert!(display.contains("[REDACTED_TOKEN]"));
        let _ = server.join();
    }
}

#[test]
fn cli_report_json_matches_stable_snapshot_and_excludes_undeclared_hosts() {
    let server = SyntheticOpenObserveServer::start("default");
    let cfg = TempFileGuard::new(
        "report-contract.toml",
        &format!(
            r#"
schema = 1

[project]
id = "contract-demo"
environment = "staging"

[scrub]
profile = "strict"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_CONTRACT_OO_AUTH"

[modules.openobserve.endpoint]
url = "{}"

[[probes]]
id = "root-filesystem"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5

[[probes]]
id = "local-health"
kind = "http"
target = "http://127.0.0.1:8080/healthz"
interval_seconds = 30
timeout_seconds = 5
"#,
            server.base_url()
        ),
    );
    let inv_path = repo_root().join("fixtures/inventory/three-hosts.v1.json");
    let args = [
        "report",
        "--config",
        cfg.path.to_str().unwrap(),
        "--inventory",
        inv_path.to_str().unwrap(),
        "--json",
        "--now-unix-secs",
        "1765897200",
    ];

    let first = Command::new(bin_path())
        .args(args)
        .env("PRISM_CONTRACT_OO_AUTH", "reader:synth-pass-123")
        .output()
        .expect("run report #1");
    let second = Command::new(bin_path())
        .args(args)
        .env("PRISM_CONTRACT_OO_AUTH", "reader:synth-pass-123")
        .output()
        .expect("run report #2");

    assert!(
        first.status.success(),
        "report #1 failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(second.status.success());
    assert_eq!(
        first.stdout, second.stdout,
        "report JSON snapshot must be byte-for-byte deterministic"
    );

    let stdout_str = String::from_utf8(first.stdout).expect("UTF-8 stdout");
    assert!(!stdout_str.contains("undeclared-ghost-99"));
    assert!(!stdout_str.contains("synth-pass-123"));
    assert!(!String::from_utf8_lossy(&first.stderr).contains("synth-pass-123"));

    let actual: Value = serde_json::from_str(&stdout_str).expect("valid report JSON");
    let expected: Value = serde_json::from_str(&load_fixture(
        "fixtures/openobserve/report-snapshot.expected.json",
    ))
    .expect("valid expected snapshot JSON");
    assert_eq!(actual, expected);

    // Each CLI report invocation queries all 6 read-only endpoints (including failure/streak PromQL).
    assert_eq!(server.recorded().len(), 16);

    // Without a clock override freshness is judged against the wall clock, never against the
    // newest observed sample: year-old fixture telemetry must be stale, not green.
    let wall_clock = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_CONTRACT_OO_AUTH", "reader:synth-pass-123")
        .output()
        .expect("run report without clock override");
    assert!(wall_clock.status.success());
    let live: Value = serde_json::from_slice(&wall_clock.stdout).expect("valid report JSON");
    assert!(
        live["probe_freshness"]["reference_time_unix_secs"]
            .as_i64()
            .unwrap()
            > 1_765_897_200 + 86_400,
        "reference time must be now, not the newest observed sample"
    );
    assert_eq!(live["probe_freshness"]["fresh"], 0);
    let app = live["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "app-01")
        .unwrap();
    assert_eq!(app["health"], "degraded");
    assert_eq!(live["status"], "degraded");
}

#[test]
fn cli_dashboard_render_json_is_deterministic_pure_and_zero_live_import() {
    // Bind and drop a loopback listener so the configured endpoint is guaranteed closed;
    // dashboard render must succeed purely offline with zero network I/O.
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
        l.local_addr().expect("local addr").port()
    };
    let cfg = TempFileGuard::new(
        "dashboard-render.toml",
        &format!(
            r#"
schema = 1

[project]
id = "render-contract"
environment = "prod"

[scrub]
profile = "strict"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = true
org = "analytics"
auth_env = "PRISM_UNSET_UNUSED_AUTH"

[modules.openobserve.endpoint]
url = "http://127.0.0.1:{closed_port}"

[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "http://127.0.0.1:4318"

[modules.docker]
enabled = false
"#
        ),
    );
    let inv_path = repo_root().join("fixtures/inventory/three-hosts.v1.json");
    let args = [
        "dashboard",
        "render",
        "--config",
        cfg.path.to_str().unwrap(),
        "--inventory",
        inv_path.to_str().unwrap(),
        "--json",
    ];

    let first = Command::new(bin_path())
        .args(args)
        .env_remove("PRISM_UNSET_UNUSED_AUTH")
        .output()
        .expect("run dashboard render #1");
    let second = Command::new(bin_path())
        .args(args)
        .env_remove("PRISM_UNSET_UNUSED_AUTH")
        .output()
        .expect("run dashboard render #2");

    assert!(
        first.status.success(),
        "dashboard render failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let rendered: Value = serde_json::from_slice(&first.stdout).expect("valid dashboard JSON");
    assert_eq!(rendered["schema"], 1);
    assert_eq!(rendered["live_import_enabled"], false);
    assert_eq!(rendered["org"], "analytics");
    assert_eq!(
        rendered["hosts"],
        serde_json::json!(["app-01", "edge-01", "observer-01"])
    );
    assert_eq!(
        rendered["dashboard"]["dashboardId"],
        "prism-render-contract-prod-overview"
    );
    assert_eq!(rendered["dashboard"]["owner"], "");
    let panels = rendered["dashboard"]["tabs"][0]["panels"]
        .as_array()
        .expect("panels array");
    let panel_ids: Vec<&str> = panels.iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(
        panel_ids,
        vec![
            "panel-host-probe-freshness",
            "panel-host-probe-status",
            "panel-openobserve-error-logs",
            "panel-otel-trace-volume",
        ]
    );
}

#[test]
fn cli_mcp_serve_exposes_prism_report_and_prism_dashboard_render_without_secret_echo() {
    let server = SyntheticOpenObserveServer::start("default");
    let cfg = TempFileGuard::new(
        "mcp-report-dashboard.toml",
        &format!(
            r#"
schema = 1

[project]
id = "contract-demo"
environment = "staging"

[scrub]
profile = "strict"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_MCP_OO_AUTH"

[modules.openobserve.endpoint]
url = "{}"

[[probes]]
id = "root-filesystem"
kind = "filesystem"
target = "/"
interval_seconds = 60
timeout_seconds = 5

[[probes]]
id = "local-health"
kind = "http"
target = "http://127.0.0.1:8080/healthz"
interval_seconds = 30
timeout_seconds = 5
"#,
            server.base_url()
        ),
    );
    let inv_path = repo_root().join("fixtures/inventory/three-hosts.v1.json");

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
        .env("PRISM_MCP_OO_AUTH", "reader:mcp-secret-999")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve");

    let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let payload = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prism_report","arguments":{"now_unix_secs":1765897200}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prism_dashboard_render","arguments":{}}}"#.to_string(),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prism_report","name":"prism_delete"}}"#.to_string(),
        format!(
            r#"{{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{{"name":"prism_import_{synthetic_tok}"}}}}"#
        ),
        format!(r#"{{malformed {synthetic_tok}"#),
    ]
    .join("\n")
        + "\n";

    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write payload");

    let output = child.wait_with_output().expect("wait mcp child");
    assert!(
        output.status.success(),
        "mcp serve failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("mcp-secret-999"));
    assert!(!stderr.contains("mcp-secret-999"));
    assert!(!stdout.contains(synthetic_tok));
    assert!(!stderr.contains(synthetic_tok));
    assert!(!stdout.contains("undeclared-ghost-99"));

    let frames: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC frame"))
        .collect();
    assert_eq!(frames.len(), 7);

    let tool_names: Vec<&str> = frames[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "prism_schema",
            "prism_doctor",
            "prism_probe_plan",
            "prism_report",
            "prism_dashboard_render",
            "prism_correlate",
            "prism_incidents",
        ]
    );

    let expected_report: Value = serde_json::from_str(&load_fixture(
        "fixtures/openobserve/report-snapshot.expected.json",
    ))
    .expect("expected snapshot");
    assert_eq!(frames[2]["result"]["structuredContent"], expected_report);
    assert_eq!(
        frames[3]["result"]["structuredContent"]["live_import_enabled"],
        false
    );
    assert_eq!(
        frames[3]["result"]["structuredContent"]["dashboard"]["dashboardId"],
        "prism-contract-demo-staging-overview"
    );
    assert_eq!(frames[4]["error"]["code"], -32600);
    assert_eq!(frames[5]["error"]["code"], -32601);
    assert_eq!(frames[6]["error"]["code"], -32700);
}

#[test]
fn cli_report_and_mcp_degrade_cleanly_with_scrubbed_openobserve_error_excerpts() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind failing openobserve");
    listener
        .set_nonblocking(true)
        .expect("nonblocking failing listener");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let err_body = format!(
        "backend 500 Authorization: Token secretTok555 password=[S3cr3t!] ref={raw_tok} card=4000-0000-0000-0002"
    );
    let body_bg = err_body.clone();
    let server = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if read_http_request(&mut stream).is_some() {
                        write_http_response(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            "text/plain",
                            &[],
                            body_bg.as_bytes(),
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = TempFileGuard::new(
        "report-degraded.toml",
        &format!(
            r#"
schema = 1
[project]
id = "degraded-demo"
environment = "staging"
[scrub]
profile = "strict"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
auth_env = "PRISM_DEGRADED_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://{addr}"
"#
        ),
    );
    let inv_path = repo_root().join("examples/minimal/inventory.v1.json");

    let out = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_DEGRADED_OO_AUTH", "reader:synth-degraded-secret-42")
        .output()
        .expect("run degraded report");
    assert!(out.status.success());

    let stdout = String::from_utf8(out.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("synth-degraded-secret-42"));
    assert!(!stderr.contains("synth-degraded-secret-42"));
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(report["status"], "degraded");
    assert_eq!(report["openobserve"]["health"], "unreachable");
    let errors = report["openobserve"]["errors"]
        .as_array()
        .expect("errors array");
    assert!(!errors.is_empty());

    for leaked in ["secretTok555", "[S3cr3t!]", raw_tok, "4000-0000-0000-0002"] {
        assert!(!stdout.contains(leaked), "leaked '{leaked}' in {stdout}");
    }
    assert!(stdout.contains("[REDACTED]"));
    assert!(stdout.contains("[REDACTED_TOKEN]"));
    assert!(stdout.contains("[REDACTED_CARD]"));

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server.join();
}

#[cfg(unix)]
#[test]
fn cli_serve_runs_probes_exports_scrubbed_otlp_and_handles_sigterm_and_sigint() {
    // 1. Synthetic probe HTTP server returning a secret+PII-laden 503 response on /degraded
    //    and 200 OK on /healthy.
    let probe_listener = TcpListener::bind("127.0.0.1:0").expect("bind probe target");
    probe_listener
        .set_nonblocking(true)
        .expect("nonblocking probe listener");
    let probe_addr = probe_listener.local_addr().expect("probe addr");
    let probe_stop = Arc::new(AtomicBool::new(false));
    let probe_stop_bg = Arc::clone(&probe_stop);
    let raw_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
    let probe_err_body = format!(
        r#"upstream err Authorization: ApiKey probeLeakKey password=[S3cr3t!] ref={raw_tok} card=4000-0000-0000-0002 email=ops@example.invalid ip=198.51.100.77 TICKET-4242"#
    );
    let probe_err_bg = probe_err_body.clone();
    let probe_thread = thread::spawn(move || {
        while !probe_stop_bg.load(Ordering::Acquire) {
            match probe_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        if req.target == "/healthy" {
                            write_http_response(&mut stream, 200, "OK", "text/plain", &[], b"ok");
                        } else {
                            write_http_response(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                "text/plain",
                                &[],
                                probe_err_bg.as_bytes(),
                            );
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Synthetic OTLP collector capturing raw wire bytes on POST /v1/traces.
    let otlp_listener = TcpListener::bind("127.0.0.1:0").expect("bind otlp listener");
    otlp_listener
        .set_nonblocking(true)
        .expect("nonblocking otlp listener");
    let otlp_addr = otlp_listener.local_addr().expect("otlp addr");
    let otlp_stop = Arc::new(AtomicBool::new(false));
    let otlp_stop_bg = Arc::clone(&otlp_stop);
    let (otlp_tx, otlp_rx) = mpsc::channel::<Vec<u8>>();
    let otlp_thread = thread::spawn(move || {
        while !otlp_stop_bg.load(Ordering::Acquire) {
            match otlp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        let mut raw_summary =
                            format!("{} {}\n", req.method, req.target).into_bytes();
                        raw_summary.extend_from_slice(&req.body);
                        let _ = otlp_tx.send(raw_summary);
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/x-protobuf",
                            &[],
                            b"",
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = TempFileGuard::new(
        "serve-otlp-signal.toml",
        &format!(
            r#"
schema = 1

[project]
id = "serve-contract"
environment = "staging"

[runtime]
local_host_id = "node-local-01"

[scrub]
profile = "strict"
extra_patterns = ["TICKET-[0-9]{{4}}"]

[modules.host_probes]
enabled = true

[modules.otel]
enabled = true
service_name = "oxi-prism-serve-test"

[modules.otel.endpoint]
url = "http://{otlp_addr}"

[[probes]]
id = "http-ok"
kind = "http"
target = "http://{probe_addr}/healthy"
interval_seconds = 60
timeout_seconds = 2

[[probes]]
id = "http-degraded"
kind = "http"
target = "http://{probe_addr}/degraded"
interval_seconds = 60
timeout_seconds = 2
"#
        ),
    );
    let inv_path = repo_root().join("examples/minimal/inventory.v1.json");

    // Test SIGTERM clean bounded shutdown + OTLP wire scrubbing proof.
    let child = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oxi-prism serve");

    let mut otlp_payloads = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while otlp_payloads.len() < 3 && Instant::now() < deadline {
        if let Ok(frame) = otlp_rx.recv_timeout(Duration::from_millis(200)) {
            otlp_payloads.push(frame);
        }
    }
    assert!(
        !otlp_payloads.is_empty(),
        "synthetic OTLP collector must receive scrubbed probe spans and metrics"
    );

    let pid = child.id().to_string();
    let signal_sent = Instant::now();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let output = wait_child_bounded(child, Duration::from_secs(3));
    assert!(
        output.status.success(),
        "serve must exit 0 on SIGTERM: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        signal_sent.elapsed() < Duration::from_secs(3),
        "SIGTERM shutdown exceeded bound"
    );

    while let Ok(frame) = otlp_rx.try_recv() {
        otlp_payloads.push(frame);
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("exiting cleanly"), "stderr={stderr}");

    let combined_otlp: String = otlp_payloads
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(combined_otlp.contains("POST /v1/traces"));
    assert!(combined_otlp.contains("POST /v1/metrics"));
    assert!(combined_otlp.contains("prism_probe_last_success_timestamp_seconds"));
    assert!(combined_otlp.contains("prism_probe_executions_total"));
    assert!(combined_otlp.contains("oxi-prism-serve-test"));
    assert!(combined_otlp.contains("node-local-01"));
    assert!(combined_otlp.contains("prism.probe.execute"));
    // Under strict scrub profile, local stderr summary carries scrubbed detail placeholders,
    // while OTLP span attributes drop non-allowlisted free-text `detail` fields.
    assert!(stderr.contains("[REDACTED_CARD]"), "stderr={stderr}");
    assert!(stderr.contains("[REDACTED_CUSTOM]"), "stderr={stderr}");

    for leaked in [
        "probeLeakKey",
        "[S3cr3t!]",
        raw_tok,
        "4000-0000-0000-0002",
        "ops@example.invalid",
        "198.51.100.77",
        "TICKET-4242",
    ] {
        assert!(
            !combined_otlp.contains(leaked),
            "OTLP wire payload leaked '{leaked}'"
        );
        assert!(
            !stderr.contains(leaked),
            "serve stderr leaked '{leaked}': {stderr}"
        );
    }

    // Test SIGINT clean bounded shutdown.
    let child_int = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oxi-prism serve for SIGINT");

    // Wait briefly for initial OTLP span to prove readiness before signaling SIGINT.
    let _ = otlp_rx.recv_timeout(Duration::from_secs(3));
    let pid_int = child_int.id().to_string();
    let int_started = Instant::now();
    let kill_int = Command::new("kill")
        .args(["-INT", &pid_int])
        .status()
        .expect("send SIGINT");
    assert!(kill_int.success());

    let output_int = wait_child_bounded(child_int, Duration::from_secs(3));
    assert!(
        output_int.status.success(),
        "serve must exit 0 on SIGINT: stderr={}",
        String::from_utf8_lossy(&output_int.stderr)
    );
    assert!(
        int_started.elapsed() < Duration::from_secs(3),
        "SIGINT shutdown exceeded bound"
    );

    probe_stop.store(true, Ordering::Release);
    otlp_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(probe_addr);
    let _ = TcpStream::connect(otlp_addr);
    let _ = probe_thread.join();
    let _ = otlp_thread.join();
}

#[cfg(unix)]
fn wait_child_bounded(mut child: std::process::Child, timeout: Duration) -> std::process::Output {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("poll child exit") {
            Some(_) => return child.wait_with_output().expect("collect child output"),
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let out = child.wait_with_output().expect("collect killed child");
                panic!(
                    "oxi-prism serve did not shut down within {:?}; stderr={}",
                    timeout,
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            None => thread::sleep(Duration::from_millis(25)),
        }
    }
}

#[cfg(unix)]
#[test]
fn six_host_host_metrics_logs_v1_end_to_end_with_auth_file_env_mcp_and_scope_guards() {
    use std::os::unix::fs::PermissionsExt;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 6-host mock openobserve");
    listener
        .set_nonblocking(true)
        .expect("nonblocking 6-host mock");
    let addr = listener.local_addr().expect("local addr");
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));

    let stop_bg = Arc::clone(&stop);
    let reqs_bg = Arc::clone(&requests);
    let server = thread::spawn(move || {
        let streams_body = r#"{
            "list": [
                {"name": "system_logs", "stream_type": "logs", "stats": {"doc_num": 500, "doc_time_max": 1765897200000000}},
                {"name": "container_logs", "stream_type": "logs", "stats": {"doc_num": 300, "doc_time_max": 1765897200000000}},
                {"name": "otlp_logs", "stream_type": "logs", "stats": {"doc_num": 200, "doc_time_max": 1765897200000000}}
            ]
        }"#;
        let alerts_body = r#"{"list": []}"#;
        let dashboards_body = r#"{"dashboards": []}"#;
        let prom_body = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-hub", "probe_id": "hub-root-fs"}, "value": [1765897200, "1765897190"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-mac-1"}, "value": [1765897200, "1765897185"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-mac-2"}, "value": [1765897200, "1765897180"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-exec-1"}, "value": [1765897200, "1765897175"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-exec-2"}, "value": [1765897200, "1765897170"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-exec-3"}, "value": [1765897200, "1765897165"]},
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "undeclared-ghost-99"}, "value": [1765897200, "1765897199"]}
                ]
            }
        }"#;

        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        let (status_code, status_text, response_body): (u16, &str, Vec<u8>) = match (
                            req.method.as_str(),
                            req.target.as_str(),
                        ) {
                            ("GET", "/healthz") => (200, "OK", br#"{"status":"ok"}"#.to_vec()),
                            ("GET", "/api/default/streams") => {
                                (200, "OK", streams_body.as_bytes().to_vec())
                            }
                            ("GET", "/api/v2/default/alerts") => {
                                (200, "OK", alerts_body.as_bytes().to_vec())
                            }
                            ("GET", "/api/default/dashboards") => {
                                (200, "OK", dashboards_body.as_bytes().to_vec())
                            }
                            ("POST", "/api/default/_search?type=logs") => {
                                let payload: Value =
                                    serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                                let sql = payload["query"]["sql"].as_str().unwrap_or("");
                                if sql.contains("\"system_logs\"") {
                                    if sql.contains("resources_host_name")
                                        || sql.contains("severity_text")
                                    {
                                        (
                                            400,
                                            "Bad Request",
                                            br#"{"error":"unknown field for system_logs"}"#
                                                .to_vec(),
                                        )
                                    } else {
                                        (
                                                200,
                                                "OK",
                                                br#"{"took":2,"total":3,"hits":[{"_timestamp":1765897180000000,"host_name":"node-hub","service_name":"sshd","severity":"error","message":"synthetic err"}]}"#.to_vec(),
                                            )
                                    }
                                } else if sql.contains("\"container_logs\"") {
                                    if sql.contains("resources_host_name")
                                        || sql.contains("severity_text")
                                    {
                                        (
                                            400,
                                            "Bad Request",
                                            br#"{"error":"unknown field for container_logs"}"#
                                                .to_vec(),
                                        )
                                    } else {
                                        (
                                                200,
                                                "OK",
                                                br#"{"took":2,"total":2,"hits":[{"_timestamp":1765897181000000,"host_name":"node-exec-1","service_name":"worker","severity":"error","message":"synthetic container err"}]}"#.to_vec(),
                                            )
                                    }
                                } else if sql.contains("\"otlp_logs\"") {
                                    if sql.contains(", host_name,")
                                        || sql.contains(", service_name,")
                                        || sql.contains("WHERE UPPER(severity) IN")
                                        || sql.contains("AND host_name IN (")
                                    {
                                        (
                                            400,
                                            "Bad Request",
                                            br#"{"error":"unknown field for otlp_logs"}"#.to_vec(),
                                        )
                                    } else {
                                        (
                                                200,
                                                "OK",
                                                br#"{"took":2,"total":1,"hits":[{"_timestamp":1765897182000000,"resources_host_name":"node-mac-1","resources_service_name":"agent","severity_text":"error","message":"synthetic otlp err"}]}"#.to_vec(),
                                            )
                                    }
                                } else {
                                    (200, "OK", br#"{"took":1,"total":0,"hits":[]}"#.to_vec())
                                }
                            }
                            ("GET", p)
                                if p.starts_with("/api/default/prometheus/api/v1/query?") =>
                            {
                                (200, "OK", prom_body.as_bytes().to_vec())
                            }
                            _ => (404, "Not Found", br#"{"error":"not found"}"#.to_vec()),
                        };
                        reqs_bg.lock().expect("lock requests").push(req);
                        write_http_response(
                            &mut stream,
                            status_code,
                            status_text,
                            "application/json",
                            &[],
                            &response_body,
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let inv = TempFileGuard::new(
        "six-hosts.v1.json",
        r#"{
            "schema": 1,
            "generated_at": "2026-12-16T00:00:00Z",
            "hosts": [
                {"id": "node-hub", "role": "hub", "capabilities": ["filesystem", "http", "openobserve"]},
                {"id": "node-mac-1", "role": "agent-host", "capabilities": ["logs", "metrics"]},
                {"id": "node-mac-2", "role": "agent-host", "capabilities": ["logs", "metrics"]},
                {"id": "node-exec-1", "role": "execution-target", "capabilities": ["logs", "metrics"]},
                {"id": "node-exec-2", "role": "execution-target", "capabilities": ["logs", "metrics"]},
                {"id": "node-exec-3", "role": "execution-target", "capabilities": ["logs", "metrics"]}
            ]
        }"#,
    );

    let secret_canary = "synth-six-host-readonly-token-778899";
    let auth_file = TempFileGuard::new("oo-readonly.secret", &format!("Bearer {secret_canary}\n"));
    std::fs::set_permissions(&auth_file.path, std::fs::Permissions::from_mode(0o400))
        .expect("chmod 0400 secret");

    let cfg = TempFileGuard::new(
        "six-hosts-schema.toml",
        &format!(
            r#"
schema = 1

[project]
id = "synthetic-six-host"
environment = "staging"

[runtime]
local_host_id = "node-hub"

[scrub]
profile = "strict"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_SIX_HOST_OO_AUTH_FILE"

[modules.openobserve.endpoint]
url = "http://{addr}"

[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
metric_host_label = "host"
log_host_field = "host_name"
log_streams = ["system_logs", "container_logs", "otlp_logs"]
freshness_metric = "prism_probe_last_success_timestamp_seconds"

[[probes]]
id = "hub-root-fs"
kind = "filesystem"
target = "/"
host_id = "node-hub"
interval_seconds = 60
timeout_seconds = 5
"#
        ),
    );

    // 1. CLI report with 6 hosts + host_metrics_logs_v1 + auth_file_env
    let report_out = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--json",
            "--now-unix-secs",
            "1765897200",
        ])
        .env(
            "PRISM_SIX_HOST_OO_AUTH_FILE",
            auth_file.path.to_str().unwrap(),
        )
        .output()
        .expect("run 6-host report");
    assert!(
        report_out.status.success(),
        "6-host report failed: {}",
        String::from_utf8_lossy(&report_out.stderr)
    );
    let report_stdout = String::from_utf8(report_out.stdout).expect("UTF-8");
    let report_stderr = String::from_utf8_lossy(&report_out.stderr);
    assert!(!report_stdout.contains(secret_canary));
    assert!(!report_stderr.contains(secret_canary));
    assert!(!report_stdout.contains("undeclared-ghost-99"));

    let report: Value = serde_json::from_str(&report_stdout).expect("valid report JSON");
    // Only node-hub has a planned probe: the other five hosts are unmonitored, never healthy.
    assert_eq!(report["status"], "degraded");
    for host in report["hosts"].as_array().unwrap() {
        let expected = if host["id"] == "node-hub" {
            "healthy"
        } else {
            "unmonitored"
        };
        assert_eq!(host["health"], expected, "{host}");
    }
    let host_ids: Vec<&str> = report["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        host_ids,
        vec![
            "node-exec-1",
            "node-exec-2",
            "node-exec-3",
            "node-hub",
            "node-mac-1",
            "node-mac-2"
        ]
    );
    assert_eq!(report["openobserve"]["recent_error_log_hits"], 6);
    assert_eq!(report["openobserve"]["prom_metric_series_count"], 6);
    assert_eq!(report["probe_freshness"]["total_planned"], 1);
    assert_eq!(report["probe_freshness"]["fresh"], 1);
    assert_eq!(report["probe_freshness"]["missing"], 0);

    // Verify wire requests: auth header applied, all 3 log streams queried with host_metrics_logs_v1 SQL,
    // and PromQL scoped with `host` label.
    let recorded = requests.lock().expect("lock requests").clone();
    for req in &recorded {
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer synth-six-host-readonly-token-778899")
        );
    }
    let log_sqls: Vec<String> = recorded
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/api/default/_search?type=logs")
        .map(|r| {
            serde_json::from_slice::<Value>(&r.body).unwrap()["query"]["sql"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(log_sqls.len(), 3);
    assert!(log_sqls[0].contains("FROM \"system_logs\""));
    assert!(log_sqls[1].contains("FROM \"container_logs\""));
    assert!(log_sqls[2].contains("FROM \"otlp_logs\""));
    for sql in &log_sqls[..2] {
        assert!(sql.contains(", host_name,"));
        assert!(sql.contains(", service_name,"));
        assert!(
            sql.contains(
                "WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL')"
            )
        );
        assert!(sql.contains("AND host_name IN ("));
        assert!(sql.contains("LIMIT 16"));
        assert!(!sql.contains("resources_host_name"));
        assert!(!sql.contains("severity_text"));
    }
    assert!(log_sqls[2].contains(", resources_host_name,"));
    assert!(log_sqls[2].contains(", resources_service_name,"));
    assert!(log_sqls[2].contains(
        "WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL')"
    ));
    assert!(log_sqls[2].contains("AND resources_host_name IN ("));
    assert!(log_sqls[2].contains("LIMIT 16"));
    assert!(!log_sqls[2].contains(", host_name,"));
    assert!(!log_sqls[2].contains(", service_name,"));
    assert!(!log_sqls[2].contains("WHERE UPPER(severity) IN"));
    assert!(!log_sqls[2].contains("AND host_name IN ("));
    let prom_req = recorded
        .iter()
        .find(|r| {
            r.target
                .starts_with("/api/default/prometheus/api/v1/query?")
        })
        .expect("promql request recorded");
    assert!(
        prom_req.target.contains(
            "query=prism_probe_last_success_timestamp_seconds%7Bhost%3D%7E%22node-exec-1%7Cnode-exec-2%7Cnode-exec-3%7Cnode-hub%7Cnode-mac-1%7Cnode-mac-2%22%7D"
        ),
        "prom target={}",
        prom_req.target
    );

    // 2. CLI serve --once succeeds because builtin probe targets only local_host_id (node-hub)
    let serve_ok = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run 6-host serve --once");
    assert!(
        serve_ok.status.success(),
        "6-host serve --once failed: {}",
        String::from_utf8_lossy(&serve_ok.stderr)
    );
    let serve_json: Value = serde_json::from_slice(&serve_ok.stdout).expect("valid JSON");
    assert_eq!(serve_json["local_host_id"], "node-hub");
    assert_eq!(serve_json["planned_probes"], 1);

    // 3. MCP stdio prism_report uses configured host_metrics_logs_v1 and auth_file_env cleanly
    let mut mcp_child = Command::new(bin_path())
        .args([
            "mcp",
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--stdio",
        ])
        .env(
            "PRISM_SIX_HOST_OO_AUTH_FILE",
            auth_file.path.to_str().unwrap(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp serve");
    mcp_child
        .stdin
        .take()
        .unwrap()
        .write_all(
            concat!(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"prism_report","arguments":{"now_unix_secs":1765897200}}}"#,
                "\n",
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"prism_doctor","arguments":{}}}"#,
                "\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let mcp_out = mcp_child.wait_with_output().expect("wait mcp");
    assert!(mcp_out.status.success());
    let mcp_stdout = String::from_utf8(mcp_out.stdout).unwrap();
    assert!(!mcp_stdout.contains(secret_canary));
    assert!(!mcp_stdout.contains("undeclared-ghost-99"));
    let mcp_frames: Vec<Value> = mcp_stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(mcp_frames[0]["result"]["structuredContent"], report);
    assert_eq!(
        mcp_frames[1]["result"]["structuredContent"]["status"],
        "degraded"
    );

    // 4. World-readable auth_file_env must fail closed in report without echoing secret bytes
    let world_file = TempFileGuard::new("oo-world.secret", &format!("Bearer {secret_canary}\n"));
    std::fs::set_permissions(&world_file.path, std::fs::Permissions::from_mode(0o644))
        .expect("chmod 0644");
    let bad_report = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--json",
        ])
        .env(
            "PRISM_SIX_HOST_OO_AUTH_FILE",
            world_file.path.to_str().unwrap(),
        )
        .output()
        .expect("run report with world-readable secret file");
    assert!(!bad_report.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_report.stderr);
    assert!(
        bad_stderr.contains("insecure permissions"),
        "stderr={bad_stderr}"
    );
    assert!(!bad_stderr.contains(secret_canary));

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server.join();
}

#[cfg(unix)]
#[test]
fn cli_serve_with_offline_otlp_collector_shuts_down_promptly_on_sigterm() {
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
        l.local_addr().expect("addr").port()
    };
    let cfg = TempFileGuard::new(
        "serve-offline-otlp.toml",
        &format!(
            r#"
schema = 1
[project]
id = "offline-otlp-demo"
environment = "staging"
[runtime]
local_host_id = "node-local-01"
[modules.host_probes]
enabled = true
[modules.otel]
enabled = true
service_name = "oxi-prism-offline-test"
[modules.otel.endpoint]
url = "http://127.0.0.1:{closed_port}"
[[probes]]
id = "root-fs"
kind = "filesystem"
target = "/"
host_id = "node-local-01"
interval_seconds = 60
timeout_seconds = 2
"#
        ),
    );
    let inv_path = repo_root().join("examples/minimal/inventory.v1.json");
    let mut child = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with offline collector");

    // Wait deterministically for readiness line on stderr (bounded 10s) instead of sleeping.
    let child_stderr = child.stderr.take().expect("take child stderr");
    let (ready_tx, ready_rx) = mpsc::channel::<bool>();
    let stderr_reader = thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(child_stderr);
        let mut full = String::new();
        let mut line = String::new();
        let mut signaled = false;
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if !signaled && line.contains("oxi-prism serve running:") {
                signaled = true;
                let _ = ready_tx.send(true);
            }
            full.push_str(&line);
            line.clear();
        }
        if !signaled {
            let _ = ready_tx.send(false);
        }
        full
    });

    let ready = ready_rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or(false);
    if !ready {
        let _ = child.kill();
        let _ = child.wait();
        let stderr_collected = stderr_reader.join().unwrap_or_default();
        panic!(
            "oxi-prism serve did not emit 'oxi-prism serve running:' readiness line within 10s: stderr={stderr_collected}"
        );
    }

    let pid = child.id().to_string();
    let started = Instant::now();
    let status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(status.success());

    let output = wait_child_bounded(child, Duration::from_secs(6));
    let stderr_collected = stderr_reader.join().expect("join stderr reader");
    assert!(
        output.status.success(),
        "serve with offline OTLP collector must exit cleanly on SIGTERM: stderr={stderr_collected}"
    );
    assert!(
        stderr_collected.contains("exiting cleanly"),
        "expected clean shutdown log in stderr: {stderr_collected}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "SIGTERM shutdown with offline collector exceeded bound: {:?}",
        started.elapsed()
    );
}

#[cfg(unix)]
#[test]
fn cli_serve_aligns_freshness_host_label_with_signal_schema_and_omits_custom_stub_metrics() {
    let otlp_listener = TcpListener::bind("127.0.0.1:0").expect("bind otlp listener");
    otlp_listener
        .set_nonblocking(true)
        .expect("nonblocking otlp listener");
    let otlp_addr = otlp_listener.local_addr().expect("otlp addr");
    let otlp_stop = Arc::new(AtomicBool::new(false));
    let otlp_stop_bg = Arc::clone(&otlp_stop);
    let (otlp_tx, otlp_rx) = mpsc::channel::<(String, Vec<u8>)>();
    let otlp_thread = thread::spawn(move || {
        while !otlp_stop_bg.load(Ordering::Acquire) {
            match otlp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        let _ = otlp_tx.send((req.target, req.body));
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/x-protobuf",
                            &[],
                            b"",
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let inv = TempFileGuard::new(
        "serve-schema-hosts.v1.json",
        r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-hub", "role": "hub"},
                {"id": "node-mac-1", "role": "agent-host"}
            ]
        }"#,
    );
    let cfg = TempFileGuard::new(
        "serve-host-metrics-schema.toml",
        &format!(
            r#"
schema = 1
[project]
id = "schema-align-serve"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[modules.custom_probes]
enabled = true
[modules.otel]
enabled = true
service_name = "oxi-prism-schema-align"
[modules.otel.endpoint]
url = "http://{otlp_addr}"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[[probes]]
id = "hub-local-fs"
kind = "filesystem"
target = "/"
host_id = "node-hub"
interval_seconds = 60
timeout_seconds = 2
[[probes]]
id = "remote-custom-stub"
kind = "custom"
target = "custom://remote-health"
host_id = "node-mac-1"
provider = "external-agent"
interval_seconds = 60
timeout_seconds = 2
"#
        ),
    );

    let child = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve with host_metrics_logs_v1");

    let mut metrics_payloads = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while metrics_payloads.is_empty() && Instant::now() < deadline {
        if let Ok((target, body)) = otlp_rx.recv_timeout(Duration::from_millis(200))
            && target == "/v1/metrics"
        {
            metrics_payloads.push(body);
        }
    }

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let output = wait_child_bounded(child, Duration::from_secs(3));
    assert!(
        output.status.success(),
        "serve must exit 0 on SIGTERM: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    while let Ok((target, body)) = otlp_rx.try_recv() {
        if target == "/v1/metrics" {
            metrics_payloads.push(body);
        }
    }

    otlp_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(otlp_addr);
    let _ = otlp_thread.join();

    assert!(
        !metrics_payloads.is_empty(),
        "expected OTLP /v1/metrics export from serve"
    );
    let metrics_text: String = metrics_payloads
        .iter()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .collect::<Vec<_>>()
        .join("\n");

    assert!(metrics_text.contains("prism_probe_last_success_timestamp_seconds"));
    assert!(metrics_text.contains("hub-local-fs"));
    assert!(metrics_text.contains("node-hub"));
    assert!(metrics_text.contains("host"));
    assert!(
        !metrics_text.contains("host_id"),
        "host_metrics_logs_v1 serve OTLP metrics must emit 'host', not 'host_id'"
    );
    assert!(
        !metrics_text.contains("remote-custom-stub"),
        "unexecuted custom probe stub must never emit OTLP freshness or completion metrics"
    );
    assert!(
        !metrics_text.contains("node-mac-1"),
        "remote custom stub host must never appear in OTLP freshness metrics"
    );
}

#[test]
fn heterogeneous_host_logs_and_otlp_logs_overrides_report_doctor_and_reject_invalid_columns() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind heterogeneous mock openobserve");
    listener
        .set_nonblocking(true)
        .expect("nonblocking heterogeneous mock");
    let addr = listener.local_addr().expect("local addr");
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));

    let stop_bg = Arc::clone(&stop);
    let reqs_bg = Arc::clone(&requests);
    let server = thread::spawn(move || {
        let streams_body = r#"{
            "list": [
                {"name": "host_logs", "stream_type": "logs", "stats": {"doc_num": 400, "doc_time_max": 1765897200000000}},
                {"name": "otlp_logs", "stream_type": "logs", "stats": {"doc_num": 150, "doc_time_max": 1765897200000000}}
            ]
        }"#;
        let alerts_body = r#"{"list": []}"#;
        let dashboards_body = r#"{"dashboards": []}"#;
        let prom_body = r#"{
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {"metric": {"__name__": "prism_probe_last_success_timestamp_seconds", "host": "node-alpha", "probe_id": "alpha-fs"}, "value": [1765897200, "1765897190"]}
                ]
            }
        }"#;

        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        let (status_code, status_text, response_body): (u16, &str, Vec<u8>) = match (
                            req.method.as_str(),
                            req.target.as_str(),
                        ) {
                            ("GET", "/healthz") => (200, "OK", br#"{"status":"ok"}"#.to_vec()),
                            ("GET", "/api/default/streams") => {
                                (200, "OK", streams_body.as_bytes().to_vec())
                            }
                            ("GET", "/api/v2/default/alerts") => {
                                (200, "OK", alerts_body.as_bytes().to_vec())
                            }
                            ("GET", "/api/default/dashboards") => {
                                (200, "OK", dashboards_body.as_bytes().to_vec())
                            }
                            ("POST", "/api/default/_search?type=logs") => {
                                let payload: Value =
                                    serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                                let sql = payload["query"]["sql"].as_str().unwrap_or("");
                                if sql.contains("FROM \"host_logs\"") {
                                    if sql.contains("SELECT _timestamp, host, service, severity, message FROM \"host_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host IN (") {
                                            (
                                                200,
                                                "OK",
                                                br#"{"took":2,"total":3,"hits":[{"_timestamp":1765897180000000,"host":"node-alpha","service":"sshd","severity":"ERROR","message":"host err"}]}"#.to_vec(),
                                            )
                                        } else {
                                            (
                                                400,
                                                "Bad Request",
                                                br#"{"error":"schema mismatch for host_logs"}"#
                                                    .to_vec(),
                                            )
                                        }
                                } else if sql.contains("FROM \"otlp_logs\"") {
                                    if sql.contains("SELECT _timestamp, resources_host_name, resources_service_name, severity_text, message FROM \"otlp_logs\" WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND resources_host_name IN (") {
                                            (
                                                200,
                                                "OK",
                                                br#"{"took":2,"total":2,"hits":[{"_timestamp":1765897185000000,"resources_host_name":"node-beta","resources_service_name":"api","severity_text":"CRITICAL","message":"otlp err"}]}"#.to_vec(),
                                            )
                                        } else {
                                            (
                                                400,
                                                "Bad Request",
                                                br#"{"error":"schema mismatch for otlp_logs"}"#
                                                    .to_vec(),
                                            )
                                        }
                                } else {
                                    (
                                        400,
                                        "Bad Request",
                                        br#"{"error":"unexpected stream"}"#.to_vec(),
                                    )
                                }
                            }
                            ("GET", p)
                                if p.starts_with("/api/default/prometheus/api/v1/query?") =>
                            {
                                (200, "OK", prom_body.as_bytes().to_vec())
                            }
                            _ => (404, "Not Found", br#"{"error":"not found"}"#.to_vec()),
                        };
                        reqs_bg.lock().expect("lock requests").push(req);
                        write_http_response(
                            &mut stream,
                            status_code,
                            status_text,
                            "application/json",
                            &[],
                            &response_body,
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let inv = TempFileGuard::new(
        "hetero-hosts.v1.json",
        r#"{
            "schema": 1,
            "generated_at": "2026-12-16T00:00:00Z",
            "hosts": [
                {"id": "node-alpha", "role": "hub", "capabilities": ["filesystem", "logs", "metrics"]},
                {"id": "node-beta", "role": "worker", "capabilities": ["logs", "metrics"]}
            ]
        }"#,
    );

    let cfg = TempFileGuard::new(
        "hetero-streams.toml",
        &format!(
            r#"
schema = 1

[project]
id = "hetero-observer"
environment = "staging"

[runtime]
local_host_id = "node-alpha"

[modules.host_probes]
enabled = true

[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_HETERO_OO_AUTH"

[modules.openobserve.endpoint]
url = "http://{addr}"

[modules.openobserve.signal_schema]
profile = "prism_native_v1"
metric_host_label = "host"
log_host_field = "host"
log_service_field = "service"
log_severity_field = "severity"
log_streams = ["host_logs", "otlp_logs"]

[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
host_field = "resources_host_name"
service_field = "resources_service_name"
severity_field = "severity_text"
message_field = "message"

[[probes]]
id = "alpha-fs"
kind = "filesystem"
target = "/"
host_id = "node-alpha"
interval_seconds = 60
timeout_seconds = 5
"#
        ),
    );

    let doctor_out = Command::new(bin_path())
        .args([
            "doctor",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_HETERO_OO_AUTH", "reader:synth-token")
        .output()
        .expect("run hetero doctor");
    assert!(
        doctor_out.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_stdout = String::from_utf8(doctor_out.stdout).expect("utf8");
    assert!(doctor_stdout.contains("log_stream_overrides=1"));

    let report_out = Command::new(bin_path())
        .args([
            "report",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--json",
            "--now-unix-secs",
            "1765897200",
        ])
        .env("PRISM_HETERO_OO_AUTH", "reader:synth-token")
        .output()
        .expect("run hetero report");
    assert!(
        report_out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&report_out.stderr)
    );
    let report: Value = serde_json::from_slice(&report_out.stdout).expect("valid report json");
    // node-beta has no planned probe, so it is unmonitored and the report is degraded.
    assert_eq!(report["status"], "degraded");
    let beta = report["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == "node-beta")
        .expect("node-beta");
    assert_eq!(beta["health"], "unmonitored");
    assert_eq!(report["openobserve"]["recent_error_log_hits"], 5);
    assert_eq!(report["openobserve"]["errors"], serde_json::json!([]));

    let recorded = requests.lock().expect("lock requests").clone();
    let log_sqls: Vec<String> = recorded
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/api/default/_search?type=logs")
        .map(|r| {
            serde_json::from_slice::<Value>(&r.body).unwrap()["query"]["sql"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(log_sqls.len(), 2);
    assert!(
        log_sqls[0].starts_with(
            "SELECT _timestamp, host, service, severity, message FROM \"host_logs\" WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND host IN ('node-alpha', 'node-beta')"
        )
    );
    assert!(
        log_sqls[1].starts_with(
            "SELECT _timestamp, resources_host_name, resources_service_name, severity_text, message FROM \"otlp_logs\" WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL') AND resources_host_name IN ('node-alpha', 'node-beta')"
        )
    );

    // Invalid column identifier in per-stream override must fail closed in doctor.
    let bad_col_cfg = TempFileGuard::new(
        "hetero-bad-col.toml",
        &format!(
            r#"
schema = 1
[project]
id = "hetero-bad"
environment = "staging"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_HETERO_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://{addr}"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[modules.openobserve.signal_schema.log_stream_fields.otlp_logs]
severity_field = "severity_text; DROP TABLE otlp_logs"
"#
        ),
    );
    let bad_doctor = Command::new(bin_path())
        .args([
            "doctor",
            "--config",
            bad_col_cfg.path.to_str().unwrap(),
            "--json",
        ])
        .env("PRISM_HETERO_OO_AUTH", "reader:synth-token")
        .output()
        .expect("run bad doctor");
    assert!(
        !bad_doctor.status.success(),
        "invalid per-stream SQL column identifier must fail closed"
    );

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server.join();
}

#[test]
fn otlp_probe_metrics_export_host_and_probe_id_labels_under_host_metrics_logs_v1() {
    let otlp_listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic otlp listener");
    otlp_listener
        .set_nonblocking(true)
        .expect("nonblocking otlp listener");
    let otlp_addr = otlp_listener.local_addr().expect("otlp addr");
    let otlp_stop = Arc::new(AtomicBool::new(false));
    let otlp_stop_bg = Arc::clone(&otlp_stop);
    let captured: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    let otlp_thread = thread::spawn(move || {
        while !otlp_stop_bg.load(Ordering::Acquire) {
            match otlp_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        captured_bg.lock().unwrap().push(req);
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/x-protobuf",
                            &[],
                            b"",
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "otlp-labels-demo"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "http://{otlp_addr}"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_OTLP_LABELS_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[[probes]]
id = "hub-root-fs"
kind = "filesystem"
target = "/"
host_id = "node-hub"
[[probes]]
id = "hub-openobserve-health"
kind = "http"
target = "http://127.0.0.1:5080/healthz"
host_id = "node-hub"
"#
    ))
    .expect("parse otlp labels config");

    let tcfg = telemetry_config_from_prism(&cfg, true, None);
    let guard = oxi_prism_adapters::telemetry::init(&tcfg);
    assert!(guard.otlp_active(), "otlp_active must be true");
    assert!(
        guard.otlp_metrics_active(),
        "otlp_metrics_active must be true"
    );
    let recorder = guard
        .probe_metrics()
        .expect("probe_metrics recorder must be active");
    assert_eq!(recorder.host_label(), "host");
    assert_eq!(recorder.probe_label(), "probe_id");

    for probe_id in ["hub-root-fs", "hub-openobserve-health"] {
        recorder.record_probe_completion_at(
            &oxi_prism_adapters::telemetry::ProbeTelemetryRecord {
                project_id: "otlp-labels-demo",
                host_id: "node-hub",
                probe_id,
                probe_kind: "filesystem",
                ok: true,
                latency_ms: 4,
                detail: "ok",
            },
            1_797_490_700,
        );
    }
    guard.force_flush_metrics();
    drop(guard);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if captured
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.method == "POST" && r.target == "/v1/metrics")
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    otlp_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(otlp_addr);
    let _ = otlp_thread.join();

    let metrics_bodies: String = captured
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.method == "POST" && r.target == "/v1/metrics")
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !metrics_bodies.is_empty(),
        "synthetic OTLP collector must receive POST /v1/metrics"
    );
    for expected in [
        "prism_probe_last_success_timestamp_seconds",
        "host",
        "node-hub",
        "probe_id",
        "hub-root-fs",
        "hub-openobserve-health",
    ] {
        assert!(
            metrics_bodies.contains(expected),
            "OTLP /v1/metrics wire payload missing '{expected}'"
        );
    }
}

#[test]
fn report_freshness_reports_fresh_2_missing_0_for_host_metrics_logs_v1_two_probe_series() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind synthetic openobserve");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let server = thread::spawn(move || {
        let prom_body = serde_json::json!({
            "status": "success",
            "data": {
                "resultType": "vector",
                "result": [
                    {
                        "metric": {
                            "__name__": "prism_probe_last_success_timestamp_seconds",
                            "host": "node-hub",
                            "probe_id": "hub-root-fs"
                        },
                        "value": [1_797_490_750, "1797490740"]
                    },
                    {
                        "metric": {
                            "__name__": "prism_probe_last_success_timestamp_seconds",
                            "host": "node-hub",
                            "probe_id": "hub-openobserve-health"
                        },
                        "value": [1_797_490_750, "1797490745"]
                    }
                ]
            }
        })
        .to_string();

        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    if let Some(req) = read_http_request(&mut stream) {
                        let body: &[u8] = match (req.method.as_str(), req.target.as_str()) {
                            ("GET", "/healthz") => br#"{"status":"ok"}"#,
                            ("GET", "/api/default/streams") => br#"{"list":[]}"#,
                            ("GET", "/api/v2/default/alerts") => br#"{"list":[]}"#,
                            ("GET", "/api/default/dashboards") => br#"{"dashboards":[]}"#,
                            ("POST", "/api/default/_search?type=logs") => {
                                br#"{"took":1,"total":0,"hits":[]}"#
                            }
                            ("GET", p)
                                if p.starts_with("/api/default/prometheus/api/v1/query?") =>
                            {
                                prom_body.as_bytes()
                            }
                            _ => br#"{"error":"not_found"}"#,
                        };
                        write_http_response(&mut stream, 200, "OK", "application/json", &[], body);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "freshness-two-probes"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_FRESH2_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://{addr}"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[[probes]]
id = "hub-root-fs"
kind = "filesystem"
target = "/"
host_id = "node-hub"
interval_seconds = 60
timeout_seconds = 5
[[probes]]
id = "hub-openobserve-health"
kind = "http"
target = "http://{addr}/healthz"
host_id = "node-hub"
interval_seconds = 30
timeout_seconds = 5
"#
    ))
    .expect("parse freshness config");

    let inv = oxi_prism_core::inventory::InventoryDocument::parse_json(
        r#"{"schema":1,"hosts":[{"id":"node-hub","role":"hub"}]}"#,
    )
    .expect("parse inventory");

    let opts = oxi_prism_core::report::ReportOptions {
        reference_time_unix_secs: Some(1_797_490_760),
        ..oxi_prism_core::report::ReportOptions::default()
    };
    let report = runtime::try_block_on(generate_report_with_env_async(
        &cfg,
        Some(&inv),
        &[],
        &opts,
        |name| (name == "PRISM_FRESH2_OO_AUTH").then(|| "reader:synth-token".to_string()),
    ))
    .expect("runtime")
    .expect("generate freshness report");

    assert_eq!(report.status, oxi_prism_core::report::ReportStatus::Ok);
    assert_eq!(report.probe_freshness.total_planned, 2);
    assert_eq!(report.probe_freshness.fresh, 2);
    assert_eq!(report.probe_freshness.stale, 0);
    assert_eq!(report.probe_freshness.missing, 0);
    assert_eq!(report.openobserve.prom_metric_series_count, 2);
    assert!(report.openobserve.errors.is_empty());

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server.join();
}

#[test]
fn openobserve_private_ca_https_report_write_sink_and_strict_ca_rejection() {
    use support::{SyntheticHttpServer, SyntheticHttpsServer, TempFileGuard as SupportTempFile};

    let healthz = load_fixture("fixtures/openobserve/healthz.json");
    let streams = load_fixture("fixtures/openobserve/streams.json");
    let alerts = load_fixture("fixtures/openobserve/alerts.json");
    let dashboards = load_fixture("fixtures/openobserve/dashboards.json");
    let search_logs = load_fixture("fixtures/openobserve/search-logs.json");
    let prom_query = load_fixture("fixtures/openobserve/prom-query.json");

    let oo_https = SyntheticHttpsServer::start(Arc::new(move |req, _| {
        let (status, reason, body): (u16, &'static str, Vec<u8>) =
            match (req.method.as_str(), req.target.as_str()) {
                ("GET", "/healthz") => (200, "OK", healthz.as_bytes().to_vec()),
                ("GET", "/api/default/streams") => (200, "OK", streams.as_bytes().to_vec()),
                ("GET", "/api/v2/default/alerts") => (200, "OK", alerts.as_bytes().to_vec()),
                ("GET", "/api/default/dashboards") => (200, "OK", dashboards.as_bytes().to_vec()),
                ("POST", "/api/default/_search?type=logs") => {
                    (200, "OK", search_logs.as_bytes().to_vec())
                }
                ("GET", p) if p.starts_with("/api/default/prometheus/api/v1/query?") => {
                    (200, "OK", prom_query.as_bytes().to_vec())
                }
                ("POST", "/api/default/alerts_stream/_json") => {
                    (200, "OK", br#"{"code":200}"#.to_vec())
                }
                _ => (404, "Not Found", br#"{"error":"not_found"}"#.to_vec()),
            };
        (
            status,
            reason,
            vec![("Content-Type".to_string(), "application/json".to_string())],
            body,
        )
    }));

    // Second independent ephemeral CA server to verify strict CustomCaOnly rejection.
    let wrong_ca_server = SyntheticHttpsServer::start(Arc::new(|_, _| {
        (200, "OK", vec![], br#"{"status":"ok"}"#.to_vec())
    }));

    // Loopback plaintext HTTP server to keep default compatibility exercised alongside HTTPS.
    let plain_http = SyntheticHttpServer::start(Arc::new(|_, _| {
        (200, "OK", vec![], br#"{"status":"ok"}"#.to_vec())
    }));
    assert!(plain_http.base_url().starts_with("http://127.0.0.1:"));

    let auth_file = SupportTempFile::new_secret("oo-private-ca-auth.txt", "reader:synth-pass\n");
    let write_auth_file =
        SupportTempFile::new_secret("oo-private-ca-write-auth.txt", "writer:synth-pass\n");
    let cfg_toml = format!(
        r#"
schema = 1
[project]
id = "oo-private-ca-demo"
environment = "staging"
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_OO_HTTPS_AUTH_FILE"
ca_cert_file_env = "PRISM_OO_HTTPS_CA_FILE"
[modules.openobserve.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
host_name = "node-hub"
[modules.alert_bridge.sources]
openobserve_health = true
[modules.alert_bridge.sinks.openobserve]
enabled = true
stream = "alerts_stream"
auth_file_env = "PRISM_OO_HTTPS_WRITE_AUTH_FILE"
"#,
        oo_https.base_url()
    );
    let cfg = PrismConfig::parse_toml(&cfg_toml).expect("parse private-CA OpenObserve config");
    let opts = oxi_prism_core::report::ReportOptions {
        reference_time_unix_secs: Some(1_797_490_760),
        ..oxi_prism_core::report::ReportOptions::default()
    };

    let auth_path = auth_file.path.to_string_lossy().into_owned();
    let write_auth_path = write_auth_file.path.to_string_lossy().into_owned();
    let good_ca_path = oo_https.ca_cert_path().to_string_lossy().into_owned();
    let wrong_ca_path = wrong_ca_server
        .ca_cert_path()
        .to_string_lossy()
        .into_owned();

    // 1. Matching private CA + Basic auth_file_env succeeds end-to-end.
    let report = runtime::try_block_on(generate_report_with_env_async(
        &cfg,
        None,
        &[],
        &opts,
        |name| match name {
            "PRISM_OO_HTTPS_AUTH_FILE" => Some(auth_path.clone()),
            "PRISM_OO_HTTPS_CA_FILE" => Some(good_ca_path.clone()),
            _ => None,
        },
    ))
    .expect("runtime")
    .expect("private-CA OpenObserve report");
    assert_eq!(
        report.openobserve.health,
        oxi_prism_core::report::OpenObserveHealthState::Healthy
    );
    assert!(
        report.openobserve.errors.is_empty(),
        "errors={:?}",
        report.openobserve.errors
    );
    let recorded = oo_https.recorded();
    assert!(!recorded.is_empty());
    assert!(
        recorded.iter().all(|r| r
            .headers
            .get("authorization")
            .is_some_and(|v| v.starts_with("Basic "))),
        "all OpenObserve requests must carry Basic auth"
    );
    assert!(
        recorded
            .iter()
            .any(|r| r.method == "POST" && !r.body.is_empty()),
        "log search POST body must arrive over private-CA HTTPS"
    );

    // 2. Write sink constructor also honors modules.openobserve.ca_cert_file_env.
    let write_client =
        AsyncOpenObserveClient::from_write_sink_config(&cfg, Duration::from_secs(3), |name| {
            match name {
                "PRISM_OO_HTTPS_WRITE_AUTH_FILE" => Some(write_auth_path.clone()),
                "PRISM_OO_HTTPS_CA_FILE" => Some(good_ca_path.clone()),
                _ => None,
            }
        })
        .expect("build private-CA write sink client");
    let health = runtime::try_block_on(write_client.healthz())
        .expect("runtime")
        .expect("write sink healthz over private CA");
    assert!(health.healthy);
    let ingest_resp = runtime::try_block_on(write_client.ingest_json_array(
        "alerts_stream",
        &[serde_json::json!({"event": "synthetic_write_sink_check"})],
    ))
    .expect("runtime")
    .expect("write sink ingest over private CA");
    assert!(String::from_utf8_lossy(&ingest_resp).contains("200"));

    // 2b. Disabled OpenObserve module returns ModuleDisabled before reading ca_cert_file_env.
    let disabled_cfg = PrismConfig::parse_toml(
        r#"
schema = 1
[project]
id = "oo-disabled-ca-check"
environment = "staging"
[modules.openobserve]
enabled = false
ca_cert_file_env = "PRISM_DISABLED_UNSET_CA_FILE"
"#,
    )
    .expect("parse disabled OpenObserve config with ca_cert_file_env");
    assert!(matches!(
        AsyncOpenObserveClient::from_prism_config(&disabled_cfg),
        Err(OpenObserveError::ModuleDisabled)
    ));

    // 3. Wrong CA fails closed under strict CustomCaOnly.
    let wrong_ca_report = runtime::try_block_on(generate_report_with_env_async(
        &cfg,
        None,
        &[],
        &opts,
        |name| match name {
            "PRISM_OO_HTTPS_AUTH_FILE" => Some(auth_path.clone()),
            "PRISM_OO_HTTPS_CA_FILE" => Some(wrong_ca_path.clone()),
            _ => None,
        },
    ))
    .expect("runtime")
    .expect("wrong-CA report returns degraded errors");
    assert_ne!(
        wrong_ca_report.openobserve.health,
        oxi_prism_core::report::OpenObserveHealthState::Healthy
    );
    assert!(!wrong_ca_report.openobserve.errors.is_empty());

    // 4. Omitting ca_cert_file_env fails closed against private-CA HTTPS (WebPkiDefault preserved).
    let no_ca_cfg = PrismConfig::parse_toml(
        &cfg_toml.replace("ca_cert_file_env = \"PRISM_OO_HTTPS_CA_FILE\"\n", ""),
    )
    .expect("parse no-CA config");
    let no_ca_report = runtime::try_block_on(generate_report_with_env_async(
        &no_ca_cfg,
        None,
        &[],
        &opts,
        |name| (name == "PRISM_OO_HTTPS_AUTH_FILE").then(|| auth_path.clone()),
    ))
    .expect("runtime")
    .expect("no-CA report returns degraded errors");
    assert_ne!(
        no_ca_report.openobserve.health,
        oxi_prism_core::report::OpenObserveHealthState::Healthy
    );
    assert!(!no_ca_report.openobserve.errors.is_empty());

    // 5. Missing CA env var fails closed at client construction time.
    let missing_ca = AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
        &cfg,
        Duration::from_secs(2),
        Duration::from_secs(3),
        |name| (name == "PRISM_OO_HTTPS_AUTH_FILE").then(|| auth_path.clone()),
    );
    assert!(
        matches!(missing_ca, Err(OpenObserveError::ClientBuild { .. })),
        "missing CA env must fail closed"
    );

    // 6. Real CLI `oxi-prism report --json` over private-CA HTTPS + non-UTF-8 fail-closed check.
    let cfg_file = SupportTempFile::new("oo-private-ca-cli.toml", &cfg_toml);
    let cli_ok = Command::new(support::bin_path())
        .args([
            "report",
            "--config",
            cfg_file.path.to_str().expect("cfg path utf8"),
            "--now-unix-secs",
            "1797490760",
            "--json",
        ])
        .env("PRISM_OO_HTTPS_AUTH_FILE", &auth_path)
        .env("PRISM_OO_HTTPS_CA_FILE", &good_ca_path)
        .output()
        .expect("run oxi-prism report cli");
    assert!(
        cli_ok.status.success(),
        "cli report stderr={}",
        String::from_utf8_lossy(&cli_ok.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_ok.stdout).expect("parse report json");
    assert_eq!(cli_json["openobserve"]["health"], "healthy");

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let bad_utf8 = OsStr::from_bytes(b"/tmp/\xff/ca.pem");
        let cli_bad_utf8 = Command::new(support::bin_path())
            .args([
                "report",
                "--config",
                cfg_file.path.to_str().expect("cfg path utf8"),
                "--now-unix-secs",
                "1797490760",
                "--json",
            ])
            .env("PRISM_OO_HTTPS_AUTH_FILE", &auth_path)
            .env("PRISM_OO_HTTPS_CA_FILE", bad_utf8)
            .output()
            .expect("run oxi-prism report with non-UTF-8 CA env");
        assert!(
            !cli_bad_utf8.status.success(),
            "non-UTF-8 CA env must fail closed in CLI report"
        );
        let bad_utf8_stderr = String::from_utf8_lossy(&cli_bad_utf8.stderr);
        assert!(
            bad_utf8_stderr.contains("CA certificate")
                || bad_utf8_stderr.contains("PRISM_OO_HTTPS_CA_FILE"),
            "unexpected report stderr: {bad_utf8_stderr}"
        );
    }

    assert!(plain_http.recorded().is_empty());
    assert!(support::repo_root().join("Cargo.toml").is_file());
    let _scratch = support::unique_temp_path("unused-marker");
}

#[test]
fn probes_private_ca_https_http_external_http_and_tls_cert_strict_trust() {
    use oxi_prism_adapters::probes::execute_planned_probe_with_env;
    use oxi_prism_core::probe::generate_probe_plan;
    use support::SyntheticHttpsServer;

    let srv = SyntheticHttpsServer::start(Arc::new(|req, _| {
        if req.target == "/health" {
            (200, "OK", vec![], b"probe-ready-ok".to_vec())
        } else {
            (404, "Not Found", vec![], b"missing".to_vec())
        }
    }));
    let wrong_srv =
        SyntheticHttpsServer::start(Arc::new(|_, _| (200, "OK", vec![], b"wrong-ca".to_vec())));

    let host_port = srv
        .base_url()
        .strip_prefix("https://")
        .expect("https prefix")
        .to_string();
    let cfg = PrismConfig::parse_toml(&format!(
        r#"
schema = 1
[project]
id = "probes-private-ca"
environment = "staging"
[modules.host_probes]
enabled = true
[[probes]]
id = "builtin-https"
kind = "http"
target = "{}/health"
ca_cert_file_env = "PRISM_PROBE_CA"
[[probes]]
id = "ext-https"
kind = "external_http"
target = "{}/health"
expected_status = 200
expected_body_contains = "probe-ready-ok"
ca_cert_file_env = "PRISM_PROBE_CA"
[[probes]]
id = "tls-check"
kind = "tls_cert"
target = "{host_port}"
min_cert_expiry_days = 0
ca_cert_file_env = "PRISM_PROBE_CA"
"#,
        srv.base_url(),
        srv.base_url()
    ))
    .expect("parse private-CA probe config");

    let plan = generate_probe_plan(&cfg, None, &[]).expect("generate probe plan");
    assert_eq!(plan.probes.len(), 3);
    let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
    let good_ca = srv.ca_cert_path().to_string_lossy().into_owned();
    let wrong_ca = wrong_srv.ca_cert_path().to_string_lossy().into_owned();

    // 1. All 3 probe kinds succeed with matching private CA.
    for probe in &plan.probes {
        let res = runtime::try_block_on(execute_planned_probe_with_env(probe, &scrubber, |k| {
            (k == "PRISM_PROBE_CA").then(|| good_ca.clone())
        }))
        .expect("runtime");
        assert!(
            res.ok && res.executed,
            "probe {} ({:?}) should pass with matching private CA, got detail={}",
            probe.probe_id,
            probe.kind,
            res.detail
        );
    }

    // 2. All 3 probe kinds fail closed with wrong CA under strict CustomCaOnly.
    for probe in &plan.probes {
        let res = runtime::try_block_on(execute_planned_probe_with_env(probe, &scrubber, |k| {
            (k == "PRISM_PROBE_CA").then(|| wrong_ca.clone())
        }))
        .expect("runtime");
        assert!(
            !res.ok && res.executed,
            "probe {} ({:?}) must reject wrong CA, got detail={}",
            probe.probe_id,
            probe.kind,
            res.detail
        );
    }

    // 3. Missing CA env fails closed across all 3 probe kinds.
    for probe in &plan.probes {
        let res = runtime::try_block_on(execute_planned_probe_with_env(probe, &scrubber, |_| None))
            .expect("runtime");
        assert!(
            !res.ok && res.executed,
            "probe {} ({:?}) must fail closed on missing CA env, got detail={}",
            probe.probe_id,
            probe.kind,
            res.detail
        );
        assert!(res.detail.contains("missing CA certificate"));
    }

    // 4. Omitting ca_cert_file_env rejects private-CA HTTPS across all 3 probe kinds (WebPkiDefault).
    let no_ca_probes: Vec<_> = plan
        .probes
        .iter()
        .cloned()
        .map(|mut p| {
            p.ca_cert_file_env = None;
            p
        })
        .collect();
    for probe in &no_ca_probes {
        let res = runtime::try_block_on(execute_planned_probe_with_env(probe, &scrubber, |_| None))
            .expect("runtime");
        assert!(
            !res.ok && res.executed,
            "probe {} ({:?}) without ca_cert_file_env must reject private CA, got detail={}",
            probe.probe_id,
            probe.kind,
            res.detail
        );
    }

    // 5. CLI `serve --once --json` exercises `execute_planned_probe` -> `std::env::var_os`
    // non-UTF-8 fail-closed path directly on Unix.
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use support::TempFileGuard as SupportTempFile;

        let serve_cfg_file = SupportTempFile::new(
            "probes-private-ca-serve.toml",
            &format!(
                r#"
schema = 1
[project]
id = "probes-private-ca-serve"
environment = "staging"
[modules.host_probes]
enabled = true
[[probes]]
id = "builtin-https"
kind = "http"
target = "{}/health"
ca_cert_file_env = "PRISM_SERVE_PROBE_CA"
"#,
                srv.base_url()
            ),
        );
        let bad_utf8 = OsStr::from_bytes(b"/tmp/\xff/ca.pem");
        let serve_out = Command::new(support::bin_path())
            .args([
                "serve",
                "--config",
                serve_cfg_file.path.to_str().expect("cfg path utf8"),
                "--once",
                "--json",
            ])
            .env("PRISM_SERVE_PROBE_CA", bad_utf8)
            .output()
            .expect("run serve --once with non-UTF-8 probe CA env");
        let stdout_text = String::from_utf8_lossy(&serve_out.stdout);
        assert!(
            stdout_text.contains("non-UTF-8 CA certificate file path"),
            "serve --once must report non-UTF-8 fail-closed detail, stdout={stdout_text} stderr={}",
            String::from_utf8_lossy(&serve_out.stderr)
        );
    }
}
