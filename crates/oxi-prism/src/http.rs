use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use oxi_prism_adapters::alert_bridge::AsyncAlertBridge;
use oxi_prism_adapters::clock::SystemClock;
use oxi_prism_adapters::deploy_watch::run_deploy_watch_v2_with_env;
use oxi_prism_adapters::secrets::load_secret_with_env;
use oxi_prism_core::alert_bridge::{
    AlertBridgeError, parse_openobserve_alert_webhook_payload_with_rules,
};
use oxi_prism_core::config::{
    DEFAULT_ALERT_RECEIVER_MAX_BODY_BYTES, MAX_ALERT_RECEIVER_BODY_BYTES, PrismConfig,
    validate_http_bind,
};
use oxi_prism_core::deploy_watch::{
    DeployWatchOptions, DeployWatchRequestV2, DeployWatchVerdict, validate_request_v2,
};
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::secrets::SecretSource;
use oxi_prism_core::strict_json::parse_strict_json;
use serde_json::json;

use crate::runtime;

const MAX_REQUEST_LINE_BYTES: usize = 2048;
const MAX_HEADER_BYTES: usize = 8192;
pub const MAX_ALERT_BODY_BYTES: usize = DEFAULT_ALERT_RECEIVER_MAX_BODY_BYTES;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const ACCEPT_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(25);
const ACCEPT_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(500);
const MAX_CONCURRENT_HANDLERS: usize = 4;
const MAX_ERROR_DETAIL_CHARS: usize = 256;

pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type SharedAlertBridge = Arc<tokio::sync::Mutex<AsyncAlertBridge>>;
pub type SharedRuntimeHealth = Arc<Mutex<RuntimeHealthState>>;

/// Per-probe live health record updated by `oxi-prism serve` on every execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeHealthRecord {
    pub host_id: String,
    pub probe_id: String,
    pub ok: bool,
    pub consecutive_failures: u64,
    pub last_detail: String,
    pub last_updated_unix_secs: u64,
}

/// Live runtime health shared between the probe runner, alert-bridge loop, and `GET /healthz`.
#[derive(Debug, Clone, Default)]
pub struct RuntimeHealthState {
    pub probes: BTreeMap<(String, String), ProbeHealthRecord>,
    pub alert_bridge_last_ok: Option<bool>,
    pub alert_bridge_last_errors: Vec<String>,
}

impl RuntimeHealthState {
    /// Record one probe outcome and return the updated consecutive-failure count (`0` when healthy).
    pub fn record_probe_result(
        &mut self,
        host_id: &str,
        probe_id: &str,
        ok: bool,
        detail: &str,
        now_unix_secs: u64,
    ) -> u64 {
        let key = (host_id.to_string(), probe_id.to_string());
        let next_failures = if ok {
            0
        } else {
            self.probes
                .get(&key)
                .map_or(1, |prev| prev.consecutive_failures.saturating_add(1))
        };
        self.probes.insert(
            key,
            ProbeHealthRecord {
                host_id: host_id.to_string(),
                probe_id: probe_id.to_string(),
                ok,
                consecutive_failures: next_failures,
                last_detail: detail.to_string(),
                last_updated_unix_secs: now_unix_secs,
            },
        );
        next_failures
    }

    pub fn record_alert_bridge_cycle(&mut self, ok: bool, errors: Vec<String>) {
        self.alert_bridge_last_ok = Some(ok);
        self.alert_bridge_last_errors = errors;
    }

    pub fn failing_probes(&self) -> Vec<&ProbeHealthRecord> {
        self.probes.values().filter(|p| !p.ok).collect()
    }

    pub fn is_degraded(&self) -> bool {
        self.probes.values().any(|p| !p.ok) || self.alert_bridge_last_ok == Some(false)
    }
}

pub struct LoopbackHttpServer {
    addr: SocketAddr,
    handle: Option<JoinHandle<()>>,
}

impl LoopbackHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn join(mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Bind and start the strictly loopback-only HTTP server.
/// Rejects any non-loopback bind address before opening a socket.
pub fn start_loopback_http(
    bind: &str,
    config: Arc<PrismConfig>,
    stop: Arc<AtomicBool>,
) -> Result<LoopbackHttpServer> {
    start_loopback_http_with_bridge(bind, config, stop, None)
}

/// Bind and start the loopback-only HTTP server with an optional shared `AlertBridge`
/// backing the `POST /v1/alerts/openobserve` webhook receiver when enabled.
pub fn start_loopback_http_with_bridge(
    bind: &str,
    config: Arc<PrismConfig>,
    stop: Arc<AtomicBool>,
    alert_bridge: Option<SharedAlertBridge>,
) -> Result<LoopbackHttpServer> {
    start_loopback_http_with_state(bind, config, None, stop, alert_bridge)
}

/// Bind and start the loopback-only HTTP server with optional inventory and shared alert bridge.
pub fn start_loopback_http_with_state(
    bind: &str,
    config: Arc<PrismConfig>,
    inventory: Option<Arc<InventoryDocument>>,
    stop: Arc<AtomicBool>,
    alert_bridge: Option<SharedAlertBridge>,
) -> Result<LoopbackHttpServer> {
    start_loopback_http_with_health(bind, config, inventory, stop, alert_bridge, None)
}

/// Bind and start the loopback-only HTTP server with optional inventory, shared alert bridge,
/// and live runtime health state reflected by `GET /healthz`.
pub fn start_loopback_http_with_health(
    bind: &str,
    config: Arc<PrismConfig>,
    inventory: Option<Arc<InventoryDocument>>,
    stop: Arc<AtomicBool>,
    alert_bridge: Option<SharedAlertBridge>,
    runtime_health: Option<SharedRuntimeHealth>,
) -> Result<LoopbackHttpServer> {
    let addr = validate_http_bind("runtime.http_bind", bind)?;
    let listener = TcpListener::bind(addr)
        .with_context(|| format!("bind loopback HTTP listener on '{addr}'"))?;
    let local_addr = listener.local_addr().context("resolve local HTTP addr")?;
    let env_lookup: EnvLookup = Arc::new(|name| std::env::var(name).ok());
    let handle = spawn_accept_loop(
        listener,
        config,
        inventory,
        stop,
        env_lookup,
        alert_bridge,
        runtime_health,
    )?;
    Ok(LoopbackHttpServer {
        addr: local_addr,
        handle: Some(handle),
    })
}

/// Start the loopback HTTP server on an already-bound loopback listener
/// with an injectable environment lookup (for deterministic offline tests).
pub fn serve_with_stop_and_env_for_test(
    listener: TcpListener,
    config: Arc<PrismConfig>,
    stop: Arc<AtomicBool>,
    env_lookup: EnvLookup,
) -> Result<JoinHandle<()>> {
    serve_with_stop_env_and_bridge_for_test(listener, config, stop, env_lookup, None)
}

/// Start the loopback HTTP server on an already-bound loopback listener with injectable
/// environment lookup and an optional shared `AsyncAlertBridge` (for deterministic offline tests).
pub fn serve_with_stop_env_and_bridge_for_test(
    listener: TcpListener,
    config: Arc<PrismConfig>,
    stop: Arc<AtomicBool>,
    env_lookup: EnvLookup,
    alert_bridge: Option<SharedAlertBridge>,
) -> Result<JoinHandle<()>> {
    serve_with_stop_env_bridge_and_health_for_test(
        listener,
        config,
        stop,
        env_lookup,
        alert_bridge,
        None,
    )
}

/// Start the loopback HTTP server on an already-bound loopback listener with injectable
/// environment lookup, optional shared `AsyncAlertBridge`, and optional `SharedRuntimeHealth`.
pub fn serve_with_stop_env_bridge_and_health_for_test(
    listener: TcpListener,
    config: Arc<PrismConfig>,
    stop: Arc<AtomicBool>,
    env_lookup: EnvLookup,
    alert_bridge: Option<SharedAlertBridge>,
    runtime_health: Option<SharedRuntimeHealth>,
) -> Result<JoinHandle<()>> {
    let addr = listener
        .local_addr()
        .context("resolve test listener addr")?;
    if !addr.ip().is_loopback() {
        anyhow::bail!("refusing to serve HTTP on non-loopback address {addr}");
    }
    spawn_accept_loop(
        listener,
        config,
        None,
        stop,
        env_lookup,
        alert_bridge,
        runtime_health,
    )
}

struct HttpRuntimeCtx {
    config: Arc<PrismConfig>,
    inventory: Option<Arc<InventoryDocument>>,
    env_lookup: EnvLookup,
    alert_bridge: Option<SharedAlertBridge>,
    runtime_health: Option<SharedRuntimeHealth>,
    active_handlers: Arc<AtomicUsize>,
}

fn spawn_accept_loop(
    listener: TcpListener,
    config: Arc<PrismConfig>,
    inventory: Option<Arc<InventoryDocument>>,
    stop: Arc<AtomicBool>,
    env_lookup: EnvLookup,
    alert_bridge: Option<SharedAlertBridge>,
    runtime_health: Option<SharedRuntimeHealth>,
) -> Result<JoinHandle<()>> {
    listener
        .set_nonblocking(true)
        .context("configure nonblocking loopback HTTP listener")?;
    let ctx = HttpRuntimeCtx {
        config,
        inventory,
        env_lookup,
        alert_bridge,
        runtime_health,
        active_handlers: Arc::new(AtomicUsize::new(0)),
    };

    let handle = thread::Builder::new()
        .name("oxi-prism-http-accept".to_string())
        .spawn(move || {
            run_accept_loop_with(
                || listener.accept().map(|(stream, _peer)| stream),
                &ctx,
                &stop,
                |job| {
                    thread::Builder::new()
                        .name("oxi-prism-http-worker".to_string())
                        .spawn(job)
                },
            );
        })
        .context("spawn loopback HTTP accept thread")?;

    Ok(handle)
}

fn run_accept_loop_with<A, S>(
    mut accept_fn: A,
    ctx: &HttpRuntimeCtx,
    stop: &Arc<AtomicBool>,
    mut spawner: S,
) where
    A: FnMut() -> std::io::Result<TcpStream>,
    S: FnMut(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<JoinHandle<()>>,
{
    let mut error_backoff = ACCEPT_ERROR_BACKOFF_MIN;
    while !stop.load(Ordering::Acquire) {
        match accept_fn() {
            Ok(stream) => {
                error_backoff = ACCEPT_ERROR_BACKOFF_MIN;
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                dispatch_connection_with_spawner(stream, ctx, &mut spawner);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                error_backoff = ACCEPT_ERROR_BACKOFF_MIN;
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                sleep_with_stop(error_backoff, stop);
                error_backoff = error_backoff
                    .saturating_mul(2)
                    .min(ACCEPT_ERROR_BACKOFF_MAX);
            }
        }
    }
}

fn sleep_with_stop(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        thread::sleep(remaining.min(ACCEPT_POLL_INTERVAL));
    }
}

fn dispatch_connection_with_spawner<S>(mut stream: TcpStream, ctx: &HttpRuntimeCtx, spawner: &mut S)
where
    S: FnMut(Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<JoinHandle<()>>,
{
    let Some(guard) = try_acquire_slot(&ctx.active_handlers) else {
        write_busy_503(&mut stream);
        return;
    };

    let cfg_clone = Arc::clone(&ctx.config);
    let inv_clone = ctx.inventory.as_ref().map(Arc::clone);
    let env_clone = Arc::clone(&ctx.env_lookup);
    let bridge_clone = ctx.alert_bridge.as_ref().map(Arc::clone);
    let health_clone = ctx.runtime_health.as_ref().map(Arc::clone);
    let shared_stream = Arc::new(Mutex::new(Some(stream)));
    let worker_stream = Arc::clone(&shared_stream);
    let job: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        let _guard = guard;
        let maybe_stream = worker_stream.lock().ok().and_then(|mut s| s.take());
        if let Some(mut s) = maybe_stream {
            handle_connection(
                &mut s,
                &cfg_clone,
                inv_clone.as_deref(),
                &env_clone,
                bridge_clone.as_ref(),
                health_clone.as_ref(),
            );
        }
    });

    if spawner(job).is_err() {
        // `job` was dropped on spawn error, so `SlotGuard` already released the slot via RAII.
        if let Some(mut s) = shared_stream.lock().ok().and_then(|mut s| s.take()) {
            write_busy_503(&mut s);
        }
    }
}

fn write_busy_503(stream: &mut TcpStream) {
    let body = json!({"schema": 1, "error": "server_busy"}).to_string();
    write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
}

fn try_acquire_slot(counter: &Arc<AtomicUsize>) -> Option<SlotGuard> {
    let mut current = counter.load(Ordering::Acquire);
    while current < MAX_CONCURRENT_HANDLERS {
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(SlotGuard(Arc::clone(counter))),
            Err(observed) => current = observed,
        }
    }
    None
}

struct SlotGuard(Arc<AtomicUsize>);

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedRequestError {
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
    RequestTimeout,
}

#[derive(Debug)]
struct ParsedHttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn handle_connection(
    stream: &mut TcpStream,
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    env_lookup: &EnvLookup,
    alert_bridge: Option<&SharedAlertBridge>,
    runtime_health: Option<&SharedRuntimeHealth>,
) {
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));
    let max_body_bytes = config
        .modules
        .alert_bridge
        .receiver
        .max_body_bytes
        .clamp(1, MAX_ALERT_RECEIVER_BODY_BYTES);

    let req =
        match read_and_parse_request_with_timeout_and_limit(stream, IO_TIMEOUT, max_body_bytes) {
            Ok(Some(req)) => req,
            Ok(None) => return,
            Err(ParsedRequestError::HeadersTooLarge) => {
                let body = json!({
                    "schema": 1,
                    "error": "invalid_request",
                    "detail": "request headers exceed maximum 8192 byte cap"
                })
                .to_string();
                write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
                return;
            }
            Err(ParsedRequestError::PayloadTooLarge) => {
                let body = json!({
                    "schema": 1,
                    "error": "payload_too_large",
                    "detail": format!("request body exceeds maximum {max_body_bytes} byte cap")
                })
                .to_string();
                write_json_response(stream, 413, "Payload Too Large", &[], body.as_bytes());
                return;
            }
            Err(ParsedRequestError::RequestTimeout) => {
                let body = json!({
                    "schema": 1,
                    "error": "request_timeout",
                    "detail": "request exceeded cumulative read deadline"
                })
                .to_string();
                write_json_response(stream, 408, "Request Timeout", &[], body.as_bytes());
                return;
            }
            Err(ParsedRequestError::BadRequest(detail)) => {
                let body = json!({
                    "schema": 1,
                    "error": "invalid_request",
                    "detail": detail
                })
                .to_string();
                write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
                return;
            }
        };

    match req.path.as_str() {
        "/healthz" => {
            if req.method != "GET" {
                write_method_not_allowed(stream, "GET");
                return;
            }
            if req.query.as_deref().is_some_and(|q| !q.is_empty()) {
                let body = json!({
                    "schema": 1,
                    "error": "invalid_query",
                    "detail": "/healthz does not accept query parameters"
                })
                .to_string();
                write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
                return;
            }
            let degraded_payload = runtime_health.and_then(|shared| {
                let guard = shared.lock().ok()?;
                if !guard.is_degraded() {
                    return None;
                }
                let failing_probes: Vec<_> = guard
                    .failing_probes()
                    .into_iter()
                    .map(|p| {
                        json!({
                            "host_id": scrubber.scrub_text(&p.host_id),
                            "probe_id": scrubber.scrub_text(&p.probe_id),
                            "consecutive_failures": p.consecutive_failures,
                            "detail": truncate_chars(&scrubber.scrub_text(&p.last_detail), MAX_ERROR_DETAIL_CHARS),
                        })
                    })
                    .collect();
                let alert_bridge_errors: Vec<String> = guard
                    .alert_bridge_last_errors
                    .iter()
                    .take(5)
                    .map(|e| truncate_chars(&scrubber.scrub_text(e), MAX_ERROR_DETAIL_CHARS))
                    .collect();
                Some(
                    json!({
                        "schema": 1,
                        "status": "degraded",
                        "service": "oxi-prism",
                        "failing_probes": failing_probes,
                        "alert_bridge_errors": alert_bridge_errors,
                    })
                    .to_string(),
                )
            });

            if let Some(body) = degraded_payload {
                write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
            } else {
                let body = json!({
                    "schema": 1,
                    "status": "ok",
                    "service": "oxi-prism"
                })
                .to_string();
                write_json_response(stream, 200, "OK", &[], body.as_bytes());
            }
        }
        "/v1/deploy-watch" => {
            if req.method != "GET" {
                write_method_not_allowed(stream, "GET");
                return;
            }
            handle_deploy_watch_v1_route(
                stream,
                config,
                inventory,
                &scrubber,
                env_lookup,
                req.query.as_deref(),
            );
        }
        "/v2/deploy-watch" => {
            if req.method != "POST" {
                write_method_not_allowed(stream, "POST");
                return;
            }
            handle_deploy_watch_v2_route(
                stream,
                config,
                inventory,
                &scrubber,
                env_lookup,
                &req,
                max_body_bytes,
            );
        }
        "/v1/alerts/openobserve" => {
            if !config.modules.alert_bridge.enabled || !config.modules.alert_bridge.receiver.enabled
            {
                let body = json!({
                    "schema": 1,
                    "error": "module_disabled"
                })
                .to_string();
                write_json_response(stream, 404, "Not Found", &[], body.as_bytes());
                return;
            }
            if req.method != "POST" {
                write_method_not_allowed(stream, "POST");
                return;
            }
            handle_openobserve_alert_route(
                stream,
                config,
                &scrubber,
                env_lookup,
                alert_bridge,
                &req,
                max_body_bytes,
            );
        }
        _ => {
            if req.method != "GET" && req.method != "POST" {
                write_method_not_allowed(stream, "GET, POST");
                return;
            }
            let body = json!({
                "schema": 1,
                "error": "not_found"
            })
            .to_string();
            write_json_response(stream, 404, "Not Found", &[], body.as_bytes());
        }
    }
}

fn write_method_not_allowed(stream: &mut TcpStream, allow: &str) {
    let body = json!({
        "schema": 1,
        "error": "method_not_allowed",
        "detail": format!("only {allow} is permitted on this endpoint")
    })
    .to_string();
    write_json_response(
        stream,
        405,
        "Method Not Allowed",
        &[("Allow", allow)],
        body.as_bytes(),
    );
}

fn handle_openobserve_alert_route(
    stream: &mut TcpStream,
    config: &PrismConfig,
    scrubber: &Scrubber,
    env_lookup: &EnvLookup,
    alert_bridge: Option<&SharedAlertBridge>,
    req: &ParsedHttpRequest,
    max_body_bytes: usize,
) {
    let Some(auth_env_var) = config
        .modules
        .alert_bridge
        .receiver
        .auth_file_env
        .as_deref()
    else {
        let body = json!({
            "schema": 1,
            "error": "receiver_misconfigured",
            "detail": "receiver.auth_file_env is required"
        })
        .to_string();
        write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
        return;
    };

    let expected_token = match load_secret_with_env(
        &SecretSource::FilePathEnvVar(auth_env_var.to_string()),
        |name| env_lookup(name),
    ) {
        Ok(secret) => secret,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 1,
                "error": "auth_unavailable",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
            return;
        }
    };

    let provided_token = req
        .headers
        .get("authorization")
        .and_then(|val| extract_bearer_token(val));
    let Some(token) = provided_token else {
        write_unauthorized(stream);
        return;
    };
    if !constant_time_eq(token.as_bytes(), expected_token.expose().as_bytes()) {
        write_unauthorized(stream);
        return;
    }

    if let Some(ct) = req.headers.get("content-type") {
        let media_type = ct.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            let body = json!({
                "schema": 1,
                "error": "invalid_content_type",
                "detail": "Content-Type must be application/json"
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    }

    if req.body.len() > max_body_bytes {
        let body = json!({
            "schema": 1,
            "error": "payload_too_large",
            "detail": format!("request body exceeds maximum {max_body_bytes} byte cap")
        })
        .to_string();
        write_json_response(stream, 413, "Payload Too Large", &[], body.as_bytes());
        return;
    }

    let raw_body = match std::str::from_utf8(&req.body) {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            let body = json!({
                "schema": 1,
                "error": "invalid_alert_payload",
                "detail": "request body must be non-empty UTF-8 JSON"
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    let now = SystemClock::current_unix_secs();
    let row = match parse_openobserve_alert_webhook_payload_with_rules(
        raw_body,
        &config.modules.alert_bridge.host_name,
        scrubber,
        now,
        &config.modules.alert_bridge.fingerprint_rules,
    ) {
        Ok(row) => row,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 1,
                "error": "invalid_alert_payload",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    let Some(shared_bridge) = alert_bridge else {
        let body = json!({
            "schema": 1,
            "error": "bridge_unavailable",
            "detail": "alert_bridge runtime is not attached to HTTP listener"
        })
        .to_string();
        write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
        return;
    };

    let outcome = match runtime::try_block_on(async {
        let mut guard = shared_bridge.lock().await;
        guard
            .deliver_received_rows(vec![row], now, |name| env_lookup(name))
            .await
    }) {
        Ok(res) => res,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 1,
                "error": "runtime_unavailable",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
            return;
        }
    };

    match outcome {
        Ok(res) => {
            for line in &res.stdout_events {
                println!("{line}");
            }
            let body = json!({
                "schema": 1,
                "status": "accepted",
                "received": res.received,
                "forwarded": res.forwarded,
                "deduplicated": res.deduplicated,
                "rate_limited": res.rate_limited
            })
            .to_string();
            write_json_response(stream, 202, "Accepted", &[], body.as_bytes());
        }
        Err(AlertBridgeError::LockPoisoned) => {
            let body = json!({
                "schema": 1,
                "error": "bridge_unavailable",
                "detail": "alert_bridge lock poisoned"
            })
            .to_string();
            write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
        }
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 1,
                "error": "sink_delivery_failed",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
        }
    }
}

fn write_unauthorized(stream: &mut TcpStream) {
    let body = json!({
        "schema": 1,
        "error": "unauthorized"
    })
    .to_string();
    write_json_response(
        stream,
        401,
        "Unauthorized",
        &[("WWW-Authenticate", "Bearer")],
        body.as_bytes(),
    );
}

fn extract_bearer_token(header_val: &str) -> Option<&str> {
    let trimmed = header_val.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return None;
    }
    Some(token)
}

fn constant_time_eq(provided: &[u8], expected: &[u8]) -> bool {
    let mut diff = provided.len() ^ expected.len();
    let min_len = provided.len().min(expected.len());
    for i in 0..min_len {
        diff |= usize::from(provided[i] ^ expected[i]);
    }
    let mut dummy = 0u8;
    for &b in &expected[min_len..] {
        dummy ^= b;
    }
    std::hint::black_box(dummy);
    diff == 0
}

fn handle_deploy_watch_v1_route(
    stream: &mut TcpStream,
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    scrubber: &Scrubber,
    env_lookup: &EnvLookup,
    raw_query: Option<&str>,
) {
    if !config.modules.deploy_watch.enabled {
        let body = json!({
            "schema": 1,
            "error": "module_disabled"
        })
        .to_string();
        write_json_response(stream, 404, "Not Found", &[], body.as_bytes());
        return;
    }

    let opts = match parse_deploy_watch_query(raw_query, config) {
        Ok(o) => o,
        Err(detail) => {
            let safe_detail = truncate_chars(&scrubber.scrub_text(&detail), MAX_ERROR_DETAIL_CHARS);
            let body = json!({
                "schema": 1,
                "error": "invalid_query",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    let dw = &config.modules.deploy_watch;
    let req_v2 = match opts.into_v2_request(
        &config.project.environment,
        dw.sentry_policy,
        dw.smoke_policy,
        dw.request_budget_ms,
        dw.smoke_timeout_ms,
    ) {
        Ok(r) => r,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 1,
                "error": "invalid_query",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };
    if let Err(err) = validate_request_v2(&req_v2) {
        let safe_detail = truncate_chars(
            &scrubber.scrub_text(&err.to_string()),
            MAX_ERROR_DETAIL_CHARS,
        );
        let body = json!({
            "schema": 1,
            "error": "invalid_query",
            "detail": safe_detail
        })
        .to_string();
        write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
        return;
    }
    execute_and_write_deploy_watch_v2(stream, config, inventory, scrubber, env_lookup, &req_v2);
}

fn handle_deploy_watch_v2_route(
    stream: &mut TcpStream,
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    scrubber: &Scrubber,
    env_lookup: &EnvLookup,
    req: &ParsedHttpRequest,
    max_body_bytes: usize,
) {
    if !config.modules.deploy_watch.enabled {
        let body = json!({
            "schema": 2,
            "error": "module_disabled"
        })
        .to_string();
        write_json_response(stream, 404, "Not Found", &[], body.as_bytes());
        return;
    }

    if let Some(ct) = req.headers.get("content-type") {
        let media_type = ct.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/json") {
            let body = json!({
                "schema": 2,
                "error": "invalid_content_type",
                "detail": "Content-Type must be application/json"
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    }

    if req.body.len() > max_body_bytes {
        let body = json!({
            "schema": 2,
            "error": "payload_too_large",
            "detail": format!("request body exceeds maximum {max_body_bytes} byte cap")
        })
        .to_string();
        write_json_response(stream, 413, "Payload Too Large", &[], body.as_bytes());
        return;
    }

    let raw_body = match std::str::from_utf8(&req.body) {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            let body = json!({
                "schema": 2,
                "error": "invalid_request",
                "detail": "request body must be non-empty UTF-8 JSON"
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    let parsed_json = match parse_strict_json(raw_body) {
        Ok(val) => val,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 2,
                "error": "invalid_request",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    let dw_req: DeployWatchRequestV2 = match serde_json::from_value(parsed_json) {
        Ok(v) => v,
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 2,
                "error": "invalid_request",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    if let Err(err) = validate_request_v2(&dw_req) {
        let safe_detail = truncate_chars(
            &scrubber.scrub_text(&err.to_string()),
            MAX_ERROR_DETAIL_CHARS,
        );
        let body = json!({
            "schema": 2,
            "error": "invalid_request",
            "detail": safe_detail
        })
        .to_string();
        write_json_response(stream, 400, "Bad Request", &[], body.as_bytes());
        return;
    }

    execute_and_write_deploy_watch_v2(stream, config, inventory, scrubber, env_lookup, &dw_req);
}

fn execute_and_write_deploy_watch_v2(
    stream: &mut TcpStream,
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    scrubber: &Scrubber,
    env_lookup: &EnvLookup,
    req: &DeployWatchRequestV2,
) {
    let env_clone = Arc::clone(env_lookup);
    match runtime::try_block_on(run_deploy_watch_v2_with_env(
        config,
        inventory,
        req,
        move |name| env_clone(name),
        None,
    )) {
        Ok(Ok(report)) => {
            let body = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
            let (status, reason) = match report.verdict {
                DeployWatchVerdict::Healthy
                | DeployWatchVerdict::Degraded
                | DeployWatchVerdict::Inconclusive => (200, "OK"),
                DeployWatchVerdict::Rollback => (503, "Service Unavailable"),
            };
            write_json_response(stream, status, reason, &[], body.as_bytes());
        }
        Ok(Err(err)) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 2,
                "error": "evaluation_error",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 500, "Internal Server Error", &[], body.as_bytes());
        }
        Err(err) => {
            let safe_detail = truncate_chars(
                &scrubber.scrub_text(&err.to_string()),
                MAX_ERROR_DETAIL_CHARS,
            );
            let body = json!({
                "schema": 2,
                "error": "runtime_unavailable",
                "detail": safe_detail
            })
            .to_string();
            write_json_response(stream, 503, "Service Unavailable", &[], body.as_bytes());
        }
    }
}

fn parse_deploy_watch_query(
    raw_query: Option<&str>,
    config: &PrismConfig,
) -> Result<DeployWatchOptions, String> {
    let query = raw_query.unwrap_or("");
    let mut params: BTreeMap<String, String> = BTreeMap::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            return Err("query parameters must be formatted as key=value".to_string());
        };
        let key = percent_decode_strict(raw_k)?;
        let value = percent_decode_strict(raw_v)?;
        if !matches!(
            key.as_str(),
            "service" | "window_seconds" | "max_5xx_rate" | "max_sentry_events"
        ) {
            return Err(format!("unknown query parameter '{key}'"));
        }
        if params.insert(key.clone(), value).is_some() {
            return Err(format!("duplicate query parameter '{key}'"));
        }
    }

    let service = params
        .remove("service")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "required query parameter 'service' is missing".to_string())?;

    let dw = &config.modules.deploy_watch;
    let window_seconds = match params.remove("window_seconds") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| "query parameter 'window_seconds' must be an integer".to_string())?,
        None => dw.default_window_seconds,
    };
    let max_5xx_rate = match params.remove("max_5xx_rate") {
        Some(raw) => raw
            .parse::<f64>()
            .map_err(|_| "query parameter 'max_5xx_rate' must be a number".to_string())?,
        None => dw.default_max_5xx_rate,
    };
    let max_sentry_events = match params.remove("max_sentry_events") {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| "query parameter 'max_sentry_events' must be an integer".to_string())?,
        None => dw.default_max_sentry_events,
    };

    let opts = DeployWatchOptions {
        service,
        window_seconds,
        max_5xx_rate,
        max_sentry_events,
        now_unix_secs: SystemClock::current_unix_secs(),
    };
    Ok(opts)
}

fn percent_decode_strict(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'%' => {
                if idx + 2 >= bytes.len() {
                    return Err("truncated percent-encoding in query string".to_string());
                }
                let hi = hex_nibble(bytes[idx + 1])
                    .ok_or_else(|| "invalid hex digit in query percent-encoding".to_string())?;
                let lo = hex_nibble(bytes[idx + 2])
                    .ok_or_else(|| "invalid hex digit in query percent-encoding".to_string())?;
                out.push((hi << 4) | lo);
                idx += 3;
            }
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b => {
                out.push(b);
                idx += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "query string is not valid UTF-8".to_string())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
fn read_and_parse_request_with_timeout(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> Result<Option<ParsedHttpRequest>, ParsedRequestError> {
    read_and_parse_request_with_timeout_and_limit(stream, total_timeout, MAX_ALERT_BODY_BYTES)
}

fn read_and_parse_request_with_timeout_and_limit(
    stream: &mut TcpStream,
    total_timeout: Duration,
    max_body_bytes: usize,
) -> Result<Option<ParsedHttpRequest>, ParsedRequestError> {
    let deadline = Instant::now() + total_timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let mut header_end = None;

    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(ParsedRequestError::RequestTimeout)
            };
        };
        if remaining.is_zero() {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(ParsedRequestError::RequestTimeout)
            };
        }
        let socket_timeout = remaining.max(Duration::from_millis(1));
        if stream.set_read_timeout(Some(socket_timeout)).is_err() {
            return Ok(None);
        }

        let n = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return if buf.is_empty() {
                    Ok(None)
                } else {
                    Err(ParsedRequestError::RequestTimeout)
                };
            }
            Err(_) => return Ok(None),
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            if end > MAX_HEADER_BYTES {
                return Err(ParsedRequestError::HeadersTooLarge);
            }
            header_end = Some(end);
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ParsedRequestError::HeadersTooLarge);
        }
    }

    if buf.is_empty() {
        return Ok(None);
    }
    let Some(end) = header_end else {
        return Err(ParsedRequestError::BadRequest(
            "incomplete HTTP request headers",
        ));
    };

    let header_text = std::str::from_utf8(&buf[..end])
        .map_err(|_| ParsedRequestError::BadRequest("request headers must be valid UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ParsedRequestError::BadRequest("missing HTTP request line"))?;
    if req_line.len() > MAX_REQUEST_LINE_BYTES {
        return Err(ParsedRequestError::BadRequest(
            "request line exceeds maximum 2048 byte cap",
        ));
    }

    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ParsedRequestError::BadRequest("missing HTTP method"))?
        .to_string();
    let target = parts.next().ok_or(ParsedRequestError::BadRequest(
        "missing HTTP request target",
    ))?;
    let version = parts
        .next()
        .ok_or(ParsedRequestError::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ParsedRequestError::BadRequest(
            "unexpected extra tokens in HTTP request line",
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ParsedRequestError::BadRequest(
            "unsupported HTTP protocol version",
        ));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };

    let mut headers = BTreeMap::new();
    let mut content_length: Option<u64> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(ParsedRequestError::BadRequest("malformed HTTP header"));
        };
        let lower = name.trim().to_ascii_lowercase();
        let trimmed_val = val.trim();
        if lower == "transfer-encoding" {
            return Err(ParsedRequestError::BadRequest(
                "Transfer-Encoding is not permitted",
            ));
        }
        if lower == "content-length" {
            if content_length.is_some() {
                return Err(ParsedRequestError::BadRequest(
                    "duplicate Content-Length header",
                ));
            }
            let len: u64 = trimmed_val
                .parse()
                .map_err(|_| ParsedRequestError::BadRequest("invalid Content-Length header"))?;
            content_length = Some(len);
        }
        if matches!(lower.as_str(), "authorization" | "content-type")
            && headers.contains_key(&lower)
        {
            return Err(ParsedRequestError::BadRequest(
                "duplicate sensitive HTTP header is not permitted",
            ));
        }
        headers.insert(lower, trimmed_val.to_string());
    }

    let expected_body_len = match content_length {
        Some(len) if method == "POST" => {
            if len > max_body_bytes as u64 {
                return Err(ParsedRequestError::PayloadTooLarge);
            }
            len as usize
        }
        Some(len) if len > 0 => {
            return Err(ParsedRequestError::BadRequest(
                "non-zero Content-Length is not permitted",
            ));
        }
        _ => 0usize,
    };

    let target_buf_len = end.saturating_add(expected_body_len);
    while buf.len() < target_buf_len {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(ParsedRequestError::RequestTimeout);
        };
        if remaining.is_zero() {
            return Err(ParsedRequestError::RequestTimeout);
        }
        let socket_timeout = remaining.max(Duration::from_millis(1));
        if stream.set_read_timeout(Some(socket_timeout)).is_err() {
            return Err(ParsedRequestError::BadRequest(
                "failed to configure body read timeout",
            ));
        }
        let needed = (target_buf_len - buf.len()).min(chunk.len());
        let n = match stream.read(&mut chunk[..needed]) {
            Ok(0) => {
                return Err(ParsedRequestError::BadRequest(
                    "incomplete HTTP request body",
                ));
            }
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(ParsedRequestError::RequestTimeout);
            }
            Err(_) => {
                return Err(ParsedRequestError::BadRequest(
                    "failed reading HTTP request body",
                ));
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    }

    let body = if expected_body_len > 0 {
        buf[end..target_buf_len].to_vec()
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n",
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

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_config() -> Arc<PrismConfig> {
        Arc::new(
            PrismConfig::parse_toml(
                r#"
schema = 1
[project]
id = "http-unit"
environment = "test"
"#,
            )
            .expect("parse minimal config"),
        )
    }

    fn connected_loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        (client, server)
    }

    #[test]
    fn spawn_failure_releases_slot_via_raii_guard_and_responds_503() {
        let (mut client, server) = connected_loopback_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client read timeout");
        let cfg = minimal_config();
        let ctx = HttpRuntimeCtx {
            config: cfg,
            inventory: None,
            env_lookup: Arc::new(|_| None),
            alert_bridge: None,
            runtime_health: None,
            active_handlers: Arc::new(AtomicUsize::new(0)),
        };

        let mut failing_spawner = |_job: Box<dyn FnOnce() + Send + 'static>| {
            Err(std::io::Error::other("simulated thread spawn exhaustion"))
        };
        dispatch_connection_with_spawner(server, &ctx, &mut failing_spawner);

        assert_eq!(
            ctx.active_handlers.load(Ordering::Acquire),
            0,
            "SlotGuard must release handler slot on spawn failure"
        );
        let mut resp = String::new();
        client.read_to_string(&mut resp).expect("read 503 response");
        assert!(
            resp.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
            "unexpected response: {resp}"
        );
        assert!(resp.contains("\"error\":\"server_busy\""), "resp={resp}");
    }

    #[test]
    fn accept_loop_survives_transient_errors_and_exits_promptly_on_stop() {
        let (mut client, server) = connected_loopback_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .expect("write request");

        let cfg = minimal_config();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let ctx = HttpRuntimeCtx {
            config: cfg,
            inventory: None,
            env_lookup: Arc::new(|_| None),
            alert_bridge: None,
            runtime_health: None,
            active_handlers: Arc::new(AtomicUsize::new(0)),
        };

        let mut pending_stream = Some(server);
        let mut step = 0usize;
        let accept_thread = thread::Builder::new()
            .name("test-accept-transient".to_string())
            .spawn(move || {
                run_accept_loop_with(
                    || {
                        step += 1;
                        match step {
                            1 => Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
                            2 => Err(std::io::Error::other("simulated EMFILE")),
                            3 => Ok(pending_stream.take().expect("stream present")),
                            _ => Err(std::io::Error::other("persistent transient error")),
                        }
                    },
                    &ctx,
                    &stop_bg,
                    |job| thread::Builder::new().spawn(job),
                );
            })
            .expect("spawn test accept loop");

        let mut resp = String::new();
        client
            .read_to_string(&mut resp)
            .expect("read healthz response after transient accept errors");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "server should recover from transient accept errors: {resp}"
        );
        assert!(resp.contains("\"status\":\"ok\""), "resp={resp}");

        // Now accept_fn is returning persistent transient errors; stop flag must terminate promptly.
        let stop_started = Instant::now();
        stop.store(true, Ordering::Release);
        accept_thread.join().expect("join accept thread");
        assert!(
            stop_started.elapsed() < Duration::from_millis(500),
            "shutdown during transient error backoff took too long: {:?}",
            stop_started.elapsed()
        );
    }

    #[test]
    fn read_and_parse_request_enforces_cumulative_deadline_against_slow_drip_client() {
        let (mut client, mut server) = connected_loopback_pair();
        let drip_stop = Arc::new(AtomicBool::new(false));
        let drip_stop_bg = Arc::clone(&drip_stop);

        // Drip 1 byte every 50ms (well below 250ms total timeout per read, but >250ms cumulatively).
        let dripper = thread::Builder::new()
            .name("test-slow-drip-client".to_string())
            .spawn(move || {
                for byte in
                    b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: 0123456789abcdef\r\n\r\n"
                {
                    if drip_stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    if client.write_all(&[*byte]).is_err() {
                        break;
                    }
                    let _ = client.flush();
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .expect("spawn slow drip client");

        let started = Instant::now();
        let res = read_and_parse_request_with_timeout(&mut server, Duration::from_millis(250));
        let elapsed = started.elapsed();
        drop(server);
        drip_stop.store(true, Ordering::Release);
        let _ = dripper.join();

        assert!(
            matches!(res, Err(ParsedRequestError::RequestTimeout)),
            "slow-drip client must hit cumulative deadline, got: {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(750),
            "cumulative deadline took too long: {elapsed:?}"
        );
    }
}
