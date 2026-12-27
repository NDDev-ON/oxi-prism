use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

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

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(name: &str, contents: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "oxi-prism-test-{}-{}-{name}",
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

#[test]
fn cli_doctor_json_contract_on_minimal_example() {
    let root = repo_root();
    let out = Command::new(bin_path())
        .args([
            "doctor",
            "--config",
            root.join("examples/minimal/prism.toml").to_str().unwrap(),
            "--inventory",
            root.join("examples/minimal/inventory.v1.json")
                .to_str()
                .unwrap(),
            "--json",
        ])
        .output()
        .expect("run oxi-prism doctor");

    assert!(
        out.status.success(),
        "doctor failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
    assert_eq!(parsed["schema"], 1);
    assert_eq!(parsed["status"], "ok");
    assert_eq!(parsed["project_id"], "minimal-demo");
    assert_eq!(parsed["host_count"], 1);
    assert!(parsed["planned_probe_count"].as_u64().unwrap() >= 2);
}

#[test]
fn cli_probe_plan_json_is_deterministic_across_three_hosts_fixture() {
    let root = repo_root();
    let cfg_path = root.join("examples/minimal/prism.toml");
    let inv_path = root.join("fixtures/inventory/three-hosts.v1.json");
    let args = [
        "probe-plan",
        "--config",
        cfg_path.to_str().unwrap(),
        "--inventory",
        inv_path.to_str().unwrap(),
        "--json",
    ];

    let first = Command::new(bin_path())
        .args(args)
        .output()
        .expect("first probe-plan run");
    let second = Command::new(bin_path())
        .args(args)
        .output()
        .expect("second probe-plan run");

    assert!(first.status.success());
    assert!(second.status.success());
    assert_eq!(first.stdout, second.stdout);

    let plan: Value = serde_json::from_slice(&first.stdout).expect("valid JSON");
    assert_eq!(plan["hosts"].as_array().unwrap().len(), 3);
    assert!(plan["probes"].as_array().unwrap().len() >= 3);
}

#[test]
fn cli_probe_plan_produces_empty_probes_when_modules_disabled() {
    let root = repo_root();
    let cfg = TempFileGuard::new(
        "disabled.toml",
        r#"
schema = 1

[project]
id = "disabled-demo"
environment = "test"

[modules.host_probes]
enabled = false

[modules.systemd]
enabled = false

[modules.docker]
enabled = false

[modules.custom_probes]
enabled = false

[[probes]]
id = "root-disk"
kind = "filesystem"
target = "/"

[[probes]]
id = "unit-vector"
kind = "systemd_status"
target = "vector.service"
"#,
    );

    let out = Command::new(bin_path())
        .args([
            "probe-plan",
            "--config",
            cfg.path.to_str().unwrap(),
            "--inventory",
            root.join("fixtures/inventory/module-disabled.v1.json")
                .to_str()
                .unwrap(),
            "--json",
        ])
        .output()
        .expect("run probe-plan");

    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert!(plan["active_modules"].as_array().unwrap().is_empty());
    assert!(plan["probes"].as_array().unwrap().is_empty());
    assert_eq!(plan["skipped_disabled_probe_count"], 2);
}

#[test]
fn cli_fails_closed_on_insecure_unscoped_endpoint() {
    let cfg = TempFileGuard::new(
        "insecure.toml",
        r#"
schema = 1

[project]
id = "bad-endpoint"
environment = "prod"

[modules.openobserve]
enabled = true
[modules.openobserve.endpoint]
url = "http://198.51.100.10:5080"
"#,
    );

    let out = Command::new(bin_path())
        .args(["doctor", "--config", cfg.path.to_str().unwrap(), "--json"])
        .output()
        .expect("run doctor");

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("insecure non-loopback endpoint"));
}

#[test]
fn cli_serve_once_json_exits_cleanly() {
    let root = repo_root();

    // Legacy no-inventory fallback executes builtin probes under "local".
    let legacy_out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            root.join("examples/minimal/prism.toml").to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve --once legacy");

    assert!(
        legacy_out.status.success(),
        "legacy serve --once failed: {}",
        String::from_utf8_lossy(&legacy_out.stderr)
    );
    let legacy_parsed: Value = serde_json::from_slice(&legacy_out.stdout).expect("valid JSON");
    assert_eq!(legacy_parsed["status"], "ready");
    assert_eq!(legacy_parsed["once"], true);
    assert_eq!(legacy_parsed["local_host_id"], "local");

    // Passing an inventory without [runtime] local_host_id must fail closed.
    let missing_scope = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            root.join("examples/minimal/prism.toml").to_str().unwrap(),
            "--inventory",
            root.join("examples/minimal/inventory.v1.json")
                .to_str()
                .unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve --once without local_host_id");
    assert!(!missing_scope.status.success());
    let missing_stderr = String::from_utf8_lossy(&missing_scope.stderr);
    assert!(
        missing_stderr.contains("local_host_id"),
        "stderr={missing_stderr}"
    );

    // Explicit [runtime] local_host_id matching inventory succeeds cleanly.
    let scoped_cfg = TempFileGuard::new(
        "serve-scoped.toml",
        r#"
schema = 1

[project]
id = "minimal-scoped"
environment = "development"

[runtime]
local_host_id = "node-local-01"

[modules.host_probes]
enabled = true

[[probes]]
id = "root-filesystem"
kind = "filesystem"
target = "/"
host_id = "node-local-01"
interval_seconds = 60
timeout_seconds = 5
"#,
    );
    let scoped_out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            scoped_cfg.path.to_str().unwrap(),
            "--inventory",
            root.join("examples/minimal/inventory.v1.json")
                .to_str()
                .unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run scoped serve --once");
    assert!(
        scoped_out.status.success(),
        "scoped serve --once failed: {}",
        String::from_utf8_lossy(&scoped_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&scoped_out.stdout).expect("valid JSON");
    assert_eq!(parsed["status"], "ready");
    assert_eq!(parsed["once"], true);
    assert_eq!(parsed["local_host_id"], "node-local-01");
}

#[test]
fn cli_serve_fails_closed_on_nonlocal_builtin_probe_in_multi_host_inventory() {
    let inv = TempFileGuard::new(
        "two-hosts.v1.json",
        r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-hub", "role": "hub"},
                {"id": "node-mac-1", "role": "agent-host"}
            ]
        }"#,
    );
    let remote_probe_cfg = TempFileGuard::new(
        "remote-builtin.toml",
        r#"
schema = 1
[project]
id = "multi-host-guard"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[[probes]]
id = "remote-disk"
kind = "filesystem"
target = "/"
host_id = "node-mac-1"
"#,
    );

    let out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            remote_probe_cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve with remote builtin probe");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("remote host 'node-mac-1'") && stderr.contains("local host 'node-hub'"),
        "stderr={stderr}"
    );

    // Attempting to bypass local_host_id scope by setting provider = "custom" on a remote
    // filesystem probe must fail closed before execution.
    let bypass_attempt_cfg = TempFileGuard::new(
        "remote-builtin-custom-provider.toml",
        r#"
schema = 1
[project]
id = "multi-host-guard"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[[probes]]
id = "remote-disk-bypass"
kind = "filesystem"
target = "/"
host_id = "node-mac-1"
provider = "custom"
"#,
    );
    let bypass_out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            bypass_attempt_cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve with remote filesystem custom provider bypass attempt");
    assert!(
        !bypass_out.status.success(),
        "remote filesystem probe with provider='custom' must fail closed"
    );
    let bypass_stderr = String::from_utf8_lossy(&bypass_out.stderr);
    assert!(
        bypass_stderr.contains("cannot set custom provider"),
        "stderr={bypass_stderr}"
    );

    // A genuine kind = "custom" probe targeting a remote host is allowed in serve --once,
    // but must report executed=false, ok=false, skipped_probes=1 (never synthetic ok=true).
    let custom_stub_cfg = TempFileGuard::new(
        "remote-custom-stub.toml",
        r#"
schema = 1
[project]
id = "multi-host-guard"
environment = "staging"
[runtime]
local_host_id = "node-hub"
[modules.custom_probes]
enabled = true
[[probes]]
id = "ext-check"
kind = "custom"
target = "custom://health"
host_id = "node-mac-1"
provider = "external-agent"
"#,
    );
    let custom_out = Command::new(bin_path())
        .args([
            "serve",
            "--config",
            custom_stub_cfg.path.to_str().unwrap(),
            "--inventory",
            inv.path.to_str().unwrap(),
            "--once",
            "--json",
        ])
        .output()
        .expect("run serve --once with delegated custom probe");
    assert!(
        custom_out.status.success(),
        "delegated custom probe serve --once failed: {}",
        String::from_utf8_lossy(&custom_out.stderr)
    );
    let custom_json: Value = serde_json::from_slice(&custom_out.stdout).expect("valid JSON");
    assert_eq!(custom_json["cycle"]["executed_probes"], 0);
    assert_eq!(custom_json["cycle"]["passed_probes"], 0);
    assert_eq!(custom_json["cycle"]["failed_probes"], 0);
    assert_eq!(custom_json["cycle"]["skipped_probes"], 1);
    assert_eq!(custom_json["cycle"]["results"][0]["probe_id"], "ext-check");
    assert_eq!(custom_json["cycle"]["results"][0]["ok"], false);
    assert_eq!(custom_json["cycle"]["results"][0]["executed"], false);
}

#[test]
fn cli_mcp_serve_stdio_end_to_end_readonly_and_duplicate_key_rejection() {
    let root = repo_root();
    let mut child = Command::new(bin_path())
        .args([
            "mcp",
            "serve",
            "--config",
            root.join("examples/minimal/prism.toml").to_str().unwrap(),
            "--inventory",
            root.join("examples/minimal/inventory.v1.json")
                .to_str()
                .unwrap(),
            "--stdio",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn oxi-prism mcp serve");

    let payload = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prism_schema"}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prism_doctor"}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prism_probe_plan"}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"prism_schema","name":"prism_delete"}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"prism_write"}}"#,
    ]
    .join("\n")
        + "\n";

    child
        .stdin
        .take()
        .expect("child stdin")
        .write_all(payload.as_bytes())
        .expect("write MCP payload");

    let output = child.wait_with_output().expect("wait MCP child");
    assert!(
        output.status.success(),
        "mcp serve failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let frames: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON-RPC line"))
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
    assert_eq!(frames[2]["result"]["structuredContent"]["config_schema"], 1);
    assert_eq!(
        frames[2]["result"]["structuredContent"]["signal_schema_profiles"],
        serde_json::json!(["prism_native_v1", "host_metrics_logs_v1"])
    );
    assert_eq!(frames[3]["result"]["structuredContent"]["status"], "ok");
    assert_eq!(
        frames[4]["result"]["structuredContent"]["hosts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(frames[5]["error"]["code"], -32600);
    assert_eq!(frames[6]["error"]["code"], -32601);
}

#[test]
fn cli_mcp_serve_requires_stdio_flag() {
    let root = repo_root();
    let out = Command::new(bin_path())
        .args([
            "mcp",
            "serve",
            "--config",
            root.join("examples/minimal/prism.toml").to_str().unwrap(),
        ])
        .output()
        .expect("run mcp serve without --stdio");

    assert!(!out.status.success());
}
