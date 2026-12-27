use std::io::{BufRead, Write};

use anyhow::{Context, Result};
use oxi_prism_adapters::secrets::probe_secret_with_env;
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::correlation::{
    CorrelationQueryOptions, DEFAULT_CORRELATION_WINDOW_SECONDS, validate_correlation_options,
};
use oxi_prism_core::doctor::run_doctor_with_secrets;
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::modules::ModuleId;
use oxi_prism_core::probe::generate_probe_plan;
use oxi_prism_core::scrub::{ScrubProfile, Scrubber};
use oxi_prism_core::signal_schema::SignalSchemaProfile;
use oxi_prism_core::strict_json::{StrictJsonError, parse_strict_json};
use oxi_prism_core::{INVENTORY_SCHEMA_VERSION, PRISM_CONFIG_SCHEMA_VERSION};
use serde_json::{Value, json};

use crate::correlate::execute_correlate;
use crate::dashboard::execute_dashboard_render;
use crate::report::execute_report;

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_RPC_ERROR_CHARS: usize = 256;
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

pub const READONLY_TOOLS: &[&str] = &[
    "prism_schema",
    "prism_doctor",
    "prism_probe_plan",
    "prism_report",
    "prism_dashboard_render",
    "prism_correlate",
    "prism_incidents",
];

pub fn serve_stdio<R: BufRead, W: Write>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    mut reader: R,
    out: &mut W,
) -> Result<()> {
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));
    let mut line_buf = Vec::new();
    loop {
        line_buf.clear();
        let read_bytes = read_bounded_line(&mut reader, &mut line_buf, MAX_REQUEST_BYTES)?;
        if read_bytes == 0 {
            break;
        }
        if read_bytes > MAX_REQUEST_BYTES {
            write_rpc_error(
                out,
                Some(&Value::Null),
                -32600,
                "JSON-RPC request exceeds 4 MiB cap",
            )?;
            continue;
        }

        let line = match std::str::from_utf8(&line_buf) {
            Ok(s) => s.trim(),
            Err(_) => {
                write_rpc_error(out, Some(&Value::Null), -32700, "invalid UTF-8 input")?;
                continue;
            }
        };
        if line.is_empty() {
            continue;
        }

        let req = match parse_strict_json(line) {
            Ok(v) => v,
            Err(StrictJsonError::DuplicateKey { key }) => {
                let safe_key = scrub_bounded(&scrubber, &key);
                write_rpc_error(
                    out,
                    Some(&Value::Null),
                    -32600,
                    &format!("invalid JSON-RPC: duplicate JSON key '{safe_key}'"),
                )?;
                continue;
            }
            Err(StrictJsonError::Syntax { .. }) => {
                write_rpc_error(
                    out,
                    Some(&Value::Null),
                    -32700,
                    "parse error: invalid JSON syntax",
                )?;
                continue;
            }
        };

        let Some(obj) = req.as_object() else {
            write_rpc_error(
                out,
                Some(&Value::Null),
                -32600,
                "JSON-RPC request must be a single JSON object (batch arrays and scalars are rejected)",
            )?;
            continue;
        };

        let id = obj.get("id");
        let is_notification = id.is_none();

        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            write_rpc_error(
                out,
                id.or(Some(&Value::Null)),
                -32600,
                "invalid JSON-RPC: 'jsonrpc' must equal \"2.0\"",
            )?;
            continue;
        }

        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            write_rpc_error(
                out,
                id.or(Some(&Value::Null)),
                -32600,
                "invalid JSON-RPC: missing string 'method'",
            )?;
            continue;
        };

        let params = obj.get("params");

        match method {
            "initialize" => {
                let negotiated = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .filter(|s| {
                        let trimmed = s.trim();
                        !trimmed.is_empty()
                            && trimmed.len() <= 32
                            && trimmed
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
                    })
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let result = json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "oxi-prism",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                write_rpc_result(out, id, result)?;
            }
            "notifications/initialized" => {
                if !is_notification {
                    write_rpc_result(out, id, json!({}))?;
                }
            }
            "ping" => {
                write_rpc_result(out, id, json!({}))?;
            }
            "tools/list" => {
                write_rpc_result(out, id, build_tools_list())?;
            }
            "tools/call" => {
                handle_tools_call(config, inventory, &scrubber, id, params, out)?;
            }
            _ => {
                if !is_notification {
                    write_rpc_error(
                        out,
                        id,
                        -32601,
                        "requested method is not available on read-only oxi-prism MCP server",
                    )?;
                }
            }
        }
    }

    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize> {
    let mut total = 0usize;
    let mut exceeded = false;
    loop {
        let available = reader.fill_buf().context("read MCP stdio input")?;
        if available.is_empty() {
            break;
        }
        let (consume, found_newline) = match available.iter().position(|&b| b == b'\n') {
            Some(idx) => (idx + 1, true),
            None => (available.len(), false),
        };
        total = total.saturating_add(consume);
        if total <= max_bytes {
            out.extend_from_slice(&available[..consume]);
        } else {
            exceeded = true;
            out.clear();
        }
        reader.consume(consume);
        if found_newline {
            break;
        }
    }
    if exceeded {
        Ok(max_bytes + 1)
    } else {
        Ok(total)
    }
}

fn build_tools_list() -> Value {
    let readonly_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    json!({
        "tools": [
            {
                "name": "prism_schema",
                "description": "Return supported prism.toml and inventory.v1.json schema versions, modules, and scrub profiles.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_doctor",
                "description": "Run deterministic offline configuration, endpoint security, and inventory diagnostics.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_probe_plan",
                "description": "Generate the deterministic zero-cost probe execution plan for active modules only.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_report",
                "description": "Generate a deterministic, secret-free JSON health report summarizing streams, alerts, dashboards, and declared-host probe freshness (judged against now).",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "now_unix_secs": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Deterministic clock override for testing and auditing."
                        }
                    }
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_dashboard_render",
                "description": "Deterministically render pure OpenObserve dashboard JSON for active modules and declared hosts without live import.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_correlate",
                "description": "Deterministically correlate read-only Sentry issues and events with OpenObserve logs in memory without persistence or writes.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "trace": {
                            "type": "string",
                            "description": "Optional 32-character lowercase hex trace_id filter."
                        },
                        "window_seconds": {
                            "type": "integer",
                            "minimum": 60,
                            "maximum": 3600,
                            "description": "Optional correlation lookback window in seconds (60..=3600)."
                        }
                    }
                },
                "annotations": readonly_annotations
            },
            {
                "name": "prism_incidents",
                "description": "List correlated read-only cross-signal incidents across Sentry and OpenObserve over a bounded window.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "window_seconds": {
                            "type": "integer",
                            "minimum": 60,
                            "maximum": 3600,
                            "description": "Optional correlation lookback window in seconds (60..=3600)."
                        }
                    }
                },
                "annotations": readonly_annotations
            }
        ]
    })
}

fn handle_tools_call<W: Write>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    scrubber: &Scrubber,
    id: Option<&Value>,
    params: Option<&Value>,
    out: &mut W,
) -> Result<()> {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return write_rpc_error(
            out,
            id,
            -32602,
            "tools/call requires a JSON object 'params'",
        );
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return write_rpc_error(out, id, -32602, "tools/call requires string 'params.name'");
    };

    let args_obj = match params_obj.get("arguments") {
        Some(args) => {
            let Some(obj) = args.as_object() else {
                return write_rpc_error(
                    out,
                    id,
                    -32602,
                    "tools/call 'params.arguments' must be a JSON object when provided",
                );
            };
            Some(obj)
        }
        None => None,
    };

    if !READONLY_TOOLS.contains(&tool_name) {
        return write_rpc_error(
            out,
            id,
            -32601,
            "requested tool is not available on read-only oxi-prism MCP server",
        );
    }

    let empty_args_required = !matches!(
        tool_name,
        "prism_correlate" | "prism_incidents" | "prism_report"
    );
    if empty_args_required && args_obj.is_some_and(|obj| !obj.is_empty()) {
        return write_rpc_error(
            out,
            id,
            -32602,
            "tools/call rejected unexpected tool arguments",
        );
    }

    let structured = match tool_name {
        "prism_schema" => build_schema_payload(),
        "prism_doctor" => match run_doctor_with_secrets(config, inventory, &[], |source| {
            probe_secret_with_env(source, &|k| std::env::var(k).ok())
        }) {
            Ok(report) => serde_json::to_value(report).context("serialize doctor report")?,
            Err(err) => {
                let detail = scrub_bounded(scrubber, &err.to_string());
                return write_rpc_error(out, id, -32000, &format!("prism_doctor failed: {detail}"));
            }
        },
        "prism_probe_plan" => match generate_probe_plan(config, inventory, &[]) {
            Ok(plan) => serde_json::to_value(plan).context("serialize probe plan")?,
            Err(err) => {
                let detail = scrub_bounded(scrubber, &err.to_string());
                return write_rpc_error(
                    out,
                    id,
                    -32000,
                    &format!("prism_probe_plan failed: {detail}"),
                );
            }
        },
        "prism_report" => {
            let mut now_unix_secs = None;
            for (key, value) in args_obj.into_iter().flatten() {
                match (key.as_str(), value.as_u64()) {
                    ("now_unix_secs", Some(now)) => now_unix_secs = Some(now),
                    _ => {
                        return write_rpc_error(
                            out,
                            id,
                            -32602,
                            "prism_report accepts only a non-negative integer 'now_unix_secs'",
                        );
                    }
                }
            }
            match execute_report(config, inventory, now_unix_secs) {
                Ok(report) => serde_json::to_value(report).context("serialize report")?,
                Err(err) => {
                    let detail = scrub_bounded(scrubber, &err.to_string());
                    return write_rpc_error(
                        out,
                        id,
                        -32000,
                        &format!("prism_report failed: {detail}"),
                    );
                }
            }
        }
        "prism_dashboard_render" => match execute_dashboard_render(config, inventory) {
            Ok(rendered) => {
                serde_json::to_value(rendered).context("serialize rendered dashboard")?
            }
            Err(err) => {
                let detail = scrub_bounded(scrubber, &err.to_string());
                return write_rpc_error(
                    out,
                    id,
                    -32000,
                    &format!("prism_dashboard_render failed: {detail}"),
                );
            }
        },
        "prism_correlate" | "prism_incidents" => {
            let allow_trace = tool_name == "prism_correlate";
            let corr_opts = match parse_correlate_tool_args(args_obj, allow_trace) {
                Ok(opts) => opts,
                Err(msg) => {
                    let detail = scrub_bounded(scrubber, &msg);
                    return write_rpc_error(out, id, -32602, &detail);
                }
            };
            match execute_correlate(config, inventory, &corr_opts) {
                Ok(report) => {
                    serde_json::to_value(report).context("serialize correlation report")?
                }
                Err(err) => {
                    let detail = scrub_bounded(scrubber, &err.to_string());
                    return write_rpc_error(
                        out,
                        id,
                        -32000,
                        &format!("{tool_name} failed: {detail}"),
                    );
                }
            }
        }
        _ => {
            return write_rpc_error(
                out,
                id,
                -32601,
                "requested tool is not available on read-only oxi-prism MCP server",
            );
        }
    };

    let text = serde_json::to_string(&structured).context("serialize MCP structured content")?;
    let payload = json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": structured,
        "isError": false
    });
    write_rpc_result(out, id, payload)
}

fn parse_correlate_tool_args(
    args_obj: Option<&serde_json::Map<String, Value>>,
    allow_trace: bool,
) -> Result<CorrelationQueryOptions, String> {
    let mut trace_filter = None;
    let mut window_seconds = DEFAULT_CORRELATION_WINDOW_SECONDS;

    if let Some(map) = args_obj {
        for (k, v) in map {
            match k.as_str() {
                "trace" if allow_trace => {
                    let s = v.as_str().ok_or_else(|| {
                        "tools/call 'trace' argument must be a string".to_string()
                    })?;
                    trace_filter = Some(s.to_string());
                }
                "window_seconds" => {
                    let w = v.as_u64().ok_or_else(|| {
                        "tools/call 'window_seconds' argument must be a positive integer"
                            .to_string()
                    })?;
                    window_seconds = w;
                }
                _ => {
                    return Err("tools/call rejected unexpected tool arguments".to_string());
                }
            }
        }
    }

    validate_correlation_options(trace_filter.as_deref(), window_seconds)
        .map_err(|err| err.to_string())?;

    Ok(CorrelationQueryOptions {
        trace_filter,
        window_seconds,
        now_unix_secs: None,
    })
}

fn scrub_bounded(scrubber: &Scrubber, raw: &str) -> String {
    let scrubbed = scrubber.scrub_text(raw);
    let collapsed = scrubbed.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= MAX_RPC_ERROR_CHARS {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(MAX_RPC_ERROR_CHARS).collect();
        format!("{prefix}...")
    }
}

fn build_schema_payload() -> Value {
    let modules: Vec<&'static str> = ModuleId::ALL.iter().map(|m| m.as_str()).collect();
    let signal_schema_profiles: Vec<&'static str> = SignalSchemaProfile::ALL
        .iter()
        .map(|p| p.as_str())
        .collect();
    json!({
        "config_schema": PRISM_CONFIG_SCHEMA_VERSION,
        "inventory_schema": INVENTORY_SCHEMA_VERSION,
        "modules": modules,
        "scrub_profiles": [
            ScrubProfile::SecretsDefault.as_str(),
            ScrubProfile::Strict.as_str()
        ],
        "signal_schema_profiles": signal_schema_profiles,
        "readonly_tools": READONLY_TOOLS
    })
}

fn write_rpc_result<W: Write>(out: &mut W, id: Option<&Value>, result: Value) -> Result<()> {
    let Some(req_id) = id else {
        return Ok(());
    };
    let frame = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result
    });
    writeln!(out, "{frame}")?;
    out.flush()?;
    Ok(())
}

fn write_rpc_error<W: Write>(
    out: &mut W,
    id: Option<&Value>,
    code: i64,
    message: &str,
) -> Result<()> {
    let Some(req_id) = id else {
        return Ok(());
    };
    let frame = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": code,
            "message": message
        }
    });
    writeln!(out, "{frame}")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn sample_config() -> PrismConfig {
        PrismConfig::parse_toml(
            r#"
schema = 1

[project]
id = "mcp-demo"
environment = "test"

[modules.host_probes]
enabled = true

[[probes]]
id = "root-fs"
kind = "filesystem"
target = "/"
"#,
        )
        .unwrap()
    }

    fn run_mcp_session(input: &str) -> Vec<Value> {
        let cfg = sample_config();
        let mut out = Vec::new();
        serve_stdio(&cfg, None, Cursor::new(input.as_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect()
    }

    #[test]
    fn mcp_lists_only_readonly_tools_and_executes_them() {
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prism_schema","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"prism_doctor","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"prism_probe_plan","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"prism_report","arguments":{}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"prism_dashboard_render","arguments":{}}}"#,
        ]
        .join("\n");

        let responses = run_mcp_session(&input);
        assert_eq!(responses.len(), 7);

        let tools = responses[1]["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "prism_schema",
                "prism_doctor",
                "prism_probe_plan",
                "prism_report",
                "prism_dashboard_render",
                "prism_correlate",
                "prism_incidents"
            ]
        );

        assert_eq!(
            responses[2]["result"]["structuredContent"]["config_schema"],
            1
        );
        assert_eq!(responses[3]["result"]["structuredContent"]["status"], "ok");
        assert_eq!(
            responses[4]["result"]["structuredContent"]["probes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(responses[5]["result"]["structuredContent"]["status"], "ok");
        assert_eq!(
            responses[5]["result"]["structuredContent"]["openobserve"]["enabled"],
            false
        );
        assert_eq!(
            responses[6]["result"]["structuredContent"]["live_import_enabled"],
            false
        );
        assert_eq!(
            responses[6]["result"]["structuredContent"]["dashboard"]["dashboardId"],
            "prism-mcp-demo-test-overview"
        );
    }

    #[test]
    fn mcp_rejects_duplicate_keys_batches_write_methods_and_never_echoes_secrets() {
        let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let input = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}"#.to_string(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"prism_schema","name":"prism_delete"}}"#.to_string(),
            r#"[{"jsonrpc":"2.0","id":3,"method":"tools/list"}]"#.to_string(),
            format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"prism_write_{synthetic_tok}","arguments":{{}}}}}}"#
            ),
            format!(r#"{{"jsonrpc":"2.0","id":5,"method":"tools/write_{synthetic_tok}"}}"#),
            format!(r#"{{not valid json {synthetic_tok}"#),
            format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"prism_report","arguments":{{"token":"{synthetic_tok}"}}}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":8,"{synthetic_tok}":1,"{synthetic_tok}":2}}"#
            ),
        ]
        .join("\n");

        let responses = run_mcp_session(&input);
        assert_eq!(responses.len(), 8);
        assert_eq!(responses[0]["error"]["code"], -32600);
        assert!(
            responses[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("duplicate JSON key")
        );
        assert_eq!(responses[1]["error"]["code"], -32600);
        assert_eq!(responses[2]["error"]["code"], -32600);
        assert_eq!(responses[3]["error"]["code"], -32601);
        assert_eq!(responses[4]["error"]["code"], -32601);
        assert_eq!(responses[5]["error"]["code"], -32700);
        assert_eq!(responses[6]["error"]["code"], -32602);
        assert_eq!(responses[7]["error"]["code"], -32600);

        for resp in &responses {
            let serialized = resp.to_string();
            assert!(
                !serialized.contains(synthetic_tok),
                "MCP error frame leaked secret: {serialized}"
            );
        }
    }
}
