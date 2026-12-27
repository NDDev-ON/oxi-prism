//! Real behavioral tests for `[modules.telegram]` (Hub Daily Morning Digest + Project Bots):
//! - External Telegram Bot API edge strictly under `tests/fakes/`
//! - Side-effect-free `oxi-prism digest --preview` and `--json` (zero network, zero ledger mutation)
//! - Atomic durable UTC-day claim/outcome ledger (`pending -> sent | uncertain`) + `flock`
//! - Crash recovery: stale `pending` reconciled to `uncertain` with ZERO blind duplicate resend
//! - Ambiguous post-send network drop -> `uncertain` (ZERO blind duplicate resend)
//! - Definitive HTTP `429` (`retry_after`) bounded backoff retry -> `sent`
//! - Localized digest HTML escaping, secret and strict PII scrubbing, and `<= 4096` char hard cap
//! - Zero bot token leakage in errors, stdout, stderr, or ledger files!

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::fakes::{
    EdgeResponseAction, EdgeTempFile, ExternalHttpsEdge, LoopbackHttpEdge, unique_edge_path,
};
use oxi_prism::runtime;
use oxi_prism_adapters::telegram::{FileTelegramLedger, run_digest_with_env_async};
use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::report::{
    HostHealthState, OpenObserveHealthState, OpenObserveReportSummary, PrismReport,
    ProbeFreshnessSummary, REPORT_SCHEMA_VERSION, ReportHostSummary, ReportStatus,
    SentryReportSummary,
};
use oxi_prism_core::scrub::{AllowlistProjection, ScrubProfile, Scrubber};
use oxi_prism_core::telegram::{
    DigestLocale, TELEGRAM_LEDGER_SCHEMA_VERSION, TELEGRAM_MAX_MESSAGE_CHARS,
    TelegramDeliveryState, TelegramLedgerDocument, TelegramLedgerEntry, TelegramLedgerKey,
    render_morning_digest,
};
use serde_json::Value;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_oxi-prism")
}

#[test]
fn telegram_digest_preview_is_side_effect_free_and_send_enforces_ledger_429_and_crash_safety() {
    let mode = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let mode_bg = Arc::clone(&mode);
    let attempts_bg = Arc::clone(&attempts);

    let tg_edge = ExternalHttpsEdge::start(Arc::new(move |req, _addr| {
        let attempt = attempts_bg.fetch_add(1, Ordering::SeqCst);
        if req.method != "POST" || !req.target.ends_with("/sendMessage") {
            return EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"{}".to_vec(),
            };
        }
        match mode_bg.load(Ordering::SeqCst) {
            // Mode 0: First attempt returns HTTP 429 retry_after=1, second succeeds 200 OK!
            0 => {
                if attempt == 0 {
                    EdgeResponseAction::Reply {
                        status: 429,
                        reason: "Too Many Requests",
                        headers: vec![("Retry-After".to_string(), "1".to_string())],
                        body: br#"{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":1}}"#.to_vec(),
                    }
                } else {
                    EdgeResponseAction::Reply {
                        status: 200,
                        reason: "OK",
                        headers: vec![],
                        body: br#"{"ok":true,"result":{"message_id":9001}}"#.to_vec(),
                    }
                }
            }
            // Mode 1: Ambiguous post-send drop (Telegram accepted POST bytes, then connection dropped before reply).
            1 => EdgeResponseAction::DropAfterRead,
            // Mode 2: Definitive HTTP 500 error (must never leak bot token!).
            _ => EdgeResponseAction::Reply {
                status: 500,
                reason: "Internal Server Error",
                headers: vec![],
                body: b"upstream telegram 500".to_vec(),
            },
        }
    }));

    let bot_token = "123456789:AAFakeSecretBotTokenCanary_9988776655";
    let chat_id = "-1001999888777";
    let tok_file = EdgeTempFile::new_secret("tg-bot-token", &format!("{bot_token}\n"));
    let chat_file = EdgeTempFile::new_secret("tg-chat-id", &format!("{chat_id}\n"));
    let ledger_path = unique_edge_path("tg-digest-ledger.json");

    let cfg_text = format!(
        r#"
schema = 1
[project]
id = "hub-digest"
environment = "prod"
[scrub]
profile = "strict"
[modules.host_probes]
enabled = true
[modules.telegram]
mode = "alerts_and_digest"
locale = "en"
schedule_utc_hhmm = "04:00"
bot_token_file_env = "PRISM_TG_BOT_TOKEN_FILE"
chat_id_file_env = "PRISM_TG_CHAT_ID_FILE"
ca_cert_file_env = "PRISM_TG_CA_FILE"
ledger_path = "{}"
request_timeout_seconds = 5
max_attempts = 3
[modules.telegram.api_endpoint]
url = "{}"
[[modules.telegram.routes]]
project = "hub-digest"
environment = "prod"
severities = ["info", "warning", "error", "critical"]
message_thread_id = 42
max_per_hour = 6
"#,
        ledger_path.display(),
        tg_edge.base_url()
    );
    let cfg_file = EdgeTempFile::new("tg-digest.toml", &cfg_text);

    // 1. CLI `oxi-prism digest --preview --json` MUST BE STRICTLY SIDE-EFFECT-FREE:
    //    - ZERO HTTP requests to Telegram Bot API
    //    - ZERO ledger file created on disk
    let preview_out = Command::new(bin_path())
        .args([
            "digest",
            "--config",
            cfg_file.path.to_str().unwrap(),
            "--preview",
            "--json",
        ])
        .env("PRISM_TG_BOT_TOKEN_FILE", &tok_file.path)
        .env("PRISM_TG_CHAT_ID_FILE", &chat_file.path)
        .env("PRISM_TG_CA_FILE", tg_edge.ca_cert_path())
        .output()
        .expect("run digest --preview --json");
    assert!(
        preview_out.status.success(),
        "preview failed: {}",
        String::from_utf8_lossy(&preview_out.stderr)
    );
    let preview_stdout = String::from_utf8(preview_out.stdout).expect("utf8");
    let preview_json: Value = serde_json::from_str(&preview_stdout).expect("preview json");
    assert_eq!(preview_json["sent"], false);
    assert_eq!(preview_json["action"], "preview");
    assert!(
        preview_json["digest"]["text"]
            .as_str()
            .unwrap()
            .contains("Morning digest")
    );
    assert!(
        preview_json["digest"]["char_count"].as_u64().unwrap() <= TELEGRAM_MAX_MESSAGE_CHARS as u64
    );
    assert!(
        tg_edge.recorded().is_empty(),
        "--preview must send ZERO HTTP requests"
    );
    assert!(
        !ledger_path.exists(),
        "--preview must NOT create or mutate ledger file"
    );
    assert!(
        !preview_stdout.contains(bot_token),
        "bot token leaked in preview stdout"
    );

    // 2. CLI `oxi-prism digest --send --json`:
    //    - Attempt 1 hits HTTP 429 retry_after=1 -> backs off -> Attempt 2 succeeds 200 OK!
    //    - Ledger transitions atomically Pending -> Sent with message_id=9001!
    let send_out = Command::new(bin_path())
        .args([
            "digest",
            "--config",
            cfg_file.path.to_str().unwrap(),
            "--send",
            "--json",
        ])
        .env("PRISM_TG_BOT_TOKEN_FILE", &tok_file.path)
        .env("PRISM_TG_CHAT_ID_FILE", &chat_file.path)
        .env("PRISM_TG_CA_FILE", tg_edge.ca_cert_path())
        .output()
        .expect("run digest --send --json");
    assert!(
        send_out.status.success(),
        "send failed: stderr={} stdout={}",
        String::from_utf8_lossy(&send_out.stderr),
        String::from_utf8_lossy(&send_out.stdout)
    );
    let send_stdout = String::from_utf8(send_out.stdout).expect("utf8");
    let send_json: Value = serde_json::from_str(&send_stdout).expect("send json");
    assert_eq!(send_json["sent"], true);
    assert_eq!(send_json["action"], "send");
    assert_eq!(send_json["state"], "sent");
    assert_eq!(send_json["telegram_message_id"], 9001);
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "HTTP 429 on attempt 1 must retry and succeed on attempt 2"
    );

    // Inspect payload received by external Telegram edge: topic thread_id=42 + HTML parse_mode.
    let recorded = tg_edge.recorded();
    assert_eq!(recorded.len(), 2);
    let body_json: Value = serde_json::from_slice(&recorded[1].body).expect("tg body json");
    assert_eq!(body_json["chat_id"], chat_id);
    assert_eq!(body_json["parse_mode"], "HTML");
    assert_eq!(body_json["message_thread_id"], 42);

    // Ledger persisted cleanly on disk with ZERO bot token!
    assert!(ledger_path.exists());
    let ledger_raw = std::fs::read_to_string(&ledger_path).expect("read ledger");
    assert!(
        !ledger_raw.contains(bot_token),
        "bot token must NEVER be written to ledger file"
    );
    assert!(!send_stdout.contains(bot_token));

    // 3. Re-running `--send` for the same UTC day deduplicates cleanly (zero additional HTTP requests!).
    let dup_out = Command::new(bin_path())
        .args([
            "digest",
            "--config",
            cfg_file.path.to_str().unwrap(),
            "--send",
            "--json",
        ])
        .env("PRISM_TG_BOT_TOKEN_FILE", &tok_file.path)
        .env("PRISM_TG_CHAT_ID_FILE", &chat_file.path)
        .env("PRISM_TG_CA_FILE", tg_edge.ca_cert_path())
        .output()
        .expect("run duplicate digest --send");
    assert!(dup_out.status.success());
    let dup_json: Value = serde_json::from_slice(&dup_out.stdout).expect("dup json");
    assert_eq!(dup_json["sent"], false);
    assert_eq!(dup_json["deduplicated"], true);
    assert_eq!(dup_json["state"], "sent");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        2,
        "already-sent UTC day must NOT resend"
    );

    // 4. Crash recovery proof: a stale `Pending` ledger entry from a crashed worker is reconciled
    //    to `Uncertain` and NEVER blindly resent!
    let crash_ledger_path = unique_edge_path("tg-crash-ledger.json");
    let cfg = PrismConfig::parse_toml(&cfg_text).expect("parse cfg");
    let chat_dest_hash = format!(
        "chat:{}",
        &oxi_prism_core::hash::sha256_hex(chat_id.as_bytes())[..16]
    );
    let stale_key = TelegramLedgerKey {
        perimeter: "shared_infra".to_string(),
        utc_day: "2026-12-17".to_string(),
        destination: chat_dest_hash,
        topic: Some(42),
        content_digest: "deadbeef".to_string(),
    };
    let mut entries = BTreeMap::new();
    entries.insert(
        stale_key.canonical_id(),
        TelegramLedgerEntry {
            key: stale_key,
            state: TelegramDeliveryState::Pending,
            attempts: 1,
            first_claimed_unix_secs: 1_797_480_000,
            updated_unix_secs: 1_797_480_000,
            telegram_message_id: None,
            last_error: None,
        },
    );
    let stale_doc = TelegramLedgerDocument {
        schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
        entries,
        route_hourly_timestamps: BTreeMap::new(),
        route_recent_signatures: BTreeMap::new(),
    };
    std::fs::write(
        &crash_ledger_path,
        serde_json::to_vec_pretty(&stale_doc).unwrap(),
    )
    .expect("write crash ledger");

    let mut cfg_crash = cfg.clone();
    cfg_crash.modules.telegram.ledger_path = Some(crash_ledger_path.display().to_string());
    let tok_p = tok_file.path.to_string_lossy().into_owned();
    let chat_p = chat_file.path.to_string_lossy().into_owned();
    let ca_p = tg_edge.ca_cert_path().to_string_lossy().into_owned();
    let before_crash_hits = attempts.load(Ordering::SeqCst);
    let crash_res = runtime::try_block_on(run_digest_with_env_async(
        &cfg_crash,
        None,
        true,
        Some(1_797_480_500), // Same UTC day 2026-12-17!
        |k| match k {
            "PRISM_TG_BOT_TOKEN_FILE" => Some(tok_p.clone()),
            "PRISM_TG_CHAT_ID_FILE" => Some(chat_p.clone()),
            "PRISM_TG_CA_FILE" => Some(ca_p.clone()),
            _ => None,
        },
    ))
    .expect("runtime")
    .expect("crash reconciliation run");
    assert!(!crash_res.sent);
    assert_eq!(crash_res.state, Some(TelegramDeliveryState::Uncertain));
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        before_crash_hits,
        "stale Pending reconciled to Uncertain must NOT blindly resend"
    );
    let after_crash_doc = FileTelegramLedger::new(&crash_ledger_path)
        .load_readonly()
        .expect("read reconciled ledger");
    assert_eq!(
        after_crash_doc.entries.values().next().unwrap().state,
        TelegramDeliveryState::Uncertain
    );

    // 5. Ambiguous post-send network drop -> marks `Uncertain`, ZERO blind retry!
    mode.store(1, Ordering::SeqCst);
    let drop_ledger_path = unique_edge_path("tg-drop-ledger.json");
    let mut cfg_drop = cfg.clone();
    cfg_drop.modules.telegram.ledger_path = Some(drop_ledger_path.display().to_string());
    let before_drop_hits = attempts.load(Ordering::SeqCst);
    let drop_res = runtime::try_block_on(run_digest_with_env_async(
        &cfg_drop,
        None,
        true,
        Some(1_797_480_600),
        |k| match k {
            "PRISM_TG_BOT_TOKEN_FILE" => Some(tok_p.clone()),
            "PRISM_TG_CHAT_ID_FILE" => Some(chat_p.clone()),
            "PRISM_TG_CA_FILE" => Some(ca_p.clone()),
            _ => None,
        },
    ))
    .expect("runtime")
    .expect("ambiguous post-send drop returns structured uncertain outcome");
    assert!(!drop_res.sent);
    assert_eq!(drop_res.state, Some(TelegramDeliveryState::Uncertain));
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        before_drop_hits + 1,
        "ambiguous post-send drop must attempt ONLY ONCE and never blindly retry"
    );
    let drop_doc = FileTelegramLedger::new(&drop_ledger_path)
        .load_readonly()
        .expect("read drop ledger");
    assert_eq!(
        drop_doc.entries.values().next().unwrap().state,
        TelegramDeliveryState::Uncertain
    );

    // 6. Definitive HTTP 500 error never leaks bot token!
    mode.store(2, Ordering::SeqCst);
    let err_ledger_path = unique_edge_path("tg-err-ledger.json");
    let mut cfg_err = cfg;
    cfg_err.modules.telegram.ledger_path = Some(err_ledger_path.display().to_string());
    cfg_err.modules.telegram.max_attempts = 1;
    let err = runtime::try_block_on(run_digest_with_env_async(
        &cfg_err,
        None,
        true,
        Some(1_797_480_700),
        |k| match k {
            "PRISM_TG_BOT_TOKEN_FILE" => Some(tok_p.clone()),
            "PRISM_TG_CHAT_ID_FILE" => Some(chat_p.clone()),
            "PRISM_TG_CA_FILE" => Some(ca_p.clone()),
            _ => None,
        },
    ))
    .expect("runtime")
    .expect_err("definitive 500 must return error");
    let err_str = err.to_string();
    assert!(
        !err_str.contains(bot_token),
        "bot token leaked in error string: {err_str}"
    );

    let _ = std::fs::remove_file(&ledger_path);
    let _ = std::fs::remove_file(ledger_path.with_extension("lock"));
    let _ = std::fs::remove_file(&crash_ledger_path);
    let _ = std::fs::remove_file(crash_ledger_path.with_extension("lock"));
    let _ = std::fs::remove_file(&drop_ledger_path);
    let _ = std::fs::remove_file(drop_ledger_path.with_extension("lock"));
    let _ = std::fs::remove_file(&err_ledger_path);
    let _ = std::fs::remove_file(err_ledger_path.with_extension("lock"));
}

#[test]
fn localized_digest_escapes_html_scrubs_secrets_and_strict_pii_and_enforces_4096_char_cap() {
    let scrubber = Scrubber::new(ScrubProfile::Strict);
    let projection = AllowlistProjection::technical_default();
    let pat = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");

    // Build an oversized report with 120 degraded hosts + HTML injection + secrets + strict PII.
    let mut hosts = Vec::new();
    for i in 0..120 {
        hosts.push(ReportHostSummary {
            id: format!("node-{i:03}<script>alert(1)</script>"),
            role: "worker&edge".to_string(),
            availability: oxi_prism_core::inventory::HostAvailability::AlwaysOn,
            health: HostHealthState::Degraded,
            planned_probe_count: 2,
            fresh_probe_count: 1,
            failing_probe_count: 0,
            stale_probe_count: 1,
            missing_probe_count: 0,
            sleeping_probe_count: 0,
            unknown_probe_count: 0,
        });
    }

    let report = PrismReport {
        schema: REPORT_SCHEMA_VERSION,
        status: ReportStatus::Degraded,
        project_id: "hub<prod>&main".to_string(),
        environment: "prod".to_string(),
        scrub_profile: ScrubProfile::Strict,
        active_modules: vec![],
        disabled_modules: vec![],
        hosts,
        openobserve: OpenObserveReportSummary {
            enabled: true,
            org: "default".to_string(),
            health: OpenObserveHealthState::Unhealthy,
            stream_count: 2,
            total_documents: 500,
            streams: vec![],
            alert_count: 1,
            enabled_alert_count: 1,
            alerts: vec![],
            dashboard_count: 0,
            dashboards: vec![],
            recent_error_log_hits: 9,
            firing_alerts: vec![],
            prom_metric_series_count: 2,
            errors: vec![format!(
                "err {pat} card=4000-0000-0000-0002 phone=+1 (555) 010-9988 email=user@example.invalid https://api.telegram.org/bot123456:AAsecretTokenXYZ/sendMessage"
            )],
            digest_lines: Vec::new(),
            digest_warnings: Vec::new(),
            digest_blocks: Vec::new(),
        },
        sentry: SentryReportSummary::disabled(),
        probe_freshness: ProbeFreshnessSummary {
            reference_time_unix_secs: Some(1_797_480_000),
            total_planned: 240,
            fresh: 120,
            failing: 0,
            stale: 120,
            missing: 0,
            sleeping: 0,
            unknown: 0,
            disabled: 0,
            entries: vec![],
        },
    };

    for locale in [DigestLocale::En, DigestLocale::Ru] {
        let digest = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-17",
            locale,
            &scrubber,
            &projection,
        );
        assert!(
            digest.text.chars().count() <= TELEGRAM_MAX_MESSAGE_CHARS,
            "digest exceeded 4096 chars: {}",
            digest.text.chars().count()
        );
        assert!(digest.truncated, "oversized digest must set truncated=true");
        assert!(
            !digest.text.contains("<script>"),
            "raw HTML tag must be escaped"
        );
        assert!(
            digest.text.contains("&lt;prod&gt;&amp;main"),
            "HTML entities expected"
        );
        for leaked in [
            pat,
            "4000-0000-0000-0002",
            "010-9988",
            "user@example.invalid",
            "AAsecretTokenXYZ",
        ] {
            assert!(
                !digest.text.contains(leaked),
                "sensitive data '{leaked}' leaked in Telegram digest:\n{}",
                digest.text
            );
        }
    }
}

#[test]
fn digest_shows_the_line_of_a_configured_query_and_survives_a_query_without_answer() {
    let store = LoopbackHttpEdge::start(Arc::new(|req, _addr| {
        let body = String::from_utf8_lossy(&req.body).into_owned();
        let known = req.target == "/api/default/_search?type=logs" && body.contains("FROM losses");
        // The query names the day before the digest: 2026-12-23 04:00 UTC asks for the 22nd.
        let (status, reason, answer) = if body.contains("FROM quiet") {
            (200, "OK", r#"{"took":1,"total":0,"hits":[]}"#)
        } else if body.contains("FROM page") {
            (
                200,
                "OK",
                r#"{"took":1,"total":1,"hits":[{"line":"Pending items: 1\n2\n\n3\n4\n5\n6\n7"}]}"#,
            )
        } else if known && body.contains("2026-12-22") {
            (
                200,
                "OK",
                r#"{"took":1,"total":1,"hits":[{"line":"cache <b> 155 min"}]}"#,
            )
        } else {
            (404, "Not Found", "{}")
        };
        EdgeResponseAction::Reply {
            status,
            reason,
            headers: vec![],
            body: answer.as_bytes().to_vec(),
        }
    }));
    let config_with = |sql: &str, extra: &str| {
        format!(
            r#"
schema = 1
[project]
id = "hub-digest"
environment = "prod"
[scrub]
profile = "strict"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_DIGEST_OO_AUTH"
[modules.openobserve.endpoint]
url = "{}"
[[modules.openobserve.digest_queries]]
title = "Waits and losses"
sql = "{sql}"
{extra}
"#,
            store.base_url()
        )
    };
    let config = |sql: &str| config_with(sql, "");
    let text_of = |config: String| {
        let config = PrismConfig::parse_toml(&config).expect("parse config");
        runtime::try_block_on(run_digest_with_env_async(
            &config,
            None,
            false,
            Some(1_797_998_400),
            |name| (name == "PRISM_DIGEST_OO_AUTH").then(|| "synthetic-token".to_string()),
        ))
        .expect("runtime")
        .expect("preview")
        .digest
        .text
    };
    let text = |sql: &str| text_of(config(sql));
    let found = text("SELECT line FROM losses WHERE day = '{yesterday}'");
    assert!(
        found.contains("Waits and losses: cache &lt;b&gt; 155 min"),
        "{found}"
    );
    let missing = text("SELECT line FROM other WHERE day = '{yesterday}'");
    assert!(missing.contains("Waits and losses: no data"), "{missing}");
    assert!(PrismConfig::parse_toml(&config("DELETE FROM losses")).is_err());

    // A warning stands right below the status, is left out when there is none, and says when it
    // could not be checked.
    let warning = |sql: &str| text_of(config_with(sql, "warning = true"));
    let shown = warning("SELECT line FROM losses WHERE day = '{yesterday}'");
    let lines: Vec<&str> = shown.lines().collect();
    let status = lines
        .iter()
        .position(|line| line.starts_with("Status"))
        .unwrap();
    assert!(lines[status].contains("Issues detected"), "{shown}");
    assert!(
        lines[status + 1].contains("Waits and losses: cache"),
        "{shown}"
    );
    assert!(!warning("SELECT line FROM quiet").contains("Waits and losses"));
    assert!(warning("SELECT line FROM other").contains("Waits and losses: check failed"));

    // A block keeps its lines, stands near the top and is limited.
    let block = |sql: &str| text_of(config_with(sql, "block = true"));
    let shown = block("SELECT line FROM page");
    let lines: Vec<&str> = shown.lines().collect();
    let title = lines
        .iter()
        .position(|line| *line == "<b>Waits and losses:</b>")
        .unwrap();
    assert!(lines[title - 1].starts_with("Status"), "{shown}");
    assert_eq!(lines[title + 1], "• Pending items: 1");
    assert_eq!(lines[title + 6], "• 6");
    assert!(!lines.contains(&"• 7"), "{shown}");
    assert!(block("SELECT line FROM other").contains("• no data"));
    let both = config_with("SELECT line FROM page", "warning = true\nblock = true");
    assert!(PrismConfig::parse_toml(&both).is_err());

    // With names the message has no id and keeps every own line.
    let named = |extra: &str| {
        let names = "[modules.telegram.names]\nhub-digest = \"primary node\"";
        text_of(config_with(
            "SELECT line FROM page",
            &format!("{extra}\n{names}"),
        ))
    };
    let shown = named("block = true");
    assert!(
        shown.contains("<b>Waits and losses</b>\n• Pending items: 1"),
        "{shown}"
    );
    assert!(shown.starts_with("<b>Morning digest (2026-12-23 04:00 UTC)</b>"));
    assert!(!shown.contains("hub-digest"), "{shown}");

    // Russian locale switches localized labels cleanly via embedded locales/ru.json.
    let ru_missing = text_of(config_with(
        "SELECT line FROM other WHERE day = '{yesterday}'",
        "[modules.telegram]\nlocale = \"ru\"",
    ));
    assert!(
        ru_missing.contains(&DigestLocale::Ru.strings().no_data),
        "{ru_missing}"
    );
}

#[test]
fn digest_accuracy_excludes_ignored_units_counts_sentry_24h_supports_seven_queries_and_shows_utc_time()
 {
    let oo_edge = LoopbackHttpEdge::start(Arc::new(|req, _addr| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/healthz") => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"status":"ok"}"#.to_vec(),
            },
            ("GET", "/api/default/streams") => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"list":[]}"#.to_vec(),
            },
            ("GET", "/api/v2/default/alerts") => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"list":[]}"#.to_vec(),
            },
            ("GET", "/api/default/dashboards") => EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: br#"{"dashboards":[]}"#.to_vec(),
            },
            ("GET", p) if p.starts_with("/api/default/prometheus/api/v1/query?") => {
                EdgeResponseAction::Reply {
                    status: 200,
                    reason: "OK",
                    headers: vec![],
                    body: br#"{"status":"success","data":{"resultType":"vector","result":[]}}"#
                        .to_vec(),
                }
            }
            ("POST", "/api/default/_search?type=logs") => {
                let body = String::from_utf8_lossy(&req.body);
                if body.contains("FROM daily_q") {
                    EdgeResponseAction::Reply {
                        status: 200,
                        reason: "OK",
                        headers: vec![],
                        body: br#"{"took":1,"total":1,"hits":[{"line":"ok"}]}"#.to_vec(),
                    }
                } else {
                    EdgeResponseAction::Reply {
                        status: 200,
                        reason: "OK",
                        headers: vec![],
                        body: br#"{"took":1,"total":0,"hits":[]}"#.to_vec(),
                    }
                }
            }
            _ => EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"{}".to_vec(),
            },
        }
    }));

    // Reference time: 2026-12-23 04:33:00 UTC (1_798_000_380)
    // - Issue 2001: new & active in 24h (firstSeen 2026-12-22T20:00:00Z, lastSeen 2026-12-23T04:10:00Z)
    // - Issue 2002: old issue, active in 24h (firstSeen 2026-12-10T01:00:00Z, lastSeen 2026-12-22T05:00:00Z)
    // - Issue 2003: carried-over backlog older than 24h (firstSeen 2026-12-01T00:00:00Z, lastSeen 2026-12-22T04:00:00Z)
    let sentry_issues = serde_json::json!([
        {
            "id": "2001",
            "shortId": "HUB-201",
            "title": "New regression within 24h",
            "level": "error",
            "status": "unresolved",
            "count": "3",
            "firstSeen": "2026-12-22T20:00:00Z",
            "lastSeen": "2026-12-23T04:10:00Z"
        },
        {
            "id": "2002",
            "shortId": "HUB-202",
            "title": "Carried-over issue active in 24h",
            "level": "error",
            "status": "unresolved",
            "count": "9",
            "firstSeen": "2026-12-10T01:00:00Z",
            "lastSeen": "2026-12-22T05:00:00Z"
        },
        {
            "id": "2003",
            "shortId": "HUB-203",
            "title": "Stale backlog older than 24h",
            "level": "error",
            "status": "unresolved",
            "count": "4",
            "firstSeen": "2026-12-01T00:00:00Z",
            "lastSeen": "2026-12-22T04:00:00Z"
        }
    ])
    .to_string();
    let sentry_edge = ExternalHttpsEdge::start(Arc::new(move |req, _addr| {
        if req
            .target
            .starts_with("/api/0/projects/demo-org/demo-project/issues/")
        {
            EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: sentry_issues.as_bytes().to_vec(),
            }
        } else if req.target.contains("/events/") {
            EdgeResponseAction::Reply {
                status: 200,
                reason: "OK",
                headers: vec![],
                body: b"[]".to_vec(),
            }
        } else {
            EdgeResponseAction::Reply {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: b"{}".to_vec(),
            }
        }
    }));

    let sentry_tok_file = EdgeTempFile::new_secret("sentry-read-tok", "sntryu_synth_24h_test\n");
    let mut cfg_text = format!(
        r#"
schema = 1
[project]
id = "hub-accuracy"
environment = "prod"
[scrub]
profile = "secrets-default"
[modules.openobserve]
enabled = true
org = "default"
auth_env = "PRISM_ACC_OO_AUTH"
[modules.openobserve.endpoint]
url = "{}"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
[modules.sentry]
enabled = true
mode = "readonly"
[modules.sentry.api]
enabled = true
org = "demo-org"
project = "demo-project"
auth_file_env = "PRISM_ACC_SENTRY_FILE"
ca_cert_file_env = "PRISM_ACC_SENTRY_CA"
[modules.sentry.api.endpoint]
url = "{}"
[modules.alert_bridge]
enabled = true
[modules.alert_bridge.sources.host]
enabled = true
journald = true
ignore_units = ["docker", "docker.service", "networkd-dispatcher", "rsyslog"]
[modules.alert_bridge.sinks.stdout]
enabled = true
"#,
        oo_edge.base_url(),
        sentry_edge.base_url()
    );
    // 7 digest queries must be accepted now that MAX_DIGEST_QUERIES = 12.
    for i in 1..=7 {
        cfg_text.push_str(&format!(
            "\n[[modules.openobserve.digest_queries]]\ntitle = \"Metric {i}\"\nsql = \"SELECT line FROM daily_q{i} WHERE day = '{{yesterday}}'\"\n"
        ));
    }

    let cfg = PrismConfig::parse_toml(&cfg_text).expect("parse config with 7 digest_queries");
    assert_eq!(cfg.modules.openobserve.digest_queries.len(), 7);

    let sentry_tok_path = sentry_tok_file.path.to_string_lossy().into_owned();
    let sentry_ca_path = sentry_edge.ca_cert_path().to_string_lossy().into_owned();
    let env_fn = move |k: &str| match k {
        "PRISM_ACC_OO_AUTH" => Some("reader:synthetic".to_string()),
        "PRISM_ACC_SENTRY_FILE" => Some(sentry_tok_path.clone()),
        "PRISM_ACC_SENTRY_CA" => Some(sentry_ca_path.clone()),
        _ => None,
    };

    let outcome = runtime::try_block_on(run_digest_with_env_async(
        &cfg,
        None,
        false,
        Some(1_798_000_380),
        &env_fn,
    ))
    .expect("runtime")
    .expect("preview digest");

    assert!(!outcome.sent);
    assert!(
        outcome
            .digest
            .text
            .starts_with("<b>Morning digest (2026-12-23 04:33 UTC)</b>"),
        "{}",
        outcome.digest.text
    );
    assert!(
        outcome
            .digest
            .text
            .contains("Sentry: 3 unresolved issues (24h: 1 new, 2 active)"),
        "{}",
        outcome.digest.text
    );
    assert!(!outcome.digest.text.contains('\u{2014}') && !outcome.digest.text.contains('\u{2013}'));
    assert!(outcome.digest.char_count <= TELEGRAM_MAX_MESSAGE_CHARS);

    // Verify OpenObserve received SQL excluding configured ignore_units ONLY on system_logs.
    let search_sqls: Vec<String> = oo_edge
        .recorded()
        .into_iter()
        .filter(|req| req.target == "/api/default/_search?type=logs")
        .filter_map(|req| {
            let v: Value = serde_json::from_slice(&req.body).ok()?;
            v["query"]["sql"].as_str().map(str::to_string)
        })
        .collect();
    let sys_sql = search_sqls
        .iter()
        .find(|s| s.contains("FROM \"system_logs\""))
        .expect("system_logs query recorded");
    assert!(
        sys_sql.contains(
            "AND (service_name IS NULL OR service_name NOT IN ('docker', 'docker.service', 'networkd-dispatcher', 'networkd-dispatcher.service', 'rsyslog', 'rsyslog.service'))"
        ),
        "unexpected system_logs SQL: {sys_sql}"
    );
    let container_sql = search_sqls
        .iter()
        .find(|s| s.contains("FROM \"container_logs\""))
        .expect("container_logs query recorded");
    assert!(
        !container_sql.contains("NOT IN"),
        "container_logs must not exclude systemd ignore_units: {container_sql}"
    );
    let otlp_sql = search_sqls
        .iter()
        .find(|s| s.contains("FROM \"otlp_logs\""))
        .expect("otlp_logs query recorded");
    assert!(
        !otlp_sql.contains("NOT IN"),
        "otlp_logs must not exclude systemd ignore_units: {otlp_sql}"
    );
}
