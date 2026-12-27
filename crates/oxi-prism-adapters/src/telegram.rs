//! Async `[modules.telegram]` adapter:
//! - `FileTelegramLedger`: durable UTC-day claim/outcome ledger (`pending -> sent | uncertain`)
//!   guarded by `std::fs::File::lock()` (`flock`) and atomic private write/fsync/rename.
//! - `AsyncTelegramClient`: loads `0600` tmpfs `bot_token_file_env` and `chat_id_file_env`,
//!   NEVER leaks bot tokens in URLs/logs/errors, handles HTTP `429` `retry_after` with bounded
//!   backoff, marks ambiguous post-send timeouts as `Uncertain` (no blind duplicate resend!).
//! - `run_digest_async`: side-effect-free `--preview`/`--json` vs atomic ledger-guarded `--send`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::hash::sha256_hex;
use oxi_prism_core::inventory::InventoryDocument;
use oxi_prism_core::openobserve::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT, LogSearchRequest,
};
use oxi_prism_core::ports::{
    BoxFuture, OpenObservePort, TelegramRetryResult, TelegramSendRequest, TelegramSendSuccess,
    TelegramTransportPort,
};
use oxi_prism_core::report::{DigestBlock, ReportOptions};
use oxi_prism_core::scrub::{AllowlistProjection, Scrubber};
use oxi_prism_core::secrets::{SecretSource, SecretValue};
use oxi_prism_core::strict_json::parse_strict_json;
use oxi_prism_core::telegram::{
    DEFAULT_TELEGRAM_LEDGER_PATH, DigestLocale, LedgerClaimOutcome, RenderedTelegramDigest,
    TELEGRAM_LEDGER_SCHEMA_VERSION, TelegramAttemptFailure, TelegramDeliveryState, TelegramError,
    TelegramLedgerDocument, TelegramLedgerKey, TelegramRetryDecision, decide_telegram_retry,
    match_telegram_route, render_morning_digest, sanitize_telegram_endpoint, unix_secs_to_utc_day,
};
use oxi_prism_core::telegram_names::with_names;
use reqwest::header::{CONTENT_TYPE, RETRY_AFTER};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::clock::SystemClock;
use crate::fs::{acquire_exclusive_lock, atomic_write_private};
use crate::http_client::{
    BoundedReadError, build_hardened_async_client_with_extra_ca_der, read_bounded_response_bytes,
};
use crate::openobserve::AsyncOpenObserveClient;
use crate::report::generate_report_with_env_async;
use crate::secrets::{load_ca_certs_from_file_env, load_secret_with_env};

const MAX_TELEGRAM_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_LEDGER_ENTRIES: usize = 180;
const DAY_SECS: u64 = 86_400;

/// File-backed atomic Telegram UTC-day ledger with OS `flock` serialization.
#[derive(Debug, Clone)]
pub struct FileTelegramLedger {
    path: PathBuf,
}

impl FileTelegramLedger {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_path(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    /// Read ledger without creating or modifying any files (used for audit/inspection).
    pub fn load_readonly(&self) -> Result<TelegramLedgerDocument, TelegramError> {
        if !self.path.exists() {
            return Ok(TelegramLedgerDocument::new());
        }
        let meta =
            std::fs::symlink_metadata(&self.path).map_err(|err| TelegramError::LedgerError {
                reason: format!("stat ledger failed: {}", err.kind()),
            })?;
        if meta.file_type().is_symlink() {
            return Err(TelegramError::LedgerError {
                reason: "telegram ledger path must not be a symlink".to_string(),
            });
        }
        let raw =
            std::fs::read_to_string(&self.path).map_err(|err| TelegramError::LedgerError {
                reason: format!("read ledger failed: {}", err.kind()),
            })?;
        let val = parse_strict_json(&raw).map_err(|err| TelegramError::LedgerError {
            reason: format!("invalid ledger JSON: {err}"),
        })?;
        serde_json::from_value(val).map_err(|err| TelegramError::LedgerError {
            reason: format!("decode ledger failed: {err}"),
        })
    }

    /// Atomically acquire lock, reconcile any stale `Pending` entries from a prior crash into
    /// `Uncertain`, claim the key (`Pending`), and persist BEFORE any network send!
    pub fn claim_and_persist(
        &self,
        key: TelegramLedgerKey,
        now_unix_secs: u64,
        enforce_single_per_day: bool,
    ) -> Result<LedgerClaimOutcome, TelegramError> {
        let _lock = acquire_exclusive_lock(&self.lock_path()).map_err(|err| {
            TelegramError::LedgerError {
                reason: err.to_string(),
            }
        })?;
        let mut doc = self.load_readonly()?;
        let reconciled = doc.reconcile_stale_pending(now_unix_secs);
        let outcome = doc.claim_delivery(key, now_unix_secs, enforce_single_per_day);
        if reconciled > 0
            || matches!(
                outcome,
                LedgerClaimOutcome::Claimed(_) | LedgerClaimOutcome::RequiresReconciliation(_)
            )
        {
            doc.schema = TELEGRAM_LEDGER_SCHEMA_VERSION;
            doc.prune_old_entries(MAX_LEDGER_ENTRIES);
            let bytes =
                serde_json::to_vec_pretty(&doc).map_err(|err| TelegramError::LedgerError {
                    reason: err.to_string(),
                })?;
            atomic_write_private(&self.path, &bytes).map_err(|err| TelegramError::LedgerError {
                reason: err.to_string(),
            })?;
        }
        Ok(outcome)
    }

    pub fn record_sent(
        &self,
        key: &TelegramLedgerKey,
        message_id: Option<i64>,
        attempts: u32,
        now_unix_secs: u64,
    ) -> Result<(), TelegramError> {
        let _lock = acquire_exclusive_lock(&self.lock_path()).map_err(|err| {
            TelegramError::LedgerError {
                reason: err.to_string(),
            }
        })?;
        let mut doc = self.load_readonly()?;
        doc.mark_sent(key, message_id, attempts, now_unix_secs);
        doc.prune_old_entries(MAX_LEDGER_ENTRIES);
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })?;
        atomic_write_private(&self.path, &bytes).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })
    }

    pub fn record_uncertain(
        &self,
        key: &TelegramLedgerKey,
        reason: String,
        attempts: u32,
        now_unix_secs: u64,
    ) -> Result<(), TelegramError> {
        let _lock = acquire_exclusive_lock(&self.lock_path()).map_err(|err| {
            TelegramError::LedgerError {
                reason: err.to_string(),
            }
        })?;
        let mut doc = self.load_readonly()?;
        doc.mark_uncertain(key, reason, attempts, now_unix_secs);
        doc.prune_old_entries(MAX_LEDGER_ENTRIES);
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })?;
        atomic_write_private(&self.path, &bytes).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })
    }

    pub fn release_definitive_failure(&self, key: &TelegramLedgerKey) -> Result<(), TelegramError> {
        let _lock = acquire_exclusive_lock(&self.lock_path()).map_err(|err| {
            TelegramError::LedgerError {
                reason: err.to_string(),
            }
        })?;
        let mut doc = self.load_readonly()?;
        doc.release_definitive_failure(key);
        let bytes = serde_json::to_vec_pretty(&doc).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })?;
        atomic_write_private(&self.path, &bytes).map_err(|err| TelegramError::LedgerError {
            reason: err.to_string(),
        })
    }
    pub async fn claim_and_persist_async(
        &self,
        key: TelegramLedgerKey,
        now_unix_secs: u64,
        enforce_single_per_day: bool,
    ) -> Result<LedgerClaimOutcome, TelegramError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.claim_and_persist(key, now_unix_secs, enforce_single_per_day)
        })
        .await
        .map_err(|err| TelegramError::LedgerError {
            reason: format!("ledger claim worker failed: {err}"),
        })?
    }

    pub async fn record_sent_async(
        &self,
        key: TelegramLedgerKey,
        message_id: Option<i64>,
        attempts: u32,
        now_unix_secs: u64,
    ) -> Result<(), TelegramError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.record_sent(&key, message_id, attempts, now_unix_secs)
        })
        .await
        .map_err(|err| TelegramError::LedgerError {
            reason: format!("ledger record_sent worker failed: {err}"),
        })?
    }

    pub async fn record_uncertain_async(
        &self,
        key: TelegramLedgerKey,
        reason: String,
        attempts: u32,
        now_unix_secs: u64,
    ) -> Result<(), TelegramError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || {
            this.record_uncertain(&key, reason, attempts, now_unix_secs)
        })
        .await
        .map_err(|err| TelegramError::LedgerError {
            reason: format!("ledger record_uncertain worker failed: {err}"),
        })?
    }

    pub async fn release_definitive_failure_async(
        &self,
        key: TelegramLedgerKey,
    ) -> Result<(), TelegramError> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.release_definitive_failure(&key))
            .await
            .map_err(|err| TelegramError::LedgerError {
                reason: format!("ledger release worker failed: {err}"),
            })?
    }
}

/// Hardened async Telegram Bot API client.
///
/// Redacts the bot token in `Debug` output and sanitizes every error/diagnostic string so the
/// bot token can NEVER leak in URLs, logs, or JSON outputs.
pub struct AsyncTelegramClient {
    http: Client,
    api_base: String,
    bot_token: SecretValue,
    chat_id: String,
    scrubber: Scrubber,
}

impl fmt::Debug for AsyncTelegramClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncTelegramClient")
            .field(
                "endpoint",
                &sanitize_telegram_endpoint(&self.api_base, "sendMessage"),
            )
            .field("bot_token", &"[REDACTED]")
            .finish()
    }
}

impl AsyncTelegramClient {
    pub fn from_prism_config_with_env<F>(
        config: &PrismConfig,
        env_lookup: F,
    ) -> Result<Self, TelegramError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let tg = &config.modules.telegram;
        if !tg.is_enabled() {
            return Err(TelegramError::ModuleDisabled);
        }
        let bot_env =
            tg.bot_token_file_env
                .as_deref()
                .ok_or_else(|| TelegramError::InvalidConfig {
                    reason: "modules.telegram.bot_token_file_env is required".to_string(),
                })?;
        let chat_env =
            tg.chat_id_file_env
                .as_deref()
                .ok_or_else(|| TelegramError::InvalidConfig {
                    reason: "modules.telegram.chat_id_file_env is required".to_string(),
                })?;

        let bot_token = load_secret_with_env(
            &SecretSource::FilePathEnvVar(bot_env.to_string()),
            &env_lookup,
        )
        .map_err(|err| TelegramError::InvalidConfig {
            reason: err.to_string(),
        })?;
        let chat_id_secret = load_secret_with_env(
            &SecretSource::FilePathEnvVar(chat_env.to_string()),
            &env_lookup,
        )
        .map_err(|err| TelegramError::InvalidConfig {
            reason: err.to_string(),
        })?;
        let extra_ca = match tg.ca_cert_file_env.as_deref() {
            Some(env_var) => load_ca_certs_from_file_env(env_var, &env_lookup).map_err(|err| {
                TelegramError::InvalidConfig {
                    reason: err.to_string(),
                }
            })?,
            None => Vec::new(),
        };
        let scrubber = config
            .scrubber()
            .map_err(|err| TelegramError::InvalidConfig {
                reason: err.to_string(),
            })?;
        let timeout = Duration::from_secs(tg.request_timeout_seconds);
        let http = build_hardened_async_client_with_extra_ca_der(
            timeout.min(Duration::from_secs(5)),
            timeout,
            &extra_ca,
        )
        .map_err(|reason| TelegramError::Transport { reason })?;

        Ok(Self {
            http,
            api_base: tg
                .effective_api_endpoint()
                .url
                .trim()
                .trim_end_matches('/')
                .to_string(),
            bot_token,
            chat_id: chat_id_secret.expose().trim().to_string(),
            scrubber,
        })
    }

    pub fn chat_id(&self) -> &str {
        &self.chat_id
    }

    /// Opaque hash of destination chat ID used as the ledger destination key (never stores raw chat_id in logs).
    pub fn destination_key(&self) -> String {
        format!("chat:{}", &sha256_hex(self.chat_id.as_bytes())[..16])
    }

    fn sanitize(&self, raw: &str) -> String {
        let without_token = raw.replace(self.bot_token.expose(), "[REDACTED_TOKEN]");
        self.scrubber.scrub_text(&without_token)
    }
}

impl TelegramTransportPort for AsyncTelegramClient {
    fn send_message<'a>(
        &'a self,
        req: &'a TelegramSendRequest,
    ) -> BoxFuture<'a, Result<TelegramSendSuccess, TelegramAttemptFailure>> {
        Box::pin(async move {
            let endpoint_sanitized = sanitize_telegram_endpoint(&self.api_base, "sendMessage");
            let real_url = format!(
                "{}/bot{}/sendMessage",
                self.api_base,
                self.bot_token.expose()
            );

            let mut payload = json!({
                "chat_id": req.chat_id,
                "text": req.text,
                "parse_mode": req.parse_mode,
                "disable_web_page_preview": true,
            });
            if let Some(thread_id) = req.message_thread_id
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("message_thread_id".to_string(), Value::from(thread_id));
            }

            let response = match self
                .http
                .post(&real_url)
                .header(CONTENT_TYPE, "application/json")
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    let safe = self.sanitize(&err.to_string());
                    if err.is_connect() {
                        return Err(TelegramAttemptFailure::DefinitiveRetryable {
                            detail: format!("connect failed to {endpoint_sanitized}: {safe}"),
                        });
                    }
                    // Timeout or drop after connection/request submission is ambiguous!
                    return Err(TelegramAttemptFailure::AmbiguousPostSend {
                        detail: format!(
                            "ambiguous post-send error on {endpoint_sanitized}: {safe}"
                        ),
                    });
                }
            };

            let status = response.status();
            let retry_after_hdr = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok());

            let body =
                match read_bounded_response_bytes(response, MAX_TELEGRAM_RESPONSE_BYTES).await {
                    Ok(b) => b,
                    Err(BoundedReadError::Timeout) => {
                        return Err(TelegramAttemptFailure::AmbiguousPostSend {
                            detail: format!("timed out reading response from {endpoint_sanitized}"),
                        });
                    }
                    Err(err) => {
                        return Err(TelegramAttemptFailure::AmbiguousPostSend {
                            detail: format!("response read error on {endpoint_sanitized}: {err:?}"),
                        });
                    }
                };

            if status == StatusCode::TOO_MANY_REQUESTS {
                let body_retry_after = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("parameters")?.get("retry_after")?.as_u64());
                return Err(TelegramAttemptFailure::RateLimited {
                    retry_after_secs: body_retry_after.or(retry_after_hdr),
                });
            }

            if status.is_server_error() {
                let safe = self.sanitize(&String::from_utf8_lossy(&body));
                return Err(TelegramAttemptFailure::DefinitiveRetryable {
                    detail: format!("HTTP {} from {endpoint_sanitized}: {safe}", status.as_u16()),
                });
            }

            if !status.is_success() {
                let safe = self.sanitize(&String::from_utf8_lossy(&body));
                return Err(TelegramAttemptFailure::DefinitiveNonRetryable {
                    status: status.as_u16(),
                    detail: format!("{endpoint_sanitized}: {safe}"),
                });
            }

            let parsed: Value = serde_json::from_slice(&body).map_err(|err| {
                TelegramAttemptFailure::AmbiguousPostSend {
                    detail: format!(
                        "HTTP 200 but malformed JSON response from {endpoint_sanitized}: {}",
                        self.sanitize(&err.to_string())
                    ),
                }
            })?;
            if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
                let desc = parsed
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown telegram API error");
                return Err(TelegramAttemptFailure::DefinitiveNonRetryable {
                    status: status.as_u16(),
                    detail: self.sanitize(desc),
                });
            }

            let message_id = parsed
                .get("result")
                .and_then(|r| r.get("message_id"))
                .and_then(Value::as_i64);
            Ok(TelegramSendSuccess { message_id })
        })
    }

    fn send_with_retries<'a>(
        &'a self,
        req: &'a TelegramSendRequest,
        max_attempts: u32,
    ) -> BoxFuture<'a, TelegramRetryResult> {
        Box::pin(async move {
            let cap = max_attempts.clamp(1, 5);
            for attempt in 1..=cap {
                match self.send_message(req).await {
                    Ok(ok) => return Ok((ok, attempt)),
                    Err(failure) => match decide_telegram_retry(attempt, cap, &failure) {
                        TelegramRetryDecision::RetryAfterMs(delay_ms) => {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        TelegramRetryDecision::MarkUncertain(reason) => {
                            return Err((
                                TelegramError::Transport {
                                    reason: self.sanitize(&reason),
                                },
                                true,
                                attempt,
                            ));
                        }
                        TelegramRetryDecision::FailDefinitive(reason) => {
                            return Err((
                                TelegramError::Transport {
                                    reason: self.sanitize(&reason),
                                },
                                false,
                                attempt,
                            ));
                        }
                    },
                }
            }
            Err((
                TelegramError::Transport {
                    reason: "telegram send attempts exhausted".to_string(),
                },
                false,
                cap,
            ))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestCommandOutcome {
    pub schema: u32,
    pub mode: String,
    pub action: String,
    pub sent: bool,
    pub deduplicated: bool,
    pub state: Option<TelegramDeliveryState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram_message_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub digest: RenderedTelegramDigest,
}

#[derive(Default)]
struct OwnLines {
    warnings: Vec<String>,
    blocks: Vec<DigestBlock>,
    lines: Vec<String>,
}

/// Asks every configured query for its record. A query that fails says so in the digest and never
/// stops it. A warning that finds nothing is left out.
async fn digest_lines<F>(
    config: &PrismConfig,
    now: u64,
    locale: DigestLocale,
    env_lookup: &F,
) -> OwnLines
where
    F: Fn(&str) -> Option<String>,
{
    let t = locale.strings();
    let queries = &config.modules.openobserve.digest_queries;
    if queries.is_empty() || !config.modules.openobserve.enabled {
        return OwnLines::default();
    }
    let client = AsyncOpenObserveClient::from_prism_config_with_timeouts_and_env(
        config,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_REQUEST_TIMEOUT,
        env_lookup,
    );
    let yesterday = unix_secs_to_utc_day(now.saturating_sub(DAY_SECS));
    let micros = |secs: u64| i64::try_from(secs.saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    let mut own = OwnLines::default();
    for query in queries {
        let request = LogSearchRequest {
            sql: query.sql.replace("{yesterday}", &yesterday),
            start_time: micros(now.saturating_sub(2 * DAY_SECS)),
            end_time: micros(now),
            from: 0,
            size: 1,
        };
        let found = match &client {
            Ok(client) => client.search_logs(&request).await.ok(),
            Err(_) => None,
        };
        let line = found
            .as_ref()
            .and_then(|answer| answer.hits.first()?.get("line")?.as_str());
        let text = |line: &str| format!("{}: {line}", query.title);
        match (query.warning, line) {
            (true, Some(line)) => own.warnings.push(text(line)),
            (true, None) if found.is_none() => own.warnings.push(text(&t.query_check_failed)),
            (true, None) => {}
            (false, line) if query.block => own.blocks.push(DigestBlock {
                title: query.title.clone(),
                lines: line
                    .unwrap_or(&t.no_data)
                    .lines()
                    .map(str::to_owned)
                    .collect(),
            }),
            (false, line) => own.lines.push(text(line.unwrap_or(&t.no_data))),
        }
    }
    own
}

/// Run `oxi-prism digest [--preview|--send]`:
/// - `send == false` (`--preview` or `--json` alone): strictly side-effect-free! Zero Telegram HTTP
///   calls, zero ledger file reads/writes, zero retention mutation!
/// - `send == true`: enforces `[modules.telegram]` enabled, atomic UTC-day claim/persist BEFORE send,
///   retries only definitive failures (including HTTP 429), marks post-send crashes/timeouts `Uncertain`.
pub async fn run_digest_with_env_async<F>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    send: bool,
    now_override: Option<u64>,
    env_lookup: F,
) -> Result<DigestCommandOutcome, TelegramError>
where
    F: Fn(&str) -> Option<String>,
{
    let scrubber = config
        .scrubber()
        .map_err(|err| TelegramError::InvalidConfig {
            reason: err.to_string(),
        })?;
    let now = now_override.unwrap_or_else(SystemClock::current_unix_secs);
    let utc_day = unix_secs_to_utc_day(now);
    let perimeter = config.project.perimeter.label();

    let report_opts = ReportOptions {
        reference_time_unix_secs: Some(now as i64),
        ..Default::default()
    };
    let mut report =
        generate_report_with_env_async(config, inventory, &[], &report_opts, &env_lookup)
            .await
            .map_err(|err| TelegramError::Transport {
                reason: scrubber.scrub_text(&err.to_string()),
            })?;

    let locale = config.modules.telegram.locale;
    let own = digest_lines(config, now, locale, &env_lookup).await;
    report.openobserve.digest_warnings = own.warnings;
    report.openobserve.digest_blocks = own.blocks;
    report.openobserve.digest_lines = own.lines;

    let digest = render_morning_digest(
        &report,
        &perimeter,
        &utc_day,
        locale,
        &scrubber,
        &AllowlistProjection::technical_default(),
    );
    let names = &config.modules.telegram.names;
    let digest = if names.is_empty() {
        digest
    } else {
        with_names(digest, &report, names, locale, &scrubber)
    };

    if !send {
        // Strictly side-effect-free preview: ZERO sends, ZERO ledger mutation, ZERO retention mutation!
        return Ok(DigestCommandOutcome {
            schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
            mode: config.modules.telegram.mode.as_str().to_string(),
            action: "preview".to_string(),
            sent: false,
            deduplicated: false,
            state: None,
            telegram_message_id: None,
            detail: Some(
                "preview mode: zero network delivery and zero ledger mutation".to_string(),
            ),
            digest,
        });
    }

    if !config.modules.telegram.is_enabled() {
        return Err(TelegramError::ModuleDisabled);
    }

    let client = AsyncTelegramClient::from_prism_config_with_env(config, &env_lookup)?;
    let ledger_path = config
        .modules
        .telegram
        .ledger_path
        .as_deref()
        .unwrap_or(DEFAULT_TELEGRAM_LEDGER_PATH);
    let ledger = FileTelegramLedger::new(ledger_path);

    let resolved_topic = match_telegram_route(
        &config.modules.telegram.routes,
        &config.project.id,
        &config.project.environment,
        "info",
    )
    .and_then(|r| r.message_thread_id);

    let key = TelegramLedgerKey {
        perimeter: perimeter.clone(),
        utc_day: utc_day.clone(),
        destination: client.destination_key(),
        topic: resolved_topic,
        content_digest: digest.content_digest.clone(),
    };

    match ledger.claim_and_persist_async(key.clone(), now, true).await? {
        LedgerClaimOutcome::AlreadySent(existing) => Ok(DigestCommandOutcome {
            schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
            mode: config.modules.telegram.mode.as_str().to_string(),
            action: "send".to_string(),
            sent: false,
            deduplicated: true,
            state: Some(TelegramDeliveryState::Sent),
            telegram_message_id: existing.telegram_message_id,
            detail: Some(format!(
                "digest for UTC day {utc_day} already confirmed sent; skipped duplicate"
            )),
            digest,
        }),
        LedgerClaimOutcome::RequiresReconciliation(existing) => Ok(DigestCommandOutcome {
            schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
            mode: config.modules.telegram.mode.as_str().to_string(),
            action: "send".to_string(),
            sent: false,
            deduplicated: true,
            state: Some(TelegramDeliveryState::Uncertain),
            telegram_message_id: existing.telegram_message_id,
            detail: Some(
                existing.last_error.unwrap_or_else(|| {
                    "previous digest delivery is uncertain; manual reconciliation required before resend"
                        .to_string()
                }),
            ),
            digest,
        }),
        LedgerClaimOutcome::Claimed(_) => {
            let send_req = TelegramSendRequest {
                chat_id: client.chat_id().to_string(),
                message_thread_id: resolved_topic,
                parse_mode: digest.parse_mode.clone(),
                text: digest.text.clone(),
            };
            match client
                .send_with_retries(&send_req, config.modules.telegram.max_attempts)
                .await
            {
                Ok((ok, attempts)) => {
                    ledger
                        .record_sent_async(key.clone(), ok.message_id, attempts, now)
                        .await?;
                    Ok(DigestCommandOutcome {
                        schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
                        mode: config.modules.telegram.mode.as_str().to_string(),
                        action: "send".to_string(),
                        sent: true,
                        deduplicated: false,
                        state: Some(TelegramDeliveryState::Sent),
                        telegram_message_id: ok.message_id,
                        detail: None,
                        digest,
                    })
                }
                Err((err, true, attempts)) => {
                    // Ambiguous post-send failure -> mark Uncertain (NEVER blindly retry!).
                    let safe_err = scrubber.scrub_text(&err.to_string());
                    ledger
                        .record_uncertain_async(key.clone(), safe_err.clone(), attempts, now)
                        .await?;
                    Ok(DigestCommandOutcome {
                        schema: TELEGRAM_LEDGER_SCHEMA_VERSION,
                        mode: config.modules.telegram.mode.as_str().to_string(),
                        action: "send".to_string(),
                        sent: false,
                        deduplicated: false,
                        state: Some(TelegramDeliveryState::Uncertain),
                        telegram_message_id: None,
                        detail: Some(safe_err),
                        digest,
                    })
                }
                Err((err, false, _attempts)) => {
                    // Definitive pre-send failure -> release Pending claim so a later scheduled run can succeed.
                    ledger.release_definitive_failure_async(key.clone()).await?;
                    Err(err)
                }
            }
        }
    }
}
