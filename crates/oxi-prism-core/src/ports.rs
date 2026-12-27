//! Pure async hexagonal port traits implemented by `oxi-prism-adapters`.

use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use crate::deploy_watch::{DeployWatchRequestV2, ResolvedSmokeTarget, SmokeProbeResult};
use crate::openobserve::{
    AlertSummary, DashboardSummary, HealthzResponse, LogSearchRequest, LogSearchResponse,
    OpenObserveError, PromQueryResponse, StreamSummary,
};
use crate::secrets::{SecretError, SecretSource, SecretValue};
use crate::sentry_read::{
    SentryDeployScopeFilter, SentryIssue, SentryIssueEvent, SentryIssuesPage, SentryReadError,
};
use crate::telegram::{TelegramAttemptFailure, TelegramError};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ClockPort: Send + Sync {
    fn now_unix_secs(&self) -> u64;
}

pub trait SecretStorePort: Send + Sync {
    fn lookup_env(&self, name: &str) -> Option<String>;
    fn load_secret(&self, source: &SecretSource) -> Result<SecretValue, SecretError>;
}

pub trait OpenObservePort: Send + Sync {
    fn org(&self) -> &str;
    fn healthz(&self) -> BoxFuture<'_, Result<HealthzResponse, OpenObserveError>>;
    fn list_streams(&self) -> BoxFuture<'_, Result<Vec<StreamSummary>, OpenObserveError>>;
    fn list_alerts(&self) -> BoxFuture<'_, Result<Vec<AlertSummary>, OpenObserveError>>;
    fn list_dashboards(&self) -> BoxFuture<'_, Result<Vec<DashboardSummary>, OpenObserveError>>;
    fn search_logs<'a>(
        &'a self,
        request: &'a LogSearchRequest,
    ) -> BoxFuture<'a, Result<LogSearchResponse, OpenObserveError>>;
    fn query_promql<'a>(
        &'a self,
        query: &'a str,
        timeout_seconds: Option<u64>,
    ) -> BoxFuture<'a, Result<PromQueryResponse, OpenObserveError>>;
    fn ingest_json_array<'a>(
        &'a self,
        stream: &'a str,
        rows: &'a [Value],
    ) -> BoxFuture<'a, Result<Vec<u8>, OpenObserveError>>;
}

pub trait SentryReadPort: Send + Sync {
    fn org(&self) -> &str;
    fn project(&self) -> &str;
    fn list_unresolved_issues(&self) -> BoxFuture<'_, Result<SentryIssuesPage, SentryReadError>>;
    fn list_issue_events<'a>(
        &'a self,
        issue_id: &'a str,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<SentryIssueEvent>, SentryReadError>>;
    fn count_scoped_deploy_events<'a>(
        &'a self,
        filter: &'a SentryDeployScopeFilter,
    ) -> BoxFuture<'a, Result<u64, SentryReadError>>;
}

pub trait SmokeProbePort: Send + Sync {
    fn execute_smoke_probes<'a>(
        &'a self,
        req: &'a DeployWatchRequestV2,
        targets: &'a [ResolvedSmokeTarget],
    ) -> BoxFuture<'a, Vec<SmokeProbeResult>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramSendRequest {
    pub chat_id: String,
    pub message_thread_id: Option<i64>,
    pub parse_mode: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramSendSuccess {
    pub message_id: Option<i64>,
}

pub type TelegramRetryResult = Result<(TelegramSendSuccess, u32), (TelegramError, bool, u32)>;

pub trait TelegramTransportPort: Send + Sync {
    fn send_message<'a>(
        &'a self,
        req: &'a TelegramSendRequest,
    ) -> BoxFuture<'a, Result<TelegramSendSuccess, TelegramAttemptFailure>>;

    fn send_with_retries<'a>(
        &'a self,
        req: &'a TelegramSendRequest,
        max_attempts: u32,
    ) -> BoxFuture<'a, TelegramRetryResult>;
}

pub type PrefetchedSentryIssues = Vec<SentryIssue>;
