//! Hardened async read-only Sentry Cloud API client implementing `SentryReadPort`.
//!
//! Strictly HTTPS-only, dedicated read token (never DSN), bounded Link pagination,
//! and scoped release/environment/service event attribution for deploy-watch v2.

use std::time::Duration;

use futures_util::{Stream, StreamExt, stream};
use oxi_prism_core::config::{
    ConfigError, EndpointConfig, PrismConfig, validate_sentry_https_endpoint,
};
use oxi_prism_core::openobserve::format_scrubbed_excerpt;
use oxi_prism_core::ports::{BoxFuture, SentryReadPort};
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::secrets::SecretError;
use oxi_prism_core::sentry_read::{
    DEFAULT_PAGE_SIZE, DEFAULT_SENTRY_CONNECT_TIMEOUT, MAX_ERROR_EXCERPT_CHARS,
    MAX_ISSUE_EVENTS_LIMIT, MAX_SENTRY_ISSUES, MAX_SENTRY_PAGE_BYTES, MAX_SENTRY_PAGES,
    SentryDeployScopeFilter, SentryIssue, SentryIssueEvent, SentryIssuesPage, SentryRateLimitInfo,
    SentryReadAuth, SentryReadError, count_scoped_deploy_events, decode_sentry_events,
    decode_sentry_issues, parse_sentry_next_link_headers, validate_issue_id,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, LINK, RETRY_AFTER};
use reqwest::{Client, StatusCode};
use url::Url;

use crate::http_client::{
    BoundedReadError, build_hardened_async_client_with_extra_ca_der, read_bounded_response_bytes,
};
use crate::secrets::{load_ca_certs_from_file_env, load_secret_with_env};

const MAX_ERROR_BODY_READ_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct AsyncSentryReadClientConfig {
    pub api_base: EndpointConfig,
    pub org: String,
    pub project: String,
    pub auth: SentryReadAuth,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub max_pages: u32,
    pub page_size: u32,
    pub max_issues: u32,
    pub scrubber: Scrubber,
    pub extra_ca_certs_der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct AsyncSentryReadClient {
    http: Client,
    api_base: Url,
    org: String,
    project: String,
    auth: SentryReadAuth,
    request_timeout: Duration,
    max_response_bytes: usize,
    max_pages: u32,
    page_size: u32,
    max_issues: u32,
    scrubber: Scrubber,
}

struct GetResponseData {
    body: Vec<u8>,
    link_headers: Vec<String>,
    rate_limit: SentryRateLimitInfo,
}

impl AsyncSentryReadClient {
    pub fn new(config: AsyncSentryReadClientConfig) -> Result<Self, SentryReadError> {
        match validate_sentry_https_endpoint("modules.sentry.api.endpoint", &config.api_base) {
            Ok(_) => {}
            Err(ConfigError::SentryHttpsRequired { .. }) => {
                return Err(SentryReadError::HttpsRequired);
            }
            Err(other) => return Err(SentryReadError::InvalidEndpoint(other)),
        }
        if config.connect_timeout.is_zero() || config.request_timeout.is_zero() {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "connect_timeout and request_timeout must be non-zero",
            });
        }
        if config.max_response_bytes == 0 || config.max_response_bytes > MAX_SENTRY_PAGE_BYTES {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "max_response_bytes must be in 1..=4194304",
            });
        }
        if config.page_size == 0 || config.page_size > DEFAULT_PAGE_SIZE {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "page_size must be in 1..=100",
            });
        }
        if config.max_pages == 0 || config.max_pages > MAX_SENTRY_PAGES {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "max_pages must be in 1..=20",
            });
        }
        if config.max_issues == 0 || config.max_issues > MAX_SENTRY_ISSUES {
            return Err(SentryReadError::InvalidConfiguration {
                reason: "max_issues must be in 1..=2000",
            });
        }
        let api_base = Url::parse(config.api_base.url.trim()).map_err(|err| {
            SentryReadError::InvalidEndpoint(ConfigError::InvalidEndpointUrl {
                field: "modules.sentry.api.endpoint".to_string(),
                reason: err.to_string(),
            })
        })?;
        if api_base.scheme() != "https" {
            return Err(SentryReadError::HttpsRequired);
        }

        let http = build_hardened_async_client_with_extra_ca_der(
            config.connect_timeout,
            config.request_timeout,
            &config.extra_ca_certs_der,
        )
        .map_err(|reason| SentryReadError::ClientBuild { reason })?;

        Ok(Self {
            http,
            api_base,
            org: config.org,
            project: config.project,
            auth: config.auth,
            request_timeout: config.request_timeout,
            max_response_bytes: config.max_response_bytes,
            max_pages: config.max_pages,
            page_size: config.page_size,
            max_issues: config.max_issues,
            scrubber: config.scrubber,
        })
    }

    pub fn from_prism_config(config: &PrismConfig) -> Result<Self, SentryReadError> {
        Self::from_prism_config_with_env(config, |name| std::env::var(name).ok())
    }

    pub fn from_prism_config_with_env<F>(
        config: &PrismConfig,
        env_lookup: F,
    ) -> Result<Self, SentryReadError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !config.modules.sentry.enabled || !config.modules.sentry.api.enabled {
            return Err(SentryReadError::ModuleDisabled);
        }
        let api = &config.modules.sentry.api;
        let org = api
            .org
            .clone()
            .ok_or(SentryReadError::InvalidConfiguration {
                reason: "modules.sentry.api.org is required",
            })?;
        let project = api.primary_project().map(str::to_owned).ok_or(
            SentryReadError::InvalidConfiguration {
                reason: "modules.sentry.api.project is required",
            },
        )?;
        let source = api
            .secret_source()?
            .ok_or(SentryReadError::MissingAuthFileEnv)?;
        if let Some(dsn_source) = config.modules.sentry.secret_source()?
            && source.env_var() == dsn_source.env_var()
        {
            return Err(SentryReadError::InvalidEndpoint(
                ConfigError::SentryReadTokenSourceInvalid,
            ));
        }

        let secret = load_secret_with_env(&source, &env_lookup).map_err(|err| match err {
            SecretError::MissingEnvVar { env_var } => {
                SentryReadError::MissingCredentials { env_var }
            }
            other => SentryReadError::Secret(other),
        })?;
        let auth = SentryReadAuth::from_secret(secret.expose())?;
        let extra_ca_certs_der = match api.ca_cert_file_env.as_deref() {
            Some(env_var) => load_ca_certs_from_file_env(env_var, &env_lookup).map_err(|err| {
                SentryReadError::ClientBuild {
                    reason: err.to_string(),
                }
            })?,
            None => Vec::new(),
        };
        let scrubber = config.scrubber().map_err(ConfigError::from)?;
        let api_base = api.effective_endpoint();
        let request_timeout = Duration::from_secs(api.request_timeout_seconds);

        Self::new(AsyncSentryReadClientConfig {
            api_base,
            org,
            project,
            auth,
            connect_timeout: DEFAULT_SENTRY_CONNECT_TIMEOUT.min(request_timeout),
            request_timeout,
            max_response_bytes: api.max_response_bytes,
            max_pages: api.max_pages,
            page_size: api.page_size,
            max_issues: api.max_issues,
            scrubber,
            extra_ca_certs_der,
        })
    }

    /// Share the authenticated pool and bound concurrent reads while retaining config order.
    pub(crate) fn project_issues(
        &self,
        projects: Vec<String>,
    ) -> impl Stream<Item = (Self, Result<SentryIssuesPage, SentryReadError>)> + Unpin {
        stream::iter(projects)
            .map(move |project| async move {
                let client = Self {
                    project,
                    ..self.clone()
                };
                let page = client.list_unresolved_issues().await;
                (client, page)
            })
            .buffered(4)
    }

    fn build_api_url(
        &self,
        segments: &[&str],
        query_pairs: &[(&str, &str)],
    ) -> Result<Url, SentryReadError> {
        let mut url = self.api_base.clone();
        {
            let mut path_segs =
                url.path_segments_mut()
                    .map_err(|_| SentryReadError::InvalidConfiguration {
                        reason: "sentry api_base cannot be a base URL",
                    })?;
            path_segs.pop_if_empty();
            for seg in segments {
                path_segs.push(seg);
            }
            path_segs.push("");
        }
        url.set_query(None);
        if !query_pairs.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query_pairs {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn verify_same_origin_and_path(
        &self,
        expected: &Url,
        candidate: &Url,
    ) -> Result<(), SentryReadError> {
        if candidate.scheme() != "https" {
            return Err(SentryReadError::InvalidNextLink {
                reason: "next link must use https://",
            });
        }
        if candidate.host_str() != expected.host_str()
            || candidate.port_or_known_default() != expected.port_or_known_default()
        {
            return Err(SentryReadError::InvalidNextLink {
                reason: "cross-origin Link pagination URL rejected",
            });
        }
        if candidate.path() != expected.path() {
            return Err(SentryReadError::InvalidNextLink {
                reason: "Link pagination path mismatch rejected",
            });
        }
        Ok(())
    }

    async fn get_bounded(
        &self,
        url: Url,
        endpoint_label: &str,
    ) -> Result<GetResponseData, SentryReadError> {
        let response = self
            .http
            .get(url)
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, format!("Bearer {}", self.auth.token()))
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    SentryReadError::Timeout {
                        endpoint: endpoint_label.to_string(),
                        timeout_ms: self.request_timeout.as_millis() as u64,
                    }
                } else if err.is_redirect() {
                    SentryReadError::RedirectRejected {
                        endpoint: endpoint_label.to_string(),
                        status: err
                            .status()
                            .map(|s| s.as_u16())
                            .unwrap_or(StatusCode::FOUND.as_u16()),
                    }
                } else {
                    SentryReadError::Transport {
                        endpoint: endpoint_label.to_string(),
                        detail: truncate_chars(
                            &self.scrubber.scrub_text(&err.to_string()),
                            MAX_ERROR_EXCERPT_CHARS,
                        ),
                    }
                }
            })?;

        let status = response.status();
        let headers = response.headers().clone();
        let mut rate_limit = parse_rate_limit_headers(&headers);

        if status.is_redirection() {
            return Err(SentryReadError::RedirectRejected {
                endpoint: endpoint_label.to_string(),
                status: status.as_u16(),
            });
        }

        if status == StatusCode::TOO_MANY_REQUESTS {
            rate_limit.rate_limited = true;
            let excerpt = self
                .read_error_excerpt(
                    response,
                    self.max_response_bytes.min(MAX_ERROR_BODY_READ_BYTES),
                )
                .await;
            return Err(SentryReadError::RateLimited {
                endpoint: endpoint_label.to_string(),
                retry_after_secs: rate_limit.retry_after_secs,
                reset_unix_secs: rate_limit.reset_unix_secs,
                excerpt,
            });
        }

        if !status.is_success() {
            let excerpt = self
                .read_error_excerpt(
                    response,
                    self.max_response_bytes.min(MAX_ERROR_BODY_READ_BYTES),
                )
                .await;
            return Err(SentryReadError::HttpStatus {
                endpoint: endpoint_label.to_string(),
                status: status.as_u16(),
                excerpt,
            });
        }

        let mut link_headers = Vec::new();
        for value in headers.get_all(LINK) {
            let text = value
                .to_str()
                .map_err(|_| SentryReadError::InvalidNextLink {
                    reason: "Link header contains non-ASCII bytes",
                })?;
            link_headers.push(text.to_owned());
        }

        let body = read_bounded_response_bytes(response, self.max_response_bytes)
            .await
            .map_err(|err| match err {
                BoundedReadError::TooLarge { limit_bytes } => SentryReadError::ResponseTooLarge {
                    endpoint: endpoint_label.to_string(),
                    limit_bytes,
                },
                BoundedReadError::Timeout => SentryReadError::Timeout {
                    endpoint: endpoint_label.to_string(),
                    timeout_ms: self.request_timeout.as_millis() as u64,
                },
                BoundedReadError::Transport(detail) => SentryReadError::Transport {
                    endpoint: endpoint_label.to_string(),
                    detail: truncate_chars(
                        &self.scrubber.scrub_text(&detail),
                        MAX_ERROR_EXCERPT_CHARS,
                    ),
                },
            })?;

        Ok(GetResponseData {
            body,
            link_headers,
            rate_limit,
        })
    }

    async fn read_error_excerpt(&self, response: reqwest::Response, limit: usize) -> String {
        match read_bounded_response_bytes(response, limit).await {
            Ok(raw) => truncate_chars(
                &format_scrubbed_excerpt(&self.scrubber, &raw),
                MAX_ERROR_EXCERPT_CHARS,
            ),
            Err(BoundedReadError::TooLarge { .. }) => {
                "[error response truncated at cap]".to_string()
            }
            Err(BoundedReadError::Timeout) => "timed out reading error body".to_string(),
            Err(BoundedReadError::Transport(detail)) => {
                truncate_chars(&self.scrubber.scrub_text(&detail), MAX_ERROR_EXCERPT_CHARS)
            }
        }
    }
}

impl SentryReadPort for AsyncSentryReadClient {
    fn org(&self) -> &str {
        &self.org
    }

    fn project(&self) -> &str {
        &self.project
    }

    fn list_unresolved_issues(&self) -> BoxFuture<'_, Result<SentryIssuesPage, SentryReadError>> {
        Box::pin(async move {
            let limit_str = self.page_size.to_string();
            let initial_url = self.build_api_url(
                &["api", "0", "projects", &self.org, &self.project, "issues"],
                &[("query", "is:unresolved"), ("limit", &limit_str)],
            )?;
            let label = format!("GET /api/0/projects/{}/{}/issues/", self.org, self.project);

            let mut next_url = Some(initial_url.clone());
            let mut issues: Vec<SentryIssue> = Vec::new();
            let mut pages_fetched = 0u32;
            let mut bytes_read = 0usize;
            let mut truncated_by_limit = false;
            let mut last_rate_limit = SentryRateLimitInfo::default();

            while let Some(url) = next_url.take() {
                if pages_fetched >= self.max_pages {
                    truncated_by_limit = true;
                    break;
                }
                let resp = self.get_bounded(url, &label).await?;
                pages_fetched += 1;
                bytes_read = bytes_read.saturating_add(resp.body.len());
                last_rate_limit = resp.rate_limit;

                let page_issues = decode_sentry_issues(&resp.body, &self.scrubber, &label)?;
                for issue in page_issues {
                    if issues.len() >= self.max_issues as usize {
                        truncated_by_limit = true;
                        break;
                    }
                    issues.push(issue);
                }
                if truncated_by_limit || last_rate_limit.rate_limited {
                    break;
                }
                if let Some(candidate) =
                    parse_sentry_next_link_headers(resp.link_headers.iter().map(String::as_str))?
                {
                    self.verify_same_origin_and_path(&initial_url, &candidate)?;
                    next_url = Some(candidate);
                }
            }

            Ok(SentryIssuesPage {
                issues,
                pages_fetched,
                bytes_read,
                truncated_by_limit,
                rate_limit: last_rate_limit,
            })
        })
    }

    fn list_issue_events<'a>(
        &'a self,
        issue_id: &'a str,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<SentryIssueEvent>, SentryReadError>> {
        Box::pin(async move {
            validate_issue_id(issue_id)?;
            let capped = limit.clamp(1, MAX_ISSUE_EVENTS_LIMIT).to_string();
            let url = self.build_api_url(
                &["api", "0", "issues", issue_id, "events"],
                &[("limit", &capped)],
            )?;
            let label = format!("GET /api/0/issues/{issue_id}/events/");
            let resp = self.get_bounded(url, &label).await?;
            decode_sentry_events(&resp.body, Some(issue_id), &self.scrubber, &label)
        })
    }

    /// Scoped deploy-watch Sentry error attribution:
    /// Queries project events filtered by release/environment/service/slot/deployment_id and
    /// half-open `[start_unix_secs, end_unix_secs)` instead of unattributed project-wide counts.
    fn count_scoped_deploy_events<'a>(
        &'a self,
        filter: &'a SentryDeployScopeFilter,
    ) -> BoxFuture<'a, Result<u64, SentryReadError>> {
        Box::pin(async move {
            let limit_str = self.page_size.min(100).to_string();
            let query =
                if filter.release_digest == "unspecified" || filter.release_digest.is_empty() {
                    format!("environment:{}", filter.environment)
                } else {
                    format!(
                        "release:{} environment:{}",
                        filter.release_digest, filter.environment
                    )
                };
            let url = self.build_api_url(
                &["api", "0", "projects", &self.org, &self.project, "events"],
                &[("query", &query), ("limit", &limit_str)],
            )?;
            let label = format!("GET /api/0/projects/{}/{}/events/", self.org, self.project);
            let resp = self.get_bounded(url, &label).await?;
            let events = decode_sentry_events(&resp.body, None, &self.scrubber, &label)?;
            Ok(count_scoped_deploy_events(&events, filter))
        })
    }
}

pub fn parse_rate_limit_headers(headers: &HeaderMap) -> SentryRateLimitInfo {
    let parse_u64 = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    };
    let limit = parse_u64("x-sentry-rate-limit-limit");
    let remaining = parse_u64("x-sentry-rate-limit-remaining");
    let reset_unix_secs = parse_u64("x-sentry-rate-limit-reset");
    let retry_after_secs = headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let rate_limited = remaining == Some(0) || retry_after_secs.is_some();
    SentryRateLimitInfo {
        limit,
        remaining,
        reset_unix_secs,
        retry_after_secs,
        rate_limited,
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let prefix: String = text.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}
