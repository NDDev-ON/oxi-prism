//! Hardened async OpenObserve HTTP client implementing `OpenObservePort`.

use std::time::Duration;

use oxi_prism_core::config::{EndpointConfig, PrismConfig, validate_endpoint};
use oxi_prism_core::openobserve::{
    AlertSummary, DEFAULT_CONNECT_TIMEOUT, DEFAULT_OPENOBSERVE_ORG, DEFAULT_PROMQL_TIMEOUT_SECONDS,
    DEFAULT_REQUEST_TIMEOUT, DashboardSummary, HealthzResponse, LogSearchRequest,
    LogSearchResponse, MAX_RESPONSE_BYTES, OPENOBSERVE_ERR_SEARCH_STREAM_NOT_FOUND,
    OpenObserveAuth, OpenObserveError, PromQueryResponse, StreamSummary, decode_alerts_response,
    decode_dashboards_response, decode_healthz_response, decode_log_search_response,
    decode_prom_query_response, decode_streams_response, format_scrubbed_excerpt,
    parse_openobserve_stream_not_found_bytes,
};
use oxi_prism_core::ports::{BoxFuture, OpenObservePort};
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::secrets::SecretError;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::Value;
use url::Url;

use crate::http_client::{
    BoundedReadError, CaTrustMode, build_hardened_async_client_with_ca_trust,
    read_bounded_response_bytes,
};
use crate::secrets::{
    load_ca_certs_from_file_env, load_ca_certs_from_process_env, load_secret_with_env,
};

const MAX_ERROR_BODY_READ_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct AsyncOpenObserveClientConfig {
    pub endpoint: EndpointConfig,
    pub org: String,
    pub auth: OpenObserveAuth,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
    pub scrubber: Scrubber,
    pub ca_trust: CaTrustMode,
}

impl AsyncOpenObserveClientConfig {
    pub fn new(endpoint: EndpointConfig, scrubber: Scrubber) -> Self {
        Self {
            endpoint,
            org: DEFAULT_OPENOBSERVE_ORG.to_string(),
            auth: OpenObserveAuth::None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BYTES,
            scrubber,
            ca_trust: CaTrustMode::WebPkiDefault,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AsyncOpenObserveClient {
    http: Client,
    base_url: Url,
    org: String,
    auth: OpenObserveAuth,
    request_timeout: Duration,
    max_response_bytes: usize,
    scrubber: Scrubber,
}

impl AsyncOpenObserveClient {
    pub fn new(cfg: AsyncOpenObserveClientConfig) -> Result<Self, OpenObserveError> {
        let _ = validate_endpoint("modules.openobserve.endpoint", &cfg.endpoint)?;
        if cfg.org.trim().is_empty() || cfg.org.contains('/') || cfg.org.contains("..") {
            return Err(OpenObserveError::InvalidOrg { org: cfg.org });
        }
        if cfg.connect_timeout.is_zero() || cfg.request_timeout.is_zero() {
            return Err(OpenObserveError::InvalidTimeout {
                reason: "connect_timeout and request_timeout must be non-zero",
            });
        }
        if cfg.max_response_bytes == 0 || cfg.max_response_bytes > MAX_RESPONSE_BYTES {
            return Err(OpenObserveError::InvalidResponseLimit {
                limit: cfg.max_response_bytes,
                max: MAX_RESPONSE_BYTES,
            });
        }
        let base_url = Url::parse(cfg.endpoint.url.trim()).map_err(|err| {
            OpenObserveError::InvalidEndpoint(
                oxi_prism_core::config::ConfigError::InvalidEndpointUrl {
                    field: "modules.openobserve.endpoint".to_string(),
                    reason: err.to_string(),
                },
            )
        })?;
        let http = build_hardened_async_client_with_ca_trust(
            cfg.connect_timeout,
            cfg.request_timeout,
            &cfg.ca_trust,
        )
        .map_err(|reason| OpenObserveError::ClientBuild { reason })?;
        Ok(Self {
            http,
            base_url,
            org: cfg.org,
            auth: cfg.auth,
            request_timeout: cfg.request_timeout,
            max_response_bytes: cfg.max_response_bytes,
            scrubber: cfg.scrubber,
        })
    }

    pub fn from_prism_config(config: &PrismConfig) -> Result<Self, OpenObserveError> {
        if !config.modules.openobserve.enabled {
            return Err(OpenObserveError::ModuleDisabled);
        }
        let ca_trust = match config.modules.openobserve.ca_cert_file_env.as_deref() {
            Some(env_var) => CaTrustMode::CustomCaOnly(load_ca_certs_from_process_env(env_var)?),
            None => CaTrustMode::WebPkiDefault,
        };
        Self::build_from_prism_config(
            config,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_REQUEST_TIMEOUT,
            |k| std::env::var(k).ok(),
            ca_trust,
        )
    }

    pub fn from_prism_config_with_timeouts_and_env<F>(
        config: &PrismConfig,
        connect_timeout: Duration,
        request_timeout: Duration,
        env_lookup: F,
    ) -> Result<Self, OpenObserveError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !config.modules.openobserve.enabled {
            return Err(OpenObserveError::ModuleDisabled);
        }
        let ca_trust = match config.modules.openobserve.ca_cert_file_env.as_deref() {
            Some(env_var) => {
                CaTrustMode::CustomCaOnly(load_ca_certs_from_file_env(env_var, &env_lookup)?)
            }
            None => CaTrustMode::WebPkiDefault,
        };
        Self::build_from_prism_config(
            config,
            connect_timeout,
            request_timeout,
            env_lookup,
            ca_trust,
        )
    }

    fn build_from_prism_config<F>(
        config: &PrismConfig,
        connect_timeout: Duration,
        request_timeout: Duration,
        env_lookup: F,
        ca_trust: CaTrustMode,
    ) -> Result<Self, OpenObserveError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !config.modules.openobserve.enabled {
            return Err(OpenObserveError::ModuleDisabled);
        }
        let endpoint = config
            .modules
            .openobserve
            .endpoint
            .clone()
            .ok_or(OpenObserveError::MissingEndpoint)?;
        let org = config
            .modules
            .openobserve
            .org
            .clone()
            .unwrap_or_else(|| DEFAULT_OPENOBSERVE_ORG.to_string());
        let auth = match config.modules.openobserve.secret_source()? {
            Some(source) => {
                let secret =
                    load_secret_with_env(&source, &env_lookup).map_err(|err| match err {
                        SecretError::MissingEnvVar { env_var } => {
                            OpenObserveError::MissingCredentials { env_var }
                        }
                        other => OpenObserveError::Secret(other),
                    })?;
                OpenObserveAuth::from_env_value(secret.expose())?
            }
            None => OpenObserveAuth::None,
        };
        let scrubber = config
            .scrubber()
            .map_err(oxi_prism_core::config::ConfigError::from)?;
        Self::new(AsyncOpenObserveClientConfig {
            endpoint,
            org,
            auth,
            connect_timeout: connect_timeout.min(request_timeout),
            request_timeout,
            max_response_bytes: MAX_RESPONSE_BYTES,
            scrubber,
            ca_trust,
        })
    }

    pub fn from_write_sink_config<F>(
        config: &PrismConfig,
        timeout: Duration,
        env_lookup: F,
    ) -> Result<Self, OpenObserveError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !config.modules.openobserve.enabled {
            return Err(OpenObserveError::ModuleDisabled);
        }
        let endpoint = config
            .modules
            .openobserve
            .endpoint
            .clone()
            .ok_or(OpenObserveError::MissingEndpoint)?;
        let org = config
            .modules
            .openobserve
            .org
            .clone()
            .unwrap_or_else(|| DEFAULT_OPENOBSERVE_ORG.to_string());
        let source = config
            .modules
            .alert_bridge
            .sinks
            .openobserve
            .secret_source()?
            .ok_or(OpenObserveError::InvalidCredentials {
                reason: "alert_bridge.sinks.openobserve credentials are required",
            })?;
        let secret = load_secret_with_env(&source, &env_lookup).map_err(|err| match err {
            SecretError::MissingEnvVar { env_var } => {
                OpenObserveError::MissingCredentials { env_var }
            }
            other => OpenObserveError::Secret(other),
        })?;
        let auth = OpenObserveAuth::from_env_value(secret.expose())?;
        let ca_trust = match config.modules.openobserve.ca_cert_file_env.as_deref() {
            Some(env_var) => {
                CaTrustMode::CustomCaOnly(load_ca_certs_from_file_env(env_var, &env_lookup)?)
            }
            None => CaTrustMode::WebPkiDefault,
        };
        let scrubber = config
            .scrubber()
            .map_err(oxi_prism_core::config::ConfigError::from)?;
        Self::new(AsyncOpenObserveClientConfig {
            endpoint,
            org,
            auth,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT.min(timeout),
            request_timeout: timeout,
            max_response_bytes: MAX_RESPONSE_BYTES,
            scrubber,
            ca_trust,
        })
    }

    fn apply_auth(&self, builder: RequestBuilder) -> RequestBuilder {
        match &self.auth {
            OpenObserveAuth::None => builder,
            OpenObserveAuth::Basic { username, password } => {
                builder.basic_auth(username, Some(password))
            }
            OpenObserveAuth::Bearer(token) => builder.bearer_auth(token),
            OpenObserveAuth::RawHeader(header) => builder.header(AUTHORIZATION, header),
        }
    }

    fn endpoint_url(
        &self,
        relative_path: &str,
        query_pairs: &[(&str, &str)],
    ) -> Result<Url, OpenObserveError> {
        let mut url = self.base_url.clone();
        let base_path = url.path().trim_end_matches('/');
        url.set_path(&format!("{base_path}{relative_path}"));
        url.set_query(None);
        if !query_pairs.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query_pairs {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn send_and_read(
        &self,
        builder: RequestBuilder,
        endpoint_label: &str,
        classify_stream_not_found: bool,
    ) -> Result<Vec<u8>, OpenObserveError> {
        let request = self.apply_auth(builder.header(ACCEPT, "application/json"));
        let response = request
            .send()
            .await
            .map_err(|err| self.classify_reqwest_error(endpoint_label, &err))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(OpenObserveError::RedirectRejected {
                endpoint: endpoint_label.to_string(),
                status: status.as_u16(),
            });
        }

        if !status.is_success() {
            let err_limit = self.max_response_bytes.min(MAX_ERROR_BODY_READ_BYTES);
            let excerpt = match read_bounded_response_bytes(response, err_limit).await {
                Ok(raw) => {
                    let excerpt = format_scrubbed_excerpt(&self.scrubber, &raw);
                    if classify_stream_not_found
                        && matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND)
                        && let Some(stream) =
                            parse_openobserve_stream_not_found_bytes(&raw, &self.scrubber)
                    {
                        return Err(OpenObserveError::SearchStreamNotFound {
                            endpoint: endpoint_label.to_string(),
                            status: status.as_u16(),
                            code: OPENOBSERVE_ERR_SEARCH_STREAM_NOT_FOUND,
                            stream,
                            excerpt,
                        });
                    }
                    excerpt
                }
                Err(BoundedReadError::TooLarge { .. }) => {
                    "[error response truncated at cap]".to_string()
                }
                Err(BoundedReadError::Timeout) => "timed out reading error body".to_string(),
                Err(BoundedReadError::Transport(detail)) => self.scrubber.scrub_text(&detail),
            };
            return Err(OpenObserveError::HttpStatus {
                endpoint: endpoint_label.to_string(),
                status: status.as_u16(),
                excerpt,
            });
        }

        read_bounded_response_bytes(response, self.max_response_bytes)
            .await
            .map_err(|err| match err {
                BoundedReadError::TooLarge { limit_bytes } => OpenObserveError::ResponseTooLarge {
                    endpoint: endpoint_label.to_string(),
                    limit_bytes,
                },
                BoundedReadError::Timeout => OpenObserveError::Timeout {
                    endpoint: endpoint_label.to_string(),
                    timeout_ms: self.request_timeout.as_millis() as u64,
                },
                BoundedReadError::Transport(detail) => OpenObserveError::Transport {
                    endpoint: endpoint_label.to_string(),
                    detail: self.scrubber.scrub_text(&detail),
                },
            })
    }

    fn classify_reqwest_error(
        &self,
        endpoint_label: &str,
        err: &reqwest::Error,
    ) -> OpenObserveError {
        if err.is_timeout() {
            return OpenObserveError::Timeout {
                endpoint: endpoint_label.to_string(),
                timeout_ms: self.request_timeout.as_millis() as u64,
            };
        }
        if err.is_redirect() {
            return OpenObserveError::RedirectRejected {
                endpoint: endpoint_label.to_string(),
                status: err
                    .status()
                    .map(|s| s.as_u16())
                    .unwrap_or(StatusCode::FOUND.as_u16()),
            };
        }
        OpenObserveError::Transport {
            endpoint: endpoint_label.to_string(),
            detail: self.scrubber.scrub_text(&err.to_string()),
        }
    }
}

impl OpenObservePort for AsyncOpenObserveClient {
    fn org(&self) -> &str {
        &self.org
    }

    fn healthz(&self) -> BoxFuture<'_, Result<HealthzResponse, OpenObserveError>> {
        Box::pin(async move {
            let label = "GET /healthz";
            let url = self.endpoint_url("/healthz", &[])?;
            let bytes = self.send_and_read(self.http.get(url), label, false).await?;
            decode_healthz_response(&bytes, label, &self.scrubber)
        })
    }

    fn list_streams(&self) -> BoxFuture<'_, Result<Vec<StreamSummary>, OpenObserveError>> {
        Box::pin(async move {
            let path = format!("/api/{}/streams", self.org);
            let label = format!("GET {path}");
            let url = self.endpoint_url(&path, &[])?;
            let bytes = self
                .send_and_read(self.http.get(url), &label, false)
                .await?;
            decode_streams_response(&bytes, &label, &self.scrubber)
        })
    }

    fn list_alerts(&self) -> BoxFuture<'_, Result<Vec<AlertSummary>, OpenObserveError>> {
        Box::pin(async move {
            let path = format!("/api/v2/{}/alerts", self.org);
            let label = format!("GET {path}");
            let url = self.endpoint_url(&path, &[])?;
            let bytes = self
                .send_and_read(self.http.get(url), &label, false)
                .await?;
            decode_alerts_response(&bytes, &label, &self.scrubber)
        })
    }

    fn list_dashboards(&self) -> BoxFuture<'_, Result<Vec<DashboardSummary>, OpenObserveError>> {
        Box::pin(async move {
            let path = format!("/api/{}/dashboards", self.org);
            let label = format!("GET {path}");
            let url = self.endpoint_url(&path, &[])?;
            let bytes = self
                .send_and_read(self.http.get(url), &label, false)
                .await?;
            decode_dashboards_response(&bytes, &label, &self.scrubber)
        })
    }

    fn search_logs<'a>(
        &'a self,
        request: &'a LogSearchRequest,
    ) -> BoxFuture<'a, Result<LogSearchResponse, OpenObserveError>> {
        Box::pin(async move {
            if request.sql.trim().is_empty() {
                return Err(OpenObserveError::InvalidQuery {
                    reason: "SQL search query must not be empty",
                });
            }
            if request.end_time < request.start_time {
                return Err(OpenObserveError::InvalidQuery {
                    reason: "end_time must be >= start_time",
                });
            }
            let path = format!("/api/{}/_search", self.org);
            let label = format!("POST {path}?type=logs");
            let url = self.endpoint_url(&path, &[("type", "logs")])?;
            let payload = serde_json::json!({
                "query": {
                    "sql": request.sql,
                    "start_time": request.start_time,
                    "end_time": request.end_time,
                    "from": request.from,
                    "size": request.size
                }
            });
            let req = self
                .http
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .json(&payload);
            let bytes = self.send_and_read(req, &label, true).await?;
            decode_log_search_response(&bytes, &label, &self.scrubber)
        })
    }

    fn query_promql<'a>(
        &'a self,
        query: &'a str,
        timeout_seconds: Option<u64>,
    ) -> BoxFuture<'a, Result<PromQueryResponse, OpenObserveError>> {
        Box::pin(async move {
            let trimmed = query.trim();
            if trimmed.is_empty() {
                return Err(OpenObserveError::InvalidQuery {
                    reason: "PromQL query must not be empty",
                });
            }
            let timeout_secs = timeout_seconds.unwrap_or(DEFAULT_PROMQL_TIMEOUT_SECONDS);
            if timeout_secs == 0 {
                return Err(OpenObserveError::InvalidTimeout {
                    reason: "PromQL timeout must be >= 1 second",
                });
            }
            let timeout_param = format!("{timeout_secs}s");
            let path = format!("/api/{}/prometheus/api/v1/query", self.org);
            let label = format!("GET {path}");
            let url =
                self.endpoint_url(&path, &[("query", trimmed), ("timeout", &timeout_param)])?;
            let bytes = self
                .send_and_read(self.http.get(url), &label, false)
                .await?;
            decode_prom_query_response(&bytes, &label, &self.scrubber)
        })
    }

    fn ingest_json_array<'a>(
        &'a self,
        stream: &'a str,
        rows: &'a [Value],
    ) -> BoxFuture<'a, Result<Vec<u8>, OpenObserveError>> {
        Box::pin(async move {
            let path = format!("/api/{}/{stream}/_json", self.org);
            let label = format!("POST {path}");
            let url = self.endpoint_url(&path, &[])?;
            let req = self
                .http
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .json(rows);
            self.send_and_read(req, &label, false).await
        })
    }
}
