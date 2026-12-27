use serde::{Deserialize, Serialize};

use crate::PrismError;
use crate::config::PrismConfig;
use crate::inventory::InventoryDocument;
use crate::modules::{ModuleGraph, ModuleId};
use crate::openobserve::DEFAULT_OPENOBSERVE_ORG;
use crate::probe::resolve_hosts;
use crate::scrub::ScrubProfile;

pub const DASHBOARD_RENDER_SCHEMA_VERSION: u32 = 1;
pub const OPENOBSERVE_DASHBOARD_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardRenderOutput {
    pub schema: u32,
    pub project_id: String,
    pub environment: String,
    pub org: String,
    pub scrub_profile: ScrubProfile,
    pub active_modules: Vec<ModuleId>,
    pub hosts: Vec<String>,
    pub live_import_enabled: bool,
    pub dashboard: OpenObserveDashboard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenObserveDashboard {
    #[serde(rename = "dashboardId")]
    pub dashboard_id: String,
    pub title: String,
    pub description: String,
    pub role: String,
    pub owner: String,
    pub version: u32,
    pub variables: DashboardVariables,
    pub tabs: Vec<DashboardTab>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardVariables {
    pub list: Vec<DashboardVariable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardVariable {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardTab {
    #[serde(rename = "tabId")]
    pub tab_id: String,
    pub name: String,
    pub panels: Vec<DashboardPanel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardPanel {
    pub id: String,
    #[serde(rename = "type")]
    pub panel_type: String,
    pub title: String,
    pub description: String,
    #[serde(rename = "queryType")]
    pub query_type: String,
    pub queries: Vec<DashboardPanelQuery>,
    pub layout: DashboardPanelLayout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardPanelQuery {
    pub query: String,
    #[serde(rename = "queryType")]
    pub query_type: String,
    #[serde(rename = "customQuery")]
    pub custom_query: bool,
    pub fields: DashboardQueryFields,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardQueryFields {
    pub stream: String,
    pub stream_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DashboardPanelLayout {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub i: String,
}

/// Pure, deterministic OpenObserve dashboard JSON renderer.
///
/// Emits panels strictly for active modules and scopes queries solely to opaque
/// declared host IDs. Performs zero network I/O and zero live dashboard import.
pub fn render_dashboard(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
) -> Result<DashboardRenderOutput, PrismError> {
    let scrubber = config.scrubber()?;
    let signal_schema = config.modules.openobserve.resolved_signal_schema()?;
    let resolved_hosts = resolve_hosts(config, inventory)?;
    let graph = ModuleGraph::default_prism_graph();
    let enabled_set = config.modules.enabled_set();
    let active_modules = graph.resolve_active_order(&enabled_set)?;

    let hosts: Vec<String> = resolved_hosts.into_iter().map(|h| h.id).collect();
    let org = config
        .modules
        .openobserve
        .org
        .clone()
        .unwrap_or_else(|| DEFAULT_OPENOBSERVE_ORG.to_string());

    let metric_host_selector = signal_schema.build_metric_host_selector(&hosts, None)?;
    let freshness_host_selector = signal_schema.build_freshness_host_selector(&hosts, None)?;
    let mut specs = Vec::new();

    if enabled_set.contains(&ModuleId::HostProbes) {
        specs.push(PanelSpec::single(
            "panel-host-probe-freshness",
            "line",
            "Host Probe Freshness Lag (s)",
            "Seconds since last successful probe execution across declared hosts",
            SingleQuery::promql(
                "prism_metrics",
                format!(
                    "time() - {}{}",
                    signal_schema.freshness_metric, freshness_host_selector
                ),
            ),
        ));
        specs.push(PanelSpec::single(
            "panel-host-probe-status",
            "metric",
            "Host Probe Availability",
            "Latest pass/fail state for enabled host probes",
            SingleQuery::promql(
                "prism_metrics",
                format!("prism_probe_up{metric_host_selector}"),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::Systemd) {
        specs.push(PanelSpec::single(
            "panel-systemd-units",
            "table",
            "Systemd Unit Health",
            "Service health for enabled systemd_status probes",
            SingleQuery::promql(
                "prism_metrics",
                format!(
                    "prism_probe_up{}",
                    signal_schema
                        .build_metric_host_selector(&hosts, Some(("kind", "systemd_status")))?
                ),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::Docker) {
        specs.push(PanelSpec::single(
            "panel-docker-containers",
            "table",
            "Docker Container Health",
            "Container state for enabled docker probes",
            SingleQuery::promql(
                "prism_metrics",
                format!(
                    "prism_probe_up{}",
                    signal_schema.build_metric_host_selector(&hosts, Some(("kind", "docker")))?
                ),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::CustomProbes) {
        specs.push(PanelSpec::single(
            "panel-custom-probes",
            "table",
            "Custom Provider Probes",
            "Availability of custom ProbeProvider checks",
            SingleQuery::promql(
                "prism_metrics",
                format!(
                    "prism_probe_up{}",
                    signal_schema.build_metric_host_selector(&hosts, Some(("kind", "custom")))?
                ),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::Vector) {
        specs.push(PanelSpec::single(
            "panel-vector-throughput",
            "line",
            "Vector Ingestion Throughput",
            "Events processed by Vector collectors",
            SingleQuery::promql(
                "prism_metrics",
                format!("rate(vector_component_received_events_total{metric_host_selector}[5m])"),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::OpenObserve) {
        let log_queries: Vec<DashboardPanelQuery> = signal_schema
            .build_error_log_queries(&hosts, 100)?
            .into_iter()
            .map(|(stream, query, _)| DashboardPanelQuery {
                query,
                query_type: "sql".to_string(),
                custom_query: true,
                fields: DashboardQueryFields {
                    stream,
                    stream_type: "logs".to_string(),
                },
            })
            .collect();
        specs.push(PanelSpec {
            id: "panel-openobserve-error-logs",
            panel_type: "table",
            title: "Recent Error Logs",
            description: "Scrubbed error log summary for declared hosts",
            query_type: "sql",
            queries: log_queries,
        });
    }

    if enabled_set.contains(&ModuleId::Otel) {
        specs.push(PanelSpec::single(
            "panel-otel-trace-volume",
            "bar",
            "OTLP Span Volume by Service",
            "Scrubbed trace volume grouped by service name",
            SingleQuery::sql(
                "default",
                "traces",
                "SELECT service_name, count(*) AS span_count FROM \"default\" GROUP BY service_name ORDER BY span_count DESC LIMIT 50".to_string(),
            ),
        ));
    }

    if enabled_set.contains(&ModuleId::Sentry) {
        specs.push(PanelSpec::single(
            "panel-sentry-scrubbed-events",
            "line",
            "Sentry Scrubbed Event Volume",
            "Pre-export scrubbed error telemetry volume",
            SingleQuery::promql(
                "prism_metrics",
                format!("prism_telemetry_sentry_events_total{metric_host_selector}"),
            ),
        ));
    }

    let panels: Vec<DashboardPanel> = specs
        .into_iter()
        .enumerate()
        .map(|(idx, spec)| {
            let col = (idx as u32 % 2) * 6;
            let row = (idx as u32 / 2) * 4;
            DashboardPanel {
                id: spec.id.to_string(),
                panel_type: spec.panel_type.to_string(),
                title: scrubber.scrub_text(spec.title),
                description: scrubber.scrub_text(spec.description),
                query_type: spec.query_type.to_string(),
                queries: spec.queries,
                layout: DashboardPanelLayout {
                    x: col,
                    y: row,
                    w: 6,
                    h: 4,
                    i: spec.id.to_string(),
                },
            }
        })
        .collect();

    let dashboard_id = format!(
        "prism-{}-{}-overview",
        config.project.id, config.project.environment
    );
    let raw_title = config
        .modules
        .openobserve
        .dashboard_title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "Oxi Prism Overview - {} ({})",
                config.project.id, config.project.environment
            )
        });
    let title = scrubber.scrub_text(&raw_title);
    let description = scrubber.scrub_text(&format!(
        "Deterministic read-only rendered dashboard for project '{}' (env '{}', scrub '{}', {} declared hosts, {} active modules).",
        config.project.id,
        config.project.environment,
        config.scrub.profile.as_str(),
        hosts.len(),
        active_modules.len()
    ));

    let variables = DashboardVariables {
        list: vec![
            DashboardVariable {
                name: "environment".to_string(),
                label: "Environment".to_string(),
                kind: "constant".to_string(),
                value: config.project.environment.clone(),
                options: vec![config.project.environment.clone()],
            },
            DashboardVariable {
                name: signal_schema.metric_host_label.clone(),
                label: "Host".to_string(),
                kind: "custom".to_string(),
                value: hosts.first().cloned().unwrap_or_default(),
                options: hosts.clone(),
            },
        ],
    };

    let dashboard = OpenObserveDashboard {
        dashboard_id,
        title,
        description,
        role: String::new(),
        owner: String::new(),
        version: OPENOBSERVE_DASHBOARD_SCHEMA_VERSION,
        variables,
        tabs: vec![DashboardTab {
            tab_id: "tab-overview".to_string(),
            name: "Overview".to_string(),
            panels,
        }],
    };

    Ok(DashboardRenderOutput {
        schema: DASHBOARD_RENDER_SCHEMA_VERSION,
        project_id: config.project.id.clone(),
        environment: config.project.environment.clone(),
        org,
        scrub_profile: config.scrub.profile,
        active_modules,
        hosts,
        live_import_enabled: false,
        dashboard,
    })
}

struct SingleQuery {
    query_type: &'static str,
    stream: &'static str,
    stream_type: &'static str,
    query: String,
}

impl SingleQuery {
    fn promql(stream: &'static str, query: String) -> Self {
        Self {
            query_type: "promql",
            stream,
            stream_type: "metrics",
            query,
        }
    }

    fn sql(stream: &'static str, stream_type: &'static str, query: String) -> Self {
        Self {
            query_type: "sql",
            stream,
            stream_type,
            query,
        }
    }
}

struct PanelSpec {
    id: &'static str,
    panel_type: &'static str,
    title: &'static str,
    description: &'static str,
    query_type: &'static str,
    queries: Vec<DashboardPanelQuery>,
}

impl PanelSpec {
    fn single(
        id: &'static str,
        panel_type: &'static str,
        title: &'static str,
        description: &'static str,
        spec: SingleQuery,
    ) -> Self {
        Self {
            id,
            panel_type,
            title,
            description,
            query_type: spec.query_type,
            queries: vec![DashboardPanelQuery {
                query: spec.query,
                query_type: spec.query_type.to_string(),
                custom_query: true,
                fields: DashboardQueryFields {
                    stream: spec.stream.to_string(),
                    stream_type: spec.stream_type.to_string(),
                },
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_render_is_deterministic_pure_and_respects_disabled_modules() {
        let disabled_cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "render-empty"
environment = "test"
"#,
        )
        .unwrap();
        let empty_out = render_dashboard(&disabled_cfg, None).unwrap();
        assert!(!empty_out.live_import_enabled);
        assert!(empty_out.dashboard.tabs[0].panels.is_empty());
        assert!(empty_out.dashboard.owner.is_empty());

        let enabled_cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "render-demo"
environment = "prod"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "analytics"
auth_env = "PRISM_TEST_OO_AUTH"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.otel]
enabled = true
[modules.otel.endpoint]
url = "http://127.0.0.1:4318"
[modules.docker]
enabled = false
"#,
        )
        .unwrap();
        let inv = InventoryDocument::parse_json(
            r#"{
                "schema": 1,
                "hosts": [
                    {"id": "edge-01", "role": "edge"},
                    {"id": "app-01", "role": "app"}
                ]
            }"#,
        )
        .unwrap();

        let first = render_dashboard(&enabled_cfg, Some(&inv)).unwrap();
        let second = render_dashboard(&enabled_cfg, Some(&inv)).unwrap();

        assert_eq!(first, second);
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap()
        );
        assert!(!first.live_import_enabled);
        assert_eq!(first.org, "analytics");
        assert_eq!(first.hosts, vec!["app-01", "edge-01"]);

        let panel_ids: Vec<&str> = first.dashboard.tabs[0]
            .panels
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(
            panel_ids,
            vec![
                "panel-host-probe-freshness",
                "panel-host-probe-status",
                "panel-openobserve-error-logs",
                "panel-otel-trace-volume",
            ]
        );
        assert!(!panel_ids.contains(&"panel-docker-containers"));
        assert_eq!(
            first.dashboard.title,
            "Oxi Prism Overview - render-demo (prod)"
        );
        assert!(
            first.dashboard.tabs[0].panels[0].queries[0]
                .query
                .contains("host_id=~\"app-01|edge-01\"")
        );
    }

    #[test]
    fn dashboard_render_supports_custom_title_override() {
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "render-custom"
environment = "staging"
[modules.openobserve]
enabled = false
dashboard_title = "Edge Fleet Health"
"#,
        )
        .unwrap();
        let out = render_dashboard(&cfg, None).unwrap();
        assert_eq!(out.dashboard.title, "Edge Fleet Health");
    }

    #[test]
    fn dashboard_render_supports_six_host_host_metrics_logs_v1_schema() {
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "fleet-observer"
environment = "production"
[runtime]
local_host_id = "node-hub"
[modules.host_probes]
enabled = true
[modules.openobserve]
enabled = true
org = "default"
auth_file_env = "PRISM_OO_AUTH_FILE"
[modules.openobserve.endpoint]
url = "http://127.0.0.1:5080"
[modules.openobserve.signal_schema]
profile = "host_metrics_logs_v1"
metric_host_label = "host"
log_host_field = "host_name"
log_streams = ["system_logs", "container_logs", "otlp_logs"]
freshness_metric = "prism_probe_last_success_timestamp_seconds"
"#,
        )
        .unwrap();
        let inv = InventoryDocument::parse_json(
            r#"{
                "schema": 1,
                "hosts": [
                    {"id": "node-hub", "role": "hub"},
                    {"id": "node-mac-1", "role": "agent-host"},
                    {"id": "node-mac-2", "role": "agent-host"},
                    {"id": "node-exec-1", "role": "execution-target"},
                    {"id": "node-exec-2", "role": "execution-target"},
                    {"id": "node-exec-3", "role": "execution-target"}
                ]
            }"#,
        )
        .unwrap();

        let rendered = render_dashboard(&cfg, Some(&inv)).unwrap();
        assert_eq!(rendered.hosts.len(), 6);
        assert_eq!(rendered.dashboard.variables.list[1].name, "host");

        let panels = &rendered.dashboard.tabs[0].panels;
        let freshness_panel = panels
            .iter()
            .find(|p| p.id == "panel-host-probe-freshness")
            .unwrap();
        assert!(freshness_panel.queries[0].query.contains(
            "host=~\"node-exec-1|node-exec-2|node-exec-3|node-hub|node-mac-1|node-mac-2\""
        ));

        let error_logs_panel = panels
            .iter()
            .find(|p| p.id == "panel-openobserve-error-logs")
            .unwrap();
        let streams: Vec<&str> = error_logs_panel
            .queries
            .iter()
            .map(|q| q.fields.stream.as_str())
            .collect();
        assert_eq!(streams, vec!["system_logs", "container_logs", "otlp_logs"]);
        for q in &error_logs_panel.queries[..2] {
            assert!(q.query.contains(", host_name,"));
            assert!(q.query.contains(", service_name,"));
            assert!(q.query.contains(
                "WHERE UPPER(severity) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL')"
            ));
            assert!(q.query.contains("AND host_name IN ("));
            assert!(!q.query.contains("resources_host_name"));
            assert!(!q.query.contains("severity_text"));
        }
        let otlp_query = &error_logs_panel.queries[2].query;
        assert!(otlp_query.contains(", resources_host_name,"));
        assert!(otlp_query.contains(", resources_service_name,"));
        assert!(otlp_query.contains(
            "WHERE UPPER(severity_text) IN ('ERROR','CRITICAL','ALERT','EMERGENCY','FATAL')"
        ));
        assert!(otlp_query.contains("AND resources_host_name IN ("));
        assert!(!otlp_query.contains(", host_name,"));
        assert!(!otlp_query.contains(", service_name,"));
        assert!(!otlp_query.contains("WHERE UPPER(severity) IN"));
        assert!(!otlp_query.contains("AND host_name IN ("));
    }
}
