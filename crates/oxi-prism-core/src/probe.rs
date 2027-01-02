use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::PRISM_CONFIG_SCHEMA_VERSION;
use crate::config::PrismConfig;
use crate::inventory::{HostAvailability, InventoryDocument};
use crate::modules::{ModuleGraph, ModuleGraphError, ModuleId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Filesystem,
    Http,
    Tcp,
    SystemdStatus,
    Docker,
    /// Tier-3 untrusted-client outside-in HTTP/TLS probe (zero hub credentials sent).
    ExternalHttp,
    /// Tier-3 untrusted-client outside-in TLS certificate probe (DNS/SNI/chain/hostname/expiry).
    TlsCert,
    /// Passive host-liveness probe evaluated by `report`/`digest` from the age of the host's
    /// last OpenObserve sample of the metric named in `target`; never executed by `serve`.
    Telemetry,
    Custom,
}

impl ProbeKind {
    pub const fn required_module(self) -> ModuleId {
        match self {
            Self::Filesystem | Self::Http | Self::Tcp | Self::ExternalHttp | Self::TlsCert => {
                ModuleId::HostProbes
            }
            Self::SystemdStatus => ModuleId::Systemd,
            Self::Docker => ModuleId::Docker,
            Self::Telemetry => ModuleId::OpenObserve,
            Self::Custom => ModuleId::CustomProbes,
        }
    }

    pub const fn is_local_builtin(self) -> bool {
        matches!(
            self,
            Self::Filesystem | Self::Http | Self::Tcp | Self::SystemdStatus | Self::Docker
        )
    }

    pub const fn is_external_untrusted(self) -> bool {
        matches!(self, Self::ExternalHttp | Self::TlsCert)
    }

    /// Kinds that `serve` never executes locally: delegated custom probes and passive
    /// telemetry probes evaluated from OpenObserve by `report`/`digest`.
    pub const fn is_delegated(self) -> bool {
        matches!(self, Self::Custom | Self::Telemetry)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeExecutionScope {
    LocalBuiltin,
    NonLocalBuiltin,
    ExternalUntrusted,
    CustomProvider,
}

#[derive(Debug, Error)]
pub enum ProbePlanError {
    #[error(transparent)]
    ModuleGraph(#[from] ModuleGraphError),
    #[error("duplicate host id '{id}' across prism.toml and inventory")]
    DuplicateHostAcrossSources { id: String },
    #[error("runtime.local_host_id '{local_host_id}' does not exist in resolved host inventory")]
    UnknownLocalHost { local_host_id: String },
    #[error("probe '{probe_id}' references unknown host_id '{host_id}'")]
    UnknownHost { probe_id: String, host_id: String },
    #[error(
        "refusing to execute builtin probe '{probe_id}' for host '{host_id}' without [runtime] local_host_id when a host inventory is configured"
    )]
    MissingLocalHostScope { probe_id: String, host_id: String },
    #[error(
        "refusing to execute builtin probe '{probe_id}' targeting remote host '{host_id}' on local host '{local_host_id}'"
    )]
    NonLocalBuiltinProbe {
        probe_id: String,
        host_id: String,
        local_host_id: String,
    },
    #[error("duplicate planned probe '{probe_id}' for host '{host_id}'")]
    DuplicatePlannedProbe { host_id: String, probe_id: String },
    #[error("probe provider '{provider_id}' failed: {reason}")]
    ProviderFailed { provider_id: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHost {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub availability: HostAvailability,
    pub labels: BTreeMap<String, String>,
    pub capabilities: BTreeSet<String>,
    pub endpoints: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PlannedProbe {
    pub module: ModuleId,
    pub host_id: String,
    pub probe_id: String,
    pub kind: ProbeKind,
    pub target: String,
    pub interval_seconds: u64,
    pub timeout_seconds: u64,
    pub provider: String,
    pub execution_scope: ProbeExecutionScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_body_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_cert_expiry_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_file_env: Option<String>,
}

impl PlannedProbe {
    pub fn is_builtin_local(&self) -> bool {
        self.kind.is_local_builtin()
    }

    pub fn is_external_untrusted(&self) -> bool {
        self.kind.is_external_untrusted()
    }
}

fn classify_probe_execution_scope(
    kind: ProbeKind,
    host_id: &str,
    effective_local: Option<&str>,
) -> ProbeExecutionScope {
    if kind.is_external_untrusted() {
        ProbeExecutionScope::ExternalUntrusted
    } else if !kind.is_local_builtin() {
        ProbeExecutionScope::CustomProvider
    } else if effective_local == Some(host_id) {
        ProbeExecutionScope::LocalBuiltin
    } else {
        ProbeExecutionScope::NonLocalBuiltin
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbePlan {
    pub schema: u32,
    pub project_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_host_id: Option<String>,
    pub active_modules: Vec<ModuleId>,
    pub disabled_modules: Vec<ModuleId>,
    pub hosts: Vec<String>,
    pub probes: Vec<PlannedProbe>,
    pub skipped_disabled_probe_count: usize,
}

pub struct ProbePlanContext<'a> {
    pub config: &'a PrismConfig,
    pub hosts: &'a [ResolvedHost],
    pub active_modules: &'a BTreeSet<ModuleId>,
}

/// Extension trait implemented by downstream consumers to contribute custom probes
/// without coupling `oxi-prism-core` to consumer-specific domains.
pub trait ProbeProvider: Send + Sync {
    fn provider_id(&self) -> &str;

    fn required_module(&self) -> ModuleId {
        ModuleId::CustomProbes
    }

    fn planned_probes(
        &self,
        ctx: &ProbePlanContext<'_>,
    ) -> Result<Vec<PlannedProbe>, ProbePlanError>;
}

pub fn resolve_hosts(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
) -> Result<Vec<ResolvedHost>, ProbePlanError> {
    let mut map: BTreeMap<String, ResolvedHost> = BTreeMap::new();

    for host in &config.hosts {
        map.insert(
            host.id.clone(),
            ResolvedHost {
                id: host.id.clone(),
                role: host.role.clone(),
                availability: host.availability,
                labels: host.labels.clone(),
                capabilities: BTreeSet::new(),
                endpoints: BTreeMap::new(),
            },
        );
    }

    if let Some(inv) = inventory {
        for host in &inv.hosts {
            if map.contains_key(&host.id) {
                return Err(ProbePlanError::DuplicateHostAcrossSources {
                    id: host.id.clone(),
                });
            }
            map.insert(
                host.id.clone(),
                ResolvedHost {
                    id: host.id.clone(),
                    role: host.role.clone(),
                    availability: host.availability,
                    labels: host.labels.clone(),
                    capabilities: host.capabilities.iter().cloned().collect(),
                    endpoints: host.endpoints.clone(),
                },
            );
        }
    }

    if let Some(local_id) = config.runtime.local_host_id.as_deref()
        && (inventory.is_some() || !map.is_empty())
        && !map.contains_key(local_id)
    {
        return Err(ProbePlanError::UnknownLocalHost {
            local_host_id: local_id.to_string(),
        });
    }

    Ok(map.into_values().collect())
}

pub fn effective_local_host_id<'a>(
    config: &'a PrismConfig,
    inventory: Option<&InventoryDocument>,
) -> Option<&'a str> {
    if let Some(local_id) = config.runtime.local_host_id.as_deref() {
        Some(local_id)
    } else if inventory.is_none() && config.hosts.is_empty() {
        Some("local")
    } else {
        None
    }
}

/// Fail closed if any local builtin probe (`filesystem`, `tcp`, `http`, `systemd_status`, `docker`)
/// targets a host other than the resolved local execution host.
/// Tier-3 outside-in probes (`ExternalHttp`, `TlsCert`) are explicitly permitted against external targets.
pub fn validate_local_execution_scope(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    plan: &ProbePlan,
) -> Result<Option<String>, ProbePlanError> {
    let _ = resolve_hosts(config, inventory)?;
    let effective_local = effective_local_host_id(config, inventory);

    for probe in &plan.probes {
        if !probe.kind.is_local_builtin() {
            continue;
        }
        match effective_local {
            Some(expected) if probe.host_id == expected => {}
            Some(expected) => {
                return Err(ProbePlanError::NonLocalBuiltinProbe {
                    probe_id: probe.probe_id.clone(),
                    host_id: probe.host_id.clone(),
                    local_host_id: expected.to_string(),
                });
            }
            None => {
                return Err(ProbePlanError::MissingLocalHostScope {
                    probe_id: probe.probe_id.clone(),
                    host_id: probe.host_id.clone(),
                });
            }
        }
    }

    Ok(effective_local.map(str::to_string))
}

pub fn generate_local_serve_plan(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
) -> Result<ProbePlan, ProbePlanError> {
    let plan = generate_probe_plan(config, inventory, providers)?;
    let _ = validate_local_execution_scope(config, inventory, &plan)?;
    Ok(plan)
}

pub fn generate_probe_plan(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
) -> Result<ProbePlan, ProbePlanError> {
    let hosts = resolve_hosts(config, inventory)?;
    let effective_local = effective_local_host_id(config, inventory);
    let graph = ModuleGraph::default_prism_graph();
    let enabled_set = config.modules.enabled_set();
    let active_modules = graph.resolve_active_order(&enabled_set)?;
    let disabled_modules = graph.disabled_modules(&enabled_set);

    let host_index: BTreeMap<&str, &ResolvedHost> =
        hosts.iter().map(|h| (h.id.as_str(), h)).collect();

    let mut planned = Vec::new();
    let mut skipped_disabled_probe_count = 0usize;

    for probe in &config.probes {
        let required_module = probe.kind.required_module();
        if !enabled_set.contains(&required_module) {
            skipped_disabled_probe_count += 1;
            continue;
        }

        let target_host_ids: Vec<String> = if let Some(explicit_id) = probe.host_id.as_deref() {
            let matches_standalone_local = inventory.is_none()
                && hosts.is_empty()
                && config.runtime.local_host_id.as_deref() == Some(explicit_id);
            if !host_index.contains_key(explicit_id) && !matches_standalone_local {
                return Err(ProbePlanError::UnknownHost {
                    probe_id: probe.id.clone(),
                    host_id: explicit_id.to_string(),
                });
            }
            vec![explicit_id.to_string()]
        } else if hosts.is_empty() {
            if inventory.is_some() {
                if probe.kind.is_external_untrusted() {
                    vec!["external".to_string()]
                } else {
                    Vec::new()
                }
            } else {
                vec![effective_local.unwrap_or("local").to_string()]
            }
        } else {
            hosts
                .iter()
                .filter(|h| {
                    probe.host_role.as_deref().is_none_or(|role| h.role == role)
                        && probe
                            .host_labels
                            .iter()
                            .all(|(k, v)| h.labels.get(k).is_some_and(|hv| hv == v))
                })
                .map(|h| h.id.clone())
                .collect()
        };

        let provider_name = if probe.kind.is_local_builtin()
            || probe.kind.is_external_untrusted()
            || probe.kind == ProbeKind::Telemetry
        {
            "builtin".to_string()
        } else {
            probe
                .provider
                .clone()
                .unwrap_or_else(|| "builtin".to_string())
        };

        for host_id in target_host_ids {
            let execution_scope =
                classify_probe_execution_scope(probe.kind, &host_id, effective_local);
            planned.push(PlannedProbe {
                module: required_module,
                host_id,
                probe_id: probe.id.clone(),
                kind: probe.kind,
                target: probe.target.clone(),
                interval_seconds: probe.interval_seconds,
                timeout_seconds: probe.timeout_seconds,
                provider: provider_name.clone(),
                execution_scope,
                expected_status: probe.expected_status,
                expected_body_contains: probe.expected_body_contains.clone(),
                min_cert_expiry_days: probe.min_cert_expiry_days,
                ca_cert_file_env: probe.ca_cert_file_env.clone(),
            });
        }
    }

    let ctx = ProbePlanContext {
        config,
        hosts: &hosts,
        active_modules: &enabled_set,
    };
    for provider in providers {
        if !enabled_set.contains(&provider.required_module()) {
            continue;
        }
        let extra = provider.planned_probes(&ctx)?;
        for mut item in extra {
            item.execution_scope =
                classify_probe_execution_scope(item.kind, &item.host_id, effective_local);
            planned.push(item);
        }
    }

    planned.sort();

    let mut seen_pairs = BTreeSet::new();
    for item in &planned {
        if !seen_pairs.insert((item.host_id.as_str(), item.probe_id.as_str())) {
            return Err(ProbePlanError::DuplicatePlannedProbe {
                host_id: item.host_id.clone(),
                probe_id: item.probe_id.clone(),
            });
        }
    }

    Ok(ProbePlan {
        schema: PRISM_CONFIG_SCHEMA_VERSION,
        project_id: config.project.id.clone(),
        local_host_id: config.runtime.local_host_id.clone(),
        active_modules,
        disabled_modules,
        hosts: hosts.into_iter().map(|h| h.id).collect(),
        probes: planned,
        skipped_disabled_probe_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_plan_omits_unset_ca_cert_file_env_and_propagates_configured_value() {
        let cfg = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "probe-ca-plan"
environment = "staging"
[modules.host_probes]
enabled = true
[[probes]]
id = "plain-http"
kind = "http"
target = "https://127.0.0.1:8443/health"
[[probes]]
id = "private-ca-http"
kind = "http"
target = "https://127.0.0.1:8444/health"
ca_cert_file_env = "PRISM_PROBE_CA_FILE"
"#,
        )
        .expect("parse probe plan config");

        let plan = generate_probe_plan(&cfg, None, &[]).expect("generate probe plan");
        assert_eq!(plan.probes.len(), 2);

        let plain = plan
            .probes
            .iter()
            .find(|p| p.probe_id == "plain-http")
            .expect("plain probe");
        assert_eq!(plain.ca_cert_file_env, None);
        let plain_json = serde_json::to_string(plain).expect("serialize plain probe");
        assert!(
            !plain_json.contains("ca_cert_file_env"),
            "unset ca_cert_file_env must be omitted from JSON: {plain_json}"
        );

        let private_ca = plan
            .probes
            .iter()
            .find(|p| p.probe_id == "private-ca-http")
            .expect("private-ca probe");
        assert_eq!(
            private_ca.ca_cert_file_env.as_deref(),
            Some("PRISM_PROBE_CA_FILE")
        );
        let private_json = serde_json::to_string(private_ca).expect("serialize private-ca probe");
        assert!(
            private_json.contains("\"ca_cert_file_env\":\"PRISM_PROBE_CA_FILE\""),
            "configured ca_cert_file_env must serialize cleanly: {private_json}"
        );
    }
}
