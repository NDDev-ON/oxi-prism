use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    HostProbes,
    Docker,
    Systemd,
    CustomProbes,
    Otel,
    Vector,
    #[serde(rename = "openobserve")]
    OpenObserve,
    Sentry,
    SentryRead,
    AlertBridge,
    DeployWatch,
    Telegram,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleRuntimePolicy {
    pub network: bool,
    pub filesystem_state: bool,
    pub background_loop: bool,
}

impl ModuleId {
    pub const ALL: &'static [Self] = &[
        Self::HostProbes,
        Self::Docker,
        Self::Systemd,
        Self::CustomProbes,
        Self::Otel,
        Self::Vector,
        Self::OpenObserve,
        Self::Sentry,
        Self::SentryRead,
        Self::AlertBridge,
        Self::DeployWatch,
        Self::Telegram,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostProbes => "host_probes",
            Self::Docker => "docker",
            Self::Systemd => "systemd",
            Self::CustomProbes => "custom_probes",
            Self::Otel => "otel",
            Self::Vector => "vector",
            Self::OpenObserve => "openobserve",
            Self::Sentry => "sentry",
            Self::SentryRead => "sentry_read",
            Self::AlertBridge => "alert_bridge",
            Self::DeployWatch => "deploy_watch",
            Self::Telegram => "telegram",
        }
    }

    pub const fn is_signal_source(self) -> bool {
        matches!(
            self,
            Self::HostProbes
                | Self::Docker
                | Self::Systemd
                | Self::CustomProbes
                | Self::OpenObserve
        )
    }

    pub const fn runtime_policy(self) -> ModuleRuntimePolicy {
        match self {
            Self::Vector => ModuleRuntimePolicy {
                network: false,
                filesystem_state: false,
                background_loop: false,
            },
            Self::OpenObserve
            | Self::Otel
            | Self::Sentry
            | Self::SentryRead
            | Self::DeployWatch => ModuleRuntimePolicy {
                network: true,
                filesystem_state: false,
                background_loop: false,
            },
            Self::AlertBridge => ModuleRuntimePolicy {
                network: true,
                filesystem_state: true,
                background_loop: true,
            },
            Self::HostProbes | Self::Docker | Self::Systemd | Self::CustomProbes => {
                ModuleRuntimePolicy {
                    network: true,
                    filesystem_state: false,
                    background_loop: true,
                }
            }
            Self::Telegram => ModuleRuntimePolicy {
                network: true,
                filesystem_state: true,
                background_loop: false,
            },
        }
    }
}

impl fmt::Display for ModuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    Required,
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleDependency {
    pub module: ModuleId,
    pub depends_on: ModuleId,
    pub kind: DependencyKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModuleGraphError {
    #[error("module '{module}' cannot depend on itself")]
    SelfDependency { module: ModuleId },
    #[error("module dependency cycle detected involving: {modules:?}")]
    CycleDetected { modules: Vec<ModuleId> },
    #[error("enabled module '{module}' requires disabled module '{requires}'")]
    MissingRequiredDependency {
        module: ModuleId,
        requires: ModuleId,
    },
    #[error(
        "enabled module '{module}' requires at least one enabled signal source (host_probes, docker, systemd, custom_probes, or openobserve)"
    )]
    MissingSignalSource { module: ModuleId },
}

#[derive(Debug, Clone)]
pub struct ModuleGraph {
    dependencies: Vec<ModuleDependency>,
}

impl ModuleGraph {
    /// Canonical dependency graph ordering collectors -> ingestion -> backends -> alerting/digests.
    pub fn default_prism_graph() -> Self {
        let deps = vec![
            ModuleDependency {
                module: ModuleId::Vector,
                depends_on: ModuleId::HostProbes,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Vector,
                depends_on: ModuleId::Docker,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Vector,
                depends_on: ModuleId::Systemd,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Vector,
                depends_on: ModuleId::CustomProbes,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::OpenObserve,
                depends_on: ModuleId::Vector,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::OpenObserve,
                depends_on: ModuleId::Otel,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Sentry,
                depends_on: ModuleId::Otel,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Sentry,
                depends_on: ModuleId::OpenObserve,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::SentryRead,
                depends_on: ModuleId::OpenObserve,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::AlertBridge,
                depends_on: ModuleId::SentryRead,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::AlertBridge,
                depends_on: ModuleId::OpenObserve,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::DeployWatch,
                depends_on: ModuleId::OpenObserve,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::DeployWatch,
                depends_on: ModuleId::SentryRead,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::DeployWatch,
                depends_on: ModuleId::Sentry,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Telegram,
                depends_on: ModuleId::OpenObserve,
                kind: DependencyKind::Optional,
            },
            ModuleDependency {
                module: ModuleId::Telegram,
                depends_on: ModuleId::HostProbes,
                kind: DependencyKind::Optional,
            },
        ];
        Self { dependencies: deps }
    }

    pub fn from_dependencies(
        dependencies: Vec<ModuleDependency>,
    ) -> Result<Self, ModuleGraphError> {
        for dep in &dependencies {
            if dep.module == dep.depends_on {
                return Err(ModuleGraphError::SelfDependency { module: dep.module });
            }
        }
        let all: BTreeSet<ModuleId> = ModuleId::ALL.iter().copied().collect();
        let graph = Self { dependencies };
        let _ = graph.topological_sort(&all)?;
        Ok(graph)
    }

    pub fn dependencies(&self) -> &[ModuleDependency] {
        &self.dependencies
    }

    /// Validate dependencies among enabled modules and return their deterministic topological order.
    /// Disabled modules are omitted completely.
    pub fn resolve_active_order(
        &self,
        enabled: &BTreeSet<ModuleId>,
    ) -> Result<Vec<ModuleId>, ModuleGraphError> {
        for dep in &self.dependencies {
            if dep.kind == DependencyKind::Required
                && enabled.contains(&dep.module)
                && !enabled.contains(&dep.depends_on)
            {
                return Err(ModuleGraphError::MissingRequiredDependency {
                    module: dep.module,
                    requires: dep.depends_on,
                });
            }
        }

        if enabled.contains(&ModuleId::Telegram) && !enabled.iter().any(|m| m.is_signal_source()) {
            return Err(ModuleGraphError::MissingSignalSource {
                module: ModuleId::Telegram,
            });
        }

        self.topological_sort(enabled)
    }

    pub fn disabled_modules(&self, enabled: &BTreeSet<ModuleId>) -> Vec<ModuleId> {
        ModuleId::ALL
            .iter()
            .copied()
            .filter(|m| !enabled.contains(m))
            .collect()
    }

    fn topological_sort(
        &self,
        nodes: &BTreeSet<ModuleId>,
    ) -> Result<Vec<ModuleId>, ModuleGraphError> {
        let mut in_degree: BTreeMap<ModuleId, usize> = nodes.iter().map(|&m| (m, 0usize)).collect();
        let mut outgoing: BTreeMap<ModuleId, BTreeSet<ModuleId>> =
            nodes.iter().map(|&m| (m, BTreeSet::new())).collect();

        for dep in &self.dependencies {
            if nodes.contains(&dep.module) && nodes.contains(&dep.depends_on) {
                let inserted = outgoing
                    .entry(dep.depends_on)
                    .or_default()
                    .insert(dep.module);
                if inserted {
                    *in_degree.entry(dep.module).or_insert(0) += 1;
                }
            }
        }

        let mut ready: BTreeSet<ModuleId> = in_degree
            .iter()
            .filter_map(|(&m, &deg)| (deg == 0).then_some(m))
            .collect();

        let mut order = Vec::with_capacity(nodes.len());
        while let Some(current) = ready.pop_first() {
            order.push(current);
            if let Some(children) = outgoing.get(&current) {
                for &child in children {
                    if let Some(deg) = in_degree.get_mut(&child) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }

        if order.len() != nodes.len() {
            let remaining: Vec<ModuleId> = in_degree
                .into_iter()
                .filter_map(|(m, deg)| (deg > 0).then_some(m))
                .collect();
            return Err(ModuleGraphError::CycleDetected { modules: remaining });
        }

        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_graph_orders_collectors_before_backends_and_alerts() {
        let graph = ModuleGraph::default_prism_graph();
        let enabled: BTreeSet<ModuleId> = [
            ModuleId::DeployWatch,
            ModuleId::AlertBridge,
            ModuleId::SentryRead,
            ModuleId::Sentry,
            ModuleId::OpenObserve,
            ModuleId::Vector,
            ModuleId::HostProbes,
            ModuleId::Otel,
        ]
        .into_iter()
        .collect();

        let order = graph.resolve_active_order(&enabled).unwrap();
        let pos = |m: ModuleId| order.iter().position(|&x| x == m).unwrap();
        assert!(pos(ModuleId::HostProbes) < pos(ModuleId::Vector));
        assert!(pos(ModuleId::Vector) < pos(ModuleId::OpenObserve));
        assert!(pos(ModuleId::Otel) < pos(ModuleId::OpenObserve));
        assert!(pos(ModuleId::OpenObserve) < pos(ModuleId::Sentry));
        assert!(pos(ModuleId::OpenObserve) < pos(ModuleId::SentryRead));
        assert!(pos(ModuleId::SentryRead) < pos(ModuleId::AlertBridge));
        assert!(pos(ModuleId::SentryRead) < pos(ModuleId::DeployWatch));
        assert!(pos(ModuleId::Sentry) < pos(ModuleId::DeployWatch));
        assert_eq!(order.len(), 8);
    }

    #[test]
    fn telegram_requires_at_least_one_signal_source() {
        let graph = ModuleGraph::default_prism_graph();
        let enabled: BTreeSet<ModuleId> = [ModuleId::Telegram].into_iter().collect();
        let err = graph
            .resolve_active_order(&enabled)
            .expect_err("telegram without signal source must fail");
        assert_eq!(
            err,
            ModuleGraphError::MissingSignalSource {
                module: ModuleId::Telegram,
            }
        );
    }

    #[test]
    fn module_id_serde_matches_as_str_for_every_module() {
        for &module in ModuleId::ALL {
            let serialized = serde_json::to_string(&module).expect("serialize module id");
            assert_eq!(serialized, format!("\"{}\"", module.as_str()));
            let roundtrip: ModuleId = serde_json::from_str(&serialized).expect("deserialize");
            assert_eq!(roundtrip, module);
        }
    }
}
