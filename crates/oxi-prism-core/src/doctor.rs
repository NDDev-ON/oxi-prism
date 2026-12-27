//! Pure offline configuration, endpoint, inventory, and credential-policy diagnostics.
//!
//! Zero filesystem or environment variable I/O in this module. Adapters supply secret
//! load outcomes via `run_doctor_with_secrets`.

use serde::{Deserialize, Serialize};

use crate::PRISM_CONFIG_SCHEMA_VERSION;
use crate::PrismError;
use crate::config::{EndpointSecurityPosture, PrismConfig};
use crate::inventory::InventoryDocument;
use crate::modules::ModuleId;
use crate::openobserve::OpenObserveAuth;
use crate::probe::{
    ProbeExecutionScope, ProbeProvider, generate_probe_plan, validate_local_execution_scope,
};
use crate::scrub::ScrubProfile;
use crate::secrets::{SecretError, SecretSource, SecretValue};
use crate::sentry_read::SentryReadAuth;
use crate::sentry_sink::ParsedDsn;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorStatus {
    Ok,
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointAudit {
    pub field: String,
    pub posture: EndpointSecurityPosture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema: u32,
    pub status: DoctorStatus,
    pub project_id: String,
    pub environment: String,
    pub scrub_profile: ScrubProfile,
    pub active_modules: Vec<ModuleId>,
    pub disabled_modules: Vec<ModuleId>,
    pub host_count: usize,
    pub planned_probe_count: usize,
    pub skipped_disabled_probe_count: usize,
    pub endpoint_audits: Vec<EndpointAudit>,
    pub checks: Vec<DoctorCheck>,
}

/// Pure offline doctor without runtime secret lookup.
pub fn run_doctor(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
) -> Result<DoctorReport, PrismError> {
    run_doctor_with_secrets(config, inventory, providers, |_| None)
}

/// Pure doctor taking an injected secret-resolution probe.
///
/// `secret_probe(source)` returns:
/// - `None` when the configured environment variable is not set in the current environment,
/// - `Some(Ok(secret))` when the secret (or secret file) loaded and passed permission/format checks,
/// - `Some(Err(err))` when loading or permission validation failed.
pub fn run_doctor_with_secrets<F>(
    config: &PrismConfig,
    inventory: Option<&InventoryDocument>,
    providers: &[&dyn ProbeProvider],
    secret_probe: F,
) -> Result<DoctorReport, PrismError>
where
    F: Fn(&SecretSource) -> Option<Result<SecretValue, SecretError>>,
{
    let scrubber = config.scrubber()?;
    let plan = generate_probe_plan(config, inventory, providers)?;
    let endpoint_audits: Vec<EndpointAudit> = config
        .audit_endpoints()?
        .into_iter()
        .map(|(field, posture)| EndpointAudit { field, posture })
        .collect();

    let mut overall_status = DoctorStatus::Ok;
    let mut checks = vec![
        DoctorCheck {
            id: "config.schema".to_string(),
            status: "pass".to_string(),
            detail: scrubber.scrub_text(&format!(
                "prism.toml schema={} validated for project '{}' (perimeter={})",
                config.schema,
                config.project.id,
                config.project.perimeter.label()
            )),
        },
        DoctorCheck {
            id: "scrub.profile".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "active scrubber profile '{}'",
                config.scrub.profile.as_str()
            ),
        },
        DoctorCheck {
            id: "modules.graph".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "{} active modules, {} disabled modules",
                plan.active_modules.len(),
                plan.disabled_modules.len()
            ),
        },
    ];

    // Every declared host needs at least one planned probe; an unobserved host is never healthy.
    let unmonitored_hosts: Vec<&str> = plan
        .hosts
        .iter()
        .filter(|host| !plan.probes.iter().any(|p| &p.host_id == *host))
        .map(String::as_str)
        .collect();
    let plan_summary = format!(
        "{} planned probes across {} resolved hosts ({} skipped for disabled modules)",
        plan.probes.len(),
        plan.hosts.len(),
        plan.skipped_disabled_probe_count
    );
    if unmonitored_hosts.is_empty() {
        checks.push(DoctorCheck {
            id: "probes.plan".to_string(),
            status: "pass".to_string(),
            detail: plan_summary,
        });
    } else {
        overall_status = DoctorStatus::Degraded;
        checks.push(DoctorCheck {
            id: "probes.plan".to_string(),
            status: "fail".to_string(),
            detail: scrubber.scrub_text(&format!(
                "{plan_summary}; hosts with zero planned probes (unmonitored): {}",
                unmonitored_hosts.join(", ")
            )),
        });
    }

    if let Some(local_id) = config.runtime.local_host_id.as_deref() {
        let local_builtin_count = plan
            .probes
            .iter()
            .filter(|p| p.execution_scope == ProbeExecutionScope::LocalBuiltin)
            .count();
        match validate_local_execution_scope(config, inventory, &plan) {
            Ok(_) => checks.push(DoctorCheck {
                id: "runtime.local_host_scope".to_string(),
                status: "pass".to_string(),
                detail: format!(
                    "runtime.local_host_id='{local_id}' validated ({local_builtin_count} local builtin probes)"
                ),
            }),
            Err(err) => {
                overall_status = DoctorStatus::Degraded;
                checks.push(DoctorCheck {
                    id: "runtime.local_host_scope".to_string(),
                    status: "fail".to_string(),
                    detail: scrubber.scrub_text(&err.to_string()),
                });
            }
        }
    }

    if let Some(bind) = config.runtime.http_bind.as_deref() {
        checks.push(DoctorCheck {
            id: "runtime.http_bind".to_string(),
            status: "pass".to_string(),
            detail: format!("loopback-only HTTP bind '{bind}' validated"),
        });
    }

    if config.modules.vector.enabled {
        let ep_note = config
            .modules
            .vector
            .endpoint
            .as_ref()
            .map(|e| format!("endpoint='{}'", scrubber.scrub_text(&e.url)))
            .unwrap_or_else(|| "no endpoint configured".to_string());
        checks.push(DoctorCheck {
            id: "vector.module".to_string(),
            status: "pass".to_string(),
            detail: format!("enabled ({ep_note})"),
        });
    } else {
        checks.push(DoctorCheck {
            id: "vector.module".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.openobserve.enabled {
        let signal_schema = config.modules.openobserve.resolved_signal_schema()?;
        checks.push(DoctorCheck {
            id: "openobserve.signal_schema".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "profile='{}', metric_host_label='{}', log_host_field='{}', log_streams={}, log_stream_overrides={}",
                signal_schema.profile.as_str(),
                signal_schema.metric_host_label,
                signal_schema.log_host_field,
                signal_schema.log_streams.len(),
                signal_schema.log_stream_fields.len()
            ),
        });
        if let Some(source) = config.modules.openobserve.secret_source()? {
            check_secret_with_validator(
                "openobserve.credentials",
                &source,
                source.kind_label(),
                &secret_probe,
                |s| {
                    OpenObserveAuth::from_env_value(s)
                        .map_err(|e| e.to_string())
                        .and_then(|auth| {
                            if matches!(auth, OpenObserveAuth::None) {
                                Err("resolved to empty credentials".to_string())
                            } else {
                                Ok(())
                            }
                        })
                },
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
    } else {
        checks.push(DoctorCheck {
            id: "openobserve.module".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.otel.enabled {
        let ep_note = config
            .modules
            .otel
            .endpoint
            .as_ref()
            .map(|e| scrubber.scrub_text(&e.url))
            .unwrap_or_else(|| "unset".to_string());
        checks.push(DoctorCheck {
            id: "otel.module".to_string(),
            status: "pass".to_string(),
            detail: format!("enabled (endpoint='{ep_note}')"),
        });
    } else {
        checks.push(DoctorCheck {
            id: "otel.module".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.sentry.enabled {
        let mode = config.modules.sentry.mode.as_deref().unwrap_or("capture");
        checks.push(DoctorCheck {
            id: "sentry.module".to_string(),
            status: "pass".to_string(),
            detail: format!("enabled (mode='{mode}')"),
        });
        if mode != "readonly"
            && let Some(source) = config.modules.sentry.secret_source()?
        {
            let kind = match source {
                SecretSource::EnvVar(_) => "dsn_env",
                SecretSource::FilePathEnvVar(_) => "dsn_file_env",
            };
            check_secret_with_validator(
                "sentry.credentials",
                &source,
                kind,
                &secret_probe,
                |s| ParsedDsn::parse(s).map(|_| ()).map_err(|e| e.to_string()),
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
    } else {
        checks.push(DoctorCheck {
            id: "sentry.module".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.sentry.api.enabled {
        let api = &config.modules.sentry.api;
        let ep = api.effective_endpoint();
        checks.push(DoctorCheck {
            id: "sentry.read.config".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "enabled (https endpoint='{}', projects=[{}], page_size={}, max_pages={}, max_issues={})",
                scrubber.scrub_text(&ep.url),
                scrubber.scrub_text(&api.effective_projects().join(", ")),
                api.page_size,
                api.max_pages,
                api.max_issues
            ),
        });
        if let Some(source) = api.secret_source()? {
            check_secret_with_validator(
                "sentry.read.credentials",
                &source,
                source.kind_label(),
                &secret_probe,
                |s| {
                    SentryReadAuth::from_secret(s)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
    } else {
        checks.push(DoctorCheck {
            id: "sentry.read.config".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.deploy_watch.enabled {
        let dw = &config.modules.deploy_watch;
        checks.push(DoctorCheck {
            id: "deploy_watch.config".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "enabled (window={}s, max_5xx_rate={}, max_sentry_events={}, stream='{}', sentry_policy={:?}, smoke_targets={})",
                dw.default_window_seconds,
                dw.default_max_5xx_rate,
                dw.default_max_sentry_events,
                dw.openobserve.stream,
                dw.sentry_policy,
                dw.targets.len()
            ),
        });
    } else {
        checks.push(DoctorCheck {
            id: "deploy_watch.config".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if config.modules.telegram.is_enabled() {
        let tg = &config.modules.telegram;
        checks.push(DoctorCheck {
            id: "telegram.config".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "enabled (mode='{}', schedule_utc='{}', routes={})",
                tg.mode.as_str(),
                tg.schedule_utc_hhmm,
                tg.routes.len()
            ),
        });
        if let Some(env_var) = tg.bot_token_file_env.as_deref() {
            let source = SecretSource::FilePathEnvVar(env_var.to_string());
            check_secret_with_validator(
                "telegram.bot_token",
                &source,
                "bot_token_file_env",
                &secret_probe,
                |_| Ok(()),
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
        if let Some(env_var) = tg.chat_id_file_env.as_deref() {
            let source = SecretSource::FilePathEnvVar(env_var.to_string());
            check_secret_with_validator(
                "telegram.chat_id",
                &source,
                "chat_id_file_env",
                &secret_probe,
                |_| Ok(()),
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
    } else {
        checks.push(DoctorCheck {
            id: "telegram.config".to_string(),
            status: "pass".to_string(),
            detail: "off; zero runtime work".to_string(),
        });
    }

    if config.modules.alert_bridge.enabled {
        let ab = &config.modules.alert_bridge;
        checks.push(DoctorCheck {
            id: "alert_bridge.config".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "enabled (interval={}s, host_name='{}', max_events_per_hour={}, sinks=[stdout={},openobserve={},webhook={},sentry={}], receiver={})",
                ab.interval_seconds,
                ab.host_name,
                ab.max_events_per_hour,
                ab.sinks.stdout.enabled,
                ab.sinks.openobserve.enabled,
                ab.sinks.webhook.enabled,
                ab.sinks.sentry.enabled,
                ab.receiver.enabled
            ),
        });
        if ab.sinks.openobserve.enabled
            && let Some(source) = ab.sinks.openobserve.secret_source()?
        {
            check_secret_with_validator(
                "alert_bridge.openobserve_sink.credentials",
                &source,
                source.kind_label(),
                &secret_probe,
                |s| {
                    OpenObserveAuth::from_env_value(s)
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                },
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
        if ab.sinks.sentry.enabled
            && let Some(source) = ab.sinks.sentry.secret_source()?
        {
            let kind = match source {
                SecretSource::EnvVar(_) => "dsn_env",
                SecretSource::FilePathEnvVar(_) => "dsn_file_env",
            };
            check_secret_with_validator(
                "alert_bridge.sentry_sink.credentials",
                &source,
                kind,
                &secret_probe,
                |s| ParsedDsn::parse(s).map(|_| ()).map_err(|e| e.to_string()),
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
        if ab.receiver.enabled
            && let Some(env_var) = ab.receiver.auth_file_env.as_deref()
        {
            let source = SecretSource::FilePathEnvVar(env_var.to_string());
            check_secret_with_validator(
                "alert_bridge.receiver.credentials",
                &source,
                "auth_file_env",
                &secret_probe,
                |_| Ok(()),
                &mut DoctorCheckSink {
                    scrubber: &scrubber,
                    checks: &mut checks,
                    overall_status: &mut overall_status,
                },
            );
        }
    } else {
        checks.push(DoctorCheck {
            id: "alert_bridge.config".to_string(),
            status: "pass".to_string(),
            detail: "disabled; zero runtime work".to_string(),
        });
    }

    if inventory.is_some() {
        checks.push(DoctorCheck {
            id: "inventory.opaque".to_string(),
            status: "pass".to_string(),
            detail: format!("opaque inventory verified with {} hosts", plan.hosts.len()),
        });
    }

    Ok(DoctorReport {
        schema: PRISM_CONFIG_SCHEMA_VERSION,
        status: overall_status,
        project_id: config.project.id.clone(),
        environment: config.project.environment.clone(),
        scrub_profile: config.scrub.profile,
        active_modules: plan.active_modules,
        disabled_modules: plan.disabled_modules,
        host_count: plan.hosts.len(),
        planned_probe_count: plan.probes.len(),
        skipped_disabled_probe_count: plan.skipped_disabled_probe_count,
        endpoint_audits,
        checks,
    })
}

struct DoctorCheckSink<'a> {
    scrubber: &'a crate::scrub::Scrubber,
    checks: &'a mut Vec<DoctorCheck>,
    overall_status: &'a mut DoctorStatus,
}

fn check_secret_with_validator<F, V>(
    check_id: &str,
    source: &SecretSource,
    kind: &str,
    secret_probe: &F,
    validator: V,
    sink: &mut DoctorCheckSink<'_>,
) where
    F: Fn(&SecretSource) -> Option<Result<SecretValue, SecretError>>,
    V: FnOnce(&str) -> Result<(), String>,
{
    let env_var = source.env_var();
    match secret_probe(source) {
        None => sink.checks.push(DoctorCheck {
            id: check_id.to_string(),
            status: "pass".to_string(),
            detail: format!(
                "{kind} '{env_var}' configured (runtime value not set in current environment)"
            ),
        }),
        Some(Ok(secret)) => match validator(secret.expose()) {
            Ok(()) => sink.checks.push(DoctorCheck {
                id: check_id.to_string(),
                status: "pass".to_string(),
                detail: format!("{kind} '{env_var}' loaded and validated"),
            }),
            Err(err) => {
                *sink.overall_status = DoctorStatus::Degraded;
                sink.checks.push(DoctorCheck {
                    id: check_id.to_string(),
                    status: "fail".to_string(),
                    detail: sink.scrubber.scrub_text(&err),
                });
            }
        },
        Some(Err(err)) => {
            *sink.overall_status = DoctorStatus::Degraded;
            sink.checks.push(DoctorCheck {
                id: check_id.to_string(),
                status: "fail".to_string(),
                detail: sink.scrubber.scrub_text(&err.to_string()),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_fails_probe_plan_for_inventory_host_with_zero_probes() {
        let config = PrismConfig::parse_toml(
            r#"
schema = 1
[project]
id = "fleet-demo"
environment = "production"
[runtime]
local_host_id = "hub-01"
[modules.host_probes]
enabled = true
[[probes]]
id = "disk-root"
kind = "filesystem"
target = "/"
host_id = "hub-01"
interval_seconds = 60
timeout_seconds = 5
"#,
        )
        .unwrap();
        let covered = InventoryDocument::parse_json(
            r#"{"schema":1,"hosts":[{"id":"hub-01","role":"hub","availability":"always_on"}]}"#,
        )
        .unwrap();
        let report = run_doctor(&config, Some(&covered), &[]).unwrap();
        let plan_check = report
            .checks
            .iter()
            .find(|c| c.id == "probes.plan")
            .unwrap();
        assert_eq!(plan_check.status, "pass");

        let uncovered = InventoryDocument::parse_json(
            r#"{"schema":1,"hosts":[
                {"id":"hub-01","role":"hub","availability":"always_on"},
                {"id":"runner-01","role":"ci","availability":"always_on"}
            ]}"#,
        )
        .unwrap();
        let report = run_doctor(&config, Some(&uncovered), &[]).unwrap();
        assert_eq!(report.status, DoctorStatus::Degraded);
        let plan_check = report
            .checks
            .iter()
            .find(|c| c.id == "probes.plan")
            .unwrap();
        assert_eq!(plan_check.status, "fail");
        assert!(
            plan_check.detail.contains("runner-01"),
            "{}",
            plan_check.detail
        );
    }
}
