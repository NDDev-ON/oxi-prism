use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::INVENTORY_SCHEMA_VERSION;
use crate::config::validate_identifier;
use crate::scrub::Scrubber;
use crate::strict_json::{StrictJsonError, parse_strict_json};

pub const INVENTORY_SCHEMA_VERSION_V2: u32 = 2;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HostAvailability {
    #[default]
    AlwaysOn,
    Intermittent,
}

impl HostAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysOn => "always_on",
            Self::Intermittent => "intermittent",
        }
    }

    pub const fn is_intermittent(self) -> bool {
        matches!(self, Self::Intermittent)
    }
}

#[derive(Debug, Error)]
pub enum InventoryError {
    #[error(transparent)]
    StrictJson(#[from] StrictJsonError),
    #[error("failed to decode inventory JSON: {0}")]
    SchemaDecode(#[from] serde_json::Error),
    #[error("unsupported inventory schema version {found}; expected 1 or 2")]
    UnsupportedSchema { found: u32, expected: u32 },
    #[error("invalid host identifier '{value}' in '{field}'")]
    InvalidIdentifier { field: String, value: String },
    #[error("duplicate host id '{id}' in inventory")]
    DuplicateHost { id: String },
    #[error("duplicate capability '{capability}' on host '{host_id}' in inventory")]
    DuplicateCapability { host_id: String, capability: String },
    #[error("secret-looking literal rejected in inventory field '{field}' ({kind})")]
    SecretLiteralDetected { field: String, kind: &'static str },
    #[error("forbidden {category} reference rejected in opaque inventory field '{field}'")]
    ForbiddenOpaqueContent {
        field: String,
        category: &'static str,
    },
    #[error("invalid logical endpoint in inventory field '{field}': {reason}")]
    InvalidEndpoint { field: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryDocument {
    pub schema: u32,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub hosts: Vec<InventoryHost>,
    /// Optional allowlisted smoke URLs per service_name for deploy-watch (never raw caller URLs).
    #[serde(default)]
    pub service_smoke_urls: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryHost {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub availability: HostAvailability,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub endpoints: BTreeMap<String, String>,
}

impl InventoryDocument {
    pub fn parse_json(raw: &str) -> Result<Self, InventoryError> {
        let value = parse_strict_json(raw)?;
        let doc: Self = serde_json::from_value(value)?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.schema != INVENTORY_SCHEMA_VERSION && self.schema != INVENTORY_SCHEMA_VERSION_V2 {
            return Err(InventoryError::UnsupportedSchema {
                found: self.schema,
                expected: INVENTORY_SCHEMA_VERSION,
            });
        }

        if let Some(ts) = self.generated_at.as_deref() {
            check_opaque_string("generated_at", ts, true)?;
        }

        let mut seen_hosts = BTreeSet::new();
        for host in &self.hosts {
            validate_identifier("hosts[].id", &host.id).map_err(|_| {
                InventoryError::InvalidIdentifier {
                    field: "hosts[].id".to_string(),
                    value: host.id.clone(),
                }
            })?;
            validate_identifier("hosts[].role", &host.role).map_err(|_| {
                InventoryError::InvalidIdentifier {
                    field: "hosts[].role".to_string(),
                    value: host.role.clone(),
                }
            })?;

            if !seen_hosts.insert(host.id.clone()) {
                return Err(InventoryError::DuplicateHost {
                    id: host.id.clone(),
                });
            }

            for (k, v) in &host.labels {
                let field = format!("hosts[{}].labels.{}", host.id, k);
                check_opaque_string(&field, k, true)?;
                check_opaque_string(&field, v, true)?;
            }

            let mut seen_caps = BTreeSet::new();
            for cap in &host.capabilities {
                let field = format!("hosts[{}].capabilities", host.id);
                check_opaque_string(&field, cap, true)?;
                validate_identifier(&field, cap).map_err(|_| {
                    InventoryError::InvalidIdentifier {
                        field,
                        value: cap.clone(),
                    }
                })?;
                if !seen_caps.insert(cap.as_str()) {
                    return Err(InventoryError::DuplicateCapability {
                        host_id: host.id.clone(),
                        capability: cap.clone(),
                    });
                }
            }

            for (name, addr) in &host.endpoints {
                let field = format!("hosts[{}].endpoints.{}", host.id, name);
                check_opaque_string(&field, name, true)?;
                validate_inventory_endpoint(&field, addr)?;
            }
        }

        for (service, urls) in &self.service_smoke_urls {
            validate_identifier("service_smoke_urls", service).map_err(|_| {
                InventoryError::InvalidIdentifier {
                    field: "service_smoke_urls".to_string(),
                    value: service.clone(),
                }
            })?;
            for (idx, raw_url) in urls.iter().enumerate() {
                let field = format!("service_smoke_urls.{service}[{idx}]");
                validate_smoke_url(&field, raw_url)?;
            }
        }

        Ok(())
    }
}

fn validate_smoke_url(field: &str, raw_url: &str) -> Result<(), InventoryError> {
    let trimmed = raw_url.trim();
    check_opaque_string(field, trimmed, true)?;
    let url = Url::parse(trimmed).map_err(|err| InventoryError::InvalidEndpoint {
        field: field.to_string(),
        reason: err.to_string(),
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(InventoryError::SecretLiteralDetected {
            field: field.to_string(),
            kind: "url_userinfo",
        });
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err(InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: format!("smoke URL must use http or https, got '{}'", url.scheme()),
        });
    }
    if url.host().is_none() {
        return Err(InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: "smoke URL must include a host".to_string(),
        });
    }
    Ok(())
}

fn check_opaque_string(field: &str, value: &str, reject_paths: bool) -> Result<(), InventoryError> {
    if let Some(kind) = Scrubber::contains_secret_literal(value) {
        return Err(InventoryError::SecretLiteralDetected {
            field: field.to_string(),
            kind,
        });
    }

    let lower = value.trim().to_ascii_lowercase();

    for ssh_marker in [
        "ssh://",
        "ssh_key",
        "identity_file",
        "proxyjump",
        "authorized_keys",
        "id_ed25519",
        "id_rsa",
        ".ssh",
    ] {
        if lower.contains(ssh_marker) {
            return Err(InventoryError::ForbiddenOpaqueContent {
                field: field.to_string(),
                category: "ssh",
            });
        }
    }

    for sops_marker in [".sops.", "enc[aes256_gcm", "age-secret-key-"] {
        if lower.contains(sops_marker) {
            return Err(InventoryError::ForbiddenOpaqueContent {
                field: field.to_string(),
                category: "sops",
            });
        }
    }
    if contains_sops_token(&lower) {
        return Err(InventoryError::ForbiddenOpaqueContent {
            field: field.to_string(),
            category: "sops",
        });
    }

    if reject_paths && looks_like_host_path(value.trim()) {
        return Err(InventoryError::ForbiddenOpaqueContent {
            field: field.to_string(),
            category: "host_path",
        });
    }

    Ok(())
}

fn contains_sops_token(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == "sops")
}

fn looks_like_host_path(value: &str) -> bool {
    if value.starts_with('/')
        || value.starts_with("~/")
        || value.starts_with("\\\\")
        || value.contains("../")
        || value.contains("..\\")
    {
        return true;
    }
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn validate_inventory_endpoint(field: &str, addr: &str) -> Result<(), InventoryError> {
    let trimmed = addr.trim();
    check_opaque_string(field, trimmed, true)?;
    if trimmed.contains("://") {
        let url = Url::parse(trimmed).map_err(|err| InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: err.to_string(),
        })?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(InventoryError::SecretLiteralDetected {
                field: field.to_string(),
                kind: "url_userinfo",
            });
        }
        if !matches!(url.scheme(), "http" | "https") {
            return Err(InventoryError::InvalidEndpoint {
                field: field.to_string(),
                reason: format!("unsupported endpoint scheme '{}'", url.scheme()),
            });
        }
        return Ok(());
    }

    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return Err(InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: "endpoint must be http(s):// URL or host:port".to_string(),
        });
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: "endpoint port must be a valid u16".to_string(),
        })?;
    if host.is_empty() || port == 0 {
        return Err(InventoryError::InvalidEndpoint {
            field: field.to_string(),
            reason: "endpoint host must be non-empty and port >= 1".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clean_opaque_inventory_with_availability_defaults_and_intermittent() {
        let raw = r#"{
            "schema": 1,
            "generated_at": "2026-12-16T15:00:00Z",
            "hosts": [
                {
                    "id": "app-01",
                    "role": "app-server",
                    "labels": { "tier": "backend", "zone": "zone-a" },
                    "capabilities": ["filesystem", "http", "systemd"],
                    "endpoints": { "health": "http://127.0.0.1:8080/healthz" }
                },
                {
                    "id": "workstation-01",
                    "role": "workstation",
                    "availability": "intermittent",
                    "capabilities": ["filesystem"]
                }
            ],
            "service_smoke_urls": {
                "catalog-api": ["https://catalog.example.test/healthz"]
            }
        }"#;
        let doc = InventoryDocument::parse_json(raw).unwrap();
        assert_eq!(doc.hosts.len(), 2);
        assert_eq!(doc.hosts[0].availability, HostAvailability::AlwaysOn);
        assert_eq!(doc.hosts[1].availability, HostAvailability::Intermittent);
        assert_eq!(doc.service_smoke_urls["catalog-api"].len(), 1);
    }

    #[test]
    fn accepts_inventory_schema_v2() {
        let raw = r#"{"schema": 2, "hosts": [{"id": "node-1", "role": "worker", "availability": "intermittent"}]}"#;
        let doc = InventoryDocument::parse_json(raw).unwrap();
        assert_eq!(doc.schema, 2);
        assert_eq!(doc.hosts[0].availability, HostAvailability::Intermittent);
    }

    #[test]
    fn rejects_duplicate_json_keys_and_duplicate_hosts() {
        let dup_key = r#"{"schema":1,"schema":1,"hosts":[]}"#;
        assert!(matches!(
            InventoryDocument::parse_json(dup_key),
            Err(InventoryError::StrictJson(
                StrictJsonError::DuplicateKey { .. }
            ))
        ));

        let dup_host = r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-1", "role": "worker"},
                {"id": "node-1", "role": "worker"}
            ]
        }"#;
        assert!(matches!(
            InventoryDocument::parse_json(dup_host),
            Err(InventoryError::DuplicateHost { .. })
        ));
    }

    #[test]
    fn rejects_ssh_sops_host_paths_and_secrets() {
        let ssh_inv = r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-1", "role": "worker", "endpoints": {"shell": "ssh://ops@10.0.0.5"}}
            ]
        }"#;
        assert!(matches!(
            InventoryDocument::parse_json(ssh_inv),
            Err(InventoryError::ForbiddenOpaqueContent {
                category: "ssh",
                ..
            })
        ));

        let sops_inv = r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-1", "role": "worker", "labels": {"secrets": "secrets.sops.yaml"}}
            ]
        }"#;
        assert!(matches!(
            InventoryDocument::parse_json(sops_inv),
            Err(InventoryError::ForbiddenOpaqueContent {
                category: "sops",
                ..
            })
        ));

        let path_inv = r#"{
            "schema": 1,
            "hosts": [
                {"id": "node-1", "role": "worker", "labels": {"key_dir": "/etc/private-keys"}}
            ]
        }"#;
        assert!(matches!(
            InventoryDocument::parse_json(path_inv),
            Err(InventoryError::ForbiddenOpaqueContent {
                category: "host_path",
                ..
            })
        ));

        let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");
        let secret_inv = format!(
            r#"{{"schema":1,"hosts":[{{"id":"node-1","role":"worker","labels":{{"auth":"{synthetic_tok}"}}}}]}}"#
        );
        assert!(matches!(
            InventoryDocument::parse_json(&secret_inv),
            Err(InventoryError::SecretLiteralDetected { .. })
        ));
    }
}
