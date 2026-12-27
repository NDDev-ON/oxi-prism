//! Pure secret source specification, redacting wrapper, and content validation.
//!
//! All filesystem and environment variable I/O lives exclusively in `oxi-prism-adapters::secrets`.

use std::fmt;
use std::path::{Component, Path};

use thiserror::Error;

pub const MAX_SECRET_FILE_BYTES: u64 = 8 * 1024;
const MAX_ENV_VAR_NAME_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SecretError {
    #[error("invalid environment variable name in '{field}': must match [A-Z_][A-Z0-9_]*")]
    InvalidEnvVarName { field: String },
    #[error(
        "conflicting secret configuration in '{field}': configure either env or file_env, never both"
    )]
    ConflictingSources { field: String },
    #[error("missing required secret environment variable '{env_var}'")]
    MissingEnvVar { env_var: String },
    #[error("invalid secret file path from environment variable '{env_var}': {reason}")]
    InvalidFilePath {
        env_var: String,
        reason: &'static str,
    },
    #[error("secret file path from environment variable '{env_var}' must be an absolute path")]
    RelativeFilePath { env_var: String },
    #[error("secret file referenced by '{env_var}' must not be a symlink")]
    SymlinkRejected { env_var: String },
    #[error("secret file referenced by '{env_var}' must be a regular file")]
    NotRegularFile { env_var: String },
    #[error(
        "secret file referenced by '{env_var}' has insecure permissions 0{mode:03o} (must not be group-writable or world-accessible)"
    )]
    InsecurePermissions { env_var: String, mode: u32 },
    #[error("secret file referenced by '{env_var}' exceeds maximum size of {max_bytes} bytes")]
    FileTooLarge { env_var: String, max_bytes: u64 },
    #[error("secret file referenced by '{env_var}' changed identity while opening")]
    FileIdentityChanged { env_var: String },
    #[error("failed to read secret file referenced by '{env_var}' ({kind:?})")]
    FileReadFailed {
        env_var: String,
        kind: std::io::ErrorKind,
    },
    #[error("secret file referenced by '{env_var}' is not valid UTF-8")]
    InvalidUtf8 { env_var: String },
    #[error("secret value from '{env_var}' must not be empty or whitespace-only")]
    EmptySecret { env_var: String },
    #[error("secret value from '{env_var}' must be a single line")]
    MultilineSecret { env_var: String },
    #[error("secret value from '{env_var}' is invalid: {reason}")]
    InvalidContent {
        env_var: String,
        reason: &'static str,
    },
}

/// Fail-closed wrapper around loaded secret material.
///
/// Intentionally omits `Display` and redacts `Debug` output so raw secret bytes
/// cannot be printed into logs, errors, or MCP responses.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue(String);

impl SecretValue {
    pub fn from_validated(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Declarative external secret source: either an environment variable containing
/// the secret directly or an environment variable containing an absolute path to
/// a strictly-permissioned secret file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    EnvVar(String),
    FilePathEnvVar(String),
}

impl SecretSource {
    pub fn from_env_or_file_env(
        field_prefix: &str,
        env_var: Option<&str>,
        file_env_var: Option<&str>,
    ) -> Result<Option<Self>, SecretError> {
        if let Some(name) = env_var {
            validate_env_var_name(&format!("{field_prefix}.auth_env"), name)?;
        }
        if let Some(name) = file_env_var {
            validate_env_var_name(&format!("{field_prefix}.auth_file_env"), name)?;
        }
        match (env_var, file_env_var) {
            (Some(_), Some(_)) => Err(SecretError::ConflictingSources {
                field: field_prefix.to_string(),
            }),
            (Some(name), None) => Ok(Some(Self::EnvVar(name.to_string()))),
            (None, Some(name)) => Ok(Some(Self::FilePathEnvVar(name.to_string()))),
            (None, None) => Ok(None),
        }
    }

    pub fn env_var(&self) -> &str {
        match self {
            Self::EnvVar(name) | Self::FilePathEnvVar(name) => name,
        }
    }

    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::EnvVar(_) => "auth_env",
            Self::FilePathEnvVar(_) => "auth_file_env",
        }
    }
}

pub fn validate_env_var_name(field: &str, name: &str) -> Result<(), SecretError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_ENV_VAR_NAME_LEN
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(SecretError::InvalidEnvVarName {
            field: field.to_string(),
        });
    }
    Ok(())
}

pub fn validate_secret_file_path_str(env_var: &str, raw_path: &str) -> Result<(), SecretError> {
    if raw_path.contains('\0') || raw_path.contains('\n') || raw_path.contains('\r') {
        return Err(SecretError::InvalidFilePath {
            env_var: env_var.to_string(),
            reason: "path must not contain control characters",
        });
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(SecretError::InvalidFilePath {
            env_var: env_var.to_string(),
            reason: "path must not be empty",
        });
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(SecretError::RelativeFilePath {
            env_var: env_var.to_string(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SecretError::InvalidFilePath {
            env_var: env_var.to_string(),
            reason: "path must not contain parent directory '..' segments",
        });
    }
    Ok(())
}

pub fn parse_secret_content(env_var: &str, raw: &str) -> Result<SecretValue, SecretError> {
    let stripped = raw.strip_suffix('\n').unwrap_or(raw);
    if stripped.contains('\n') || stripped.contains('\r') {
        return Err(SecretError::MultilineSecret {
            env_var: env_var.to_string(),
        });
    }
    if stripped.contains('\0') {
        return Err(SecretError::InvalidContent {
            env_var: env_var.to_string(),
            reason: "secret must not contain NUL bytes",
        });
    }
    if stripped.trim().is_empty() {
        return Err(SecretError::EmptySecret {
            env_var: env_var.to_string(),
        });
    }
    Ok(SecretValue(stripped.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_conflicting_sources_and_invalid_env_var_names() {
        assert!(matches!(
            SecretSource::from_env_or_file_env("test", Some("A"), Some("B")),
            Err(SecretError::ConflictingSources { .. })
        ));
        assert!(matches!(
            validate_env_var_name("test", "lowercase_var"),
            Err(SecretError::InvalidEnvVarName { .. })
        ));
        assert!(validate_env_var_name("test", "PRISM_TOKEN_FILE").is_ok());
    }

    #[test]
    fn parses_single_line_secret_and_redacts_debug() {
        let s = parse_secret_content("PRISM_TOK", "super-secret-value\n").unwrap();
        assert_eq!(s.expose(), "super-secret-value");
        assert_eq!(format!("{s:?}"), "SecretValue([REDACTED])");
        assert!(matches!(
            parse_secret_content("PRISM_TOK", "line1\nline2"),
            Err(SecretError::MultilineSecret { .. })
        ));
    }
}
