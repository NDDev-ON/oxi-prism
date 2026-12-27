//! Hardened environment & 0600/0440 secret-file loader adapter (zero symlinks, dev/ino verified).

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path};

use oxi_prism_core::openobserve::{OpenObserveError, parse_pem_certificates};
use oxi_prism_core::ports::SecretStorePort;
use oxi_prism_core::secrets::{
    MAX_SECRET_FILE_BYTES, SecretError, SecretSource, SecretValue, parse_secret_content,
    validate_secret_file_path_str,
};

const MAX_CA_BUNDLE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct EnvFileSecretStore;

impl SecretStorePort for EnvFileSecretStore {
    fn lookup_env(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn load_secret(&self, source: &SecretSource) -> Result<SecretValue, SecretError> {
        load_secret(source)
    }
}

pub fn load_secret(source: &SecretSource) -> Result<SecretValue, SecretError> {
    load_secret_with_env(source, |name| std::env::var(name).ok())
}

pub fn load_secret_with_env<F>(
    source: &SecretSource,
    env_lookup: F,
) -> Result<SecretValue, SecretError>
where
    F: Fn(&str) -> Option<String>,
{
    match source {
        SecretSource::EnvVar(env_var) => {
            let raw = env_lookup(env_var).ok_or_else(|| SecretError::MissingEnvVar {
                env_var: env_var.clone(),
            })?;
            parse_secret_content(env_var, &raw)
        }
        SecretSource::FilePathEnvVar(env_var) => {
            let raw_path = env_lookup(env_var).ok_or_else(|| SecretError::MissingEnvVar {
                env_var: env_var.clone(),
            })?;
            validate_secret_file_path_str(env_var, &raw_path)?;
            load_secret_from_file(env_var, Path::new(raw_path.trim()))
        }
    }
}

pub fn probe_secret_with_env<F>(
    source: &SecretSource,
    env_lookup: &F,
) -> Option<Result<SecretValue, SecretError>>
where
    F: Fn(&str) -> Option<String>,
{
    env_lookup(source.env_var())?;
    Some(load_secret_with_env(source, env_lookup))
}

pub fn load_secret_from_file(env_var: &str, path: &Path) -> Result<SecretValue, SecretError> {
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

    let sym_meta = std::fs::symlink_metadata(path).map_err(|err| SecretError::FileReadFailed {
        env_var: env_var.to_string(),
        kind: err.kind(),
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(SecretError::SymlinkRejected {
            env_var: env_var.to_string(),
        });
    }
    if !sym_meta.file_type().is_file() {
        return Err(SecretError::NotRegularFile {
            env_var: env_var.to_string(),
        });
    }
    check_file_permissions(env_var, &sym_meta)?;
    if sym_meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::FileTooLarge {
            env_var: env_var.to_string(),
            max_bytes: MAX_SECRET_FILE_BYTES,
        });
    }

    let file = File::open(path).map_err(|err| SecretError::FileReadFailed {
        env_var: env_var.to_string(),
        kind: err.kind(),
    })?;
    let fd_meta = file.metadata().map_err(|err| SecretError::FileReadFailed {
        env_var: env_var.to_string(),
        kind: err.kind(),
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(SecretError::NotRegularFile {
            env_var: env_var.to_string(),
        });
    }
    check_file_identity(env_var, &sym_meta, &fd_meta)?;
    check_file_permissions(env_var, &fd_meta)?;
    if fd_meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::FileTooLarge {
            env_var: env_var.to_string(),
            max_bytes: MAX_SECRET_FILE_BYTES,
        });
    }

    let mut raw_bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|err| SecretError::FileReadFailed {
            env_var: env_var.to_string(),
            kind: err.kind(),
        })?;
    if raw_bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(SecretError::FileTooLarge {
            env_var: env_var.to_string(),
            max_bytes: MAX_SECRET_FILE_BYTES,
        });
    }

    let raw_text = String::from_utf8(raw_bytes).map_err(|_| SecretError::InvalidUtf8 {
        env_var: env_var.to_string(),
    })?;
    parse_secret_content(env_var, &raw_text)
}

pub fn load_ca_certs_from_file_env<F>(
    env_var: &str,
    env_lookup: F,
) -> Result<Vec<Vec<u8>>, OpenObserveError>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_path = env_lookup(env_var).ok_or_else(|| OpenObserveError::ClientBuild {
        reason: format!("missing CA certificate file path in environment variable '{env_var}'"),
    })?;
    if raw_path.contains('\0') || raw_path.contains('\n') || raw_path.contains('\r') {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("invalid CA file path in '{env_var}': control characters rejected"),
        });
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("invalid CA file path in '{env_var}': path must not be empty"),
        });
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("CA file path in '{env_var}' must be absolute"),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("CA file path in '{env_var}' must not contain '..'"),
        });
    }
    let sym_meta =
        std::fs::symlink_metadata(path).map_err(|err| OpenObserveError::ClientBuild {
            reason: format!("failed to inspect CA file in '{env_var}': {}", err.kind()),
        })?;
    if sym_meta.file_type().is_symlink() {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("CA file referenced by '{env_var}' must not be a symlink"),
        });
    }
    if !sym_meta.file_type().is_file() {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("CA file referenced by '{env_var}' must be a regular file"),
        });
    }
    if sym_meta.len() > MAX_CA_BUNDLE_BYTES {
        return Err(OpenObserveError::ClientBuild {
            reason: format!(
                "CA file referenced by '{env_var}' exceeds {MAX_CA_BUNDLE_BYTES} byte cap"
            ),
        });
    }
    let file = File::open(path).map_err(|err| OpenObserveError::ClientBuild {
        reason: format!("failed to open CA file in '{env_var}': {}", err.kind()),
    })?;
    let mut raw = Vec::new();
    file.take(MAX_CA_BUNDLE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| OpenObserveError::ClientBuild {
            reason: format!("failed to read CA file in '{env_var}': {}", err.kind()),
        })?;
    if raw.len() as u64 > MAX_CA_BUNDLE_BYTES {
        return Err(OpenObserveError::ClientBuild {
            reason: format!(
                "CA file referenced by '{env_var}' exceeds {MAX_CA_BUNDLE_BYTES} byte cap"
            ),
        });
    }
    parse_pem_certificates(&raw).map_err(|reason| OpenObserveError::ClientBuild { reason })
}

#[cfg(unix)]
fn check_file_permissions(env_var: &str, meta: &std::fs::Metadata) -> Result<(), SecretError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o027 != 0 {
        return Err(SecretError::InsecurePermissions {
            env_var: env_var.to_string(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file_permissions(_env_var: &str, _meta: &std::fs::Metadata) -> Result<(), SecretError> {
    Ok(())
}

#[cfg(unix)]
fn check_file_identity(
    env_var: &str,
    sym_meta: &std::fs::Metadata,
    fd_meta: &std::fs::Metadata,
) -> Result<(), SecretError> {
    use std::os::unix::fs::MetadataExt;

    if sym_meta.dev() != fd_meta.dev() || sym_meta.ino() != fd_meta.ino() {
        return Err(SecretError::FileIdentityChanged {
            env_var: env_var.to_string(),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_file_identity(
    _env_var: &str,
    _sym_meta: &std::fs::Metadata,
    _fd_meta: &std::fs::Metadata,
) -> Result<(), SecretError> {
    Ok(())
}
