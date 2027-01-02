//! Hardened environment & 0600/0440 secret-file loader adapter (zero symlinks, dev/ino verified).

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path};

use oxi_prism_core::openobserve::OpenObserveError;
use oxi_prism_core::ports::SecretStorePort;
use oxi_prism_core::secrets::{
    MAX_SECRET_FILE_BYTES, SecretError, SecretSource, SecretValue, parse_secret_content,
    validate_secret_file_path_str,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::{Error as PemError, PemObject as _, SectionKind};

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
    load_ca_certs_from_path_str(env_var, &raw_path)
}

pub fn load_ca_certs_from_file_env_os<F>(
    env_var: &str,
    env_lookup: F,
) -> Result<Vec<Vec<u8>>, OpenObserveError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let raw_os = env_lookup(env_var).ok_or_else(|| OpenObserveError::ClientBuild {
        reason: format!("missing CA certificate file path in environment variable '{env_var}'"),
    })?;
    let raw_path = raw_os
        .into_string()
        .map_err(|_| OpenObserveError::ClientBuild {
            reason: format!(
                "non-UTF-8 CA certificate file path in environment variable '{env_var}'"
            ),
        })?;
    load_ca_certs_from_path_str(env_var, &raw_path)
}

pub fn load_ca_certs_from_process_env(env_var: &str) -> Result<Vec<Vec<u8>>, OpenObserveError> {
    load_ca_certs_from_file_env_os(env_var, |name| std::env::var_os(name))
}

fn load_ca_certs_from_path_str(
    env_var: &str,
    raw_path: &str,
) -> Result<Vec<Vec<u8>>, OpenObserveError> {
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
    check_ca_file_permissions(env_var, &sym_meta)?;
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
    let fd_meta = file
        .metadata()
        .map_err(|err| OpenObserveError::ClientBuild {
            reason: format!(
                "failed to inspect open CA file in '{env_var}': {}",
                err.kind()
            ),
        })?;
    if !fd_meta.file_type().is_file() {
        return Err(OpenObserveError::ClientBuild {
            reason: format!("CA file referenced by '{env_var}' must be a regular file"),
        });
    }
    check_file_identity(env_var, &sym_meta, &fd_meta).map_err(|err| {
        OpenObserveError::ClientBuild {
            reason: err.to_string(),
        }
    })?;
    check_ca_file_permissions(env_var, &fd_meta)?;
    if fd_meta.len() > MAX_CA_BUNDLE_BYTES {
        return Err(OpenObserveError::ClientBuild {
            reason: format!(
                "CA file referenced by '{env_var}' exceeds {MAX_CA_BUNDLE_BYTES} byte cap"
            ),
        });
    }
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
    parse_ca_certs_pem(&raw).map_err(|reason| OpenObserveError::ClientBuild { reason })
}

fn sanitize_pem_error(err: &PemError) -> String {
    match err {
        PemError::MissingSectionEnd { .. } => "unterminated CERTIFICATE PEM block".to_string(),
        PemError::IllegalSectionStart { .. } => "malformed PEM section BEGIN marker".to_string(),
        PemError::Base64Decode(_) => "invalid base64 payload in PEM block".to_string(),
        PemError::Io(_) => "I/O error while parsing CA PEM bundle".to_string(),
        PemError::NoItemsFound => "no CERTIFICATE PEM blocks found in CA bundle".to_string(),
        PemError::SectionTooLarge => "PEM block exceeds maximum supported size".to_string(),
        _ => "invalid CA certificate PEM encoding".to_string(),
    }
}

fn validate_certificate_only_pem_markers(pem_text: &str) -> Result<usize, String> {
    let mut in_cert = false;
    let mut cert_count = 0usize;
    for raw_line in pem_text.split(['\n', '\r']) {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t']);
        let trimmed_both = trimmed_end.trim_start_matches([' ', '\t']);
        if trimmed_both.starts_with("-----BEGIN ") || trimmed_both.starts_with("-----END ") {
            if trimmed_end != trimmed_both {
                return Err("indented PEM markers are forbidden in CA bundle".to_string());
            }
            if let Some(rest) = trimmed_end.strip_prefix("-----BEGIN ")
                && let Some(label) = rest.strip_suffix("-----")
            {
                if label != "CERTIFICATE" {
                    return Err("CA bundle may contain only CERTIFICATE PEM blocks".to_string());
                }
                if in_cert {
                    return Err("nested BEGIN CERTIFICATE header in PEM bundle".to_string());
                }
                in_cert = true;
            } else if let Some(rest) = trimmed_end.strip_prefix("-----END ")
                && let Some(label) = rest.strip_suffix("-----")
            {
                if label != "CERTIFICATE" || !in_cert {
                    return Err("unexpected END marker in CA PEM bundle".to_string());
                }
                in_cert = false;
                cert_count += 1;
            } else {
                return Err("malformed PEM marker in CA bundle".to_string());
            }
        }
    }
    if in_cert {
        return Err("unterminated CERTIFICATE PEM block".to_string());
    }
    if cert_count == 0 {
        return Err("no CERTIFICATE PEM blocks found in CA bundle".to_string());
    }
    Ok(cert_count)
}

fn parse_ca_certs_pem(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "CA bundle is not valid UTF-8".to_string())?;
    if text.trim().is_empty() {
        return Err("no CERTIFICATE PEM blocks found in CA bundle".to_string());
    }
    let expected_count = validate_certificate_only_pem_markers(text)?;

    let mut parsed = Vec::with_capacity(expected_count);
    let mut validator = rustls::RootCertStore::empty();
    for item in <(SectionKind, Vec<u8>)>::pem_slice_iter(raw) {
        let (kind, der) = item.map_err(|err| sanitize_pem_error(&err))?;
        if kind != SectionKind::Certificate {
            return Err("CA bundle may contain only CERTIFICATE PEM blocks".to_string());
        }
        if der.is_empty() {
            return Err("empty CERTIFICATE PEM block".to_string());
        }
        validator
            .add(CertificateDer::from(der.clone()))
            .map_err(|err| format!("invalid CA X.509 certificate: {err}"))?;
        parsed.push(der);
    }
    if parsed.len() != expected_count {
        return Err("CA PEM bundle certificate count mismatch".to_string());
    }
    Ok(parsed)
}

#[cfg(unix)]
fn check_ca_file_permissions(
    env_var: &str,
    meta: &std::fs::Metadata,
) -> Result<(), OpenObserveError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o002 != 0 {
        return Err(OpenObserveError::ClientBuild {
            reason: format!(
                "CA file referenced by '{env_var}' has world-writable permissions {mode:04o}"
            ),
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_ca_file_permissions(
    _env_var: &str,
    _meta: &std::fs::Metadata,
) -> Result<(), OpenObserveError> {
    Ok(())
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn unique_tmp_path(name: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "oxi-prism-secrets-test-{}-{id}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn ca_loader_rejects_missing_empty_relative_parent_control_and_directory_paths() {
        let missing = load_ca_certs_from_file_env("TEST_CA", |_| None)
            .expect_err("missing env must fail closed");
        assert!(missing.to_string().contains("missing CA certificate"));

        for bad in [
            "",
            "   ",
            "relative/ca.pem",
            "/tmp/../ca.pem",
            "/tmp/ca\n.pem",
        ] {
            let err = load_ca_certs_from_file_env("TEST_CA", |_| Some(bad.to_string()))
                .expect_err("invalid path must fail closed");
            assert!(matches!(err, OpenObserveError::ClientBuild { .. }));
        }

        let dir = unique_tmp_path("ca-dir");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let dir_str = dir.to_string_lossy().into_owned();
        let dir_err = load_ca_certs_from_file_env("TEST_CA", |_| Some(dir_str.clone()))
            .expect_err("directory must fail closed");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(dir_err.to_string().contains("regular file"));
    }

    #[test]
    fn ca_loader_rejects_private_key_malformed_and_corrupt_x509_pem() {
        let key_canary = "SyntheticPrivateKeyCanaryPayload123456";
        let key_label = "PRIVATE KEY";
        let key_begin = format!("-----BEGIN {key_label}-----");
        let key_end = format!("-----END {key_label}-----");
        let private_key_pem = format!("{key_begin}\n{key_canary}\n{key_end}\n");
        let key_err = parse_ca_certs_pem(private_key_pem.as_bytes())
            .expect_err("private key block must be rejected");
        assert!(key_err.contains("only CERTIFICATE"));
        assert!(!key_err.contains(key_canary));

        let bad_der = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let der_err =
            parse_ca_certs_pem(bad_der.as_bytes()).expect_err("corrupt X.509 DER must be rejected");
        assert!(der_err.contains("invalid CA X.509 certificate"));

        let unterminated = "-----BEGIN CERTIFICATE-----\nAAAA\n";
        let unt_err = parse_ca_certs_pem(unterminated.as_bytes())
            .expect_err("unterminated block must be rejected");
        assert!(unt_err.contains("unterminated"));

        // Parser-differential adversarial negatives (bare CR, nested BEGIN, mixed key, indented block).
        let bare_cr_key = format!(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nnote\r{key_begin}\r{key_canary}\r{key_end}\r\n"
        );
        let bare_cr_key_err = parse_ca_certs_pem(bare_cr_key.as_bytes())
            .expect_err("bare-CR private key must be rejected");
        assert!(bare_cr_key_err.contains("only CERTIFICATE"));
        assert!(!bare_cr_key_err.contains(key_canary));

        let bare_cr_nested = "-----BEGIN CERTIFICATE-----\nAA\r-----BEGIN CERTIFICATE-----\rAA\n-----END CERTIFICATE-----\n";
        let nested_err = parse_ca_certs_pem(bare_cr_nested.as_bytes())
            .expect_err("bare-CR nested BEGIN CERTIFICATE must be rejected");
        assert!(nested_err.contains("nested BEGIN CERTIFICATE"));

        let mixed_bundle = format!(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{key_begin}\n{key_canary}\n{key_end}\n"
        );
        let mixed_err = parse_ca_certs_pem(mixed_bundle.as_bytes())
            .expect_err("mixed cert+key bundle must be rejected");
        assert!(mixed_err.contains("only CERTIFICATE"));
        assert!(!mixed_err.contains(key_canary));

        let indented_corrupt = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n  -----BEGIN CERTIFICATE-----\nCORRUPT!!!\n  -----END CERTIFICATE-----\n";
        let indented_err = parse_ca_certs_pem(indented_corrupt.as_bytes())
            .expect_err("indented PEM marker must be rejected");
        assert!(indented_err.contains("indented PEM markers"));

        assert!(parse_ca_certs_pem(b"   \n").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ca_loader_rejects_non_utf8_env_symlinks_and_writable_permissions() {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::PermissionsExt;

        let non_utf8 = OsString::from_vec(vec![b'/', b't', b'm', b'p', b'/', 0xff]);
        let utf8_err = load_ca_certs_from_file_env_os("TEST_CA", |_| Some(non_utf8.clone()))
            .expect_err("non-UTF-8 env var must fail closed");
        assert!(utf8_err.to_string().contains("non-UTF-8"));

        let target = unique_tmp_path("ca-target.pem");
        let link = unique_tmp_path("ca-link.pem");
        std::fs::write(&target, b"placeholder").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");
        let link_str = link.to_string_lossy().into_owned();
        let sym_err = load_ca_certs_from_file_env("TEST_CA", |_| Some(link_str.clone()))
            .expect_err("symlinked CA file must fail closed");
        assert!(sym_err.to_string().contains("symlink"));
        let _ = std::fs::remove_file(&link);

        for mode in [0o646, 0o666] {
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
                .expect("chmod world-writable");
            let path_str = target.to_string_lossy().into_owned();
            let perm_err = load_ca_certs_from_file_env("TEST_CA", |_| Some(path_str.clone()))
                .expect_err("world-writable CA file must fail closed");
            assert!(
                perm_err.to_string().contains("world-writable permissions"),
                "mode={mode:04o} err={perm_err}"
            );
        }
        let _ = std::fs::remove_file(&target);
    }
}
