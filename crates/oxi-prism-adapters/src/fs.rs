//! Filesystem loading, private atomic writes, and safe OS-level file locking (`File::lock()`).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use oxi_prism_core::config::PrismConfig;
use oxi_prism_core::inventory::InventoryDocument;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FsAdapterError {
    #[error("failed reading '{path}': {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed writing '{path}': {reason}")]
    Write { path: String, reason: String },
    #[error("failed acquiring file lock '{path}': {reason}")]
    Lock { path: String, reason: String },
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: &'static str },
    #[error(transparent)]
    Config(#[from] oxi_prism_core::config::ConfigError),
    #[error(transparent)]
    Inventory(#[from] oxi_prism_core::inventory::InventoryError),
}

pub fn load_prism_config(path: &Path) -> Result<PrismConfig, FsAdapterError> {
    let raw = std::fs::read_to_string(path).map_err(|source| FsAdapterError::Read {
        path: path.display().to_string(),
        source,
    })?;
    Ok(PrismConfig::parse_toml(&raw)?)
}

pub fn load_inventory(path: &Path) -> Result<InventoryDocument, FsAdapterError> {
    let raw = std::fs::read_to_string(path).map_err(|source| FsAdapterError::Read {
        path: path.display().to_string(),
        source,
    })?;
    Ok(InventoryDocument::parse_json(&raw)?)
}

/// Acquire an exclusive OS-level advisory lock (`flock` on Unix / `LockFileEx` on Windows)
/// using safe Rust stdlib `File::lock()`.
pub fn acquire_exclusive_lock(lock_path: &Path) -> Result<File, FsAdapterError> {
    validate_safe_state_path(lock_path)?;
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|err| FsAdapterError::Lock {
            path: lock_path.display().to_string(),
            reason: format!("create parent dir failed: {}", err.kind()),
        })?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(lock_path)
        && meta.file_type().is_symlink()
    {
        return Err(FsAdapterError::Lock {
            path: lock_path.display().to_string(),
            reason: "lock path must not be a symlink".to_string(),
        });
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path).map_err(|err| FsAdapterError::Lock {
        path: lock_path.display().to_string(),
        reason: format!("open lock file failed: {}", err.kind()),
    })?;
    file.lock().map_err(|err| FsAdapterError::Lock {
        path: lock_path.display().to_string(),
        reason: format!("flock failed: {}", err.kind()),
    })?;
    Ok(file)
}

/// Atomically write bytes to a private (0600) file via sibling temp file + `sync_all()` + `rename()`.
pub fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), FsAdapterError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    validate_safe_state_path(path)?;
    let parent = path.parent().ok_or_else(|| FsAdapterError::InvalidPath {
        path: path.display().to_string(),
        reason: "path has no parent directory",
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|err| FsAdapterError::Write {
            path: path.display().to_string(),
            reason: format!("create parent dir failed: {}", err.kind()),
        })?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(FsAdapterError::Write {
            path: path.display().to_string(),
            reason: "refusing to overwrite symlink".to_string(),
        });
    }

    let file_name =
        path.file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| FsAdapterError::InvalidPath {
                path: path.display().to_string(),
                reason: "invalid file name",
            })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut tmp_file = opts.open(&tmp_path).map_err(|err| FsAdapterError::Write {
        path: tmp_path.display().to_string(),
        reason: format!("create temp file failed: {}", err.kind()),
    })?;

    if let Err(err) = tmp_file.write_all(bytes).and_then(|_| tmp_file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(FsAdapterError::Write {
            path: path.display().to_string(),
            reason: format!("write/sync temp file failed: {}", err.kind()),
        });
    }
    drop(tmp_file);

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(FsAdapterError::Write {
            path: path.display().to_string(),
            reason: format!("atomic rename failed: {}", err.kind()),
        });
    }
    Ok(())
}

pub fn validate_safe_state_path(path: &Path) -> Result<(), FsAdapterError> {
    if !path.is_absolute() {
        return Err(FsAdapterError::InvalidPath {
            path: path.display().to_string(),
            reason: "state/ledger path must be absolute",
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(FsAdapterError::InvalidPath {
            path: path.display().to_string(),
            reason: "state/ledger path must not contain '..'",
        });
    }
    Ok(())
}
