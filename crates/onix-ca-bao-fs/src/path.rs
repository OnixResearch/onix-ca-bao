//! Clean absolute path, plain filename, and ancestor non-symlink hygiene helpers.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::BaoFsError;

/// Validate that `name` is a plain single-segment filename without path separators,
/// traversal tokens (`.` or `..`), NUL bytes, or ASCII control characters.
pub fn validate_plain_filename(name: &str) -> Result<(), BaoFsError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(BaoFsError::UnsafePath(String::from(
            "filename must be a non-empty single path segment without separators or control characters",
        )));
    }
    Ok(())
}

/// Return `true` iff `path` is a clean absolute UTF-8 path containing no `.`, `..`, NUL,
/// ASCII control characters, or redundant `/` separators.
#[must_use]
pub fn is_clean_absolute_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if raw.is_empty() || !path.is_absolute() || raw.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return false;
    }
    if raw != "/" {
        let trimmed = raw.strip_prefix('/').unwrap_or(raw);
        for segment in trimmed.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return false;
            }
        }
    }
    let mut saw_root = false;
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) => saw_root = true,
            Component::Normal(_) => {}
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    saw_root
}

/// Verify that `path` is a clean absolute path and that no existing ancestor component is a
/// symlink or non-directory. When `require_all_exist` is `true`, every component must exist
/// and `fs::canonicalize(path)` must equal `path`.
pub fn check_ancestors_no_symlinks(path: &Path, require_all_exist: bool) -> Result<(), BaoFsError> {
    if !is_clean_absolute_path(path) {
        return Err(BaoFsError::UnsafePath(String::from(
            "path must be a clean absolute UTF-8 path without traversal or control characters",
        )));
    }
    let mut prefix = PathBuf::new();
    for component in path.components() {
        prefix.push(component.as_os_str());
        match fs::symlink_metadata(&prefix) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(BaoFsError::UnsafePath(String::from(
                        "path must not traverse symlinks",
                    )));
                }
                if !meta.is_dir() {
                    return Err(BaoFsError::UnsafePath(String::from(
                        "path ancestor component is not a directory",
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && !require_all_exist => break,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(BaoFsError::NotFound(String::from(
                    "required directory path does not exist",
                )));
            }
            Err(err) => {
                return Err(BaoFsError::Io(format!(
                    "failed to inspect path metadata: {err}"
                )));
            }
        }
    }
    if require_all_exist {
        let canonical = fs::canonicalize(path)
            .map_err(|err| BaoFsError::Io(format!("failed to canonicalize path: {err}")))?;
        if canonical != path {
            return Err(BaoFsError::UnsafePath(String::from(
                "directory path is not canonical",
            )));
        }
    }
    Ok(())
}
