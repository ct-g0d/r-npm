//! The `install-strategy` setting and the link helpers its layouts share.
//! The linked layout itself is npm's isolated tree, in `isolated.rs`.

use anyhow::{anyhow, Result};
use std::fs;
use std::path::Path;

use rnpm_fs::junction::{create_junction, is_junction, remove_dir_all_safe, remove_junction};
use rnpm_lockfile::{LockfilePackage, LockfileV3};

/// Strategy used for installing packages into node_modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallStrategy {
    #[default]
    Hoisted,
    Linked,
    Nested,
    Shallow,
}

impl std::str::FromStr for InstallStrategy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "hoisted" => Ok(InstallStrategy::Hoisted),
            "linked" => Ok(InstallStrategy::Linked),
            "nested" => Ok(InstallStrategy::Nested),
            "shallow" => Ok(InstallStrategy::Shallow),
            other => Err(anyhow!(
                "Unknown install strategy: '{other}'. Valid strategies are: hoisted, linked, nested, shallow"
            )),
        }
    }
}

impl std::fmt::Display for InstallStrategy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InstallStrategy::Hoisted => write!(f, "hoisted"),
            InstallStrategy::Linked => write!(f, "linked"),
            InstallStrategy::Nested => write!(f, "nested"),
            InstallStrategy::Shallow => write!(f, "shallow"),
        }
    }
}

/// Safely creates or replaces an NTFS junction or directory.
pub fn create_or_replace_junction(link: &Path, target: &Path) -> Result<()> {
    let link_v = rnpm_fs::to_verbatim_path(link);
    let target_v = rnpm_fs::to_verbatim_path(target);
    if let Some(parent) = link_v.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(&link_v) {
        if meta.file_type().is_symlink() || is_junction(&link_v).unwrap_or(false) {
            let _ = remove_junction(&link_v);
            #[cfg(unix)]
            let _ = fs::remove_file(&link_v);
            #[cfg(windows)]
            let _ = fs::remove_dir(&link_v).or_else(|_| fs::remove_file(&link_v));
        } else if meta.is_dir() {
            let _ = remove_dir_all_safe(&link_v);
        } else {
            let _ = fs::remove_file(&link_v);
        }
    }
    create_junction(&link_v, &target_v).map_err(|e| {
        anyhow!(
            "Failed to create junction from {:?} to {:?}: {}",
            link,
            target,
            e
        )
    })?;
    Ok(())
}

/// Recursively copies a directory (used for native addon fallbacks).
pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !dst.exists() {
        fs::create_dir_all(dst)?;
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let entry_type = entry.file_type()?;
        let target_path = dst.join(entry.file_name());
        if entry_type.is_dir() {
            copy_dir_recursive(&entry.path(), &target_path)?;
        } else {
            fs::copy(entry.path(), &target_path)?;
        }
    }
    Ok(())
}

/// Resolves a dependency from an arbitrary consumer location in a LockfileV3 tree,
/// reusing `buf` across ancestor scope probes to avoid per-probe heap allocations.
pub fn resolve_lockfile_dep_ref_with_buf<'a>(
    lockfile: &'a LockfileV3,
    consumer_loc: &str,
    dep_name: &str,
    buf: &mut String,
) -> Option<(&'a str, &'a LockfilePackage)> {
    for scope in rnpm_solver::hoisting::iter_ancestor_scopes(consumer_loc) {
        buf.clear();
        if !scope.is_empty() {
            buf.push_str(scope);
            buf.push('/');
        }
        buf.push_str("node_modules/");
        buf.push_str(dep_name);
        if let Some((key, pkg)) = lockfile.packages.get_key_value(buf.as_str()) {
            return Some((key.as_str(), pkg));
        }
    }
    None
}

/// Resolves a dependency from an arbitrary consumer location in a LockfileV3 tree.
pub fn resolve_lockfile_dep<'a>(
    lockfile: &'a LockfileV3,
    consumer_loc: &str,
    dep_name: &str,
) -> Option<(String, &'a LockfilePackage)> {
    let mut buf = String::with_capacity(consumer_loc.len() + dep_name.len() + 16);
    resolve_lockfile_dep_ref_with_buf(lockfile, consumer_loc, dep_name, &mut buf)
        .map(|(k, pkg)| (k.to_string(), pkg))
}
