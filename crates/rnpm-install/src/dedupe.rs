use anyhow::{Context, Result};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::prune::{extract_package_name_from_path, scan_node_modules_with_links};
use rnpm_core::manifest::{Manifest, PackageBin};
use rnpm_core::semver::{Range, Version};
use rnpm_fs::junction::{
    is_dir_entry_reparse_or_symlink, is_junction, read_junction_target, remove_dir_all_safe,
};
use rnpm_lockfile::{LockfilePackage, LockfileV3};

/// Options controlling `npm dedupe` and `npm find-dupes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupeOptions {
    /// Project root directory. Defaults to ".".
    pub project_dir: PathBuf,
    /// Report deduplication actions without modifying files or lockfile.
    pub dry_run: bool,
    /// Specific package names to deduplicate. If empty, dedupes all packages.
    pub packages: Vec<String>,
}

impl Default for DedupeOptions {
    fn default() -> Self {
        Self {
            project_dir: PathBuf::from("."),
            dry_run: false,
            packages: Vec::new(),
        }
    }
}

impl DedupeOptions {
    pub fn new(project_dir: impl Into<PathBuf>) -> Self {
        Self {
            project_dir: project_dir.into(),
            ..Default::default()
        }
    }

    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    pub fn with_packages(mut self, packages: Vec<String>) -> Self {
        self.packages = packages;
        self
    }
}

/// Type of deduplication action taken for a package.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DedupeActionType {
    /// Redundant duplicate deleted because an existing shallowest ancestor satisfies the semver requirement.
    DeleteDuplicate,
    /// Duplicate hoisted to shallowest ancestor level and redundant copies deleted.
    HoistAndDedupe,
}

/// A specific deduplication action performed or simulated.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DedupeAction {
    pub package_name: String,
    pub original_path: String,
    pub target_path: String,
    pub version: String,
    pub action_type: DedupeActionType,
    pub reason: String,
}

/// Structured summary of deduplication execution.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct DedupeSummary {
    /// List of relative POSIX paths of redundant packages removed.
    pub removed_packages: Vec<String>,
    /// List of packages hoisted: (from_path, to_path).
    pub hoisted_packages: Vec<(String, String)>,
    /// List of all deduplication actions.
    pub actions: Vec<DedupeAction>,
}

/// Combined single-scan execution result containing summary, derived `ReifyReport`,
/// and preloaded/updated `LockfileV3`.
#[derive(Debug, Clone)]
pub struct DedupeExecution {
    pub summary: DedupeSummary,
    pub report: crate::ReifyReport,
    pub lockfile: Option<LockfileV3>,
}

#[derive(Debug, Clone)]
struct InstalledPackage {
    path: String,
    name: String,
    version: Option<String>,
    parsed_version: Option<Version>,
    parent_path: String,
    dependencies: HashMap<String, String>,
    bin_entries: Vec<(String, String)>,
    depth: usize,
    is_link: bool,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = <Option<T> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Default, serde::Deserialize)]
struct LightPackageManifest {
    name: Option<String>,
    version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    dependencies: HashMap<String, String>,
    #[serde(
        default,
        rename = "optionalDependencies",
        deserialize_with = "deserialize_null_default"
    )]
    optional_dependencies: HashMap<String, String>,
    #[serde(
        default,
        rename = "peerDependencies",
        deserialize_with = "deserialize_null_default"
    )]
    peer_dependencies: HashMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    bin: Option<PackageBin>,
}

fn read_light_manifest(path: &Path) -> Option<LightPackageManifest> {
    let bytes = std::fs::read(path).ok()?;
    let trimmed = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice::<LightPackageManifest>(trimmed).ok()
}

enum CachedRange {
    Range(Range),
    ExactVersion(Version),
    Literal,
}

struct RangeCache {
    cache: HashMap<String, CachedRange>,
}

impl RangeCache {
    fn new() -> Self {
        Self {
            cache: HashMap::new(),
        }
    }

    fn matches(&mut self, ver_str: &str, parsed_ver: Option<&Version>, range_str: &str) -> bool {
        let clean_range = range_str.trim();
        if clean_range == "*" || clean_range.is_empty() || clean_range == "latest" {
            return true;
        }
        let Some(v) = parsed_ver else {
            return false;
        };
        if let Some(entry) = self.cache.get(clean_range) {
            return match entry {
                CachedRange::Range(r) => r.satisfies(v),
                CachedRange::ExactVersion(expected) => v == expected,
                CachedRange::Literal => clean_range == ver_str,
            };
        }
        let entry = if let Ok(r) = Range::parse(clean_range) {
            CachedRange::Range(r)
        } else if let Ok(expected) = Version::parse(clean_range) {
            CachedRange::ExactVersion(expected)
        } else {
            CachedRange::Literal
        };
        let result = match &entry {
            CachedRange::Range(r) => r.satisfies(v),
            CachedRange::ExactVersion(expected) => v == expected,
            CachedRange::Literal => clean_range == ver_str,
        };
        self.cache.insert(clean_range.to_string(), entry);
        result
    }
}

/// Helper to check if a version string satisfies a declared semver range string.
pub fn version_matches_range(ver_str: &str, range_str: &str) -> bool {
    let clean_range = range_str.trim();
    if clean_range == "*" || clean_range.is_empty() || clean_range == "latest" {
        return true;
    }

    let Ok(v) = Version::parse(ver_str) else {
        return false;
    };

    if let Ok(r) = Range::parse(clean_range) {
        r.satisfies(&v)
    } else if let Ok(expected) = Version::parse(clean_range) {
        v == expected
    } else {
        // Fallback exact match or loose acceptance
        clean_range == ver_str
    }
}

/// Cleans up empty parent directories up to `stop_dir`.
fn clean_empty_ancestor_dirs(mut dir: PathBuf, stop_dir: &Path) {
    while dir != stop_dir && dir.starts_with(stop_dir) {
        if let Ok(mut entries) = std::fs::read_dir(&dir) {
            if entries.next().is_none() {
                let _ = std::fs::remove_dir(&dir);
            } else {
                break;
            }
        } else {
            break;
        }
        if let Some(parent) = dir.parent() {
            dir = parent.to_path_buf();
        } else {
            break;
        }
    }
}

/// Recursively moves or copies a directory from `src` to `dst`.
fn move_or_copy_directory(src: &Path, dst: &Path) -> Result<()> {
    if src == dst {
        return Ok(());
    }

    if let Some(parent) = dst.parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Attempt fast atomic rename first
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }

    // Fallback: recursive copy and delete
    copy_dir_recursive(src, dst)?;
    remove_dir_all_safe(src)?;
    Ok(())
}

fn copy_symlink_or_junction(src: &Path, dst: &Path, is_dir_hint: bool) -> Result<()> {
    let target = read_junction_target(src)
        .or_else(|_| std::fs::read_link(src))
        .with_context(|| format!("Failed to read link target of {}", src.display()))?;
    #[cfg(windows)]
    {
        if is_junction(src).unwrap_or(false) {
            let abs_target = if target.is_relative() {
                src.parent()
                    .map_or_else(|| target.clone(), |p| p.join(&target))
            } else {
                target
            };
            rnpm_fs::junction::create_junction(dst, &abs_target).map_err(|e| {
                anyhow::anyhow!("Failed to recreate junction {}: {e}", dst.display())
            })?;
            return Ok(());
        }
        if is_dir_hint {
            if std::os::windows::fs::symlink_dir(&target, dst).is_err() {
                let abs_target = if target.is_relative() {
                    src.parent()
                        .map_or_else(|| target.clone(), |p| p.join(&target))
                } else {
                    target
                };
                rnpm_fs::junction::create_junction(dst, &abs_target).map_err(|e| {
                    anyhow::anyhow!("Failed to recreate dir link {}: {e}", dst.display())
                })?;
            }
        } else {
            std::os::windows::fs::symlink_file(&target, dst)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = is_dir_hint;
        std::os::unix::fs::symlink(&target, dst)?;
        Ok(())
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let entry_path = entry.path();
        let file_name = entry.file_name();
        let target_path = dst.join(file_name);
        let file_type = entry.file_type()?;

        if is_dir_entry_reparse_or_symlink(&entry, &file_type) {
            let is_dir_hint = entry_path.is_dir();
            copy_symlink_or_junction(&entry_path, &target_path, is_dir_hint)?;
        } else if file_type.is_dir() {
            copy_dir_recursive(&entry_path, &target_path)?;
        } else {
            std::fs::copy(&entry_path, &target_path)?;
        }
    }
    Ok(())
}

fn shim_belongs_to_target(bin_dir: &Path, bin_name: &str, expected_rel: &str) -> bool {
    let expected_nm_posix = expected_rel
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let expected_from_bin_posix = if expected_nm_posix.starts_with("../") {
        expected_nm_posix.clone()
    } else {
        format!("../{expected_nm_posix}")
    };
    let expected_from_bin_win = expected_from_bin_posix.replace('/', "\\");
    let check_file = |path: &Path| -> Option<bool> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() {
            let link_target = std::fs::read_link(path).ok()?;
            let norm_link = path_clean::clean(&link_target)
                .to_string_lossy()
                .replace('\\', "/");
            let norm_expected = path_clean::clean(Path::new(&expected_from_bin_posix))
                .to_string_lossy()
                .replace('\\', "/");
            return Some(norm_link == norm_expected);
        }
        let content = std::fs::read_to_string(path).ok()?;
        // Match complete delimited relative target paths from `.bin` so e.g. `../foo/cli.js`
        // never false-matches a scoped sibling `../@scope/foo/cli.js`.
        let exact_tokens = [
            format!("$basedir/{expected_from_bin_posix}\""),
            format!("$basedir\\{expected_from_bin_win}\""),
            format!("%dp0%\\{expected_from_bin_win}\""),
            format!("\"{expected_from_bin_posix}\""),
            format!("\"{expected_from_bin_win}\""),
        ];
        Some(exact_tokens.iter().any(|tok| content.contains(tok)))
    };

    if let Some(matched) = check_file(&bin_dir.join(bin_name)) {
        return matched;
    }
    #[cfg(windows)]
    {
        if let Some(matched) = check_file(&bin_dir.join(format!("{bin_name}.cmd"))) {
            return matched;
        }
        if let Some(matched) = check_file(&bin_dir.join(format!("{bin_name}.ps1"))) {
            return matched;
        }
    }
    false
}

fn shim_exists_in_bin_dir(bin_dir: &Path, bin_name: &str) -> bool {
    if std::fs::symlink_metadata(bin_dir.join(bin_name)).is_ok() {
        return true;
    }
    #[cfg(windows)]
    {
        if std::fs::symlink_metadata(bin_dir.join(format!("{bin_name}.cmd"))).is_ok()
            || std::fs::symlink_metadata(bin_dir.join(format!("{bin_name}.ps1"))).is_ok()
        {
            return true;
        }
    }
    false
}

/// Removes `.bin` shims belonging to `pkg_dir` from its enclosing `node_modules/.bin`,
/// preserving shims owned by other surviving packages, and cleans up `.bin` if empty.
fn remove_package_bin_shims(
    pkg_dir: &Path,
    root_bin_dir: &Path,
    root_nm_dir: &Path,
    bin_entries: &[(String, String)],
) {
    if bin_entries.is_empty() {
        return;
    }
    let enclosing_bin_dir = crate::link::find_enclosing_bin_dir(pkg_dir, root_bin_dir, root_nm_dir);
    for (bin_name, script_rel) in bin_entries {
        let expected_rel = crate::link::compute_bin_target_rel(pkg_dir, &enclosing_bin_dir, script_rel);
        if !shim_belongs_to_target(&enclosing_bin_dir, bin_name, &expected_rel) {
            continue;
        }
        let _ = std::fs::remove_file(enclosing_bin_dir.join(bin_name));
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(enclosing_bin_dir.join(format!("{bin_name}.cmd")));
            let _ = std::fs::remove_file(enclosing_bin_dir.join(format!("{bin_name}.ps1")));
        }
    }
    if enclosing_bin_dir.is_dir() {
        if let Ok(mut entries) = std::fs::read_dir(&enclosing_bin_dir) {
            if entries.next().is_none() {
                let _ = std::fs::remove_dir(&enclosing_bin_dir);
            }
        }
    }
}

/// Creates `.bin` shims for a hoisted package in its enclosing `node_modules/.bin`,
/// preserving any already-existing shim when `force = false`.
fn install_package_bin_shims(
    pkg_dir: &Path,
    root_bin_dir: &Path,
    root_nm_dir: &Path,
    bin_entries: &[(String, String)],
) -> Result<()> {
    if bin_entries.is_empty() {
        return Ok(());
    }
    let enclosing_bin_dir = crate::link::find_enclosing_bin_dir(pkg_dir, root_bin_dir, root_nm_dir);
    std::fs::create_dir_all(&enclosing_bin_dir)?;
    for (bin_name, script_rel) in bin_entries {
        if shim_exists_in_bin_dir(&enclosing_bin_dir, bin_name) {
            tracing::debug!(
                "Preserving existing bin shim '{}' in {} while hoisting {}",
                bin_name,
                enclosing_bin_dir.display(),
                pkg_dir.display()
            );
            continue;
        }
        let target_rel = crate::link::compute_bin_target_rel(pkg_dir, &enclosing_bin_dir, script_rel);
        let _ = rnpm_shim::normalize_shebang(&pkg_dir.join(script_rel));
        if let Err(err) =
            rnpm_shim::create_shims_with_force(&enclosing_bin_dir, bin_name, &target_rel, false)
        {
            tracing::debug!(
                "Skipping colliding bin shim '{}' for {}: {}",
                bin_name,
                pkg_dir.display(),
                err
            );
        }
    }
    Ok(())
}

fn move_lockfile_subtree(
    lockfile: &mut LockfileV3,
    src_prefix: &str,
    effective_src: &str,
    target_path: &str,
) {
    let mut keys_to_move: Vec<String> = lockfile
        .packages
        .range(src_prefix.to_string()..)
        .take_while(|(key, _)| key.starts_with(src_prefix))
        .map(|(key, _)| key.clone())
        .collect();
    if lockfile.packages.contains_key(effective_src) {
        keys_to_move.insert(0, effective_src.to_string());
    }
    for old_key in keys_to_move {
        if let Some(pkg_meta) = lockfile.remove_package(&old_key) {
            let new_key = if old_key == effective_src {
                target_path.to_string()
            } else {
                let suffix = &old_key[effective_src.len()..];
                format!("{target_path}{suffix}")
            };
            lockfile.insert_package(&new_key, pkg_meta);
        }
    }
}

fn remove_lockfile_subtree(lockfile: &mut LockfileV3, target_key: &str) {
    lockfile.remove_package(target_key);
    let prefix = format!("{target_key}/");
    let nested_keys: Vec<String> = lockfile
        .packages
        .range(prefix.clone()..)
        .take_while(|(key, _)| key.starts_with(&prefix))
        .map(|(key, _)| key.clone())
        .collect();
    for key in nested_keys {
        lockfile.remove_package(&key);
    }
}

/// Extracts the folder package name from a relative `node_modules` path without allocating.
#[inline]
fn extract_package_name_slice(path: &str) -> &str {
    if let Some(idx) = path.rfind("/node_modules/") {
        &path[idx + "/node_modules/".len()..]
    } else if let Some(stripped) = path.strip_prefix("node_modules/") {
        stripped
    } else {
        path
    }
}

/// Extracts parent location from a `node_modules` path without allocating:
/// e.g. "node_modules/foo" -> ""
/// e.g. "node_modules/bar/node_modules/foo" -> "node_modules/bar"
#[inline]
fn get_parent_location(path: &str) -> &str {
    if let Some(idx) = path.rfind("/node_modules/") {
        &path[..idx]
    } else {
        ""
    }
}

/// Returns true if `path` exists as a regular entry, symlink (including broken symlinks), or junction.
#[inline]
fn path_occupied(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
        || path.exists()
        || is_junction(path).unwrap_or(false)
}

/// Check whether an intermediate ancestor package between `parent_path` and root `""`
/// holds a different, unremoved copy of `pkg_name` that would shadow root `node_modules/<pkg>`.
fn is_shadowed_by_ancestor(
    parent_path: &str,
    pkg_name: &str,
    installed: &HashMap<String, InstalledPackage>,
    removed: &HashSet<String>,
    buf: &mut String,
) -> bool {
    let mut cur = get_parent_location(parent_path);
    while !cur.is_empty() {
        buf.clear();
        buf.push_str(cur);
        buf.push_str("/node_modules/");
        buf.push_str(pkg_name);
        if installed.contains_key(buf.as_str()) && !removed.contains(buf.as_str()) {
            return true;
        }
        cur = get_parent_location(cur);
    }
    false
}

/// Lightweight replacement for `DependencyGraph::from_lockfile_v3` that indexes incoming
/// dependency specs directly over `lockfile.packages` with zero Node/Edge allocations.
fn build_incoming_specs_by_target<'a>(
    lockfile: &'a LockfileV3,
) -> HashMap<&'a str, Vec<&'a str>> {
    let pkg_count = lockfile.packages.len();
    let mut root_nm_by_name: HashMap<&'a str, &'a str> = HashMap::with_capacity(pkg_count);
    let mut parent_scopes: HashSet<&'a str> = HashSet::with_capacity(pkg_count / 8 + 8);

    for loc in lockfile.packages.keys() {
        let loc_str = loc.as_str();
        if let Some(leaf) = loc_str.strip_prefix("node_modules/") {
            if !leaf.contains("/node_modules/") {
                root_nm_by_name.insert(leaf, loc_str);
            }
        }
        let parent = get_parent_location(loc_str);
        if !parent.is_empty() {
            parent_scopes.insert(parent);
        }
    }

    let mut incoming: HashMap<&'a str, Vec<&'a str>> = HashMap::with_capacity(pkg_count);
    let mut candidate_buf = String::with_capacity(128);

    for (loc, pkg) in &lockfile.packages {
        let loc_str = loc.as_str();
        let is_leaf_under_root = (loc_str.is_empty()
            || (loc_str.starts_with("node_modules/") && !loc_str.contains("/node_modules/")))
            && !parent_scopes.contains(loc_str);

        let mut record_edge = |dep_name: &'a str, dep_spec: &'a str| {
            let target_loc: Option<&'a str> = if is_leaf_under_root {
                root_nm_by_name.get(dep_name).copied()
            } else {
                let mut found: Option<&'a str> = None;
                for scope in rnpm_solver::hoisting::iter_ancestor_scopes(loc_str) {
                    if scope.is_empty() {
                        found = root_nm_by_name.get(dep_name).copied();
                        break;
                    }
                    if !parent_scopes.contains(scope) {
                        continue;
                    }
                    candidate_buf.clear();
                    candidate_buf.push_str(scope);
                    candidate_buf.push_str("/node_modules/");
                    candidate_buf.push_str(dep_name);
                    if let Some((target_key, _)) =
                        lockfile.packages.get_key_value(candidate_buf.as_str())
                    {
                        found = Some(target_key.as_str());
                        break;
                    }
                }
                found
            };

            if let Some(target) = target_loc {
                incoming.entry(target).or_default().push(dep_spec);
            }
        };

        if let Some(ref deps) = pkg.dependencies {
            for (n, s) in deps {
                record_edge(n.as_str(), s.as_str());
            }
        }
        if let Some(ref dev_deps) = pkg.dev_dependencies {
            for (n, s) in dev_deps {
                record_edge(n.as_str(), s.as_str());
            }
        }
        if let Some(ref opt_deps) = pkg.optional_dependencies {
            for (n, s) in opt_deps {
                record_edge(n.as_str(), s.as_str());
            }
        }
        if let Some(ref peer_deps) = pkg.peer_dependencies {
            for (n, s) in peer_deps {
                if pkg
                    .dependencies
                    .as_ref()
                    .is_some_and(|d| d.contains_key(n))
                    || pkg
                        .optional_dependencies
                        .as_ref()
                        .is_some_and(|d| d.contains_key(n))
                    || pkg
                        .dev_dependencies
                        .as_ref()
                        .is_some_and(|d| d.contains_key(n))
                {
                    continue;
                }
                record_edge(n.as_str(), s.as_str());
            }
        }
    }

    incoming
}

/// Verifies a lockfile path (or its parent directory if missing) is writable before mutating disk.
fn check_lockfile_target_writable(path: &Path) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(_) => crate::save::check_file_writable(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                if parent.exists() {
                    let meta = std::fs::metadata(parent).with_context(|| {
                        format!("Failed to read metadata for {}", parent.display())
                    })?;
                    if meta.permissions().readonly() {
                        anyhow::bail!(
                            "Cannot write lockfile in read-only directory {}",
                            parent.display()
                        );
                    }
                    let probe = parent.join(format!(
                        ".rnpm-dedupe-write-check-{}",
                        std::process::id()
                    ));
                    match std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&probe)
                    {
                        Ok(f) => {
                            drop(f);
                            let _ = std::fs::remove_file(&probe);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("Directory {} is not writable", parent.display())
                            });
                        }
                    }
                }
            }
            Ok(())
        }
        Err(err) => {
            Err(err).with_context(|| format!("Failed to read metadata for {}", path.display()))
        }
    }
}

/// Preflight check verifying project/hidden lockfiles are writable before mutating `node_modules`.
pub fn preflight_lockfile_writable(project_dir: &Path) -> Result<()> {
    let (lockfile_path, _) = crate::resolve_lockfile_path(project_dir);
    if lockfile_path.exists() {
        check_lockfile_target_writable(&lockfile_path)?;
    } else {
        check_lockfile_target_writable(&project_dir.join("package-lock.json"))?;
    }
    let hidden_lockfile_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    if hidden_lockfile_path.exists() {
        check_lockfile_target_writable(&hidden_lockfile_path)?;
    }
    Ok(())
}

/// O(depth) path remapper checking hoisted package boundaries deepest-to-shallowest.
fn remap_path<'a>(orig: &'a str, remaps: &HashMap<String, String>) -> Cow<'a, str> {
    if remaps.is_empty() {
        return Cow::Borrowed(orig);
    }
    let mut cur = orig;
    loop {
        if let Some(target) = remaps.get(cur) {
            let suffix = &orig[cur.len()..];
            return if suffix.is_empty() {
                Cow::Owned(target.clone())
            } else {
                let mut out = String::with_capacity(target.len() + suffix.len());
                out.push_str(target);
                out.push_str(suffix);
                Cow::Owned(out)
            };
        }
        let parent = get_parent_location(cur);
        if parent.is_empty() {
            return Cow::Borrowed(orig);
        }
        cur = parent;
    }
}

fn propagate_surviving_ancestors<'a>(
    start_path: &'a str,
    hoisted: &HashSet<&str>,
    delete_idx_by_path: &HashMap<&str, usize>,
    ancestor_has_surviving_child: &mut HashSet<&'a str>,
    dropped: &mut [bool],
    worklist: &mut VecDeque<usize>,
) {
    let mut cur = get_parent_location(start_path);
    while !cur.is_empty() {
        if hoisted.contains(cur) {
            break;
        }
        if !ancestor_has_surviving_child.insert(cur) {
            break;
        }
        if let Some(&act_idx) = delete_idx_by_path.get(cur) {
            if !dropped[act_idx] {
                dropped[act_idx] = true;
                worklist.push_back(act_idx);
            }
        }
        cur = get_parent_location(cur);
    }
}

/// Traverses installed packages and package-lock.json to find and apply deduplication.
pub fn execute_dedupe(options: &DedupeOptions) -> Result<DedupeSummary> {
    Ok(execute_dedupe_with_report(options)?.summary)
}

/// Single-scan deduplication execution returning the summary, derived `ReifyReport`,
/// and loaded/updated `LockfileV3`.
pub fn execute_dedupe_with_report(options: &DedupeOptions) -> Result<DedupeExecution> {
    let project_dir = &options.project_dir;
    let node_modules_dir = project_dir.join("node_modules");

    // 1. Load root manifest (fail cleanly if present and malformed)
    let root_manifest_path = project_dir.join("package.json");
    let root_manifest = if root_manifest_path.is_file() {
        Some(
            Manifest::from_file_readonly(&root_manifest_path).with_context(|| {
                format!(
                    "Failed to read root manifest at {}",
                    root_manifest_path.display()
                )
            })?,
        )
    } else {
        None
    };

    // 2. Load lockfile (or hidden lockfile if root lockfile absent) if present, failing cleanly if malformed
    let (lockfile_path, _) = crate::resolve_lockfile_path(project_dir);
    let hidden_lockfile_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    let mut lockfile = if lockfile_path.is_file() {
        let loaded = if options.dry_run {
            LockfileV3::load_from_file_readonly(&lockfile_path)
        } else {
            LockfileV3::load_from_file(&lockfile_path)
        };
        Some(loaded.with_context(|| {
            format!("Failed to load lockfile at {}", lockfile_path.display())
        })?)
    } else {
        None
    };
    let mut hidden_lockfile = if lockfile.is_none() && hidden_lockfile_path.is_file() {
        let loaded = LockfileV3::load_from_file_readonly(&hidden_lockfile_path);
        Some(loaded.with_context(|| {
            format!(
                "Failed to load hidden lockfile at {}",
                hidden_lockfile_path.display()
            )
        })?)
    } else {
        None
    };

    if !node_modules_dir.is_dir() {
        return Ok(DedupeExecution {
            summary: DedupeSummary::default(),
            report: crate::ReifyReport {
                changes: Vec::new(),
                inventory: 1,
                peer_warnings: Vec::new(),
            },
            lockfile: lockfile.or(hidden_lockfile),
        });
    }

    // 3. Single-pass scan of installed packages on disk (with link/junction info)
    let discovered = scan_node_modules_with_links(project_dir)
        .with_context(|| format!("Failed to scan node_modules in {}", project_dir.display()))?;

    // Parallel lightweight package.json parsing when package count > 48
    let parsed_manifests: Vec<Option<LightPackageManifest>> = if discovered.len() <= 48 {
        let mut path_buf = project_dir.to_path_buf();
        discovered
            .iter()
            .map(|(pkg_rel_path, _)| {
                path_buf.clear();
                path_buf.push(project_dir);
                path_buf.push(pkg_rel_path);
                path_buf.push("package.json");
                read_light_manifest(&path_buf)
            })
            .collect()
    } else {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8)
            .min(discovered.len());
        let chunk_size = discovered.len().div_ceil(workers);
        let mut out: Vec<Option<LightPackageManifest>> =
            (0..discovered.len()).map(|_| None).collect();
        std::thread::scope(|scope| {
            for (chunk_in, chunk_out) in discovered
                .chunks(chunk_size)
                .zip(out.chunks_mut(chunk_size))
            {
                scope.spawn(move || {
                    let mut path_buf = project_dir.to_path_buf();
                    for ((pkg_rel_path, _), slot) in chunk_in.iter().zip(chunk_out.iter_mut()) {
                        path_buf.clear();
                        path_buf.push(project_dir);
                        path_buf.push(pkg_rel_path);
                        path_buf.push("package.json");
                        *slot = read_light_manifest(&path_buf);
                    }
                });
            }
        });
        out
    };

    let mut installed_map: HashMap<String, InstalledPackage> =
        HashMap::with_capacity(discovered.len());

    // Map of parent_path -> (dep_name -> requested range)
    let mut requirements_map: HashMap<String, HashMap<String, String>> =
        HashMap::with_capacity(discovered.len() + 1);

    // Collect requirements from root manifest
    if let Some(ref m) = root_manifest {
        let root_entry = requirements_map.entry(String::new()).or_default();
        for (dep, range) in &m.dependencies {
            root_entry.insert(dep.clone(), range.clone());
        }
        for (dep, range) in &m.dev_dependencies {
            root_entry.insert(dep.clone(), range.clone());
        }
        for (dep, range) in &m.optional_dependencies {
            root_entry.insert(dep.clone(), range.clone());
        }
    }

    // Build installed_map and requirements_map from single-pass scan + parsed manifests
    let meta_lock_ref = lockfile.as_ref().or(hidden_lockfile.as_ref());
    for ((pkg_rel_path, is_link), manifest_opt) in discovered.into_iter().zip(parsed_manifests) {
        let lock_pkg = meta_lock_ref.and_then(|l| l.get_package(&pkg_rel_path));

        let name = manifest_opt
            .as_ref()
            .and_then(|m| m.name.clone())
            .or_else(|| lock_pkg.and_then(|p| p.name.clone()))
            .unwrap_or_else(|| extract_package_name_from_path(&pkg_rel_path));

        let version = manifest_opt
            .as_ref()
            .and_then(|m| m.version.clone())
            .or_else(|| lock_pkg.and_then(|p| p.version.clone()));
        let parsed_version = version.as_deref().and_then(|v| Version::parse(v).ok());

        let bin_entries = if let Some(ref m) = manifest_opt {
            if m.bin.is_some() {
                Manifest {
                    name: Some(name.clone()),
                    bin: m.bin.clone(),
                    ..Default::default()
                }
                .bin_entries()
            } else {
                Vec::new()
            }
        } else if let Some(lp) = lock_pkg {
            lp.bin
                .as_ref()
                .map(|b| crate::link::extract_bin_entries_from_lockfile(&name, b))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut deps = HashMap::new();
        if let Some(m) = manifest_opt {
            if !m.dependencies.is_empty()
                || !m.optional_dependencies.is_empty()
                || !m.peer_dependencies.is_empty()
            {
                let req_entry = requirements_map.entry(pkg_rel_path.clone()).or_default();
                for (d, r) in m.dependencies {
                    req_entry.insert(d.clone(), r.clone());
                    deps.insert(d, r);
                }
                for (d, r) in m.optional_dependencies {
                    req_entry.insert(d.clone(), r.clone());
                    deps.insert(d, r);
                }
                for (d, r) in m.peer_dependencies {
                    req_entry.entry(d.clone()).or_insert_with(|| r.clone());
                    deps.entry(d).or_insert(r);
                }
            }
        } else if let Some(lp) = lock_pkg {
            if lp.dependencies.is_some() || lp.peer_dependencies.is_some() {
                let req_entry = requirements_map.entry(pkg_rel_path.clone()).or_default();
                if let Some(ref d_map) = lp.dependencies {
                    for (d, r) in d_map {
                        deps.insert(d.clone(), r.clone());
                        req_entry.insert(d.clone(), r.clone());
                    }
                }
                if let Some(ref p_map) = lp.peer_dependencies {
                    for (d, r) in p_map {
                        deps.entry(d.clone()).or_insert_with(|| r.clone());
                        req_entry.entry(d.clone()).or_insert_with(|| r.clone());
                    }
                }
            }
        }

        let parent_path = get_parent_location(&pkg_rel_path).to_string();
        let depth = pkg_rel_path.matches("/node_modules/").count();

        installed_map.insert(
            pkg_rel_path.clone(),
            InstalledPackage {
                path: pkg_rel_path,
                name,
                version,
                parsed_version,
                parent_path,
                dependencies: deps,
                bin_entries,
                depth,
                is_link,
            },
        );
    }

    // 4. Group packages by package_name to find duplicates across nesting levels (deterministic order)
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pkg in installed_map.values() {
        // Skip symlinks / workspace junctions AND aliased installs (folder name != package name)
        if pkg.is_link || extract_package_name_from_path(&pkg.path) != pkg.name {
            continue;
        }

        // Apply package filter if specified
        if !options.packages.is_empty() {
            let filter_matches = options.packages.iter().any(|f| {
                f == &pkg.name
                    || f == pkg.name.strip_prefix('@').unwrap_or(&pkg.name)
                    || (pkg.name.contains('/')
                        && f == pkg.name.rsplit('/').next().unwrap_or(&pkg.name))
            });
            if !filter_matches {
                continue;
            }
        }

        by_name
            .entry(pkg.name.clone())
            .or_default()
            .push(pkg.path.clone());
    }

    let mut actions: Vec<DedupeAction> = Vec::new();
    let mut already_removed: HashSet<String> = HashSet::new();
    let mut hoisted_targets: HashMap<String, (String, Option<Version>)> = HashMap::new();
    let mut range_cache = RangeCache::new();
    let mut scratch_buf = String::with_capacity(128);

    {
        // Only trust hidden lockfile incoming specs when the hidden lockfile matches the scanned
        // on-disk tree; live on-disk manifest ranges ALWAYS take precedence over stale metadata.
        let hidden_matches_disk = hidden_lockfile.as_ref().is_some_and(|hl| {
            installed_map.iter().all(|(loc, pkg)| {
                hl.packages
                    .get(loc)
                    .is_none_or(|locked| locked.version == pkg.version)
            })
        });
        let incoming_specs_by_target = lockfile
            .as_ref()
            .or_else(|| hidden_matches_disk.then_some(hidden_lockfile.as_ref()).flatten())
            .map(build_incoming_specs_by_target);

        let get_req_range = |parent: &str, dep: &str| -> Option<&str> {
            requirements_map
                .get(parent)
                .and_then(|m| m.get(dep))
                .map(|s| s.as_str())
        };

        let satisfies_consumers = |nested: &InstalledPackage,
                                   dep_name: &str,
                                   cand_ver: &str,
                                   cand_parsed: Option<&Version>,
                                   range_cache: &mut RangeCache|
         -> bool {
            let live_req = get_req_range(&nested.parent_path, dep_name);
            if let Some(req_range) = live_req {
                if !range_cache.matches(cand_ver, cand_parsed, req_range) {
                    return false;
                }
            }
            if let Some(ref incoming_map) = incoming_specs_by_target {
                let incoming = incoming_map
                    .get(nested.path.as_str())
                    .map(|v| v.as_slice())
                    .unwrap_or(&[]);
                if !incoming.is_empty() {
                    return incoming
                        .iter()
                        .all(|spec| range_cache.matches(cand_ver, cand_parsed, spec));
                }
            }
            live_req.is_some()
        };

        // 5. Evaluate deduplication opportunities for duplicated packages
        for (pkg_name, mut instance_paths) in by_name {
            if instance_paths.len() <= 1 {
                continue; // No duplicate across nesting levels
            }

            // Sort deterministically by nesting depth ascending, then path ascending
            instance_paths.sort_by(|a, b| {
                let da = installed_map[a].depth;
                let db = installed_map[b].depth;
                da.cmp(&db).then_with(|| a.cmp(b))
            });

            let root_install_path = format!("node_modules/{pkg_name}");
            let root_pkg_opt = instance_paths
                .iter()
                .find(|p| **p == root_install_path)
                .map(|p| &installed_map[p]);

            if let Some(root_pkg) = root_pkg_opt {
                let root_ver = root_pkg.version.as_deref().unwrap_or("");
                if root_ver.is_empty() {
                    continue;
                }
                let root_parsed = root_pkg.parsed_version.as_ref();

                // Scenario 1: Root node_modules/<pkg> is occupied.
                for nested_path in &instance_paths {
                    if *nested_path == root_install_path || already_removed.contains(nested_path) {
                        continue;
                    }
                    let nested = &installed_map[nested_path];

                    let satisfies = satisfies_consumers(
                        nested,
                        &pkg_name,
                        root_ver,
                        root_parsed,
                        &mut range_cache,
                    );

                    if satisfies
                        && !is_shadowed_by_ancestor(
                            &nested.parent_path,
                            &pkg_name,
                            &installed_map,
                            &already_removed,
                            &mut scratch_buf,
                        )
                    {
                        actions.push(DedupeAction {
                            package_name: pkg_name.clone(),
                            original_path: nested.path.clone(),
                            target_path: root_install_path.clone(),
                            version: root_ver.to_string(),
                            action_type: DedupeActionType::DeleteDuplicate,
                            reason: format!(
                                "Existing {}@{} at {} satisfies consumers of {}",
                                pkg_name, root_ver, root_install_path, nested.path
                            ),
                        });
                        already_removed.insert(nested.path.clone());
                    }
                }
            } else {
                // Scenario 2: Root node_modules/<pkg> is VACANT.
                // Skip hoisting if anything (including broken symlink/junction or alias) occupies root target.
                let root_target_disk = project_dir.join(&root_install_path);
                if installed_map.contains_key(&root_install_path) || path_occupied(&root_target_disk)
                {
                    continue;
                }

                let root_range_opt = get_req_range("", &pkg_name);

                let mut candidates: Vec<&InstalledPackage> = instance_paths
                    .iter()
                    .map(|p| &installed_map[p])
                    .filter(|p| {
                        if let Some(r) = root_range_opt {
                            if let Some(ref v) = p.version {
                                range_cache.matches(v, p.parsed_version.as_ref(), r)
                            } else {
                                false
                            }
                        } else {
                            true
                        }
                    })
                    .collect();

                // Pick candidate with highest semver version (tie-break deterministically by path)
                candidates.sort_by(|a, b| {
                    b.parsed_version
                        .cmp(&a.parsed_version)
                        .then_with(|| a.path.cmp(&b.path))
                });

                let mut chosen: Option<&InstalledPackage> = None;
                for cand in candidates {
                    let Some(ref cand_ver) = cand.version else {
                        continue;
                    };
                    if cand_ver.is_empty() {
                        continue;
                    }
                    if is_shadowed_by_ancestor(
                        &cand.parent_path,
                        &pkg_name,
                        &installed_map,
                        &already_removed,
                        &mut scratch_buf,
                    ) {
                        continue;
                    }

                    // Verify every outgoing dependency of `cand` will still resolve safely at root.
                    let mut outgoing_safe = true;
                    for (dep_name, dep_range) in &cand.dependencies {
                        scratch_buf.clear();
                        scratch_buf.push_str(&cand.path);
                        scratch_buf.push_str("/node_modules/");
                        scratch_buf.push_str(dep_name);
                        if installed_map.contains_key(scratch_buf.as_str())
                            && !already_removed.contains(scratch_buf.as_str())
                        {
                            continue;
                        }

                        let mut resolved_originally = false;
                        let mut scope = cand.parent_path.as_str();
                        loop {
                            scratch_buf.clear();
                            if scope.is_empty() {
                                scratch_buf.push_str("node_modules/");
                            } else {
                                scratch_buf.push_str(scope);
                                scratch_buf.push_str("/node_modules/");
                            }
                            scratch_buf.push_str(dep_name);
                            if installed_map.contains_key(scratch_buf.as_str()) {
                                resolved_originally = true;
                                break;
                            }
                            if scope.is_empty() {
                                break;
                            }
                            scope = get_parent_location(scope);
                        }
                        if !resolved_originally {
                            continue;
                        }

                        scratch_buf.clear();
                        scratch_buf.push_str("node_modules/");
                        scratch_buf.push_str(dep_name);

                        let root_dep_info = installed_map
                            .get(scratch_buf.as_str())
                            .filter(|_| !already_removed.contains(scratch_buf.as_str()))
                            .and_then(|p| {
                                p.version
                                    .as_deref()
                                    .map(|v| (v, p.parsed_version.as_ref()))
                            })
                            .or_else(|| {
                                hoisted_targets
                                    .get(scratch_buf.as_str())
                                    .map(|(v, pv)| (v.as_str(), pv.as_ref()))
                            });

                        let Some((ver, parsed_ver)) = root_dep_info else {
                            outgoing_safe = false;
                            break;
                        };
                        if !range_cache.matches(ver, parsed_ver, dep_range) {
                            outgoing_safe = false;
                            break;
                        }
                    }
                    if !outgoing_safe {
                        continue;
                    }

                    let cand_parsed = cand.parsed_version.as_ref();
                    let all_satisfied = instance_paths.iter().all(|nested_path| {
                        let nested = &installed_map[nested_path];
                        satisfies_consumers(
                            nested,
                            &pkg_name,
                            cand_ver,
                            cand_parsed,
                            &mut range_cache,
                        )
                    });

                    if all_satisfied {
                        chosen = Some(cand);
                        break;
                    }
                }

                if let Some(best_candidate) = chosen {
                    let best_ver = best_candidate.version.clone().unwrap_or_default();
                    let best_path = best_candidate.path.clone();
                    let best_parsed = best_candidate.parsed_version.clone();

                    actions.push(DedupeAction {
                        package_name: pkg_name.clone(),
                        original_path: best_path.clone(),
                        target_path: root_install_path.clone(),
                        version: best_ver.clone(),
                        action_type: DedupeActionType::HoistAndDedupe,
                        reason: format!(
                            "Hoisting {}@{} from {} to {} to satisfy common ranges",
                            pkg_name, best_ver, best_path, root_install_path
                        ),
                    });
                    already_removed.insert(best_path.clone());
                    hoisted_targets.insert(root_install_path.clone(), (best_ver.clone(), best_parsed));

                    for other_path in &instance_paths {
                        if *other_path == best_path || already_removed.contains(other_path) {
                            continue;
                        }
                        let other = &installed_map[other_path];
                        if is_shadowed_by_ancestor(
                            &other.parent_path,
                            &pkg_name,
                            &installed_map,
                            &already_removed,
                            &mut scratch_buf,
                        ) {
                            continue;
                        }

                        actions.push(DedupeAction {
                            package_name: pkg_name.clone(),
                            original_path: other.path.clone(),
                            target_path: root_install_path.clone(),
                            version: best_ver.clone(),
                            action_type: DedupeActionType::DeleteDuplicate,
                            reason: format!(
                                "Redundant nested copy replaced by hoisted {}@{}",
                                pkg_name, best_ver
                            ),
                        });
                        already_removed.insert(other.path.clone());
                    }
                }
            }
        }
    }

    // 5b. O(N) worklist propagation for surviving children & shadowing fixed-point.
    // Never delete a nested package in `DeleteDuplicate` if it still hosts surviving
    // nested `node_modules` children that were not themselves deleted or hoisted away,
    // and drop any deeper `DeleteDuplicate` that becomes shadowed by a retained ancestor.
    {
        let hoisted: HashSet<&str> = actions
            .iter()
            .filter(|a| a.action_type == DedupeActionType::HoistAndDedupe)
            .map(|a| a.original_path.as_str())
            .collect();

        let mut delete_idx_by_path: HashMap<&str, usize> = HashMap::new();
        let mut deletes_by_ancestor_and_name: HashMap<(&str, &str), Vec<usize>> = HashMap::new();

        for (idx, a) in actions.iter().enumerate() {
            if a.action_type == DedupeActionType::DeleteDuplicate {
                delete_idx_by_path.insert(a.original_path.as_str(), idx);
                let parent = get_parent_location(&a.original_path);
                let mut anc = get_parent_location(parent);
                while !anc.is_empty() {
                    deletes_by_ancestor_and_name
                        .entry((anc, a.package_name.as_str()))
                        .or_default()
                        .push(idx);
                    anc = get_parent_location(anc);
                }
            }
        }

        if !delete_idx_by_path.is_empty() {
            let mut dropped = vec![false; actions.len()];
            let mut ancestor_has_surviving_child: HashSet<&str> = HashSet::new();
            let mut worklist: VecDeque<usize> = VecDeque::new();

            // Seed from all initially surviving installed packages
            for path in installed_map.keys() {
                if already_removed.contains(path.as_str()) {
                    continue;
                }
                // Check if this surviving package shadows any DeleteDuplicate
                let anc = get_parent_location(path.as_str());
                if !anc.is_empty() {
                    let install_name = extract_package_name_slice(path.as_str());
                    if let Some(shadowed_list) =
                        deletes_by_ancestor_and_name.remove(&(anc, install_name))
                    {
                        for act_idx in shadowed_list {
                            if !dropped[act_idx] {
                                dropped[act_idx] = true;
                                worklist.push_back(act_idx);
                            }
                        }
                    }
                }
                // Propagate surviving-child status up ancestors
                propagate_surviving_ancestors(
                    path.as_str(),
                    &hoisted,
                    &delete_idx_by_path,
                    &mut ancestor_has_surviving_child,
                    &mut dropped,
                    &mut worklist,
                );
            }

            // Process worklist: each dropped DeleteDuplicate is processed at most once
            while let Some(act_idx) = worklist.pop_front() {
                let path = actions[act_idx].original_path.as_str();
                let pkg_name = actions[act_idx].package_name.as_str();
                already_removed.remove(path);

                let anc = get_parent_location(path);
                if !anc.is_empty() {
                    if let Some(shadowed_list) =
                        deletes_by_ancestor_and_name.remove(&(anc, pkg_name))
                    {
                        for shadow_idx in shadowed_list {
                            if !dropped[shadow_idx] {
                                dropped[shadow_idx] = true;
                                worklist.push_back(shadow_idx);
                            }
                        }
                    }
                }

                propagate_surviving_ancestors(
                    path,
                    &hoisted,
                    &delete_idx_by_path,
                    &mut ancestor_has_surviving_child,
                    &mut dropped,
                    &mut worklist,
                );
            }

            if dropped.iter().any(|&d| d) {
                let mut i = 0usize;
                actions.retain(|_| {
                    let keep = !dropped[i];
                    i += 1;
                    keep
                });
            }
        }
    }

    // 5c. Pre-mutation writability check BEFORE touching any directory in node_modules
    if !options.dry_run && !actions.is_empty() {
        if lockfile.is_some() {
            check_lockfile_target_writable(&lockfile_path)?;
            check_lockfile_target_writable(&hidden_lockfile_path)?;
        } else if hidden_lockfile.is_some() {
            check_lockfile_target_writable(&hidden_lockfile_path)?;
        }
    }

    // 6. Apply (or simulate in dry-run) actions and compute unified ReifyReport
    let mut summary = DedupeSummary {
        removed_packages: Vec::new(),
        hoisted_packages: Vec::new(),
        actions: actions.clone(),
    };

    let report = if actions.is_empty() {
        crate::ReifyReport {
            changes: Vec::new(),
            inventory: installed_map.len() + 1,
            peer_warnings: Vec::new(),
        }
    } else {
        let root_bin_dir = node_modules_dir.join(".bin");
        let meta_lock_ref = lockfile.as_ref().or(hidden_lockfile.as_ref());

        // Build before_tree and after_tree from the single-scan inventory so dry-run
        // and real execution share identical ReifyReport diff ordering and counts.
        let mut before_tree: BTreeMap<String, LockfilePackage> = BTreeMap::new();
        for (loc, pkg) in &installed_map {
            let lp = if pkg.is_link {
                let resolved = meta_lock_ref
                    .and_then(|l| l.packages.get(loc))
                    .and_then(|p| p.resolved.clone());
                LockfilePackage {
                    link: Some(true),
                    resolved,
                    ..Default::default()
                }
            } else {
                let mut p = LockfilePackage {
                    version: pkg.version.clone(),
                    ..Default::default()
                };
                if let Some(locked) = meta_lock_ref.and_then(|l| l.packages.get(loc)) {
                    if locked.version == pkg.version {
                        p.resolved = locked.resolved.clone();
                        p.integrity = locked.integrity.clone();
                        p.in_bundle = locked.in_bundle;
                    }
                }
                p
            };
            before_tree.insert(loc.clone(), lp);
        }
        let mut after_tree = before_tree.clone();

        // Apply HoistAndDedupe deepest-first so nested children are re-homed before
        // outer ancestor directories move, recording O(depth) remaps.
        let mut hoist_actions: Vec<&DedupeAction> = actions
            .iter()
            .filter(|a| a.action_type == DedupeActionType::HoistAndDedupe)
            .collect();
        hoist_actions.sort_by(|a, b| {
            b.original_path
                .len()
                .cmp(&a.original_path.len())
                .then_with(|| a.original_path.cmp(&b.original_path))
        });

        let mut hoist_remaps: HashMap<String, String> = HashMap::with_capacity(hoist_actions.len());
        for action in hoist_actions {
            let effective_src = remap_path(&action.original_path, &hoist_remaps).into_owned();
            let src_full = project_dir.join(&effective_src);
            let dst_full = project_dir.join(&action.target_path);

            if path_occupied(&dst_full) {
                continue;
            }

            if !options.dry_run {
                let bin_entries = installed_map
                    .get(&action.original_path)
                    .map(|p| p.bin_entries.as_slice())
                    .unwrap_or(&[]);
                if src_full.exists() {
                    move_or_copy_directory(&src_full, &dst_full)?;
                    remove_package_bin_shims(&src_full, &root_bin_dir, &node_modules_dir, bin_entries);
                    clean_empty_ancestor_dirs(
                        src_full.parent().unwrap_or(&src_full).to_path_buf(),
                        &node_modules_dir,
                    );
                    install_package_bin_shims(
                        &dst_full,
                        &root_bin_dir,
                        &node_modules_dir,
                        bin_entries,
                    )?;
                }

                // Update lockfiles: move hoisted entry AND all nested sub-entries under its prefix
                let prefix = format!("{effective_src}/");
                if let Some(ref mut l) = lockfile {
                    move_lockfile_subtree(l, &prefix, &effective_src, &action.target_path);
                }
                if let Some(ref mut hl) = hidden_lockfile {
                    move_lockfile_subtree(hl, &prefix, &effective_src, &action.target_path);
                }
            }

            // Update after_tree: move hoisted entry AND all nested sub-entries under its prefix
            let prefix = format!("{effective_src}/");
            let mut tree_keys_to_move: Vec<String> = after_tree
                .range(prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&prefix))
                .map(|(key, _)| key.clone())
                .collect();
            if after_tree.contains_key(&effective_src) {
                tree_keys_to_move.insert(0, effective_src.clone());
            }
            for old_key in tree_keys_to_move {
                if let Some(pkg_meta) = after_tree.remove(&old_key) {
                    let new_key = if old_key == effective_src {
                        action.target_path.clone()
                    } else {
                        let suffix = &old_key[effective_src.len()..];
                        format!("{}{}", action.target_path, suffix)
                    };
                    after_tree.insert(new_key, pkg_meta);
                }
            }

            hoist_remaps.insert(effective_src, action.target_path.clone());
            summary
                .hoisted_packages
                .push((action.original_path.clone(), action.target_path.clone()));
        }

        let mut delete_actions: Vec<&DedupeAction> = actions
            .iter()
            .filter(|a| a.action_type == DedupeActionType::DeleteDuplicate)
            .collect();
        delete_actions.sort_by(|a, b| {
            b.original_path
                .len()
                .cmp(&a.original_path.len())
                .then_with(|| a.original_path.cmp(&b.original_path))
        });

        let mut used_fast_trash = false;
        for action in delete_actions {
            let effective_src = remap_path(&action.original_path, &hoist_remaps);
            if !options.dry_run {
                let src_full = project_dir.join(effective_src.as_ref());
                // Defense-in-depth: skip deletion if any surviving child directory remains inside `node_modules`
                let nested_nm = src_full.join("node_modules");
                let has_live_disk_child = nested_nm.is_dir()
                    && std::fs::read_dir(&nested_nm)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .any(|e| {
                            let name = e.file_name();
                            let name_str = name.to_string_lossy();
                            name_str != ".bin"
                                && e.file_type()
                                    .map(|ft| {
                                        ft.is_dir()
                                            || is_dir_entry_reparse_or_symlink(&e, &ft)
                                    })
                                    .unwrap_or(false)
                        });
                if has_live_disk_child {
                    continue;
                }
                let bin_entries = installed_map
                    .get(&action.original_path)
                    .map(|p| p.bin_entries.as_slice())
                    .unwrap_or(&[]);
                if path_occupied(&src_full) {
                    if crate::trash::fast_trash_delete(&src_full, &node_modules_dir)?.is_some() {
                        used_fast_trash = true;
                    }
                    remove_package_bin_shims(
                        &src_full,
                        &root_bin_dir,
                        &node_modules_dir,
                        bin_entries,
                    );
                    clean_empty_ancestor_dirs(
                        src_full.parent().unwrap_or(&src_full).to_path_buf(),
                        &node_modules_dir,
                    );
                }

                // Update lockfiles: remove nested entry and any orphaned subkeys
                if let Some(ref mut l) = lockfile {
                    remove_lockfile_subtree(l, effective_src.as_ref());
                }
                if let Some(ref mut hl) = hidden_lockfile {
                    remove_lockfile_subtree(hl, effective_src.as_ref());
                }
            }

            after_tree.remove(effective_src.as_ref());
            summary.removed_packages.push(action.original_path.clone());
        }

        if used_fast_trash {
            crate::trash::wait_all_trash_deletions();
        }

        // Persist updated lockfiles
        if !options.dry_run {
            if let Some(ref l) = lockfile {
                l.save_to_file(&lockfile_path)?;
                l.save_hidden(project_dir)?;
            } else if let Some(ref hl) = hidden_lockfile {
                hl.save_hidden(project_dir)?;
            }
        }

        let mut computed = crate::reify_report::compute(
            &after_tree,
            &before_tree,
            None,
            |_, _| false,
            |_| true,
        );
        computed.inventory = after_tree.keys().filter(|k| !k.is_empty()).count() + 1;
        computed
    };

    Ok(DedupeExecution {
        summary,
        report,
        lockfile: lockfile.or(hidden_lockfile),
    })
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn copy_dir_recursive_preserves_junctions_without_following_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("src");
        let dst = root.join("dst");
        let external_target = root.join("external_target");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&external_target).unwrap();
        std::fs::write(src.join("file.txt"), "hello").unwrap();
        std::fs::write(external_target.join("secret.txt"), "target-data").unwrap();

        let src_link = src.join("linked_dir");
        rnpm_fs::junction::create_junction(&src_link, &external_target).unwrap();

        copy_dir_recursive(&src, &dst).unwrap();
        assert_eq!(std::fs::read_to_string(dst.join("file.txt")).unwrap(), "hello");
        let dst_link = dst.join("linked_dir");
        assert!(
            is_junction(&dst_link).unwrap_or(false)
                || std::fs::symlink_metadata(&dst_link)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false),
            "copied link must remain a junction/symlink, not a deep copy"
        );
        remove_dir_all_safe(&src).unwrap();
        assert!(
            external_target.join("secret.txt").exists(),
            "deleting source directory must never delete junction target files"
        );
    }
}
