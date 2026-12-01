//! Dependency pruning engine: reachability analysis and extraneous package discovery.
//!
//! Provides root manifest analysis, production dependency traversal,
//! node_modules filesystem scanning (including scopes and nested node_modules),
//! and detection of extraneous package directories on disk.

use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use tracing::{debug, info};

use rnpm_core::manifest::Manifest;
use rnpm_core::to_posix_path;
use rnpm_core::workspace::discover_workspaces_from_manifest;
use rnpm_fs::junction::{is_dir_entry_reparse_or_symlink, is_junction, remove_junction};
use rnpm_lockfile::LockfileV3;

/// Options controlling reachability analysis and dependency pruning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneOptions {
    /// Project root directory containing package.json and node_modules. Defaults to ".".
    pub project_dir: PathBuf,
    /// If true, omit devDependencies regardless of NODE_ENV.
    pub omit_dev: bool,
    /// If true, omit optionalDependencies.
    pub omit_optional: bool,
    /// If true, omit peerDependencies.
    pub omit_peer: bool,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            project_dir: PathBuf::from("."),
            omit_dev: false,
            omit_optional: false,
            omit_peer: false,
        }
    }
}

impl PruneOptions {
    pub fn new(project_dir: impl Into<PathBuf>) -> Self {
        Self {
            project_dir: project_dir.into(),
            ..Default::default()
        }
    }

    pub fn with_omit_dev(mut self, omit: bool) -> Self {
        self.omit_dev = omit;
        self
    }

    pub fn with_omit_optional(mut self, omit: bool) -> Self {
        self.omit_optional = omit;
        self
    }

    pub fn with_omit_peer(mut self, omit: bool) -> Self {
        self.omit_peer = omit;
        self
    }

    /// Whether devDependencies should be omitted.
    /// Returns true if `omit_dev` is true or environment variable `NODE_ENV=production`.
    pub fn should_omit_dev(&self) -> bool {
        if self.omit_dev {
            return true;
        }
        if let Ok(env_val) = std::env::var("NODE_ENV") {
            env_val.trim().eq_ignore_ascii_case("production")
        } else {
            false
        }
    }

    /// Whether optionalDependencies should be omitted.
    pub fn should_omit_optional(&self) -> bool {
        self.omit_optional
    }

    /// Whether peerDependencies should be omitted.
    pub fn should_omit_peer(&self) -> bool {
        self.omit_peer
    }
}

/// Information about an extraneous package discovered on disk.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExtraneousPackage {
    /// Package name (e.g. "express", "@types/node", "sub-dep").
    pub name: String,
    /// Normalized relative POSIX path from project_dir (e.g. "node_modules/foo", "node_modules/@scope/bar", "node_modules/parent/node_modules/child").
    pub path: String,
    /// Absolute or resolved path on disk.
    pub full_path: PathBuf,
    /// Version extracted from package.json if present on disk.
    pub version: Option<String>,
}

/// Structured outcome of reachability analysis and extraneous discovery.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct PruneAnalysis {
    /// All reachable package paths in node_modules (e.g. "node_modules/foo").
    pub reachable_packages: HashSet<String>,
    /// All discovered package directories on disk.
    pub discovered_packages: Vec<String>,
    /// Extraneous packages on disk that are NOT reachable.
    pub extraneous_packages: Vec<ExtraneousPackage>,
}

impl PruneAnalysis {
    /// Returns true if no extraneous packages were found.
    pub fn is_clean(&self) -> bool {
        self.extraneous_packages.is_empty()
    }

    /// Returns the list of extraneous POSIX paths.
    pub fn extraneous_paths(&self) -> Vec<String> {
        self.extraneous_packages
            .iter()
            .map(|p| p.path.clone())
            .collect()
    }
}

/// Summary of an executed pruning operation.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct PruneSummary {
    /// Relative POSIX paths of removed packages.
    pub removed_packages: Vec<String>,
    /// Lockfile path updated, if any.
    pub lockfile_path: Option<PathBuf>,
}

/// Builds candidate paths in order: from most nested to hoisted root.
pub fn get_candidate_paths(current_pkg_path: &str, dep_name: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    for scope in rnpm_solver::hoisting::iter_ancestor_scopes(current_pkg_path) {
        let candidate = if scope.is_empty() {
            format!("node_modules/{dep_name}")
        } else {
            format!("{scope}/node_modules/{dep_name}")
        };
        if !candidates.contains(&candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

/// Resolves a dependency name required by `current_pkg_path` to its relative POSIX path in `node_modules`.
pub fn resolve_dependency_path(
    project_dir: &Path,
    current_pkg_path: &str,
    dep_name: &str,
    lockfile: Option<&LockfileV3>,
) -> String {
    resolve_dependency_path_cached(project_dir, current_pkg_path, dep_name, lockfile, None, &[])
}

fn resolve_dependency_path_cached(
    project_dir: &Path,
    current_pkg_path: &str,
    dep_name: &str,
    lockfile: Option<&LockfileV3>,
    discovered_idx: Option<&HashMap<&str, usize>>,
    junction_prefixes: &[String],
) -> String {
    let candidates = get_candidate_paths(current_pkg_path, dep_name);

    if let Some(lock) = lockfile {
        for cand in &candidates {
            if lock.packages.contains_key(cand) {
                return cand.clone();
            }
        }
    }

    if let Some(idx_map) = discovered_idx {
        for cand in &candidates {
            if idx_map.contains_key(cand.as_str()) {
                return cand.clone();
            }
            if !junction_prefixes.is_empty()
                && junction_prefixes.iter().any(|j| {
                    cand.len() > j.len() + 14
                        && cand.starts_with(j.as_str())
                        && cand.as_bytes()[j.len()..].starts_with(b"/node_modules/")
                })
            {
                let full_path = project_dir.join(cand);
                if full_path.is_dir() || is_junction(&full_path).unwrap_or(false) {
                    return cand.clone();
                }
            }
        }
    } else {
        for cand in &candidates {
            let full_path = project_dir.join(cand);
            if full_path.is_dir() || is_junction(&full_path).unwrap_or(false) {
                return cand.clone();
            }
        }
    }

    // Fall back to hoisted root candidate
    candidates
        .last()
        .cloned()
        .unwrap_or_else(|| format!("node_modules/{dep_name}"))
}

fn deserialize_null_default_map<'de, D, V>(deserializer: D) -> std::result::Result<std::collections::BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: serde::Deserialize<'de>,
{
    use serde::Deserialize;
    Ok(Option::<std::collections::BTreeMap<String, V>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimPruneManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    dependencies: std::collections::BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    optional_dependencies: std::collections::BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    peer_dependencies: std::collections::BTreeMap<String, String>,
    #[serde(default, alias = "bundleDependencies")]
    bundled_dependencies: Option<rnpm_core::manifest::BundledDependencies>,
}

impl SlimPruneManifest {
    fn from_value(val: &serde_json::Value) -> Option<Self> {
        let obj = val.as_object()?;
        let extract_str_map = |key: &str| -> std::collections::BTreeMap<String, String> {
            obj.get(key)
                .and_then(serde_json::Value::as_object)
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        };
        let bundled_dependencies = obj
            .get("bundledDependencies")
            .or_else(|| obj.get("bundleDependencies"))
            .and_then(|v| match v {
                serde_json::Value::Bool(b) => {
                    Some(rnpm_core::manifest::BundledDependencies::Boolean(*b))
                }
                serde_json::Value::Array(arr) => Some(rnpm_core::manifest::BundledDependencies::List(
                    arr.iter()
                        .filter_map(|item| item.as_str().map(str::to_string))
                        .collect(),
                )),
                _ => None,
            });
        Some(Self {
            name: obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            version: obj
                .get("version")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            dependencies: extract_str_map("dependencies"),
            optional_dependencies: extract_str_map("optionalDependencies"),
            peer_dependencies: extract_str_map("peerDependencies"),
            bundled_dependencies,
        })
    }

    fn from_file_readonly(path: &Path) -> Option<Self> {
        let bytes = std::fs::read(path).ok()?;
        let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
        match serde_json::from_slice::<Self>(clean) {
            Ok(slim) => Some(slim),
            Err(_) => serde_json::from_slice::<serde_json::Value>(clean)
                .ok()
                .and_then(|v| Self::from_value(&v)),
        }
    }

    fn bundled_package_names(&self) -> Vec<String> {
        match &self.bundled_dependencies {
            None => Vec::new(),
            Some(rnpm_core::manifest::BundledDependencies::Boolean(true)) => {
                self.dependencies.keys().cloned().collect()
            }
            Some(rnpm_core::manifest::BundledDependencies::Boolean(false)) => Vec::new(),
            Some(rnpm_core::manifest::BundledDependencies::List(list)) => list.clone(),
        }
    }
}

fn push_slim_manifest_deps(
    m: &SlimPruneManifest,
    omit_optional: bool,
    omit_peer: bool,
    deps: &mut HashSet<String>,
) {
    for name in m.dependencies.keys() {
        deps.insert(name.clone());
    }
    if !omit_optional {
        for name in m.optional_dependencies.keys() {
            deps.insert(name.clone());
        }
    }
    if !omit_peer {
        for name in m.peer_dependencies.keys() {
            deps.insert(name.clone());
        }
    }
    for name in m.bundled_package_names() {
        deps.insert(name);
    }
}

/// Collects required dependencies for a transitive package node.
/// Transitive devDependencies are never included as production dependencies.
fn collect_transitive_dependencies(
    project_dir: &Path,
    pkg_path: &str,
    lockfile: Option<&LockfileV3>,
    omit_optional: bool,
    omit_peer: bool,
    discovered_idx: Option<&HashMap<&str, usize>>,
    discovered_manifests: Option<&[Option<SlimPruneManifest>]>,
) -> HashSet<String> {
    let mut deps = HashSet::new();

    // Source A: on-disk package.json (reusing preloaded parallel manifest cache when available)
    if let (Some(idx_map), Some(manifests)) = (discovered_idx, discovered_manifests) {
        if let Some(&idx) = idx_map.get(pkg_path) {
            if let Some(m) = &manifests[idx] {
                push_slim_manifest_deps(m, omit_optional, omit_peer, &mut deps);
            }
        } else {
            let disk_manifest_path = project_dir.join(pkg_path).join("package.json");
            if let Some(m) = SlimPruneManifest::from_file_readonly(&disk_manifest_path) {
                push_slim_manifest_deps(&m, omit_optional, omit_peer, &mut deps);
            }
        }
    } else {
        let disk_manifest_path = project_dir.join(pkg_path).join("package.json");
        if let Some(m) = SlimPruneManifest::from_file_readonly(&disk_manifest_path) {
            push_slim_manifest_deps(&m, omit_optional, omit_peer, &mut deps);
        }
    }

    // Source B: lockfile entry
    if let Some(lock) = lockfile {
        if let Some(lock_pkg) = lock.packages.get(pkg_path) {
            if lock_pkg.link == Some(true) {
                if let Some(target_rel) = &lock_pkg.resolved {
                    let target_manifest = project_dir.join(target_rel).join("package.json");
                    if let Some(m) = SlimPruneManifest::from_file_readonly(&target_manifest) {
                        push_slim_manifest_deps(&m, omit_optional, omit_peer, &mut deps);
                    }
                }
            }

            if let Some(d) = &lock_pkg.dependencies {
                for name in d.keys() {
                    deps.insert(name.clone());
                }
            }
            if !omit_optional {
                if let Some(opt_d) = &lock_pkg.optional_dependencies {
                    for name in opt_d.keys() {
                        deps.insert(name.clone());
                    }
                }
            }
            if !omit_peer {
                if let Some(peer_d) = &lock_pkg.peer_dependencies {
                    for name in peer_d.keys() {
                        deps.insert(name.clone());
                    }
                }
            }
        }
    }

    deps
}

/// Builds the set of expected package paths in `node_modules` starting from the root manifest.
///
/// Follows transitive production dependencies through installed package `package.json` manifests
/// or lockfile entries.
pub fn analyze_reachability(
    project_dir: &Path,
    manifest: &Manifest,
    options: &PruneOptions,
    lockfile: Option<&LockfileV3>,
) -> Result<HashSet<String>> {
    analyze_reachability_internal(project_dir, manifest, options, lockfile, None, None, &[])
}

fn analyze_reachability_internal(
    project_dir: &Path,
    manifest: &Manifest,
    options: &PruneOptions,
    lockfile: Option<&LockfileV3>,
    discovered_idx: Option<&HashMap<&str, usize>>,
    discovered_manifests: Option<&[Option<SlimPruneManifest>]>,
    junction_prefixes: &[String],
) -> Result<HashSet<String>> {
    let omit_dev = options.should_omit_dev();
    let omit_optional = options.should_omit_optional();
    let omit_peer = options.should_omit_peer();

    // 1. Collect direct dependencies from root manifest
    let mut root_dep_names = HashSet::new();

    // Always include production dependencies
    for name in manifest.dependencies.keys() {
        root_dep_names.insert(name.clone());
    }

    // Include devDependencies unless omitted
    if !omit_dev {
        for name in manifest.dev_dependencies.keys() {
            root_dep_names.insert(name.clone());
        }
    }

    // Include optionalDependencies unless omitted
    if !omit_optional {
        for name in manifest.optional_dependencies.keys() {
            root_dep_names.insert(name.clone());
        }
    }

    // Include peerDependencies unless omitted
    if !omit_peer {
        for name in manifest.peer_dependencies.keys() {
            root_dep_names.insert(name.clone());
        }
    }

    // Include root bundledDependencies / bundleDependencies
    for name in manifest.bundled_package_names() {
        root_dep_names.insert(name);
    }

    // Include workspace members if any are linked in node_modules
    if let Ok(workspace_members) = discover_workspaces_from_manifest(project_dir, manifest) {
        for member in workspace_members {
            root_dep_names.insert(member.name);
        }
    }

    // 2. BFS traversal to build the reachability set of expected node_modules paths
    let mut reachable_packages = HashSet::new();
    let mut queue = VecDeque::new();

    // Direct dependencies resolve to "node_modules/<name>"
    for dep_name in &root_dep_names {
        let expected_key = resolve_dependency_path_cached(
            project_dir,
            "",
            dep_name,
            lockfile,
            discovered_idx,
            junction_prefixes,
        );
        if reachable_packages.insert(expected_key.clone()) {
            queue.push_back(expected_key);
        }
    }

    while let Some(current_pkg_path) = queue.pop_front() {
        let deps = collect_transitive_dependencies(
            project_dir,
            &current_pkg_path,
            lockfile,
            omit_optional,
            omit_peer,
            discovered_idx,
            discovered_manifests,
        );

        for child_dep in deps {
            let child_pkg_path = resolve_dependency_path_cached(
                project_dir,
                &current_pkg_path,
                &child_dep,
                lockfile,
                discovered_idx,
                junction_prefixes,
            );
            if reachable_packages.insert(child_pkg_path.clone()) {
                queue.push_back(child_pkg_path);
            }
        }
    }

    Ok(reachable_packages)
}

/// Walks `<project_dir>/node_modules` on disk and returns relative POSIX paths of all discovered package directories.
/// Handles standard packages, `@scope/*` namespaces, and nested `node_modules`.
/// Skips dot-entries (such as `.bin`, `.cache`, `.package-lock.json`).
pub fn scan_node_modules(project_dir: &Path) -> Result<Vec<String>> {
    Ok(scan_node_modules_with_links(project_dir)?
        .into_iter()
        .map(|(path, _)| path)
        .collect())
}

/// Walks `<project_dir>/node_modules` on disk and returns `(relative_posix_path, is_link)`
/// for all discovered package directories, avoiding a second per-package re-stat.
pub fn scan_node_modules_with_links(project_dir: &Path) -> Result<Vec<(String, bool)>> {
    let mut discovered = Vec::new();
    let root_nm = project_dir.join("node_modules");
    if !root_nm.is_dir() {
        return Ok(discovered);
    }

    scan_nm_directory_with_links(project_dir, "node_modules", &mut discovered)?;
    Ok(discovered)
}

fn scan_node_modules_with_junctions(project_dir: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let entries = scan_node_modules_with_links(project_dir)?;
    let mut discovered = Vec::with_capacity(entries.len());
    let mut junction_prefixes = Vec::new();
    for (pkg_rel, is_junc) in entries {
        if is_junc {
            junction_prefixes.push(pkg_rel.clone());
        }
        discovered.push(pkg_rel);
    }
    Ok((discovered, junction_prefixes))
}

fn scan_nm_directory_with_links(
    project_dir: &Path,
    nm_rel_posix: &str,
    discovered: &mut Vec<(String, bool)>,
) -> Result<()> {
    let full_nm_path = project_dir.join(nm_rel_posix);
    let entries = match std::fs::read_dir(&full_nm_path) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        // Skip internal/dot entries (.bin, .package-lock.json, .cache, etc.)
        if name_str.starts_with('.') {
            continue;
        }

        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let is_junc = is_dir_entry_reparse_or_symlink(&entry, &file_type);
        if !file_type.is_dir() && !is_junc {
            continue;
        }

        let entry_path = entry.path();

        if name_str.starts_with('@') {
            // Scoped directory (e.g. "@types"): scan its child packages
            let scope_entries = match std::fs::read_dir(&entry_path) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for scope_entry in scope_entries.flatten() {
                let sub_name = scope_entry.file_name();
                let sub_name_str = sub_name.to_string_lossy();
                if sub_name_str.starts_with('.') {
                    continue;
                }

                let Ok(sub_ft) = scope_entry.file_type() else {
                    continue;
                };
                let sub_junc = is_dir_entry_reparse_or_symlink(&scope_entry, &sub_ft);
                if !sub_ft.is_dir() && !sub_junc {
                    continue;
                }

                let sub_path = scope_entry.path();

                let pkg_rel = format!("{nm_rel_posix}/{name_str}/{sub_name_str}");
                discovered.push((pkg_rel.clone(), sub_junc));

                // Check for nested node_modules inside this scoped package
                if !sub_junc {
                    let nested_nm = sub_path.join("node_modules");
                    if nested_nm.is_dir() {
                        let nested_rel = format!("{pkg_rel}/node_modules");
                        scan_nm_directory_with_links(project_dir, &nested_rel, discovered)?;
                    }
                }
            }
        } else {
            // Standard package
            let pkg_rel = format!("{nm_rel_posix}/{name_str}");
            discovered.push((pkg_rel.clone(), is_junc));

            // Check for nested node_modules inside this package
            if !is_junc {
                let nested_nm = entry_path.join("node_modules");
                if nested_nm.is_dir() {
                    let nested_rel = format!("{pkg_rel}/node_modules");
                    scan_nm_directory_with_links(project_dir, &nested_rel, discovered)?;
                }
            }
        }
    }

    Ok(())
}

struct PruneInventory {
    discovered_packages: Vec<String>,
    discovered_normalized: Vec<String>,
    discovered_manifests: Vec<Option<SlimPruneManifest>>,
    junction_prefixes: Vec<String>,
}

/// Scans `node_modules` level-by-level, parallelizing nested `node_modules` probing
/// and slim `package.json` reads when a level has > 48 entries.
fn scan_and_load_prune_inventory(project_dir: &Path) -> Result<PruneInventory> {
    let root_nm = project_dir.join("node_modules");
    if !root_nm.is_dir() {
        return Ok(PruneInventory {
            discovered_packages: Vec::new(),
            discovered_normalized: Vec::new(),
            discovered_manifests: Vec::new(),
            junction_prefixes: Vec::new(),
        });
    }

    let mut discovered_packages = Vec::new();
    let mut discovered_normalized = Vec::new();
    let mut discovered_manifests = Vec::new();
    let mut junction_prefixes = Vec::new();

    let mut nm_queue = VecDeque::new();
    nm_queue.push_back("node_modules".to_string());
    let mut scanned = HashSet::new();

    while !nm_queue.is_empty() {
        struct LevelCandidate {
            pkg_rel: String,
            pkg_path: PathBuf,
            is_junc: bool,
        }
        let mut level_candidates = Vec::new();

        while let Some(nm_rel_posix) = nm_queue.pop_front() {
            if !scanned.insert(nm_rel_posix.clone()) {
                continue;
            }
            let full_nm_path = project_dir.join(&nm_rel_posix);
            let entries = match std::fs::read_dir(&full_nm_path) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();
                if name_str.starts_with('.') {
                    continue;
                }
                let Ok(file_type) = entry.file_type() else {
                    continue;
                };
                let is_junc = is_dir_entry_reparse_or_symlink(&entry, &file_type);
                if !file_type.is_dir() && !is_junc {
                    continue;
                }
                let entry_path = entry.path();

                if name_str.starts_with('@') {
                    let scope_entries = match std::fs::read_dir(&entry_path) {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    for scope_entry in scope_entries.flatten() {
                        let sub_name = scope_entry.file_name();
                        let sub_name_str = sub_name.to_string_lossy();
                        if sub_name_str.starts_with('.') {
                            continue;
                        }
                        let Ok(sub_ft) = scope_entry.file_type() else {
                            continue;
                        };
                        let sub_junc = is_dir_entry_reparse_or_symlink(&scope_entry, &sub_ft);
                        if !sub_ft.is_dir() && !sub_junc {
                            continue;
                        }
                        let pkg_rel = format!("{nm_rel_posix}/{name_str}/{sub_name_str}");
                        if sub_junc {
                            junction_prefixes.push(pkg_rel.clone());
                        }
                        level_candidates.push(LevelCandidate {
                            pkg_rel,
                            pkg_path: scope_entry.path(),
                            is_junc: sub_junc,
                        });
                    }
                } else {
                    let pkg_rel = format!("{nm_rel_posix}/{name_str}");
                    if is_junc {
                        junction_prefixes.push(pkg_rel.clone());
                    }
                    level_candidates.push(LevelCandidate {
                        pkg_rel,
                        pkg_path: entry_path,
                        is_junc,
                    });
                }
            }
        }

        if level_candidates.is_empty() {
            continue;
        }

        let probe_candidate = |c: &LevelCandidate| -> (Option<SlimPruneManifest>, Option<String>) {
            let nested_nm = (!c.is_junc && c.pkg_path.join("node_modules").is_dir())
                .then(|| format!("{}/node_modules", c.pkg_rel));
            let manifest = SlimPruneManifest::from_file_readonly(&c.pkg_path.join("package.json"));
            (manifest, nested_nm)
        };

        let results: Vec<(Option<SlimPruneManifest>, Option<String>)> =
            if level_candidates.len() <= 48 {
                level_candidates.iter().map(probe_candidate).collect()
            } else {
                let avail = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4);
                let num_threads = level_candidates.len().div_ceil(16).min(avail).min(8);
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let cands_ref = &level_candidates;
                let mut slots: Vec<Option<(Option<SlimPruneManifest>, Option<String>)>> =
                    (0..cands_ref.len()).map(|_| None).collect();

                std::thread::scope(|scope| {
                    let mut handles = Vec::with_capacity(num_threads);
                    for _ in 0..num_threads {
                        let next_ref = &next_idx;
                        handles.push(scope.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx =
                                    next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if idx >= cands_ref.len() {
                                    break;
                                }
                                local.push((idx, probe_candidate(&cands_ref[idx])));
                            }
                            local
                        }));
                    }
                    for h in handles {
                        if let Ok(chunk) = h.join() {
                            for (idx, val) in chunk {
                                slots[idx] = Some(val);
                            }
                        }
                    }
                });

                slots.into_iter().flatten().collect()
            };

        for (cand, (manifest, nested_nm)) in level_candidates.into_iter().zip(results) {
            if let Some(nested) = nested_nm {
                nm_queue.push_back(nested);
            }
            let norm = to_posix_path(&cand.pkg_rel);
            discovered_packages.push(cand.pkg_rel);
            discovered_normalized.push(norm);
            discovered_manifests.push(manifest);
        }
    }

    Ok(PruneInventory {
        discovered_packages,
        discovered_normalized,
        discovered_manifests,
        junction_prefixes,
    })
}

fn is_lockfile_pkg_omitted(
    options: &PruneOptions,
    lockfile: &LockfileV3,
    info: &rnpm_lockfile::LockfilePackage,
) -> bool {
    let info = match info.resolved.as_deref() {
        Some(target) if info.link == Some(true) && !target.is_empty() => {
            lockfile.packages.get(target).unwrap_or(info)
        }
        _ => info,
    };
    let dev_optional = info.dev_optional.unwrap_or(false);
    let is_dev = info.dev.unwrap_or(false);
    let is_optional = info.is_effective_optional() || info.is_peer_optional();
    let is_peer = info.peer.unwrap_or(false) || info.peer_optional.unwrap_or(false);
    let omit_dev = options.should_omit_dev();
    let omit_optional = options.should_omit_optional();
    let omit_peer = options.should_omit_peer();

    (omit_dev && is_dev && !dev_optional)
        || (omit_optional && is_optional && !dev_optional)
        || (omit_dev && omit_optional && dev_optional)
        || (omit_peer && is_peer)
}

fn finalize_prune_analysis(
    project_dir: &Path,
    manifest: &Manifest,
    options: &PruneOptions,
    lockfile: Option<&LockfileV3>,
    inventory: &PruneInventory,
    discovered_idx: &HashMap<&str, usize>,
) -> Result<PruneAnalysis> {
    let reachable_packages = analyze_reachability_internal(
        project_dir,
        manifest,
        options,
        lockfile,
        Some(discovered_idx),
        Some(&inventory.discovered_manifests),
        &inventory.junction_prefixes,
    )?;

    let mut extraneous_packages = Vec::new();
    for (i, normalized_path) in inventory.discovered_normalized.iter().enumerate() {
        if !reachable_packages.contains(normalized_path) {
            let full_path = project_dir.join(normalized_path);
            let (name, version) = if let Some(ref m) = inventory.discovered_manifests[i] {
                let pkg_name = m
                    .name
                    .clone()
                    .unwrap_or_else(|| extract_package_name_from_path(normalized_path));
                (pkg_name, m.version.clone())
            } else {
                let pkg_name = extract_package_name_from_path(normalized_path);
                (pkg_name, None)
            };

            extraneous_packages.push(ExtraneousPackage {
                name,
                path: normalized_path.clone(),
                full_path,
                version,
            });
        }
    }

    // Sort extraneous packages descending by path depth/length so nested are listed before parents
    let depth = |p: &str| p.matches('/').count();
    extraneous_packages.sort_by(|a, b| {
        depth(&b.path)
            .cmp(&depth(&a.path))
            .then_with(|| b.path.len().cmp(&a.path.len()))
            .then_with(|| a.path.cmp(&b.path))
    });
    debug!("Found {} extraneous packages", extraneous_packages.len());

    Ok(PruneAnalysis {
        reachable_packages,
        discovered_packages: inventory.discovered_packages.clone(),
        extraneous_packages,
    })
}

/// Performs reachability analysis and filesystem scan, identifying extraneous packages for pruning.
pub fn discover_extraneous_packages(
    project_dir: &Path,
    options: &PruneOptions,
) -> Result<PruneAnalysis> {
    discover_extraneous_packages_with_inputs(project_dir, options, None, None)
}

/// Performs reachability analysis and filesystem scan while reusing preloaded root manifest and lockfile.
pub fn discover_extraneous_packages_with_inputs(
    project_dir: &Path,
    options: &PruneOptions,
    preloaded_manifest: Option<&Manifest>,
    preloaded_lockfile: Option<&LockfileV3>,
) -> Result<PruneAnalysis> {
    debug!(
        "Discovering extraneous packages in {}",
        project_dir.display()
    );
    let owned_manifest;
    let manifest = match preloaded_manifest {
        Some(m) => m,
        None => {
            let manifest_path = project_dir.join("package.json");
            if !manifest_path.is_file() {
                return Err(anyhow!(
                    "Root package.json manifest not found at {}",
                    manifest_path.display()
                ));
            }
            owned_manifest = Manifest::from_file_readonly(&manifest_path).with_context(|| {
                format!(
                    "Failed to read root manifest at {}",
                    manifest_path.display()
                )
            })?;
            &owned_manifest
        }
    };

    let owned_lockfile;
    let lockfile = match preloaded_lockfile {
        Some(lf) => Some(lf),
        None => {
            owned_lockfile = load_lockfile_if_exists(project_dir);
            owned_lockfile.as_ref()
        }
    };

    let inventory = scan_and_load_prune_inventory(project_dir)?;
    debug!(
        "Discovered {} packages on disk",
        inventory.discovered_packages.len()
    );

    let discovered_idx: HashMap<&str, usize> = inventory
        .discovered_normalized
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();

    finalize_prune_analysis(
        project_dir,
        manifest,
        options,
        lockfile,
        &inventory,
        &discovered_idx,
    )
}

/// Single-pass prune check: scans `node_modules` once and verifies whether all non-omitted,
/// platform-compatible lockfile packages exist on disk with matching versions.
/// Returns `Ok(Some(analysis))` when no install/reify is needed, or `Ok(None)` when
/// full `Installer::run()` is required.
pub fn try_single_pass_prune_analysis(
    project_dir: &Path,
    options: &PruneOptions,
    manifest: &Manifest,
    lockfile: &LockfileV3,
) -> Result<Option<PruneAnalysis>> {
    if lockfile.lockfile_version != 3 || !lockfile.packages.contains_key("") {
        return Ok(None);
    }
    if !lockfile.matches_manifest_ext_with_workspaces(
        manifest,
        !options.should_omit_dev(),
        false,
        None,
    ) {
        return Ok(None);
    }

    let inventory = scan_and_load_prune_inventory(project_dir)?;
    let discovered_idx: HashMap<&str, usize> = inventory
        .discovered_normalized
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();

    let junction_set: HashSet<&str> = inventory
        .junction_prefixes
        .iter()
        .map(String::as_str)
        .collect();
    let platform_skipped =
        crate::lockfile_platform_skipped_packages(lockfile, &rnpm_solver::Platform::current());
    for (key, pkg) in &lockfile.packages {
        if key.is_empty() {
            continue;
        }
        if !key.starts_with("node_modules/") || key.starts_with("node_modules/.store/") {
            return Ok(None);
        }
        if pkg.is_extraneous()
            || platform_skipped.contains(key)
            || is_lockfile_pkg_omitted(options, lockfile, pkg)
        {
            continue;
        }
        let Some(&idx) = discovered_idx.get(key.as_str()) else {
            return Ok(None);
        };
        let is_link_on_disk = junction_set.contains(key.as_str());
        if pkg.link == Some(true) {
            if !is_link_on_disk || inventory.discovered_manifests[idx].is_none() {
                return Ok(None);
            }
        } else if is_link_on_disk
            || !inventory.discovered_manifests[idx]
                .as_ref()
                .is_some_and(|m| {
                    m.version == pkg.version
                        && pkg
                            .name
                            .as_deref()
                            .is_none_or(|ln| m.name.as_deref() == Some(ln))
                })
        {
            return Ok(None);
        }
    }

    let analysis = finalize_prune_analysis(
        project_dir,
        manifest,
        options,
        Some(lockfile),
        &inventory,
        &discovered_idx,
    )?;
    Ok(Some(analysis))
}

/// Helper to load package-lock.json or npm-shrinkwrap.json if it exists at root or in node_modules/.package-lock.json.
pub fn load_lockfile_if_exists(project_dir: &Path) -> Option<LockfileV3> {
    let (lockfile_path, _) = crate::resolve_lockfile_path(project_dir);
    if lockfile_path.is_file() {
        if let Ok(lock) = LockfileV3::load_from_file_readonly(&lockfile_path) {
            return Some(lock);
        }
    }
    LockfileV3::load_hidden(project_dir).ok()
}

/// Extracts the package name from a relative node_modules POSIX path.
pub fn extract_package_name_from_path(posix_path: &str) -> String {
    let clean = to_posix_path(posix_path);
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() >= 2 && parts[parts.len() - 2].starts_with('@') {
        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else if let Some(last) = parts.last() {
        last.to_string()
    } else {
        clean
    }
}

/// Executes pruning: removes all extraneous packages from disk, cleans shims from `.bin`,
/// cleans empty scope folders, and updates `package-lock.json` if present.
pub fn execute_prune(project_dir: &Path, extraneous: &[ExtraneousPackage]) -> Result<PruneSummary> {
    let (summary, _) = execute_prune_with_inputs(project_dir, extraneous, None, None, false)?;
    Ok(summary)
}

/// Executes pruning while reusing preloaded root manifest and lockfile state.
pub fn execute_prune_with_inputs(
    project_dir: &Path,
    extraneous: &[ExtraneousPackage],
    preloaded_manifest: Option<&Manifest>,
    preloaded_lockfile: Option<&LockfileV3>,
    skip_writable_check: bool,
) -> Result<(PruneSummary, Option<LockfileV3>)> {
    if !skip_writable_check {
        check_lockfile_writable(project_dir)?;
    }
    let (lockfile_path, _) = crate::resolve_lockfile_path(project_dir);
    let existing_lockfile = match preloaded_lockfile {
        Some(lf) => Some(lf.clone()),
        None => lockfile_path
            .is_file()
            .then(|| LockfileV3::load_from_file_readonly(&lockfile_path))
            .transpose()
            .with_context(|| format!("Failed to load {}", lockfile_path.display()))?,
    };
    let node_modules_dir = project_dir.join("node_modules");
    let bin_dir = node_modules_dir.join(".bin");
    let mut removed_packages = Vec::new();
    let mut used_trash = false;

    // Remove extraneous packages (already ordered deepest first)
    for pkg in extraneous {
        let meta_opt = std::fs::symlink_metadata(&pkg.full_path).ok();
        let is_junc = is_junction(&pkg.full_path).unwrap_or(false);
        let is_symlink = meta_opt.as_ref().is_some_and(|m| m.file_type().is_symlink());
        if meta_opt.is_some() || is_junc {
            info!("Pruning package {}", pkg.path);
            // Remove binary shims from enclosing .bin if package had bin entries
            let pkg_manifest = pkg.full_path.join("package.json");
            if let Ok(m) = Manifest::from_file_readonly(&pkg_manifest) {
                let enclosing_bin_dir = if let Some(parent) = pkg.full_path.parent() {
                    let maybe_scoped = parent
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with('@'))
                        .unwrap_or(false);
                    if maybe_scoped {
                        parent
                            .parent()
                            .map(|p| p.join(".bin"))
                            .unwrap_or_else(|| bin_dir.clone())
                    } else {
                        parent.join(".bin")
                    }
                } else {
                    bin_dir.clone()
                };

                for (bin_name, _) in m.bin_entries() {
                    let shim_path = enclosing_bin_dir.join(&bin_name);
                    let _ = std::fs::remove_file(&shim_path);
                    #[cfg(windows)]
                    {
                        let _ =
                            std::fs::remove_file(enclosing_bin_dir.join(format!("{bin_name}.cmd")));
                        let _ =
                            std::fs::remove_file(enclosing_bin_dir.join(format!("{bin_name}.ps1")));
                    }
                }
            }

            // Remove junction, symlink, or directory safely with fast background trash deletion
            let removed = if is_junc {
                remove_junction(&pkg.full_path).is_ok()
            } else if is_symlink {
                #[cfg(windows)]
                {
                    std::fs::remove_dir(&pkg.full_path)
                        .or_else(|_| std::fs::remove_file(&pkg.full_path))
                        .is_ok()
                }
                #[cfg(not(windows))]
                {
                    std::fs::remove_file(&pkg.full_path).is_ok()
                }
            } else if pkg.full_path.is_dir() {
                let nm_dir = project_dir.join("node_modules");
                if crate::trash::fast_trash_delete(&pkg.full_path, &nm_dir).is_ok() {
                    used_trash = true;
                    true
                } else {
                    rnpm_fs::remove_dir_all_safe(&pkg.full_path).is_ok()
                }
            } else {
                std::fs::remove_file(&pkg.full_path).is_ok()
            };

            if removed
                || (std::fs::symlink_metadata(&pkg.full_path).is_err()
                    && !is_junction(&pkg.full_path).unwrap_or(false))
            {
                removed_packages.push(pkg.path.clone());
            }

            // If parent is a scoped directory (e.g. @scope) and empty, remove it
            if let Some(parent) = pkg.full_path.parent() {
                if let Some(parent_name) = parent.file_name().and_then(|n| n.to_str()) {
                    if parent_name.starts_with('@') && parent.is_dir() {
                        if let Ok(mut entries) = std::fs::read_dir(parent) {
                            if entries.next().is_none() {
                                let _ = std::fs::remove_dir(parent);
                            }
                        }
                    }
                }
            }

            // Clean up empty enclosing nested node_modules if empty
            if let Some(parent) = pkg.full_path.parent() {
                let parent_dir = if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with('@'))
                    .unwrap_or(false)
                {
                    parent.parent()
                } else {
                    Some(parent)
                };
                if let Some(nm_dir) = parent_dir {
                    if nm_dir != node_modules_dir
                        && nm_dir.file_name().and_then(|n| n.to_str()) == Some("node_modules")
                        && nm_dir.is_dir()
                    {
                        if let Ok(mut entries) = std::fs::read_dir(nm_dir) {
                            if entries.next().is_none() {
                                let _ = std::fs::remove_dir(nm_dir);
                            }
                        }
                    }
                }
            }
        }
    }

    if used_trash {
        crate::trash::wait_all_trash_deletions();
    }

    // Clean up .bin if empty
    if bin_dir.exists() {
        if let Ok(mut entries) = std::fs::read_dir(&bin_dir) {
            if entries.next().is_none() {
                let _ = std::fs::remove_dir(&bin_dir);
            }
        }
    }

    // Update lockfile if present
    let mut updated_lockfile = None;
    let updated_lockfile_path = if let Some(mut lockfile) = existing_lockfile {
        let owned_manifest;
        let manifest_opt = match preloaded_manifest {
            Some(m) => Some(m),
            None => {
                let manifest_path = project_dir.join("package.json");
                owned_manifest = Manifest::from_file_readonly(&manifest_path).ok();
                owned_manifest.as_ref()
            }
        };
        if let Some(manifest) = manifest_opt {
            let pruned_keys = crate::prune_lockfile(&mut lockfile, manifest);
            let hidden_exists = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH).is_file();
            if !removed_packages.is_empty() || !pruned_keys.is_empty() {
                lockfile
                    .save_to_file(&lockfile_path)
                    .with_context(|| format!("Failed to save {}", lockfile_path.display()))?;
                if node_modules_dir.is_dir() {
                    lockfile
                        .save_hidden(project_dir)
                        .context("Failed to save hidden lockfile after pruning")?;
                }
            } else if !hidden_exists && node_modules_dir.is_dir() {
                lockfile
                    .save_hidden(project_dir)
                    .context("Failed to save hidden lockfile after pruning")?;
            }
            updated_lockfile = Some(lockfile);
            Some(lockfile_path)
        } else {
            None
        }
    } else {
        let owned_manifest;
        let manifest = match preloaded_manifest {
            Some(m) => m,
            None => {
                owned_manifest =
                    Manifest::from_file_readonly(project_dir.join("package.json"))?;
                &owned_manifest
            }
        };
        // With no dependency graph to reconstruct, npm still saves a root lockfile.
        if manifest.dependencies.is_empty()
            && manifest.dev_dependencies.is_empty()
            && manifest.optional_dependencies.is_empty()
            && manifest.peer_dependencies.is_empty()
            && manifest.workspace_patterns().is_empty()
        {
            let root_lock = LockfileV3::from_manifest(manifest);
            root_lock.save_to_file(&lockfile_path)?;
            updated_lockfile = Some(root_lock);
            Some(lockfile_path)
        } else {
            None
        }
    };

    Ok((
        PruneSummary {
            removed_packages,
            lockfile_path: updated_lockfile_path,
        },
        updated_lockfile,
    ))
}

/// Check before reifying or deleting packages so a read-only lockfile leaves the project intact.
pub fn check_lockfile_writable(project_dir: &Path) -> Result<()> {
    let (path, _) = crate::resolve_lockfile_path(project_dir);
    for path in [path, project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH)] {
        match std::fs::metadata(&path) {
            Ok(_) => crate::save::check_file_writable(&path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("Failed to read {}", path.display()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn invalid_or_read_only_lockfile_stops_prune_before_removing_packages() {
        let project = tempdir().unwrap();
        let path = "node_modules/extra".to_owned();
        let full_path = project.path().join(&path);
        fs::create_dir_all(&full_path).unwrap();
        let lockfile = project.path().join("package-lock.json");
        let packages = [ExtraneousPackage {
            name: "extra".to_owned(),
            path,
            full_path: full_path.clone(),
            version: None,
        }];
        fs::write(&lockfile, "{").unwrap();
        assert!(execute_prune(project.path(), &packages).is_err());
        assert!(full_path.is_dir());
        assert_eq!(fs::read_to_string(&lockfile).unwrap(), "{");

        fs::write(&lockfile, "{}").unwrap();
        let original_permissions = fs::metadata(&lockfile).unwrap().permissions();
        let mut read_only = original_permissions.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&lockfile, read_only).unwrap();

        let result = execute_prune(project.path(), &packages);

        fs::set_permissions(&lockfile, original_permissions).unwrap();
        assert!(result.is_err());
        assert!(full_path.is_dir());
        assert_eq!(fs::read_to_string(lockfile).unwrap(), "{}");
    }

    #[test]
    fn test_candidate_paths_root() {
        let candidates = get_candidate_paths("", "foo");
        assert_eq!(candidates, vec!["node_modules/foo"]);
    }

    #[test]
    fn test_candidate_paths_nested() {
        let candidates = get_candidate_paths("node_modules/a", "b");
        assert_eq!(
            candidates,
            vec!["node_modules/a/node_modules/b", "node_modules/b"]
        );
    }

    #[test]
    fn test_candidate_paths_deeply_nested() {
        let candidates = get_candidate_paths("node_modules/a/node_modules/b", "c");
        assert_eq!(
            candidates,
            vec![
                "node_modules/a/node_modules/b/node_modules/c",
                "node_modules/a/node_modules/c",
                "node_modules/c"
            ]
        );
    }

    #[test]
    fn test_candidate_paths_scoped() {
        let candidates = get_candidate_paths("node_modules/@scope1/a", "@scope2/b");
        assert_eq!(
            candidates,
            vec![
                "node_modules/@scope1/a/node_modules/@scope2/b",
                "node_modules/@scope2/b"
            ]
        );
    }

    #[test]
    fn test_extract_package_name() {
        assert_eq!(extract_package_name_from_path("node_modules/foo"), "foo");
        assert_eq!(
            extract_package_name_from_path("node_modules/@scope/foo"),
            "@scope/foo"
        );
        assert_eq!(
            extract_package_name_from_path("node_modules/parent/node_modules/child"),
            "child"
        );
        assert_eq!(
            extract_package_name_from_path("node_modules/parent/node_modules/@scope/child"),
            "@scope/child"
        );
    }

    #[test]
    fn test_prune_options_omit_flags() {
        let opts = PruneOptions::new("my-project")
            .with_omit_dev(true)
            .with_omit_optional(true)
            .with_omit_peer(true);
        assert!(opts.should_omit_dev());
        assert!(opts.should_omit_optional());
        assert!(opts.should_omit_peer());
    }

    #[test]
    fn test_reachability_and_extraneous_discovery() {
        let temp = tempdir().unwrap();
        let root = temp.path();

        // 1. Root package.json
        let root_manifest_content = r#"{
            "name": "test-root",
            "version": "1.0.0",
            "dependencies": {
                "prod-a": "^1.0.0"
            },
            "devDependencies": {
                "dev-b": "^1.0.0"
            },
            "optionalDependencies": {
                "opt-c": "^1.0.0"
            }
        }"#;
        fs::write(root.join("package.json"), root_manifest_content).unwrap();

        // 2. node_modules layout
        let nm = root.join("node_modules");
        fs::create_dir_all(nm.join("prod-a")).unwrap();
        fs::create_dir_all(nm.join("dev-b")).unwrap();
        fs::create_dir_all(nm.join("opt-c")).unwrap();
        fs::create_dir_all(nm.join("trans-d")).unwrap();
        fs::create_dir_all(nm.join("extraneous-x")).unwrap();
        fs::create_dir_all(nm.join("@scope").join("extraneous-y")).unwrap();
        fs::create_dir_all(nm.join(".bin")).unwrap();

        // prod-a has transitive dependency on trans-d
        let prod_a_manifest = r#"{
            "name": "prod-a",
            "version": "1.0.0",
            "dependencies": {
                "trans-d": "^1.0.0"
            }
        }"#;
        fs::write(nm.join("prod-a/package.json"), prod_a_manifest).unwrap();
        fs::write(
            nm.join("dev-b/package.json"),
            r#"{"name": "dev-b", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            nm.join("opt-c/package.json"),
            r#"{"name": "opt-c", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            nm.join("trans-d/package.json"),
            r#"{"name": "trans-d", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            nm.join("extraneous-x/package.json"),
            r#"{"name": "extraneous-x", "version": "0.1.0"}"#,
        )
        .unwrap();
        fs::write(
            nm.join("@scope/extraneous-y/package.json"),
            r#"{"name": "@scope/extraneous-y", "version": "0.2.0"}"#,
        )
        .unwrap();

        // Standard analysis (keep dev, optional, peer)
        let opts = PruneOptions::default();
        let analysis = discover_extraneous_packages(root, &opts).unwrap();

        assert!(analysis.reachable_packages.contains("node_modules/prod-a"));
        assert!(analysis.reachable_packages.contains("node_modules/dev-b"));
        assert!(analysis.reachable_packages.contains("node_modules/opt-c"));
        assert!(analysis.reachable_packages.contains("node_modules/trans-d"));

        let ext_paths = analysis.extraneous_paths();
        assert!(ext_paths.contains(&"node_modules/extraneous-x".to_string()));
        assert!(ext_paths.contains(&"node_modules/@scope/extraneous-y".to_string()));
        assert!(!ext_paths.contains(&"node_modules/prod-a".to_string()));
        assert!(!ext_paths.contains(&"node_modules/dev-b".to_string()));
        assert!(!ext_paths.contains(&"node_modules/opt-c".to_string()));
        assert!(!ext_paths.contains(&"node_modules/trans-d".to_string()));

        // Analysis with omit_dev: true
        let prod_opts = PruneOptions::default().with_omit_dev(true);
        let prod_analysis = discover_extraneous_packages(root, &prod_opts).unwrap();
        let prod_ext = prod_analysis.extraneous_paths();
        assert!(prod_ext.contains(&"node_modules/dev-b".to_string()));
        assert!(prod_ext.contains(&"node_modules/extraneous-x".to_string()));
        assert!(prod_ext.contains(&"node_modules/@scope/extraneous-y".to_string()));
        assert!(!prod_ext.contains(&"node_modules/prod-a".to_string()));

        // Analysis with omit_optional: true
        let opt_opts = PruneOptions::default().with_omit_optional(true);
        let opt_analysis = discover_extraneous_packages(root, &opt_opts).unwrap();
        let opt_ext = opt_analysis.extraneous_paths();
        assert!(opt_ext.contains(&"node_modules/opt-c".to_string()));

        // Test execution: pruning extraneous packages
        let summary = execute_prune(root, &analysis.extraneous_packages).unwrap();
        assert!(summary
            .removed_packages
            .contains(&"node_modules/extraneous-x".to_string()));
        assert!(summary
            .removed_packages
            .contains(&"node_modules/@scope/extraneous-y".to_string()));
        assert!(!nm.join("extraneous-x").exists());
        assert!(!nm.join("@scope").exists()); // Empty scope cleaned up
        assert!(nm.join("prod-a").exists());
        assert!(nm.join("dev-b").exists());
    }

    #[test]
    fn test_nested_node_modules_extraneous() {
        let temp = tempdir().unwrap();
        let root = temp.path();

        let root_manifest_content = r#"{
            "name": "test-nested",
            "version": "1.0.0",
            "dependencies": {
                "parent-pkg": "1.0.0"
            }
        }"#;
        fs::write(root.join("package.json"), root_manifest_content).unwrap();

        let parent_nm = root.join("node_modules/parent-pkg/node_modules");
        fs::create_dir_all(parent_nm.join("nested-unused")).unwrap();
        fs::write(
            root.join("node_modules/parent-pkg/package.json"),
            r#"{"name": "parent-pkg", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            parent_nm.join("nested-unused/package.json"),
            r#"{"name": "nested-unused", "version": "0.1.0"}"#,
        )
        .unwrap();

        let analysis = discover_extraneous_packages(root, &PruneOptions::default()).unwrap();
        assert!(analysis
            .reachable_packages
            .contains("node_modules/parent-pkg"));
        assert!(analysis
            .extraneous_paths()
            .contains(&"node_modules/parent-pkg/node_modules/nested-unused".to_string()));
    }

    #[test]
    fn test_prune_does_not_recurse_into_junction_linked_packages() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // External target packages (both ordinary and scoped) with their own nested node_modules
        let external_plain = root.join("packages/linked-plain");
        let external_plain_dep = external_plain.join("node_modules/target-only-dep");
        fs::create_dir_all(&external_plain_dep).unwrap();
        fs::write(
            external_plain.join("package.json"),
            r#"{"name": "linked-plain", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            external_plain_dep.join("package.json"),
            r#"{"name": "target-only-dep", "version": "1.0.0"}"#,
        )
        .unwrap();

        let external_scoped = root.join("packages/linked-scoped");
        let external_scoped_dep = external_scoped.join("node_modules/scoped-target-dep");
        fs::create_dir_all(&external_scoped_dep).unwrap();
        fs::write(
            external_scoped.join("package.json"),
            r#"{"name": "@ws/linked-scoped", "version": "1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            external_scoped_dep.join("package.json"),
            r#"{"name": "scoped-target-dep", "version": "1.0.0"}"#,
        )
        .unwrap();

        fs::write(
            root.join("package.json"),
            r#"{
                "name": "test-junction-prune",
                "version": "1.0.0",
                "dependencies": {
                    "linked-plain": "file:packages/linked-plain",
                    "@ws/linked-scoped": "file:packages/linked-scoped"
                }
            }"#,
        )
        .unwrap();

        let nm = root.join("node_modules");
        fs::create_dir_all(nm.join("@ws")).unwrap();
        rnpm_fs::create_junction(&nm.join("linked-plain"), &external_plain).unwrap();
        rnpm_fs::create_junction(&nm.join("@ws/linked-scoped"), &external_scoped).unwrap();

        let analysis = discover_extraneous_packages(root, &PruneOptions::default()).unwrap();
        assert!(
            !analysis
                .extraneous_paths()
                .iter()
                .any(|p| p.contains("target-only-dep") || p.contains("scoped-target-dep")),
            "Prune must never traverse into junction-backed package node_modules: {:?}",
            analysis.extraneous_paths()
        );

        let _ = execute_prune(root, &analysis.extraneous_packages).unwrap();
        assert!(
            external_plain_dep.join("package.json").exists(),
            "Ordinary junction target's nested dependency must stay intact"
        );
        assert!(
            external_scoped_dep.join("package.json").exists(),
            "Scoped junction target's nested dependency must stay intact"
        );
    }

    #[test]
    fn test_prune_removes_dangling_extraneous_junction() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("package.json"),
            r#"{"name": "dangling-prune", "version": "1.0.0"}"#,
        )
        .unwrap();

        let target = root.join("deleted-target");
        fs::create_dir_all(&target).unwrap();
        let nm = root.join("node_modules");
        fs::create_dir_all(&nm).unwrap();
        let dangling = nm.join("ghost-link");
        rnpm_fs::create_junction(&dangling, &target).unwrap();
        fs::remove_dir_all(&target).unwrap();

        let analysis = discover_extraneous_packages(root, &PruneOptions::default()).unwrap();
        assert!(analysis.extraneous_paths().contains(&"node_modules/ghost-link".to_string()));
        let summary = execute_prune(root, &analysis.extraneous_packages).unwrap();
        assert!(summary.removed_packages.contains(&"node_modules/ghost-link".to_string()));
        assert!(fs::symlink_metadata(&dangling).is_err());
    }

    #[test]
    fn test_single_pass_prune_falls_back_on_broken_link() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("package.json"),
            r#"{"name":"link-fallback","version":"1.0.0","dependencies":{"local":"file:./local"}}"#,
        )
        .unwrap();
        let lock = LockfileV3::from_json_str_readonly(
            r#"{
              "name": "link-fallback",
              "version": "1.0.0",
              "lockfileVersion": 3,
              "requires": true,
              "packages": {
                "": { "name": "link-fallback", "version": "1.0.0", "dependencies": { "local": "file:./local" } },
                "node_modules/local": { "resolved": "local", "link": true }
              }
            }"#,
        )
        .unwrap();
        let manifest = Manifest::from_file_readonly(root.join("package.json")).unwrap();
        let nm = root.join("node_modules");
        fs::create_dir_all(&nm).unwrap();

        // Plain directory instead of link -> must fall back (Ok(None))
        let local_nm = nm.join("local");
        fs::create_dir_all(&local_nm).unwrap();
        fs::write(local_nm.join("package.json"), r#"{"name":"local","version":"1.0.0"}"#).unwrap();
        let res = try_single_pass_prune_analysis(root, &PruneOptions::new(root), &manifest, &lock).unwrap();
        assert!(res.is_none());

        // Dangling link -> must fall back (Ok(None))
        fs::remove_dir_all(&local_nm).unwrap();
        let target = root.join("local");
        fs::create_dir_all(&target).unwrap();
        rnpm_fs::create_junction(&local_nm, &target).unwrap();
        fs::remove_dir_all(&target).unwrap();
        let res_dangling = try_single_pass_prune_analysis(root, &PruneOptions::new(root), &manifest, &lock).unwrap();
        assert!(res_dangling.is_none());
    }

    #[test]
    fn test_slim_prune_manifest_fallback_and_root_bundled_deps() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("package.json"),
            r#"{
              "name": "bundled-quirky-root",
              "version": "1.0.0",
              "dependencies": { "quirky": "1.0.0" },
              "bundledDependencies": ["root-bundled"]
            }"#,
        )
        .unwrap();

        let nm = root.join("node_modules");
        for (rel, json) in [
            (
                "quirky",
                r#"{"name":"quirky","version":"1.0.0","dependencies":{"keep-sub":"1.0.0","bad":null},"bundledDependencies":["keep-bundled",123]}"#,
            ),
            ("keep-sub", r#"{"name":"keep-sub","version":"1.0.0"}"#),
            ("keep-bundled", r#"{"name":"keep-bundled","version":"1.0.0"}"#),
            ("root-bundled", r#"{"name":"root-bundled","version":"1.0.0"}"#),
            ("extra-pkg", r#"{"name":"extra-pkg","version":"1.0.0"}"#),
        ] {
            let dir = nm.join(rel);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("package.json"), json).unwrap();
        }

        let analysis = discover_extraneous_packages(root, &PruneOptions::new(root)).unwrap();
        assert_eq!(analysis.extraneous_paths(), vec!["node_modules/extra-pkg"]);
    }

    #[test]
    fn test_single_pass_prune_falls_back_on_unexpected_link_or_name_mismatch() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join("package.json"),
            r#"{"name":"mismatch-root","version":"1.0.0","dependencies":{"pkg-a":"1.0.0","alias-pkg":"npm:real-pkg@1.0.0"}}"#,
        )
        .unwrap();
        let lock = LockfileV3::from_json_str_readonly(
            r#"{
              "name": "mismatch-root",
              "version": "1.0.0",
              "lockfileVersion": 3,
              "requires": true,
              "packages": {
                "": { "name": "mismatch-root", "version": "1.0.0", "dependencies": { "pkg-a": "1.0.0", "alias-pkg": "npm:real-pkg@1.0.0" } },
                "node_modules/pkg-a": { "version": "1.0.0" },
                "node_modules/alias-pkg": { "name": "real-pkg", "version": "1.0.0" }
              }
            }"#,
        )
        .unwrap();
        let manifest = Manifest::from_file_readonly(root.join("package.json")).unwrap();
        let nm = root.join("node_modules");
        fs::create_dir_all(&nm).unwrap();

        // 1. Unexpected junction where lockfile expects a non-link directory -> fallback
        let target = root.join("target-a");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("package.json"), r#"{"name":"pkg-a","version":"1.0.0"}"#).unwrap();
        rnpm_fs::create_junction(&nm.join("pkg-a"), &target).unwrap();
        fs::create_dir_all(nm.join("alias-pkg")).unwrap();
        fs::write(nm.join("alias-pkg/package.json"), r#"{"name":"real-pkg","version":"1.0.0"}"#).unwrap();
        assert!(
            try_single_pass_prune_analysis(root, &PruneOptions::new(root), &manifest, &lock)
                .unwrap()
                .is_none()
        );

        // 2. Real directory for pkg-a, but wrong package name inside alias-pkg -> fallback
        rnpm_fs::remove_junction(&nm.join("pkg-a")).unwrap();
        fs::create_dir_all(nm.join("pkg-a")).unwrap();
        fs::write(nm.join("pkg-a/package.json"), r#"{"name":"pkg-a","version":"1.0.0"}"#).unwrap();
        fs::write(nm.join("alias-pkg/package.json"), r#"{"name":"other-pkg","version":"1.0.0"}"#).unwrap();
        assert!(
            try_single_pass_prune_analysis(root, &PruneOptions::new(root), &manifest, &lock)
                .unwrap()
                .is_none()
        );

        // 3. Correct directory & alias name -> single-pass succeeds
        fs::write(nm.join("alias-pkg/package.json"), r#"{"name":"real-pkg","version":"1.0.0"}"#).unwrap();
        assert!(
            try_single_pass_prune_analysis(root, &PruneOptions::new(root), &manifest, &lock)
                .unwrap()
                .is_some()
        );
    }
}
