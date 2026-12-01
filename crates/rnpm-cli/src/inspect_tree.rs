#[path = "inspect_overrides.rs"]
mod overrides;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use rnpm_core::manifest::Manifest;
use rnpm_core::semver::{Range, Version};
use rnpm_fs::junction::{is_dir_entry_reparse_or_symlink, is_junction, read_junction_target};
use rnpm_lockfile::LockfileV3;

/// A node in the dependency tree, representing either the root project or a package in node_modules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedNode {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repository: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engines: Option<BTreeMap<String, String>>,

    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkgid: Option<String>,

    #[serde(skip)]
    pub is_workspace: bool,
    #[serde(skip)]
    pub is_link: bool,
    pub location: String, // "" for root, "node_modules/foo"
    pub path: Option<PathBuf>,
    pub realpath: Option<PathBuf>,
    pub resolved: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,

    #[serde(default)]
    pub from: Vec<String>,
    #[serde(default)]
    pub to: Vec<String>,

    #[serde(default)]
    pub dev: bool,
    #[serde(rename = "inBundle", default)]
    pub in_bundle: bool,
    #[serde(default)]
    pub deduped: bool,
    #[serde(default)]
    pub overridden: bool,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub peer: bool,

    #[serde(default)]
    pub extraneous: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid: Option<String>,
    #[serde(default)]
    pub missing: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,

    #[serde(rename = "queryContext", default)]
    pub query_context: BTreeMap<String, Value>,

    #[serde(default)]
    pub problems: Vec<String>,

    #[serde(default)]
    pub dependencies: BTreeMap<String, InspectedNode>,

    /// Raw package manifest JSON if available
    #[serde(skip)]
    pub raw_manifest: Option<Value>,
    /// Raw package.json source text (cached during parallel scan so `query` avoids re-reading disk)
    #[serde(skip)]
    pub raw_manifest_text: Option<String>,
}

impl InspectedNode {
    pub fn new_root(name: String, version: Option<String>, project_dir: &Path) -> Self {
        let pkgid = match &version {
            Some(v) => format!("{name}@{v}"),
            None => name.clone(),
        };
        Self {
            id: Some(pkgid.clone()),
            pkgid: Some(pkgid),
            name,
            version,
            description: None,
            license: None,
            homepage: None,
            repository: None,
            engines: None,
            is_workspace: false,
            is_link: false,
            location: String::new(),
            path: Some(project_dir.to_path_buf()),
            realpath: Some(project_dir.to_path_buf()),
            resolved: None,
            integrity: None,
            from: Vec::new(),
            to: Vec::new(),
            dev: false,
            in_bundle: false,
            deduped: false,
            overridden: false,
            optional: false,
            peer: false,
            extraneous: false,
            invalid: None,
            missing: false,
            required: None,
            query_context: BTreeMap::new(),
            problems: Vec::new(),
            dependencies: BTreeMap::new(),
            raw_manifest: None,
            raw_manifest_text: None,
        }
    }

    /// Flattens the dependency tree into a deduplicated list of all inspected nodes.
    pub fn collect_all_nodes(&self) -> Vec<&InspectedNode> {
        let mut list = Vec::new();
        let mut seen = HashSet::new();
        let mut queue = VecDeque::new();

        queue.push_back(self);

        while let Some(node) = queue.pop_front() {
            if seen.insert(node.location.clone()) {
                list.push(node);
                for child in node.dependencies.values() {
                    queue.push_back(child);
                }
            }
        }

        list
    }

    /// Emits query representation matching npm query node schema.
    pub fn to_query_json(&self) -> Value {
        let mut map = serde_json::Map::new();

        let raw_val: Option<Value> = if let Some(raw) = &self.raw_manifest {
            Some(raw.clone())
        } else if let Some(p) = &self.path {
            let manifest_path = p.join("package.json");
            std::fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|c| serde_json::from_str(&c).ok())
        } else {
            None
        };

        if let Some(Value::Object(raw)) = &raw_val {
            for (k, v) in raw {
                if !matches!(
                    k.as_str(),
                    "_id"
                        | "pkgid"
                        | "location"
                        | "path"
                        | "realpath"
                        | "resolved"
                        | "from"
                        | "to"
                        | "dev"
                        | "inBundle"
                        | "deduped"
                        | "overridden"
                        | "queryContext"
                ) {
                    map.insert(k.clone(), v.clone());
                }
            }
        } else {
            map.insert("name".to_string(), Value::String(self.name.clone()));
            if let Some(v) = &self.version {
                map.insert("version".to_string(), Value::String(v.clone()));
            }
            if let Some(desc) = &self.description {
                map.insert("description".to_string(), Value::String(desc.clone()));
            }
            if let Some(lic) = &self.license {
                map.insert("license".to_string(), Value::String(lic.clone()));
            }
            if let Some(repo) = &self.repository {
                map.insert("repository".to_string(), repo.clone());
            }
            if let Some(eng) = &self.engines {
                map.insert(
                    "engines".to_string(),
                    serde_json::to_value(eng).unwrap_or(Value::Null),
                );
            }
        }

        let pkgid = self.pkgid.clone().unwrap_or_else(|| match &self.version {
            Some(v) => format!("{}@{}", self.name, v),
            None => self.name.clone(),
        });
        map.insert("_id".to_string(), Value::String(pkgid.clone()));
        map.insert("pkgid".to_string(), Value::String(pkgid));

        map.insert("location".to_string(), Value::String(self.location.clone()));
        map.insert(
            "path".to_string(),
            match &self.path {
                Some(p) => Value::String(p.to_string_lossy().to_string()),
                None => Value::Null,
            },
        );
        map.insert(
            "realpath".to_string(),
            match &self.realpath {
                Some(p) => Value::String(p.to_string_lossy().to_string()),
                None => Value::Null,
            },
        );
        map.insert(
            "resolved".to_string(),
            match &self.resolved {
                Some(r) => Value::String(r.clone()),
                None => Value::Null,
            },
        );

        map.insert(
            "from".to_string(),
            serde_json::to_value(&self.from).unwrap_or_default(),
        );
        map.insert(
            "to".to_string(),
            serde_json::to_value(&self.to).unwrap_or_default(),
        );

        map.insert("dev".to_string(), Value::Bool(self.dev));
        map.insert("inBundle".to_string(), Value::Bool(self.in_bundle));
        map.insert("deduped".to_string(), Value::Bool(self.deduped));
        map.insert("overridden".to_string(), Value::Bool(self.overridden));

        let mut query_ctx = self.query_context.clone();
        if self.missing {
            query_ctx.insert("missing".to_string(), Value::Bool(true));
        }
        map.insert(
            "queryContext".to_string(),
            serde_json::to_value(query_ctx).unwrap_or_default(),
        );

        Value::Object(map)
    }
}

/// Options for tree building.
#[derive(Debug, Clone, Default)]
pub struct TreeOptions {
    /// Read dependency tree purely from package-lock.json without inspecting node_modules on disk.
    pub package_lock_only: bool,
    /// Omit development dependencies.
    pub omit_dev: bool,
    /// Omit optional dependencies.
    pub omit_optional: bool,
    /// Omit peer dependencies.
    pub omit_peer: bool,
    /// Inspect tree in global prefix (where root node_modules contains installed global packages without root package.json)
    pub is_global: bool,
}

/// Discovered package on disk.
#[derive(Debug, Clone)]
pub(crate) struct DiskPackage {
    pub location: String, // e.g. "node_modules/foo"
    pub dir_path: PathBuf,
    pub name: String,
    pub version: Option<String>,
    pub manifest: Option<Manifest>,
    pub raw_json: Option<Value>,
    pub raw_text: Option<String>,
    pub is_link: bool,
}

impl DiskPackage {
    pub fn raw_json_or_load(&self) -> Value {
        if let Some(ref r) = self.raw_json {
            return r.clone();
        }
        let manifest_path = self.dir_path.join("package.json");
        std::fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({}))
    }
}

#[derive(Clone)]
struct RawDiskEntry {
    location: String,
    dir_path: PathBuf,
    fallback_name: String,
    is_link: bool,
}

/// Scan `node_modules` directory recursively on disk and return map of location -> DiskPackage.
pub(crate) fn scan_disk_packages(project_dir: &Path) -> HashMap<String, DiskPackage> {
    scan_disk_packages_with_raw(project_dir, true)
}

pub(crate) fn scan_disk_packages_with_raw(
    project_dir: &Path,
    include_raw_json: bool,
) -> HashMap<String, DiskPackage> {
    scan_disk_inventory(project_dir, true, include_raw_json)
}

pub(crate) fn scan_raw_disk_packages(project_dir: &Path) -> HashMap<String, DiskPackage> {
    scan_disk_inventory(project_dir, false, true)
}

fn scan_disk_inventory(
    project_dir: &Path,
    include_manifest: bool,
    include_raw_json: bool,
) -> HashMap<String, DiskPackage> {
    let root_nm = project_dir.join("node_modules");
    if !root_nm.is_dir() {
        return HashMap::new();
    }

    let mut raw_entries = Vec::new();
    let mut nm_queue = VecDeque::new();
    nm_queue.push_back("node_modules".to_string());
    let mut scanned = HashSet::new();
    // A link into the project (a workspace) keeps its own node_modules at its
    // real location, where arborist loads it as an fsChild.
    let scan_link_target = |nm_queue: &mut VecDeque<String>, link: &Path| {
        if let Some(rel) = project_relative_realpath(project_dir, link) {
            if rel.starts_with("node_modules/.store/") {
                // A linked-strategy store package: its dependencies are the
                // links beside it in the store folder's node_modules.
                if let Some((folder, _)) = rel.rsplit_once("/node_modules/") {
                    nm_queue.push_back(format!("{folder}/node_modules"));
                }
            } else if !rel.starts_with("node_modules/") && link.join("node_modules").is_dir() {
                nm_queue.push_back(format!("{rel}/node_modules"));
            }
        }
    };

    while let Some(nm_rel) = nm_queue.pop_front() {
        if !scanned.insert(nm_rel.clone()) {
            continue;
        }
        let full_path = project_dir.join(&nm_rel);
        let entries = match std::fs::read_dir(&full_path) {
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
            let entry_path = entry.path();
            let is_link = if is_dir_entry_reparse_or_symlink(&entry, &file_type) {
                file_type.is_symlink() || read_junction_target(&entry_path).is_ok()
            } else {
                false
            };
            if !file_type.is_dir() && !is_link {
                continue;
            }

            if name_str.starts_with('@') {
                // Scoped packages
                if let Ok(scoped_entries) = std::fs::read_dir(&entry_path) {
                    for scoped_entry in scoped_entries.flatten() {
                        let sub_name = scoped_entry.file_name();
                        let sub_name_str = sub_name.to_string_lossy();
                        if sub_name_str.starts_with('.') {
                            continue;
                        }
                        let Ok(sub_ft) = scoped_entry.file_type() else {
                            continue;
                        };
                        let sub_path = scoped_entry.path();
                        let sub_is_link = if is_dir_entry_reparse_or_symlink(&scoped_entry, &sub_ft)
                        {
                            sub_ft.is_symlink() || read_junction_target(&sub_path).is_ok()
                        } else {
                            false
                        };
                        if !sub_ft.is_dir() && !sub_is_link {
                            continue;
                        }

                        let loc = format!("{nm_rel}/{name_str}/{sub_name_str}");
                        let pkg_name = format!("{name_str}/{sub_name_str}");
                        if sub_is_link {
                            scan_link_target(&mut nm_queue, &sub_path);
                        } else if sub_path.join("node_modules").is_dir() {
                            nm_queue.push_back(format!("{loc}/node_modules"));
                        }
                        raw_entries.push(RawDiskEntry {
                            location: loc,
                            dir_path: sub_path,
                            fallback_name: pkg_name,
                            is_link: sub_is_link,
                        });
                    }
                }
            } else {
                let loc = format!("{nm_rel}/{name_str}");
                let pkg_name = name_str.to_string();
                if is_link {
                    scan_link_target(&mut nm_queue, &entry_path);
                } else if entry_path.join("node_modules").is_dir() {
                    nm_queue.push_back(format!("{loc}/node_modules"));
                }
                raw_entries.push(RawDiskEntry {
                    location: loc,
                    dir_path: entry_path,
                    fallback_name: pkg_name,
                    is_link,
                });
            }
        }
    }

    if raw_entries.is_empty() {
        return HashMap::new();
    }

    let parse_entry = |item: &RawDiskEntry| {
        let (manifest, raw_json, raw_text, version) =
            load_package_manifest(&item.dir_path, include_manifest, include_raw_json);
        let name = manifest
            .as_ref()
            .and_then(|m| m.name.clone())
            .unwrap_or_else(|| item.fallback_name.clone());

        (
            item.location.clone(),
            DiskPackage {
                location: item.location.clone(),
                dir_path: item.dir_path.clone(),
                name,
                version,
                manifest,
                raw_json,
                raw_text,
                is_link: item.is_link,
            },
        )
    };

    let parsed_entries: Vec<(String, DiskPackage)> = if raw_entries.len() <= 32 {
        raw_entries.iter().map(parse_entry).collect()
    } else {
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 16))
            .unwrap_or(8)
            .min(raw_entries.len());

        let chunk_size = raw_entries.len().div_ceil(num_threads);

        let parsed_chunks: Vec<Vec<(String, DiskPackage)>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads);
            for chunk in raw_entries.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut out = Vec::with_capacity(chunk.len());
                    for item in chunk {
                        out.push(parse_entry(item));
                    }
                    out
                }));
            }

            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });

        parsed_chunks.into_iter().flatten().collect()
    };

    let mut result = HashMap::with_capacity(parsed_entries.len());
    for (loc, pkg) in parsed_entries {
        result.insert(loc, pkg);
    }
    result
}

/// The posix location, relative to the project, of a link's real target when
/// that target lies inside the project.
fn project_relative_realpath(project_dir: &Path, link: &Path) -> Option<String> {
    let strip = |p: PathBuf| PathBuf::from(p.display().to_string().trim_start_matches(r"\\?\"));
    let target = strip(std::fs::canonicalize(link).ok()?);
    let root = strip(std::fs::canonicalize(project_dir).ok()?);
    let rel = target.strip_prefix(&root).ok()?;
    let rel = rel.to_string_lossy().replace('\\', "/");
    (!rel.is_empty()).then_some(rel)
}

fn load_package_manifest(
    dir: &Path,
    include_manifest: bool,
    include_raw_json: bool,
) -> (Option<Manifest>, Option<Value>, Option<String>, Option<String>) {
    let manifest_path = dir.join("package.json");
    if let Ok(content) = std::fs::read_to_string(&manifest_path) {
        let manifest = include_manifest
            .then(|| Manifest::from_str_readonly(&content).ok())
            .flatten();
        let (raw_json, raw_text) = if include_raw_json {
            (serde_json::from_str::<Value>(&content).ok(), Some(content))
        } else {
            (None, None)
        };
        let version = manifest.as_ref().and_then(|m| m.version.clone());
        return (manifest, raw_json, raw_text, version);
    }
    (None, None, None, None)
}

/// Candidate locations in resolution order: from most nested to root node_modules.
pub fn candidate_locations(current_loc: &str, dep_name: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    for scope in rnpm_solver::hoisting::iter_ancestor_scopes(current_loc) {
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

/// Builds the complete inspected dependency tree.
pub fn build_dependency_tree(
    project_dir: &Path,
    options: &TreeOptions,
) -> anyhow::Result<InspectedNode> {
    build_dependency_tree_with_raw(project_dir, options, true)
}

/// Builds the inspected dependency tree, optionally skipping per-package
/// `serde_json::Value` DOM parsing when callers only need manifest metadata.
pub fn build_dependency_tree_with_raw(
    project_dir: &Path,
    options: &TreeOptions,
    include_raw_json: bool,
) -> anyhow::Result<InspectedNode> {
    let manifest_path = project_dir.join("package.json");
    let (root_manifest, root_raw, root_raw_text) = if manifest_path.exists() {
        let content = std::fs::read_to_string(&manifest_path)?;
        let clean = content.strip_prefix('\u{feff}').unwrap_or(&content);
        let m = Manifest::from_str_readonly(clean).ok();
        let j = serde_json::from_str::<Value>(clean).ok();
        let txt = include_raw_json.then(|| clean.to_string());
        (m, j, txt)
    } else {
        (None, None, None)
    };

    let root_name = root_manifest
        .as_ref()
        .and_then(|m| m.name.clone())
        .or_else(|| {
            project_dir
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "project".to_string());
    let root_version = root_manifest.as_ref().and_then(|m| m.version.clone());

    let mut root = InspectedNode::new_root(root_name, root_version, project_dir);
    if let Some(m) = &root_manifest {
        root.description = m.description.clone();
    }
    if let Some(r) = &root_raw {
        root.license = r
            .get("license")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        root.homepage = r
            .get("homepage")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        root.repository = r.get("repository").cloned();
        root.raw_manifest = Some(r.clone());
    }
    root.raw_manifest_text = root_raw_text;

    let lockfile_path = project_dir.join("package-lock.json");
    let lockfile = if lockfile_path.exists() {
        LockfileV3::load_from_file_readonly(&lockfile_path).ok()
    } else {
        None
    };

    if options.package_lock_only {
        // Build purely from lockfile
        if let Some(lock) = lockfile {
            build_tree_from_lockfile(&mut root, project_dir, &lock, options)?;
        }
        overrides::apply(&mut root);
        return Ok(root);
    }

    // Normal mode: build from disk node_modules enriched by lockfile
    let disk_packages = scan_disk_packages_with_raw(project_dir, include_raw_json);

    // Track visited disk packages for reachability analysis
    let mut reachable_locations: HashSet<String> = HashSet::new();

    // 1. Direct dependencies from root manifest
    let mut direct_deps: BTreeMap<String, (String, &'static str, bool)> = BTreeMap::new();
    if let Some(m) = &root_manifest {
        for (name, req) in &m.dependencies {
            direct_deps.insert(name.clone(), (req.clone(), "prod", false));
        }
        if !options.omit_dev {
            for (name, req) in &m.dev_dependencies {
                direct_deps
                    .entry(name.clone())
                    .or_insert((req.clone(), "dev", false));
            }
        }
        if !options.omit_optional {
            for (name, req) in &m.optional_dependencies {
                direct_deps
                    .entry(name.clone())
                    .or_insert((req.clone(), "optional", true));
            }
        }
        if !options.omit_peer {
            for (name, req) in &m.peer_dependencies {
                let is_opt = m
                    .peer_dependencies_meta
                    .get(name)
                    .map(|meta| meta.optional)
                    .unwrap_or(false);
                direct_deps
                    .entry(name.clone())
                    .or_insert((req.clone(), "peer", is_opt));
            }
        }
        if let Ok(members) = rnpm_core::workspace::discover_workspaces_from_manifest(project_dir, m)
        {
            for member in members {
                let expected_loc = format!("node_modules/{}", member.name);
                if disk_packages.contains_key(&expected_loc) {
                    let ver_req = member.version.clone().unwrap_or_else(|| "*".to_string());
                    direct_deps.insert(member.name.clone(), (ver_req, "prod", false));
                } else if project_dir.join("node_modules").join(".store").is_dir() {
                    // The linked strategy links only workspaces the root
                    // declares; arborist's workspace edge to any other one
                    // is missing.
                    let folder = project_dir.join(member.relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
                    direct_deps
                        .entry(member.name.clone())
                        .or_insert((format!("file:{}", folder.display()), "prod", false));
                }
            }
        }
    } else if options.is_global {
        // In global prefix, the top-level packages directly under node_modules constitute the installed packages
        for (loc, pkg) in &disk_packages {
            if loc.starts_with("node_modules/") && loc.matches("node_modules/").count() == 1 {
                let ver_req = pkg.version.clone().unwrap_or_else(|| "*".to_string());
                direct_deps.insert(pkg.name.clone(), (ver_req, "prod", false));
            }
        }
    }

    let mut queue: VecDeque<String> = VecDeque::new();
    let mut resolved_nodes_by_loc: HashMap<String, InspectedNode> = HashMap::new();

    for (dep_name, (dep_req, dep_type, is_optional)) in &direct_deps {
        let expected_loc = format!("node_modules/{dep_name}");

        if let Some(disk_pkg) = disk_packages.get(&expected_loc) {
            root.to.push(expected_loc.clone());
            reachable_locations.insert(expected_loc.clone());
            let mut node = create_node_from_disk(
                project_dir,
                disk_pkg,
                lockfile.as_ref(),
                Some(dep_req.clone()),
                dep_type,
            );
            if *is_optional {
                node.optional = true;
            }
            node.from.push(String::new());

            // Validate version against requirement
            if let Some(v_str) = &node.version {
                if let (Ok(ver), Ok(range)) = (Version::parse(v_str), Range::parse(dep_req)) {
                    if !range.satisfies(&ver) {
                        let err_str = format!("\"{}\" from the root project", dep_req);
                        node.invalid = Some(err_str.clone());
                        let prob = format!(
                            "invalid: {}@{} {}",
                            node.name,
                            v_str,
                            node.path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_default()
                        );
                        node.problems.push(prob.clone());
                        root.problems.push(prob);
                    }
                }
            }

            resolved_nodes_by_loc.insert(expected_loc.clone(), node);
            queue.push_back(expected_loc);
        } else {
            // Missing package
            let mut missing_node = create_missing_node(dep_name, dep_req, &expected_loc, dep_type);
            missing_node.from.push(String::new());
            if *is_optional {
                missing_node.optional = true;
            } else {
                let prob = format!(
                    "missing: {}@{}, required by {}@{}",
                    dep_name,
                    dep_req,
                    root.name,
                    root.version.as_deref().unwrap_or("")
                );
                missing_node.problems.push(prob.clone());
                root.problems.push(prob);
            }

            root.dependencies.insert(dep_name.clone(), missing_node);
        }
    }

    // 2. Transitive BFS traversal
    while let Some(current_loc) = queue.pop_front() {
        let current_disk = match disk_packages.get(&current_loc) {
            Some(d) => d.clone(),
            None => continue,
        };

        let mut child_deps: BTreeMap<String, (String, &'static str, bool)> = BTreeMap::new();
        if let Some(m) = &current_disk.manifest {
            for (name, req) in &m.dependencies {
                child_deps.insert(name.clone(), (req.clone(), "prod", false));
            }
            if !options.omit_optional {
                for (name, req) in &m.optional_dependencies {
                    child_deps
                        .entry(name.clone())
                        .or_insert((req.clone(), "optional", true));
                }
            }
            if !options.omit_peer {
                for (name, req) in &m.peer_dependencies {
                    let is_opt = m
                        .peer_dependencies_meta
                        .get(name)
                        .map(|meta| meta.optional)
                        .unwrap_or(false);
                    child_deps
                        .entry(name.clone())
                        .or_insert((req.clone(), "peer", is_opt));
                }
            }
        }

        // A link's dependencies resolve from its target's folder.
        let lookup_loc = if is_junction(&current_disk.dir_path).unwrap_or(false) {
            project_relative_realpath(project_dir, &current_disk.dir_path)
                .filter(|rel| {
                    !rel.starts_with("node_modules/") || rel.starts_with("node_modules/.store/")
                })
                .unwrap_or_else(|| current_loc.clone())
        } else {
            current_loc.clone()
        };
        for (child_name, (child_req, child_type, is_optional)) in &child_deps {
            let candidates = candidate_locations(&lookup_loc, child_name);
            let mut resolved_loc = None;

            for cand in &candidates {
                if disk_packages.contains_key(cand) {
                    resolved_loc = Some(cand.clone());
                    break;
                }
            }

            if let Some(target_loc) = resolved_loc {
                if let Some(curr_node) = resolved_nodes_by_loc.get_mut(&current_loc) {
                    if !curr_node.to.contains(&target_loc) {
                        curr_node.to.push(target_loc.clone());
                    }
                }

                let is_new = reachable_locations.insert(target_loc.clone());
                if is_new {
                    let disk_pkg = disk_packages.get(&target_loc).unwrap();
                    let mut node = create_node_from_disk(
                        project_dir,
                        disk_pkg,
                        lockfile.as_ref(),
                        Some(child_req.clone()),
                        child_type,
                    );
                    if *is_optional {
                        node.optional = true;
                    }
                    node.from.push(current_loc.clone());

                    // Check version validity
                    if let Some(v_str) = &node.version {
                        if let (Ok(ver), Ok(range)) =
                            (Version::parse(v_str), Range::parse(child_req))
                        {
                            if !range.satisfies(&ver) {
                                let err_str =
                                    format!("\"{}\" from {}", child_req, current_disk.name);
                                node.invalid = Some(err_str);
                            }
                        }
                    }

                    resolved_nodes_by_loc.insert(target_loc.clone(), node);
                    queue.push_back(target_loc);
                } else if let Some(existing) = resolved_nodes_by_loc.get_mut(&target_loc) {
                    if !existing.from.contains(&current_loc) {
                        existing.from.push(current_loc.clone());
                    }
                }
            } else {
                // Missing transitive dependency
                let expected_loc = format!("{current_loc}/node_modules/{child_name}");
                if let Some(curr_node) = resolved_nodes_by_loc.get_mut(&current_loc) {
                    curr_node.to.push(expected_loc.clone());
                }
                let mut missing_node =
                    create_missing_node(child_name, child_req, &expected_loc, child_type);
                missing_node.from.push(current_loc.clone());
                if *is_optional {
                    missing_node.optional = true;
                } else {
                    let prob = format!(
                        "missing: {}@{}, required by {}@{}",
                        child_name,
                        child_req,
                        current_disk.name,
                        current_disk.version.as_deref().unwrap_or("")
                    );
                    missing_node.problems.push(prob.clone());
                    root.problems.push(prob);
                }

                if let Some(curr_node) = resolved_nodes_by_loc.get_mut(&current_loc) {
                    curr_node
                        .dependencies
                        .insert(child_name.clone(), missing_node);
                }
            }
        }
    }

    // 3. Extraneous packages on disk (packages in node_modules not reachable from root dependencies)
    let mut extraneous_locations: Vec<String> = disk_packages
        .keys()
        .filter(|loc| !reachable_locations.contains(*loc))
        // Linked-strategy store packages are reached only through links.
        .filter(|loc| !loc.starts_with("node_modules/.store/"))
        .cloned()
        .collect();
    extraneous_locations.sort();

    for ext_loc in extraneous_locations {
        let disk_pkg = disk_packages.get(&ext_loc).unwrap();
        let mut node = create_node_from_disk(
            project_dir,
            disk_pkg,
            lockfile.as_ref(),
            None,
            "dev", // or extraneous
        );
        node.extraneous = true;
        let prob = format!(
            "extraneous: {}@{} {}",
            node.name,
            node.version.as_deref().unwrap_or(""),
            node.path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        );
        node.problems.push(prob.clone());
        root.problems.push(prob);

        root.dependencies.insert(node.name.clone(), node);
    }

    // 4. Assemble hierarchical tree under root
    // Keep a complete map of all resolved nodes for deduped references
    let all_resolved_nodes = resolved_nodes_by_loc.clone();

    // For direct dependencies of root:
    for dep_name in direct_deps.keys() {
        let loc = format!("node_modules/{dep_name}");
        if let Some(node) = resolved_nodes_by_loc.remove(&loc) {
            root.dependencies.insert(dep_name.clone(), node);
        }
    }

    // Attach nested children to their respective parents
    let mut ancestors = Vec::new();
    attach_nested_dependencies(
        &mut root.dependencies,
        &mut resolved_nodes_by_loc,
        &all_resolved_nodes,
        &mut ancestors,
    );

    overrides::apply(&mut root);

    Ok(root)
}

fn attach_nested_dependencies(
    current_map: &mut BTreeMap<String, InspectedNode>,
    resolved_by_loc: &mut HashMap<String, InspectedNode>,
    all_resolved_nodes: &HashMap<String, InspectedNode>,
    ancestors: &mut Vec<String>,
) {
    for node in current_map.values_mut() {
        if node.deduped {
            continue;
        }

        let node_loc = node.location.clone();
        ancestors.push(node_loc.clone());

        for to_loc in &node.to {
            if ancestors.contains(to_loc) {
                // Circular reference: attach as deduped leaf
                if let Some(existing) = all_resolved_nodes.get(to_loc) {
                    let mut deduped_node = existing.clone();
                    deduped_node.deduped = true;
                    deduped_node.to.clear();
                    deduped_node.dependencies.clear();
                    node.dependencies
                        .insert(deduped_node.name.clone(), deduped_node);
                }
                continue;
            }

            // Check if this node is the primary parent (first in BFS order, i.e. shallowest)
            let is_primary_parent = all_resolved_nodes
                .get(to_loc)
                .and_then(|target| target.from.first())
                .map(|first_from| first_from == &node_loc)
                .unwrap_or(false);

            if is_primary_parent {
                if let Some(child_node) = resolved_by_loc.remove(to_loc) {
                    node.dependencies
                        .insert(child_node.name.clone(), child_node);
                } else if let Some(existing) = all_resolved_nodes.get(to_loc) {
                    let mut deduped_node = existing.clone();
                    deduped_node.deduped = true;
                    deduped_node.to.clear();
                    deduped_node.dependencies.clear();
                    node.dependencies
                        .insert(deduped_node.name.clone(), deduped_node);
                }
            } else if let Some(existing) = all_resolved_nodes.get(to_loc) {
                // Deduped / hoisted to another (shallower) parent
                let mut deduped_node = existing.clone();
                deduped_node.deduped = true;
                deduped_node.to.clear();
                deduped_node.dependencies.clear();
                node.dependencies
                    .insert(deduped_node.name.clone(), deduped_node);
            }
        }
        if !node.dependencies.is_empty() {
            attach_nested_dependencies(
                &mut node.dependencies,
                resolved_by_loc,
                all_resolved_nodes,
                ancestors,
            );
        }

        ancestors.pop();
    }
}

fn create_node_from_disk(
    _project_dir: &Path,
    disk_pkg: &DiskPackage,
    lockfile: Option<&LockfileV3>,
    required: Option<String>,
    dep_type: &'static str,
) -> InspectedNode {
    let pkgid = match &disk_pkg.version {
        Some(v) => format!("{}@{}", disk_pkg.name, v),
        None => disk_pkg.name.clone(),
    };

    let lock_pkg = lockfile.and_then(|l| l.packages.get(&disk_pkg.location));

    let resolved = lock_pkg.and_then(|p| p.resolved.clone());
    let integrity = lock_pkg.and_then(|p| p.integrity.clone());
    let overridden = lock_pkg
        .and_then(|p| p.extra.get("overridden").and_then(|v| v.as_bool()))
        .unwrap_or(false);

    let desc = disk_pkg
        .manifest
        .as_ref()
        .and_then(|m| m.description.clone());
    let license = disk_pkg.manifest.as_ref().and_then(|m| {
        m.extra
            .get("license")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });
    let homepage = disk_pkg.manifest.as_ref().and_then(|m| {
        m.extra
            .get("homepage")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });
    let repo = disk_pkg
        .manifest
        .as_ref()
        .and_then(|m| m.extra.get("repository").cloned());
    let engines = disk_pkg.manifest.as_ref().and_then(|m| {
        if m.engines.is_empty() {
            None
        } else {
            Some(
                m.engines
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        }
    });

    let (realpath, is_link) = if disk_pkg.is_link {
        let rp = std::fs::canonicalize(&disk_pkg.dir_path)
            .ok()
            .map(|p| PathBuf::from(p.display().to_string().trim_start_matches(r"\\?\")))
            .unwrap_or_else(|| disk_pkg.dir_path.clone());
        let is_lnk = rp != disk_pkg.dir_path;
        (rp, is_lnk)
    } else {
        (disk_pkg.dir_path.clone(), false)
    };
    let resolved = if is_link {
        realpath
            .strip_prefix(_project_dir)
            .ok()
            .map(|p| format!("file:../{}", p.display().to_string().replace('\\', "/")))
            .or(resolved)
    } else {
        resolved
    };

    InspectedNode {
        name: disk_pkg.name.clone(),
        version: disk_pkg.version.clone(),
        description: desc,
        license,
        homepage,
        repository: repo,
        engines,
        id: Some(pkgid.clone()),
        pkgid: Some(pkgid),
        is_workspace: false,
        is_link,
        location: disk_pkg.location.clone(),
        path: Some(disk_pkg.dir_path.clone()),
        realpath: Some(realpath),
        resolved,
        integrity,
        from: Vec::new(),
        to: Vec::new(),
        dev: dep_type == "dev" || lock_pkg.map(|p| p.is_dev()).unwrap_or(false),
        in_bundle: lock_pkg.map(|p| p.is_in_bundle()).unwrap_or(false),
        deduped: false,
        overridden,
        optional: dep_type == "optional" || lock_pkg.map(|p| p.is_optional()).unwrap_or(false),
        peer: dep_type == "peer" || lock_pkg.map(|p| p.is_peer()).unwrap_or(false),
        extraneous: false,
        invalid: None,
        missing: false,
        required,
        query_context: BTreeMap::new(),
        problems: Vec::new(),
        dependencies: BTreeMap::new(),
        raw_manifest: disk_pkg.raw_json.clone(),
        raw_manifest_text: disk_pkg.raw_text.clone(),
    }
}

fn create_missing_node(
    name: &str,
    required: &str,
    location: &str,
    dep_type: &'static str,
) -> InspectedNode {
    let pkgid = format!("{name}@{required}");
    InspectedNode {
        name: name.to_string(),
        version: Some(required.to_string()),
        description: None,
        license: None,
        homepage: None,
        repository: None,
        engines: None,
        id: Some(pkgid.clone()),
        pkgid: Some(pkgid),
        is_workspace: false,
        is_link: false,
        location: location.to_string(),
        path: None,
        realpath: None,
        resolved: None,
        integrity: None,
        from: Vec::new(),
        to: Vec::new(),
        dev: dep_type == "dev",
        in_bundle: false,
        deduped: false,
        overridden: false,
        optional: dep_type == "optional",
        peer: dep_type == "peer",
        extraneous: false,
        invalid: None,
        missing: true,
        required: Some(required.to_string()),
        query_context: {
            let mut q = BTreeMap::new();
            q.insert("missing".to_string(), Value::Bool(true));
            q
        },
        problems: Vec::new(),
        dependencies: BTreeMap::new(),
        raw_manifest: None,
        raw_manifest_text: None,
    }
}

fn build_tree_from_lockfile(
    root: &mut InspectedNode,
    project_dir: &Path,
    lockfile: &LockfileV3,
    options: &TreeOptions,
) -> anyhow::Result<()> {
    let root_lock = lockfile.packages.get("");
    let mut direct_deps: BTreeMap<String, String> = BTreeMap::new();

    if let Some(r) = root_lock {
        if let Some(deps) = &r.dependencies {
            for (k, v) in deps {
                direct_deps.insert(k.clone(), v.clone());
            }
        }
        if !options.omit_dev {
            if let Some(dev_deps) = &r.dev_dependencies {
                for (k, v) in dev_deps {
                    direct_deps.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if !options.omit_optional {
            if let Some(opt_deps) = &r.optional_dependencies {
                for (k, v) in opt_deps {
                    direct_deps.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if !options.omit_peer {
            if let Some(peer_deps) = &r.peer_dependencies {
                for (k, v) in peer_deps {
                    direct_deps.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        if r.workspaces.is_some() {
            for (loc, pkg) in &lockfile.packages {
                if pkg.link == Some(true) {
                    if let Some(dep_name) = loc.strip_prefix("node_modules/") {
                        if !dep_name.contains("/node_modules/") {
                            direct_deps
                                .entry(dep_name.to_string())
                                .or_insert_with(|| "*".to_string());
                        }
                    }
                }
            }
        }
    }

    for (dep_name, req) in direct_deps {
        let loc = format!("node_modules/{dep_name}");
        root.to.push(loc.clone());

        if let Some(pkg) = lockfile.packages.get(&loc) {
            let mut node = create_node_from_lock(project_dir, &loc, dep_name.clone(), pkg);
            node.from.push(String::new());
            node.required = Some(req);
            root.dependencies.insert(dep_name, node);
        } else {
            let mut missing_node = create_missing_node(&dep_name, &req, &loc, "prod");
            missing_node.from.push(String::new());
            root.dependencies.insert(dep_name, missing_node);
        }
    }

    Ok(())
}

fn create_node_from_lock(
    project_dir: &Path,
    location: &str,
    name: String,
    pkg: &rnpm_lockfile::LockfilePackage,
) -> InspectedNode {
    let version = pkg.version.clone();
    let pkgid = match &version {
        Some(v) => format!("{name}@{v}"),
        None => name.clone(),
    };
    let path = project_dir.join(location);
    InspectedNode {
        name,
        version,
        description: None,
        license: pkg.license.clone(),
        homepage: None,
        repository: None,
        engines: pkg.engines_map(),
        id: Some(pkgid.clone()),
        pkgid: Some(pkgid),
        is_workspace: false,
        is_link: false,
        location: location.to_string(),
        path: Some(path.clone()),
        realpath: Some(path),
        resolved: pkg.resolved.clone(),
        integrity: pkg.integrity.clone(),
        from: Vec::new(),
        to: Vec::new(),
        dev: pkg.is_dev(),
        in_bundle: pkg.is_in_bundle(),
        deduped: false,
        overridden: false,
        optional: pkg.is_optional(),
        peer: pkg.is_peer(),
        extraneous: false,
        invalid: None,
        missing: false,
        required: None,
        query_context: BTreeMap::new(),
        problems: Vec::new(),
        dependencies: BTreeMap::new(),
        raw_manifest: None,
        raw_manifest_text: None,
    }
}
