#[path = "inspect_overrides.rs"]
mod overrides;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use rnpm_core::manifest::{Manifest, PeerDependencyMeta};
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
    /// True when this node was constructed purely from a virtual lockfile (`--package-lock-only`).
    #[serde(skip)]
    pub from_lockfile: bool,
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
            from_lockfile: false,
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

fn deserialize_null_default_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: serde::Deserialize<'de>,
{
    Ok(Option::<BTreeMap<String, V>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Lightweight manifest subset needed by `ls` / `inspect_tree` without building `Manifest.extra` DOM.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SlimManifest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    pub dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    pub optional_dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    pub peer_dependencies: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default_map")]
    pub peer_dependencies_meta: BTreeMap<String, PeerDependencyMeta>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct LongManifestMeta {
    pub description: Option<String>,
    pub license: Option<String>,
    pub homepage: Option<String>,
    pub repository: Option<Value>,
    pub engines: Option<BTreeMap<String, String>>,
}

/// Discovered package on disk.
#[derive(Debug, Clone)]
pub(crate) struct DiskPackage {
    pub location: String, // e.g. "node_modules/foo"
    pub dir_path: PathBuf,
    pub name: String,
    pub version: Option<String>,
    pub slim_manifest: Option<SlimManifest>,
    pub long_meta: Option<LongManifestMeta>,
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

    let mut nm_queue = VecDeque::new();
    nm_queue.push_back("node_modules".to_string());
    let mut scanned = HashSet::new();
    let mut result: HashMap<String, DiskPackage> = HashMap::new();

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

    let process_entry = |item: RawDiskEntry| -> (String, DiskPackage, Option<String>) {
        let nested_nm = (!item.is_link && item.dir_path.join("node_modules").is_dir())
            .then(|| format!("{}/node_modules", item.location));
        let loaded = load_package_manifest(&item.dir_path, include_manifest, include_raw_json);
        let name = loaded
            .slim_manifest
            .as_ref()
            .and_then(|m| m.name.clone())
            .or_else(|| {
                loaded
                    .raw_json
                    .as_ref()
                    .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
            })
            .unwrap_or(item.fallback_name);

        let pkg = DiskPackage {
            location: item.location.clone(),
            dir_path: item.dir_path,
            name,
            version: loaded.version,
            slim_manifest: loaded.slim_manifest,
            long_meta: loaded.long_meta,
            raw_json: loaded.raw_json,
            raw_text: loaded.raw_text,
            is_link: item.is_link,
        };
        (item.location, pkg, nested_nm)
    };

    while !nm_queue.is_empty() {
        let mut level_entries = Vec::new();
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
                            let sub_is_link =
                                if is_dir_entry_reparse_or_symlink(&scoped_entry, &sub_ft) {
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
                            }
                            level_entries.push(RawDiskEntry {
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
                    }
                    level_entries.push(RawDiskEntry {
                        location: loc,
                        dir_path: entry_path,
                        fallback_name: pkg_name,
                        is_link,
                    });
                }
            }
        }

        if level_entries.is_empty() {
            continue;
        }

        let parsed_entries: Vec<(String, DiskPackage, Option<String>)> =
            if level_entries.len() <= 64 {
                level_entries.into_iter().map(process_entry).collect()
            } else {
                let num_threads = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 8))
                    .unwrap_or(4);
                let chunk_size = level_entries.len().div_ceil(num_threads);
                let mut out = Vec::with_capacity(level_entries.len());
                std::thread::scope(|scope| {
                    let handles: Vec<_> = level_entries
                        .chunks_mut(chunk_size)
                        .map(|chunk| {
                            scope.spawn(move || {
                                chunk
                                    .iter_mut()
                                    .map(|item| {
                                        let owned = RawDiskEntry {
                                            location: std::mem::take(&mut item.location),
                                            dir_path: std::mem::take(&mut item.dir_path),
                                            fallback_name: std::mem::take(&mut item.fallback_name),
                                            is_link: item.is_link,
                                        };
                                        process_entry(owned)
                                    })
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    for h in handles {
                        if let Ok(v) = h.join() {
                            out.extend(v);
                        }
                    }
                });
                out
            };

        result.reserve(parsed_entries.len());
        for (loc, pkg, nested_nm) in parsed_entries {
            if let Some(nested) = nested_nm {
                nm_queue.push_back(nested);
            }
            result.insert(loc, pkg);
        }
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

fn extract_slim_and_long_from_value(raw: &Value) -> (Option<SlimManifest>, Option<LongManifestMeta>) {
    let Some(obj) = raw.as_object() else {
        return (None, None);
    };
    let extract_str_map = |key: &str| -> BTreeMap<String, String> {
        obj.get(key)
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let peer_dependencies_meta = obj
        .get("peerDependenciesMeta")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    let optional = v.get("optional").and_then(Value::as_bool).unwrap_or(false);
                    (k.clone(), PeerDependencyMeta { optional })
                })
                .collect()
        })
        .unwrap_or_default();

    let slim = SlimManifest {
        name: obj.get("name").and_then(Value::as_str).map(str::to_string),
        version: obj
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string),
        dependencies: extract_str_map("dependencies"),
        optional_dependencies: extract_str_map("optionalDependencies"),
        peer_dependencies: extract_str_map("peerDependencies"),
        peer_dependencies_meta,
    };

    let engines = obj.get("engines").and_then(|eng| {
        if eng.is_object() {
            let map: BTreeMap<String, String> = eng
                .as_object()?
                .iter()
                .filter_map(|(k, v)| match v {
                    Value::String(s) => Some((k.clone(), s.clone())),
                    Value::Bool(b) => Some((k.clone(), b.to_string())),
                    Value::Number(n) => Some((k.clone(), n.to_string())),
                    _ => None,
                })
                .collect();
            (!map.is_empty()).then_some(map)
        } else {
            serde_json::from_value::<Manifest>(serde_json::json!({ "engines": eng }))
                .ok()
                .and_then(|m| (!m.engines.is_empty()).then_some(m.engines))
        }
    });

    let long_meta = LongManifestMeta {
        description: obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::to_string),
        license: obj
            .get("license")
            .and_then(Value::as_str)
            .map(str::to_string),
        homepage: obj
            .get("homepage")
            .and_then(Value::as_str)
            .map(str::to_string),
        repository: obj.get("repository").cloned(),
        engines,
    };

    (Some(slim), Some(long_meta))
}

#[derive(Default)]
struct LoadedPackageManifest {
    slim_manifest: Option<SlimManifest>,
    long_meta: Option<LongManifestMeta>,
    raw_json: Option<Value>,
    raw_text: Option<String>,
    version: Option<String>,
}

fn load_package_manifest(
    dir: &Path,
    include_manifest: bool,
    include_raw_json: bool,
) -> LoadedPackageManifest {
    let manifest_path = dir.join("package.json");
    if include_raw_json {
        if let Ok(content) = std::fs::read_to_string(&manifest_path) {
            let clean = content.strip_prefix('\u{feff}').unwrap_or(&content);
            let raw_json = serde_json::from_str::<Value>(clean).ok();
            let (slim_manifest, long_meta) = if include_manifest {
                raw_json
                    .as_ref()
                    .map(extract_slim_and_long_from_value)
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };
            let version = slim_manifest
                .as_ref()
                .and_then(|m| m.version.clone())
                .or_else(|| {
                    raw_json
                        .as_ref()
                        .and_then(|v| v.get("version").and_then(Value::as_str).map(str::to_string))
                });
            let raw_text = if content.len() == clean.len() {
                Some(content)
            } else {
                Some(clean.to_string())
            };
            return LoadedPackageManifest {
                slim_manifest,
                long_meta,
                raw_json,
                raw_text,
                version,
            };
        }
    } else if include_manifest {
        if let Ok(bytes) = std::fs::read(&manifest_path) {
            let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
            let slim_manifest = match serde_json::from_slice::<SlimManifest>(clean) {
                Ok(slim) => Some(slim),
                Err(_) => serde_json::from_slice::<Value>(clean)
                    .ok()
                    .and_then(|v| extract_slim_and_long_from_value(&v).0),
            };
            let version = slim_manifest.as_ref().and_then(|m| m.version.clone());
            return LoadedPackageManifest {
                slim_manifest,
                version,
                ..Default::default()
            };
        }
    }
    LoadedPackageManifest::default()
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

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimLockPackage {
    resolved: Option<String>,
    integrity: Option<String>,
    overridden: Option<bool>,
    dev: Option<bool>,
    #[serde(alias = "bundled")]
    in_bundle: Option<bool>,
    optional: Option<bool>,
    peer: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlimLockfile {
    #[serde(default)]
    lockfile_version: Option<u64>,
    #[serde(default)]
    packages: HashMap<String, SlimLockPackage>,
}

enum InspectedLockfile {
    Full(LockfileV3),
    Slim(SlimLockfile),
}

struct LockfileMeta<'a> {
    resolved: Option<&'a str>,
    integrity: Option<&'a str>,
    overridden: bool,
    dev: bool,
    in_bundle: bool,
    optional: bool,
    peer: bool,
}

impl InspectedLockfile {
    fn meta_for(&self, location: &str) -> Option<LockfileMeta<'_>> {
        match self {
            InspectedLockfile::Full(lf) => lf.packages.get(location).map(|p| LockfileMeta {
                resolved: p.resolved.as_deref(),
                integrity: p.integrity.as_deref(),
                overridden: p
                    .extra
                    .get("overridden")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                dev: p.is_dev(),
                in_bundle: p.is_in_bundle(),
                optional: p.is_optional(),
                peer: p.is_peer(),
            }),
            InspectedLockfile::Slim(lf) => lf.packages.get(location).map(|p| LockfileMeta {
                resolved: p.resolved.as_deref(),
                integrity: p.integrity.as_deref(),
                overridden: p.overridden == Some(true),
                dev: p.dev == Some(true),
                in_bundle: p.in_bundle == Some(true),
                optional: p.optional == Some(true),
                peer: p.peer == Some(true),
            }),
        }
    }
}

fn load_inspected_lockfile(path: &Path, package_lock_only: bool) -> Option<InspectedLockfile> {
    if package_lock_only {
        return LockfileV3::load_from_file_readonly(path)
            .ok()
            .map(InspectedLockfile::Full);
    }
    let bytes = std::fs::read(path).ok()?;
    let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    if let Ok(mut slim) = serde_json::from_slice::<SlimLockfile>(clean) {
        if slim.lockfile_version.unwrap_or(0) >= 2 && !slim.packages.is_empty() {
            if slim.packages.keys().any(|k| k.contains('\\')) {
                let normalized = slim
                    .packages
                    .into_iter()
                    .map(|(k, v)| {
                        let nk = if k.contains('\\') {
                            k.replace('\\', "/")
                        } else {
                            k
                        };
                        (nk, v)
                    })
                    .collect();
                slim.packages = normalized;
            }
            return Some(InspectedLockfile::Slim(slim));
        }
    }
    LockfileV3::from_json_str_readonly(&String::from_utf8_lossy(clean))
        .ok()
        .map(InspectedLockfile::Full)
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
        let need_raw = include_raw_json
            || clean.contains("\"overrides\"")
            || clean.contains("\\u");
        let j = if need_raw {
            serde_json::from_str::<Value>(clean).ok()
        } else {
            None
        };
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
        load_inspected_lockfile(&lockfile_path, options.package_lock_only)
    } else {
        None
    };

    if options.package_lock_only {
        // Build purely from lockfile
        if let Some(InspectedLockfile::Full(lock)) = lockfile {
            build_tree_from_lockfile(&mut root, project_dir, &lock, options, include_raw_json)?;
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
        let Some(current_disk) = disk_packages.get(&current_loc) else {
            continue;
        };

        let mut child_deps: BTreeMap<String, (String, &'static str, bool)> = BTreeMap::new();
        if let Some(m) = &current_disk.slim_manifest {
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
        let lookup_loc = if current_disk.is_link && is_junction(&current_disk.dir_path).unwrap_or(false) {
            project_relative_realpath(project_dir, &current_disk.dir_path)
                .filter(|rel| {
                    !rel.starts_with("node_modules/") || rel.starts_with("node_modules/.store/")
                })
                .unwrap_or_else(|| current_loc.clone())
        } else {
            current_loc.clone()
        };
        for (child_name, (child_req, child_type, is_optional)) in &child_deps {
            let mut resolved_loc = None;
            for scope in rnpm_solver::hoisting::iter_ancestor_scopes(&lookup_loc) {
                let cand = if scope.is_empty() {
                    format!("node_modules/{child_name}")
                } else {
                    format!("{scope}/node_modules/{child_name}")
                };
                if disk_packages.contains_key(&cand) {
                    resolved_loc = Some(cand);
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
    if disk_packages.len() > reachable_locations.len() {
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
    }

    // 4. Assemble hierarchical tree under root
    // Prebuild deduped leaf templates ONLY for shared/cyclic nodes (`from.len() > 1`),
    // avoiding cloning every non-shared node in the tree.
    let mut deduped_templates: HashMap<String, InspectedNode> = HashMap::new();
    for (loc, node) in &resolved_nodes_by_loc {
        if node.from.len() > 1 {
            let mut template = node.clone();
            template.deduped = true;
            template.to.clear();
            template.dependencies.clear();
            deduped_templates.insert(loc.clone(), template);
        }
    }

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
        &deduped_templates,
        &mut ancestors,
    );

    overrides::apply(&mut root);

    Ok(root)
}

fn attach_nested_dependencies(
    current_map: &mut BTreeMap<String, InspectedNode>,
    resolved_by_loc: &mut HashMap<String, InspectedNode>,
    deduped_templates: &HashMap<String, InspectedNode>,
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
                if let Some(template) = deduped_templates.get(to_loc) {
                    node.dependencies
                        .insert(template.name.clone(), template.clone());
                }
                continue;
            }

            // Check if this node is the primary parent (first in BFS order, i.e. shallowest).
            // Non-shared nodes (`!deduped_templates.contains_key`) have only one parent.
            let is_primary_parent = deduped_templates
                .get(to_loc)
                .map(|target| target.from.first() == Some(&node_loc))
                .unwrap_or(true);

            if is_primary_parent {
                if let Some(child_node) = resolved_by_loc.remove(to_loc) {
                    node.dependencies
                        .insert(child_node.name.clone(), child_node);
                } else if let Some(template) = deduped_templates.get(to_loc) {
                    node.dependencies
                        .insert(template.name.clone(), template.clone());
                }
            } else if let Some(template) = deduped_templates.get(to_loc) {
                // Deduped / hoisted to another (shallower) parent
                node.dependencies
                    .insert(template.name.clone(), template.clone());
            }
        }
        if !node.dependencies.is_empty() {
            attach_nested_dependencies(
                &mut node.dependencies,
                resolved_by_loc,
                deduped_templates,
                ancestors,
            );
        }

        ancestors.pop();
    }
}

fn create_node_from_disk(
    _project_dir: &Path,
    disk_pkg: &DiskPackage,
    lockfile: Option<&InspectedLockfile>,
    required: Option<String>,
    dep_type: &'static str,
) -> InspectedNode {
    let pkgid = match &disk_pkg.version {
        Some(v) => format!("{}@{}", disk_pkg.name, v),
        None => disk_pkg.name.clone(),
    };

    let lock_meta = lockfile.and_then(|l| l.meta_for(&disk_pkg.location));

    let resolved = lock_meta
        .as_ref()
        .and_then(|m| m.resolved.map(str::to_string));
    let integrity = lock_meta
        .as_ref()
        .and_then(|m| m.integrity.map(str::to_string));
    let overridden = lock_meta.as_ref().is_some_and(|m| m.overridden);
    let lock_dev = lock_meta.as_ref().is_some_and(|m| m.dev);
    let lock_in_bundle = lock_meta.as_ref().is_some_and(|m| m.in_bundle);
    let lock_optional = lock_meta.as_ref().is_some_and(|m| m.optional);
    let lock_peer = lock_meta.as_ref().is_some_and(|m| m.peer);

    let (desc, license, homepage, repo, engines) = if let Some(meta) = &disk_pkg.long_meta {
        (
            meta.description.clone(),
            meta.license.clone(),
            meta.homepage.clone(),
            meta.repository.clone(),
            meta.engines.clone(),
        )
    } else {
        (None, None, None, None, None)
    };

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
        dev: dep_type == "dev" || lock_dev,
        in_bundle: lock_in_bundle,
        deduped: false,
        overridden,
        optional: dep_type == "optional" || lock_optional,
        peer: dep_type == "peer" || lock_peer,
        extraneous: false,
        invalid: None,
        missing: false,
        required,
        query_context: BTreeMap::new(),
        problems: Vec::new(),
        dependencies: BTreeMap::new(),
        raw_manifest: disk_pkg.raw_json.clone(),
        raw_manifest_text: disk_pkg.raw_text.clone(),
        from_lockfile: false,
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
        from_lockfile: false,
    }
}

fn build_tree_from_lockfile(
    root: &mut InspectedNode,
    project_dir: &Path,
    lockfile: &LockfileV3,
    options: &TreeOptions,
    include_raw_json: bool,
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
            let mut node = create_node_from_lock(
                project_dir,
                &loc,
                dep_name.clone(),
                pkg,
                include_raw_json,
            );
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

fn build_virtual_lock_raw_manifest(
    name: &str,
    pkg: &rnpm_lockfile::LockfilePackage,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "name".to_string(),
        Value::String(pkg.name.clone().unwrap_or_else(|| name.to_string())),
    );
    if let Some(v) = &pkg.version {
        map.insert("version".to_string(), Value::String(v.clone()));
    }
    if let Some(lic) = &pkg.license {
        map.insert("license".to_string(), Value::String(lic.clone()));
    }
    if let Some(deps) = &pkg.dependencies {
        map.insert(
            "dependencies".to_string(),
            serde_json::to_value(deps).unwrap_or_default(),
        );
    }
    if let Some(opt_deps) = &pkg.optional_dependencies {
        map.insert(
            "optionalDependencies".to_string(),
            serde_json::to_value(opt_deps).unwrap_or_default(),
        );
    }
    if let Some(dev_deps) = &pkg.dev_dependencies {
        map.insert(
            "devDependencies".to_string(),
            serde_json::to_value(dev_deps).unwrap_or_default(),
        );
    }
    if let Some(peer_deps) = &pkg.peer_dependencies {
        map.insert(
            "peerDependencies".to_string(),
            serde_json::to_value(peer_deps).unwrap_or_default(),
        );
    }
    if let Some(engines) = pkg.engines_map() {
        map.insert(
            "engines".to_string(),
            serde_json::to_value(engines).unwrap_or_default(),
        );
    }
    Value::Object(map)
}

fn create_node_from_lock(
    project_dir: &Path,
    location: &str,
    name: String,
    pkg: &rnpm_lockfile::LockfilePackage,
    include_raw_json: bool,
) -> InspectedNode {
    let version = pkg.version.clone();
    let pkgid = match &version {
        Some(v) => format!("{name}@{v}"),
        None => name.clone(),
    };
    let path = project_dir.join(location);
    let raw_manifest = include_raw_json.then(|| build_virtual_lock_raw_manifest(&name, pkg));
    let overridden = pkg
        .extra
        .get("overridden")
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
        overridden,
        optional: pkg.is_optional(),
        peer: pkg.is_peer(),
        extraneous: false,
        invalid: None,
        missing: false,
        required: None,
        query_context: BTreeMap::new(),
        problems: Vec::new(),
        dependencies: BTreeMap::new(),
        raw_manifest,
        raw_manifest_text: None,
        from_lockfile: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_inspected_lockfile_normalizes_backslashes_and_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("package-lock.json");

        // Slim path: lockfileVersion >= 2 with Windows backslashes in package key
        let v3_json = r#"{
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "packages": {
                "": { "version": "1.0.0" },
                "node_modules\\foo": {
                    "version": "1.2.3",
                    "resolved": "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz",
                    "integrity": "sha512-abc",
                    "dev": true
                }
            }
        }"#;
        std::fs::write(&lock_path, v3_json).unwrap();
        let loaded = load_inspected_lockfile(&lock_path, false).expect("must load v3 slim");
        let meta = loaded
            .meta_for("node_modules/foo")
            .expect("backslash key must normalize to forward slash");
        assert_eq!(
            meta.resolved,
            Some("https://registry.npmjs.org/foo/-/foo-1.2.3.tgz")
        );
        assert_eq!(meta.integrity, Some("sha512-abc"));
        assert!(meta.dev);

        // Fallback path: lockfileVersion 1 uses LockfileV3::from_json_str_readonly
        let v1_json = r#"{
            "name": "app",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "bar": {
                    "version": "2.0.0",
                    "resolved": "https://registry.npmjs.org/bar/-/bar-2.0.0.tgz"
                }
            }
        }"#;
        std::fs::write(&lock_path, v1_json).unwrap();
        let loaded_v1 = load_inspected_lockfile(&lock_path, false).expect("must fall back to Full");
        assert!(matches!(loaded_v1, InspectedLockfile::Full(_)));
    }
}
