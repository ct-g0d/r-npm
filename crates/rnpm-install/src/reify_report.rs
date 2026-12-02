//! The add/change/remove report npm prints after reify, ported from
//! arborist's lib/diff.js (tree order and action rules) as consumed by
//! npm's lib/utils/reify-output.js.

use rnpm_lockfile::LockfilePackage;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// One package as reify-output reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReifyEntry {
    pub name: String,
    pub version: String,
    /// Lockfile location relative to the project root.
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReifyChange {
    Add(ReifyEntry),
    Change { from: ReifyEntry, to: ReifyEntry },
    Remove(ReifyEntry),
}

/// Diff between the actual tree before reify and the ideal tree, plus the
/// size of the resulting tree inventory (npm's `audited` count).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReifyReport {
    pub changes: Vec<ReifyChange>,
    pub inventory: usize,
    /// Nonfatal peer conflicts found while building the ideal tree.
    pub peer_warnings: Vec<String>,
}

/// Splits a location into its parent location and child name. Returns None
/// for locations that are not inside a node_modules folder.
fn split_location(location: &str) -> Option<(&str, &str)> {
    let idx = location.rfind("node_modules/")?;
    let (parent, name) = (&location[..idx], &location[idx + "node_modules/".len()..]);
    let parent = parent.strip_suffix('/').unwrap_or(parent);
    if name.is_empty() {
        return None;
    }
    // A scoped name keeps its scope segment: node_modules/@s/n.
    Some((parent, name))
}

fn entry(
    location: &str,
    pkg: &LockfilePackage,
    all: &BTreeMap<String, LockfilePackage>,
) -> ReifyEntry {
    let folder = split_location(location).map(|(_, n)| n).unwrap_or(location);
    let version = if pkg.link == Some(true) {
        pkg.resolved
            .as_ref()
            .and_then(|target| all.get(target))
            .and_then(|t| t.version.clone())
            .unwrap_or_default()
    } else {
        pkg.version.clone().unwrap_or_default()
    };
    // Node.name is the folder name; aliases keep their alias as the name.
    ReifyEntry {
        name: folder.to_string(),
        version,
        location: location.to_string(),
    }
}

/// ssri's `match`: the integrities share at least one identical hash.
fn integrity_matches(a: &str, b: &str) -> bool {
    let left: BTreeSet<&str> = a.split_whitespace().collect();
    b.split_whitespace().any(|h| left.contains(h))
}

fn is_dep_bundled(location: &str, pkg: &LockfilePackage) -> bool {
    pkg.in_bundle == Some(true)
        && split_location(location).is_some_and(|(parent, _)| split_location(parent).is_some())
}

/// arborist diff.js getAction.
fn action(
    location: &str,
    actual: Option<&LockfilePackage>,
    ideal: Option<&LockfilePackage>,
) -> Option<&'static str> {
    let Some(ideal) = ideal else {
        return actual.map(|_| "REMOVE");
    };
    let Some(actual) = actual else {
        return (!is_dep_bundled(location, ideal)).then_some("ADD");
    };
    if ideal.link == Some(true) || actual.link == Some(true) {
        return (ideal.link != actual.link || ideal.resolved != actual.resolved)
            .then_some("CHANGE");
    }
    if ideal.version != actual.version {
        return Some("CHANGE");
    }
    if ideal.integrity.is_none() && actual.integrity.is_none() {
        let no_resolved = ideal.resolved.is_none() && actual.resolved.is_none();
        let resolved_match = ideal.resolved.is_some() && ideal.resolved == actual.resolved;
        return (!(no_resolved || resolved_match)).then_some("CHANGE");
    }
    match (&ideal.integrity, &actual.integrity) {
        (Some(i), Some(a)) if integrity_matches(i, a) => None,
        _ => Some("CHANGE"),
    }
}

/// Computes the reify diff. `inert` marks ideal nodes that will not be
/// placed on disk (omitted or platform-incompatible), which arborist
/// treats as absent from the ideal tree. `include` limits a filtered reify.
/// `ideal_rank` gives the insertion order of ideal children (placement
/// order for freshly resolved nodes); locations without a rank sort after
/// ranked ones by location, as a lockfile-loaded tree is ordered.
pub fn compute(
    ideal: &BTreeMap<String, LockfilePackage>,
    actual: &BTreeMap<String, LockfilePackage>,
    ideal_rank: Option<&HashMap<String, usize>>,
    inert: impl Fn(&str, &LockfilePackage) -> bool,
    include: impl Fn(&str) -> bool,
) -> ReifyReport {
    let ideal_live: BTreeMap<&str, &LockfilePackage> = ideal
        .iter()
        .filter(|(loc, pkg)| split_location(loc).is_some() && !inert(loc, pkg))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    let actual_live: BTreeMap<&str, &LockfilePackage> = actual
        .iter()
        .filter(|(loc, _)| split_location(loc).is_some())
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    // Children are keyed by their parent's location. A workspace folder's
    // dependencies belong to the root (arborist's allChildren over fsChildren).
    fn parent_of(loc: &str) -> &str {
        let (parent, _) = split_location(loc).unwrap_or(("", loc));
        if split_location(parent).is_some() {
            parent
        } else {
            ""
        }
    }
    let mut actual_kids: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for loc in actual_live.keys() {
        actual_kids.entry(parent_of(loc)).or_default().push(loc);
    }
    let mut ideal_kids: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for loc in ideal_live.keys() {
        ideal_kids.entry(parent_of(loc)).or_default().push(loc);
    }
    for kids in ideal_kids.values_mut() {
        kids.sort_by_key(|loc| {
            (
                ideal_rank
                    .and_then(|r| r.get(*loc))
                    .copied()
                    .unwrap_or(usize::MAX),
                *loc,
            )
        });
    }

    let classify = |loc: &str| -> Option<&'static str> {
        if !include(loc) {
            return None;
        }
        action(
            loc,
            actual_live.get(loc).copied(),
            ideal_live.get(loc).copied(),
        )
    };

    // arborist diff.js getChildren: actual children first, then ideal-only
    // ones; unchanged nodes contribute their own changed descendants.
    fn diff_children<'a>(
        parent: &str,
        actual_kids: &BTreeMap<&'a str, Vec<&'a str>>,
        ideal_kids: &BTreeMap<&'a str, Vec<&'a str>>,
        classify: &dyn Fn(&str) -> Option<&'static str>,
        out: &mut Vec<(&'a str, &'static str)>,
    ) {
        let mut seen = BTreeSet::new();
        for list in [actual_kids.get(parent), ideal_kids.get(parent)]
            .into_iter()
            .flatten()
        {
            for loc in list {
                if !seen.insert(*loc) {
                    continue;
                }
                match classify(loc) {
                    Some(action) => out.push((loc, action)),
                    None => diff_children(loc, actual_kids, ideal_kids, classify, out),
                }
            }
        }
    }

    // reify-output walks the diff with treeverse's stack-based descent, so
    // later siblings are visited first.
    let mut changes = Vec::new();
    let mut stack = Vec::new();
    diff_children("", &actual_kids, &ideal_kids, &classify, &mut stack);
    while let Some((loc, act)) = stack.pop() {
        let actual_pkg = actual_live.get(loc).copied();
        let ideal_pkg = ideal_live.get(loc).copied();
        match act {
            "ADD" => {
                if let Some(pkg) = ideal_pkg {
                    changes.push(ReifyChange::Add(entry(loc, pkg, ideal)));
                }
            }
            "REMOVE" => {
                if let Some(pkg) = actual_pkg {
                    changes.push(ReifyChange::Remove(entry(loc, pkg, actual)));
                }
            }
            _ => {
                if let (Some(a_pkg), Some(i_pkg)) = (actual_pkg, ideal_pkg) {
                    changes.push(ReifyChange::Change {
                        from: entry(loc, a_pkg, actual),
                        to: entry(loc, i_pkg, ideal),
                    });
                }
            }
        }
        diff_children(loc, &actual_kids, &ideal_kids, &classify, &mut stack);
    }

    ReifyReport {
        changes,
        inventory: ideal_live.len() + 1,
        peer_warnings: Vec::new(),
    }
}

/// Arborist's `Node.matches` over two entries at the same location: integrity
/// decides when both record one, then resolved, then name and version.
pub fn same_node(a: &LockfilePackage, b: &LockfilePackage) -> bool {
    if a.name != b.name || a.link != b.link {
        return false;
    }
    if a.link == Some(true) {
        return a.resolved == b.resolved;
    }
    match (&a.integrity, &b.integrity, &a.resolved, &b.resolved) {
        (Some(x), Some(y), _, _) => x == y,
        (_, _, Some(x), Some(y)) => x == y,
        _ => a.version == b.version,
    }
}

/// Simulates arborist's placement order for a freshly built ideal tree:
/// nodes are processed by depth then location, each placing its missing
/// dependencies sorted by name, and a placed node is appended to its
/// parent's children. Unchanged nodes keep their lockfile order. Replaced
/// nodes are detached and appended again when their incoming edge is placed.
pub fn placement_rank(
    ideal: &BTreeMap<String, LockfilePackage>,
    previous: Option<&BTreeMap<String, LockfilePackage>>,
) -> HashMap<String, usize> {
    let mut rank = HashMap::new();
    let same_package = |old: &LockfilePackage, new: &LockfilePackage| same_node(old, new);
    if let Some(previous) = previous {
        for loc in ideal.keys().filter(|l| {
            previous
                .get(*l)
                .is_some_and(|old| same_package(old, &ideal[*l]))
        }) {
            let next = rank.len();
            rank.insert(loc.clone(), next);
        }
    }
    let resolve = |from: &str, name: &str| -> Option<String> {
        let mut base = from.to_string();
        loop {
            let candidate = if base.is_empty() {
                format!("node_modules/{name}")
            } else {
                format!("{base}/node_modules/{name}")
            };
            if ideal.contains_key(&candidate) {
                return Some(candidate);
            }
            if base.is_empty() {
                return None;
            }
            base = match base.rfind("/node_modules/") {
                Some(i) => base[..i].to_string(),
                None => String::new(),
            };
        }
    };
    let depth = |loc: &str| loc.matches("node_modules/").count();
    // Named updates and audit fixes also queue the old nodes whose outgoing
    // edges need replacements. They may run before the newly placed parents.
    let replaced: BTreeSet<&str> = previous
        .into_iter()
        .flat_map(|packages| packages.iter())
        .filter(|(loc, old)| ideal.get(*loc).is_some_and(|new| !same_package(old, new)))
        .map(|(loc, _)| loc.as_str())
        .collect();
    let mut queue: Vec<(String, bool)> = vec![(String::new(), false)];
    if let Some(previous) = previous {
        queue.extend(
            previous
                .iter()
                .filter(|(loc, pkg)| {
                    !loc.is_empty()
                        && [
                            &pkg.dependencies,
                            &pkg.optional_dependencies,
                            &pkg.peer_dependencies,
                        ]
                        .into_iter()
                        .flatten()
                        .flat_map(|deps| deps.keys())
                        .any(|name| {
                            resolve(loc, name)
                                .is_some_and(|target| replaced.contains(target.as_str()))
                        })
                })
                .map(|(loc, _)| (loc.clone(), true)),
        );
    }
    queue.extend(
        ideal
            .keys()
            .filter(|l| !l.is_empty() && split_location(l).is_none())
            .map(|loc| (loc.clone(), false)),
    );
    let mut seen: BTreeSet<String> = queue
        .iter()
        .filter(|(_, old)| !old)
        .map(|(loc, _)| loc.clone())
        .collect();
    while !queue.is_empty() {
        queue.sort_by(|(a, _), (b, _)| depth(a).cmp(&depth(b)).then_with(|| a.cmp(b)));
        let (node, old) = queue.remove(0);
        if old && replaced.contains(node.as_str()) && rank.contains_key(&node) {
            continue;
        }
        let packages = if old { previous.unwrap_or(ideal) } else { ideal };
        let Some(pkg) = packages.get(&node) else {
            continue;
        };
        let mut names: BTreeSet<&String> = BTreeSet::new();
        for deps in [
            &pkg.dependencies,
            &pkg.optional_dependencies,
            &pkg.peer_dependencies,
        ]
        .into_iter()
        .flatten()
        {
            names.extend(deps.keys());
        }
        if split_location(&node).is_none() {
            if let Some(dev) = &pkg.dev_dependencies {
                names.extend(dev.keys());
            }
        }
        for name in names {
            if let Some(loc) = resolve(&node, name) {
                if !rank.contains_key(&loc) {
                    let next = rank.len();
                    rank.insert(loc.clone(), next);
                }
                if seen.insert(loc.clone()) {
                    queue.push((loc, false));
                }
            }
        }
    }
    rank
}

/// Loads the actual tree the way arborist's loadActual does for reporting:
/// the hidden lockfile when it is current, otherwise the package folders on
/// disk with resolved/integrity filled from the project lockfile when the
/// versions agree.
pub fn load_actual(
    project_dir: &Path,
    hidden_valid: bool,
    project_lock: Option<&BTreeMap<String, LockfilePackage>>,
) -> BTreeMap<String, LockfilePackage> {
    let node_modules = project_dir.join("node_modules");
    if !node_modules.is_dir() {
        return BTreeMap::new();
    }
    if hidden_valid {
        if let Ok(hidden) =
            rnpm_lockfile::LockfileV3::load_from_file_readonly(&node_modules.join(".package-lock.json"))
        {
            return hidden.packages;
        }
    }
    let mut out = BTreeMap::new();
    scan(
        project_dir,
        &node_modules,
        "node_modules",
        project_lock,
        &mut out,
    );
    out
}

fn scan(
    project_dir: &Path,
    dir: &Path,
    prefix: &str,
    project_lock: Option<&BTreeMap<String, LockfilePackage>>,
    out: &mut BTreeMap<String, LockfilePackage>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<_> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
        #[derive(serde::Deserialize)]
        struct PackageVersionOnly {
            version: Option<String>,
        }

        let mut pkg_candidates = Vec::new();
        for name in names {
            if name.starts_with('.') {
                continue;
            }
            let path = dir.join(&name);
            if name.starts_with('@') {
                scan(
                    project_dir,
                    &path,
                    &format!("{prefix}/{name}"),
                    project_lock,
                    out,
                );
                continue;
            }
            // Scoped packages arrive here as prefix ".../@scope".
            let location = format!("{prefix}/{name}");
            let is_link = std::fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
                || junction_target(&path).is_some();
            if is_link {
                let target = std::fs::canonicalize(&path).ok().and_then(|t| {
                    let base = std::fs::canonicalize(project_dir).ok()?;
                    t.strip_prefix(&base)
                        .ok()
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                });
                out.insert(
                    location,
                    LockfilePackage {
                        link: Some(true),
                        resolved: target,
                        ..Default::default()
                    },
                );
                continue;
            }
            pkg_candidates.push((location, path));
        }

        let read_pkg = |location: &str, path: &Path| -> Option<(String, LockfilePackage, Option<std::path::PathBuf>)> {
            let pkg = if let Ok(bytes) = std::fs::read(path.join("package.json")) {
                let trimmed = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
                if let Ok(manifest) = serde_json::from_slice::<PackageVersionOnly>(trimmed) {
                    let version = manifest.version;
                    let mut p = LockfilePackage {
                        version: version.clone(),
                        ..Default::default()
                    };
                    if let Some(locked) = project_lock.and_then(|l| l.get(location)) {
                        if locked.version == version {
                            p.resolved = locked.resolved.clone();
                            p.integrity = locked.integrity.clone();
                            p.in_bundle = locked.in_bundle;
                        }
                    }
                    p
                } else {
                    project_lock.and_then(|l| l.get(location)).cloned()?
                }
            } else {
                project_lock.and_then(|l| l.get(location)).cloned()?
            };
            let nested = path.join("node_modules");
            let nested_opt = nested.is_dir().then_some(nested);
            Some((location.to_string(), pkg, nested_opt))
        };

        type IndexedScanItem = (usize, String, LockfilePackage, Option<std::path::PathBuf>);
        let resolved_items: Vec<(String, LockfilePackage, Option<std::path::PathBuf>)> =
            if pkg_candidates.len() <= 48 {
                pkg_candidates
                    .iter()
                    .filter_map(|(loc, p)| read_pkg(loc, p))
                    .collect()
            } else {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .min(8)
                    .min(pkg_candidates.len());
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let mut results: Vec<Vec<IndexedScanItem>> =
                    std::thread::scope(|scope| {
                        let mut handles = Vec::with_capacity(workers);
                        for _ in 0..workers {
                            handles.push(scope.spawn(|| {
                                let mut local = Vec::new();
                                loop {
                                    let idx = next_idx
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if idx >= pkg_candidates.len() {
                                        break;
                                    }
                                    let (loc, p) = &pkg_candidates[idx];
                                    if let Some((l, pkg, nested)) = read_pkg(loc, p) {
                                        local.push((idx, l, pkg, nested));
                                    }
                                }
                                local
                            }));
                        }
                        handles.into_iter().filter_map(|h| h.join().ok()).collect()
                    });
                let mut flat = Vec::with_capacity(pkg_candidates.len());
                for chunk in results.drain(..) {
                    flat.extend(chunk);
                }
                flat.sort_unstable_by_key(|(idx, _, _, _)| *idx);
                flat.into_iter().map(|(_, l, p, n)| (l, p, n)).collect()
            };

        for (location, pkg, nested_opt) in resolved_items {
            out.insert(location.clone(), pkg);
            if let Some(nested) = nested_opt {
                scan(
                    project_dir,
                    &nested,
                    &format!("{location}/node_modules"),
                    project_lock,
                    out,
                );
            }
        }
    }

#[cfg(windows)]
fn junction_target(path: &Path) -> Option<std::path::PathBuf> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_REPARSE_POINT
    (meta.file_attributes() & 0x400 != 0).then(|| path.to_path_buf())
}

#[cfg(not(windows))]
fn junction_target(_path: &Path) -> Option<std::path::PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(version: &str, integrity: &str) -> LockfilePackage {
        LockfilePackage {
            version: Some(version.into()),
            integrity: Some(integrity.into()),
            resolved: Some(format!("https://r/{version}.tgz")),
            ..Default::default()
        }
    }

    #[test]
    fn replaced_chain_nodes_are_appended_in_update_queue_order() {
        let mut previous = BTreeMap::new();
        let mut ideal = BTreeMap::new();
        for (name, child) in [
            ("", Some("audit-top")),
            ("audit-top", Some("audit-middle")),
            ("audit-middle", Some("audit-branch")),
            ("audit-branch", Some("audit-leaf")),
            ("audit-leaf", None),
        ] {
            let loc = if name.is_empty() {
                String::new()
            } else {
                format!("node_modules/{name}")
            };
            let mut old = LockfilePackage {
                version: Some("1.0.0".into()),
                dependencies: child.map(|n| BTreeMap::from([(n.into(), "^1.0.0".into())])),
                ..Default::default()
            };
            previous.insert(loc.clone(), old.clone());
            if !name.is_empty() {
                old.version = Some("1.1.0".into());
            }
            ideal.insert(loc, old);
        }
        let rank = placement_rank(&ideal, Some(&previous));
        let report = compute(
            &ideal,
            &BTreeMap::new(),
            Some(&rank),
            |_, _| false,
            |_| true,
        );
        let names: Vec<_> = report
            .changes
            .iter()
            .filter_map(|change| match change {
                ReifyChange::Add(entry) => Some(entry.name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            names,
            ["audit-middle", "audit-branch", "audit-leaf", "audit-top"]
        );
    }

    #[test]
    fn orders_actual_children_before_ideal_only_children_preorder() {
        let mut ideal = BTreeMap::new();
        ideal.insert(String::new(), LockfilePackage::default());
        ideal.insert("node_modules/a".into(), pkg("1.0.0", "sha512-a"));
        ideal.insert(
            "node_modules/a/node_modules/x".into(),
            pkg("1.0.0", "sha512-x"),
        );
        ideal.insert("node_modules/b".into(), pkg("2.0.0", "sha512-b2"));
        let mut actual = BTreeMap::new();
        actual.insert("node_modules/b".into(), pkg("1.0.0", "sha512-b1"));
        actual.insert("node_modules/c".into(), pkg("1.0.0", "sha512-c"));
        let report = compute(&ideal, &actual, None, |_, _| false, |_| true);
        let kinds: Vec<String> = report
            .changes
            .iter()
            .map(|c| match c {
                ReifyChange::Add(e) => format!("add {}", e.location),
                ReifyChange::Change { to, .. } => format!("change {}", to.location),
                ReifyChange::Remove(e) => format!("remove {}", e.location),
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "add node_modules/a",
                "add node_modules/a/node_modules/x",
                "remove node_modules/c",
                "change node_modules/b"
            ]
        );
        assert_eq!(report.inventory, 4);
    }

    #[test]
    fn unchanged_integrity_and_inert_and_dep_bundled_nodes_are_not_reported() {
        let mut ideal = BTreeMap::new();
        ideal.insert("node_modules/same".into(), pkg("1.0.0", "sha512-s sha1-t"));
        ideal.insert("node_modules/dev".into(), pkg("1.0.0", "sha512-d"));
        let mut bundled = pkg("1.0.0", "sha512-n");
        bundled.in_bundle = Some(true);
        ideal.insert("node_modules/same/node_modules/inner".into(), bundled);
        let mut actual = BTreeMap::new();
        actual.insert("node_modules/same".into(), pkg("1.0.0", "sha1-t"));
        let report = compute(
            &ideal,
            &actual,
            None,
            |loc, _| loc == "node_modules/dev",
            |_| true,
        );
        assert!(report.changes.is_empty(), "{:?}", report.changes);
    }
}
