use anyhow::{Context, Result};
use rnpm_core::manifest::Manifest;
use rnpm_core::spec::PackageTarget;
use rnpm_core::workspace::WorkspaceMember;
use rnpm_lockfile::LockfilePackage;
use std::path::Path;

/// Resolves targeted workspace indices and whether the workspace root is targeted.
pub fn resolve_targeted_workspaces(
    workspace_members: &[WorkspaceMember],
    workspace_filter: &[String],
    workspaces_flag: bool,
    workspace_root_flag: bool,
) -> (Vec<usize>, bool) {
    let has_workspace_filter = !workspace_filter.is_empty();
    let is_workspace_mode = has_workspace_filter || workspaces_flag;

    let mut targeted_indices = Vec::new();
    if has_workspace_filter {
        for (idx, m) in workspace_members.iter().enumerate() {
            if workspace_filter.iter().any(|target| {
                let root = m
                    .path
                    .ancestors()
                    .nth(std::path::Path::new(&m.relative_path).components().count())
                    .unwrap_or(&m.path);
                rnpm_lifecycle::matches_filter(target, &m.name, &m.path, root)
            }) {
                targeted_indices.push(idx);
            }
        }
    } else if workspaces_flag {
        targeted_indices = (0..workspace_members.len()).collect();
    }

    let target_root = !is_workspace_mode || workspace_root_flag;
    (targeted_indices, target_root)
}

/// Computes the exact save spec string for writing into package.json.
pub fn compute_save_spec(
    target: &PackageTarget,
    resolved_version: &str,
    save_exact: bool,
    save_prefix: Option<&str>,
) -> String {
    let prefix = if save_exact {
        ""
    } else {
        save_prefix.unwrap_or("^")
    };

    match target {
        PackageTarget::File(p) => {
            let s = rnpm_core::to_posix_path(&p.to_string_lossy());
            let clean = s.strip_prefix("./").unwrap_or(&s);
            format!("file:{clean}")
        }
        PackageTarget::Git {
            url,
            committish,
            subdir,
        } => match (committish, subdir) {
            (Some(c), Some(s)) => format!("{url}#{c}::path:{s}"),
            (Some(c), None) => format!("{url}#{c}"),
            (None, Some(s)) => format!("{url}#path:{s}"),
            (None, None) => url.clone(),
        },
        PackageTarget::Workspace(ws) => format!("workspace:{}", ws),
        PackageTarget::Url(u) => u.to_string(),
        PackageTarget::Alias {
            name: real_name,
            target,
        } => format!(
            "npm:{}@{}",
            real_name,
            compute_save_spec(target, resolved_version, save_exact, save_prefix)
        ),
        PackageTarget::Range(range) if range.raw != "*" && !range.raw.is_empty() => {
            let proposed = format!("{prefix}{resolved_version}");
            if range_contains_saved_range(range, &proposed) {
                proposed
            } else {
                range.raw.clone()
            }
        }
        _ => {
            if save_exact {
                resolved_version.to_string()
            } else {
                format!("{}{}", prefix, resolved_version)
            }
        }
    }
}

// Arborist retains a requested range when the save-prefix range would allow
// versions outside it. Compare the parsed comparator bounds, not string prefixes.
fn range_contains_saved_range(requested: &rnpm_core::semver::Range, proposed: &str) -> bool {
    use rnpm_core::semver::comparator::Op;
    let Ok(candidate) = rnpm_core::semver::Range::parse(proposed) else {
        return false;
    };
    candidate.sets.iter().all(|sub| {
        requested.sets.iter().any(|sup| {
            sup.comparators.iter().all(|required| {
                sub.comparators.iter().any(|bound| {
                    use Op::*;
                    match (required.op, bound.op) {
                        (_, Eq) => required.matches(&bound.version),
                        (Gte, Gte | Gt) => bound.version >= required.version,
                        (Gt, Gt) => bound.version >= required.version,
                        (Gt, Gte) => bound.version > required.version,
                        (Lte, Lte | Lt) => bound.version <= required.version,
                        (Lt, Lt) => bound.version <= required.version,
                        (Lt, Lte) => bound.version < required.version,
                        _ => false,
                    }
                })
            })
        })
    })
}

/// Re-expresses a root-relative `file:` save spec relative to a workspace
/// member directory, matching npm, which saves local specs relative to the
/// package.json they are written into. Non-file and absolute specs are
/// returned unchanged.
pub fn member_relative_file_spec(spec: &str, member_relative_path: &str) -> String {
    let Some(path) = spec.strip_prefix("file:") else {
        return spec.to_string();
    };
    let is_absolute =
        path.starts_with('/') || path.starts_with('\\') || path.as_bytes().get(1) == Some(&b':');
    if is_absolute {
        return spec.to_string();
    }
    let parts = |s: &str| -> Vec<String> {
        s.split(['/', '\\'])
            .filter(|c| !c.is_empty() && *c != ".")
            .map(str::to_string)
            .collect()
    };
    let target = parts(path);
    let member = parts(member_relative_path);
    let common = target
        .iter()
        .zip(member.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel: Vec<String> = vec!["..".to_string(); member.len() - common];
    rel.extend(target[common..].iter().cloned());
    if rel.is_empty() {
        "file:.".to_string()
    } else {
        format!("file:{}", rel.join("/"))
    }
}

/// Inserts a dependency into the appropriate section of a Manifest matching npm's add-rm-pkg-deps rules:
/// - prod: removes from devDependencies, peerDependencies, and optionalDependencies.
/// - dev: removes from dependencies; preserves peerDependencies and optionalDependencies.
/// - optional: removes from dependencies and peerDependencies; preserves devDependencies.
/// - peer: removes from dependencies and optionalDependencies; preserves devDependencies.
pub fn insert_manifest_dep(
    m: &mut Manifest,
    name: &str,
    spec: &str,
    save_dev: bool,
    save_optional: bool,
    save_peer: bool,
) {
    if save_dev {
        m.dev_dependencies
            .insert(name.to_string(), spec.to_string());
        m.dependencies.remove(name);
    } else if save_optional {
        m.optional_dependencies
            .insert(name.to_string(), spec.to_string());
        m.dependencies.remove(name);
        m.peer_dependencies.remove(name);
    } else if save_peer {
        m.peer_dependencies
            .insert(name.to_string(), spec.to_string());
        m.dependencies.remove(name);
        m.optional_dependencies.remove(name);
    } else {
        m.dependencies.insert(name.to_string(), spec.to_string());
        m.dev_dependencies.remove(name);
        m.optional_dependencies.remove(name);
        m.peer_dependencies.remove(name);
    }
}

/// npm's add-rm-pkg-deps keeps the bundle list sorted and unique.
pub fn bundle_manifest_dep(manifest: &mut Manifest, name: &str) {
    let mut names = manifest.bundled_package_names();
    names.push(name.to_string());
    // npm uses an English collator. These are the punctuation characters
    // permitted in npm names, in their English collation order.
    names.sort_by_cached_key(|name| {
        name.bytes()
            .map(|byte| match byte {
                b'_' => 0,
                b'-' => 1,
                b'.' => 2,
                b'@' => 3,
                b'/' => 4,
                other => other.to_ascii_lowercase(),
            })
            .collect::<Vec<_>>()
    });
    names.dedup();
    manifest.bundled_dependencies = Some(rnpm_core::BundledDependencies::List(names));
}

/// Root bundles are still installed normally, but carry inBundle in lockfiles.
pub fn mark_root_bundles(
    lockfile: &mut rnpm_lockfile::LockfileV3,
    graph: &rnpm_solver::DependencyGraph,
    manifest: &Manifest,
) {
    let names = manifest.bundled_package_names();
    let mut queue: Vec<_> = graph
        .get_outgoing_edges("")
        .iter()
        .filter(|edge| names.contains(&edge.install_name))
        .map(|edge| edge.to_location.clone())
        .collect();
    let mut seen = std::collections::HashSet::new();
    while let Some(location) = queue.pop() {
        if !seen.insert(location.clone()) {
            continue;
        }
        let Some(package) = lockfile.packages.get_mut(&location) else {
            continue;
        };
        // A link target has no parent in npm's tree, so nothing behind a
        // link is bundled, and the link entry itself carries only
        // `resolved` and `link`.
        // A directory `file:` dependency becomes a link entry later on.
        let directory_link = graph.nodes.get(&location).is_some_and(|node| {
            node.flags.link
                || node.resolved.as_deref().is_some_and(|r| {
                    r.starts_with("file:")
                        && ![".tgz", ".tar.gz", ".tar"]
                            .iter()
                            .any(|ext| r.ends_with(ext))
                })
        });
        if package.link == Some(true) || directory_link {
            continue;
        }
        package.in_bundle = Some(true);
        queue.extend(
            graph
                .get_outgoing_edges(&location)
                .iter()
                .map(|edge| edge.to_location.clone()),
        );
    }
}

/// Syncs a lockfile package entry's dependencies with a Manifest, clearing `raw_value`
/// so serialization faithfully reflects the updated fields.
pub fn sync_lockfile_package_entry(pkg_entry: &mut LockfilePackage, manifest: &Manifest) {
    pkg_entry.raw_value = None;
    pkg_entry.bundle_dependencies = manifest.bundled_dependencies.clone();
    // @npmcli/package-json normalize (optionalDedupe): an optional
    // dependency is removed from `dependencies`.
    let dependencies: std::collections::BTreeMap<String, String> = manifest
        .dependencies
        .iter()
        .filter(|(name, _)| !manifest.optional_dependencies.contains_key(*name))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    pkg_entry.dependencies = (!dependencies.is_empty()).then_some(dependencies);
    if manifest.dev_dependencies.is_empty() {
        pkg_entry.dev_dependencies = None;
    } else {
        pkg_entry.dev_dependencies = Some(manifest.dev_dependencies.clone());
    }
    if manifest.optional_dependencies.is_empty() {
        pkg_entry.optional_dependencies = None;
    } else {
        pkg_entry.optional_dependencies = Some(manifest.optional_dependencies.clone());
    }
    if manifest.peer_dependencies.is_empty() {
        pkg_entry.peer_dependencies = None;
    } else {
        pkg_entry.peer_dependencies = Some(manifest.peer_dependencies.clone());
    }
}

/// Check an existing destination without truncating it.
pub(crate) fn check_file_writable(path: &Path) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("Failed to read metadata for {}", path.display()))?;
    if metadata.permissions().readonly() {
        anyhow::bail!("Cannot write read-only file {}", path.display());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("Cannot write {}", path.display()))?;
    Ok(())
}

enum ManifestBackup {
    Missing,
    Existed {
        bytes: Vec<u8>,
        permissions: std::fs::Permissions,
    },
}

struct PreparedManifestWrite {
    path: std::path::PathBuf,
    content: String,
    backup: ManifestBackup,
    error_context: String,
}

fn check_parent_dir_writable(parent: &Path) -> Result<()> {
    let meta = std::fs::metadata(parent).with_context(|| {
        format!(
            "Manifest parent directory is not accessible: {}",
            parent.display()
        )
    })?;
    if !meta.is_dir() {
        anyhow::bail!(
            "Manifest parent path is not a directory: {}",
            parent.display()
        );
    }

    static PREFLIGHT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let pid = std::process::id();
    for _ in 0..16 {
        let seq = PREFLIGHT_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let probe = parent.join(format!(".rnpm-preflight-{pid}-{seq}.tmp"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(file) => {
                drop(file);
                let _ = std::fs::remove_file(&probe);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "Cannot create files in manifest directory {}",
                        parent.display()
                    )
                });
            }
        }
    }

    anyhow::bail!(
        "Cannot allocate preflight probe in manifest directory {}",
        parent.display()
    )
}

fn normalize_manifest_key(path: &Path) -> std::path::PathBuf {
    use path_clean::PathClean;
    let cleaned = std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .clean();
    #[cfg(windows)]
    {
        std::path::PathBuf::from(cleaned.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        cleaned
    }
}

fn rollback_manifest_writes(written: &[PreparedManifestWrite]) {
    for item in written.iter().rev() {
        match &item.backup {
            ManifestBackup::Missing => {
                let _ = std::fs::remove_file(&item.path);
            }
            ManifestBackup::Existed { bytes, permissions } => {
                let _ = rnpm_core::atomic_write_file(&item.path, bytes);
                let _ = std::fs::set_permissions(&item.path, permissions.clone());
            }
        }
    }
}

pub(crate) fn save_manifests_with<F>(
    project_dir: &Path,
    manifest: &Manifest,
    target_root: bool,
    workspace_members: &[WorkspaceMember],
    targeted_indices: &[usize],
    mut write_fn: F,
) -> Result<()>
where
    F: FnMut(&Path, &[u8]) -> std::io::Result<()>,
{
    let mut targets: Vec<(std::path::PathBuf, &Manifest, String)> = Vec::new();
    if target_root {
        targets.push((
            project_dir.join("package.json"),
            manifest,
            "Failed to save updated root package.json".to_string(),
        ));
    }
    for &idx in targeted_indices {
        let member = workspace_members
            .get(idx)
            .with_context(|| format!("Invalid targeted workspace index {idx}"))?;
        let member_pkg_path = project_dir.join(&member.relative_path).join("package.json");
        let err_ctx = format!("Failed to save {}", member_pkg_path.display());
        targets.push((member_pkg_path, &member.manifest, err_ctx));
    }

    if targets.is_empty() {
        return Ok(());
    }

    let mut prepared: Vec<PreparedManifestWrite> = Vec::with_capacity(targets.len());
    let mut index_by_key: std::collections::HashMap<std::path::PathBuf, usize> =
        std::collections::HashMap::with_capacity(targets.len());
    let mut verified_parents: std::collections::HashSet<std::path::PathBuf> =
        std::collections::HashSet::with_capacity(targets.len());

    // Preflight serialization, parent writability, and original file backups before writing any file.
    for (raw_path, target_manifest, error_context) in targets {
        let path = rnpm_core::resolve_atomic_write_target(&raw_path)
            .with_context(|| format!("Failed to resolve manifest path {}", raw_path.display()))?;
        let content = target_manifest
            .to_json_string()
            .with_context(|| error_context.clone())?;
        let key = normalize_manifest_key(&path);

        if let Some(&existing_idx) = index_by_key.get(&key) {
            prepared[existing_idx].content = content;
            prepared[existing_idx].error_context = error_context;
            continue;
        }

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_key = normalize_manifest_key(parent);
        if verified_parents.insert(parent_key) {
            check_parent_dir_writable(parent)?;
        }

        let backup = match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() {
                    anyhow::bail!("Cannot overwrite directory {}", path.display());
                }
                check_file_writable(&path)?;
                let bytes = std::fs::read(&path).with_context(|| {
                    format!("Failed to read existing manifest {}", path.display())
                })?;
                ManifestBackup::Existed {
                    bytes,
                    permissions: meta.permissions(),
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => ManifestBackup::Missing,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("Failed to inspect manifest path {}", path.display())
                });
            }
        };

        index_by_key.insert(key, prepared.len());
        prepared.push(PreparedManifestWrite {
            path,
            content,
            backup,
            error_context,
        });
    }

    for (idx, item) in prepared.iter().enumerate() {
        if let Err(err) = write_fn(&item.path, item.content.as_bytes()) {
            rollback_manifest_writes(&prepared[..idx]);
            return Err(err).with_context(|| item.error_context.clone());
        }
    }

    Ok(())
}

/// Saves the root manifest and targeted workspace manifests to disk.
pub fn save_manifests(
    project_dir: &Path,
    manifest: &Manifest,
    target_root: bool,
    workspace_members: &[WorkspaceMember],
    targeted_indices: &[usize],
) -> Result<()> {
    save_manifests_with(
        project_dir,
        manifest,
        target_root,
        workspace_members,
        targeted_indices,
        |path, content| rnpm_core::atomic_write_file(path, content),
    )
}

#[cfg(test)]
mod replacement_tests {
    use super::*;
    #[test]
    fn save_range_stays_within_requested_versions() {
        for (spec, prefix, exact, expected) in [
            ("~1.0.0", None, false, "~1.0.0"),
            (">=1 <2", None, false, "^1.0.3"),
            ("^1.0.0", Some("~"), false, "~1.0.3"),
            ("~1.0.0", None, true, "1.0.3"),
            ("npm:real@~1.0.0", None, false, "npm:real@~1.0.0"),
            ("npm:real@next", None, false, "npm:real@^1.0.3"),
        ] {
            assert_eq!(
                compute_save_spec(&PackageTarget::parse(spec).unwrap(), "1.0.3", exact, prefix),
                expected,
                "{spec}"
            );
        }
    }
    #[test]
    fn workspace_parent_directory_selects_children_without_suffix_matching() {
        let root = std::env::temp_dir().join("workspace-select");
        let members = ["packages/a", "packages/b", "other/a"].map(|relative| WorkspaceMember {
            name: format!("pkg-{}", relative.replace('/', "-")),
            version: Some("1.0.0".into()),
            path: root.join(relative),
            relative_path: relative.into(),
            manifest: Manifest::default(),
        });
        assert_eq!(
            resolve_targeted_workspaces(&members, &["packages".into()], false, false),
            (vec![0, 1], false)
        );
        assert_eq!(
            resolve_targeted_workspaces(&members, &["a".into()], false, false),
            (vec![], false)
        );
    }

    fn make_manifest(name: &str, dep_ver: &str) -> Manifest {
        let mut m = Manifest {
            name: Some(name.to_string()),
            version: Some("1.0.0".to_string()),
            ..Default::default()
        };
        m.dependencies
            .insert("lodash".to_string(), dep_ver.to_string());
        m
    }

    fn assert_no_tmp_files(dir: &Path) {
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.ends_with(".tmp") || name.starts_with(".rnpm-")
            })
            .collect();
        assert!(
            leftovers.is_empty(),
            "unexpected temp files in {}: {leftovers:?}",
            dir.display()
        );
    }

    #[test]
    fn save_manifests_preflight_rejects_readonly_workspace_without_touching_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path();
        let ws_a_dir = root_dir.join("packages").join("a");
        let ws_b_dir = root_dir.join("packages").join("b");
        std::fs::create_dir_all(&ws_a_dir).unwrap();
        std::fs::create_dir_all(&ws_b_dir).unwrap();

        let root_orig = make_manifest("root", "^1.0.0");
        let ws_a_orig = make_manifest("ws-a", "^1.0.0");
        let ws_b_orig = make_manifest("ws-b", "^1.0.0");

        let root_path = root_dir.join("package.json");
        let ws_a_path = ws_a_dir.join("package.json");
        let ws_b_path = ws_b_dir.join("package.json");
        root_orig.save_to_file(&root_path).unwrap();
        ws_a_orig.save_to_file(&ws_a_path).unwrap();
        ws_b_orig.save_to_file(&ws_b_path).unwrap();

        let root_before = std::fs::read(&root_path).unwrap();
        let ws_a_before = std::fs::read(&ws_a_path).unwrap();
        let ws_b_before = std::fs::read(&ws_b_path).unwrap();

        // Mark workspace B's package.json read-only.
        let orig_perms = std::fs::metadata(&ws_b_path).unwrap().permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&ws_b_path, ro_perms).unwrap();

        let root_new = make_manifest("root", "^2.0.0");
        let members = vec![
            WorkspaceMember {
                name: "ws-a".into(),
                version: Some("1.0.0".into()),
                path: ws_a_dir.clone(),
                relative_path: "packages/a".into(),
                manifest: make_manifest("ws-a", "^2.0.0"),
            },
            WorkspaceMember {
                name: "ws-b".into(),
                version: Some("1.0.0".into()),
                path: ws_b_dir.clone(),
                relative_path: "packages/b".into(),
                manifest: make_manifest("ws-b", "^2.0.0"),
            },
        ];

        let res = save_manifests(root_dir, &root_new, true, &members, &[0, 1]);
        std::fs::set_permissions(&ws_b_path, orig_perms).unwrap();

        assert!(res.is_err(), "read-only workspace manifest must fail");
        assert_eq!(std::fs::read(&root_path).unwrap(), root_before);
        assert_eq!(std::fs::read(&ws_a_path).unwrap(), ws_a_before);
        assert_eq!(std::fs::read(&ws_b_path).unwrap(), ws_b_before);
        assert_no_tmp_files(root_dir);
        assert_no_tmp_files(&ws_a_dir);
        assert_no_tmp_files(&ws_b_dir);
    }

    #[test]
    fn save_manifests_preflight_rejects_inaccessible_parent_without_touching_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path();
        let root_path = root_dir.join("package.json");
        make_manifest("root", "^1.0.0")
            .save_to_file(&root_path)
            .unwrap();
        let root_before = std::fs::read(&root_path).unwrap();

        let members = vec![WorkspaceMember {
            name: "missing-ws".into(),
            version: Some("1.0.0".into()),
            path: root_dir.join("packages").join("missing"),
            relative_path: "packages/missing".into(),
            manifest: make_manifest("missing-ws", "^2.0.0"),
        }];

        let res = save_manifests(
            root_dir,
            &make_manifest("root", "^2.0.0"),
            true,
            &members,
            &[0],
        );
        assert!(res.is_err(), "missing workspace directory must fail preflight");
        assert_eq!(std::fs::read(&root_path).unwrap(), root_before);
        assert_no_tmp_files(root_dir);
    }

    #[test]
    fn save_manifests_rolls_back_earlier_writes_on_mid_batch_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let root_dir = tmp.path();
        let ws_a_dir = root_dir.join("packages").join("a");
        let ws_b_dir = root_dir.join("packages").join("b");
        std::fs::create_dir_all(&ws_a_dir).unwrap();
        std::fs::create_dir_all(&ws_b_dir).unwrap();

        let root_path = root_dir.join("package.json");
        let ws_a_path = ws_a_dir.join("package.json");
        let ws_b_path = ws_b_dir.join("package.json");

        make_manifest("root", "^1.0.0")
            .save_to_file(&root_path)
            .unwrap();
        make_manifest("ws-a", "^1.0.0")
            .save_to_file(&ws_a_path)
            .unwrap();
        make_manifest("ws-b", "^1.0.0")
            .save_to_file(&ws_b_path)
            .unwrap();

        let root_before = std::fs::read(&root_path).unwrap();
        let ws_a_before = std::fs::read(&ws_a_path).unwrap();
        let ws_b_before = std::fs::read(&ws_b_path).unwrap();

        let members = vec![
            WorkspaceMember {
                name: "ws-a".into(),
                version: Some("1.0.0".into()),
                path: ws_a_dir.clone(),
                relative_path: "packages/a".into(),
                manifest: make_manifest("ws-a", "^2.0.0"),
            },
            WorkspaceMember {
                name: "ws-b".into(),
                version: Some("1.0.0".into()),
                path: ws_b_dir.clone(),
                relative_path: "packages/b".into(),
                manifest: make_manifest("ws-b", "^2.0.0"),
            },
        ];

        let mut writes_seen = 0usize;
        let res = save_manifests_with(
            root_dir,
            &make_manifest("root", "^2.0.0"),
            true,
            &members,
            &[0, 1],
            |path, content| {
                writes_seen += 1;
                if writes_seen == 3 {
                    return Err(std::io::Error::other("injected mid-batch failure"));
                }
                rnpm_core::atomic_write_file(path, content)
            },
        );

        assert!(res.is_err(), "injected mid-batch failure must error");
        assert_eq!(writes_seen, 3);
        assert_eq!(
            std::fs::read(&root_path).unwrap(),
            root_before,
            "root package.json must be rolled back"
        );
        assert_eq!(
            std::fs::read(&ws_a_path).unwrap(),
            ws_a_before,
            "earlier workspace package.json must be rolled back"
        );
        assert_eq!(std::fs::read(&ws_b_path).unwrap(), ws_b_before);
        assert_no_tmp_files(root_dir);
        assert_no_tmp_files(&ws_a_dir);
        assert_no_tmp_files(&ws_b_dir);
    }
}
