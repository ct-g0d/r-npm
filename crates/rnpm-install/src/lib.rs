#![allow(clippy::field_reassign_with_default)]

use anyhow::{anyhow, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};
use url::Url;

use rnpm_cache::{Cache, CacheError, PackStore};
use rnpm_config::Config;
use rnpm_core::integrity::Integrity;
use rnpm_core::manifest::Manifest;
use rnpm_core::semver::Version;
use rnpm_core::spec::{PackageSpec, PackageTarget};
use rnpm_core::workspace::{discover_workspaces_from_manifest, WorkspaceMember};
use rnpm_fs::junction::{is_junction, remove_junction};
use rnpm_fs::{determine_writer_config, extract_tarball_direct, precreate_directories};
use rnpm_lifecycle::{LifecycleOptions, LifecyclePackageNode, PackageSource};
use rnpm_lockfile::{LockfilePackage, LockfileV3};
use rnpm_registry::client::{PackumentFetchOptions, RegistryClient, RegistryClientConfig};
use rnpm_registry::metadata::AbbreviatedPackageMetadata;
const INSTALL_PACKUMENT_ACCEPT: &str = "application/json";
use rnpm_shim::{create_shims_with_force, normalize_shebang};
use rnpm_solver::graph::DependencyGraph;
use std::sync::Arc;
pub mod git;
pub use git::GitFetcher;

pub mod link;
pub use link::*;

pub mod prune;
pub use prune::{
    analyze_reachability, discover_extraneous_packages, execute_prune,
    extract_package_name_from_path, scan_node_modules, ExtraneousPackage, PruneAnalysis,
    PruneOptions, PruneSummary,
};

pub mod rebuild;
pub use rebuild::{execute_rebuild, matches_rebuild_filter, RebuildOptions, RebuildSummary};

pub mod dedupe;
pub use dedupe::{
    execute_dedupe, execute_dedupe_with_report, version_matches_range, DedupeAction,
    DedupeActionType, DedupeExecution, DedupeOptions, DedupeSummary,
};

mod bundled;
pub mod fast_path;
mod legacy_lock;
pub use legacy_lock::detect_lockfile_version;
pub use fast_path::{
    compute_cli_flags_fingerprint, compute_input_fingerprint, compute_project_fingerprint,
    resolve_fast_noop_stamp_path, try_pre_config_hot_noop_sync, try_pre_installer_hot_noop_sync,
    validate_hidden_lockfile, validate_hidden_lockfile_simple, write_fast_path_stamp,
    PreConfigHotNoopHit, PreConfigNoopQuery,
};

pub mod timing;
pub use timing::{Phase, PhaseGuard, TimingCollector, TimingMetrics, TimingPhase};

pub mod diff;
pub use diff::*;

pub mod reify_report;
pub use reify_report::{ReifyChange, ReifyEntry, ReifyReport};

pub mod trash;
pub use trash::*;

pub mod save;
pub use save::*;

pub mod isolated;
pub mod linked;
pub mod policy;
pub use linked::*;

/// Wait for every persistence job even when an earlier job fails.
async fn finish_pack_tasks(tasks: Vec<tokio::task::JoinHandle<Result<()>>>) -> Result<()> {
    let mut first_error = None;
    for task in tasks {
        let result = task.await.map_err(|e| anyhow!("pack worker panicked: {e}"));
        if let Err(error) = result.and_then(|result| result) {
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

struct AbortTasksOnDrop {
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl AbortTasksOnDrop {
    fn new() -> Self {
        Self {
            tasks: Vec::new(),
            cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn cancel_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    fn extend(&mut self, tasks: Vec<tokio::task::JoinHandle<Result<()>>>) {
        self.tasks.extend(tasks);
    }

    fn take(&mut self) -> Vec<tokio::task::JoinHandle<Result<()>>> {
        std::mem::take(&mut self.tasks)
    }
}

impl Drop for AbortTasksOnDrop {
    fn drop(&mut self) {
        if !self.tasks.is_empty() {
            self.cancelled
                .store(true, std::sync::atomic::Ordering::Relaxed);
            for task in self.tasks.drain(..) {
                task.abort();
            }
        }
    }
}

/// Writes warm-store files. Files with a verified CAS blob are copied; small and
/// large installs materialize slice references zero-copy in parallel without
/// paying external `node.exe` process startup or per-file `.to_vec()` clones.
fn materialize_warm_files(
    files: Vec<rnpm_fs::MaterializeFileRef<'_>>,
    config: &rnpm_fs::ParallelWriterConfig,
) -> Result<(), rnpm_fs::FsError> {
    let writer_pref = std::env::var("RNPM_WRITER").unwrap_or_default();
    let force_node = writer_pref.eq_ignore_ascii_case("node");
    if !force_node {
        let mut warm_cfg = config.clone();
        if !warm_cfg.is_hdd && warm_cfg.worker_threads < 16 {
            warm_cfg.worker_threads = 16;
        }
        return rnpm_fs::materialize_files_parallel_refs(files, &warm_cfg);
    }
    let Ok(writer) = rnpm_fs::AsyncFileWriter::spawn() else {
        return rnpm_fs::materialize_files_parallel_refs(files, config);
    };
    let sender = writer.sender();
    let (local, written): (Vec<_>, Vec<_>) = files.into_iter().partition(|file| {
        (file.source_path.is_some() && file.source_verified) || file.path.to_str().is_none()
    });
    let mut sent = Ok(());
    for file in &written {
        sent = sender.send(file.path.clone(), file.data.to_vec(), file.mode);
        if sent.is_err() {
            break;
        }
    }
    drop(sender);
    let local_result = rnpm_fs::materialize_files_parallel_refs(local, config);
    let wait_result = writer.finish();
    local_result?;
    match sent.and(wait_result) {
        Ok(()) => Ok(()),
        // The helper failed part-way: write its files ourselves.
        Err(_) => rnpm_fs::materialize_files_parallel_refs(written, config),
    }
}

/// Queues a stored package's files on the async writer. Packages with
/// symlinks keep the direct path, since a link needs its target on disk.
/// Returns false (nothing usable queued) so the caller writes directly.
fn queue_pack_files(
    pack: &rnpm_cache::PackagePack,
    dest: &Path,
    sender: &rnpm_fs::AsyncFileWriterSender,
) -> bool {
    if !pack.index.symlinks.is_empty() || dest.to_str().is_none() {
        return false;
    }
    // The Rust writer does not create parent directories.
    let mut dirs = HashSet::with_capacity(pack.index.files.len() / 2 + 1);
    dirs.insert(dest.to_path_buf());
    for entry in &pack.index.files {
        if entry.path.contains('/') {
            if let Some(parent) = dest.join(&entry.path).parent() {
                dirs.insert(parent.to_path_buf());
            }
        }
    }
    if rnpm_fs::precreate_directories(dirs.iter().map(PathBuf::as_path)).is_err() {
        return false;
    }
    for entry in &pack.index.files {
        let Some(data) = pack.get_entry_slice(entry) else {
            return false;
        };
        let rel: std::borrow::Cow<'_, str> = if cfg!(windows) && entry.path.contains('/') {
            std::borrow::Cow::Owned(entry.path.replace('/', "\\"))
        } else {
            std::borrow::Cow::Borrowed(entry.path.as_str())
        };
        if sender
            .send(dest.join(rel.as_ref()), data.to_vec(), entry.mode)
            .is_err()
        {
            return false;
        }
    }
    true
}

/// An installed package's manifest, read from its stored pack when there is
/// one (the async writer may not have written it to disk yet).
fn installed_manifest(
    pack_store: &rnpm_cache::PackStore,
    integrity: Option<&str>,
    dest: &Path,
) -> Option<Manifest> {
    if let Some(integrity) = integrity.filter(|i| !i.is_empty()) {
        if let Ok(Some(pack)) = pack_store.get_package_pack(integrity) {
            if let Some(slice) = pack.get_file_slice("package.json") {
                return Manifest::from_slice_readonly(slice).ok();
            }
        }
    }
    let path = dest.join("package.json");
    path.exists()
        .then(|| Manifest::from_file_readonly(&path).ok())
        .flatten()
}

/// Resolves the committed lockfile path for a project directory, giving `npm-shrinkwrap.json` precedence over `package-lock.json`.
/// Returns `(lockfile_path, is_shrinkwrap)`.
pub fn resolve_lockfile_path(project_dir: &Path) -> (PathBuf, bool) {
    let shrinkwrap = project_dir.join("npm-shrinkwrap.json");
    if shrinkwrap.exists() {
        (shrinkwrap, true)
    } else {
        (project_dir.join("package-lock.json"), false)
    }
}

/// Returns the lockfile path to read or write, giving `npm-shrinkwrap.json` precedence if it exists.
pub fn project_lockfile_path(project_dir: &Path) -> PathBuf {
    resolve_lockfile_path(project_dir).0
}

use rnpm_solver::{
    resolve_workspace_graph, Overrides, PackageMetadata, PackageMetadataProvider,
    PackageVersionMetadata, Platform, ResolverOptions, Solver, SolverError,
    WorkspaceDependencyGraph,
};

/// Converts registry AbbreviatedPackageMetadata to Solver PackageMetadata.
pub fn abbreviated_to_package_metadata(meta: &AbbreviatedPackageMetadata) -> PackageMetadata {
    let mut dist_tags = BTreeMap::new();
    for (k, v) in &meta.dist_tags {
        dist_tags.insert(k.clone(), v.clone());
    }

    let mut versions = BTreeMap::new();
    for (ver_str, ver_info) in &meta.versions {
        let mut deps = BTreeMap::new();
        for (k, v) in &ver_info.dependencies {
            deps.insert(k.clone(), v.clone());
        }
        let mut dev_deps = BTreeMap::new();
        for (k, v) in &ver_info.dev_dependencies {
            dev_deps.insert(k.clone(), v.clone());
        }
        let mut peer_deps = BTreeMap::new();
        for (k, v) in &ver_info.peer_dependencies {
            peer_deps.insert(k.clone(), v.clone());
        }
        let mut peer_meta = BTreeMap::new();
        for (k, v) in &ver_info.peer_dependencies_meta {
            peer_meta.insert(k.clone(), v.clone());
        }
        let mut opt_deps = BTreeMap::new();
        for (k, v) in &ver_info.optional_dependencies {
            opt_deps.insert(k.clone(), v.clone());
        }
        // npm serializes an overlapping optional dependency only under
        // `optionalDependencies`; the optional declaration supersedes the
        // same key in `dependencies`.
        for k in opt_deps.keys() {
            deps.remove(k);
        }

        let bin = ver_info.bin.as_ref().map(|b| match b {
            rnpm_registry::metadata::PackageBin::Single(s) => {
                rnpm_lockfile::PackageBin::Single(s.clone())
            }
            rnpm_registry::metadata::PackageBin::Map(m) => {
                rnpm_lockfile::PackageBin::Map(m.clone())
            }
        });

        versions.insert(
            ver_str.clone(),
            PackageVersionMetadata {
                name: ver_info.name.clone(),
                version: ver_info.version.clone(),
                dist_tarball: Some(ver_info.dist.tarball.clone()),
                dist_integrity: ver_info.dist.integrity.clone(),
                dependencies: deps,
                dependency_order: ver_info.dependencies.keys().cloned().collect(),
                dev_dependencies: dev_deps,
                peer_dependencies: peer_deps,
                peer_dependencies_meta: peer_meta,
                optional_dependencies: opt_deps,
                os: if ver_info.os.is_empty() {
                    None
                } else {
                    Some(ver_info.os.clone())
                },
                cpu: if ver_info.cpu.is_empty() {
                    None
                } else {
                    Some(ver_info.cpu.clone())
                },
                libc: if ver_info.libc.is_empty() {
                    None
                } else {
                    Some(ver_info.libc.clone())
                },
                bin,
                license: ver_info.license.clone(),
                engines: ver_info
                    .engines
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                has_install_script: ver_info.has_install_script
                    || ver_info.extra.get("scripts").is_some_and(|scripts| {
                        ["preinstall", "install", "postinstall"]
                            .iter()
                            .any(|name| scripts.get(*name).is_some_and(|v| v.is_string()))
                    }),
                deprecated: ver_info.deprecated.clone(),
                extra: {
                    let mut extra = ver_info.extra.clone();
                    if let Some(engines) = &ver_info.engines_raw {
                        extra.insert("engines".into(), engines.clone());
                    }
                    if let Some(url) = extra.get("funding").and_then(|value| value.as_str()) {
                        extra.insert("funding".into(), serde_json::json!({ "url": url }));
                    }
                    if !ver_info.bundle_dependencies.is_empty() {
                        extra.insert(
                            "bundleDependencies".to_string(),
                            serde_json::json!(ver_info.bundle_dependencies),
                        );
                    }
                    extra
                },
            },
        );
    }

    PackageMetadata {
        name: meta.name.clone(),
        dist_tags,
        versions,
    }
}

enum CachedTarball {
    Hit(Vec<u8>),
    Invalid,
    Miss,
}

fn cached_tarball_by_url(
    cache: &rnpm_cache::Cache,
    url: &str,
    expected: Option<&Integrity>,
) -> CachedTarball {
    let Ok(Some((_, data))) = cache.get(url) else {
        return CachedTarball::Miss;
    };
    if expected.is_none_or(|integrity| integrity.verify(&data).is_ok()) {
        CachedTarball::Hit(data)
    } else {
        CachedTarball::Invalid
    }
}

/// `--prefer-online`: pacote skips its integrity cache shortcut and fetches
/// every registry tarball again, verifying it against the locked integrity.
async fn refetch_tarballs_online(
    client: &RegistryClient,
    tarballs: Vec<(String, String)>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(16));
    for (url, integrity) in tarballs {
        if !url.starts_with("http") {
            continue;
        }
        let client = client.clone();
        let permits = Arc::clone(&permits);
        tasks.spawn(async move {
            let _permit = permits.acquire_owned().await.map_err(|e| anyhow!("{e}"))?;
            let bytes = client
                .download_tarball_bytes(&url)
                .await
                .map_err(|e| anyhow!("Failed to download tarball from {url}: {e}"))?;
            if let Ok(expected) = integrity.parse::<Integrity>() {
                expected
                    .verify(&bytes)
                    .map_err(|e| anyhow!("Integrity verification failed for {url}: {e}"))?;
            }
            anyhow::Ok(())
        });
    }
    while let Some(res) = tasks.join_next().await {
        res.map_err(|e| anyhow!("{e}"))??;
    }
    Ok(())
}

/// npm-pick-manifest under `before`: versions published after the cutoff are
/// out, and a dist-tag on such a version falls back to the version npm picks
/// for `<=tagged`. A packument without publish times is left as is.
pub fn apply_before(meta: &mut AbbreviatedPackageMetadata, cutoff: i64) {
    let time = std::mem::take(&mut meta.time);
    if time.is_empty() {
        return;
    }
    let is_before = |ver: &str| {
        time.get(ver)
            .and_then(|t| rnpm_config::date::parse_js_date(t))
            .is_none_or(|t| t <= cutoff)
    };
    meta.versions.retain(|ver, _| is_before(ver));
    let latest = meta.dist_tags.get("latest").cloned();
    let picks: Vec<(String, Option<String>)> = meta
        .dist_tags
        .iter()
        .filter(|(_, ver)| !is_before(ver))
        .map(|(tag, ver)| {
            let Ok(range) = rnpm_core::semver::Range::parse(&format!("<={ver}")) else {
                return (tag.clone(), None);
            };
            let satisfies = |v: &str| Version::parse(v).is_ok_and(|v| range.satisfies(&v));
            // The default tag wins when it is old enough and in range.
            let preferred = latest.as_ref().filter(|l| {
                satisfies(l) && meta.versions.get(*l).is_some_and(|m| m.deprecated.is_none())
            });
            let pick = preferred.cloned().or_else(|| {
                meta.versions
                    .iter()
                    .filter_map(|(v, m)| Some((Version::parse(v).ok()?, v, m)))
                    .filter(|(parsed, _, _)| range.satisfies(parsed))
                    .max_by(|a, b| {
                        (a.2.deprecated.is_none(), &a.0).cmp(&(b.2.deprecated.is_none(), &b.0))
                    })
                    .map(|(_, v, _)| v.clone())
            });
            (tag.clone(), pick)
        })
        .collect();
    for (tag, pick) in picks {
        match pick {
            Some(ver) => meta.dist_tags.insert(tag, ver),
            None => meta.dist_tags.remove(&tag),
        };
    }
}

type RevalidationItem = (
    String,
    Option<String>,
    Option<(rnpm_cache::IndexEntry, Vec<u8>)>,
);

enum PackumentWriteData {
    Bytes(Vec<u8>),
    Abbrev(AbbreviatedPackageMetadata),
}

type PackumentWriteItem = (String, String, PackumentWriteData, Option<serde_json::Value>);

const MAX_SPECULATIVE_PREFETCHES: usize = 256;
const MAX_SPECULATIVE_TARBALL_BYTES: usize = 2 * 1024 * 1024;
const MAX_SPECULATIVE_DECODED_BYTES: usize = 8 * 1024 * 1024;
const MAX_SPECULATIVE_PACK_BYTES: usize = 8 * 1024 * 1024;
const SPECULATIVE_MEMORY_SLOTS: usize = (64 * 1024 * 1024)
    / (MAX_SPECULATIVE_TARBALL_BYTES + MAX_SPECULATIVE_DECODED_BYTES + MAX_SPECULATIVE_PACK_BYTES);

struct PrefetchedPackage {
    decoded: Arc<rnpm_cache::DecodedPackage>,
    stage_base_v: PathBuf,
    integrity: String,
    _memory_slot: Arc<tokio::sync::OwnedSemaphorePermit>,
}


type PrefetchedTarballOutcome = Result<PrefetchedPackage, anyhow::Error>;
type PrefetchedTarballMap =
    Arc<std::sync::Mutex<HashMap<String, tokio::task::JoinHandle<PrefetchedTarballOutcome>>>>;

struct AbortPrefetchOnDrop(PrefetchedTarballMap);

impl Drop for AbortPrefetchOnDrop {
    fn drop(&mut self) {
        let entries = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        for (_, h) in entries {
            h.abort();
        }
    }
}

struct AbortCacheWritesOnDrop(Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>);

impl Drop for AbortCacheWritesOnDrop {
    fn drop(&mut self) {
        let handles = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        for h in handles {
            h.abort();
        }
    }
}

/// Returns the lowercase SHA-512 hex digest only when `exp` consists of a single SHA-512 entry,
/// guaranteeing that a passing `exp.verify(bytes)` verified the payload against this exact digest.
fn single_sha512_hex(exp: &Integrity) -> Option<String> {
    if exp.entries.len() != 1 || exp.entries[0].algorithm != rnpm_core::Algorithm::Sha512 {
        return None;
    }
    let raw = data_encoding::BASE64
        .decode(exp.entries[0].digest_base64.as_bytes())
        .ok()?;
    if raw.len() != 64 {
        return None;
    }
    Some(data_encoding::HEXLOWER.encode(&raw))
}

async fn cancel_and_join_remaining_prefetches(prefetched: Option<&PrefetchedTarballMap>) {
    let Some(map) = prefetched else {
        return;
    };
    let entries = std::mem::take(&mut *map.lock().unwrap_or_else(|e| e.into_inner()));
    for h in entries.values() {
        h.abort();
    }
    for h in entries.into_values() {
        let _ = h.await;
    }
}

pub struct RegistryPackageProvider {
    client: RegistryClient,
    handle: tokio::runtime::Handle,
    metadata_cache: Arc<std::sync::Mutex<HashMap<String, PackageMetadata>>>,
    /// Separate metadata cache for custom targets (`file:`, `git:`, `http(s):` URLs) populated by
    /// `populate_custom_target_metadata`. Kept strictly separate from registry `metadata_cache` so
    /// a local/custom package with the same name and version never overwrites registry metadata or
    /// `dist-tags` (e.g. `dep: file:dep.tgz` alongside `npm:dep@latest`).
    custom_metadata_cache: Arc<std::sync::Mutex<HashMap<String, PackageMetadata>>>,
    /// Separate metadata cache for already-installed global packages on disk.
    /// Reused only for unnamed installed packages whose disk version satisfies the requested range,
    /// so global upgrades (e.g. `rnpm install -g dep@2.0.0`) always query the registry.
    global_disk_metadata_cache: Arc<std::sync::Mutex<HashMap<String, PackageMetadata>>>,
    cache: Cache,
    offline: bool,
    prefer_offline: bool,
    prefer_online: bool,
    /// Packages named on the command line: never served from the lockfile
    /// shortcut, so a stale packument is revalidated as npm does.
    named_packages: std::collections::HashSet<String>,
    git_fetcher: crate::git::GitFetcher,
    lockfile: Option<Arc<LockfileV3>>,
    unlocked_packages: std::collections::HashSet<String>,
    source_policy: policy::SourcePolicy,
    root_declared: Arc<HashSet<String>>,
    root_registry_declared: Arc<HashSet<String>>,
    pending_cache_writes: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    cache_write_sem: Arc<tokio::sync::Semaphore>,
    had_cached_indices: bool,
    prefetched_tarballs: Option<PrefetchedTarballMap>,
    prefetch_memory_slots: Arc<tokio::sync::Semaphore>,
    pack_store: Arc<PackStore>,
    full_packument_fetched: Arc<std::sync::Mutex<HashSet<String>>>,
    io_semaphore: Arc<tokio::sync::Semaphore>,
    target_platform: Platform,
    before_cutoff: Option<i64>,
    min_release_age_exclude: Vec<String>,
}

async fn flush_pending_packument_writes(
    pending: &std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>,
) {
    loop {
        let writes = std::mem::take(&mut *pending.lock().unwrap_or_else(|e| e.into_inner()));
        if writes.is_empty() {
            break;
        }
        for h in writes {
            let _ = h.await;
        }
    }
}

/// npm never creates node_modules when nothing is reified, so drop one that
/// holds nothing but the hidden lockfile.
fn remove_node_modules_if_empty(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let names: Vec<_> = entries.flatten().map(|e| e.file_name()).collect();
    if names.iter().all(|n| n == ".package-lock.json") {
        let _ = std::fs::remove_file(dir.join(".package-lock.json"));
        let _ = std::fs::remove_dir(dir);
    }
}

/// Restores snapshotted manifest/lockfile bytes (or removes newly created files)
/// if dropped before `disarm()` is called.
struct FileRollbackGuard {
    entries: Vec<(PathBuf, Option<Vec<u8>>)>,
}

fn resolve_dangling_symlink_referent(path: &Path) -> Option<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        let target = std::fs::read_link(&current).ok()?;
        let next = if target.is_absolute() {
            target
        } else {
            current.parent().unwrap_or_else(|| Path::new(".")).join(target)
        };
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => current = next,
            Ok(_) => return Some(next),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(next),
            Err(_) => return None,
        }
    }
    None
}

impl FileRollbackGuard {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn snapshot(&mut self, path: impl Into<PathBuf>) {
        let path = path.into();
        if self.entries.iter().any(|(p, _)| p == &path) {
            return;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                match std::fs::read(&path) {
                    Ok(bytes) => self.entries.push((path, Some(bytes))),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            && meta.file_type().is_symlink() =>
                    {
                        // Dangling symlink: preserve the symlink itself on rollback and remove
                        // the referent file if a write creates it through the symlink.
                        if let Some(referent) = resolve_dangling_symlink_referent(&path) {
                            if !self.entries.iter().any(|(p, _)| p == &referent) {
                                self.entries.push((referent, None));
                            }
                        }
                    }
                    Err(_) => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.entries.push((path, None));
            }
            Err(_) => {}
        }
    }

    fn disarm(&mut self) {
        self.entries.clear();
    }
}

impl Drop for FileRollbackGuard {
    fn drop(&mut self) {
        for (path, orig) in self.entries.drain(..) {
            match orig {
                Some(bytes) => {
                    if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
                        let _ = rnpm_core::atomic_write_file(&path, &bytes);
                    }
                }
                None => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

fn path_exists_or_reparse(path: &Path) -> bool {
    let path_v = rnpm_fs::to_verbatim_path(path);
    std::fs::symlink_metadata(&path_v).is_ok()
}

/// Shared cleanup state owned by both `ExtractionCleanupGuard` and any spawned
/// blocking extraction workers so cleanup never runs until all workers exit
/// (even when an outer async install/CI future is cancelled).
struct ExtractionCleanupState {
    armed: std::sync::atomic::AtomicBool,
    created_targets: std::sync::Mutex<Vec<PathBuf>>,
    created_ancestors: std::sync::Mutex<Vec<PathBuf>>,
    created_nm_dir: std::sync::Mutex<Option<PathBuf>>,
}

impl Drop for ExtractionCleanupState {
    fn drop(&mut self) {
        if !self.armed.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let mut targets = {
            let mut guard = self
                .created_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let mut ancestors = {
            let mut guard = self
                .created_ancestors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let nm_dir = self
            .created_nm_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        if targets.is_empty() && ancestors.is_empty() && nm_dir.is_none() {
            return;
        }
        targets.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        targets.dedup();
        for target in targets {
            let _ = rnpm_fs::remove_dir_all_safe(&target);
            if let Some(parent) = target.parent() {
                if parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('@'))
                {
                    let _ = std::fs::remove_dir(parent);
                }
            }
        }
        ancestors.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
        ancestors.dedup();
        for dir in ancestors {
            let _ = std::fs::remove_dir(&dir);
        }
        if let Some(ref nm_dir) = nm_dir {
            let _ = std::fs::remove_dir(nm_dir.join(".bin"));
            let _ = std::fs::remove_dir(nm_dir);
        }
    }
}

impl ExtractionCleanupState {
    /// Exempts a directory (and its enclosing `node_modules` root if newly created) from
    /// outer rollback deletion, preserving recovery directories when an inner rollback could
    /// not finish moving preserved dependencies back.
    fn exempt_target(&self, target_dir: &Path) {
        let mut targets = self
            .created_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        targets.retain(|p| p != target_dir && !p.starts_with(target_dir));
        let mut nm_guard = self
            .created_nm_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if nm_guard
            .as_ref()
            .is_some_and(|nm| target_dir.starts_with(nm))
        {
            *nm_guard = None;
        }
    }
}

/// Tracks newly created package target directories and newly precreated ancestor
/// directories during extraction and removes them on error/cancellation without
/// touching pre-existing untouched packages.
struct ExtractionCleanupGuard {
    state: Arc<ExtractionCleanupState>,
}

impl ExtractionCleanupGuard {
    fn with_nm_existed(node_modules_dir: &Path, nm_existed_before: bool) -> Self {
        let created_nm_dir = (!nm_existed_before).then(|| node_modules_dir.to_path_buf());
        Self {
            state: Arc::new(ExtractionCleanupState {
                armed: std::sync::atomic::AtomicBool::new(true),
                created_targets: std::sync::Mutex::new(Vec::new()),
                created_ancestors: std::sync::Mutex::new(Vec::new()),
                created_nm_dir: std::sync::Mutex::new(created_nm_dir),
            }),
        }
    }

    fn worker_token(&self) -> Arc<ExtractionCleanupState> {
        Arc::clone(&self.state)
    }

    fn track_if_new(&self, target_dir: &Path) {
        if !path_exists_or_reparse(target_dir) {
            let mut guard = self
                .state
                .created_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.push(target_dir.to_path_buf());
        }
    }

    /// Record any currently non-existent directories along `dir` up to (not including) `stop_at`
    /// before precreation runs so empty newly created nested `node_modules` / `@scope` ancestors
    /// are cleaned up if extraction fails.
    fn track_ancestors_if_new(&self, dir: &Path, stop_at: &Path) {
        let mut curr = dir;
        let mut missing = Vec::new();
        while curr != stop_at && !curr.as_os_str().is_empty() {
            if path_exists_or_reparse(curr) {
                break;
            }
            missing.push(curr.to_path_buf());
            match curr.parent() {
                Some(parent) => curr = parent,
                None => break,
            }
        }
        if !missing.is_empty() {
            let mut guard = self
                .state
                .created_ancestors
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.extend(missing);
        }
    }

    fn disarm(&mut self) {
        self.state
            .armed
            .store(false, std::sync::atomic::Ordering::Release);
        self.state
            .created_targets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.state
            .created_ancestors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        *self
            .state
            .created_nm_dir
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Ensures every non-dot package directory (including `@scope/<pkg>`) on disk is accounted for
/// by `hidden.packages`, preventing stale coarse-mtime NTFS/filesystem clock ticks from hiding
/// recently added extraneous packages during incremental warm installs.
fn hidden_lockfile_covers_top_level_disk_dirs(
    node_modules_dir: &Path,
    hidden: &LockfileV3,
) -> bool {
    let hidden_has_pkg = |rel_key: &str| -> bool {
        if hidden.packages.contains_key(rel_key) {
            return true;
        }
        #[cfg(windows)]
        {
            hidden.packages.keys().any(|k| {
                if k.contains('\\') {
                    k.replace('\\', "/").eq_ignore_ascii_case(rel_key)
                } else {
                    k.eq_ignore_ascii_case(rel_key)
                }
            })
        }
        #[cfg(not(windows))]
        {
            false
        }
    };

    let Ok(entries) = std::fs::read_dir(node_modules_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        let is_sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &ft);
        if name_str.starts_with('@') && ft.is_dir() && !is_sym {
            let Ok(sub_entries) = std::fs::read_dir(entry.path()) else {
                return false;
            };
            for sub in sub_entries.flatten() {
                let sub_name = sub.file_name();
                let sub_str = sub_name.to_string_lossy();
                if sub_str.starts_with('.') {
                    continue;
                }
                let Ok(sub_ft) = sub.file_type() else {
                    return false;
                };
                let sub_sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&sub, &sub_ft);
                if sub_ft.is_dir() || sub_sym {
                    let key = format!("node_modules/{name_str}/{sub_str}");
                    if !hidden_has_pkg(&key) {
                        return false;
                    }
                }
            }
        } else if ft.is_dir() || is_sym {
            let key = format!("node_modules/{name_str}");
            if !hidden_has_pkg(&key) {
                return false;
            }
        }
    }
    true
}

fn package_metadata_from_lockfile(name: &str, lf: &LockfileV3) -> Option<PackageMetadata> {
    let mut versions = BTreeMap::new();
    let mut top_ver = None;

    let target_top = format!("node_modules/{name}");
    let target_suffix = format!("/node_modules/{name}");

    for (k, pkg) in &lf.packages {
        if k == &target_top || k.ends_with(&target_suffix) {
            let Some(ref ver_str) = pkg.version else {
                continue;
            };
            if k == &target_top {
                top_ver = Some(ver_str.clone());
            }
            if versions.contains_key(ver_str) {
                continue;
            }
            let bin = pkg.bin.clone();
            let ver_meta = PackageVersionMetadata {
                name: name.to_string(),
                version: ver_str.clone(),
                dist_tarball: pkg.resolved.clone(),
                dist_integrity: pkg.integrity.clone(),
                dependencies: pkg.dependencies.clone().unwrap_or_default(),
                dependency_order: pkg
                    .dependencies
                    .as_ref()
                    .map(|d| d.keys().cloned().collect())
                    .unwrap_or_default(),
                dev_dependencies: pkg.dev_dependencies.clone().unwrap_or_default(),
                peer_dependencies: pkg.peer_dependencies.clone().unwrap_or_default(),
                peer_dependencies_meta: pkg
                    .peer_dependencies_meta
                    .iter()
                    .flatten()
                    .filter_map(|(k, v)| {
                        serde_json::from_value(v.clone())
                            .ok()
                            .map(|meta| (k.clone(), meta))
                    })
                    .collect(),
                optional_dependencies: pkg.optional_dependencies.clone().unwrap_or_default(),
                os: pkg.os.clone(),
                cpu: pkg.cpu.clone(),
                libc: pkg.libc.clone(),
                bin,
                license: None,
                engines: match &pkg.engines {
                    Some(rnpm_lockfile::PackageEngines::Map(m)) => m.clone(),
                    _ => BTreeMap::new(),
                },
                has_install_script: pkg.has_install_script == Some(true),
                deprecated: pkg
                    .extra
                    .get("deprecated")
                    .and_then(|d| d.as_str())
                    .map(str::to_owned),
                extra: pkg
                    .extra
                    .iter()
                    .filter(|(k, _)| matches!(k.as_str(), "funding" | "deprecated"))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    // Bundled children ship in the owner's tarball; the solver
                    // must not resolve them from the registry.
                    .chain(
                        pkg.bundle_dependencies
                            .as_ref()
                            .and_then(|b| serde_json::to_value(b).ok())
                            .map(|b| ("bundleDependencies".to_string(), b)),
                    )
                    .collect(),
            };
            versions.insert(ver_str.clone(), ver_meta);
        }
    }

    if versions.is_empty() {
        return None;
    }

    let latest_ver = top_ver.or_else(|| versions.keys().last().cloned())?;
    let mut dist_tags = BTreeMap::new();
    dist_tags.insert("latest".to_string(), latest_ver);
    Some(PackageMetadata {
        name: name.to_string(),
        dist_tags,
        versions,
    })
}

fn package_metadata_from_manifest(m: &Manifest) -> Option<PackageMetadata> {
    let name = m.name.clone()?;
    let ver_str = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());
    let bin = m.bin.as_ref().map(|b| match b {
        rnpm_core::manifest::PackageBin::Single(s) => rnpm_lockfile::PackageBin::Single(s.clone()),
        rnpm_core::manifest::PackageBin::Map(map) => rnpm_lockfile::PackageBin::Map(map.clone()),
    });
    let ver_meta = PackageVersionMetadata {
        name: name.clone(),
        version: ver_str.clone(),
        dist_tarball: None,
        dist_integrity: None,
        dependencies: m.dependencies.clone(),
        dependency_order: m.dependencies.keys().cloned().collect(),
        dev_dependencies: m.dev_dependencies.clone(),
        peer_dependencies: m.peer_dependencies.clone(),
        peer_dependencies_meta: m.peer_dependencies_meta.clone(),
        optional_dependencies: m.optional_dependencies.clone(),
        os: m.os.clone(),
        cpu: m.cpu.clone(),
        libc: m.libc.clone(),
        bin,
        license: m
            .extra
            .get("license")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        engines: m.engines.clone(),
        has_install_script: m.scripts.contains_key("install")
            || m.scripts.contains_key("postinstall")
            || m.scripts.contains_key("preinstall"),
        deprecated: None,
        extra: m.extra.clone(),
    };
    let mut dist_tags = BTreeMap::new();
    dist_tags.insert("latest".to_string(), ver_str.clone());
    let mut versions = BTreeMap::new();
    versions.insert(ver_str, ver_meta);
    Some(PackageMetadata {
        name,
        dist_tags,
        versions,
    })
}

/// Scans the global `node_modules` directory for installed top-level packages (including `@scope/*`),
/// returning a map of package name to version constraint (e.g. `^version`).
pub(crate) fn scan_global_packages(global_nm: &Path) -> HashMap<String, String> {
    let mut installed = HashMap::new();
    if !global_nm.is_dir() {
        return installed;
    }
    let Ok(entries) = std::fs::read_dir(global_nm) else {
        return installed;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') && path.is_dir() {
            if let Ok(scoped_entries) = std::fs::read_dir(&path) {
                for scoped_entry in scoped_entries.flatten() {
                    let sub_name = scoped_entry.file_name().to_string_lossy().to_string();
                    if sub_name.starts_with('.') {
                        continue;
                    }
                    let pkg_dir = scoped_entry.path();
                    let pkg_json = pkg_dir.join("package.json");
                    if pkg_json.is_file() {
                        if let Ok(pkg_m) = Manifest::from_file_readonly(&pkg_json) {
                            let pkg_name =
                                pkg_m.name.unwrap_or_else(|| format!("{name}/{sub_name}"));
                            let version = pkg_m.version.unwrap_or_else(|| "1.0.0".to_string());
                            installed.insert(pkg_name, format!("^{version}"));
                        }
                    }
                }
            }
        } else if path.is_dir() || rnpm_fs::is_junction(&path).unwrap_or(false) {
            let pkg_json = path.join("package.json");
            if pkg_json.is_file() {
                if let Ok(pkg_m) = Manifest::from_file_readonly(&pkg_json) {
                    let pkg_name = pkg_m.name.unwrap_or(name);
                    let version = pkg_m.version.unwrap_or_else(|| "1.0.0".to_string());
                    installed.insert(pkg_name, format!("^{version}"));
                }
            }
        }
    }
    installed
}

fn populate_global_disk_metadata(
    global_nm: &Path,
    metadata_cache: &Arc<std::sync::Mutex<HashMap<String, PackageMetadata>>>,
) {
    if !global_nm.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(global_nm) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') && path.is_dir() {
            if let Ok(scoped_entries) = std::fs::read_dir(&path) {
                for scoped_entry in scoped_entries.flatten() {
                    let sub_name = scoped_entry.file_name().to_string_lossy().to_string();
                    if sub_name.starts_with('.') {
                        continue;
                    }
                    let pkg_dir = scoped_entry.path();
                    let pkg_json = pkg_dir.join("package.json");
                    if pkg_json.is_file() {
                        if let Ok(pkg_m) = Manifest::from_file_readonly(&pkg_json) {
                            if let Some(meta) = package_metadata_from_manifest(&pkg_m) {
                                if let Ok(mut cache) = metadata_cache.lock() {
                                    cache.entry(meta.name.clone()).or_insert(meta);
                                }
                            }
                        }
                    }
                }
            }
        } else if path.is_dir() || rnpm_fs::is_junction(&path).unwrap_or(false) {
            let pkg_json = path.join("package.json");
            if pkg_json.is_file() {
                if let Ok(pkg_m) = Manifest::from_file_readonly(&pkg_json) {
                    if let Some(meta) = package_metadata_from_manifest(&pkg_m) {
                        if let Ok(mut cache) = metadata_cache.lock() {
                            cache.entry(meta.name.clone()).or_insert(meta);
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn isolate_global_dependencies(graph: &mut DependencyGraph, manifest: &Manifest) {
    let top_level_packages: HashSet<String> = manifest
        .dependencies
        .keys()
        .chain(manifest.dev_dependencies.keys())
        .chain(manifest.optional_dependencies.keys())
        .chain(manifest.peer_dependencies.keys())
        .cloned()
        .collect();

    let mut new_nodes = BTreeMap::new();
    let mut new_edges = Vec::new();

    // Preserve root node if present
    if let Some(root_node) = graph.nodes.get("") {
        new_nodes.insert(String::new(), root_node.clone());
    }

    for top_pkg in &top_level_packages {
        let top_loc = format!("node_modules/{top_pkg}");
        let top_node = if let Some(n) = graph.nodes.get(&top_loc) {
            n.clone()
        } else if let Some((_, n)) = graph.nodes.iter().find(|(l, n)| {
            !l.is_empty()
                && !l
                    .strip_prefix("node_modules/")
                    .unwrap_or("")
                    .contains("/node_modules/")
                && (&n.install_name == top_pkg || &n.name == top_pkg)
        }) {
            n.clone()
        } else {
            continue;
        };

        new_nodes.insert(top_loc.clone(), top_node);

        // Retain direct edges from root to top_pkg
        for edge in &graph.edges {
            if edge.from_location.is_empty() && edge.to_location == top_loc {
                new_edges.push(edge.clone());
            }
        }

        // BFS traversal to discover all transitive dependencies reachable from top_loc
        let mut loc_map: HashMap<String, String> = HashMap::new();
        loc_map.insert(top_loc.clone(), top_loc.clone());

        let mut queue = VecDeque::new();
        queue.push_back(top_loc.clone());

        while let Some(curr_orig_loc) = queue.pop_front() {
            for edge in graph.get_outgoing_edges(&curr_orig_loc) {
                let target_orig_loc = &edge.to_location;
                if target_orig_loc.is_empty() || target_orig_loc == &top_loc {
                    continue;
                }
                if !loc_map.contains_key(target_orig_loc) {
                    if let Some(target_node) = graph.nodes.get(target_orig_loc) {
                        // Compute new nested location under top_loc:
                        // node_modules/<dep> -> node_modules/<top-pkg>/node_modules/<dep>
                        let target_new_loc = if target_orig_loc.starts_with(&format!("{top_loc}/node_modules/")) {
                            target_orig_loc.clone()
                        } else {
                            let rel = target_orig_loc
                                .strip_prefix("node_modules/")
                                .unwrap_or(target_orig_loc);
                            format!("{top_loc}/node_modules/{rel}")
                        };
                        loc_map.insert(target_orig_loc.clone(), target_new_loc.clone());

                        let mut new_node = target_node.clone();
                        new_node.location = target_new_loc.clone();
                        new_nodes.insert(target_new_loc, new_node);

                        queue.push_back(target_orig_loc.clone());
                    }
                }
            }
        }

        // Map and retain edges within this top_pkg's component
        for edge in &graph.edges {
            if edge.from_location.is_empty() {
                continue;
            }
            if let (Some(from_new), Some(to_new)) = (
                loc_map.get(&edge.from_location),
                loc_map.get(&edge.to_location),
            ) {
                let mut new_edge = edge.clone();
                new_edge.from_location = from_new.clone();
                new_edge.to_location = to_new.clone();
                new_edges.push(new_edge);
            }
        }
    }

    graph.nodes = new_nodes;
    graph.edges = new_edges;
}

/// Respect the registry's HTTP freshness policy, including response Age and
/// apparent age from Date. Entries without a policy still revalidate.
pub fn is_packument_fresh(
    entry: &rnpm_cache::IndexEntry,
    prefer_offline: bool,
    offline: bool,
) -> bool {
    if offline || prefer_offline {
        return true;
    }
    let Some(headers) = entry
        .metadata
        .as_ref()
        .and_then(|m| m.pointer("/response/headers"))
    else {
        return false;
    };
    let Some(control) = headers
        .get("cache-control")
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    let mut max_age = None;
    for directive in control.split(',').map(str::trim) {
        let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
        if name.eq_ignore_ascii_case("no-cache") || name.eq_ignore_ascii_case("no-store") {
            return false;
        }
        if name.eq_ignore_ascii_case("max-age") {
            max_age = value.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    let Some(max_age) = max_age else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let age = headers
        .get("age")
        .and_then(|v| v.as_str())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_mul(1000);
    let apparent_age = headers
        .get("date")
        .and_then(|v| v.as_str())
        .and_then(|v| httpdate::parse_http_date(v).ok())
        .and_then(|date| date.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|date| entry.time.saturating_sub(date.as_millis() as u64))
        .unwrap_or(0);
    age.max(apparent_age)
        .saturating_add(now.saturating_sub(entry.time))
        < max_age.saturating_mul(1000)
}

fn merge_packument_cache_metadata(
    mut response: serde_json::Value,
    etag: Option<String>,
    previous: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    if response
        .pointer("/response/headers/cache-control")
        .is_none()
    {
        if let Some(control) = previous.and_then(|m| m.pointer("/response/headers/cache-control")) {
            response["response"]["headers"]["cache-control"] = control.clone();
        }
    }
    if let Some(etag) = etag {
        response["etag"] = etag.into();
    }
    Some(response)
}

fn store_install_packument(
    cache: &Cache,
    registry: &str,
    name: &str,
    data: &[u8],
    metadata: Option<serde_json::Value>,
) {
    let no_store = metadata
        .as_ref()
        .and_then(|m| m.pointer("/response/headers/cache-control"))
        .and_then(|v| v.as_str())
        .is_some_and(|control| {
            control
                .split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-store"))
        });
    if no_store {
        let _ = cache.purge_packument(registry, name, Some(INSTALL_PACKUMENT_ACCEPT));
    } else {
        let _ = cache.put_packument_with_accept(
            registry,
            name,
            Some(INSTALL_PACKUMENT_ACCEPT),
            data,
            metadata,
        );
    }
}

/// Extracts an ETag string from cacache metadata JSON.
pub fn extract_stored_etag(metadata: Option<&serde_json::Value>) -> Option<String> {
    metadata.and_then(|m| {
        m.get("etag")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                m.get("response")
                    .and_then(|r| r.get("headers"))
                    .and_then(|h| h.get("etag"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
    })
}

impl RegistryPackageProvider {
    fn cutoff_for(&self, name: &str) -> Option<i64> {
        self.before_cutoff
            .filter(|_| !rnpm_config::is_release_age_excluded(name, &self.min_release_age_exclude))
    }

    fn solver_metadata(&self, meta: &AbbreviatedPackageMetadata) -> PackageMetadata {
        if let Some(cutoff) = self.cutoff_for(&meta.name).filter(|_| !meta.time.is_empty()) {
            let mut dated = meta.clone();
            apply_before(&mut dated, cutoff);
            abbreviated_to_package_metadata(&dated)
        } else {
            abbreviated_to_package_metadata(meta)
        }
    }

    fn is_package_locked(&self, name: &str) -> bool {
        if self.unlocked_packages.contains(name) {
            return false;
        }
        self.lockfile
            .as_ref()
            .and_then(|lf| package_metadata_from_lockfile(name, lf))
            .is_some()
    }

    fn merge_lockfile_metadata(&self, name: &str, meta: &mut PackageMetadata) {
        if self.unlocked_packages.contains(name) {
            return;
        }
        if let Some(ref lf) = self.lockfile {
            if let Some(lf_meta) = package_metadata_from_lockfile(name, lf) {
                for (v, vm) in lf_meta.versions {
                    meta.versions.entry(v).or_insert(vm);
                }
            }
        }
    }

    fn get_cached_packument(&self, name: &str) -> Option<(rnpm_cache::IndexEntry, Vec<u8>)> {
        let registry_url = self.client.registry_for_package(name).as_str().to_string();
        self.cache
            .get_packument_with_accept(&registry_url, name, Some(INSTALL_PACKUMENT_ACCEPT))
            .ok()
            .flatten()
            .or_else(|| {
                self.cache
                    .get(&format!("pacote:packument:{name}"))
                    .ok()
                    .flatten()
            })
    }

    #[allow(clippy::result_large_err)]
    fn fetch_or_revalidate_packument(
        &self,
        name: &str,
        is_root: bool,
    ) -> Result<Option<PackageMetadata>, SolverError> {
        let reg_is_root = is_root && self.root_registry_declared.contains(name);
        if let Err(e) = policy::check_source_gate(
            &self.source_policy,
            policy::SourceKind::Registry,
            reg_is_root,
        ) {
            return Err(SolverError::PackageMetadata(
                name.to_string(),
                e.to_string(),
            ));
        }

        let registry_url = self.client.registry_for_package(name).as_str().to_string();
        let cached = self.get_cached_packument(name);

        if let Some((entry, data)) = cached {
            if let Ok(abbrev) = serde_json::from_slice::<AbbreviatedPackageMetadata>(&data) {
                let mut meta = self.solver_metadata(&abbrev);
                self.merge_lockfile_metadata(name, &mut meta);
                let is_in_lockfile =
                    self.is_package_locked(name) && !self.named_packages.contains(name);
                let age_filter_active = self.cutoff_for(name).is_some();
                let lacks_publish_times = age_filter_active && abbrev.time.is_empty();
                if self.offline
                    || (!lacks_publish_times
                        && (is_in_lockfile
                            || (!self.prefer_online
                                && is_packument_fresh(&entry, self.prefer_offline, self.offline))))
                {
                    return Ok(Some(meta));
                }
            } else if self.offline {
                let url = self
                    .client
                    .package_metadata_url(name)
                    .map(|u| u.to_string())
                    .unwrap_or_else(|_| name.to_string());
                return Err(SolverError::PackageMetadata(
                    name.to_string(),
                    format!(
                        "npm error code ENOTCACHED\nnpm error request to {url} failed: cache mode is 'only-if-cached' but no cached response is available."
                    ),
                ));
            }

            // Stale cached entry: attempt conditional revalidation with ETag
            let stored_etag = extract_stored_etag(entry.metadata.as_ref());
            let client = self.client.clone();
            let pkg_name = name.to_string();
            let if_none_match = stored_etag.clone();
            let res = self.handle.block_on(async move {
                client
                    .get_package_metadata_full_conditional(&pkg_name, if_none_match.as_deref())
                    .await
            });

            match res {
                Ok(rnpm_registry::client::MetadataFetchResult::NotModified {
                    etag,
                    cache_metadata,
                }) => {
                    let new_etag = etag.or(stored_etag);
                    let cache_meta = merge_packument_cache_metadata(
                        cache_metadata,
                        new_etag,
                        entry.metadata.as_ref(),
                    );
                    self.enqueue_packument_writes(vec![(
                        registry_url.clone(),
                        name.to_string(),
                        PackumentWriteData::Bytes(data.clone()),
                        cache_meta,
                    )]);
                    if let Ok(abbrev) = serde_json::from_slice::<AbbreviatedPackageMetadata>(&data)
                    {
                        let mut meta = self.solver_metadata(&abbrev);
                        self.merge_lockfile_metadata(name, &mut meta);
                        return Ok(Some(meta));
                    }
                }
                Ok(rnpm_registry::client::MetadataFetchResult::Fresh {
                    metadata: abbrev,
                    etag,
                    cache_metadata,
                }) => {
                    let mut meta = self.solver_metadata(&abbrev);
                    self.merge_lockfile_metadata(name, &mut meta);
                    self.full_packument_fetched
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(name.to_string());
                    let cache_meta = merge_packument_cache_metadata(cache_metadata, etag, None);
                    self.enqueue_packument_writes(vec![(
                        registry_url.clone(),
                        name.to_string(),
                        PackumentWriteData::Abbrev(abbrev),
                        cache_meta,
                    )]);
                    return Ok(Some(meta));
                }
                Err(err) => {
                    debug!("Failed conditional fetch for {name}: {err}. Falling back to cached packument.");
                    if let Ok(abbrev) = serde_json::from_slice::<AbbreviatedPackageMetadata>(&data)
                    {
                        let mut meta = self.solver_metadata(&abbrev);
                        self.merge_lockfile_metadata(name, &mut meta);
                        return Ok(Some(meta));
                    }
                }
            }
        }

        // Cache miss: check lockfile first (an unlocked package re-resolves)
        if let Some(lf) = self
            .lockfile
            .as_ref()
            .filter(|_| !self.unlocked_packages.contains(name))
        {
            if let Some(meta) = package_metadata_from_lockfile(name, lf) {
                return Ok(Some(meta));
            }
        }

        if self.offline {
            let url = self
                .client
                .package_metadata_url(name)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| name.to_string());
            return Err(SolverError::PackageMetadata(
                name.to_string(),
                format!(
                    "npm error code ENOTCACHED\nnpm error request to {url} failed: cache mode is 'only-if-cached' but no cached response is available."
                ),
            ));
        }

        let client = self.client.clone();
        let pkg_name = name.to_string();
        let res = self.handle.block_on(async move {
            client
                .get_package_metadata_full_conditional(&pkg_name, None)
                .await
        });
        match res {
            Ok(rnpm_registry::client::MetadataFetchResult::Fresh {
                metadata: abbrev,
                etag,
                cache_metadata,
            }) => {
                let mut meta = self.solver_metadata(&abbrev);
                self.merge_lockfile_metadata(name, &mut meta);
                self.full_packument_fetched
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(name.to_string());
                let cache_meta = merge_packument_cache_metadata(cache_metadata, etag, None);
                self.enqueue_packument_writes(vec![(
                    registry_url.clone(),
                    name.to_string(),
                    PackumentWriteData::Abbrev(abbrev),
                    cache_meta,
                )]);
                Ok(Some(meta))
            }
            Ok(rnpm_registry::client::MetadataFetchResult::NotModified { .. }) => {
                Err(SolverError::PackageMetadata(
                    name.to_string(),
                    "Unexpected 304 response for unconditional request".to_string(),
                ))
            }
            Err(e) => {
                if let Some(ref lf) = self.lockfile {
                    if let Some(meta) = package_metadata_from_lockfile(name, lf) {
                        return Ok(Some(meta));
                    }
                }
                if e.is_not_found() || e.status_code() == Some(404) {
                    return Ok(None);
                }
                Err(SolverError::PackageMetadata(
                    name.to_string(),
                    self.metadata_error_message(name, &e),
                ))
            }
        }
    }

    fn enqueue_packument_writes(&self, stores: Vec<PackumentWriteItem>) {
        if stores.is_empty() {
            return;
        }
        let max_chunks = std::thread::available_parallelism()
            .map_or(8, |n| n.get())
            .min(16);
        let chunk_size = stores.len().div_ceil(max_chunks).max(1);
        let mut iter = stores.into_iter();
        let mut handles = Vec::new();
        loop {
            let batch: Vec<_> = iter.by_ref().take(chunk_size).collect();
            if batch.is_empty() {
                break;
            }
            let cache = self.cache.clone();
            let sem = Arc::clone(&self.cache_write_sem);
            let h = self.handle.spawn(async move {
                let Ok(permit) = sem.acquire_owned().await else {
                    return;
                };
                let _ = tokio::task::spawn_blocking(move || {
                    let _hold = permit;
                    for (registry, name, payload, meta) in batch {
                        let bytes = match payload {
                            PackumentWriteData::Bytes(b) => b,
                            PackumentWriteData::Abbrev(abbrev) => {
                                match serde_json::to_vec(&abbrev) {
                                    Ok(b) => b,
                                    Err(_) => continue,
                                }
                            }
                        };
                        store_install_packument(&cache, &registry, &name, &bytes, meta);
                    }
                })
                .await;
            });
            handles.push(h);
        }
        let mut guard = self
            .pending_cache_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.extend(handles);
    }

    /// npm-registry-fetch reports a failing status as HttpErrorGeneral:
    /// `E<status>` and `<status> <reason> - GET <url>[ - <body.error>]`.
    fn metadata_error_message(&self, name: &str, e: &rnpm_registry::RegistryError) -> String {
        let rnpm_registry::RegistryError::ServerError { status, body } = e else {
            return e.to_string();
        };
        let Ok(url) = self.client.package_metadata_url(name) else {
            return e.to_string();
        };
        let reason = rnpm_registry::StatusCode::from_u16(*status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("");
        let mut message = format!("{status} {reason} - GET {url}");
        if let Some(error) = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .filter(|s| !s.is_empty())
        {
            message.push_str(" - ");
            message.push_str(&error);
        }
        format!("npm error code E{status}\nnpm error {message}")
    }
}

impl PackageMetadataProvider for RegistryPackageProvider {
    fn cached_package(&self, name: &str) -> Option<PackageMetadata> {
        self.metadata_cache.lock().ok()?.get(name).cloned()
    }

    fn get_package(&self, name: &str) -> Result<Option<PackageMetadata>, SolverError> {
        let is_root = self.root_registry_declared.contains(name);
        self.get_package_for_edge(name, "", is_root)
    }

    fn get_package_for_edge(
        &self,
        name: &str,
        range: &str,
        is_root: bool,
    ) -> Result<Option<PackageMetadata>, SolverError> {
        if name.starts_with("git+")
            || name.starts_with("git:")
            || PackageTarget::parse(name)
                .map(|t| t.is_git())
                .unwrap_or(false)
        {
            let git_is_root = is_root && self.root_declared.contains(name);
            if let Err(e) = policy::check_source_gate(
                &self.source_policy,
                policy::SourceKind::Git,
                git_is_root,
            ) {
                return Err(SolverError::PackageMetadata(
                    name.to_string(),
                    e.to_string(),
                ));
            }
            if let Ok(target) = PackageTarget::parse(name) {
                let fetcher = self.git_fetcher.clone();
                let offline = self.offline;
                let res = self.handle.block_on(async move {
                    fetcher.resolve_git_dependency(&target, offline).await
                });
                match res {
                    Ok(resolved) => {
                        let m = resolved.manifest;
                        let version = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());
                        let bin = m.bin.as_ref().map(|b| match b {
                            rnpm_core::manifest::PackageBin::Single(s) => {
                                rnpm_lockfile::PackageBin::Single(s.clone())
                            }
                            rnpm_core::manifest::PackageBin::Map(map) => {
                                rnpm_lockfile::PackageBin::Map(map.clone())
                            }
                        });

                        let ver_meta = PackageVersionMetadata {
                            name: name.to_string(),
                            version: version.clone(),
                            dist_tarball: Some(resolved.resolved_url.clone()),
                            dist_integrity: None,
                            dependencies: m.dependencies.clone(),
                            dependency_order: m.dependencies.keys().cloned().collect(),
                            dev_dependencies: m.dev_dependencies.clone(),
                            peer_dependencies: m.peer_dependencies.clone(),
                            peer_dependencies_meta: m.peer_dependencies_meta.clone(),
                            optional_dependencies: m.optional_dependencies.clone(),
                            os: m.os.clone(),
                            cpu: m.cpu.clone(),
                            libc: m.libc.clone(),
                            bin,
                            license: m
                                .extra
                                .get("license")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned),
                            engines: m.engines.clone(),
                            has_install_script: m.scripts.contains_key("install")
                                || m.scripts.contains_key("postinstall")
                                || m.scripts.contains_key("preinstall"),
                            deprecated: None,
                            extra: m.extra.clone(),
                        };

                        let mut dist_tags = BTreeMap::new();
                        dist_tags.insert("latest".to_string(), version.clone());
                        let mut versions = BTreeMap::new();
                        versions.insert(version, ver_meta);

                        let meta = PackageMetadata {
                            name: name.to_string(),
                            dist_tags,
                            versions,
                        };
                        if let Ok(mut cache) = self.custom_metadata_cache.lock() {
                            cache.insert(name.to_string(), meta.clone());
                        }
                        return Ok(Some(meta));
                    }
                    Err(e) => {
                        return Err(SolverError::PackageMetadata(
                            name.to_string(),
                            e.to_string(),
                        ));
                    }
                }
            }
        }

        let is_custom_edge = !range.is_empty()
            && (policy::parse_source_kind(range) != policy::SourceKind::Registry
                || matches!(
                    PackageTarget::parse(range),
                    Ok(PackageTarget::File(_)
                        | PackageTarget::Git { .. }
                        | PackageTarget::Url(_)
                        | PackageTarget::Workspace(_))
                ));
        if is_custom_edge {
            if let Ok(cache) = self.custom_metadata_cache.lock() {
                if let Some(meta) = cache.get(name) {
                    return Ok(Some(meta.clone()));
                }
            }
        }

        let reg_is_root = is_root && self.root_registry_declared.contains(name);
        if let Err(e) = policy::check_source_gate(
            &self.source_policy,
            policy::SourceKind::Registry,
            reg_is_root,
        ) {
            return Err(SolverError::PackageMetadata(
                name.to_string(),
                e.to_string(),
            ));
        }

        if let Ok(cache) = self.metadata_cache.lock() {
            if let Some(meta) = cache.get(name) {
                return Ok(Some(meta.clone()));
            }
        }

        if !self.named_packages.contains(name) {
            if let Ok(disk) = self.global_disk_metadata_cache.lock() {
                if let Some(meta) = disk.get(name) {
                    let range_satisfied = if range.is_empty() || range == "*" {
                        true
                    } else if let Ok(parsed_range) = rnpm_core::Range::parse(range) {
                        meta.versions.keys().any(|v| {
                            rnpm_core::Version::parse(v)
                                .map(|pv| parsed_range.satisfies(&pv))
                                .unwrap_or(false)
                        })
                    } else {
                        meta.versions.contains_key(range)
                    };
                    if range_satisfied {
                        return Ok(Some(meta.clone()));
                    }
                }
            }
        }

        match self.fetch_or_revalidate_packument(name, reg_is_root) {
            Ok(Some(meta)) => {
                if let Ok(mut cache) = self.metadata_cache.lock() {
                    cache.insert(name.to_string(), meta.clone());
                }
                Ok(Some(meta))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn prefetch_packages(&self, names: &[&str]) {
        let edges: Vec<(&str, bool)> = names
            .iter()
            .map(|n| (*n, self.root_registry_declared.contains(*n)))
            .collect();
        self.prefetch_packages_for_edge(&edges);
    }

    fn prefetch_packages_for_edge(&self, edges: &[(&str, bool)]) {
        if self.offline {
            return;
        }
        if self.source_policy.registry == policy::AllowMode::None {
            return;
        }
        let filtered_names: Vec<&str> = if self.source_policy.registry == policy::AllowMode::Root {
            edges
                .iter()
                .filter(|(n, is_root)| *is_root && self.root_registry_declared.contains(*n))
                .map(|(n, _)| *n)
                .collect()
        } else {
            edges.iter().map(|(n, _)| *n).collect()
        };
        if filtered_names.is_empty() {
            return;
        }
        let names = &filtered_names[..];
        let mut missing: Vec<String> = {
            let cache = match self.metadata_cache.lock() {
                Ok(c) => c,
                Err(_) => return,
            };
            let disk = self.global_disk_metadata_cache.lock().ok();
            names
                .iter()
                .filter(|n| {
                    !cache.contains_key(**n)
                        && (self.named_packages.contains(**n)
                            || !disk.as_ref().is_some_and(|d| d.contains_key(**n)))
                })
                .map(|n| n.to_string())
                .collect()
        };
        missing.sort_unstable();
        missing.dedup();
        if missing.is_empty() {
            return;
        }

        let (fresh_metas, to_revalidate): (Vec<(String, PackageMetadata)>, Vec<RevalidationItem>) =
            if !self.had_cached_indices && self.lockfile.is_none() {
                (
                    Vec::new(),
                    missing.into_iter().map(|n| (n, None, None)).collect(),
                )
            } else {
                let num_threads = std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(8)
                    .min(16);
                let chunk_size = missing.len().div_ceil(num_threads);
                type ThreadBatchResult = (Vec<(String, PackageMetadata)>, Vec<RevalidationItem>);
                let thread_results: Vec<ThreadBatchResult> = std::thread::scope(|s| {
                    let mut handles = Vec::new();
                    for chunk in missing.chunks(chunk_size.max(1)) {
                        handles.push(s.spawn(move || {
                            let mut local_fresh = Vec::new();
                            let mut local_reval = Vec::new();
                            for name in chunk {
                                let name = name.as_str();
                                let is_in_lockfile = self.is_package_locked(name);

                                if self.had_cached_indices {
                                    if let Some((entry, data)) = self.get_cached_packument(name) {
                                        if let Ok(abbrev) =
                                            serde_json::from_slice::<AbbreviatedPackageMetadata>(&data)
                                        {
                                            let mut meta = self.solver_metadata(&abbrev);
                                            self.merge_lockfile_metadata(name, &mut meta);
                                            let age_filter_active = self.cutoff_for(name).is_some();
                                            let lacks_publish_times =
                                                age_filter_active && abbrev.time.is_empty();
                                            // A package named on the command line is
                                            // resolved afresh, so its packument is revalidated.
                                            if !lacks_publish_times
                                                && ((is_in_lockfile
                                                    && !self.named_packages.contains(name))
                                                    || (!self.prefer_online
                                                        && is_packument_fresh(
                                                            &entry,
                                                            self.prefer_offline,
                                                            false,
                                                        )))
                                            {
                                                local_fresh.push((name.to_string(), meta));
                                                continue;
                                            }
                                        }
                                        let stored_etag =
                                            extract_stored_etag(entry.metadata.as_ref());
                                        local_reval.push((
                                            name.to_string(),
                                            stored_etag,
                                            Some((entry, data)),
                                        ));
                                        continue;
                                    }
                                }
                                if is_in_lockfile {
                                    if let Some(ref lf) = self.lockfile {
                                        if let Some(meta) = package_metadata_from_lockfile(name, lf)
                                        {
                                            local_fresh.push((name.to_string(), meta));
                                            continue;
                                        }
                                    }
                                    local_reval.push((name.to_string(), None, None));
                                } else {
                                    local_reval.push((name.to_string(), None, None));
                                }
                            }
                            (local_fresh, local_reval)
                        }));
                    }
                    handles.into_iter().filter_map(|h| h.join().ok()).collect()
                });

                let mut fresh_metas = Vec::new();
                let mut to_revalidate: Vec<RevalidationItem> = Vec::new();
                for (f, r) in thread_results {
                    fresh_metas.extend(f);
                    to_revalidate.extend(r);
                }
                (fresh_metas, to_revalidate)
            };

        if !fresh_metas.is_empty() {
            if let Ok(mut locked) = self.metadata_cache.lock() {
                for (name, meta) in fresh_metas {
                    locked.insert(name, meta);
                }
            }
        }

        if to_revalidate.is_empty() {
            return;
        }

        let reg_cache = self.metadata_cache.clone();
        let client_c = self.client.clone();
        let lockfile_c = self.lockfile.clone();
        let full_fetched_c = Arc::clone(&self.full_packument_fetched);
        // Cache writes run after the batch, in parallel: written one by one
        // they cost more than the network round trip they follow.
        let stores: Vec<PackumentWriteItem> =
            self.handle.block_on(async move {
                let mut stores: Vec<PackumentWriteItem> = Vec::new();
                let req_pkgs: Vec<(String, Option<String>)> = to_revalidate
                    .iter()
                    .map(|(n, etag, _)| (n.clone(), etag.clone()))
                    .collect();
                let results = client_c
                    .get_package_metadata_full_conditional_concurrent(&req_pkgs)
                    .await;
                for ((name, stored_etag, cached_info), res) in
                    to_revalidate.into_iter().zip(results)
                {
                    let reg_url = client_c.registry_for_package(&name).as_str().to_string();
                    match res {
                        Ok(rnpm_registry::client::MetadataFetchResult::NotModified {
                            etag,
                            cache_metadata,
                        }) => {
                            let new_etag = etag.or(stored_etag);
                            let cache_meta = merge_packument_cache_metadata(
                                cache_metadata,
                                new_etag,
                                cached_info
                                    .as_ref()
                                    .and_then(|(entry, _)| entry.metadata.as_ref()),
                            );
                            if let Some((_, ref data)) = cached_info {
                                stores.push((
                                    reg_url.clone(),
                                    name.clone(),
                                    PackumentWriteData::Bytes(data.clone()),
                                    cache_meta,
                                ));
                                if let Ok(abbrev) =
                                    serde_json::from_slice::<AbbreviatedPackageMetadata>(data)
                                {
                                    let mut meta = self.solver_metadata(&abbrev);
                                    if let Some(ref lf) = lockfile_c {
                                        if let Some(lf_meta) =
                                            package_metadata_from_lockfile(&name, lf)
                                        {
                                            for (v, vm) in lf_meta.versions {
                                                meta.versions.entry(v).or_insert(vm);
                                            }
                                        }
                                    }
                                    if let Ok(mut locked) = reg_cache.lock() {
                                        locked.insert(name, meta);
                                    }
                                }
                            }
                        }
                        Ok(rnpm_registry::client::MetadataFetchResult::Fresh {
                            metadata: abbrev,
                            etag,
                            cache_metadata,
                        }) => {
                            let mut meta = self.solver_metadata(&abbrev);
                            if let Some(ref lf) = lockfile_c {
                                if let Some(lf_meta) = package_metadata_from_lockfile(&name, lf) {
                                    for (v, vm) in lf_meta.versions {
                                        meta.versions.entry(v).or_insert(vm);
                                    }
                                }
                            }
                            if let Ok(mut locked) = reg_cache.lock() {
                                locked.insert(name.clone(), meta);
                            }
                            full_fetched_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(name.clone());
                            let cache_meta =
                                merge_packument_cache_metadata(cache_metadata, etag, None);
                            stores.push((
                                reg_url.clone(),
                                name,
                                PackumentWriteData::Abbrev(abbrev),
                                cache_meta,
                            ));
                        }
                        Err(err) => {
                            debug!("Conditional fetch error for {name}: {err}");
                            if let Some((_, ref data)) = cached_info {
                                if let Ok(abbrev) =
                                    serde_json::from_slice::<AbbreviatedPackageMetadata>(data)
                                {
                                    let mut meta = self.solver_metadata(&abbrev);
                                    if let Some(ref lf) = lockfile_c {
                                        if let Some(lf_meta) =
                                            package_metadata_from_lockfile(&name, lf)
                                        {
                                            for (v, vm) in lf_meta.versions {
                                                meta.versions.entry(v).or_insert(vm);
                                            }
                                        }
                                    }
                                    if let Ok(mut locked) = reg_cache.lock() {
                                        locked.insert(name, meta);
                                    }
                                }
                            }
                        }
                    }
                }
                stores
            });
        self.enqueue_packument_writes(stores);
    }

    fn prefetch_tarball_hint(&self, version: &PackageVersionMetadata) {
        let Some(ref prefetched) = self.prefetched_tarballs else {
            return;
        };
        let Some(ref url) = version.dist_tarball else {
            return;
        };
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return;
        }
        if !self.target_platform.is_compatible(
            version.os.as_deref(),
            version.cpu.as_deref(),
            version.libc.as_deref(),
        ) {
            return;
        }
        let Some(ref integ_str) = version.dist_integrity else {
            return;
        };
        if integ_str.is_empty() {
            return;
        }
        let Ok(expected_integrity) = integ_str.parse::<Integrity>() else {
            return;
        };
        let mut guard = prefetched.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_SPECULATIVE_PREFETCHES || guard.contains_key(url) {
            return;
        }
        let Ok(memory_slot) = Arc::clone(&self.prefetch_memory_slots).try_acquire_owned() else {
            return;
        };
        let memory_slot = Arc::new(memory_slot);
        let url_owned = url.clone();
        let integ_owned = integ_str.clone();
        let pkg_name = version.name.clone();
        let client = self.client.clone();
        let io_sem = Arc::clone(&self.io_semaphore);
        let cache = self.cache.clone();
        let pack_store = Arc::clone(&self.pack_store);
        let write_sem = Arc::clone(&self.cache_write_sem);
        let pending_writes = Arc::clone(&self.pending_cache_writes);
        let sha512_hex = single_sha512_hex(&expected_integrity);
        let task_handle = self.handle.spawn(async move {
            let io_permit = io_sem.try_acquire_owned().map_err(|e| anyhow!("{e}"))?;
            let bytes = client
                .download_tarball_bytes_limited(&url_owned, MAX_SPECULATIVE_TARBALL_BYTES as u64)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            drop(io_permit);
            let bytes_arc = Arc::new(bytes);
            let bytes_for_decode = Arc::clone(&bytes_arc);
            let expected_for_decode = expected_integrity.clone();
            let stage_dir = cache.root().join("_stage");
            let stage_for_decode = stage_dir.clone();
            let decode_slot = Arc::clone(&memory_slot);
            let (decoded_arc, stage_base_v) = tokio::task::spawn_blocking(move || {
                let _decode_slot = decode_slot;
                expected_for_decode
                    .verify(&bytes_for_decode)
                    .map_err(|e| anyhow!("{e}"))?;
                let limits = rnpm_fs::TarLimits {
                    max_uncompressed_size: MAX_SPECULATIVE_DECODED_BYTES as u64,
                    max_entries: 1024,
                    ..Default::default()
                };
                let decoded = rnpm_cache::PackStore::decode_package_tarball_with_limits(
                    &bytes_for_decode,
                    &stage_for_decode,
                    &pkg_name,
                    limits,
                )
                .map_err(|e| anyhow!("{e}"))?;
                let stage_base_v = rnpm_fs::to_verbatim_path(&stage_for_decode);
                Ok::<_, anyhow::Error>((Arc::new(decoded), stage_base_v))
            })
            .await
            .map_err(|e| anyhow!("prefetch decode panicked: {e}"))??;

            let integ_for_disk = integ_owned.clone();
            let url_for_disk = url_owned.clone();
            let decoded_for_disk = Arc::clone(&decoded_arc);
            let blob_for_disk = Arc::clone(&bytes_arc);
            let write_slot = Arc::clone(&memory_slot);
            let w_handle = tokio::task::spawn(async move {
                let Ok(permit) = write_sem.acquire_owned().await else {
                    return;
                };
                let persisted = tokio::task::spawn_blocking(move || {
                    let _hold = (permit, write_slot);
                    let blob_result = if let Some(hex) = sha512_hex {
                        cache.put_verified_blob_and_index(
                            &url_for_disk,
                            &blob_for_disk,
                            &integ_for_disk,
                            &hex,
                        ).map(|_| ())
                    } else {
                        cache.put_with_integrity(
                            &url_for_disk,
                            &blob_for_disk,
                            Some(&expected_integrity),
                            None,
                        ).map(|_| ())
                    };
                    if let Err(error) = blob_result {
                        debug!(%error, "Could not persist speculative tarball");
                    }
                    // Match the writer's upper bound for its initial payload allocation.
                    // A small decoded payload can still become a large aligned pack.
                    let pack_bytes = decoded_for_disk.files.iter().fold(0usize, |size, file| {
                        size.saturating_add(file.data.len())
                            .saturating_add(rnpm_cache::pack_store::PACK_ALIGNMENT)
                    });
                    if pack_bytes > MAX_SPECULATIVE_PACK_BYTES {
                        return;
                    }
                    if let Err(error) = pack_store.put_decoded_package_uncached(
                        &integ_for_disk,
                        &stage_dir,
                        &decoded_for_disk,
                        false,
                    ) {
                        debug!(%error, "Could not persist speculative package pack");
                    }
                })
                .await;
                if let Err(error) = persisted {
                    debug!(%error, "Speculative package persistence did not finish");
                }
            });
            pending_writes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(w_handle);
            Ok(PrefetchedPackage {
                decoded: decoded_arc,
                stage_base_v,
                integrity: integ_owned,
                _memory_slot: memory_slot,
            })
        });
        guard.insert(url.clone(), task_handle);
    }
}

pub fn apply_npmrc_to_client_config(
    client_config: &mut RegistryClientConfig,
    npmrc: &rnpm_config::Npmrc,
) {
    if let Some(strict_val) = npmrc
        .settings
        .get("strict-ssl")
        .or_else(|| npmrc.settings.get("strict_ssl"))
    {
        let trimmed = strict_val.trim().to_ascii_lowercase();
        client_config.strict_ssl = !matches!(trimmed.as_str(), "false" | "0" | "no" | "off");
    }

    if let Some(proxy_val) = npmrc.settings.get("proxy") {
        client_config.proxy = Some(proxy_val.clone());
    }

    if let Some(https_val) = npmrc
        .settings
        .get("https-proxy")
        .or_else(|| npmrc.settings.get("https_proxy"))
    {
        client_config.https_proxy = Some(https_val.clone());
    }

    if let Some(http_val) = npmrc
        .settings
        .get("http-proxy")
        .or_else(|| npmrc.settings.get("http_proxy"))
    {
        client_config.http_proxy = Some(http_val.clone());
    }

    if let Some(no_proxy_val) = npmrc
        .settings
        .get("noproxy")
        .or_else(|| npmrc.settings.get("no-proxy"))
        .or_else(|| npmrc.settings.get("no_proxy"))
        .filter(|v| !v.is_empty())
    {
        client_config.no_proxy = Some(no_proxy_val.clone());
    }

    if let Some(ca_val) = npmrc.settings.get("ca") {
        client_config.ca = Some(ca_val.clone());
    }

    if let Some(cafile_val) = npmrc
        .settings
        .get("cafile")
        .or_else(|| npmrc.settings.get("ca_file"))
    {
        client_config.cafile = Some(PathBuf::from(cafile_val));
    }

    if let Some(cert_val) = npmrc.settings.get("cert") {
        client_config.cert = Some(cert_val.clone());
    }

    if let Some(certfile_val) = npmrc
        .settings
        .get("certfile")
        .or_else(|| npmrc.settings.get("cert_file"))
    {
        client_config.certfile = Some(PathBuf::from(certfile_val));
    }

    if let Some(key_val) = npmrc.settings.get("key") {
        client_config.key = Some(key_val.clone());
    }

    if let Some(keyfile_val) = npmrc
        .settings
        .get("keyfile")
        .or_else(|| npmrc.settings.get("key_file"))
    {
        client_config.keyfile = Some(PathBuf::from(keyfile_val));
    }

    for entry in npmrc.scoped_tls_entries() {
        client_config.add_scoped_tls(
            entry.prefix,
            rnpm_registry::ScopedTlsConfig {
                cert: entry.cert,
                key: entry.key,
                certfile: entry.certfile.map(PathBuf::from),
                keyfile: entry.keyfile.map(PathBuf::from),
            },
        );
    }

    let timeout_ms = npmrc
        .settings
        .get("fetch-timeout")
        .or_else(|| npmrc.settings.get("fetch_timeout"))
        .or_else(|| npmrc.settings.get("timeout"))
        .and_then(|val_str| val_str.trim().parse::<u64>().ok());
    // npm's fetch-timeout defaults to 5 minutes. A shorter cap on the whole
    // request kills large packuments sharing a slow link, and their retries
    // saturate it again: antd's ~180 full packuments never finished at 30s.
    let timeout = std::time::Duration::from_millis(timeout_ms.unwrap_or(300_000));
    client_config.timeout = timeout;
    // make-fetch-happen only gives up on a stalled body after fetch-timeout
    // (default 5 minutes); a short idle cutoff fails large tarballs under load.
    client_config.chunk_idle_timeout = timeout;

    let connect_timeout_ms = npmrc
        .settings
        .get("connect-timeout")
        .or_else(|| npmrc.settings.get("connect_timeout"))
        .and_then(|val_str| val_str.trim().parse::<u64>().ok());
    if let Some(ms) = connect_timeout_ms {
        client_config.connect_timeout = std::time::Duration::from_millis(ms);
    }

    if let Some(retries_val) = npmrc
        .settings
        .get("fetch-retries")
        .or_else(|| npmrc.settings.get("fetch_retries"))
        .or_else(|| npmrc.settings.get("retries"))
    {
        if let Ok(retries) = retries_val.trim().parse::<usize>() {
            client_config.max_retries = retries;
        }
    }

    if let Some(factor_val) = npmrc
        .settings
        .get("fetch-retry-factor")
        .or_else(|| npmrc.settings.get("fetch_retry_factor"))
        .or_else(|| npmrc.settings.get("retry-factor"))
        .or_else(|| npmrc.settings.get("retry_factor"))
    {
        if let Ok(factor) = factor_val.trim().parse::<f64>() {
            client_config.retry_factor = factor;
        }
    }

    if let Some(mintimeout_val) = npmrc
        .settings
        .get("fetch-retry-mintimeout")
        .or_else(|| npmrc.settings.get("fetch_retry_mintimeout"))
        .or_else(|| npmrc.settings.get("fetch-retry-min-timeout"))
        .or_else(|| npmrc.settings.get("fetch_retry_min_timeout"))
        .or_else(|| npmrc.settings.get("retry-mintimeout"))
        .or_else(|| npmrc.settings.get("retry_mintimeout"))
    {
        if let Ok(ms) = mintimeout_val.trim().parse::<u64>() {
            client_config.initial_retry_backoff = std::time::Duration::from_millis(ms);
        }
    }

    if let Some(maxtimeout_val) = npmrc
        .settings
        .get("fetch-retry-maxtimeout")
        .or_else(|| npmrc.settings.get("fetch_retry_maxtimeout"))
        .or_else(|| npmrc.settings.get("fetch-retry-max-timeout"))
        .or_else(|| npmrc.settings.get("fetch_retry_max_timeout"))
        .or_else(|| npmrc.settings.get("retry-maxtimeout"))
        .or_else(|| npmrc.settings.get("retry_maxtimeout"))
    {
        if let Ok(ms) = maxtimeout_val.trim().parse::<u64>() {
            client_config.max_retry_backoff = std::time::Duration::from_millis(ms);
        }
    }

    if let Some(sockets_val) = npmrc
        .settings
        .get("maxsockets")
        .or_else(|| npmrc.settings.get("max_sockets"))
        .or_else(|| npmrc.settings.get("max-sockets"))
        .or_else(|| npmrc.settings.get("concurrency"))
    {
        if let Ok(sockets) = sockets_val.trim().parse::<usize>() {
            client_config.maxsockets = Some(sockets);
            if sockets > 0 {
                client_config.max_concurrent_requests = sockets;
                client_config.pool_max_idle_per_host = sockets;
            }
        }
    }
}

/// Applies npm configuration keys from `rnpm_config::Config` to a `RegistryClientConfig`.
pub fn apply_config_to_client_config(
    client_config: &mut RegistryClientConfig,
    config: &rnpm_config::Config,
) {
    apply_npmrc_to_client_config(client_config, &config.npmrc);
}

/// Helper to link a workspace member into node_modules/<pkg-name> using directory junctions (Windows) or symlinks (Unix).
pub fn link_workspace_member(node_modules_dir: &Path, member: &WorkspaceMember) -> Result<()> {
    let link_path = node_modules_dir.join(&member.name);
    if let Some(parent) = link_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    if link_path.exists() || rnpm_fs::is_junction(&link_path).unwrap_or(false) {
        let _ = rnpm_fs::remove_junction(&link_path);
        if link_path.exists() && !rnpm_fs::is_junction(&link_path).unwrap_or(false) {
            let _ = rnpm_fs::remove_dir_all_safe(&link_path);
        }
    }

    rnpm_fs::create_junction(&link_path, &member.path).map_err(|e| {
        anyhow!(
            "Failed to link workspace package '{}' at '{}' -> '{}': {e}",
            member.name,
            link_path.display(),
            member.path.display()
        )
    })?;

    Ok(())
}

fn lifecycle_node_for_manifest(
    target_path: &Path,
    pkg_key: &str,
    resolved_url: &str,
    declared_dependencies: &[String],
    is_optional: bool,
    pkg_manifest: Manifest,
) -> Option<LifecyclePackageNode> {
    let is_file_archive = resolved_url.starts_with("file:");
    let source = if is_file_archive {
        PackageSource::LocalTarball
    } else {
        PackageSource::Registry
    };
    let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
        || pkg_manifest.scripts.contains_key("install")
        || pkg_manifest.scripts.contains_key("postinstall")
        || (source.runs_prepare() && pkg_manifest.scripts.contains_key("prepare"));

    if has_scripts {
        let deps = if !declared_dependencies.is_empty() {
            declared_dependencies.to_vec()
        } else {
            pkg_manifest.dependencies.keys().cloned().collect()
        };
        Some(LifecyclePackageNode {
            package_path: pkg_key.to_string(),
            disk_path: target_path.to_path_buf(),
            manifest: pkg_manifest,
            source,
            dependencies: deps,
            optional: is_optional,
        })
    } else {
        None
    }
}

fn process_installed_pkg_manifest_without_bins(
    target_path: &Path,
    pkg_key: &str,
    resolved_url: &str,
    declared_dependencies: &[String],
    is_optional: bool,
) -> Option<LifecyclePackageNode> {
    let pkg_manifest = Manifest::from_file_readonly(target_path.join("package.json")).ok()?;
    lifecycle_node_for_manifest(
        target_path,
        pkg_key,
        resolved_url,
        declared_dependencies,
        is_optional,
        pkg_manifest,
    )
}

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub project_dir: PathBuf,
    pub init_cwd: Option<PathBuf>,
    pub registry_url: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub offline: bool,
    pub prefer_offline: bool,
    /// `--prefer-online`: revalidate every cached packument and tarball.
    pub prefer_online: bool,
    /// `--prefer-dedupe`: prefer to deduplicate rather than get newest versions.
    pub prefer_dedupe: bool,
    /// `--install-links`: pack and copy external `file:` directories.
    pub install_links: bool,
    pub force: bool,
    pub ignore_scripts: bool,
    pub foreground_scripts: bool,
    pub strict_sandbox: bool,
    pub save_dev: bool,
    pub save_exact: bool,
    pub save_prefix: Option<String>,
    pub save_prod: bool,
    pub save_optional: bool,
    pub save_peer: bool,
    pub save_bundle: bool,
    pub no_save: bool,
    pub skip_manifest_save: bool,
    pub package_lock_only: bool,
    pub packages: Vec<String>,
    pub omit_dev: bool,
    pub omit_optional: bool,
    pub omit_peer: bool,
    pub legacy_peer_deps: bool,
    pub strict_peer_deps: bool,
    pub is_global: bool,
    pub include: Vec<String>,
    pub package_lock: bool,
    pub no_package_lock: bool,
    pub dry_run: bool,
    pub silent: bool,
    pub os: Option<String>,
    pub cpu: Option<String>,
    pub libc: Option<String>,
    pub audit: bool,
    pub fund: bool,
    pub workspace_root: bool,
    pub workspace: Vec<String>,
    pub workspaces: bool,
    /// Public package-lock serialization version (1, 2, or 3). Hidden lockfiles remain v3.
    /// If None, inferred from existing lockfile (preserving v2, upgrading v1 to v3, defaulting to v3).
    pub lockfile_version: Option<u32>,
    /// Format package-lock.json as human readable file (default true; false produces compact single-line JSON).
    pub format_package_lock: Option<bool>,
    /// High-resolution phase instrumentation and timing output.
    pub timing: bool,
    /// Installation layout strategy: hoisted (default), linked, or nested.
    pub install_strategy: InstallStrategy,
    /// Optional custom global store directory override.
    pub store_dir: Option<PathBuf>,
    /// Whether background trash deletions run detached without blocking command exit (default: true).
    pub detached_trash: bool,
    /// Whether to wait for all background trash deletions to complete before command exit (default: false).
    pub wait_for_trash: bool,
    /// Unlocked packages that must be re-resolved to newer versions rather than locked to lockfile.
    pub unlocked_packages: std::collections::HashSet<String>,
    /// Vulnerability constraints to avoid when selecting versions during audit fix.
    pub vulnerability_constraints: std::collections::HashMap<String, Vec<rnpm_core::semver::Range>>,
    /// Whether to create binary shims in `.bin` directories (default: true).
    pub bin_links: bool,
    /// Recursion guard: list of canonical git dependency paths already being prepared.
    pub git_no_prepare: Vec<String>,
    /// Recursion guard: current depth of git dependency preparation.
    pub git_prepare_depth: usize,
    /// Override for source policy (e.g. inherited from outer install during git dependency prepare).
    pub source_policy_override: Option<policy::SourcePolicy>,
    /// When true, force all dependencies (including manifest deps) to be treated as non-root dependencies.
    pub force_non_root_policy: bool,
    /// Override for before cutoff timestamp (inherited from outer install).
    pub before_cutoff: Option<i64>,
    /// Package names / glob patterns exempt from the release-age filter (inherited from outer install).
    pub min_release_age_exclude: Vec<String>,
    /// Override for resolved config (e.g. inherited from outer install during git dependency prepare).
    pub config_override: Option<rnpm_config::Config>,
    /// Pre-config raw CLI flags fingerprint for pre-`Config::load` sidecar matching.
    pub cli_flags_fingerprint: Option<[u8; 32]>,
}

impl InstallOptions {
    /// Converts these install options to git materialization options.
    pub fn git_materialize_options(&self) -> crate::git::GitMaterializeOptions {
        crate::git::GitMaterializeOptions {
            ignore_scripts: self.ignore_scripts,
            foreground_scripts: self.foreground_scripts,
            registry_url: self.registry_url.clone(),
            cache_dir: self.cache_dir.clone(),
            offline: self.offline,
            prefer_offline: self.prefer_offline,
            prefer_online: self.prefer_online,
            strict_sandbox: self.strict_sandbox,
            git_no_prepare: self.git_no_prepare.clone(),
            git_prepare_depth: self.git_prepare_depth,
            source_policy_override: self.source_policy_override.clone(),
            force_non_root_policy: self.force_non_root_policy,
            before_cutoff: self.before_cutoff,
            min_release_age_exclude: self.min_release_age_exclude.clone(),
            config_override: self.config_override.clone(),
        }
    }

    /// Evaluates if package-lock reading and writing is enabled.
    pub fn package_lock_enabled(&self) -> bool {
        self.package_lock && !self.no_package_lock
    }

    /// Evaluates target platform using CLI overrides for os, cpu, and libc if provided.
    pub fn platform(&self) -> Platform {
        let mut p = Platform::current();
        if let Some(ref os) = self.os {
            p.os = os.clone();
        }
        if let Some(ref cpu) = self.cpu {
            p.cpu = cpu.clone();
        }
        if let Some(ref libc) = self.libc {
            p.libc = Some(libc.clone());
        }
        p
    }

    /// Evaluates effective lockfile version to write (1, 2, or 3).
    ///
    /// - If explicitly set via CLI or config, uses that version.
    /// - Otherwise, if an existing package-lock.json / npm-shrinkwrap.json has lockfileVersion == 2, preserves version 2.
    /// - Otherwise defaults to version 3.
    pub fn effective_lockfile_version(&self) -> u32 {
        if let Some(v) = self.lockfile_version {
            return v;
        }
        let (lockfile_path, _) = resolve_lockfile_path(&self.project_dir);
        if lockfile_path.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&lockfile_path) {
                if let Some(version) = detect_lockfile_version(&raw) {
                    if version == 2 {
                        return 2;
                    }
                }
            }
        }
        3
    }

    /// Evaluates effective format-package-lock setting (default true).
    pub fn effective_format_package_lock(&self) -> bool {
        self.format_package_lock.unwrap_or(true)
    }
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            project_dir: PathBuf::from("."),
            init_cwd: None,
            registry_url: None,
            cache_dir: None,
            offline: false,
            prefer_offline: false,
            prefer_online: false,
            prefer_dedupe: false,
            install_links: false,
            force: false,
            ignore_scripts: false,
            foreground_scripts: false,
            strict_sandbox: false,
            save_dev: false,
            save_exact: false,
            save_prefix: None,
            save_prod: false,
            save_optional: false,
            save_peer: false,
            save_bundle: false,
            no_save: false,
            skip_manifest_save: false,
            package_lock_only: false,
            packages: Vec::new(),
            omit_dev: false,
            omit_optional: false,
            omit_peer: false,
            legacy_peer_deps: false,
            strict_peer_deps: false,
            is_global: false,
            include: Vec::new(),
            package_lock: true,
            no_package_lock: false,
            dry_run: false,
            silent: false,
            os: None,
            cpu: None,
            libc: None,
            audit: true,
            fund: true,
            workspace_root: false,
            workspace: Vec::new(),
            workspaces: false,
            lockfile_version: None,
            format_package_lock: None,
            timing: false,
            install_strategy: InstallStrategy::Hoisted,
            store_dir: None,
            detached_trash: true,
            wait_for_trash: false,
            unlocked_packages: std::collections::HashSet::new(),
            vulnerability_constraints: std::collections::HashMap::new(),
            bin_links: true,
            git_no_prepare: Vec::new(),
            git_prepare_depth: 0,
            source_policy_override: None,
            force_non_root_policy: false,
            before_cutoff: None,
            min_release_age_exclude: Vec::new(),
            config_override: None,
            cli_flags_fingerprint: None,
        }
    }
}

/// Result of an installation run.
#[derive(Debug, Clone)]
pub struct InstallSummary {
    pub packages_installed: usize,
    /// What npm reify-output reports; None when no reify diff was computed.
    pub reify: Option<ReifyReport>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub lockfile_path: PathBuf,
    pub timing: Option<TimingMetrics>,
    /// Exact count of top-level packages declaring `funding` when already computed in-memory or cached.
    pub funding_count: Option<usize>,
}

fn parse_stored_fingerprint(stored: &str) -> (&str, Option<usize>, Option<Option<Vec<String>>>) {
    let mut parts = stored.split('|');
    let base_fp = parts.next().unwrap_or(stored);
    let mut funding = None;
    let mut script_locs = None;
    for part in parts {
        if let Some(n) = part.strip_prefix("f=").and_then(|s| s.parse::<usize>().ok()) {
            funding = Some(n);
        } else if let Some(s) = part.strip_prefix("s=") {
            script_locs = Some(match s {
                "0" => Some(Vec::new()),
                "*" => None,
                other => Some(
                    other
                        .split(',')
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect(),
                ),
            });
        }
    }
    (base_fp, funding, script_locs)
}

fn format_stored_fingerprint(
    base_fp: &str,
    funding: Option<usize>,
    script_locs: Option<&[String]>,
) -> String {
    let mut out = base_fp.to_string();
    if let Some(n) = funding {
        out.push_str(&format!("|f={n}"));
    }
    if let Some(locs) = script_locs {
        if locs.is_empty() {
            out.push_str("|s=0");
        } else if locs.len() <= 16
            && locs.iter().all(|l| !l.contains('|') && !l.contains(','))
        {
            out.push_str("|s=");
            out.push_str(&locs.join(","));
        } else {
            out.push_str("|s=*");
        }
    }
    out
}

fn is_top_level_nm_pkg(loc: &str) -> bool {
    let Some(rest) = loc.strip_prefix("node_modules/") else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('.')
        && if rest.starts_with('@') {
            rest.split('/').count() == 2 && !rest.ends_with('/')
        } else {
            !rest.contains('/')
        }
}

fn bytes_has_funding_field(bytes: &[u8]) -> bool {
    #[derive(Default)]
    struct Present(bool);
    impl<'de> serde::Deserialize<'de> for Present {
        fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            serde::de::IgnoredAny::deserialize(deserializer)?;
            Ok(Present(true))
        }
    }
    #[derive(serde::Deserialize)]
    struct FundingProbe {
        #[serde(default)]
        funding: Present,
    }
    if !bytes.windows(9).any(|w| w == b"\"funding\"") && !bytes.windows(2).any(|w| w == b"\\u") {
        return false;
    }
    let json_bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    serde_json::from_slice::<FundingProbe>(json_bytes).is_ok_and(|probe| probe.funding.0)
}

fn root_has_install_hooks(manifest: &Manifest) -> bool {
    const ROOT_HOOKS: [&str; 7] = [
        "preinstall",
        "install",
        "postinstall",
        "prepublish",
        "preprepare",
        "prepare",
        "postprepare",
    ];
    ROOT_HOOKS
        .iter()
        .any(|h| manifest.scripts.get(*h).is_some_and(|cmd| !cmd.is_empty()))
}

fn spawn_populate_cas_from_installed(
    pack_store: Arc<PackStore>,
    loc_base_dir: PathBuf,
    pkgs: Vec<(String, String)>,
) {
    if pkgs.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let mut cas_copy_list = Vec::new();
        for (loc, integrity_str) in pkgs {
            if let Ok(Some(pack)) = pack_store.get_package_pack(&integrity_str) {
                for entry in &pack.index.files {
                    if let Some(ref cas_path) = entry.cas_path {
                        if !cas_path.metadata().is_ok_and(|m| m.len() == entry.size) {
                            cas_copy_list.push((
                                loc_base_dir.join(&loc).join(&entry.path),
                                cas_path.clone(),
                            ));
                        }
                    }
                }
            }
        }
        if !cas_copy_list.is_empty() {
            pack_store.populate_cas_from_installed(&cas_copy_list);
        }
    });
}

fn manifest_has_warnable_scripts(manifest: &Manifest, pkg_is_registry: bool) -> bool {
    manifest.scripts.contains_key("preinstall")
        || manifest.scripts.contains_key("install")
        || manifest.scripts.contains_key("postinstall")
        || (!pkg_is_registry && manifest.scripts.contains_key("prepare"))
}

fn compute_top_level_funding_count(
    options: &InstallOptions,
    lockfile: &LockfileV3,
    loc_base_dir: &Path,
    platform_skipped: Option<&HashSet<String>>,
    checked_funding_pkgs: &HashMap<String, bool>,
    in_memory_manifests: &HashMap<String, Manifest>,
) -> usize {
    let mut count = 0usize;
    for (pkg_key, pkg_info) in &lockfile.packages {
        if !is_top_level_nm_pkg(pkg_key) {
            continue;
        }
        if platform_skipped.is_some_and(|s| s.contains(pkg_key)) {
            continue;
        }
        if lockfile_entry_omitted(options, lockfile, pkg_key, pkg_info) {
            continue;
        }
        if let Some(&has_funding) = checked_funding_pkgs.get(pkg_key) {
            if has_funding {
                count += 1;
            }
        } else if let Some(m) = in_memory_manifests.get(pkg_key) {
            if m.extra.contains_key("funding") {
                count += 1;
            }
        } else if std::fs::read(loc_base_dir.join(pkg_key).join("package.json"))
            .is_ok_and(|b| bytes_has_funding_field(&b))
        {
            count += 1;
        }
    }
    count
}

fn has_unsatisfied_peer_dependency(graph: &DependencyGraph) -> bool {
    use rnpm_solver::graph::DependencyType;
    for edge in &graph.edges {
        if !matches!(
            edge.dep_type,
            DependencyType::Peer | DependencyType::PeerOptional
        ) {
            continue;
        }
        let Some(current) = graph.nodes.get(&edge.to_location) else {
            continue;
        };
        let Ok(spec) =
            rnpm_solver::aliases::DependencySpec::parse(&edge.install_name, &edge.spec)
        else {
            continue;
        };
        if !rnpm_solver::hoisting::node_satisfies_target(current, &spec.target) {
            return true;
        }
    }
    false
}

/// npm's reify diff for an ideal lockfile, treating omitted and
/// platform-incompatible optional nodes as inert, as arborist does.
fn reify_report_for(
    options: &InstallOptions,
    ideal: &LockfileV3,
    actual: &BTreeMap<String, LockfilePackage>,
    include: Option<&HashSet<String>>,
    ideal_rank: Option<&HashMap<String, usize>>,
) -> ReifyReport {
    let platform = options.platform();
    // Packages only an incompatible optional package needs are skipped with
    // it, so they are not added either (npm counts the nodes it reifies).
    let platform_skipped = lockfile_platform_skipped_packages(ideal, &platform);
    reify_report::compute(
        &ideal.packages,
        actual,
        ideal_rank,
        |key, p| {
            if lockfile_entry_omitted(options, ideal, key, p) || platform_skipped.contains(key) {
                return true;
            }
            // A link is omitted with its target.
            let p = match p.resolved.as_deref() {
                Some(target) if p.link == Some(true) && !target.is_empty() => {
                    ideal.packages.get(target).unwrap_or(p)
                }
                _ => p,
            };
            let dev = p.dev == Some(true);
            let optional = p.optional == Some(true);
            let dev_optional = p.dev_optional == Some(true);
            let omitted = (dev && options.omit_dev)
                || (optional && options.omit_optional)
                || (dev_optional && options.omit_dev && options.omit_optional)
                || (p.peer == Some(true) && options.omit_peer);
            omitted
                || ((optional || dev_optional)
                    && !rnpm_solver::is_platform_compatible(
                        &platform,
                        p.os.as_deref(),
                        p.cpu.as_deref(),
                        p.libc.as_deref(),
                    ))
        },
        |loc| include.is_none_or(|set| set.contains(loc)),
    )
}

fn peer_graph_from_lockfile(lockfile: &LockfileV3, manifest: &Manifest) -> DependencyGraph {
    let mut lockfile = std::borrow::Cow::Borrowed(lockfile);
    if !lockfile.packages.contains_key("") {
        lockfile.to_mut().packages.insert(
            String::new(),
            LockfilePackage {
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                dependencies: Some(manifest.dependencies.clone()),
                dev_dependencies: Some(manifest.dev_dependencies.clone()),
                optional_dependencies: Some(manifest.optional_dependencies.clone()),
                ..Default::default()
            },
        );
    }
    let mut graph = DependencyGraph::from_lockfile_v3(&lockfile);
    // Link lock entries carry only a target path. npm checks a link's target
    // package version when validating peers, including links back to ".".
    for (location, package) in &lockfile.packages {
        let Some(target) = package
            .resolved
            .as_deref()
            .filter(|_| package.link == Some(true))
        else {
            continue;
        };
        let target = if target == "." {
            ""
        } else {
            target.strip_prefix("./").unwrap_or(target)
        };
        let identity = graph.nodes.get(target).map(|node| {
            (
                node.name.clone(),
                node.version.clone(),
                node.parsed_version.clone(),
            )
        });
        if let (Some((name, version, parsed_version)), Some(node)) =
            (identity, graph.nodes.get_mut(location))
        {
            node.name = name;
            node.version = version;
            node.parsed_version = parsed_version;
        }
    }
    if let Ok(overrides) = rnpm_solver::Overrides::from_manifest(manifest) {
        for edge in &mut graph.edges {
            let mut ancestors = Vec::new();
            for scope in rnpm_solver::hoisting::iter_ancestor_scopes(&edge.from_location) {
                if let Some(n) = graph.nodes.get(scope) {
                    ancestors.push(n.name.clone());
                } else if scope.is_empty() {
                    ancestors.push(manifest.name.clone().unwrap_or_default());
                }
            }
            ancestors.reverse();
            if let Ok(Some(spec)) =
                overrides.resolve_override_strings(&edge.install_name, &edge.spec, &ancestors)
            {
                edge.spec = spec;
            }
        }
    }
    graph
}

fn retain_not_omitted(options: &InstallOptions, lockfile: &mut LockfileV3) {
    if !options.omit_dev && !options.omit_optional && !options.omit_peer {
        return;
    }
    let orig = lockfile.clone();
    lockfile.packages.retain(|key, info| {
        key.is_empty() || !lockfile_entry_omitted(options, &orig, key, info)
    });
}

/// The lockfile location `name` resolves to from `from`, walking up the
/// node_modules scopes as Node#resolve does.
fn lockfile_resolves_to<'l>(lockfile: &'l LockfileV3, from: &str, name: &str) -> Option<&'l str> {
    let mut key_buf = String::with_capacity(from.len() + name.len() + 16);
    resolve_lockfile_dependency_path_borrowed(lockfile, from, name, &mut key_buf)
        .map(|(loc, _)| loc)
}

/// Whether a lockfile entry arrives inside another package's tarball. Its
/// bundler is the nearest ancestor that is not itself bundled (Node#getBundler);
/// when that is the root or a workspace folder, npm installs it normally.
fn bundled_in_tarball(lockfile: &LockfileV3, key: &str, info: &LockfilePackage) -> bool {
    if info.in_bundle != Some(true) {
        return false;
    }
    let mut location = key;
    while let Some((parent, _)) = location.rsplit_once("/node_modules/") {
        if !parent.contains("node_modules/") {
            return false;
        }
        match lockfile.packages.get(parent) {
            Some(owner) if owner.in_bundle == Some(true) => location = parent,
            Some(_) => return true,
            None => return false,
        }
    }
    false
}

/// Node.shouldOmit from arborist, over lockfile flags.
fn lockfile_entry_omitted(
    options: &InstallOptions,
    lockfile: &LockfileV3,
    key: &str,
    info: &LockfilePackage,
) -> bool {
    // A link entry carries no flags: a link and its target are one node to
    // calc-dep-flags, so the target's entry decides.
    let info = match info.resolved.as_deref() {
        Some(target) if info.link == Some(true) && !target.is_empty() => {
            lockfile.packages.get(target).unwrap_or(info)
        }
        _ => info,
    };
    let dev_optional = info.dev_optional.unwrap_or(false);
    // A package's link to itself (`"name": "."`) targets the root, which has
    // no flags; npm derives them from the edges reaching the link. It is dev
    // only when the root's devDependency is the only way in.
    let self_link_dev = info.link == Some(true)
        && info.resolved.as_deref() == Some("")
        && key.strip_prefix("node_modules/").is_some_and(|name| {
            let has = |deps: &Option<BTreeMap<String, String>>| {
                deps.as_ref().is_some_and(|d| d.contains_key(name))
            };
            lockfile.packages.get("").is_some_and(|root| {
                has(&root.dev_dependencies)
                    && !has(&root.dependencies)
                    && !has(&root.optional_dependencies)
            }) && !lockfile.packages.iter().any(|(location, entry)| {
                !location.is_empty()
                    && entry.dev != Some(true)
                    && (has(&entry.dependencies)
                        || has(&entry.optional_dependencies)
                        || has(&entry.peer_dependencies))
                    && lockfile_resolves_to(lockfile, location, name) == Some(key)
            })
        });
    let is_dev = info.dev.unwrap_or(false) || self_link_dev;
    let is_optional = info.is_effective_optional() || info.is_peer_optional();
    let is_peer = info.peer.unwrap_or(false) || info.peer_optional.unwrap_or(false);

    (options.omit_dev && is_dev && !dev_optional)
        || (options.omit_optional && is_optional && !dev_optional)
        || (options.omit_dev && options.omit_optional && dev_optional)
        || (options.omit_peer && is_peer)
}

fn is_file_or_local_spec(spec: &str) -> bool {
    let s = spec.trim();
    if s.starts_with("file:") {
        return true;
    }
    match PackageTarget::parse(s) {
        Ok(PackageTarget::File(_)) => true,
        Ok(PackageTarget::Alias { ref target, .. }) => {
            matches!(**target, PackageTarget::File(_))
        }
        _ => false,
    }
}

pub fn lockfile_node_satisfies_spec(
    lockfile: &LockfileV3,
    dep_name: &str,
    pkg: &LockfilePackage,
    spec: &str,
) -> bool {
    if pkg.link == Some(true) {
        if is_file_or_local_spec(spec) {
            // For file/local path specs, match against the link node directly.
            // Do NOT dereference to target_pkg, otherwise a mismatched file:./other
            // would be falsely accepted.
            return LockfileV3::package_satisfies_spec(dep_name, pkg, spec);
        }

        // Parse target to determine whether this spec is allowed to dereference a link node.
        // ONLY dereference for semver/version/range/tag/workspace specs, or an Alias pointing to them.
        // Never dereference for git specs, remote URLs, or file/bare path specs!
        let parsed_target = PackageSpec::parse_dependency(dep_name, spec)
            .map(|s| s.target)
            .or_else(|_| PackageTarget::parse(spec));

        let (can_dereference, maybe_alias_name) = match parsed_target {
            Ok(
                PackageTarget::Range(_)
                | PackageTarget::Version(_)
                | PackageTarget::Tag(_)
                | PackageTarget::Workspace(_),
            ) => (true, None),
            Ok(PackageTarget::Alias { ref name, ref target }) => {
                if matches!(
                    **target,
                    PackageTarget::Range(_) | PackageTarget::Version(_) | PackageTarget::Tag(_)
                ) {
                    (true, Some(name.clone()))
                } else {
                    (false, None)
                }
            }
            _ => (false, None),
        };

        if !can_dereference {
            // A local link cannot satisfy a remote git, tarball, or arbitrary non-semver spec.
            return false;
        }

        // Follow link chains safely with a bounded loop (up to 8 hops) and cycle detection.
        let mut current_pkg = pkg;
        let mut hops = 0;
        let mut visited = HashSet::new();

        let final_target_pkg = loop {
            if hops >= 8 {
                return false;
            }
            hops += 1;

            let Some(target_raw) = current_pkg.resolved.as_deref() else {
                return false;
            };
            let norm_target = target_raw.replace('\\', "/");
            let target_clean = norm_target
                .strip_prefix("file:")
                .unwrap_or(&norm_target)
                .trim_end_matches('/');
            let target_key =
                if target_clean == "." || target_clean == "./" || target_clean.is_empty() {
                    ""
                } else {
                    target_clean.strip_prefix("./").unwrap_or(target_clean)
                };

            if !visited.insert(target_key.to_string()) {
                return false; // cycle detected
            }

            let target_pkg = lockfile
                .packages
                .get(target_key)
                .or_else(|| lockfile.packages.get(&target_key.replace('/', "\\")));

            let Some(target_pkg) = target_pkg else {
                return false; // broken link: target package missing from lockfile
            };

            if target_pkg.link == Some(true) {
                current_pkg = target_pkg;
            } else {
                break target_pkg;
            }
        };

        if let Some(ref alias_name) = maybe_alias_name {
            if final_target_pkg.name.as_deref() != Some(alias_name.as_str()) {
                return false;
            }
        }

        return LockfileV3::package_satisfies_spec(dep_name, final_target_pkg, spec);
    }

    LockfileV3::package_satisfies_spec(dep_name, pkg, spec)
}

/// Result of an update run.
#[derive(Debug, Clone)]
pub struct UpdateSummary {
    pub packages_updated: usize,
    pub updated_packages: Vec<String>,
    pub old_versions: HashMap<String, String>,
    pub new_versions: HashMap<String, String>,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub lockfile_path: PathBuf,
}

/// Resolved node in dependency graph.
#[derive(Debug, Clone)]
pub struct ResolvedNode {
    pub name: String,
    pub version: String,
    pub resolved_url: String,
    pub integrity: String,
    pub dependencies: BTreeMap<String, String>,
    pub optional_dependencies: BTreeMap<String, String>,
    pub optional: bool,
    pub skipped: bool,
    pub os: Vec<String>,
    pub cpu: Vec<String>,
    pub libc: Vec<String>,
    pub is_file_dir: bool,
    pub is_file_archive: bool,
    pub local_path: Option<PathBuf>,
}

/// Helper to compute normalized POSIX relative path from one directory to another.
fn is_directory_dependency(path: &Path) -> bool {
    let spec = path.to_string_lossy();
    !path.is_file()
        && ![".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|suffix| spec.ends_with(suffix))
}

/// `--install-links`: arborist packs a `file:` directory outside the project
/// and installs the packed files as a real folder; one inside the project
/// (`clean_rel` not climbing out) stays a link.
fn installs_as_copy(install_links: bool, clean_rel: &str) -> bool {
    install_links && (clean_rel == ".." || clean_rel.starts_with("../"))
}

/// Copies the files `npm pack` would include from `src` into `dest`.
fn copy_packed_directory(src: &Path, dest: &Path) -> Result<()> {
    let manifest = Manifest::from_file_readonly(src.join("package.json"))
        .with_context(|| format!("Failed to read {}", src.join("package.json").display()))?;
    let files = rnpm_fs::collect_pack_files(src, &manifest)
        .map_err(|e| anyhow!("Failed to list files to pack in {}: {e}", src.display()))?;
    for (rel, from) in files {
        let to = dest.join(&rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&from, &to)
            .with_context(|| format!("Failed to copy {} to {}", from.display(), to.display()))?;
    }
    Ok(())
}

/// The lock entry of a packed `file:` directory: the target's fields under
/// the node's own location, resolved to the `file:` spec.
fn packed_directory_entry(
    abs_file: &Path,
    clean_rel: &str,
    node: &rnpm_solver::graph::Node,
) -> LockfilePackage {
    LockfilePackage {
        resolved: Some(format!("file:{clean_rel}")),
        name: None,
        ..directory_target_entry(abs_file, clean_rel, node)
    }
}

/// The lockfile location a `file:` directory link points at, as npm writes it:
/// relative, forward slashes, and `""` for the project root itself.
fn link_target_rel(rel_file: &str) -> String {
    let cleaned = path_clean::clean(rel_file)
        .to_string_lossy()
        .replace('\\', "/");
    if cleaned == "." {
        String::new()
    } else {
        cleaned
    }
}

/// Lockfile entry for the target of a `file:` directory link, shaped like
/// Arborist's: `name` only when it differs from the folder name, and
/// `hasInstallScript` when the package declares install-time scripts.
fn directory_target_entry(
    dir: &Path,
    location: &str,
    node: &rnpm_solver::graph::Node,
) -> LockfilePackage {
    let folder = location.rsplit('/').next().unwrap_or(location);
    // The target carries the flags of the node that links to it, even when
    // its folder (and so its package.json) is missing.
    let flags = LockfilePackage {
        dev: node.flags.dev.then_some(true),
        optional: node.flags.optional.then_some(true),
        dev_optional: (node.flags.dev_optional && !node.flags.dev && !node.flags.optional)
            .then_some(true),
        ..Default::default()
    };
    let manifest = Manifest::from_file_readonly(dir.join("package.json")).ok();
    if manifest.is_none() {
        return flags;
    }
    let has_install_script = manifest.as_ref().is_some_and(|m| {
        ["preinstall", "install", "postinstall"]
            .iter()
            .any(|s| m.scripts.contains_key(*s))
    }) || dir.join("binding.gyp").is_file();
    LockfilePackage {
        name: (node.name != folder).then(|| node.name.clone()),
        version: Some(node.version.clone()),
        has_install_script: has_install_script.then_some(true),
        dependencies: (!node.dependencies.is_empty()).then(|| node.dependencies.clone()),
        ..flags
    }
}

/// npm 11.20 usage error for `npm ci` without a lockfile (from npm itself).
pub const CI_NO_LOCKFILE_USAGE: &str = "\nThe `npm ci` command can only install with an existing package-lock.json or\nnpm-shrinkwrap.json with lockfileVersion >= 1. Run an install with npm@5 or\nlater to generate a package-lock.json file, then try again.\n\nClean install a project\n\nUsage:\nnpm ci\n\nOptions:\n[--install-strategy <hoisted|nested|shallow|linked>] [--legacy-bundling]\n[--global-style] [--omit <dev|optional|peer> [--omit <dev|optional|peer> ...]]\n[--include <prod|dev|optional|peer> [--include <prod|dev|optional|peer> ...]]\n[--strict-peer-deps] [--foreground-scripts] [--ignore-scripts]\n[--allow-directory <all|none|root>] [--allow-file <all|none|root>]\n[--allow-git <all|none|root>] [--allow-remote <all|none|root>]\n[--allow-scripts <package-list> [--allow-scripts <package-list> ...]]\n[--strict-allow-scripts] [--dangerously-allow-all-scripts] [--no-audit]\n[--no-bin-links] [--no-fund] [--dry-run]\n[-w|--workspace <workspace-name> [-w|--workspace <workspace-name> ...]]\n[--workspaces] [--include-workspace-root] [--install-links]\n\n  --install-strategy\n    Sets the strategy for installing packages in node_modules.\n\n  --legacy-bundling\n    Instead of hoisting package installs in `node_modules`, install packages\n\n  --global-style\n    Only install direct dependencies in the top level `node_modules`,\n\n  --omit\n    Dependency types to omit from the installation tree on disk.\n\n  --include\n    Option that allows for defining which types of dependencies to install.\n\n  --strict-peer-deps\n    If set to `true`, and `--legacy-peer-deps` is not set, then _any_\n\n  --foreground-scripts\n    Run all build scripts (ie, `preinstall`, `install`, and\n\n  --ignore-scripts\n    If true, npm does not run scripts specified in package.json files.\n\n  --allow-directory\n    Limits the ability for npm to install dependencies from directories.\n\n  --allow-file\n    Limits the ability for npm to install dependencies from tarball files.\n\n  --allow-git\n    Limits the ability for npm to fetch dependencies from git references.\n\n  --allow-remote\n    Limits the ability for npm to fetch dependencies from urls.\n\n  --allow-scripts\n    Comma-separated list of packages whose install-time lifecycle scripts\n\n  --strict-allow-scripts\n    If `true`, turn the install-script policy from a warning into a hard\n\n  --dangerously-allow-all-scripts\n    If `true`, bypass the `allowScripts` policy entirely and run every\n\n  --audit\n    When \"true\" submit audit reports alongside the current npm command to the\n\n  --bin-links\n    Tells npm to create symlinks (or `.cmd` shims on Windows) for package\n\n  --fund\n    When \"true\" displays the message at the end of each `npm install`\n\n  --dry-run\n    Indicates that you don't want npm to make any changes and that it should\n\n  -w|--workspace\n    Enable running a command in the context of the configured workspaces of the\n\n  --workspaces\n    Set to true to run the command in the context of **all** configured\n\n  --include-workspace-root\n    Include the workspace root when workspaces are enabled for a command.\n\n  --install-links\n    When set file: protocol dependencies will be packed and installed as\n\n\naliases: clean-install, ic, install-clean, isntall-clean\n\nRun \"npm help ci\" for more info";

/// Render a multi-line message as npm error lines (blank lines stay bare).
fn npm_error_lines(message: &str) -> String {
    message
        .lines()
        .map(|l| {
            if l.is_empty() {
                "npm error".to_string()
            } else {
                format!("npm error {l}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Arborist's `assertRootOverrides`: an override that changes the spec of
/// one of the root's own dependencies (other than a `$name` reference) is
/// an EOVERRIDE error.
fn assert_root_overrides(manifest: &Manifest) -> Result<()> {
    let Some(overrides) = manifest.extra.get("overrides").and_then(|v| v.as_object()) else {
        return Ok(());
    };
    let direct = manifest
        .dependencies
        .iter()
        .chain(&manifest.optional_dependencies)
        .chain(&manifest.dev_dependencies)
        .chain(&manifest.peer_dependencies);
    for (name, raw_spec) in direct {
        for (key, value) in overrides {
            let key_name = match key.strip_prefix('@') {
                Some(rest) => rest
                    .split_once('@')
                    .map(|(n, _)| format!("@{n}"))
                    .unwrap_or_else(|| key.clone()),
                None => key.split('@').next().unwrap_or(key).to_string(),
            };
            if &key_name != name {
                continue;
            }
            let replacement = match value {
                serde_json::Value::String(s) => Some(s.as_str()),
                serde_json::Value::Object(o) => o.get(".").and_then(|v| v.as_str()),
                _ => None,
            };
            if let Some(spec) = replacement {
                if !spec.starts_with('$') && spec != raw_spec {
                    return Err(anyhow!(
                        "npm error code EOVERRIDE\nnpm error Override for {name}@{raw_spec} conflicts with direct dependency"
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn relative_posix_path(from: &Path, to: &Path) -> String {
    if let Ok(rel) = to.strip_prefix(from) {
        let s = rel.to_string_lossy();
        if s.is_empty() {
            return ".".to_string();
        }
        return rnpm_core::to_posix_path(&s);
    }
    let from_components: Vec<_> = from.components().collect();
    let to_components: Vec<_> = to.components().collect();
    let mut common = 0;
    while common < from_components.len()
        && common < to_components.len()
        && from_components[common] == to_components[common]
    {
        common += 1;
    }
    let mut result = PathBuf::new();
    for _ in common..from_components.len() {
        result.push("..");
    }
    for comp in &to_components[common..] {
        result.push(comp);
    }
    let s = result.to_string_lossy();
    if s.is_empty() {
        ".".to_string()
    } else {
        rnpm_core::to_posix_path(&s)
    }
}

/// Helper to read package.json directly from a tarball in memory without extracting to disk.
pub fn inspect_manifest_from_tarball(bytes: &[u8]) -> Result<Manifest> {
    use flate2::read::GzDecoder;
    use tar::Archive;

    let decoder = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(decoder);
    if let Ok(entries) = archive.entries() {
        for entry_res in entries.flatten() {
            let mut entry = entry_res;
            if let Ok(path) = entry.path() {
                let path_str = path.to_string_lossy();
                if path_str == "package/package.json"
                    || path_str.ends_with("/package.json")
                    || path_str == "package.json"
                {
                    let mut manifest_bytes = Vec::new();
                    if std::io::Read::read_to_end(&mut entry, &mut manifest_bytes).is_ok() {
                        if let Ok(manifest) = Manifest::from_slice_readonly(&manifest_bytes) {
                            return Ok(manifest);
                        }
                    }
                }
            }
        }
    }
    Err(anyhow!("No valid package.json found inside tarball"))
}

pub struct Installer {
    options: InstallOptions,
    cache: Cache,
    pack_store: Arc<PackStore>,
    registry_client_config: RegistryClientConfig,
    registry_client: std::sync::OnceLock<RegistryClient>,
    metadata_cache: HashMap<String, AbbreviatedPackageMetadata>,
    writer_concurrency: Option<usize>,
    writer_cfg: std::sync::OnceLock<Arc<rnpm_fs::ParallelWriterConfig>>,
    io_semaphore: Arc<tokio::sync::Semaphore>,
    source_policy: policy::SourcePolicy,
    script_policy: policy::ScriptPolicy,
    engine_strict: bool,
    /// The ideal lockfile a --dry-run install planned but did not write.
    dry_run_ideal: Option<LockfileV3>,
    /// The lockfile produced or validated by the most recent install/ci run.
    last_lockfile: Option<LockfileV3>,
    /// package.json bytes from before this install saved new specs. npm saves
    /// them only after reify succeeds, so a failure before the lockfile is
    /// written puts them back.
    manifest_rollback: Vec<(PathBuf, Vec<u8>)>,
}

/// Apply config-layer defaults (strategy, peer deps, offline/prefer flags, lockfile version,
/// release-age cutoff, registry URL, source policy) onto `InstallOptions` without creating
/// `Cache`, `PackStore`, or `RegistryClient`.
pub fn normalize_install_options_with_config(
    options: &mut InstallOptions,
    config: &Config,
) -> Result<()> {
    if options.lockfile_version.is_none() {
        options.lockfile_version = config
            .get("lockfile-version")
            .and_then(|v| v.parse().ok());
    }
    if options.format_package_lock.is_none() {
        options.format_package_lock = config.get_bool("format-package-lock");
    }
    options.save_bundle |= config.get_bool("save-bundle").unwrap_or(false);
    // Peer handling is config, whichever command or source sets it.
    options.legacy_peer_deps |= config.get_bool("legacy-peer-deps").unwrap_or(false);
    options.strict_peer_deps |= config.get_bool("strict-peer-deps").unwrap_or(false);
    if !options.force_non_root_policy {
        if options.before_cutoff.is_none() {
            options.before_cutoff = config.before_cutoff();
        }
        if options.min_release_age_exclude.is_empty() {
            options.min_release_age_exclude = config.min_release_age_exclude();
        }
    }
    options.offline |= config.get_bool("offline").unwrap_or(false);
    options.prefer_offline |= config.get_bool("prefer-offline").unwrap_or(false);
    options.prefer_online |= config.get_bool("prefer-online").unwrap_or(false);
    options.prefer_dedupe |= config.get_bool("prefer-dedupe").unwrap_or(false);
    options.install_links |= config.get_bool("install-links").unwrap_or(false);

    if options.install_strategy == InstallStrategy::Hoisted {
        if let Some(strat_str) = config
            .get("install-strategy")
            .or_else(|| config.get("install_strategy"))
        {
            if let Ok(strat) = strat_str.parse::<InstallStrategy>() {
                options.install_strategy = strat;
            }
        } else if config.get_bool("legacy-bundling").unwrap_or(false)
            || config.get_bool("legacy_bundling").unwrap_or(false)
        {
            options.install_strategy = InstallStrategy::Nested;
        } else if config.get_bool("global-style").unwrap_or(false)
            || config.get_bool("global_style").unwrap_or(false)
        {
            options.install_strategy = InstallStrategy::Shallow;
        }
    }

    let registry_url = if let Some(ref reg_str) = options.registry_url {
        Url::parse(reg_str).context("Invalid registry URL")?
    } else {
        config.npmrc.registry.clone()
    };
    options.registry_url = Some(registry_url.to_string());

    if options.source_policy_override.is_none() {
        options.source_policy_override = Some(policy::SourcePolicy::from_config(config));
    }

    Ok(())
}

impl Installer {
    pub fn new(options: InstallOptions) -> Result<Self> {
        let mut options = options;
        if options.cli_flags_fingerprint.is_none() {
            options.cli_flags_fingerprint =
                Some(fast_path::cli_flags_fingerprint_from_options(&options));
        }
        let root_dir = &options.project_dir;
        if options.is_global && !root_dir.join("package.json").exists() {
            let _ = std::fs::create_dir_all(root_dir);
            let global_nm = rnpm_config::find_global_node_modules(root_dir);
            let _ = std::fs::create_dir_all(&global_nm);
            let global_bin = rnpm_config::find_global_bin_dir(root_dir);
            let _ = std::fs::create_dir_all(&global_bin);
        }
        let config = if let Some(ref cfg) = options.config_override {
            cfg.clone()
        } else if options.force_non_root_policy {
            Config::load(None).unwrap_or_default()
        } else {
            Config::load(Some(root_dir)).unwrap_or_default()
        };
        options.config_override = Some(config.clone());
        normalize_install_options_with_config(&mut options, &config)?;
        rnpm_lockfile::set_format_package_lock(options.effective_format_package_lock());
        let registry_url = Url::parse(
            options
                .registry_url
                .as_deref()
                .expect("registry_url set by normalize_install_options_with_config"),
        )
        .context("Invalid registry URL")?;

        let cache_path = options.cache_dir.clone().unwrap_or_else(|| {
            if let Some(user_cache) = config.npmrc.settings.get("cache") {
                PathBuf::from(user_cache)
            } else if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
                PathBuf::from(appdata).join("rnpm").join("cache")
            } else {
                std::env::temp_dir().join(".rnpm-cache")
            }
        });

        let pack_store_path = if let Some(ref s) = options.store_dir {
            s.clone()
        } else if let Ok(store_env) = std::env::var("RNPM_STORE_DIR") {
            if !store_env.trim().is_empty() {
                PathBuf::from(store_env)
            } else if let Some(ref c) = options.cache_dir {
                c.join("store-v1")
            } else if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
                PathBuf::from(appdata).join("rnpm").join("store-v1")
            } else {
                cache_path.join("store-v1")
            }
        } else if let Some(ref c) = options.cache_dir {
            c.join("store-v1")
        } else if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
            PathBuf::from(appdata).join("rnpm").join("store-v1")
        } else {
            cache_path.join("store-v1")
        };

        let mut trusted_hosts = HashSet::new();
        if let Some(host) = registry_url.host_str() {
            trusted_hosts.insert(host.to_ascii_lowercase());
        }

        let mut client_config = RegistryClientConfig {
            default_registry: registry_url.clone(),
            auth_tokens: config.npmrc.auth_tokens.clone(),
            basic_auths: config.npmrc.basic_auths(),
            scoped_registries: config.npmrc.scoped_registries.clone(),
            ..Default::default()
        };
        if let Some(token) = config.npmrc.get_auth_token(&registry_url) {
            client_config.auth_token = Some(token.to_string());
        }

        for scoped_reg in config.npmrc.scoped_registries.values() {
            if let Some(h) = scoped_reg.host_str() {
                trusted_hosts.insert(h.to_ascii_lowercase());
                if let Some(p) = scoped_reg.port_or_known_default() {
                    trusted_hosts.insert(format!("{}:{}", h.to_ascii_lowercase(), p));
                }
            }
        }
        client_config.trusted_hosts = trusted_hosts;

        let concurrency = config
            .npmrc
            .settings
            .get("maxsockets")
            .or_else(|| config.npmrc.settings.get("concurrency"))
            .and_then(|s| s.parse::<usize>().ok())
            .or_else(|| {
                std::env::var("RNPM_CONCURRENCY")
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
            });

        if let Some(c) = concurrency {
            if c > 0 {
                client_config.maxsockets = Some(c);
                client_config.max_concurrent_requests = c;
                client_config.pool_max_idle_per_host = c;
            }
        } else {
            client_config.max_concurrent_requests = 64;
            client_config.pool_max_idle_per_host = 64;
        }

        apply_config_to_client_config(&mut client_config, &config);

        let cache = Cache::new(&cache_path).context("Failed to initialize cache")?;
        let pack_store =
            Arc::new(PackStore::new(&pack_store_path).context("Failed to initialize pack store")?);
        let registry_client = std::sync::OnceLock::new();
        let must_validate_eagerly = client_config.ca.is_some()
            || client_config.cafile.is_some()
            || client_config.cert.is_some()
            || client_config.certfile.is_some()
            || client_config.key.is_some()
            || client_config.keyfile.is_some()
            || client_config.proxy.is_some()
            || client_config.http_proxy.is_some()
            || client_config.https_proxy.is_some()
            || config.npmrc.settings.contains_key("user-agent")
            || !client_config.scoped_tls.is_empty();
        if must_validate_eagerly {
            let client = RegistryClient::with_config(client_config.clone())
                .context("Failed to initialize registry client")?;
            let _ = registry_client.set(client);
        }

        let io_concurrency = 64;
        let io_semaphore = Arc::new(tokio::sync::Semaphore::new(io_concurrency));

        rnpm_lockfile::set_omit_registry_resolved(
            config
                .get_bool("omit-lockfile-registry-resolved")
                .unwrap_or(false)
                .then(|| {
                    std::iter::once(&config.npmrc.registry)
                        .chain(config.npmrc.scoped_registries.values())
                        .map(|u| u.as_str().to_string())
                        .collect()
                }),
        );
        let source_policy = options
            .source_policy_override
            .clone()
            .expect("source_policy_override set by normalize_install_options_with_config");
        let script_policy = policy::ScriptPolicy::load(
            &options.project_dir,
            &config,
            options.is_global || options.force_non_root_policy,
        );
        if !options.silent {
            for warning in &script_policy.warnings {
                eprintln!("npm warn install-scripts {warning}");
            }
        }

        Ok(Self {
            options,
            cache,
            pack_store,
            registry_client_config: client_config,
            registry_client,
            metadata_cache: HashMap::new(),
            writer_concurrency: concurrency,
            writer_cfg: std::sync::OnceLock::new(),
            io_semaphore,
            source_policy,
            script_policy,
            engine_strict: config.get_bool("engine-strict").unwrap_or(false),
            dry_run_ideal: None,
            last_lockfile: None,
            manifest_rollback: Vec::new(),
        })
    }

    pub(crate) fn cache(&self) -> &Cache {
        &self.cache
    }

    fn has_cached_tarball_blob(&self, integrity: &str) -> bool {
        integrity
            .parse()
            .is_ok_and(|expected| matches!(self.cache.get_by_integrity(&expected), Ok(Some(_))))
    }

    fn read_cached_project_fingerprint(&self) -> Option<String> {
        self.cache
            .get_project_fingerprint(&self.options.project_dir)
            .ok()
            .flatten()
    }

    fn collect_root_declared(
        &self,
        manifest: &Manifest,
        workspace_members: &[WorkspaceMember],
    ) -> HashSet<String> {
        let mut declared: HashSet<String> = HashSet::new();
        let mut collect = |m: &Manifest| {
            declared.extend(m.dependencies.keys().cloned());
            declared.extend(m.dependencies.values().cloned());
            declared.extend(m.dev_dependencies.keys().cloned());
            declared.extend(m.dev_dependencies.values().cloned());
            declared.extend(m.optional_dependencies.keys().cloned());
            declared.extend(m.optional_dependencies.values().cloned());
            declared.extend(m.peer_dependencies.keys().cloned());
            declared.extend(m.peer_dependencies.values().cloned());
        };
        collect(manifest);
        for member in workspace_members {
            collect(&member.manifest);
        }
        for spec in &self.options.packages {
            if let Ok(s) = rnpm_core::spec::PackageSpec::parse(spec) {
                declared.insert(s.name);
            }
            declared.insert(spec.clone());
        }
        declared
    }

    fn collect_root_registry_declared(
        &self,
        manifest: &Manifest,
        workspace_members: &[WorkspaceMember],
    ) -> HashSet<String> {
        let mut declared = HashSet::new();
        let mut collect = |m: &Manifest| {
            for map in [
                &m.dependencies,
                &m.dev_dependencies,
                &m.optional_dependencies,
                &m.peer_dependencies,
            ] {
                for (name, spec) in map {
                    if policy::parse_source_kind(spec) == policy::SourceKind::Registry {
                        if let Ok(dep_spec) = rnpm_solver::DependencySpec::parse(name, spec) {
                            if matches!(
                                dep_spec.target,
                                PackageTarget::Range(_) | PackageTarget::Version(_) | PackageTarget::Tag(_)
                            ) {
                                declared.insert(dep_spec.package_name);
                            }
                        } else if !spec.trim().starts_with("npm:") {
                            declared.insert(name.clone());
                        }
                    }
                }
            }
        };
        collect(manifest);
        for member in workspace_members {
            collect(&member.manifest);
        }
        for pkg_str in &self.options.packages {
            if let Ok(s) = rnpm_core::spec::PackageSpec::parse(pkg_str) {
                match &s.target {
                    PackageTarget::Tag(_) | PackageTarget::Range(_) | PackageTarget::Version(_) => {
                        declared.insert(s.name);
                    }
                    PackageTarget::Alias {
                        name: ref target_name,
                        ref target,
                    } => {
                        if matches!(
                            target.as_ref(),
                            PackageTarget::Tag(_)
                                | PackageTarget::Range(_)
                                | PackageTarget::Version(_)
                        ) {
                            declared.insert(target_name.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        declared
    }

    /// Enforce `allow-git`/`allow-file`/... before anything is fetched.
    fn check_source_policy(
        &self,
        lockfile: &LockfileV3,
        manifest: &Manifest,
        workspace_members: &[WorkspaceMember],
    ) -> Result<()> {
        assert_root_overrides(manifest)?;
        let declared = self.collect_root_declared(manifest, workspace_members);
        let workspace_paths: HashSet<String> = workspace_members
            .iter()
            .map(|m| m.relative_path.clone())
            .collect();
        policy::check_sources_with_root_context(
            lockfile,
            &declared,
            &workspace_paths,
            &self.source_policy,
            self.options.force_non_root_policy,
        )?;
        let base_dir = if self.options.is_global {
            rnpm_config::find_global_node_modules(&self.options.project_dir)
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| self.options.project_dir.clone())
        } else {
            self.options.project_dir.clone()
        };
        policy::strict_preflight(
            lockfile,
            &base_dir,
            &workspace_paths,
            &self.script_policy,
            self.options.ignore_scripts,
        )?;
        // --force skips the engine check entirely, as Arborist does.
        if self.options.force {
            return Ok(());
        }
        policy::check_engines(
            lockfile,
            &base_dir,
            self.engine_strict,
            self.options.silent,
            &self.options.platform(),
        )
    }

    /// Lifecycle options shared by dependency and root hooks.
    fn lifecycle_options(&self) -> LifecycleOptions {
        let sandbox_policy = if self.options.strict_sandbox {
            rnpm_lifecycle::ScriptSandboxPolicy::restricted()
        } else {
            rnpm_lifecycle::ScriptSandboxPolicy::permissive()
        };
        let trusted_config = self.options.config_override.clone().or_else(|| {
            if self.options.force_non_root_policy {
                rnpm_config::Config::load(None).ok()
            } else {
                None
            }
        });
        let node_gyp = std::env::var("npm_config_node_gyp")
            .or_else(|_| std::env::var("NPM_CONFIG_NODE_GYP"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                if let Some(ref cfg) = trusted_config {
                    cfg.get("node-gyp")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(std::path::PathBuf::from)
                } else {
                    rnpm_config::Config::load(Some(&self.options.project_dir))
                        .ok()
                        .and_then(|c| {
                            c.get("node-gyp")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(std::path::PathBuf::from)
                        })
                }
            });
        LifecycleOptions {
            root_dir: self.options.project_dir.clone(),
            init_cwd: self
                .options
                .init_cwd
                .clone()
                .unwrap_or_else(|| self.options.project_dir.clone()),
            ignore_scripts: false,
            capture_output: !self.options.foreground_scripts,
            foreground_scripts: self.options.foreground_scripts,
            timeout: None,
            sandbox_policy,
            node_gyp,
            offline: self.options.offline,
        }
    }

    fn get_trusted_lifecycle_config(&self) -> Option<rnpm_config::Config> {
        if self.options.force_non_root_policy || self.options.config_override.is_some() {
            self.options.config_override.clone().or_else(|| {
                if self.options.force_non_root_policy {
                    rnpm_config::Config::load(None).ok()
                } else {
                    None
                }
            })
        } else {
            None
        }
    }

    async fn run_lifecycle_hooks<F, R>(&self, f: F) -> R
    where
        F: std::future::Future<Output = R>,
    {
        let trusted_cfg = self.get_trusted_lifecycle_config();
        rnpm_lifecycle::with_trusted_config(trusted_cfg, f).await
    }

    /// npm's `#inflateAncientLockfile` for a lockfileVersion 1 lock: warn,
    /// then hydrate its entries from abbreviated registry manifests. Offline
    /// installs keep the migrated entries.
    async fn hydrate_old_lockfile(
        &self,
        lockfile: &mut LockfileV3,
        raw: &str,
        skip_names: &HashSet<String>,
    ) -> HashSet<String> {
        // npm stays quiet when the lock will not be written back as v3.
        // build-ideal-tree warns for an ancient lock regardless.
        if !self.options.silent
            && (legacy_lock::is_ancient_lockfile(raw) || self.options.effective_lockfile_version() >= 3)
        {
            let (path, _) = resolve_lockfile_path(&self.options.project_dir);
            let file_name = path.file_name().map(|n| n.to_string_lossy().into_owned());
            eprintln!(
                "{}",
                legacy_lock::old_lockfile_warning(raw, file_name.as_deref().unwrap_or_default())
            );
        }
        if self.options.offline {
            return HashSet::new();
        }
        legacy_lock::hydrate_old_lockfile(self.registry_client(), lockfile, skip_names).await
    }

    fn warn_unreviewed_scripts_for_hot_noop(
        &self,
        actual: &LockfileV3,
        root_manifest: &Manifest,
        cached_script_locs: Option<&Option<Vec<String>>>,
    ) {
        if self.options.ignore_scripts || self.options.silent {
            return;
        }
        if let Some(Some(script_locs)) = cached_script_locs {
            if script_locs.is_empty() {
                return;
            }
            let ws_paths: HashSet<String> = if root_manifest.workspaces.is_some() {
                discover_workspaces_from_manifest(&self.options.project_dir, root_manifest)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|m| m.relative_path)
                    .collect()
            } else {
                HashSet::new()
            };
            let script_set: HashSet<&str> = script_locs.iter().map(String::as_str).collect();
            let no_script_locations: HashSet<String> = actual
                .packages
                .keys()
                .filter(|loc| !loc.is_empty() && !script_set.contains(loc.as_str()))
                .cloned()
                .collect();
            self.warn_unreviewed_scripts_with_workspaces_and_hints(
                actual,
                &self.options.project_dir,
                &ws_paths,
                None,
                (!no_script_locations.is_empty()).then_some(&no_script_locations),
            );
            return;
        }
        let ws_paths = if root_manifest.workspaces.is_some() {
            discover_workspaces_from_manifest(&self.options.project_dir, root_manifest)
                .unwrap_or_default()
                .into_iter()
                .map(|m| m.relative_path)
                .collect()
        } else {
            HashSet::new()
        };
        self.warn_unreviewed_scripts_with_workspaces(
            actual,
            &self.options.project_dir,
            &ws_paths,
        );
    }

    /// npm's post-reify advisory about install scripts the allowScripts
    /// policy does not cover.
    fn warn_unreviewed_scripts_with_workspaces(
        &self,
        lockfile: &LockfileV3,
        base_dir: &Path,
        workspace_paths: &HashSet<String>,
    ) {
        self.warn_unreviewed_scripts_with_workspaces_and_manifests(
            lockfile,
            base_dir,
            workspace_paths,
            None,
        );
    }

    fn warn_unreviewed_scripts_with_workspaces_and_manifests(
        &self,
        lockfile: &LockfileV3,
        base_dir: &Path,
        workspace_paths: &HashSet<String>,
        known_manifests: Option<&HashMap<String, Manifest>>,
    ) {
        self.warn_unreviewed_scripts_with_workspaces_and_hints(
            lockfile,
            base_dir,
            workspace_paths,
            known_manifests,
            None,
        );
    }

    fn warn_unreviewed_scripts_with_workspaces_and_hints(
        &self,
        lockfile: &LockfileV3,
        base_dir: &Path,
        workspace_paths: &HashSet<String>,
        known_manifests: Option<&HashMap<String, Manifest>>,
        no_script_locations: Option<&HashSet<String>>,
    ) {
        if self.options.ignore_scripts || self.options.silent {
            return;
        }
        if let Some(message) = policy::unreviewed_scripts_warning_with_hints(
            lockfile,
            base_dir,
            workspace_paths,
            &self.script_policy,
            self.options.is_global,
            known_manifests,
            no_script_locations,
        ) {
            eprintln!("{message}");
        }
    }

    fn check_and_warn_unreviewed_scripts_with_hints(
        &self,
        lockfile: &LockfileV3,
        base_dir: &Path,
        workspace_paths: &HashSet<String>,
        known_manifests: Option<&HashMap<String, Manifest>>,
        no_script_locations: Option<&HashSet<String>>,
        compute_when_suppressed: bool,
    ) -> bool {
        let suppressed = self.options.ignore_scripts || self.options.silent;
        if suppressed && !compute_when_suppressed {
            return false;
        }
        let msg = policy::unreviewed_scripts_warning_with_hints(
            lockfile,
            base_dir,
            workspace_paths,
            &self.script_policy,
            self.options.is_global,
            known_manifests,
            no_script_locations,
        );
        let has_warnings = !self.script_policy.warnings.is_empty() || msg.is_some();
        if !suppressed {
            if let Some(message) = msg {
                eprintln!("{message}");
            }
        }
        has_warnings
    }

    fn writer_cfg_arc_ref(&self) -> &Arc<rnpm_fs::ParallelWriterConfig> {
        self.writer_cfg.get_or_init(|| {
            Arc::new(determine_writer_config(
                &self.options.project_dir,
                self.writer_concurrency,
            ))
        })
    }

    /// Access the underlying PackStore.
    pub fn pack_store(&self) -> &PackStore {
        &self.pack_store
    }

    /// Access the underlying PackStore Arc.
    pub fn pack_store_arc(&self) -> Arc<PackStore> {
        Arc::clone(&self.pack_store)
    }

    /// Reconfigure maximum network worker concurrency (bounded semaphore).
    pub fn with_concurrency(mut self, concurrency: usize) -> Result<Self> {
        self.registry_client_config.max_concurrent_requests = concurrency;
        self.registry_client_config.pool_max_idle_per_host = concurrency;
        if self.registry_client.get().is_some() {
            let client = RegistryClient::with_config(self.registry_client_config.clone())
                .context("Failed to reconfigure registry client with concurrency")?;
            let cell = std::sync::OnceLock::new();
            let _ = cell.set(client);
            self.registry_client = cell;
        } else {
            self.registry_client = std::sync::OnceLock::new();
        }
        self.writer_concurrency = Some(concurrency);
        self.writer_cfg = std::sync::OnceLock::new();
        let io_concurrency = concurrency.clamp(32, 128);
        self.io_semaphore = Arc::new(tokio::sync::Semaphore::new(io_concurrency));
        Ok(self)
    }

    /// Access the shared ParallelWriterConfig.
    pub fn writer_config(&self) -> &rnpm_fs::ParallelWriterConfig {
        self.writer_cfg_arc_ref()
    }

    /// Access the shared ParallelWriterConfig Arc.
    pub fn writer_config_arc(&self) -> Arc<rnpm_fs::ParallelWriterConfig> {
        Arc::clone(self.writer_cfg_arc_ref())
    }

    /// Access the shared I/O semaphore.
    pub fn io_semaphore(&self) -> Arc<tokio::sync::Semaphore> {
        Arc::clone(&self.io_semaphore)
    }

    /// Access the underlying registry client.
    /// The ideal lockfile planned by the last --dry-run install, if any.
    pub fn dry_run_ideal(&self) -> Option<&LockfileV3> {
        self.dry_run_ideal.as_ref()
    }

    /// The lockfile validated or produced by the most recent `run()` / `run_ci()`.
    pub fn last_lockfile(&self) -> Option<&LockfileV3> {
        self.last_lockfile.as_ref()
    }

    async fn peer_conflict_warnings(
        &self,
        graph: &DependencyGraph,
        loaded: Option<&LockfileV3>,
    ) -> Vec<String> {
        use rnpm_solver::explain::{Explanation, Subject};
        use rnpm_solver::graph::DependencyType;
        if self.options.legacy_peer_deps {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        for edge in &graph.edges {
            if !matches!(
                edge.dep_type,
                DependencyType::Peer | DependencyType::PeerOptional
            ) {
                continue;
            }
            let (Some(owner), Some(current)) = (
                graph.nodes.get(&edge.from_location),
                graph.nodes.get(&edge.to_location),
            ) else {
                continue;
            };
            let Ok(spec) =
                rnpm_solver::aliases::DependencySpec::parse(&edge.install_name, &edge.spec)
            else {
                continue;
            };
            if rnpm_solver::hoisting::node_satisfies_target(current, &spec.target) {
                continue;
            }
            let mut warning = "ERESOLVE overriding peer dependency".to_string();
            // A newly loaded peer set has no previous owner to explain. npm
            // prints only the heading in that case, even when other packages
            // came from a lockfile. Use provenance for this owner, not the tree.
            let forced_project_peer = self.options.force
                && graph.edges.iter().any(|incoming| {
                    incoming.to_location == owner.location
                        && !incoming.from_location.contains("node_modules")
                });
            if forced_project_peer
                || loaded
                    .and_then(|lock| lock.packages.get(&edge.from_location))
                    .is_some_and(|pkg| pkg.version.as_deref() == Some(owner.version.as_str()))
            {
                let peer_edge = rnpm_solver::explain::graph_edge(
                    graph,
                    &edge.from_location,
                    edge.dep_type,
                    &edge.install_name,
                    &edge.spec,
                );
                // Diagnostics must never turn an allowed conflict into a fetch failure.
                let cached = (self.options.offline || self.options.prefer_offline)
                    .then(|| {
                        self.cache()
                            .get_packument_with_accept(
                                self.registry_client()
                                    .registry_for_package(&spec.package_name)
                                    .as_str(),
                                &spec.package_name,
                                Some(INSTALL_PACKUMENT_ACCEPT),
                            )
                            .ok()
                            .flatten()
                            .and_then(|(_, bytes)| {
                                serde_json::from_slice::<AbbreviatedPackageMetadata>(&bytes).ok()
                            })
                    })
                    .flatten();
                let metadata = if cached.is_some() || self.options.offline {
                    cached
                } else {
                    // Diagnostics only select a version. Arborist's ideal-tree
                    // fetch still needs the full manifest for lockfile parity.
                    let fetch = if self.options.before_cutoff.is_some() {
                        PackumentFetchOptions::full()
                    } else {
                        PackumentFetchOptions::abbreviated()
                    };
                    self.registry_client()
                        .get_package_metadata_negotiated(&spec.package_name, fetch)
                        .await
                        .ok()
                };
                let candidate = metadata.and_then(|meta| {
                    let latest = meta
                        .dist_tags
                        .get("latest")
                        .filter(|v| {
                            rnpm_solver::hoisting::version_satisfies_target(v, &spec.target)
                        })
                        .cloned();
                    latest.or_else(|| {
                        meta.versions
                            .keys()
                            .filter(|v| {
                                rnpm_solver::hoisting::version_satisfies_target(v, &spec.target)
                            })
                            .filter_map(|v| {
                                Version::parse(v).ok().map(|parsed| (parsed, v.clone()))
                            })
                            .max_by(|a, b| a.0.cmp(&b.0))
                            .map(|(_, v)| v)
                    })
                });
                let explanation = Explanation {
                    heading: "could not resolve",
                    while_resolving: Some(format!("{}@{}", owner.install_name, owner.version)),
                    found: Subject::Graph(edge.to_location.clone()),
                    edge: peer_edge.clone(),
                    conflict: candidate.map(|version| Subject::Candidate {
                        name: edge.install_name.clone(),
                        version,
                        location: edge.to_location.clone(),
                        dependents: vec![peer_edge],
                    }),
                };
                warning.push('\n');
                warning.push_str(&explanation.render_at(graph, 2));
            }
            warnings.push(warning);
        }
        warnings
    }

    pub fn registry_client(&self) -> &RegistryClient {
        self.registry_client.get_or_init(|| {
            RegistryClient::with_config(self.registry_client_config.clone())
                .expect("Failed to initialize registry client")
        })
    }

    fn finish_timing(&self, collector: &TimingCollector) -> timing::TimingMetrics {
        if let Some(client) = self.registry_client.get() {
            collector.finish_with_client(client)
        } else {
            collector.finish()
        }
    }

    /// Alias for `run()`.
    pub async fn install(&mut self) -> Result<InstallSummary> {
        self.run().await
    }

    /// Alias for `run_ci()`.
    pub async fn ci(&mut self) -> Result<InstallSummary> {
        self.run_ci().await
    }

    /// Install specific packages.
    pub async fn install_packages(&mut self, packages: &[String]) -> Result<InstallSummary> {
        self.options.packages = packages.to_vec();
        self.run().await
    }

    /// Run standard install workflow from project package.json.
    pub async fn run(&mut self) -> Result<InstallSummary> {
        self.last_lockfile = None;
        let res = self.install_internal().await;
        let rollback = std::mem::take(&mut self.manifest_rollback);
        if res.is_err() {
            for (path, bytes) in rollback {
                if std::fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
                    let _ = rnpm_core::atomic_write_file(&path, &bytes);
                }
            }
        }
        if self.options.wait_for_trash || !self.options.detached_trash {
            crate::trash::wait_all_trash_deletions();
        }
        res
    }

    /// Synchronously handle a clean no-op install when inputs and hidden lockfile
    /// match cached fingerprints, avoiding Tokio runtime startup overhead.
    pub fn try_hot_noop_sync(&mut self) -> Result<Option<InstallSummary>> {
        self.last_lockfile = None;
        if self.options.is_global
            || !self.options.packages.is_empty()
            || self.options.force
            || self.options.dry_run
            || self.options.package_lock_only
            || !self.options.unlocked_packages.is_empty()
            || !self.options.vulnerability_constraints.is_empty()
        {
            return Ok(None);
        }

        let collector = TimingCollector::new();
        let plan_start = std::time::Instant::now();
        let manifest_path = self.options.project_dir.join("package.json");
        let Ok(pkg_json_bytes) = std::fs::read(&manifest_path) else {
            return Ok(None);
        };
        if !self
            .options
            .project_dir
            .join(LockfileV3::HIDDEN_LOCKFILE_PATH)
            .is_file()
        {
            return Ok(None);
        }
        let Some(stored_raw) = self.read_cached_project_fingerprint() else {
            return Ok(None);
        };
        let (stored_fingerprint, cached_funding, cached_script_locs) =
            parse_stored_fingerprint(&stored_raw);
        let Ok(root_manifest_pre) = Manifest::from_slice_readonly(&pkg_json_bytes) else {
            return Ok(None);
        };
        let Ok(current_fingerprint) = fast_path::compute_project_fingerprint_with_inputs(
            &self.options.project_dir,
            &self.options,
            Some((&pkg_json_bytes, &root_manifest_pre)),
            None,
        ) else {
            return Ok(None);
        };
        if current_fingerprint != stored_fingerprint {
            return Ok(None);
        }
        let Some((actual, root_manifest)) = fast_path::validate_hidden_lockfile_loaded_with_root(
            &self.options.project_dir,
            Some(&self.options),
            Some((&pkg_json_bytes, &root_manifest_pre)),
        ) else {
            return Ok(None);
        };
        let parsed_root = root_manifest.as_ref().unwrap_or(&root_manifest_pre);
        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        let has_peer_deps = !self.options.legacy_peer_deps
            && actual.packages.values().any(|p| {
                p.peer_dependencies
                    .as_ref()
                    .is_some_and(|peers| !peers.is_empty())
            });
        let mut loaded_project_lock = None;
        if has_peer_deps {
            loaded_project_lock = LockfileV3::load_from_file_readonly(&lockfile_path).ok();
            let peer_lock = if self.options.package_lock_enabled() {
                loaded_project_lock.as_ref().unwrap_or(&actual)
            } else {
                &actual
            };
            let graph = peer_graph_from_lockfile(peer_lock, parsed_root);
            if has_unsatisfied_peer_dependency(&graph) {
                return Ok(None);
            }
        }
        collector.record_phase(Phase::Plan, plan_start.elapsed());

        if !self.options.ignore_scripts {
            // Root install hooks need the async executor's SIGINT/SIGTERM process-group
            // handling; fall back to the async install path when hooks must execute.
            if root_has_install_hooks(parsed_root) {
                return Ok(None);
            }
            self.warn_unreviewed_scripts_for_hot_noop(
                &actual,
                parsed_root,
                cached_script_locs.as_ref(),
            );
        }

        if !self.options.dry_run
            && !self.options.package_lock_only
            && !self.options.is_global
            && !fast_path::fast_path_stamp_is_fresh(&self.options.project_dir, &self.options)
        {
            let _ = fast_path::write_fast_path_stamp(
                &self.options.project_dir,
                &self.options,
                Some((&pkg_json_bytes, parsed_root)),
                Some(&actual),
                cached_funding,
                None,
                Some(false),
            );
        }

        let inventory = actual.packages.len() + usize::from(!actual.packages.contains_key(""));
        if let Some(proj_lock) = loaded_project_lock {
            self.last_lockfile = Some(proj_lock);
        } else if actual.packages.contains_key("") {
            self.last_lockfile = Some(actual);
        }

        Ok(Some(InstallSummary {
            reify: Some(ReifyReport {
                changes: Vec::new(),
                inventory,
                peer_warnings: Vec::new(),
            }),
            packages_installed: 0,
            cache_hits: 0,
            cache_misses: 0,
            lockfile_path,
            timing: Some(self.finish_timing(&collector)),
            funding_count: cached_funding,
        }))
    }

    async fn install_internal(&mut self) -> Result<InstallSummary> {
        let collector = TimingCollector::new();
        let plan_start = std::time::Instant::now();
        let _plan_span = tracing::info_span!("plan").entered();

        let manifest_path = self.options.project_dir.join("package.json");
        if !manifest_path.exists() && !self.options.is_global {
            return Err(anyhow!(
                "package.json not found in {}",
                self.options.project_dir.display()
            ));
        }

        let root_pkg_bytes_opt = if !self.options.is_global {
            std::fs::read(&manifest_path).ok()
        } else {
            None
        };
        let root_manifest_ro_opt = root_pkg_bytes_opt
            .as_deref()
            .and_then(|b| Manifest::from_slice_readonly(b).ok());

        let mut known_hidden_invalid = false;
        // Fast path check when nothing changed (Milestone M2, fixes Bug B7)
        if self.options.packages.is_empty()
            && !self.options.force
            && !self.options.dry_run
            && !self.options.package_lock_only
            && self.options.unlocked_packages.is_empty()
            && self.options.vulnerability_constraints.is_empty()
        {
            if !self
                .options
                .project_dir
                .join(LockfileV3::HIDDEN_LOCKFILE_PATH)
                .is_file()
            {
                known_hidden_invalid = !self.options.is_global;
            } else if let Some(stored_raw) = self.read_cached_project_fingerprint() {
                let (stored_fingerprint, cached_funding, cached_script_locs) =
                    parse_stored_fingerprint(&stored_raw);
                let preloaded_root = root_pkg_bytes_opt.as_deref().zip(root_manifest_ro_opt.as_ref());
                if let Ok(current_fingerprint) = fast_path::compute_project_fingerprint_with_inputs(
                    &self.options.project_dir,
                    &self.options,
                    preloaded_root,
                    None,
                ) {
                    if current_fingerprint == stored_fingerprint {
                        if let Some((actual, root_manifest)) =
                            crate::fast_path::validate_hidden_lockfile_loaded_with_root(
                                &self.options.project_dir,
                                Some(&self.options),
                                preloaded_root,
                            )
                        {
                            info!("Fast path hit: inputs unchanged and hidden lockfile valid");
                            let lockfile_path = project_lockfile_path(&self.options.project_dir);
                            drop(_plan_span);
                            collector.record_phase(Phase::Plan, plan_start.elapsed());
                            if !self.options.ignore_scripts && !self.options.is_global {
                                let parsed_root = match root_manifest {
                                    Some(ref m) => m,
                                    None => {
                                        return Err(anyhow!(
                                            "Failed to parse project package.json"
                                        ));
                                    }
                                };
                                self.warn_unreviewed_scripts_for_hot_noop(
                                    &actual,
                                    parsed_root,
                                    cached_script_locs.as_ref(),
                                );
                                if root_has_install_hooks(parsed_root) {
                                    let opts = self.lifecycle_options();
                                    let _life_guard = collector.enter_phase(Phase::Lifecycle);
                                    self.run_lifecycle_hooks(rnpm_lifecycle::execute_root_hooks(
                                        parsed_root,
                                        &opts,
                                    ))
                                    .await?;
                                }
                            }
                            let inventory =
                                actual.packages.len() + usize::from(!actual.packages.contains_key(""));
                            let mut peer_warnings = Vec::new();
                            let mut loaded_project_lock = None;
                            if !self.options.legacy_peer_deps
                                && actual.packages.values().any(|p| {
                                    p.peer_dependencies
                                        .as_ref()
                                        .is_some_and(|peers| !peers.is_empty())
                                })
                            {
                                loaded_project_lock =
                                    LockfileV3::load_from_file_readonly(&lockfile_path).ok();
                                let peer_lock = if self.options.package_lock_enabled() {
                                    loaded_project_lock.as_ref().unwrap_or(&actual)
                                } else {
                                    &actual
                                };
                                let loaded_root = match root_manifest {
                                    Some(m) => Ok(m),
                                    None => Manifest::from_file_readonly(&manifest_path),
                                };
                                if let Ok(root) = loaded_root {
                                    peer_warnings = self
                                        .peer_conflict_warnings(
                                            &peer_graph_from_lockfile(peer_lock, &root),
                                            loaded_project_lock.as_ref().or(Some(&actual)),
                                        )
                                        .await;
                                }
                            }
                            if !self.options.dry_run
                                && !self.options.package_lock_only
                                && !self.options.is_global
                                && peer_warnings.is_empty()
                                && !fast_path::fast_path_stamp_is_fresh(
                                    &self.options.project_dir,
                                    &self.options,
                                )
                            {
                                let _ = fast_path::write_fast_path_stamp(
                                    &self.options.project_dir,
                                    &self.options,
                                    root_pkg_bytes_opt.as_deref().zip(root_manifest_ro_opt.as_ref()),
                                    Some(&actual),
                                    cached_funding,
                                    None,
                                    Some(false),
                                );
                            }
                            if let Some(proj_lock) = loaded_project_lock {
                                self.last_lockfile = Some(proj_lock);
                            } else if actual.packages.contains_key("") {
                                self.last_lockfile = Some(actual);
                            }
                            return Ok(InstallSummary {
                                reify: Some(ReifyReport {
                                    changes: Vec::new(),
                                    inventory,
                                    peer_warnings,
                                }),
                                packages_installed: 0,
                                cache_hits: 0,
                                cache_misses: 0,
                                lockfile_path,
                                timing: Some(self.finish_timing(&collector)),
                                funding_count: cached_funding,
                            });
                        } else if !self.options.is_global {
                            known_hidden_invalid = true;
                        }
                    }
                }
            }
        }

        if !self.options.dry_run {
            crate::trash::cleanup_leftover_trash(&self.options.project_dir);
        }

        let readonly_manifest_opt: Option<Manifest> = if !self.options.is_global {
            Some(match root_manifest_ro_opt.clone() {
                Some(m) => m,
                None => Manifest::from_file_readonly(&manifest_path)
                    .context("Failed to parse project package.json")?,
            })
        } else {
            None
        };

        let workspace_discovery = if let Some(ref ro_manifest) = readonly_manifest_opt {
            Some(discover_workspaces_from_manifest(
                &self.options.project_dir,
                ro_manifest,
            ))
        } else {
            None
        };
        let discovered_members = workspace_discovery
            .as_ref()
            .and_then(|res| res.as_ref().ok())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        // npm-package-arg rejects unknown spec protocols (yarn/pnpm's
        // `workspace:`, `patch:`, `link:`...) while loading the root and
        // workspace edges, before anything is resolved.
        if let Some(ref ro_manifest) = readonly_manifest_opt {
            let manifests =
                std::iter::once(ro_manifest).chain(discovered_members.iter().map(|m| &m.manifest));
            for m in manifests {
                // Node#loadDeps: one edge per name, later types replacing
                // earlier ones (peer, unless legacy, then prod, optional, dev).
                let mut effective: BTreeMap<&String, &String> = BTreeMap::new();
                let peers = (!self.options.legacy_peer_deps).then_some(&m.peer_dependencies);
                for deps in peers.into_iter().chain([
                    &m.dependencies,
                    &m.optional_dependencies,
                    &m.dev_dependencies,
                ]) {
                    effective.extend(deps.iter());
                }
                for spec in effective.into_values() {
                    if let Some(protocol) = rnpm_core::spec::unsupported_protocol(spec) {
                        return Err(anyhow!(
                            "npm error code EUNSUPPORTEDPROTOCOL
npm error Unsupported URL Type \"{protocol}\": {spec}"
                        ));
                    }
                }
            }
        }

        // Fast path: if package.json matches existing committed lockfile and no package args were passed,
        // take the exact same reification fast path as `ci` without re-resolving through network metadata or calling solver!
        if self.options.packages.is_empty()
            && self.options.unlocked_packages.is_empty()
            && self.options.vulnerability_constraints.is_empty()
            && !self.options.force
            && !self.options.package_lock_only
            && self.options.workspace.is_empty()
            && self.options.package_lock_enabled()
        {
            if let Some(ref ro_manifest) = readonly_manifest_opt {
                let (lockfile_path, _) = resolve_lockfile_path(&self.options.project_dir);
                if lockfile_path.exists() {
                    // An old lock is always rebuilt and rewritten, as npm does.
                    if let Some(lockfile_str) = std::fs::read_to_string(&lockfile_path)
                        .ok()
                        .filter(|s| !legacy_lock::is_old_lockfile(s))
                    {
                        let parsed_lockfile =
                            if let Ok(lf) = LockfileV3::from_json_str_readonly(&lockfile_str) {
                                if lf.lockfile_version == 3 && !lf.packages.is_empty() {
                                    Ok(lf)
                                } else {
                                    rnpm_lockfile::parse_and_migrate(&lockfile_str)
                                }
                            } else {
                                rnpm_lockfile::parse_and_migrate(&lockfile_str)
                            };
                        if let Ok(existing_lockfile) = parsed_lockfile {
                            if existing_lockfile.matches_manifest_ext_with_workspaces(
                                ro_manifest,
                                !self.options.omit_dev,
                                false,
                                Some(discovered_members),
                            ) {
                                info!(
                                    "Lockfile matches manifest: taking lockfile reification fast path"
                                );
                                match self
                                    .run_ci_internal_with_preloaded(
                                        false,
                                        Some((lockfile_str, existing_lockfile)),
                                        Some(ro_manifest.clone()),
                                        workspace_discovery.as_ref().and_then(|r| r.as_ref().ok()).cloned(),
                                    )
                                    .await
                                {
                                    Ok(summary) => return Ok(summary),
                                    Err(err) => {
                                        let err_msg = err.to_string();
                                        if err_msg.contains("ELOCKFILE_DRIFT")
                                            || (err_msg.contains("EUSAGE")
                                                && err_msg.contains("Missing:"))
                                        {
                                            warn!("Lockfile drift or missing entries detected during fast path; falling back to full solver: {err_msg}");
                                        } else {
                                            return Err(err);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Only allocate DOM-preserving Manifest when fast paths miss and we enter the solver path.
        let mut manifest = if !self.options.is_global {
            if let Some(ref bytes) = root_pkg_bytes_opt {
                Manifest::from_slice(bytes).context("Failed to parse project package.json")?
            } else if manifest_path.exists() {
                Manifest::from_file(&manifest_path)
                    .context("Failed to parse project package.json")?
            } else {
                return Err(anyhow!(
                    "package.json not found in {}",
                    self.options.project_dir.display()
                ));
            }
        } else {
            let mut m = if manifest_path.exists() {
                Manifest::from_file(&manifest_path).unwrap_or_else(|_| Manifest {
                    name: Some("global-packages".to_string()),
                    version: Some("1.0.0".to_string()),
                    ..Default::default()
                })
            } else {
                Manifest {
                    name: Some("global-packages".to_string()),
                    version: Some("1.0.0".to_string()),
                    ..Default::default()
                }
            };
            let global_nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
            for (pkg_name, ver) in scan_global_packages(&global_nm) {
                m.dependencies.entry(pkg_name).or_insert(ver);
            }
            m
        };

        // 0. Discover workspace members (if any)
        let mut workspace_members = match workspace_discovery {
            Some(res) => res.map_err(|e| anyhow!("Failed to discover workspaces: {e}"))?,
            None => Vec::new(),
        };

        for filter in &self.options.workspace {
            if !workspace_members.iter().any(|member| {
                rnpm_lifecycle::matches_filter(
                    filter,
                    &member.name,
                    &member.path,
                    &self.options.project_dir,
                )
            }) {
                return Err(anyhow!(
                    "npm error No workspaces found:\nnpm error   --workspace={filter}"
                ));
            }
        }

        let (targeted_workspace_indices, target_root) = save::resolve_targeted_workspaces(
            &workspace_members,
            &self.options.workspace,
            self.options.workspaces,
            self.options.workspace_root,
        );

        struct AddedPkgInfo {
            name: String,
            #[allow(dead_code)]
            user_spec: Option<String>,
            target: PackageTarget,
        }
        let mut added_pkgs: Vec<AddedPkgInfo> = Vec::new();

        for raw_pkg in &self.options.packages {
            let trimmed = raw_pkg.trim();
            if trimmed.is_empty() {
                continue;
            }

            if trimmed.contains('\0') {
                return Err(anyhow!("Package argument contains null character"));
            }

            let is_remote = trimmed.starts_with("http://")
                || trimmed.starts_with("https://")
                || trimmed.starts_with("git://")
                || trimmed.starts_with("git+")
                || trimmed.starts_with("github:")
                || trimmed.starts_with("gitlab:")
                || trimmed.starts_with("bitbucket:");

            let is_path = !is_remote
                && !trimmed.starts_with("file:")
                && (trimmed.starts_with("./")
                    || trimmed.starts_with("../")
                    || trimmed.starts_with(".\\")
                    || trimmed.starts_with("..\\")
                    || trimmed.starts_with('/')
                    || trimmed.starts_with('\\')
                    || (trimmed.len() > 2
                        && trimmed.as_bytes()[1] == b':'
                        && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'))
                    || trimmed.ends_with(".tgz")
                    || trimmed.ends_with(".tar.gz")
                    || trimmed.ends_with(".tar")
                    || Path::new(trimmed).exists());

            let formatted_input = if is_path {
                format!("file:{}", trimmed)
            } else {
                trimmed.to_string()
            };

            let mut spec = PackageSpec::parse(&formatted_input)
                .map_err(|e| anyhow!("Failed to parse package specifier '{trimmed}': {e}"))?;

            let inner_target = match &spec.target {
                PackageTarget::Alias { target, .. } => target.as_ref(),
                t => t,
            };

            // Discover real package name from manifest for File, Url, Git targets
            match inner_target {
                PackageTarget::File(p) => {
                    let abs_path = if p.is_absolute() {
                        p.clone()
                    } else {
                        self.options.project_dir.join(p)
                    };
                    let p_clean = p.to_string_lossy();
                    let lower = p_clean.to_ascii_lowercase();
                    let is_archive = lower.ends_with(".tgz")
                        || lower.ends_with(".tar.gz")
                        || lower.ends_with(".tar")
                        || (abs_path.exists() && abs_path.is_file());
                    let kind = if is_archive {
                        policy::SourceKind::File
                    } else {
                        policy::SourceKind::Directory
                    };
                    policy::check_source_gate(&self.source_policy, kind, true)?;
                    if abs_path.is_file() {
                        if let Ok(bytes) = std::fs::read(&abs_path) {
                            if let Ok(m) = inspect_manifest_from_tarball(&bytes) {
                                if let Some(ref real_name) = m.name {
                                    spec.name = real_name.clone();
                                }
                            }
                        }
                    } else if abs_path.is_dir() {
                        let pkg_json = abs_path.join("package.json");
                        if let Ok(content) = std::fs::read_to_string(&pkg_json) {
                            if let Ok(m) = serde_json::from_str::<Manifest>(&content) {
                                if let Some(ref real_name) = m.name {
                                    spec.name = real_name.clone();
                                }
                            }
                        }
                    }
                }
                PackageTarget::Url(u) => {
                    let kind = policy::SourceKind::Remote;
                    policy::check_source_gate(&self.source_policy, kind, true)?;

                    let u_str = u.as_str();
                    let bytes = if self.options.offline {
                        if let Ok(Some((_entry, data))) = self.cache().get(u_str) {
                            Some(data)
                        } else {
                            return Err(anyhow!(
                                "npm error code ENOTCACHED\nnpm error request to {u_str} failed: cache mode is 'only-if-cached' but no cached response is available."
                            ));
                        }
                    } else if self.options.prefer_offline {
                        if let Ok(Some((_entry, data))) = self.cache().get(u_str) {
                            Some(data)
                        } else {
                            self.registry_client()
                                .download_tarball_bytes(u_str)
                                .await
                                .ok()
                        }
                    } else {
                        self.registry_client()
                            .download_tarball_bytes(u_str)
                            .await
                            .ok()
                    };

                    if let Some(bytes) = bytes {
                        if let Ok(m) = inspect_manifest_from_tarball(&bytes) {
                            if let Some(ref real_name) = m.name {
                                spec.name = real_name.clone();
                            }
                        }
                    }
                }
                PackageTarget::Git { .. } => {
                    policy::check_source_gate(&self.source_policy, policy::SourceKind::Git, true)?;
                    let git_fetcher = crate::git::GitFetcher::new(self.cache().root());
                    if let Ok(resolved) = git_fetcher
                        .resolve_git_dependency(inner_target, self.options.offline)
                        .await
                    {
                        if let Some(ref real_name) = resolved.manifest.name {
                            spec.name = real_name.clone();
                        }
                    }
                }
                PackageTarget::Tag(_) | PackageTarget::Range(_) | PackageTarget::Version(_) => {
                    policy::check_source_gate(&self.source_policy, policy::SourceKind::Registry, true)?;
                }
                _ => {}
            }

            if spec.name.contains("..")
                || spec.name.contains(':')
                || spec.name.contains('\\')
                || spec.name.contains('\0')
            {
                return Err(anyhow!(
                    "Package name '{}' contains illegal path characters",
                    spec.name
                ));
            }
            rnpm_fs::validate_entry_path(Path::new(&spec.name))
                .map_err(|e| anyhow!("Invalid package name '{}': {e}", spec.name))?;

            let user_spec = if let Some(at_idx) = trimmed.rfind('@') {
                let slash_idx = trimmed.find('/').unwrap_or(0);
                if at_idx > slash_idx {
                    Some(trimmed[at_idx + 1..].trim().to_string())
                } else {
                    None
                }
            } else {
                None
            };

            let solver_spec = match &spec.target {
                PackageTarget::Tag(t) => t.clone(),
                PackageTarget::Range(r) => user_spec.clone().unwrap_or_else(|| r.to_string()),
                PackageTarget::Version(v) => v.to_string(),
                PackageTarget::File(p) => {
                    let rel = if p.is_absolute() {
                        let project_dir = self
                            .options
                            .project_dir
                            .canonicalize()
                            .unwrap_or_else(|_| self.options.project_dir.clone());
                        let target_path = p.canonicalize().unwrap_or_else(|_| p.clone());
                        let proj_stripped = rnpm_shim::path::strip_verbatim_prefix(&project_dir);
                        let target_stripped = rnpm_shim::path::strip_verbatim_prefix(&target_path);
                        rnpm_shim::path::compute_relative_path(&proj_stripped, &target_stripped)
                            .unwrap_or_else(|_| rnpm_core::to_posix_path(&p.to_string_lossy()))
                    } else {
                        rnpm_core::to_posix_path(&p.to_string_lossy())
                    };
                    let clean_rel = rel.strip_prefix("./").unwrap_or(&rel).to_string();
                    spec.target = PackageTarget::File(PathBuf::from(&clean_rel));
                    format!("file:{clean_rel}")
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
                PackageTarget::Alias {
                    name: real_name,
                    target,
                } => {
                    format!("npm:{}@{}", real_name, target)
                }
                PackageTarget::Url(u) => u.to_string(),
            };

            let insert_dep = |m: &mut Manifest| {
                if self.options.save_bundle && !self.options.save_peer {
                    save::bundle_manifest_dep(m, &spec.name);
                }
                if self.options.save_dev {
                    m.dev_dependencies
                        .insert(spec.name.clone(), solver_spec.clone());
                    m.dependencies.remove(&spec.name);
                    m.optional_dependencies.remove(&spec.name);
                    m.peer_dependencies.remove(&spec.name);
                } else if self.options.save_optional {
                    m.optional_dependencies
                        .insert(spec.name.clone(), solver_spec.clone());
                    m.dependencies.remove(&spec.name);
                    m.dev_dependencies.remove(&spec.name);
                    m.peer_dependencies.remove(&spec.name);
                } else if self.options.save_peer {
                    m.peer_dependencies
                        .insert(spec.name.clone(), solver_spec.clone());
                    m.dependencies.remove(&spec.name);
                    m.dev_dependencies.remove(&spec.name);
                    m.optional_dependencies.remove(&spec.name);
                } else {
                    m.dependencies
                        .insert(spec.name.clone(), solver_spec.clone());
                    m.dev_dependencies.remove(&spec.name);
                    m.optional_dependencies.remove(&spec.name);
                    m.peer_dependencies.remove(&spec.name);
                }
            };

            if target_root {
                insert_dep(&mut manifest);
            }
            for &idx in &targeted_workspace_indices {
                insert_dep(&mut workspace_members[idx].manifest);
            }

            added_pkgs.push(AddedPkgInfo {
                name: spec.name,
                user_spec,
                target: spec.target,
            });
        }

        let project_name = manifest
            .name
            .clone()
            .unwrap_or_else(|| "project".to_string());
        let project_version = manifest.version.clone();

        // Validate dependency names for path containment
        for dep_name in manifest
            .dependencies
            .keys()
            .chain(manifest.dev_dependencies.keys())
            .chain(manifest.optional_dependencies.keys())
            .chain(manifest.peer_dependencies.keys())
        {
            if dep_name.contains("..")
                || dep_name.contains(':')
                || dep_name.contains('\\')
                || dep_name.contains('\0')
            {
                return Err(anyhow!(
                    "Package name '{dep_name}' contains illegal path characters"
                ));
            }
            rnpm_fs::validate_entry_path(Path::new(dep_name))
                .map_err(|e| anyhow!("Invalid package name '{dep_name}': {e}"))?;
        }

        // npm resolves (and locks) the whole tree; --omit only limits what is
        // reified, so dev/optional dependencies stay in the manifest here.

        let ws_graph_opt = if !workspace_members.is_empty() {
            Some(
                WorkspaceDependencyGraph::construct(&workspace_members)
                    .map_err(|e| anyhow!("Workspace dependency error: {e}"))?,
            )
        } else {
            None
        };

        drop(_plan_span);
        collector.record_phase(Phase::Plan, plan_start.elapsed());

        let metadata_start = std::time::Instant::now();
        let _meta_span = tracing::info_span!("metadata").entered();

        let root_declared = Arc::new(if self.options.force_non_root_policy {
            HashSet::new()
        } else {
            self.collect_root_declared(&manifest, &workspace_members)
        });
        let root_registry_declared = Arc::new(if self.options.force_non_root_policy {
            HashSet::new()
        } else {
            self.collect_root_registry_declared(&manifest, &workspace_members)
        });

        let is_root_manifest = !self.options.force_non_root_policy;
        let check_manifest_deps = |m: &Manifest| -> Result<()> {
            for map in [
                &m.dependencies,
                &m.dev_dependencies,
                &m.optional_dependencies,
                &m.peer_dependencies,
            ] {
                for spec in map.values() {
                    let kind = policy::parse_source_kind(spec);
                    policy::check_source_gate(&self.source_policy, kind, is_root_manifest)?;
                }
            }
            Ok(())
        };
        check_manifest_deps(&manifest)?;
        for member in &workspace_members {
            check_manifest_deps(&member.manifest)?;
        }

        // 1. Resolve dependency graph via Solver directly
        let handle = tokio::runtime::Handle::current();
        let metadata_cache = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let custom_metadata_cache = Arc::new(std::sync::Mutex::new(HashMap::new()));
        self.populate_custom_target_metadata(
            &manifest,
            &custom_metadata_cache,
            &root_declared,
            true,
        )
        .await?;
        for member in &workspace_members {
            self.populate_custom_target_metadata(
                &member.manifest,
                &custom_metadata_cache,
                &root_declared,
                true,
            )
            .await?;
        }

        let loc_base_dir = if self.options.is_global {
            if cfg!(windows) {
                self.options.project_dir.clone()
            } else {
                self.options.project_dir.join("lib")
            }
        } else {
            self.options.project_dir.clone()
        };

        let global_disk_metadata_cache = Arc::new(std::sync::Mutex::new(HashMap::new()));
        if self.options.is_global {
            let global_nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
            populate_global_disk_metadata(&global_nm, &global_disk_metadata_cache);
        }

        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        let mut hydrated_locations = HashSet::new();
        let mut old_lockfile = false;
        let existing_lockfile = if !self.options.package_lock_enabled() {
            None
        } else if lockfile_path.exists() {
            let raw = std::fs::read_to_string(&lockfile_path).ok();
            let mut lock = raw
                .as_deref()
                .and_then(|s| rnpm_lockfile::parse_and_migrate(s).ok());
            if let Some(ref lock) = lock {
                self.check_source_policy(lock, &manifest, &workspace_members)?;
            }
            if let Some(lock) = lock
                .as_mut()
                .filter(|_| raw.as_deref().is_some_and(legacy_lock::is_old_lockfile))
            {
                old_lockfile = true;
                // A package named on the command line (install or update) is
                // re-resolved from full metadata, so npm writes a fresh entry;
                // its trimmed manifest must never shadow that.
                let named: HashSet<String> = added_pkgs
                    .iter()
                    .map(|a| a.name.clone())
                    .chain(self.options.unlocked_packages.iter().cloned())
                    .collect();
                hydrated_locations = self
                    .hydrate_old_lockfile(lock, raw.as_deref().unwrap_or_default(), &named)
                    .await;
            }
            lock.map(Arc::new)
        } else if self.options.is_global {
            LockfileV3::load_hidden(&loc_base_dir).ok().map(Arc::new)
        } else {
            None
        };
        let existing_lockfile_for_merge = existing_lockfile.clone();

        let prefer_offline = self.options.prefer_offline
            || std::env::var("npm_config_prefer_offline")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);

        // A named package in an old lock is re-resolved from registry
        // metadata, never from its migrated or trimmed hydrated entry.
        let unlocked_packages: HashSet<String> = self
            .options
            .unlocked_packages
            .iter()
            .cloned()
            .chain(
                added_pkgs
                    .iter()
                    .filter(|_| old_lockfile)
                    .map(|a| a.name.clone()),
            )
            .collect();
        let had_cached_indices = self.cache().has_any_index_entries();
        let had_cached_blobs = self.cache().has_any_blobs();
        let had_existing_packs_early = self.pack_store().has_any_packs();
        let pending_packument_writes =
            Arc::new(std::sync::Mutex::new(Vec::<tokio::task::JoinHandle<()>>::new()));
        let _cache_writes_guard = AbortCacheWritesOnDrop(Arc::clone(&pending_packument_writes));
        let full_packument_fetched = Arc::new(std::sync::Mutex::new(HashSet::<String>::new()));
        let unified_cache_write_sem = Arc::new(tokio::sync::Semaphore::new(
            if self.writer_cfg_arc_ref().is_hdd { 4 } else { 16 },
        ));
        let enable_tarball_prefetch = !self.options.offline
            && !self.options.dry_run
            && !self.options.package_lock_only
            && !self.options.prefer_online
            && !self.options.is_global
            && !self.options.omit_dev
            && !self.options.omit_optional
            && !self.options.omit_peer
            && self.options.workspace.is_empty()
            && !self.options.workspaces
            && self.options.install_strategy != InstallStrategy::Linked
            && self.source_policy.is_unrestricted()
            && !had_existing_packs_early
            && !had_cached_blobs;
        let prefetched_tarballs: Option<PrefetchedTarballMap> = enable_tarball_prefetch
            .then(|| Arc::new(std::sync::Mutex::new(HashMap::new())));
        let _prefetch_guard = prefetched_tarballs
            .as_ref()
            .map(|m| AbortPrefetchOnDrop(Arc::clone(m)));
        let provider = RegistryPackageProvider {
            client: self.registry_client().clone(),
            handle,
            metadata_cache,
            custom_metadata_cache,
            global_disk_metadata_cache,
            cache: self.cache().clone(),
            offline: self.options.offline,
            prefer_offline,
            prefer_online: self.options.prefer_online,
            named_packages: added_pkgs.iter().map(|a| a.name.clone()).collect(),
            git_fetcher: crate::git::GitFetcher::new(self.cache().root()),
            lockfile: existing_lockfile.clone(),
            unlocked_packages: unlocked_packages.clone(),
            source_policy: self.source_policy.clone(),
            root_declared: root_declared.clone(),
            root_registry_declared: root_registry_declared.clone(),
            pending_cache_writes: Arc::clone(&pending_packument_writes),
            cache_write_sem: Arc::clone(&unified_cache_write_sem),
            had_cached_indices,
            prefetched_tarballs: prefetched_tarballs.clone(),
            prefetch_memory_slots: Arc::new(tokio::sync::Semaphore::new(SPECULATIVE_MEMORY_SLOTS)),
            pack_store: self.pack_store_arc(),
            full_packument_fetched: Arc::clone(&full_packument_fetched),
            io_semaphore: Arc::clone(&self.io_semaphore),
            target_platform: self.options.platform(),
            before_cutoff: self.options.before_cutoff,
            min_release_age_exclude: self.options.min_release_age_exclude.clone(),
        };

        let resolver_options = ResolverOptions {
            platform: self.options.platform(),
            dev: true,
            legacy_peer_deps: self.options.legacy_peer_deps,
            strict_peers: !self.options.legacy_peer_deps,
            strict_peer_deps: self.options.strict_peer_deps,
            repair_optional_peers: !self.options.no_save
                || !self.options.packages.is_empty()
                || !self.options.unlocked_packages.is_empty()
                || !self.options.vulnerability_constraints.is_empty(),
            lockfile: existing_lockfile,
            unlocked_packages,
            vulnerability_constraints: self.options.vulnerability_constraints.clone(),
            force: self.options.force,
            install_strategy: match self.options.install_strategy {
                InstallStrategy::Nested => rnpm_solver::hoisting::PlacementStrategy::Nested,
                InstallStrategy::Shallow => rnpm_solver::hoisting::PlacementStrategy::Shallow,
                // The linked layout is built from npm's hoisted ideal tree.
                InstallStrategy::Hoisted | InstallStrategy::Linked => {
                    rnpm_solver::hoisting::PlacementStrategy::Hoisted
                }
            },
            prefer_dedupe: self.options.prefer_dedupe,
        };

        let mut graph = if !workspace_members.is_empty() {
            let members = workspace_members.clone();
            let mut root_m = manifest.clone();
            // A root bundle is installed normally; only dependency-owned
            // bundles are supplied by their owner's tarball.
            root_m.bundled_dependencies = None;
            tokio::task::spawn_blocking(move || {
                resolve_workspace_graph(&root_m, &members, &provider, &resolver_options)
                    .map_err(|e| anyhow::Error::from(e).context("Workspace dependency error"))
            })
            .await
            .map_err(|e| anyhow!("Solver task panicked: {e}"))??
        } else {
            let mut root_m = manifest.clone();
            root_m.bundled_dependencies = None;
            tokio::task::spawn_blocking(move || {
                let overrides = Overrides::from_manifest(&root_m)
                    .map_err(|e| anyhow!("Failed to parse overrides: {e}"))?;
                let solver = Solver::new(&provider, resolver_options, overrides);
                solver.resolve(&root_m).map_err(anyhow::Error::from)
            })
            .await
            .map_err(|e| anyhow!("Solver task panicked: {e}"))??
        };

        drop(_meta_span);
        collector.record_phase(Phase::Metadata, metadata_start.elapsed());

        // 2. Post-solve: finalize versions for added packages in manifest
        if !added_pkgs.is_empty() {
            for added in &added_pkgs {
                let resolved_ver = graph
                    .nodes
                    .get(&format!("node_modules/{}", added.name))
                    .or_else(|| {
                        graph
                            .nodes
                            .values()
                            .find(|n| n.install_name == added.name || n.name == added.name)
                    })
                    .map(|n| n.version.as_str())
                    .unwrap_or("1.0.0");

                let final_spec = save::compute_save_spec(
                    &added.target,
                    resolved_ver,
                    self.options.save_exact,
                    self.options.save_prefix.as_deref(),
                );

                if target_root {
                    save::insert_manifest_dep(
                        &mut manifest,
                        &added.name,
                        &final_spec,
                        self.options.save_dev,
                        self.options.save_optional,
                        self.options.save_peer,
                    );
                }
                for &idx in &targeted_workspace_indices {
                    let member_spec = save::member_relative_file_spec(
                        &final_spec,
                        &workspace_members[idx].relative_path,
                    );
                    save::insert_manifest_dep(
                        &mut workspace_members[idx].manifest,
                        &added.name,
                        &member_spec,
                        self.options.save_dev,
                        self.options.save_optional,
                        self.options.save_peer,
                    );
                }
            }

            // Save package.json unless --no-save was passed, in global mode, or skip_manifest_save is set
            if !self.options.is_global
                && !self.options.no_save
                && !self.options.skip_manifest_save
                && !self.options.dry_run
            {
                let mut paths = Vec::new();
                if target_root {
                    paths.push(self.options.project_dir.join("package.json"));
                }
                for &idx in &targeted_workspace_indices {
                    let rel = &workspace_members[idx].relative_path;
                    paths.push(self.options.project_dir.join(rel).join("package.json"));
                }
                let rollback_entries: Vec<(PathBuf, Vec<u8>)> = paths
                    .into_iter()
                    .filter_map(|p| {
                        let resolved = rnpm_core::resolve_atomic_write_target(&p).unwrap_or(p);
                        std::fs::read(&resolved).ok().map(|b| (resolved, b))
                    })
                    .collect();
                save::save_manifests(
                    &self.options.project_dir,
                    &manifest,
                    target_root,
                    &workspace_members,
                    &targeted_workspace_indices,
                )?;
                // Register outer rollback only after save_manifests succeeds so a preflight
                // rejection never rewrites untouched manifests on unwind.
                self.manifest_rollback = rollback_entries;
            } else if self.options.dry_run && !self.options.silent {
                for added in &added_pkgs {
                    println!("rnpm: would add {} to package.json", added.name);
                }
            }
        }

        // If this is a global install, isolate dependencies so that only top-level
        // packages live directly under root node_modules, and their transitive
        // dependencies are nested under node_modules/<top-pkg>/node_modules/...
        if self.options.is_global {
            isolate_global_dependencies(&mut graph, &manifest);
            if let Some(ref existing) = existing_lockfile_for_merge {
                for (loc, node) in &mut graph.nodes {
                    if let Some(old_pkg) = existing.packages.get(loc) {
                        if node.resolved.is_none() {
                            node.resolved = old_pkg.resolved.clone();
                        }
                        if node.integrity.is_none() {
                            node.integrity = old_pkg.integrity.clone();
                        }
                        if old_pkg.link == Some(true) {
                            node.flags.link = true;
                        }
                    }
                }
            }
        }

        let mut lockfile = graph.to_lockfile_v3(&project_name, project_version.as_deref());
        self.check_source_policy(&lockfile, &manifest, &workspace_members)?;
        if let Some(ref existing) = existing_lockfile_for_merge {
            for (loc, pkg) in &mut lockfile.packages {
                if loc.is_empty() {
                    continue;
                }
                if let Some(old_pkg) = existing.packages.get(loc) {
                    let is_added_pkg = added_pkgs.iter().any(|a| {
                        loc == &format!("node_modules/{}", a.name)
                            || loc.starts_with(&format!("node_modules/{}/", a.name))
                    });
                    // A named package's v1 entry is only the trimmed hydration;
                    // npm writes the re-resolved node.
                    if old_lockfile && is_added_pkg {
                        continue;
                    }
                    if (self.options.is_global && !is_added_pkg)
                        || (pkg.version == old_pkg.version
                            && pkg.resolved == old_pkg.resolved
                            && pkg.integrity == old_pkg.integrity
                            && pkg.dependencies == old_pkg.dependencies
                            && pkg.peer_dependencies == old_pkg.peer_dependencies
                            && pkg.optional_dependencies == old_pkg.optional_dependencies)
                    {
                        *pkg = old_pkg.clone();
                    }
                }
            }
        }
        if let Some(root_pkg) = lockfile.root_package_mut() {
            if target_root {
                save::sync_lockfile_package_entry(root_pkg, &manifest);
                if self.options.save_optional {
                    for added in &added_pkgs {
                        root_pkg.dependencies.get_or_insert_default().insert(
                            added.name.clone(),
                            added.user_spec.clone().unwrap_or_else(|| "*".into()),
                        );
                    }
                }
            }
            if !manifest.workspace_patterns().is_empty() {
                root_pkg.workspaces = Some(manifest.workspace_patterns());
            }
        }

        save::mark_root_bundles(&mut lockfile, &graph, &manifest);

        for member in &workspace_members {
            let pkg = lockfile
                .packages
                .entry(member.relative_path.clone())
                .or_default();
            pkg.version = member.manifest.version.clone();
            save::sync_lockfile_package_entry(pkg, &member.manifest);
            let folder_name = member.relative_path.rsplit('/').next().unwrap_or("");
            pkg.name = (folder_name != member.name).then(|| member.name.clone());

            if !member.name.is_empty() {
                let m_name = &member.name;
                let link_loc = format!("node_modules/{m_name}");
                let clean_rel = member
                    .relative_path
                    .strip_prefix("./")
                    .unwrap_or(&member.relative_path);
                lockfile
                    .packages
                    .entry(link_loc)
                    .or_insert_with(|| LockfilePackage {
                        resolved: Some(clean_rel.to_string()),
                        link: Some(true),
                        ..Default::default()
                    });
            }
        }

        bundled::inflate(
            &mut lockfile,
            self.cache(),
            self.registry_client(),
            self.options.offline,
            &self.options.project_dir,
        )
        .await?;

        // 3. For --package-lock-only, write package-lock.json and skip disk reification & lifecycle scripts
        if self.options.package_lock_only {
            self.enrich_lockfile_from_registry(&mut lockfile).await?;
            if let Some(ref existing) = existing_lockfile_for_merge {
                legacy_lock::restore_hydrated_entries(&mut lockfile, existing, &hydrated_locations);
            }
            for (loc, node) in &graph.nodes {
                if let Some(ref res) = node.resolved {
                    if let Some(rel_file) = res.strip_prefix("file:") {
                        let abs_file = self.options.project_dir.join(rel_file);
                        if is_directory_dependency(&abs_file) {
                            let clean_rel = link_target_rel(rel_file);
                            let clean_rel = clean_rel.as_str();
                            if installs_as_copy(self.options.install_links, clean_rel) {
                                lockfile.insert_package(
                                    loc,
                                    packed_directory_entry(&abs_file, clean_rel, node),
                                );
                                continue;
                            }
                            let link_entry = LockfilePackage {
                                resolved: Some(clean_rel.to_string()),
                                link: Some(true),
                                ..Default::default()
                            };
                            lockfile.insert_package(loc, link_entry);

                            // A self link (`"."`) targets the root, which already has an entry.

                            if !clean_rel.is_empty() {
                                lockfile.insert_package(
                                    clean_rel,
                                    directory_target_entry(&abs_file, clean_rel, node),
                                );
                            }
                        }
                    }
                }
            }

            let lockfile_path = project_lockfile_path(&self.options.project_dir);
            if !self.options.dry_run
                && self.options.package_lock_enabled()
                && !self.options.no_save
                && !self.options.is_global
            {
                let _lock_guard = collector.enter_phase(Phase::Lockfile);
                let mut lockfile_guard = FileRollbackGuard::new();
                lockfile_guard.snapshot(&lockfile_path);
                lockfile
                    .save_to_file_version_formatted_option(
                        &lockfile_path,
                        self.options.effective_lockfile_version(),
                        self.options.effective_format_package_lock(),
                    )
                    .with_context(|| format!("Failed to save {}", lockfile_path.display()))?;
                lockfile_guard.disarm();
                self.manifest_rollback.clear();
            }

            let peer_warnings = self
                .peer_conflict_warnings(&graph, existing_lockfile_for_merge.as_deref())
                .await;
            flush_pending_packument_writes(&pending_packument_writes).await;
            return Ok(InstallSummary {
                reify: (!peer_warnings.is_empty()).then_some(ReifyReport {
                    peer_warnings,
                    inventory: lockfile.packages.len(),
                    ..Default::default()
                }),
                packages_installed: 0,
                cache_hits: 0,
                cache_misses: 0,
                lockfile_path,
                timing: Some(self.finish_timing(&collector)),
                funding_count: None,
            });
        }

        // A filtered reify persists the whole ideal tree publicly, but only
        // materializes the selected workspaces and their dependency closure.
        let reify_locations = if !self.options.workspace.is_empty() || self.options.workspaces {
            let mut selected: HashSet<String> = targeted_workspace_indices
                .iter()
                .flat_map(|&i| {
                    let m = &workspace_members[i];
                    [m.relative_path.clone(), format!("node_modules/{}", m.name)]
                })
                .collect();
            if target_root {
                selected.insert(String::new());
            }
            loop {
                let before = selected.len();
                for edge in &graph.edges {
                    if selected.contains(&edge.from_location) {
                        selected.insert(edge.to_location.clone());
                    }
                }
                for (loc, node) in &graph.nodes {
                    if selected.contains(loc) && node.flags.link {
                        if let Some(target) = &node.resolved {
                            selected.insert(target.clone());
                        }
                    }
                }
                if selected.len() == before {
                    break;
                }
            }
            Some(selected)
        } else {
            None
        };

        // npm reify-output: diff the actual tree on disk against the ideal tree.
        let mut validated_hidden: Option<LockfileV3> =
            if !self.options.is_global && !self.options.force {
                crate::fast_path::validate_hidden_lockfile_actual_tree(
                    &self.options.project_dir,
                    Some(&self.options),
                )
            } else {
                None
            };
        let mut reify_report = (!self.options.is_global).then(|| {
            let actual_owned;
            let actual = if let Some(ref hidden) = validated_hidden {
                &hidden.packages
            } else {
                actual_owned = reify_report::load_actual(
                    &self.options.project_dir,
                    false,
                    existing_lockfile_for_merge.as_ref().map(|l| &l.packages),
                );
                &actual_owned
            };
            let rank = reify_report::placement_rank(
                &lockfile.packages,
                existing_lockfile_for_merge.as_ref().map(|l| &l.packages),
            );
            reify_report_for(
                &self.options,
                &lockfile,
                actual,
                reify_locations.as_ref(),
                Some(&rank),
            )
        });

        if let Some(report) = &mut reify_report {
            report.peer_warnings = self
                .peer_conflict_warnings(&graph, existing_lockfile_for_merge.as_deref())
                .await;
        }

        // 3b. For --dry-run, simulate installation and report what would be installed
        if self.options.dry_run {
            self.dry_run_ideal = Some(lockfile.clone());
            let mut packages_installed = 0;
            for (loc, node) in &graph.nodes {
                if reify_locations
                    .as_ref()
                    .is_some_and(|locations| !locations.contains(loc))
                {
                    continue;
                }
                if loc.is_empty() {
                    continue;
                }
                if self.options.omit_dev && node.flags.dev {
                    continue;
                }
                if self.options.omit_optional && node.flags.optional {
                    continue;
                }
                if self.options.omit_peer && node.flags.peer {
                    continue;
                }
                if workspace_members.iter().any(|m| &m.relative_path == loc) {
                    continue;
                }
                if node.flags.skipped {
                    continue;
                }
                let is_optional = node.flags.optional || node.flags.dev_optional;
                if is_optional {
                    let host_platform = self.options.platform();
                    let is_compat = rnpm_solver::is_platform_compatible(
                        &host_platform,
                        node.os.as_deref(),
                        node.cpu.as_deref(),
                        node.libc.as_deref(),
                    );
                    if !is_compat {
                        continue;
                    }
                }
                packages_installed += 1;
            }

            flush_pending_packument_writes(&pending_packument_writes).await;
            return Ok(InstallSummary {
                reify: reify_report,
                packages_installed,
                cache_hits: 0,
                cache_misses: 0,
                lockfile_path,
                timing: Some(self.finish_timing(&collector)),
                funding_count: None,
            });
        }

        // 2. Build proper nested node_modules trees and lockfile v3 from solver graph
        let (node_modules_dir, root_bin_dir, loc_base_dir) = if self.options.is_global {
            let nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
            let bin = rnpm_config::find_global_bin_dir(&self.options.project_dir);
            let base = if cfg!(windows) {
                self.options.project_dir.clone()
            } else {
                self.options.project_dir.join("lib")
            };
            (nm, bin, base)
        } else {
            let nm = self.options.project_dir.join("node_modules");
            let bin = nm.join(".bin");
            let base = self.options.project_dir.clone();
            (nm, bin, base)
        };
        if !self.options.is_global {
            unlink_symlinked_dir(&node_modules_dir)?;
            if self.options.bin_links {
                unlink_symlinked_dir(&root_bin_dir)?;
            }
        }
        let nm_existed_before = path_exists_or_reparse(&node_modules_dir);
        std::fs::create_dir_all(&node_modules_dir).context("Failed to create node_modules")?;
        if self.options.bin_links {
            std::fs::create_dir_all(&root_bin_dir).context("Failed to create bin dir")?;
        }

        // Milestone M3: Diff ideal tree against actual tree (node_modules/.package-lock.json)
        // A linked tree's hidden lockfile describes the isolated store, not
        // the hoisted plan: diffing the two would delete every store folder.
        // reify_isolated reconciles that tree itself.
        let actual_lockfile_opt = if !self.options.force
            && self.options.install_strategy != InstallStrategy::Linked
        {
            if loc_base_dir == self.options.project_dir && !self.options.is_global {
                validated_hidden.take()
            } else if !(known_hidden_invalid && loc_base_dir == self.options.project_dir) {
                crate::fast_path::validate_hidden_lockfile_actual_tree(
                    &loc_base_dir,
                    Some(&self.options),
                )
            } else {
                None
            }
        } else {
            None
        };

        let tree_diff_opt: Option<Arc<TreeDiff>> = actual_lockfile_opt
            .as_ref()
            .map(|actual| Arc::new(diff_trees(&lockfile, actual)));

        // Defer destructive package removals and replacement cleanups until required
        // replacement fetches / integrity checks succeed.
        let mut deferred_removals: Vec<(String, bool)> = Vec::new();
        let mut deferred_replaces: HashSet<String> = HashSet::new();
        if let Some(ref diff) = tree_diff_opt {
            for (rel_path, _) in diff.removes() {
                if is_node_modules_package_path(rel_path) {
                    deferred_removals.push(((*rel_path).to_string(), true));
                }
            }
            for (rel_path, _, _) in diff.replaces() {
                if is_node_modules_package_path(rel_path) {
                    deferred_replaces.insert((*rel_path).to_string());
                }
            }
        } else if let Some(ref old_lock) = existing_lockfile_for_merge {
            for rel_path in old_lock.packages.keys() {
                if !lockfile.packages.contains_key(rel_path)
                    && is_node_modules_package_path(rel_path)
                {
                    deferred_removals.push((rel_path.clone(), false));
                }
            }
        }
        deferred_removals.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        let apply_deferred_removals = |removals: &[(String, bool)]| -> Result<()> {
            for (rel_path, strict_err) in removals {
                let Some(target_path) = validate_safe_nm_removal_path(
                    &loc_base_dir,
                    rel_path,
                    rel_path.starts_with("node_modules/"),
                ) else {
                    warn!("Skipping unsafe package removal path '{rel_path}'");
                    continue;
                };
                if std::fs::symlink_metadata(&target_path).is_err()
                    && !rnpm_fs::is_junction(&target_path).unwrap_or(false)
                {
                    continue;
                }
                let pkg_bin_dir =
                    find_enclosing_bin_dir(&target_path, &root_bin_dir, &node_modules_dir);
                if validate_safe_bin_dir(&loc_base_dir, &pkg_bin_dir) {
                    if let Ok(pkg_m) = Manifest::from_file_readonly(target_path.join("package.json"))
                    {
                        for (bin_name, _) in pkg_m.bin_entries() {
                            if !is_safe_bin_filename(&bin_name) {
                                continue;
                            }
                            let _ = std::fs::remove_file(pkg_bin_dir.join(&bin_name));
                            let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.cmd")));
                            let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.ps1")));
                        }
                        clean_empty_bin_dir_at(&pkg_bin_dir);
                    }
                }
                let del_res = fast_trash_delete(&target_path, &node_modules_dir);
                if *strict_err {
                    del_res.with_context(|| {
                        format!("Failed to remove package directory {}", target_path.display())
                    })?;
                }
                if let Some(parent) = target_path.parent() {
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
            }
            Ok(())
        };

        if self.options.install_strategy == InstallStrategy::Linked {
            let lockfile_path = project_lockfile_path(&self.options.project_dir);
            let write_public_lock =
                self.options.package_lock_enabled() && !self.options.no_save && !self.options.is_global;
            let mut lockfile_guard = FileRollbackGuard::new();
            lockfile_guard.snapshot(
                self.options
                    .project_dir
                    .join("node_modules")
                    .join(".package-lock.json"),
            );
            if write_public_lock {
                lockfile_guard.snapshot(&lockfile_path);
            }
            let trusted_cfg = self.get_trusted_lifecycle_config();
            let added = rnpm_lifecycle::with_trusted_config(
                trusted_cfg,
                self.reify_isolated(&lockfile, existing_lockfile_for_merge.as_deref()),
            )
            .await?;
            apply_deferred_removals(&deferred_removals)?;
            if write_public_lock {
                lockfile
                    .save_to_file_version_formatted_option(
                        &lockfile_path,
                        self.options.effective_lockfile_version(),
                        self.options.effective_format_package_lock(),
                    )
                    .with_context(|| format!("Failed to save {}", lockfile_path.display()))?;
            }
            lockfile_guard.disarm();
            self.manifest_rollback.clear();
            self.run_lifecycle_hooks(self.run_linked_root_hooks(&manifest))
                .await?;
            flush_pending_packument_writes(&pending_packument_writes).await;
            collector.record_phase(Phase::Plan, plan_start.elapsed());
            return Ok(InstallSummary {
                reify: None,
                packages_installed: added,
                cache_hits: 0,
                cache_misses: 0,
                lockfile_path,
                timing: Some(collector.finish()),
                funding_count: None,
            });
        }

        let mut cache_hits = 0;
        let mut cache_misses = 0;
        let mut packages_installed = 0;
        let mut written_locations: HashSet<String> = HashSet::new();

        let mut extraction_guard =
            ExtractionCleanupGuard::with_nm_existed(&node_modules_dir, nm_existed_before);

        // Pre-create parent directories upfront only for local git:/file:/link packages;
        // registry packages handle their own directory precreation in `all_dirs` / `dirs_to_precreate`.
        {
            let mut dirs_to_precreate = Vec::new();
            for (loc, node) in &graph.nodes {
                if loc.is_empty() || node.flags.skipped || node.flags.bundled {
                    continue;
                }
                let is_nm_cycle_link = node.flags.link
                    && node.resolved.as_deref().is_some_and(is_in_tree_nm_slot);
                let is_early_local = (node.flags.link && !is_nm_cycle_link)
                    || node
                        .resolved
                        .as_deref()
                        .is_some_and(|r| r.starts_with("git+") || r.starts_with("git:") || r.starts_with("file:"));
                if !is_early_local {
                    continue;
                }
                if (node.flags.optional || node.flags.dev_optional)
                    && !rnpm_solver::is_platform_compatible(
                        &self.options.platform(),
                        node.os.as_deref(),
                        node.cpu.as_deref(),
                        node.libc.as_deref(),
                    )
                {
                    continue;
                }
                if reify_locations
                    .as_ref()
                    .is_some_and(|locations| !locations.contains(loc))
                {
                    continue;
                }
                if let Some(ref diff) = tree_diff_opt {
                    if let Some(action) = diff.get(loc) {
                        if action.is_unchanged() {
                            continue;
                        }
                    }
                }
                let dest_dir = loc_base_dir.join(loc);
                if let Some(parent) = dest_dir.parent() {
                    dirs_to_precreate.push(parent.to_path_buf());
                }
                let has_bin = match &node.bin {
                    Some(rnpm_lockfile::PackageBin::Single(_)) => true,
                    Some(rnpm_lockfile::PackageBin::Map(map)) => !map.is_empty(),
                    None => false,
                };
                if self.options.bin_links && has_bin {
                    let bin_dir =
                        find_enclosing_bin_dir(&dest_dir, &root_bin_dir, &node_modules_dir);
                    dirs_to_precreate.push(bin_dir);
                }
            }
            if !dirs_to_precreate.is_empty() {
                for dir in &dirs_to_precreate {
                    extraction_guard.track_ancestors_if_new(dir, &loc_base_dir);
                }
                let dir_refs: Vec<&Path> = dirs_to_precreate.iter().map(|p| p.as_path()).collect();
                let _ = precreate_directories(dir_refs);
            }
        }

        let nm_clean_slate = tree_diff_opt.is_none()
            && !nm_existed_before;
        let clean_existing_on_none = tree_diff_opt.is_none() && !nm_clean_slate;
        let mut lifecycle_nodes: Vec<LifecyclePackageNode> = Vec::new();
        let mut packages_to_download = Vec::new();
        let mut deferred_nm_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        enum DeferredSpecialEntry {
            Link {
                loc: String,
                link_target: PathBuf,
                source_path: PathBuf,
            },
            Git {
                loc: String,
                dest_dir: PathBuf,
                checkout_dir: PathBuf,
                node: Box<rnpm_solver::SolverNode>,
            },
            LocalArchive {
                loc: String,
                dest_dir: PathBuf,
                staged_archive: tempfile::NamedTempFile,
                computed_integrity: String,
                node: Box<rnpm_solver::SolverNode>,
            },
            LocalDirCopy {
                loc: String,
                dest_dir: PathBuf,
                abs_file: PathBuf,
                rel_file: String,
                node: Box<rnpm_solver::SolverNode>,
            },
            LocalDirLink {
                loc: String,
                dest_dir: PathBuf,
                abs_file: PathBuf,
                rel_file: String,
                node: Box<rnpm_solver::SolverNode>,
            },
        }
        let mut deferred_special_entries: Vec<DeferredSpecialEntry> = Vec::new();

        for (loc, node) in &graph.nodes {
            if reify_locations
                .as_ref()
                .is_some_and(|locations| !locations.contains(loc))
            {
                continue;
            }
            if loc.is_empty() || node.flags.bundled {
                continue;
            }

            if self.options.omit_dev && node.flags.dev {
                continue;
            }
            if self.options.omit_optional && node.flags.optional {
                continue;
            }
            if self.options.omit_peer && node.flags.peer {
                continue;
            }

            // Milestone M3: Partial install optimization - only touch what changed
            if let Some(ref diff) = tree_diff_opt {
                if let Some(action) = diff.get(loc) {
                    if action.is_unchanged() {
                        let dest_dir = loc_base_dir.join(loc);
                        if dest_dir.exists() || rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
                            debug!("Skipping unchanged package: {}", loc);
                            continue;
                        }
                    }
                }
            }

            if self.options.is_global {
                let dest_dir = loc_base_dir.join(loc);
                let is_junc = rnpm_fs::is_junction(&dest_dir).unwrap_or(false);
                if dest_dir.join("package.json").is_file() || is_junc {
                    let is_being_reinstalled = added_pkgs.iter().any(|a| {
                        loc == &format!("node_modules/{}", a.name)
                            || loc.starts_with(&format!("node_modules/{}/", a.name))
                    });
                    if !is_being_reinstalled {
                        debug!("Skipping existing untouched global package: {}", loc);
                        continue;
                    }
                }
            }

            if node.flags.link {
                let link_target = loc_base_dir.join(loc);
                if let Some(res) = node
                    .resolved
                    .as_deref()
                    .filter(|r| is_in_tree_nm_slot(r))
                {
                    deferred_replaces.remove(loc);
                    deferred_nm_links.push((link_target, loc_base_dir.join(res)));
                    continue;
                }
                let source_path = if let Some(ref res) = node.resolved {
                    self.options.project_dir.join(res)
                } else {
                    self.options.project_dir.join(&node.name)
                };
                deferred_special_entries.push(DeferredSpecialEntry::Link {
                    loc: loc.clone(),
                    link_target,
                    source_path,
                });
                continue;
            }

            if workspace_members.iter().any(|m| &m.relative_path == loc) {
                continue;
            }

            if node.flags.skipped {
                debug!(
                    "Package at {} is marked skipped, bypassing download and extraction",
                    loc
                );
                continue;
            }
            let is_optional = node.flags.optional || node.flags.dev_optional;
            if is_optional {
                let host_platform = self.options.platform();
                let is_compat = rnpm_solver::is_platform_compatible(
                    &host_platform,
                    node.os.as_deref(),
                    node.cpu.as_deref(),
                    node.libc.as_deref(),
                );
                if !is_compat {
                    debug!("Package at {} is incompatible optional package on this platform, bypassing download and extraction", loc);
                    continue;
                }
            }

            let dest_dir = loc_base_dir.join(loc);
            let _bin_dir = find_enclosing_bin_dir(&dest_dir, &root_bin_dir, &node_modules_dir);

            if let Some(ref res) = node.resolved {
                let is_git = res.starts_with("git+")
                    || res.starts_with("git:")
                    || PackageTarget::parse(res)
                        .map(|t| t.is_git())
                        .unwrap_or(false);

                if is_git {
                    let git_fetcher = crate::git::GitFetcher::new(self.cache().root());
                    let target = PackageTarget::parse(res)
                        .map_err(|e| anyhow!("Failed to parse git target: {e}"))?;
                    let is_opt = node.flags.optional || node.flags.dev_optional;
                    let checkout_dir = match git_fetcher
                        .checkout_git_dependency(&target, self.options.offline)
                        .await
                    {
                        Ok(d) => d,
                        Err(e) => {
                            if is_opt {
                                warn!("Failed to checkout optional git dependency '{}': {e}; skipping", loc);
                                continue;
                            }
                            return Err(e);
                        }
                    };

                    deferred_special_entries.push(DeferredSpecialEntry::Git {
                        loc: loc.clone(),
                        dest_dir,
                        checkout_dir,
                        node: Box::new(node.clone()),
                    });
                    continue;
                }

                if let Some(rel_file) = res.strip_prefix("file:") {
                    let clean_rel = rel_file.trim_start_matches("./").trim_start_matches(".\\");
                    let abs_file = path_clean::clean(self.options.project_dir.join(clean_rel));
                    if abs_file.is_file() {
                        let archive_bytes = std::fs::read(&abs_file)?;
                        let computed_integrity = if let Some(ref integ) = node.integrity {
                            if !integ.is_empty() {
                                let expected_integrity: Integrity = integ
                                    .parse()
                                    .map_err(|e| anyhow!("Invalid integrity hash: {e}"))?;
                                if let Err(e) = expected_integrity.verify(&archive_bytes) {
                                    if node.flags.optional {
                                        warn!(
                                            "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for local archive {loc}: {e}"
                                        );
                                        continue;
                                    } else {
                                        return Err(anyhow!("Integrity verification failed for local archive {loc}: {e}"));
                                    }
                                }
                            }
                            integ.clone()
                        } else {
                            use sha2::Digest;
                            let hash = sha2::Sha512::digest(&archive_bytes);
                            format!("sha512-{}", data_encoding::BASE64.encode(&hash))
                        };

                        let pack_store = self.pack_store();
                        if !computed_integrity.is_empty()
                            && !pack_store.has_package_pack(&computed_integrity)
                        {
                            let _ = pack_store.put_package_from_tarball_opt(
                                &computed_integrity,
                                &archive_bytes,
                                false,
                            );
                        }

                        // Keep a private staged copy of the verified bytes so a concurrent edit
                        // to the source file during registry fetches can never install unverified
                        // contents under `computed_integrity`.
                        let mut staged_archive = tempfile::NamedTempFile::new().map_err(|e| {
                            anyhow!("Failed to create staged copy for local archive {loc}: {e}")
                        })?;
                        {
                            use std::io::Write;
                            staged_archive.write_all(&archive_bytes).map_err(|e| {
                                anyhow!("Failed to stage verified local archive {loc}: {e}")
                            })?;
                            staged_archive.flush().map_err(|e| {
                                anyhow!("Failed to flush staged local archive {loc}: {e}")
                            })?;
                        }

                        deferred_special_entries.push(DeferredSpecialEntry::LocalArchive {
                            loc: loc.clone(),
                            dest_dir,
                            staged_archive,
                            computed_integrity,
                            node: Box::new(node.clone()),
                        });
                        continue;
                    } else if is_directory_dependency(&abs_file)
                        && installs_as_copy(self.options.install_links, &link_target_rel(rel_file))
                    {
                        deferred_special_entries.push(DeferredSpecialEntry::LocalDirCopy {
                            loc: loc.clone(),
                            dest_dir,
                            abs_file,
                            rel_file: rel_file.to_string(),
                            node: Box::new(node.clone()),
                        });
                        continue;
                    } else if is_directory_dependency(&abs_file) {
                        deferred_special_entries.push(DeferredSpecialEntry::LocalDirLink {
                            loc: loc.clone(),
                            dest_dir,
                            abs_file,
                            rel_file: rel_file.to_string(),
                            node: Box::new(node.clone()),
                        });
                        continue;
                    }
                }
            }

            packages_to_download.push((loc.clone(), node.clone()));
        }

        // Collect lifecycle nodes for workspace members
        for member in &workspace_members {
            if reify_locations
                .as_ref()
                .is_some_and(|locations| !locations.contains(&member.relative_path))
            {
                continue;
            }
            let has_scripts = member.manifest.scripts.contains_key("preinstall")
                || member.manifest.scripts.contains_key("install")
                || member.manifest.scripts.contains_key("postinstall")
                || member.manifest.scripts.contains_key("prepare");

            if has_scripts {
                let mut member_deps: Vec<String> =
                    member.manifest.dependencies.keys().cloned().collect();
                for (dep_name, dep_spec) in &member.manifest.dev_dependencies {
                    let is_sibling = ws_graph_opt
                        .as_ref()
                        .map(|g| g.is_member(dep_name))
                        .unwrap_or(false)
                        || dep_spec.starts_with("workspace:")
                        || workspace_members.iter().any(|m| &m.name == dep_name);
                    if is_sibling && !member_deps.contains(dep_name) {
                        member_deps.push(dep_name.clone());
                    }
                }
                if let Some(ref ws_graph) = ws_graph_opt {
                    if let Some(sibling_map) = ws_graph.dependencies.get(&member.name) {
                        for sibling_name in sibling_map.keys() {
                            if !member_deps.contains(sibling_name) {
                                member_deps.push(sibling_name.clone());
                            }
                        }
                    }
                }

                let mut member_manifest = member.manifest.clone();
                if member_manifest.name.is_none() {
                    member_manifest.name = Some(member.name.clone());
                }

                lifecycle_nodes.push(LifecyclePackageNode {
                    package_path: format!("node_modules/{}", member.name),
                    disk_path: member.path.clone(),
                    manifest: member_manifest,
                    source: PackageSource::Local,
                    dependencies: member_deps,
                    optional: false,
                });
            }
        }

        let mut active_writer_cfg = (**self.writer_cfg_arc_ref()).clone();
        if loc_base_dir.join("node_modules").is_dir() {
            active_writer_cfg.skip_existing_matching = true;
        }
        let writer_cfg = Arc::new(active_writer_cfg);
        let semaphore = Arc::clone(&self.io_semaphore);

        // Early path containment check on all packages to download before precreating dirs
        for (loc, _) in &packages_to_download {
            if loc.contains("..") || loc.contains(':') || loc.contains('\\') || loc.contains('\0') {
                return Err(anyhow!(
                    "Package path '{loc}' contains illegal path characters"
                ));
            }
            rnpm_fs::validate_entry_path(Path::new(loc))
                .map_err(|e| anyhow!("Invalid package path '{loc}': {e}"))?;
            let dest_dir = loc_base_dir.join(loc);
            let cleaned_dest = path_clean::clean(&dest_dir);
            let cleaned_project = path_clean::clean(&loc_base_dir);
            if !cleaned_dest.starts_with(&cleaned_project) {
                return Err(anyhow!(
                    "Package installation path '{cleaned_dest:?}' escapes project root"
                ));
            }
        }

        // An uncached tarball fails an offline install before anything is
        // reified, so npm's rollback leaves the tree as it was.
        if self.options.offline {
            for (_, node) in &packages_to_download {
                let Some(url) = node.resolved.as_deref() else {
                    continue;
                };
                if node.flags.optional || !url.starts_with("http") {
                    continue;
                }
                let cached = node.integrity.as_deref().is_some_and(|i| {
                    !i.is_empty()
                        && (self.pack_store().has_package_pack(i)
                            || self.has_cached_tarball_blob(i))
                });
                if !cached && !matches!(self.cache().get(url), Ok(Some(_))) {
                    return Err(anyhow!(
                        "npm error code ENOTCACHED\nnpm error request to {url} failed: cache mode is 'only-if-cached' but no cached response is available."
                    ));
                }
            }
        }

        if self.options.prefer_online {
            // Only nodes reify actually changes are fetched; an installed
            // folder already at the planned version is left alone.
            let tarballs = packages_to_download
                .iter()
                .filter(|(loc, node)| {
                    let installed = Manifest::from_file_readonly(loc_base_dir.join(loc).join("package.json"))
                        .ok()
                        .and_then(|m| m.version);
                    installed.as_deref() != Some(node.version.as_str())
                })
                .filter_map(|(_, node)| {
                    Some((node.resolved.clone()?, node.integrity.clone().unwrap_or_default()))
                })
                .collect();
            refetch_tarballs_online(self.registry_client(), tarballs).await?;
        }

        let had_existing_packs = had_existing_packs_early;
        let mut used_fast_materialize = false;
        let mut in_memory_manifests: HashMap<String, Manifest> = HashMap::new();
        let mut checked_funding_pkgs: HashMap<String, bool> = HashMap::new();
        let mut no_script_locations: HashSet<String> = HashSet::new();
        let mut warm_packs_keepalive: Vec<(String, PathBuf, Arc<rnpm_cache::PackagePack>)> =
            Vec::new();
        let mut all_pending_symlinks: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut deferred_pack_tasks = AbortTasksOnDrop::new();
        let run_pack_cancel = deferred_pack_tasks.cancel_flag();

        let block_cloning = self.pack_store().is_block_cloning_eligible(&loc_base_dir);
        let mut warm_hits: Vec<(usize, String, PathBuf, Arc<rnpm_cache::PackagePack>)> = Vec::new();
        let mut missing_downloads: Vec<(String, _)> = Vec::new();

        if had_existing_packs && !packages_to_download.is_empty() {
            let total_pkgs = packages_to_download.len();
            let num_workers = 16.min(total_pkgs).max(1);
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let pack_store = self.pack_store_arc();
            let maint_batch = self
                .pack_store()
                .acquire_maintenance_shared()
                .map_err(|e| anyhow!("Failed to acquire shared pack store lease: {e}"))?;
            let maint_lease = maint_batch.shared_lease();

            type ProbeRow = (usize, String, PathBuf, Arc<rnpm_cache::PackagePack>);
            let warm_chunks: std::sync::Mutex<Vec<Vec<ProbeRow>>> =
                std::sync::Mutex::new(Vec::with_capacity(num_workers));
            let miss_chunks: std::sync::Mutex<Vec<Vec<usize>>> =
                std::sync::Mutex::new(Vec::with_capacity(num_workers));

            rnpm_fs::run_parallel(num_workers, &|| {
                let mut local_warm = Vec::new();
                let mut local_miss = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= total_pkgs {
                        break;
                    }
                    let (loc, node) = &packages_to_download[idx];
                    let Some(integrity_str) = node.integrity.as_deref().filter(|s| !s.is_empty())
                    else {
                        local_miss.push(idx);
                        continue;
                    };
                    match pack_store.get_package_pack_uncached_with_lease(
                        integrity_str,
                        block_cloning,
                        maint_lease,
                    ) {
                        Ok(Some(pack)) => {
                            let slices_ok = pack
                                .index
                                .files
                                .iter()
                                .all(|entry| pack.get_entry_slice(entry).is_some());
                            if slices_ok {
                                local_warm.push((
                                    idx,
                                    loc.clone(),
                                    loc_base_dir.join(loc),
                                    pack,
                                ));
                            } else {
                                let _ = pack_store.purge_with_lease(integrity_str, maint_lease);
                                local_miss.push(idx);
                            }
                        }
                        Ok(None) => {
                            local_miss.push(idx);
                        }
                        Err(e) => {
                            if e.is_pack_corruption() {
                                let _ = pack_store.purge_with_lease(integrity_str, maint_lease);
                            }
                            local_miss.push(idx);
                        }
                    }
                }
                if !local_warm.is_empty() {
                    warm_chunks
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(local_warm);
                }
                if !local_miss.is_empty() {
                    miss_chunks
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(local_miss);
                }
            });

            warm_hits = warm_chunks
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .into_iter()
                .flatten()
                .collect();
            warm_hits.sort_unstable_by_key(|(idx, ..)| *idx);

            let mut missing_indices: Vec<usize> = miss_chunks
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .into_iter()
                .flatten()
                .collect();
            missing_indices.sort_unstable();
            missing_downloads.reserve(missing_indices.len());
            for idx in missing_indices {
                missing_downloads.push(packages_to_download[idx].clone());
            }
        } else if !packages_to_download.is_empty() {
            missing_downloads = packages_to_download.clone();
        }

        const MAX_COMPRESSED_TARBALL_BYTES: usize = 256 * 1024 * 1024;
        const MAX_BARRIER_MEMORY_BYTES: usize = 64 * 1024 * 1024;

        const STAGED_READ_BUDGET_UNIT_BYTES: u64 = 64 * 1024;
        const STAGED_READ_BUDGET_UNITS: usize =
            (MAX_BARRIER_MEMORY_BYTES as u64 / STAGED_READ_BUDGET_UNIT_BYTES) as usize;

        enum PrefetchedMissingSource {
            WarmPack(Arc<rnpm_cache::PackagePack>),
            Prefetched(Box<PrefetchedPackage>),
            StagedTempFile {
                path: PathBuf,
                was_hit: bool,
            },
            SkipOptional,
            UnlockedExisting,
        }

        #[inline]
        fn try_reserve_barrier_budget(
            used: &std::sync::atomic::AtomicUsize,
            add: usize,
            limit: usize,
        ) -> bool {
            let mut cur = used.load(std::sync::atomic::Ordering::Relaxed);
            loop {
                let Some(next) = cur.checked_add(add) else {
                    return false;
                };
                if next > limit {
                    return false;
                }
                match used.compare_exchange_weak(
                    cur,
                    next,
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Relaxed,
                ) {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        }

        struct BudgetReservation {
            used: Arc<std::sync::atomic::AtomicUsize>,
            held: usize,
        }
        impl BudgetReservation {
            fn new(used: Arc<std::sync::atomic::AtomicUsize>) -> Self {
                Self { used, held: 0 }
            }
            fn try_reserve(&mut self, add: usize, limit: usize) -> bool {
                if try_reserve_barrier_budget(&self.used, add, limit) {
                    self.held = self.held.saturating_add(add);
                    true
                } else {
                    false
                }
            }
            fn release_all(&mut self) {
                if self.held > 0 {
                    self.used
                        .fetch_sub(self.held, std::sync::atomic::Ordering::AcqRel);
                    self.held = 0;
                }
            }
            fn commit(mut self) {
                self.held = 0;
            }
        }
        impl Drop for BudgetReservation {
            fn drop(&mut self) {
                self.release_all();
            }
        }

        let mut prefetched_missing: Vec<Option<PrefetchedMissingSource>> =
            (0..missing_downloads.len()).map(|_| None).collect();

        // When any missing download or deferred special entry (local archive, git dep, link)
        // can mutate or replace an existing installed package, complete every required registry
        // fetch and SRI check in parallel BEFORE touching `node_modules` on disk. Cache hits
        // and network downloads stream directly into install-owned staging files with streaming
        // SRI verification (inheriting registry retries & idle timeouts), and validated pack
        // handles stay retained directly so concurrent cache purges cannot disrupt commit.
        let has_destructive_targets = !missing_downloads.is_empty()
            && (clean_existing_on_none
                || !deferred_special_entries.is_empty()
                || missing_downloads.iter().any(|(loc, _)| {
                    deferred_replaces.contains(loc)
                        || (cfg!(any(windows, target_os = "macos"))
                            && deferred_removals
                                .iter()
                                .any(|(rem, _)| rem != loc && rem.eq_ignore_ascii_case(loc)))
                }));

        let mut _barrier_spill_dir: Option<tempfile::TempDir> = None;
        if has_destructive_targets {
            let unlocked_packages_pre = self.options.unlocked_packages.clone();
            let active_sem_pre = Arc::new(tokio::sync::Semaphore::new(48));
            let barrier_budget = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let spill_dir = tempfile::Builder::new()
                .prefix("rnpm-barrier-spill-")
                .tempdir()
                .map_err(|e| anyhow!("Failed to create temporary staging directory: {e}"))?;
            let spill_root = spill_dir.path().to_path_buf();
            _barrier_spill_dir = Some(spill_dir);
            let mut fetch_set = tokio::task::JoinSet::new();

            for (idx, (loc, node)) in missing_downloads.iter().enumerate() {
                let sem = Arc::clone(&semaphore);
                let active_sem = Arc::clone(&active_sem_pre);
                let budget = Arc::clone(&barrier_budget);
                let spill_root = spill_root.clone();
                let cache = self.cache().clone();
                let pack_store = self.pack_store_arc();
                let registry_client = self.registry_client().clone();
                let project_dir = loc_base_dir.clone();
                let worker_unlocked = unlocked_packages_pre.clone();
                let offline = self.options.offline;
                let worker_collector = collector.clone();
                let loc = loc.clone();
                let node = node.clone();
                let prefetched_map = prefetched_tarballs.clone();

                fetch_set.spawn(async move {
                    let _active_permit = Arc::clone(&active_sem)
                        .acquire_owned()
                        .await
                        .map_err(|e| anyhow!("{e}"))?;
                    let dest_dir = project_dir.join(&loc);

                    if let Some(ref integ_str) = node.integrity {
                        if had_existing_packs
                            && !integ_str.is_empty()
                            && pack_store.has_package_pack(integ_str)
                        {
                            let ps_check = Arc::clone(&pack_store);
                            let integ_check = integ_str.clone();
                            let loc_check = loc.clone();
                            let retained_pack = tokio::task::spawn_blocking(move || {
                                match ps_check.get_package_pack(&integ_check) {
                                    Ok(Some(pack)) => {
                                        let slices_ok = pack
                                            .index
                                            .files
                                            .iter()
                                            .all(|entry| pack.get_entry_slice(entry).is_some());
                                        if slices_ok {
                                            Ok(Some(pack))
                                        } else {
                                            let _ = ps_check.purge(&integ_check);
                                            Ok(None)
                                        }
                                    }
                                    Ok(None) => Ok(None),
                                    Err(e) if e.is_pack_corruption() => {
                                        let _ = ps_check.purge(&integ_check);
                                        Ok(None)
                                    }
                                    Err(e) => Err(anyhow!(
                                        "Failed to materialize package {loc_check} from pack: {e}"
                                    )),
                                }
                            })
                            .await
                            .map_err(|e| anyhow!("pack precheck worker panicked: {e}"))??;
                            if let Some(pack) = retained_pack {
                                return Ok::<(usize, PrefetchedMissingSource), anyhow::Error>((
                                    idx,
                                    PrefetchedMissingSource::WarmPack(Arc::new(pack)),
                                ));
                            }
                        }
                    }

                    let resolved_url = node
                        .resolved
                        .as_ref()
                        .ok_or_else(|| anyhow!("Missing resolved URL for package at {loc}"))?
                        .clone();

                    let expected_integrity: Option<Integrity> =
                        if let Some(ref integ_str) = node.integrity {
                            if !integ_str.is_empty() {
                                match integ_str.parse::<Integrity>() {
                                    Ok(i) => Some(i),
                                    Err(e) => {
                                        let location_name = loc
                                            .strip_prefix("node_modules/")
                                            .unwrap_or(&loc)
                                            .rsplit("/node_modules/")
                                            .next()
                                            .unwrap_or(&loc);
                                        if !worker_unlocked.is_empty()
                                            && !worker_unlocked.contains(location_name)
                                            && dest_dir.join("package.json").exists()
                                        {
                                            return Ok((
                                                idx,
                                                PrefetchedMissingSource::UnlockedExisting,
                                            ));
                                        }
                                        if node.flags.optional {
                                            warn!(
                                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Invalid integrity for {}: {}",
                                                loc, e
                                            );
                                            return Ok((
                                                idx,
                                                PrefetchedMissingSource::SkipOptional,
                                            ));
                                        }
                                        return Err(anyhow!(
                                            "Invalid integrity string for {loc}: {e}"
                                        ));
                                    }
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };

                    let mut budget_res = BudgetReservation::new(Arc::clone(&budget));
                    let t_fetch = std::time::Instant::now();
                    let prefetched_handle = (!offline && !had_cached_blobs)
                        .then(|| {
                            prefetched_map.as_ref().and_then(|m| {
                                m.lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&resolved_url)
                            })
                        })
                        .flatten();
                    if let Some(pf_handle) = prefetched_handle {
                        if let Ok(Ok(pf)) = pf_handle.await {
                            if node.integrity.as_deref() == Some(pf.integrity.as_str()) {
                                worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());
                                let decoded_bytes: usize =
                                    pf.decoded.files.iter().map(|f| f.data.len()).sum();
                                if budget_res.try_reserve(decoded_bytes, MAX_BARRIER_MEMORY_BYTES) {
                                    budget_res.commit();
                                    return Ok((
                                        idx,
                                        PrefetchedMissingSource::Prefetched(Box::new(pf)),
                                    ));
                                }
                                // Over budget: drop the decoded copy and fall through to stream
                                // the verified tarball into install-owned staging on disk.
                            }
                        }
                    }

                    let spill_path = spill_root.join(format!("pkg-{idx}.tgz"));

                    // Stream-copy any cached tarball hit directly into install-owned staging on
                    // disk and verify via streaming reader without buffering full tarballs in RAM.
                    enum CachedStageOutcome {
                        Hit,
                        Invalid,
                        Miss,
                    }
                    let cache_stage = if had_cached_blobs || had_cached_indices {
                        let cache_bg = cache.clone();
                        let exp_bg = expected_integrity.clone();
                        let url_bg = resolved_url.clone();
                        let spill_bg = spill_path.clone();
                        let max_bytes = MAX_COMPRESSED_TARBALL_BYTES as u64;
                        let loc_bg = loc.clone();
                        let collector_bg = worker_collector.clone();
                        let stage_res = tokio::task::spawn_blocking(move || {
                            if had_cached_blobs {
                                if let Some(ref exp) = exp_bg {
                                    match cache_bg.copy_by_integrity_to_file(
                                        exp,
                                        &spill_bg,
                                        max_bytes,
                                    ) {
                                        Ok(Some(_)) => {
                                            return Ok::<CachedStageOutcome, anyhow::Error>(
                                                CachedStageOutcome::Hit,
                                            );
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            let _ = std::fs::remove_file(&spill_bg);
                                            return Err(anyhow!(
                                                "Failed to stage cached tarball for {loc_bg}: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                            if had_cached_indices {
                                let started = std::time::Instant::now();
                                if let Ok(Some((entry, blob_path))) =
                                    cache_bg.get_blob_path(&url_bg)
                                {
                                    let len = match std::fs::metadata(&blob_path) {
                                        Ok(m) => m.len(),
                                        Err(_) => return Ok(CachedStageOutcome::Miss),
                                    };
                                    if len > max_bytes {
                                        return Err(anyhow!(
                                            "Tarball for {loc_bg} exceeds maximum allowed compressed size of {max_bytes} bytes"
                                        ));
                                    }
                                    match std::fs::copy(&blob_path, &spill_bg) {
                                        Ok(copied) if copied <= max_bytes => {}
                                        Ok(_) => {
                                            let _ = std::fs::remove_file(&spill_bg);
                                            return Err(anyhow!(
                                                "Tarball for {loc_bg} exceeds maximum allowed compressed size of {max_bytes} bytes"
                                            ));
                                        }
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                            return Ok(CachedStageOutcome::Miss);
                                        }
                                        Err(e) => {
                                            let _ = std::fs::remove_file(&spill_bg);
                                            return Err(anyhow!(
                                                "Failed to stage cached tarball for {loc_bg}: {e}"
                                            ));
                                        }
                                    }
                                    let entry_integrity = entry.integrity.parse::<Integrity>().ok();
                                    let staged_file = match std::fs::File::open(&spill_bg) {
                                        Ok(f) => f,
                                        Err(e) => {
                                            let _ = std::fs::remove_file(&spill_bg);
                                            return Err(anyhow!(
                                                "Failed to open staged cached tarball for {loc_bg}: {e}"
                                            ));
                                        }
                                    };
                                    let verify_exp = exp_bg.as_ref().or(entry_integrity.as_ref());
                                    let verify_res = match verify_exp {
                                        Some(exp) => exp.verify_reader(std::io::BufReader::new(staged_file)),
                                        None => Ok(()),
                                    };
                                    collector_bg.record_phase(Phase::Verify, started.elapsed());
                                    match verify_res {
                                        Ok(()) => {
                                            debug!("Cache hit for {}", url_bg);
                                            return Ok(CachedStageOutcome::Hit);
                                        }
                                        Err(err) => {
                                            let _ = std::fs::remove_file(&spill_bg);
                                            let src_corrupt = verify_exp.is_some_and(|exp| {
                                                std::fs::File::open(&blob_path).is_ok_and(|sf| {
                                                    matches!(
                                                        exp.verify_reader(std::io::BufReader::new(sf)),
                                                        Err(rnpm_core::error::IntegrityError::Mismatch { ref actual, .. })
                                                            if !actual.starts_with("i/o error reading stream:")
                                                    )
                                                })
                                            });
                                            if src_corrupt {
                                                return Ok(CachedStageOutcome::Invalid);
                                            }
                                            return Err(anyhow!(
                                                "Failed to verify staged cached tarball for {loc_bg}: {err}"
                                            ));
                                        }
                                    }
                                }
                            }
                            Ok(CachedStageOutcome::Miss)
                        })
                        .await
                        .map_err(|e| anyhow!("Cache staging worker panicked for {loc}: {e}"))?;
                        match stage_res {
                            Ok(outcome) => outcome,
                            Err(e) => {
                                let _ = std::fs::remove_file(&spill_path);
                                if node.flags.optional {
                                    warn!(
                                        "npm warn optional SKIPPING OPTIONAL DEPENDENCY: {e}"
                                    );
                                    return Ok((idx, PrefetchedMissingSource::SkipOptional));
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        CachedStageOutcome::Miss
                    };

                    match cache_stage {
                        CachedStageOutcome::Hit => {
                            worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());
                            return Ok((
                                idx,
                                PrefetchedMissingSource::StagedTempFile {
                                    path: spill_path,
                                    was_hit: true,
                                },
                            ));
                        }
                        CachedStageOutcome::Invalid => {
                            debug!(
                                "Cached blob for {} failed integrity, purging and re-fetching",
                                resolved_url
                            );
                            let _ = cache.purge_key(&resolved_url);
                            if offline {
                                if node.flags.optional {
                                    return Ok((idx, PrefetchedMissingSource::SkipOptional));
                                }
                                return Err(anyhow!(
                                    "npm error code EINTEGRITY\nnpm error Integrity verification failed for cached package {loc}"
                                ));
                            }
                        }
                        CachedStageOutcome::Miss => {
                            if offline {
                                if node.flags.optional {
                                    warn!(
                                        "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} not found in local cache (--offline)",
                                        loc
                                    );
                                    return Ok((idx, PrefetchedMissingSource::SkipOptional));
                                }
                                return Err(anyhow!(
                                    "npm error code ENOTCACHED\nnpm error request to {resolved_url} failed: cache mode is 'only-if-cached' but no cached response is available."
                                ));
                            }
                            info!("Downloading {}", resolved_url);
                        }
                    }

                    // Reuse RegistryClient's bounded file downloader (body retries, chunk idle
                    // timeouts, HTTP/1 fast pool + reqwest fallback, atomic .part -> dest) so
                    // downloads stream directly into install-owned staging with zero full-tarball
                    // buffering in RAM.
                    let _io_permit = sem.acquire().await.map_err(|e| anyhow!("{e}"))?;
                    let dl_res = registry_client
                        .download_tarball_to_file(&resolved_url, &spill_path)
                        .await;
                    drop(_io_permit);

                    let written = match dl_res {
                        Ok(n) => n,
                        Err(e) => {
                            let _ = std::fs::remove_file(&spill_path);
                            if node.flags.optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to download tarball from {}: {}",
                                    resolved_url, e
                                );
                                return Ok((idx, PrefetchedMissingSource::SkipOptional));
                            }
                            return Err(anyhow!(
                                "Failed to download tarball from {resolved_url}: {e}"
                            ));
                        }
                    };
                    worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());

                    if written > MAX_COMPRESSED_TARBALL_BYTES as u64 {
                        let _ = std::fs::remove_file(&spill_path);
                        if node.flags.optional {
                            warn!(
                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Tarball for {} exceeds maximum allowed compressed size of {} bytes",
                                loc, MAX_COMPRESSED_TARBALL_BYTES
                            );
                            return Ok((idx, PrefetchedMissingSource::SkipOptional));
                        }
                        return Err(anyhow!(
                            "Tarball for {} exceeds maximum allowed compressed size of {} bytes",
                            loc,
                            MAX_COMPRESSED_TARBALL_BYTES
                        ));
                    }

                    if let Some(exp) = expected_integrity {
                        let t_v = std::time::Instant::now();
                        let spill_verify = spill_path.clone();
                        let verify_res = tokio::task::spawn_blocking(move || {
                            let file = std::fs::File::open(&spill_verify)
                                .map_err(|e| anyhow!("Failed to open staged tarball: {e}"))?;
                            exp.verify_reader(std::io::BufReader::new(file))
                                .map_err(|e| anyhow!("{e}"))
                        })
                        .await
                        .map_err(|e| anyhow!("Integrity verify worker panicked for {loc}: {e}"))?;
                        worker_collector.record_phase(Phase::Verify, t_v.elapsed());
                        if let Err(e) = verify_res {
                            let _ = std::fs::remove_file(&spill_path);
                            if node.flags.optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for {}: {}",
                                    loc, e
                                );
                                return Ok((idx, PrefetchedMissingSource::SkipOptional));
                            }
                            return Err(anyhow!("Integrity verification failed for {loc}: {e}"));
                        }
                    }

                    Ok((
                        idx,
                        PrefetchedMissingSource::StagedTempFile {
                            path: spill_path,
                            was_hit: false,
                        },
                    ))
                });
            }

            let mut prefetch_err: Option<anyhow::Error> = None;
            while let Some(res) = fetch_set.join_next().await {
                match res {
                    Ok(Ok((idx, source))) => {
                        prefetched_missing[idx] = Some(source);
                    }
                    Ok(Err(e)) => {
                        if prefetch_err.is_none() {
                            prefetch_err = Some(e);
                            fetch_set.abort_all();
                        }
                    }
                    Err(e) if !e.is_cancelled() => {
                        if prefetch_err.is_none() {
                            prefetch_err = Some(anyhow!("Tarball prefetch worker panicked: {e}"));
                            fetch_set.abort_all();
                        }
                    }
                    Err(_) => {}
                }
            }
            if let Some(e) = prefetch_err {
                return Err(e);
            }
        }

        // Apply deferred links, Git packages, local archives, and local directory dependencies
        // now that all required registry fetches and integrity checks have passed.
        for entry in deferred_special_entries {
            match entry {
                DeferredSpecialEntry::Link {
                    loc,
                    link_target,
                    source_path,
                } => {
                    deferred_replaces.remove(&loc);
                    if let Some(parent) = link_target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if link_target.exists() || rnpm_fs::is_junction(&link_target).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(&link_target);
                        if link_target.exists()
                            && !rnpm_fs::is_junction(&link_target).unwrap_or(false)
                        {
                            let _ = rnpm_fs::remove_dir_all_safe(&link_target);
                        }
                    }
                    rnpm_fs::create_junction(&link_target, &source_path).map_err(|e| {
                        anyhow!(
                            "Failed to link package at '{}' -> '{}': {e}",
                            link_target.display(),
                            source_path.display()
                        )
                    })?;
                    packages_installed += 1;
                    written_locations.insert(loc);
                }
                DeferredSpecialEntry::Git {
                    loc,
                    dest_dir,
                    checkout_dir,
                    node,
                } => {
                    let is_opt = node.flags.optional || node.flags.dev_optional;
                    if deferred_replaces.remove(&loc) || clean_existing_on_none {
                        clean_stale_package_dir_preserving(
                            &dest_dir,
                            &loc,
                            tree_diff_opt.as_deref(),
                            Some(&written_locations),
                        );
                    }
                    extraction_guard.track_if_new(&dest_dir);
                    let mat_opts = self.options.git_materialize_options();
                    if let Err(e) = crate::git::materialize_git_dependency_with_options(
                        &checkout_dir,
                        &dest_dir,
                        &mat_opts,
                    )
                    .await
                    {
                        if is_opt {
                            warn!(
                                "Failed to materialize optional git dependency '{}': {e}; skipping",
                                loc
                            );
                            let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                            continue;
                        }
                        return Err(e);
                    }
                    packages_installed += 1;
                    cache_hits += 1;
                    written_locations.insert(loc.clone());

                    let pkg_manifest_path = dest_dir.join("package.json");
                    if pkg_manifest_path.exists() {
                        if let Ok(m) = Manifest::from_file_readonly(&pkg_manifest_path) {
                            if m.scripts.contains_key("preinstall")
                                || m.scripts.contains_key("install")
                                || m.scripts.contains_key("postinstall")
                            {
                                lifecycle_nodes.push(LifecyclePackageNode {
                                    package_path: loc,
                                    disk_path: dest_dir,
                                    manifest: m,
                                    source: PackageSource::Registry,
                                    dependencies: node.dependencies.keys().cloned().collect(),
                                    optional: node.flags.optional,
                                });
                            }
                        }
                    }
                }
                DeferredSpecialEntry::LocalArchive {
                    loc,
                    dest_dir,
                    staged_archive,
                    computed_integrity,
                    node,
                } => {
                    if deferred_replaces.remove(&loc) || clean_existing_on_none {
                        clean_stale_package_dir_preserving(
                            &dest_dir,
                            &loc,
                            tree_diff_opt.as_deref(),
                            Some(&written_locations),
                        );
                    } else if rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(&dest_dir);
                    }
                    extraction_guard.track_if_new(&dest_dir);

                    let pack_store = self.pack_store();
                    let writer_cfg = self.writer_cfg_arc_ref();
                    let staged_path = staged_archive.path();
                    let extracted = if !computed_integrity.is_empty()
                        && pack_store.has_package_pack(&computed_integrity)
                    {
                        match pack_store.materialize_pack(
                            &computed_integrity,
                            &dest_dir,
                            Some(writer_cfg),
                        ) {
                            Ok(_) => Ok(()),
                            Err(e) => {
                                if e.is_pack_corruption() {
                                    warn!("materialize_pack failed for {computed_integrity}: {e}, purging pack and falling back to tarball extraction");
                                    let _ = pack_store.purge(&computed_integrity);
                                    let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                                    let archive_bytes = std::fs::read(staged_path)?;
                                    extract_tarball_direct(
                                        Cursor::new(&archive_bytes),
                                        &dest_dir,
                                        None,
                                        Some(writer_cfg),
                                    )
                                    .map(|_| ())
                                    .map_err(|e| {
                                        anyhow!("Failed to extract local archive {}: {e}", loc)
                                    })
                                } else {
                                    return Err(anyhow!(
                                        "Failed to materialize pack for {computed_integrity}: {e}"
                                    ));
                                }
                            }
                        }
                    } else {
                        let archive_bytes = std::fs::read(staged_path)?;
                        extract_tarball_direct(
                            Cursor::new(&archive_bytes),
                            &dest_dir,
                            None,
                            Some(writer_cfg),
                        )
                        .map(|_| ())
                        .map_err(|e| anyhow!("Failed to extract local archive {}: {e}", loc))
                    };
                    extracted?;

                    packages_installed += 1;
                    cache_hits += 1;
                    written_locations.insert(loc.clone());

                    if let Some(pkg) = lockfile.packages.get_mut(&loc) {
                        if pkg.integrity.is_none() {
                            pkg.integrity = Some(computed_integrity);
                        }
                    }

                    let pkg_manifest_path = dest_dir.join("package.json");
                    if pkg_manifest_path.exists() {
                        if let Ok(m) = Manifest::from_file_readonly(&pkg_manifest_path) {
                            if m.scripts.contains_key("preinstall")
                                || m.scripts.contains_key("install")
                                || m.scripts.contains_key("postinstall")
                                || m.scripts.contains_key("prepare")
                            {
                                lifecycle_nodes.push(LifecyclePackageNode {
                                    package_path: loc,
                                    disk_path: dest_dir,
                                    manifest: m,
                                    source: PackageSource::LocalTarball,
                                    dependencies: node.dependencies.keys().cloned().collect(),
                                    optional: node.flags.optional,
                                });
                            }
                        }
                    }
                }
                DeferredSpecialEntry::LocalDirCopy {
                    loc,
                    dest_dir,
                    abs_file,
                    rel_file,
                    node,
                } => {
                    if deferred_replaces.remove(&loc) || clean_existing_on_none {
                        clean_stale_package_dir_preserving(
                            &dest_dir,
                            &loc,
                            tree_diff_opt.as_deref(),
                            Some(&written_locations),
                        );
                    } else if rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(&dest_dir);
                    } else if dest_dir.exists() {
                        let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                    }
                    extraction_guard.track_if_new(&dest_dir);
                    copy_packed_directory(&abs_file, &dest_dir)?;
                    packages_installed += 1;
                    written_locations.insert(loc.clone());
                    let clean_rel = link_target_rel(&rel_file);
                    lockfile.insert_package(
                        &loc,
                        packed_directory_entry(&abs_file, &clean_rel, &node),
                    );
                }
                DeferredSpecialEntry::LocalDirLink {
                    loc,
                    dest_dir,
                    abs_file,
                    rel_file,
                    node,
                } => {
                    deferred_replaces.remove(&loc);
                    if dest_dir.exists() || rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(&dest_dir);
                        if dest_dir.exists() && !rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
                            let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                        }
                    }
                    if let Some(parent) = dest_dir.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    rnpm_fs::junction::create_directory_link(&dest_dir, &abs_file)
                        .map_err(|e| anyhow!("Failed to link file dir {}: {e}", loc))?;
                    packages_installed += 1;
                    written_locations.insert(loc.clone());
                    let pkg_manifest_path = abs_file.join("package.json");
                    if let Ok(m) = Manifest::from_file_readonly(&pkg_manifest_path) {
                        if m.scripts.contains_key("preinstall")
                            || m.scripts.contains_key("install")
                            || m.scripts.contains_key("postinstall")
                            || m.scripts.contains_key("prepare")
                        {
                            lifecycle_nodes.push(LifecyclePackageNode {
                                package_path: loc.clone(),
                                disk_path: abs_file.clone(),
                                manifest: m,
                                source: PackageSource::Local,
                                dependencies: node.dependencies.keys().cloned().collect(),
                                optional: node.flags.optional,
                            });
                        }
                    }

                    let clean_rel = link_target_rel(&rel_file);
                    let clean_rel = clean_rel.as_str();
                    let link_entry = LockfilePackage {
                        resolved: Some(clean_rel.to_string()),
                        link: Some(true),
                        ..Default::default()
                    };
                    lockfile.insert_package(&loc, link_entry);

                    if !clean_rel.is_empty() {
                        lockfile.insert_package(
                            clean_rel,
                            directory_target_entry(&abs_file, clean_rel, &node),
                        );
                    }
                }
            }
        }

        let mut handled_case_removals: HashSet<String> = HashSet::new();
        if !missing_downloads.is_empty() {
            let loc_base_dir_v = rnpm_fs::to_verbatim_path(&loc_base_dir);
            // Pre-create only `node_modules`, `.bin`, and unique parent directories (e.g. `@scope`)
            // before spawning downloads so HTTP tarball fetches begin immediately instead of
            // stalling behind hundreds of package directory creations.
            let mut dirs_to_precreate = Vec::with_capacity(16);
            dirs_to_precreate.push(rnpm_fs::to_verbatim_path(&node_modules_dir));
            dirs_to_precreate.push(rnpm_fs::to_verbatim_path(&root_bin_dir));
            for (loc, node) in &missing_downloads {
                if node.flags.optional {
                    continue;
                }
                let loc_clean = if cfg!(windows) && loc.contains('/') {
                    loc.replace('/', "\\")
                } else {
                    loc.clone()
                };
                let target = loc_base_dir_v.join(loc_clean);
                if let Some(parent) = target.parent() {
                    dirs_to_precreate.push(parent.to_path_buf());
                }
            }
            let dir_refs: Vec<&Path> = dirs_to_precreate.iter().map(PathBuf::as_path).collect();
            let _ = precreate_directories(dir_refs);

            for (loc, _) in &missing_downloads {
                extraction_guard.track_if_new(&loc_base_dir.join(loc));
            }
            let mut init_dirs =
                HashSet::with_capacity(dirs_to_precreate.len() + missing_downloads.len());
            init_dirs.extend(dirs_to_precreate);
            let seen_dirs = Arc::new(std::sync::RwLock::new(init_dirs));

            let unlocked_packages = self.options.unlocked_packages.clone();
            let active_semaphore = Arc::new(tokio::sync::Semaphore::new(48));
            let cpu_semaphore = Arc::new(tokio::sync::Semaphore::new(16));
            let staged_read_budget = Arc::new(tokio::sync::Semaphore::new(STAGED_READ_BUDGET_UNITS));
            let pack_persist_semaphore = Arc::clone(&unified_cache_write_sem);

            let mut pack_writer = if std::env::var("RNPM_WRITER")
                .is_ok_and(|pref| pref.eq_ignore_ascii_case("node"))
            {
                rnpm_fs::AsyncFileWriter::spawn_with_config(
                    if writer_cfg.is_hdd { 4 } else { 24 },
                    4096,
                )
                .ok()
            } else {
                None
            };
            let pack_sender = pack_writer.as_ref().map(|w| w.sender());
            let warm_pack_sender = matches!(
                pack_writer,
                Some(rnpm_fs::AsyncFileWriter::Node(_))
            )
            .then(|| pack_sender.as_ref().cloned())
            .flatten();

            // Run shallow parents before nested descendants when any missing download sits
            // underneath another replaced/colliding missing download, preventing concurrent
            // parent `clean_stale_package_dir` from deleting newly extracted children.
            let missing_locs_set: HashSet<&str> =
                missing_downloads.iter().map(|(l, _)| l.as_str()).collect();
            let needs_download_waves = missing_downloads
                .iter()
                .any(|(loc, _)| has_proper_ancestor_in(loc, &missing_locs_set));
            let download_waves: Vec<Vec<usize>> = if needs_download_waves {
                let mut by_depth: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
                for (i, (loc, _)) in missing_downloads.iter().enumerate() {
                    by_depth
                        .entry(loc.matches("/node_modules/").count())
                        .or_default()
                        .push(i);
                }
                by_depth.into_values().collect()
            } else {
                vec![(0..missing_downloads.len()).collect()]
            };

            let mut all_pack_tasks = Vec::new();
            let mut first_err: Option<anyhow::Error> = None;

            for wave_indices in download_waves {
                let wave_written = Arc::new(written_locations.clone());
                let mut join_set = tokio::task::JoinSet::new();

                for idx in wave_indices {
                    let (loc, node) = &missing_downloads[idx];
                    // Optional packages write directly so a write failure stays
                    // theirs to skip rather than failing the whole install.
                    let file_sender = if node.flags.optional {
                        None
                    } else {
                        pack_sender.clone()
                    };
                    let warm_file_sender = if node.flags.optional {
                        None
                    } else {
                        warm_pack_sender.clone()
                    };
                    let sem = Arc::clone(&semaphore);
                    let active_sem = Arc::clone(&active_semaphore);
                    let cpu_sem = Arc::clone(&cpu_semaphore);
                    let staged_read_sem = Arc::clone(&staged_read_budget);
                    let pack_persist_sem = Arc::clone(&pack_persist_semaphore);
                    let seen_dirs = Arc::clone(&seen_dirs);
                    let cache = self.cache().clone();
                    let pack_store = self.pack_store_arc();
                    let registry_client = self.registry_client().clone();
                    let project_dir = loc_base_dir.clone();
                    let project_dir_v = loc_base_dir_v.clone();
                    let nm_dir_for_worker = node_modules_dir.clone();
                    let bin_dir_for_worker = root_bin_dir.clone();
                    let worker_unlocked_packages = unlocked_packages.clone();
                    let offline = self.options.offline;
                    let worker_collector = collector.clone();
                    let pkg_writer_cfg = Arc::clone(&writer_cfg);
                    let loc = loc.clone();
                    let node = node.clone();
                    let run_pack_cancel = Arc::clone(&run_pack_cancel);
                    let prefetched_map = prefetched_tarballs.clone();
                    let pkg_is_registry = node
                        .resolved
                        .as_deref()
                        .is_none_or(policy::is_registry_tarball);
                    let is_replace = deferred_replaces.remove(&loc) || clean_existing_on_none;
                    let worker_tree_diff = tree_diff_opt.clone();
                    let worker_written = Arc::clone(&wave_written);
                    let colliding_removal = if cfg!(any(windows, target_os = "macos")) {
                        deferred_removals
                            .iter()
                            .find(|(rem, _)| rem != &loc && rem.eq_ignore_ascii_case(&loc))
                            .map(|(rem, _)| rem.clone())
                    } else {
                        None
                    };
                    let cleanup_token = extraction_guard.worker_token();
                    let mut prefetched_source = prefetched_missing[idx].take();

                    join_set.spawn(async move {
                        if matches!(
                            prefetched_source,
                            Some(PrefetchedMissingSource::SkipOptional)
                        ) {
                            return Ok(None);
                        }
                        if matches!(
                            prefetched_source,
                            Some(PrefetchedMissingSource::UnlockedExisting)
                        ) {
                            return Ok(Some((
                                loc,
                                true,
                                None,
                                None,
                                false,
                                None,
                                Vec::new(),
                                None,
                                None,
                            )));
                        }

                        let _active_permit = Arc::clone(&active_sem)
                            .acquire_owned()
                            .await
                            .map_err(|e| anyhow!("{e}"))?;

                        let dest_dir = project_dir.join(&loc);

                        // Retained warm-pack handle from the barrier: materialize directly from
                        // the already-validated in-memory handle so concurrent `cache clean`
                        // cannot evict the pack or force a network refetch mid-commit.
                        if matches!(
                            prefetched_source,
                            Some(PrefetchedMissingSource::WarmPack(_))
                        ) {
                            let retained_pack = match prefetched_source.take() {
                                Some(PrefetchedMissingSource::WarmPack(p)) => p,
                                _ => unreachable!(),
                            };
                            let t_mat = std::time::Instant::now();
                            let dest_dir_clone = dest_dir.clone();
                            let cfg_clone = Arc::clone(&pkg_writer_cfg);
                            let loc_clone = loc.clone();
                            let warm_sender = warm_file_sender.clone();
                            let mat_cleanup_token = Arc::clone(&cleanup_token);
                            let mat_tree_diff = worker_tree_diff.clone();
                            let mat_written = Arc::clone(&worker_written);
                            let mat_colliding = colliding_removal.clone();
                            let mat_proj_dir = project_dir.clone();
                            let mat_nm_dir = nm_dir_for_worker.clone();
                            let mat_bin_dir = bin_dir_for_worker.clone();
                            let mat_res: std::result::Result<_, CacheError> =
                                tokio::task::spawn_blocking(move || {
                                    let _hold_cleanup = mat_cleanup_token;
                                    let _mat_span = tracing::info_span!(
                                        "materialize-retained-pack",
                                        package = %loc_clone
                                    )
                                    .entered();
                                    if let Some(ref rem_loc) = mat_colliding {
                                        prepare_case_colliding_target(
                                            &mat_proj_dir,
                                            &mat_nm_dir,
                                            &mat_bin_dir,
                                            rem_loc,
                                            &loc_clone,
                                            mat_tree_diff.as_deref(),
                                            Some(&mat_written),
                                        );
                                    } else if is_replace {
                                        clean_stale_package_dir_preserving(
                                            &dest_dir_clone,
                                            &loc_clone,
                                            mat_tree_diff.as_deref(),
                                            Some(&mat_written),
                                        );
                                    } else if !(nm_clean_slate
                                        && loc_clone.starts_with("node_modules/"))
                                        && rnpm_fs::is_junction(&dest_dir_clone).unwrap_or(false)
                                    {
                                        let _ = rnpm_fs::remove_junction(&dest_dir_clone);
                                    }
                                    let in_mem =
                                        retained_pack.get_file_slice("package.json").and_then(
                                            |s| {
                                                Manifest::from_slice_readonly(s).ok().map(|m| {
                                                    let cacheable = !m.engines.is_empty()
                                                        || !s
                                                            .windows(9)
                                                            .any(|w| w == b"\"engines\"");
                                                    (m, cacheable)
                                                })
                                            },
                                        );
                                    if let Some(sender) = warm_sender.as_ref() {
                                        if queue_pack_files(&retained_pack, &dest_dir_clone, sender)
                                        {
                                            return Ok((
                                                rnpm_fs::ExtractionSummary::default(),
                                                in_mem,
                                            ));
                                        }
                                    }
                                    // Disable block cloning from the shared pack path on ReFS so
                                    // materialization reads exclusively from the validated retained
                                    // in-memory handle even if the shared pack file is replaced.
                                    let res = retained_pack.materialize_to_with_hint(
                                        &dest_dir_clone,
                                        Some(&cfg_clone),
                                        Some(false),
                                    )?;
                                    Ok((res, in_mem))
                                })
                                .await?;
                            worker_collector.record_phase(Phase::Materialize, t_mat.elapsed());

                            let (_, mem_pair) = mat_res.map_err(|e| {
                                anyhow!("Failed to materialize retained pack for {loc}: {e}")
                            })?;
                            let mut lifecycle_node = None;
                            let mut cacheable_manifest = None;
                            let manifest_opt = if let Some((m, cacheable)) = mem_pair {
                                if cacheable {
                                    cacheable_manifest = Some(m.clone());
                                }
                                Some(m)
                            } else {
                                installed_manifest(&pack_store, node.integrity.as_deref(), &dest_dir)
                            };
                            if let Some(pkg_manifest) = manifest_opt {
                                let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                                    || pkg_manifest.scripts.contains_key("install")
                                    || pkg_manifest.scripts.contains_key("postinstall");
                                if has_scripts {
                                    lifecycle_node = Some(LifecyclePackageNode {
                                        package_path: loc.clone(),
                                        disk_path: dest_dir.clone(),
                                        manifest: pkg_manifest,
                                        source: PackageSource::Registry,
                                        dependencies: node.dependencies.keys().cloned().collect(),
                                        optional: node.flags.optional,
                                    });
                                }
                            }
                            return Ok(Some((
                                loc,
                                true,
                                lifecycle_node,
                                cacheable_manifest,
                                false,
                                None,
                                Vec::new(),
                                None,
                                colliding_removal,
                            )));
                        }

                        // Warm Pack Store fast path: if package pack already exists, materialize without downloading/parsing.
                        if prefetched_source.is_none() {
                        if let Some(ref integ_str) = node.integrity {
                            if had_existing_packs
                                && !integ_str.is_empty()
                                && pack_store.has_package_pack(integ_str)
                            {
                                let t_mat = std::time::Instant::now();
                                let dest_dir_clone = dest_dir.clone();
                                let ps_clone = Arc::clone(&pack_store);
                                let integ_clone = integ_str.clone();
                                let cfg_clone = Arc::clone(&pkg_writer_cfg);
                                let loc_clone = loc.clone();
                                let warm_sender = warm_file_sender.clone();
                                let mat_cleanup_token = Arc::clone(&cleanup_token);
                                let mat_tree_diff = worker_tree_diff.clone();
                                let mat_written = Arc::clone(&worker_written);
                                let mat_colliding = colliding_removal.clone();
                                let mat_proj_dir = project_dir.clone();
                                let mat_nm_dir = nm_dir_for_worker.clone();
                                let mat_bin_dir = bin_dir_for_worker.clone();
                                let mat_res: std::result::Result<_, CacheError> = tokio::task::spawn_blocking(move || {
                                    let _hold_cleanup = mat_cleanup_token;
                                    let _mat_span =
                                        tracing::info_span!("materialize-pack", package = %loc_clone)
                                            .entered();
                                    if let Ok(Some(pack)) = ps_clone.get_package_pack(&integ_clone) {
                                        if let Some(ref rem_loc) = mat_colliding {
                                            prepare_case_colliding_target(
                                                &mat_proj_dir,
                                                &mat_nm_dir,
                                                &mat_bin_dir,
                                                rem_loc,
                                                &loc_clone,
                                                mat_tree_diff.as_deref(),
                                                Some(&mat_written),
                                            );
                                        } else if is_replace {
                                            clean_stale_package_dir_preserving(
                                                &dest_dir_clone,
                                                &loc_clone,
                                                mat_tree_diff.as_deref(),
                                                Some(&mat_written),
                                            );
                                        } else if !(nm_clean_slate
                                            && loc_clone.starts_with("node_modules/"))
                                            && rnpm_fs::is_junction(&dest_dir_clone).unwrap_or(false)
                                        {
                                            let _ = rnpm_fs::remove_junction(&dest_dir_clone);
                                        }
                                        let in_mem = pack.get_file_slice("package.json").and_then(|s| {
                                            Manifest::from_slice_readonly(s)
                                                .ok()
                                                .map(|m| {
                                                    let cacheable = !m.engines.is_empty()
                                                        || !s.windows(9).any(|w| w == b"\"engines\"");
                                                    (m, cacheable)
                                                })
                                        });
                                        if let Some(sender) = warm_sender.as_ref() {
                                            if queue_pack_files(&pack, &dest_dir_clone, sender) {
                                                return Ok((rnpm_fs::ExtractionSummary::default(), in_mem));
                                            }
                                        }
                                        let res = ps_clone.materialize_pack(
                                            &integ_clone,
                                            &dest_dir_clone,
                                            Some(&cfg_clone),
                                        )?;
                                        return Ok((res, in_mem));
                                    }
                                    if let Some(ref rem_loc) = mat_colliding {
                                        prepare_case_colliding_target(
                                            &mat_proj_dir,
                                            &mat_nm_dir,
                                            &mat_bin_dir,
                                            rem_loc,
                                            &loc_clone,
                                            mat_tree_diff.as_deref(),
                                            Some(&mat_written),
                                        );
                                    } else if is_replace {
                                        clean_stale_package_dir_preserving(
                                            &dest_dir_clone,
                                            &loc_clone,
                                            mat_tree_diff.as_deref(),
                                            Some(&mat_written),
                                        );
                                    }
                                    let res = ps_clone.materialize_pack(
                                        &integ_clone,
                                        &dest_dir_clone,
                                        Some(&cfg_clone),
                                    )?;
                                    Ok((res, None))
                                })
                                .await?;
                                worker_collector.record_phase(Phase::Materialize, t_mat.elapsed());

                                match mat_res {
                                    Ok((_, mem_pair)) => {
                                        let mut lifecycle_node = None;
                                        let mut cacheable_manifest = None;
                                        let manifest_opt = if let Some((m, cacheable)) = mem_pair {
                                            if cacheable {
                                                cacheable_manifest = Some(m.clone());
                                            }
                                            Some(m)
                                        } else {
                                            installed_manifest(&pack_store, Some(integ_str), &dest_dir)
                                        };
                                        if let Some(pkg_manifest) = manifest_opt {
                                            let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                                                || pkg_manifest.scripts.contains_key("install")
                                                || pkg_manifest.scripts.contains_key("postinstall");
                                            if has_scripts {
                                                lifecycle_node = Some(LifecyclePackageNode {
                                                    package_path: loc.clone(),
                                                    disk_path: dest_dir.clone(),
                                                    manifest: pkg_manifest,
                                                    source: PackageSource::Registry,
                                                    dependencies: node
                                                        .dependencies
                                                        .keys()
                                                        .cloned()
                                                        .collect(),
                                                    optional: node.flags.optional,
                                                });
                                            }
                                        }
                                        return Ok(Some((
                                            loc,
                                            true,
                                            lifecycle_node,
                                            cacheable_manifest,
                                            false,
                                            None,
                                            Vec::new(),
                                            None,
                                            colliding_removal,
                                        )));
                                    }
                                    Err(e) => {
                                        if e.is_pack_corruption() {
                                            warn!(
                                                "Failed to materialize package {loc} from pack: {e}. Purging pack and falling back to tarball fetch."
                                            );
                                            let _ = pack_store.purge(integ_str);
                                            let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                                        } else {
                                            return Err(anyhow!(
                                                "Failed to materialize package {loc} from pack: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        }

                    let resolved_url = node
                        .resolved
                        .as_ref()
                        .ok_or_else(|| anyhow!("Missing resolved URL for package at {loc}"))?
                        .clone();

                    let expected_integrity: Option<Integrity> = if let Some(ref integ_str) =
                        node.integrity
                    {
                        if !integ_str.is_empty() {
                            match integ_str.parse::<Integrity>() {
                                Ok(i) => Some(i),
                                Err(e) => {
                                    let location_name = loc
                                        .strip_prefix("node_modules/")
                                        .unwrap_or(&loc)
                                        .rsplit("/node_modules/")
                                        .next()
                                        .unwrap_or(&loc);
                                    if !worker_unlocked_packages.is_empty()
                                        && !worker_unlocked_packages.contains(location_name)
                                        && dest_dir.join("package.json").exists()
                                    {
                                        return Ok(Some((
                                            loc,
                                            true,
                                            None,
                                            None,
                                            false,
                                            None,
                                            Vec::new(),
                                            None,
                                            None,
                                        )));
                                    }
                                    if node.flags.optional {
                                        warn!(
                                            "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Invalid integrity for {}: {}",
                                            loc, e
                                        );
                                        return Ok(None);
                                    } else {
                                        return Err(anyhow!(
                                            "Invalid integrity string for {loc}: {e}"
                                        ));
                                    }
                                }
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    let t_fetch = std::time::Instant::now();
                    let _fetch_span = tracing::info_span!("fetch", package = %loc);
                    let prefetched_pkg = if matches!(
                        prefetched_source,
                        Some(PrefetchedMissingSource::Prefetched(_))
                    ) {
                        match prefetched_source.take() {
                            Some(PrefetchedMissingSource::Prefetched(pf)) => Some(*pf),
                            _ => None,
                        }
                    } else if matches!(
                        prefetched_source,
                        Some(PrefetchedMissingSource::StagedTempFile { .. })
                    ) {
                        None
                    } else {
                        let prefetched_handle = (!offline && !had_cached_blobs)
                            .then(|| {
                                prefetched_map.as_ref().and_then(|m| {
                                    m.lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&resolved_url)
                                })
                            })
                            .flatten();
                        if let Some(pf_handle) = prefetched_handle {
                            match pf_handle.await {
                                Ok(Ok(pf))
                                    if node.integrity.as_deref()
                                        == Some(pf.integrity.as_str()) =>
                                {
                                    worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());
                                    Some(pf)
                                }
                                _ => None,
                            }
                        } else {
                            None
                        }
                    };
                    if let Some(pf) = prefetched_pkg {
                            {
                                let loc_clean = if cfg!(windows) && loc.contains('/') {
                                    loc.replace('/', "\\")
                                } else {
                                    loc.clone()
                                };
                                let pkg_target = project_dir_v.join(&loc_clean);
                                let loc_for_mat = loc.clone();
                                let sender_for_mat = file_sender.clone();
                                let seen_for_mat = Arc::clone(&seen_dirs);
                                let mat_collector = worker_collector.clone();
                                let root_v = project_dir_v.clone();
                                let dest_dir_for_links = dest_dir.clone();
                                let mat_res = {
                                    let _cpu_permit = Arc::clone(&cpu_sem)
                                        .acquire_owned()
                                        .await
                                        .map_err(|e| anyhow!("{e}"))?;
                                    let pf_cleanup_token = Arc::clone(&cleanup_token);
                                    let pf_dest_dir = dest_dir.clone();
                                    let pf_tree_diff = worker_tree_diff.clone();
                                    let pf_colliding = colliding_removal.clone();
                                    let pf_proj_dir = project_dir.clone();
                                    let pf_nm_dir = nm_dir_for_worker.clone();
                                    let pf_bin_dir = bin_dir_for_worker.clone();
                                    let pf_written = Arc::clone(&worker_written);
                                    tokio::task::spawn_blocking(move || {
                                        let _hold_cleanup = pf_cleanup_token;
                                        let _hold_cpu = _cpu_permit;
                                        let t_mat = std::time::Instant::now();
                                        if let Some(ref rem_loc) = pf_colliding {
                                            prepare_case_colliding_target(
                                                &pf_proj_dir,
                                                &pf_nm_dir,
                                                &pf_bin_dir,
                                                rem_loc,
                                                &loc_for_mat,
                                                pf_tree_diff.as_deref(),
                                                Some(&pf_written),
                                            );
                                        } else if is_replace {
                                            clean_stale_package_dir_preserving(
                                                &pf_dest_dir,
                                                &loc_for_mat,
                                                pf_tree_diff.as_deref(),
                                                Some(&pf_written),
                                            );
                                        } else if !(nm_clean_slate
                                            && loc_for_mat.starts_with("node_modules/"))
                                            && rnpm_fs::is_junction(&pf_dest_dir).unwrap_or(false)
                                        {
                                            let _ = rnpm_fs::remove_junction(&pf_dest_dir);
                                        }
                                        let mut dir_buf: Vec<u16> = Vec::with_capacity(260);
                                        rnpm_fs::writer::create_dir_fast_buf(
                                            &pkg_target,
                                            &mut dir_buf,
                                        )
                                        .map_err(|e| {
                                            anyhow!(
                                                "Failed to create package directory '{}': {e}",
                                                pkg_target.display()
                                            )
                                        })?;
                                        for d in &pf.decoded.dirs {
                                            let Ok(rel) = d.strip_prefix(&pf.stage_base_v) else {
                                                continue;
                                            };
                                            if rel.as_os_str().is_empty() {
                                                continue;
                                            }
                                            let target_d = pkg_target.join(rel);
                                            let already_created = {
                                                let guard = seen_for_mat
                                                    .read()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                guard.contains(&target_d)
                                            };
                                            if !already_created {
                                                rnpm_fs::writer::create_dir_fast_buf(
                                                    &target_d,
                                                    &mut dir_buf,
                                                )
                                                .map_err(|e| {
                                                    anyhow!(
                                                        "Failed to create directory '{}': {e}",
                                                        target_d.display()
                                                    )
                                                })?;
                                                let mut guard = seen_for_mat
                                                    .write()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                guard.insert(target_d.clone());
                                                let mut curr = target_d.as_path();
                                                while let Some(parent) = curr.parent() {
                                                    if parent == root_v
                                                        || parent.as_os_str().is_empty()
                                                    {
                                                        break;
                                                    }
                                                    if !guard.insert(parent.to_path_buf()) {
                                                        break;
                                                    }
                                                    curr = parent;
                                                }
                                            }
                                        }

                                        let mut pkg_json_bytes: Option<&[u8]> = None;
                                        let mut has_binding_gyp = false;
                                        for file in &pf.decoded.files {
                                            let rel = file
                                                .path
                                                .strip_prefix(&pf.stage_base_v)
                                                .map_err(|_| {
                                                    anyhow!(
                                                        "Prefetched file escapes stage dir: {}",
                                                        file.path.display()
                                                    )
                                                })?;
                                            if rel == Path::new("package.json") {
                                                pkg_json_bytes = Some(&file.data);
                                            } else if rel
                                                .to_str()
                                                .is_some_and(|s| s.eq_ignore_ascii_case("binding.gyp"))
                                            {
                                                has_binding_gyp = true;
                                            }
                                            let target_path = pkg_target.join(rel);
                                            rnpm_fs::record_file_created(file.data.len() as u64);
                                            if let Some(ref sender) = sender_for_mat {
                                                sender
                                                    .send_arc(
                                                        target_path,
                                                        Arc::clone(&file.data),
                                                        file.mode,
                                                    )
                                                    .map_err(|e| anyhow!("{e}"))?;
                                            } else {
                                                rnpm_fs::writer::write_file_fast_buf(
                                                    &target_path,
                                                    &file.data,
                                                    file.mode,
                                                    65536,
                                                    &mut dir_buf,
                                                    false,
                                                )
                                                .map_err(|e| {
                                                    anyhow!(
                                                        "Failed to write file '{}': {e}",
                                                        target_path.display()
                                                    )
                                                })?;
                                            }
                                        }
                                        let mut pending_links =
                                            Vec::with_capacity(pf.decoded.symlinks.len());
                                        for (link_s, target_s) in &pf.decoded.symlinks {
                                            if let (Ok(link_rel), Ok(target_rel)) = (
                                                link_s.strip_prefix(&pf.stage_base_v),
                                                target_s.strip_prefix(&pf.stage_base_v),
                                            ) {
                                                if link_rel.to_str().is_some_and(|s| {
                                                    s.eq_ignore_ascii_case("binding.gyp")
                                                }) {
                                                    has_binding_gyp = true;
                                                }
                                                pending_links.push((
                                                    dest_dir_for_links.join(link_rel),
                                                    dest_dir_for_links.join(target_rel),
                                                ));
                                            }
                                        }
                                        let has_funding = is_top_level_nm_pkg(&loc_for_mat)
                                            && pkg_json_bytes
                                                .is_some_and(bytes_has_funding_field);
                                        let has_no_scripts = !has_binding_gyp
                                            && pkg_json_bytes.is_some_and(|b| {
                                                !policy::may_have_install_scripts(
                                                    b,
                                                    pkg_is_registry,
                                                )
                                            });
                                        let in_mem = pkg_json_bytes.and_then(|b| {
                                            Manifest::from_slice_readonly(b).ok().map(|m| {
                                                let cacheable = !m.engines.is_empty()
                                                    || !b.windows(9).any(|w| w == b"\"engines\"");
                                                (m, cacheable)
                                            })
                                        });
                                        mat_collector
                                            .record_phase(Phase::Materialize, t_mat.elapsed());
                                        Ok::<_, anyhow::Error>((
                                            in_mem,
                                            has_no_scripts,
                                            has_funding,
                                            pending_links,
                                        ))
                                    })
                                    .await
                                    .map_err(|e| anyhow!("prefetch materialize panicked: {e}"))?
                                };
                                match mat_res {
                                    Ok((mem_pair, has_no_scripts, has_funding, pending_links)) => {
                                        let mut lifecycle_node = None;
                                        let mut cacheable_manifest = None;
                                        if let Some((pkg_manifest, cacheable)) = mem_pair {
                                            if cacheable {
                                                cacheable_manifest = Some(pkg_manifest.clone());
                                            }
                                            let has_install_script = pkg_manifest
                                                .scripts
                                                .contains_key("preinstall")
                                                || pkg_manifest.scripts.contains_key("install")
                                                || pkg_manifest.scripts.contains_key("postinstall");
                                            if has_install_script {
                                                lifecycle_node = Some(LifecyclePackageNode {
                                                    package_path: loc.clone(),
                                                    disk_path: dest_dir.clone(),
                                                    manifest: pkg_manifest,
                                                    source: PackageSource::Registry,
                                                    dependencies: node
                                                        .dependencies
                                                        .keys()
                                                        .cloned()
                                                        .collect(),
                                                    optional: node.flags.optional,
                                                });
                                            }
                                        }
                                        let funding_entry = is_top_level_nm_pkg(&loc)
                                            .then_some((loc.clone(), has_funding));
                                        drop(_active_permit);
                                        return Ok(Some((
                                            loc,
                                            false,
                                            lifecycle_node,
                                            cacheable_manifest,
                                            has_no_scripts,
                                            funding_entry,
                                            pending_links,
                                            None,
                                            colliding_removal,
                                        )));
                                    }
                                    Err(e) => {
                                        if node.flags.optional {
                                            warn!(
                                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to extract package {}: {}",
                                                loc, e
                                            );
                                            let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                                            return Ok(None);
                                        } else {
                                            return Err(anyhow!(
                                                "Failed to extract package {loc}: {e}"
                                            ));
                                        }
                                    }
                                }
                            }
                    }

                    let mut staged_budget_permit: Option<tokio::sync::OwnedSemaphorePermit> = None;
                    let (bytes_arc, was_hit, already_persisted_in_cache) =
                        match prefetched_source.take() {
                            Some(PrefetchedMissingSource::StagedTempFile {
                                path,
                                was_hit: orig_was_hit,
                            }) => {
                                let file_len = match std::fs::metadata(&path) {
                                    Ok(m) => m.len(),
                                    Err(e) => {
                                        let _ = std::fs::remove_file(&path);
                                        if node.flags.optional {
                                            warn!(
                                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to stat staged tarball for {}: {}",
                                                loc, e
                                            );
                                            return Ok(None);
                                        }
                                        return Err(anyhow!(
                                            "Failed to stat staged tarball for {loc} at '{}': {e}",
                                            path.display()
                                        ));
                                    }
                                };

                                // Large tarballs (> 64 MiB) use bounded streaming extraction into
                                // a private sibling directory and publish only after extraction
                                // succeeds, keeping memory bounded and leaving live packages
                                // untouched if opening or extraction fails.
                                if file_len > MAX_BARRIER_MEMORY_BYTES as u64 {
                                    let _cpu_permit = Arc::clone(&cpu_sem)
                                        .acquire_owned()
                                        .await
                                        .map_err(|e| anyhow!("{e}"))?;
                                    let stream_path = path.clone();
                                    let stream_dest = dest_dir.clone();
                                    let stream_loc = loc.clone();
                                    let stream_cleanup_token = Arc::clone(&cleanup_token);
                                    let stream_tree_diff = worker_tree_diff.clone();
                                    let stream_colliding = colliding_removal.clone();
                                    let stream_proj_dir = project_dir.clone();
                                    let stream_nm_dir = nm_dir_for_worker.clone();
                                    let stream_bin_dir = bin_dir_for_worker.clone();
                                    let stream_written = Arc::clone(&worker_written);
                                    let stream_cache = cache.clone();
                                    let stream_url = resolved_url.clone();
                                    let stream_exp = expected_integrity.clone();
                                    let stream_collector = worker_collector.clone();

                                    let stream_res = tokio::task::spawn_blocking(move || {
                                        let _hold_cleanup = stream_cleanup_token;
                                        let _hold_cpu = _cpu_permit;
                                        let t_mat = std::time::Instant::now();
                                        let file = std::fs::File::open(&stream_path).map_err(|e| {
                                            anyhow!(
                                                "Failed to open staged tarball '{}': {e}",
                                                stream_path.display()
                                            )
                                        })?;
                                        let stage_parent = stream_dest
                                            .parent()
                                            .unwrap_or(stream_proj_dir.as_path());
                                        std::fs::create_dir_all(stage_parent).map_err(|e| {
                                            anyhow!(
                                                "Failed to create parent directory '{}': {e}",
                                                stage_parent.display()
                                            )
                                        })?;
                                        let stage_prefix = format!(
                                            ".rnpm-stage-p{}-",
                                            std::process::id()
                                        );
                                        let stage_dir = tempfile::Builder::new()
                                            .prefix(&stage_prefix)
                                            .tempdir_in(stage_parent)
                                            .map_err(|e| {
                                                anyhow!(
                                                    "Failed to create sibling staging dir for {stream_loc}: {e}"
                                                )
                                            })?;

                                        rnpm_fs::extract_tar_gz(
                                            std::io::BufReader::new(file),
                                            stage_dir.path(),
                                            None,
                                        )
                                        .map_err(|e| {
                                            anyhow!(
                                                "Failed to stream-extract package {stream_loc}: {e}"
                                            )
                                        })?;

                                        // Publish atomically into `stream_dest`, assembling any
                                        // preserved nested `node_modules` children into `stage_dir`,
                                        // retargeting Windows junctions to `stream_dest`, and
                                        // rolling back cleanly on failure.
                                        publish_staged_package_dir(
                                            stage_dir,
                                            &stream_dest,
                                            &stream_loc,
                                            stream_tree_diff.as_deref(),
                                            Some(&stream_written),
                                            stream_colliding.as_deref(),
                                            &stream_proj_dir,
                                            &stream_nm_dir,
                                            &stream_bin_dir,
                                            is_replace,
                                            nm_clean_slate,
                                            &_hold_cleanup,
                                        )?;
                                        stream_collector
                                            .record_phase(Phase::Materialize, t_mat.elapsed());

                                        if !orig_was_hit {
                                            let t_sw = std::time::Instant::now();
                                            let _ = stream_cache.put_file_with_integrity(
                                                &stream_url,
                                                &stream_path,
                                                stream_exp.as_ref(),
                                                None,
                                            );
                                            stream_collector
                                                .record_phase(Phase::StoreWrite, t_sw.elapsed());
                                        }
                                        let _ = std::fs::remove_file(&stream_path);

                                        let pkg_json_path = stream_dest.join("package.json");
                                        let pkg_json_bytes = std::fs::read(&pkg_json_path).ok();
                                        let has_binding_gyp =
                                            stream_dest.join("binding.gyp").exists();
                                        let has_funding = is_top_level_nm_pkg(&stream_loc)
                                            && pkg_json_bytes
                                                .as_deref()
                                                .is_some_and(bytes_has_funding_field);
                                        let has_no_scripts = !has_binding_gyp
                                            && pkg_json_bytes.as_deref().is_some_and(|b| {
                                                !policy::may_have_install_scripts(
                                                    b,
                                                    pkg_is_registry,
                                                )
                                            });
                                        let in_mem = pkg_json_bytes.as_deref().and_then(|b| {
                                            Manifest::from_slice_readonly(b).ok().map(|m| {
                                                let cacheable = !m.engines.is_empty()
                                                    || !b.windows(9).any(|w| w == b"\"engines\"");
                                                (m, cacheable)
                                            })
                                        });
                                        Ok::<_, anyhow::Error>((
                                            in_mem,
                                            has_no_scripts,
                                            has_funding,
                                        ))
                                    })
                                    .await
                                    .map_err(|e| anyhow!("stream decode worker panicked: {e}"))?;

                                    match stream_res {
                                        Ok((mem_pair, has_no_scripts, has_funding)) => {
                                            let mut lifecycle_node = None;
                                            let mut cacheable_manifest = None;
                                            if let Some((pkg_manifest, cacheable)) = mem_pair {
                                                if cacheable {
                                                    cacheable_manifest = Some(pkg_manifest.clone());
                                                }
                                                let has_install_script = pkg_manifest
                                                    .scripts
                                                    .contains_key("preinstall")
                                                    || pkg_manifest.scripts.contains_key("install")
                                                    || pkg_manifest
                                                        .scripts
                                                        .contains_key("postinstall");
                                                if has_install_script {
                                                    lifecycle_node = Some(LifecyclePackageNode {
                                                        package_path: loc.clone(),
                                                        disk_path: dest_dir.clone(),
                                                        manifest: pkg_manifest,
                                                        source: PackageSource::Registry,
                                                        dependencies: node
                                                            .dependencies
                                                            .keys()
                                                            .cloned()
                                                            .collect(),
                                                        optional: node.flags.optional,
                                                    });
                                                }
                                            }
                                            let funding_entry = is_top_level_nm_pkg(&loc)
                                                .then_some((loc.clone(), has_funding));
                                            drop(_active_permit);
                                            return Ok(Some((
                                                loc,
                                                orig_was_hit,
                                                lifecycle_node,
                                                cacheable_manifest,
                                                has_no_scripts,
                                                funding_entry,
                                                Vec::new(),
                                                None,
                                                colliding_removal,
                                            )));
                                        }
                                        Err(e) => {
                                            let _ = std::fs::remove_file(&path);
                                            if node.flags.optional {
                                                warn!(
                                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to extract staged package {}: {}",
                                                    loc, e
                                                );
                                                return Ok(None);
                                            }
                                            return Err(e);
                                        }
                                    }
                                }

                                let units = (file_len.div_ceil(STAGED_READ_BUDGET_UNIT_BYTES) as u32)
                                    .clamp(1, STAGED_READ_BUDGET_UNITS as u32);
                                let permit = Arc::clone(&staged_read_sem)
                                    .acquire_many_owned(units)
                                    .await
                                    .map_err(|e| anyhow!("{e}"))?;
                                staged_budget_permit = Some(permit);
                                let read_path = path.clone();
                                let read_res = tokio::task::spawn_blocking(move || {
                                    let res = std::fs::read(&read_path);
                                    let _ = std::fs::remove_file(&read_path);
                                    res
                                })
                                .await
                                .map_err(|e| anyhow!("staged tarball reader panicked: {e}"))?;
                                let data = match read_res {
                                    Ok(d) => d,
                                    Err(e) => {
                                        if node.flags.optional {
                                            warn!(
                                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to read staged tarball for {}: {}",
                                                loc, e
                                            );
                                            return Ok(None);
                                        }
                                        return Err(anyhow!(
                                            "Failed to read staged tarball for {loc} from '{}': {e}",
                                            path.display()
                                        ));
                                    }
                                };
                                (Arc::new(data), orig_was_hit, orig_was_hit)
                            }
                            _ => {
                                let cached_blob = had_cached_blobs
                                    .then(|| {
                                        cache
                                            .get_by_integrity(expected_integrity.as_ref()?)
                                            .ok()
                                            .flatten()
                                    })
                                    .flatten();
                                let cached_url = if cached_blob.is_none() && had_cached_indices {
                                    let started = std::time::Instant::now();
                                    let result = cached_tarball_by_url(
                                        &cache,
                                        &resolved_url,
                                        expected_integrity.as_ref(),
                                    );
                                    if !matches!(result, CachedTarball::Miss) {
                                        worker_collector
                                            .record_phase(Phase::Verify, started.elapsed());
                                    }
                                    result
                                } else {
                                    CachedTarball::Miss
                                };
                                let (bytes_arc, was_hit) = match (cached_blob, cached_url) {
                                    (Some(data), _) => (Arc::new(data), true),
                                    (None, CachedTarball::Hit(data)) => {
                                        debug!("Cache hit for {}", resolved_url);
                                        (Arc::new(data), true)
                                    }
                                    (None, miss) => {
                                        if matches!(miss, CachedTarball::Invalid) {
                                            debug!("Cached blob for {} failed integrity, purging and re-fetching", resolved_url);
                                            let _ = cache.purge_key(&resolved_url);
                                            if offline {
                                                if node.flags.optional {
                                                    return Ok(None);
                                                }
                                                return Err(anyhow!(
                                                    "npm error code EINTEGRITY\nnpm error Integrity verification failed for cached package {loc}"
                                                ));
                                            }
                                        } else if offline {
                                            if node.flags.optional {
                                                warn!(
                                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} not found in local cache (--offline)",
                                                    loc
                                                );
                                                return Ok(None);
                                            }
                                            return Err(anyhow!(
                                                "npm error code ENOTCACHED\nnpm error request to {resolved_url} failed: cache mode is 'only-if-cached' but no cached response is available."
                                            ));
                                        } else {
                                            info!("Downloading {}", resolved_url);
                                        }
                                        let _io_permit =
                                            sem.acquire().await.map_err(|e| anyhow!("{e}"))?;
                                        let dl_res = registry_client
                                            .download_tarball_bytes(&resolved_url)
                                            .await;
                                        drop(_io_permit);
                                        match dl_res {
                                            Ok(dl_bytes) => {
                                                let t_v = std::time::Instant::now();
                                                if let Some(ref exp) = expected_integrity {
                                                    if let Err(e) = exp.verify(&dl_bytes) {
                                                        if node.flags.optional {
                                                            warn!(
                                                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for {}: {}",
                                                                loc, e
                                                            );
                                                            return Ok(None);
                                                        } else {
                                                            return Err(anyhow!(
                                                                "Integrity verification failed for {loc}: {e}"
                                                            ));
                                                        }
                                                    }
                                                }
                                                worker_collector
                                                    .record_phase(Phase::Verify, t_v.elapsed());
                                                (Arc::new(dl_bytes), false)
                                            }
                                            Err(e) => {
                                                if node.flags.optional {
                                                    warn!(
                                                        "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to download tarball from {}: {}",
                                                        resolved_url, e
                                                    );
                                                    return Ok(None);
                                                }
                                                return Err(anyhow!(
                                                    "Failed to download tarball from {resolved_url}: {e}"
                                                ));
                                            }
                                        }
                                    }
                                };
                                worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());

                                if bytes_arc.len() > MAX_COMPRESSED_TARBALL_BYTES {
                                    return Err(anyhow!(
                                        "Tarball for {} exceeds maximum allowed compressed size of {} bytes",
                                        loc,
                                        MAX_COMPRESSED_TARBALL_BYTES
                                    ));
                                }
                                (bytes_arc, was_hit, was_hit)
                            }
                        };

                    let cache_persist = (!already_persisted_in_cache).then(|| {
                        (
                            Arc::clone(&bytes_arc),
                            cache.clone(),
                            resolved_url.clone(),
                            expected_integrity.clone(),
                        )
                    });

                    let decoded_res = {
                        let _cpu_permit = Arc::clone(&cpu_sem)
                            .acquire_owned()
                            .await
                            .map_err(|e| anyhow!("{e}"))?;
                        let loc_clean = if cfg!(windows) && loc.contains('/') {
                            loc.replace('/', "\\")
                        } else {
                            loc.clone()
                        };
                        let pkg_target = project_dir_v.join(&loc_clean);
                        let loc_for_decode = loc.clone();
                        let bytes_for_decode = Arc::clone(&bytes_arc);
                        let sender_for_decode = file_sender.clone();
                        let seen_for_decode = Arc::clone(&seen_dirs);
                        let decode_collector = worker_collector.clone();
                        let root_v = project_dir_v.clone();
                        let decode_cleanup_token = Arc::clone(&cleanup_token);
                        let decode_dest_dir = dest_dir.clone();
                        let decode_tree_diff = worker_tree_diff.clone();
                        let decode_colliding = colliding_removal.clone();
                        let decode_proj_dir = project_dir.clone();
                        let decode_nm_dir = nm_dir_for_worker.clone();
                        let decode_bin_dir = bin_dir_for_worker.clone();
                        let decode_written = Arc::clone(&worker_written);

                        tokio::task::spawn_blocking(move || {
                            let _hold_cleanup = decode_cleanup_token;
                            let _hold_cpu = _cpu_permit;
                            let t_inf = std::time::Instant::now();
                            let decoded = rnpm_cache::PackStore::decode_package_tarball(
                                &bytes_for_decode,
                                &pkg_target,
                                &loc_for_decode,
                            )
                            .map_err(|e| anyhow!("{e}"))?;
                            decode_collector.record_phase(Phase::Inflate, t_inf.elapsed());

                            if let Some(ref rem_loc) = decode_colliding {
                                prepare_case_colliding_target(
                                    &decode_proj_dir,
                                    &decode_nm_dir,
                                    &decode_bin_dir,
                                    rem_loc,
                                    &loc_for_decode,
                                    decode_tree_diff.as_deref(),
                                    Some(&decode_written),
                                );
                            } else if is_replace {
                                clean_stale_package_dir_preserving(
                                    &decode_dest_dir,
                                    &loc_for_decode,
                                    decode_tree_diff.as_deref(),
                                    Some(&decode_written),
                                );
                            } else if !(nm_clean_slate
                                && loc_for_decode.starts_with("node_modules/"))
                                && rnpm_fs::is_junction(&decode_dest_dir).unwrap_or(false)
                            {
                                let _ = rnpm_fs::remove_junction(&decode_dest_dir);
                            }

                            let mut dir_buf: Vec<u16> = Vec::with_capacity(260);
                            rnpm_fs::writer::create_dir_fast_buf(&pkg_target, &mut dir_buf)
                                .map_err(|e| {
                                    anyhow!(
                                        "Failed to create package directory '{}': {e}",
                                        pkg_target.display()
                                    )
                                })?;
                            for d in &decoded.dirs {
                                if d == &pkg_target {
                                    continue;
                                }
                                let already_created = {
                                    let guard = seen_for_decode
                                        .read()
                                        .unwrap_or_else(|e| e.into_inner());
                                    guard.contains(d)
                                };
                                if !already_created {
                                    rnpm_fs::writer::create_dir_fast_buf(d, &mut dir_buf)
                                        .map_err(|e| {
                                            anyhow!(
                                                "Failed to create directory '{}': {e}",
                                                d.display()
                                            )
                                        })?;
                                    let mut guard = seen_for_decode
                                        .write()
                                        .unwrap_or_else(|e| e.into_inner());
                                    guard.insert(d.clone());
                                    let mut curr = d.as_path();
                                    while let Some(parent) = curr.parent() {
                                        if parent == root_v || parent.as_os_str().is_empty() {
                                            break;
                                        }
                                        if !guard.insert(parent.to_path_buf()) {
                                            break;
                                        }
                                        curr = parent;
                                    }
                                }
                            }

                            let pkg_json_target = pkg_target.join("package.json");
                            let has_binding_gyp = decoded.files.iter().any(|f| {
                                f.path.parent() == Some(pkg_target.as_path())
                                    && f.path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("binding.gyp"))
                            }) || decoded.symlinks.iter().any(|(link, _)| {
                                link.parent() == Some(pkg_target.as_path())
                                    && link
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("binding.gyp"))
                            });
                            let pkg_json_file =
                                decoded.files.iter().find(|f| f.path == pkg_json_target);
                            let has_funding = is_top_level_nm_pkg(&loc_for_decode)
                                && pkg_json_file
                                    .is_some_and(|f| bytes_has_funding_field(&f.data));
                            let has_no_scripts = !has_binding_gyp
                                && pkg_json_file.is_some_and(|f| {
                                    !policy::may_have_install_scripts(&f.data, pkg_is_registry)
                                });
                            let in_mem = pkg_json_file.and_then(|f| {
                                Manifest::from_slice_readonly(&f.data).ok().map(|m| {
                                    let cacheable = !m.engines.is_empty()
                                        || !f.data.windows(9).any(|w| w == b"\"engines\"");
                                    (m, cacheable)
                                })
                            });

                            if let Some(ref sender) = sender_for_decode {
                                for file in &decoded.files {
                                    rnpm_fs::record_file_created(file.data.len() as u64);
                                    sender
                                        .send_arc(
                                            file.path.clone(),
                                            Arc::clone(&file.data),
                                            file.mode,
                                        )
                                        .map_err(|e| anyhow!("{e}"))?;
                                }
                            } else {
                                let t_mat = std::time::Instant::now();
                                for file in &decoded.files {
                                    rnpm_fs::record_file_created(file.data.len() as u64);
                                    rnpm_fs::writer::write_file_fast_buf(
                                        &file.path,
                                        &file.data,
                                        file.mode,
                                        65536,
                                        &mut dir_buf,
                                        false,
                                    )
                                    .map_err(|e| {
                                        anyhow!("Failed to write file '{}': {e}", file.path.display())
                                    })?;
                                }
                                decode_collector.record_phase(Phase::Materialize, t_mat.elapsed());
                            }

                            Ok::<
                                (
                                    rnpm_cache::DecodedPackage,
                                    PathBuf,
                                    Option<(Manifest, bool)>,
                                    bool,
                                    bool,
                                ),
                                anyhow::Error,
                            >((decoded, pkg_target, in_mem, has_no_scripts, has_funding))
                        })
                        .await
                        .map_err(|e| anyhow!("decode worker panicked: {e}"))?
                    };

                    let (decoded, pkg_target, mem_pair, has_no_scripts, has_funding) =
                        match decoded_res {
                            Ok(res) => res,
                            Err(e) => {
                                if node.flags.optional {
                                    warn!(
                                        "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to extract package {}: {}",
                                        loc, e
                                    );
                                    let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                                    return Ok(None);
                                } else {
                                    return Err(anyhow!("Failed to extract package {loc}: {e}"));
                                }
                            }
                        };

                    let symlinks = decoded.symlinks.clone();
                    let mut lifecycle_node = None;
                    let mut cacheable_manifest = None;
                    if let Some((pkg_manifest, cacheable)) = mem_pair {
                        if cacheable {
                            cacheable_manifest = Some(pkg_manifest.clone());
                        }
                        let has_install_script = pkg_manifest.scripts.contains_key("preinstall")
                            || pkg_manifest.scripts.contains_key("install")
                            || pkg_manifest.scripts.contains_key("postinstall");
                        if has_install_script {
                            lifecycle_node = Some(LifecyclePackageNode {
                                package_path: loc.clone(),
                                disk_path: dest_dir.clone(),
                                manifest: pkg_manifest,
                                source: PackageSource::Registry,
                                dependencies: node.dependencies.keys().cloned().collect(),
                                optional: node.flags.optional,
                            });
                        }
                    }

                    drop(_active_permit);

                    let integ_for_pack = node.integrity.clone();
                    let collector_for_pack = worker_collector.clone();
                    let need_pack = integ_for_pack
                        .as_deref()
                        .is_some_and(|i| !i.is_empty());
                    let cancel_bg = Arc::clone(&run_pack_cancel);
                    let pack_task = if need_pack || cache_persist.is_some() {
                        let sem_bg = Arc::clone(&pack_persist_sem);
                        let ps_bg = Arc::clone(&pack_store);
                        Some(tokio::task::spawn(async move {
                            if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            let _permit =
                                sem_bg.acquire_owned().await.map_err(|e| anyhow!("{e}"))?;
                            if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            tokio::task::spawn_blocking(move || {
                                let _hold_permit = _permit;
                                let _hold_staged_budget = staged_budget_permit;
                                if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                    return Ok::<(), anyhow::Error>(());
                                }
                                let t_sw = std::time::Instant::now();
                                if let Some((blob_arc, cache_bg, url_bg, exp_bg)) = cache_persist {
                                    // Tarball was already verified against `exp_bg` at fetch time.
                                    // Only skip SHA-512 re-hashing when `exp_bg` has a single SHA-512
                                    // entry (guaranteed verified digest), and still write the URL index
                                    // entry for `cache ls` and URL-only lookups.
                                    if let (Some(exp), Some(hex)) = (
                                        exp_bg.as_ref(),
                                        exp_bg.as_ref().and_then(single_sha512_hex),
                                    ) {
                                        let _ = cache_bg.put_verified_blob_and_index(
                                            &url_bg,
                                            &blob_arc,
                                            &exp.to_string(),
                                            &hex,
                                        );
                                    } else {
                                        let _ = cache_bg.put_with_integrity(
                                            &url_bg,
                                            &blob_arc,
                                            exp_bg.as_ref(),
                                            None,
                                        );
                                    }
                                }
                                if let Some(ref integ_str) = integ_for_pack {
                                    if !integ_str.is_empty()
                                        && (!had_existing_packs || !ps_bg.has_package_pack(integ_str))
                                    {
                                        let _ = ps_bg.put_decoded_package_uncached(
                                            integ_str,
                                            &pkg_target,
                                            &decoded,
                                            false,
                                        );
                                    }
                                }
                                collector_for_pack.record_phase(Phase::StoreWrite, t_sw.elapsed());
                                Ok::<(), anyhow::Error>(())
                            })
                            .await
                            .map_err(|e| anyhow!("pack worker panicked: {e}"))?
                        }))
                    } else {
                        None
                    };

                    let pending_links = symlinks;

                    let funding_entry =
                        is_top_level_nm_pkg(&loc).then_some((loc.clone(), has_funding));
                    Ok(Some((
                        loc,
                        was_hit,
                        lifecycle_node,
                        cacheable_manifest,
                        has_no_scripts,
                        funding_entry,
                        pending_links,
                        pack_task,
                        colliding_removal,
                    )))
                });
            }

                while let Some(join_res) = join_set.join_next().await {
                    match join_res {
                        Ok(Ok(Some((
                            loc,
                            was_hit,
                            lifecycle_node,
                            cacheable_manifest,
                            has_no_scripts,
                            funding_entry,
                            links,
                            pack_task,
                            handled_rem,
                        )))) => {
                            written_locations.insert(loc.clone());
                            if let Some(rem) = handled_rem {
                                handled_case_removals.insert(rem);
                            }
                            if was_hit {
                                cache_hits += 1;
                                collector.record_cache_hit();
                            } else {
                                cache_misses += 1;
                                collector.record_cache_miss();
                            }
                            packages_installed += 1;
                            if let Some(l_node) = lifecycle_node {
                                lifecycle_nodes.push(l_node);
                            }
                            if has_no_scripts {
                                no_script_locations.insert(loc.clone());
                            }
                            if let Some((f_loc, has_f)) = funding_entry {
                                checked_funding_pkgs.insert(f_loc, has_f);
                            }
                            if let Some(m) = cacheable_manifest {
                                in_memory_manifests.insert(loc, m);
                            }
                            all_pending_symlinks.extend(links);
                            if let Some(t) = pack_task {
                                all_pack_tasks.push(t);
                            }
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(anyhow!("Reification worker panicked: {e}"));
                            }
                        }
                    }
                }
                if first_err.is_some() {
                    break;
                }
            }

            deferred_pack_tasks.extend(all_pack_tasks);
            drop(pack_sender);
            if let Some(ref mut w) = pack_writer {
                w.close_input();
            }

            if let Some(writer) = pack_writer {
                let t_writer = std::time::Instant::now();
                tokio::task::spawn_blocking(move || writer.wait())
                    .await
                    .map_err(|e| anyhow!("File writer panicked: {e}"))?
                    .map_err(|e| anyhow!("Failed to write package files: {e}"))?;
                collector.record_phase(Phase::Materialize, t_writer.elapsed());
            }

            if let Some(e) = first_err {
                return Err(e);
            }
        }

        // Handle warm_hits shallowest-first so nested children preserve or follow their parents,
        // and defer any case-colliding removals that share a slot with a warm hit until
        // `warm_hits` runs (with `written_locations` preserved).
        if !warm_hits.is_empty() {
            warm_hits.sort_by(|(_, a, ..), (_, b, ..)| {
                a.matches("/node_modules/")
                    .count()
                    .cmp(&b.matches("/node_modules/").count())
                    .then_with(|| a.len().cmp(&b.len()))
                    .then_with(|| a.cmp(b))
            });
        }
        let warm_case_removals: HashMap<String, String> = if cfg!(any(windows, target_os = "macos"))
            && !warm_hits.is_empty()
            && !deferred_removals.is_empty()
        {
            let mut map = HashMap::new();
            for (_, wloc, _, _) in &warm_hits {
                if let Some((rem, _)) = deferred_removals
                    .iter()
                    .find(|(rem, _)| rem != wloc && rem.eq_ignore_ascii_case(wloc))
                {
                    handled_case_removals.insert(rem.clone());
                    map.insert(wloc.clone(), rem.clone());
                }
            }
            map
        } else {
            HashMap::new()
        };

        // All required downloads / verifications have succeeded: commit deferred removals now
        // before materializing warm hits (safe for case-insensitive renames and atomic rollback).
        if handled_case_removals.is_empty() {
            apply_deferred_removals(&deferred_removals)?;
        } else {
            let remaining_removals: Vec<(String, bool)> = deferred_removals
                .into_iter()
                .filter(|(rel, _)| !handled_case_removals.contains(rel))
                .collect();
            apply_deferred_removals(&remaining_removals)?;
        }

        if !warm_hits.is_empty() {
            let t_mat = std::time::Instant::now();
            let mut parent_dirs = std::collections::BTreeSet::new();
            parent_dirs.insert(node_modules_dir.clone());
            for (_, loc, pkg_target, _) in &warm_hits {
                if let Some(rem_loc) = warm_case_removals.get(loc.as_str()) {
                    prepare_case_colliding_target(
                        &loc_base_dir,
                        &node_modules_dir,
                        &root_bin_dir,
                        rem_loc,
                        loc,
                        tree_diff_opt.as_deref(),
                        Some(&written_locations),
                    );
                } else if deferred_replaces.remove(loc.as_str()) || clean_existing_on_none {
                    clean_stale_package_dir_preserving(
                        pkg_target,
                        loc,
                        tree_diff_opt.as_deref(),
                        Some(&written_locations),
                    );
                } else if !(nm_clean_slate && loc.starts_with("node_modules/"))
                    && (rnpm_fs::is_junction(pkg_target).unwrap_or(false)
                        || std::fs::symlink_metadata(pkg_target)
                            .is_ok_and(|m| rnpm_fs::is_reparse_or_symlink_meta(&m)))
                {
                    let _ = rnpm_fs::remove_junction(pkg_target);
                }
                extraction_guard.track_if_new(pkg_target);
                if let Some(parent) = pkg_target.parent() {
                    parent_dirs.insert(parent.to_path_buf());
                }
            }

            if !block_cloning {
                let dir_refs: Vec<&Path> = parent_dirs.iter().map(PathBuf::as_path).collect();
                precreate_directories(dir_refs)
                    .map_err(|e| anyhow!("Failed to precreate warm directories: {e}"))?;

                let loc_base_dir_v = rnpm_fs::to_verbatim_path(&loc_base_dir);
                let workers = (warm_hits.len() / 8).clamp(2, 16).min(warm_hits.len().max(1));
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let warm_slice = &warm_hits[..];
                let first_write_err: std::sync::Mutex<Option<String>> =
                    std::sync::Mutex::new(None);
                let symlink_chunks: std::sync::Mutex<Vec<Vec<(PathBuf, PathBuf)>>> =
                    std::sync::Mutex::new(Vec::with_capacity(workers));

                rnpm_fs::run_parallel(workers, &|| {
                    let mut wide_buf: Vec<u16> = Vec::with_capacity(260);
                    let mut dir_buf: Vec<u16> = Vec::with_capacity(260);
                    let mut local_links = Vec::new();
                    loop {
                        if first_write_err
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some()
                        {
                            break;
                        }
                        let pos = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if pos >= warm_slice.len() {
                            break;
                        }
                        let (_, loc, pkg_target, pack) = &warm_slice[pos];
                        let loc_clean: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && loc.contains('/') {
                                std::borrow::Cow::Owned(loc.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(loc.as_str())
                            };
                        let pkg_target_v = loc_base_dir_v.join(loc_clean.as_ref());
                        if let Err(e) =
                            rnpm_fs::writer::create_dir_fast_buf(&pkg_target_v, &mut dir_buf)
                        {
                            let mut err_guard =
                                first_write_err.lock().unwrap_or_else(|e| e.into_inner());
                            if err_guard.is_none() {
                                *err_guard = Some(format!(
                                    "Failed to create warm directory '{}': {e}",
                                    pkg_target_v.display()
                                ));
                            }
                            break;
                        }
                        let mut last_parent: Option<PathBuf> = None;
                        for entry in &pack.index.files {
                            let clean_entry: std::borrow::Cow<'_, str> =
                                if cfg!(windows) && entry.path.contains('/') {
                                    std::borrow::Cow::Owned(entry.path.replace('/', "\\"))
                                } else {
                                    std::borrow::Cow::Borrowed(entry.path.as_str())
                                };
                            let full_path = pkg_target_v.join(clean_entry.as_ref());
                            if entry.path.contains('/') {
                                if let Some(parent) = full_path.parent() {
                                    if last_parent.as_deref() != Some(parent) {
                                        if let Err(e) =
                                            rnpm_fs::writer::create_dir_fast_buf(parent, &mut dir_buf)
                                        {
                                            let mut err_guard = first_write_err
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner());
                                            if err_guard.is_none() {
                                                *err_guard = Some(format!(
                                                    "Failed to create warm subdirectory '{}': {e}",
                                                    parent.display()
                                                ));
                                            }
                                            return;
                                        }
                                        last_parent = Some(parent.to_path_buf());
                                    }
                                }
                            }
                            let Some(slice) = pack.get_entry_slice(entry) else {
                                let mut err_guard =
                                    first_write_err.lock().unwrap_or_else(|e| e.into_inner());
                                if err_guard.is_none() {
                                    *err_guard = Some(format!(
                                        "Corrupt warm pack slice for {loc}/{}",
                                        entry.path
                                    ));
                                }
                                return;
                            };
                            if let Err(e) = rnpm_fs::writer::write_file_fast_buf(
                                &full_path,
                                slice,
                                entry.mode,
                                64 * 1024,
                                &mut wide_buf,
                                false,
                            ) {
                                let mut err_guard =
                                    first_write_err.lock().unwrap_or_else(|e| e.into_inner());
                                if err_guard.is_none() {
                                    *err_guard = Some(format!(
                                        "Failed to write warm file '{}': {e}",
                                        full_path.display()
                                    ));
                                }
                                return;
                            }
                        }
                        for (link_rel, target_rel) in &pack.index.symlinks {
                            let clean_link: std::borrow::Cow<'_, str> =
                                if cfg!(windows) && link_rel.contains('/') {
                                    std::borrow::Cow::Owned(link_rel.replace('/', "\\"))
                                } else {
                                    std::borrow::Cow::Borrowed(link_rel.as_str())
                                };
                            let clean_target: std::borrow::Cow<'_, str> =
                                if cfg!(windows) && target_rel.contains('/') {
                                    std::borrow::Cow::Owned(target_rel.replace('/', "\\"))
                                } else {
                                    std::borrow::Cow::Borrowed(target_rel.as_str())
                                };
                            local_links.push((
                                pkg_target.join(clean_link.as_ref()),
                                pkg_target.join(clean_target.as_ref()),
                            ));
                        }
                    }
                    if !local_links.is_empty() {
                        symlink_chunks
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push(local_links);
                    }
                });

                if let Some(msg) = first_write_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    return Err(anyhow!("{msg}"));
                }
                for chunk in symlink_chunks.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    all_pending_symlinks.extend(chunk);
                }
            } else {
                let mut all_dirs = parent_dirs;
                let mut all_file_refs = Vec::with_capacity(warm_hits.len() * 16);
                for (_, loc, pkg_target, pack) in &warm_hits {
                    all_dirs.insert(pkg_target.clone());
                    let mut last_parent: Option<PathBuf> = None;
                    for entry in &pack.index.files {
                        let clean_entry: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && entry.path.contains('/') {
                                std::borrow::Cow::Owned(entry.path.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(entry.path.as_str())
                            };
                        let full_path = pkg_target.join(clean_entry.as_ref());
                        if entry.path.contains('/') {
                            if let Some(parent) = full_path.parent() {
                                if last_parent.as_deref() != Some(parent) {
                                    let p = parent.to_path_buf();
                                    all_dirs.insert(p.clone());
                                    last_parent = Some(p);
                                }
                            }
                        }
                        let Some(slice) = pack.get_entry_slice(entry) else {
                            return Err(anyhow!("Corrupt warm pack slice for {loc}/{}", entry.path));
                        };
                        let source_path = if entry.cas_verified {
                            entry.cas_path.as_deref()
                        } else {
                            None
                        };
                        all_file_refs.push(rnpm_fs::MaterializeFileRef {
                            path: full_path,
                            data: slice,
                            mode: entry.mode,
                            package_id: Some(loc.as_str()),
                            source_path,
                            expected_sha256: entry.sha256.as_deref(),
                            source_verified: entry.cas_verified,
                        });
                    }
                    for (link_rel, target_rel) in &pack.index.symlinks {
                        let clean_link: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && link_rel.contains('/') {
                                std::borrow::Cow::Owned(link_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(link_rel.as_str())
                            };
                        let clean_target: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && target_rel.contains('/') {
                                std::borrow::Cow::Owned(target_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(target_rel.as_str())
                            };
                        all_pending_symlinks.push((
                            pkg_target.join(clean_link.as_ref()),
                            pkg_target.join(clean_target.as_ref()),
                        ));
                    }
                }
                let dir_refs: Vec<&Path> = all_dirs.iter().map(PathBuf::as_path).collect();
                precreate_directories(dir_refs)
                    .map_err(|e| anyhow!("Failed to precreate warm directories: {e}"))?;
                materialize_warm_files(all_file_refs, &writer_cfg)
                    .map_err(|e| anyhow!("Failed to materialize warm package files: {e}"))?;
            }

            for (idx, loc, pkg_target, pack) in &warm_hits {
                let node = &packages_to_download[*idx].1;
                if let Some(slice) = pack.get_file_slice("package.json") {
                    if is_top_level_nm_pkg(loc) {
                        checked_funding_pkgs
                            .insert(loc.clone(), bytes_has_funding_field(slice));
                    }
                    let has_gyp = pack
                        .index
                        .files
                        .iter()
                        .any(|e| e.path.eq_ignore_ascii_case("binding.gyp"))
                        || pack
                            .index
                            .symlinks
                            .iter()
                            .any(|s| s.0.eq_ignore_ascii_case("binding.gyp"));
                    if let Ok(pkg_manifest) = Manifest::from_slice_readonly(slice) {
                        if !pkg_manifest.engines.is_empty()
                            || !slice.windows(9).any(|w| w == b"\"engines\"")
                        {
                            in_memory_manifests.insert(loc.clone(), pkg_manifest.clone());
                        }
                        let pkg_is_registry = !node.flags.link
                            && node
                                .resolved
                                .as_deref()
                                .is_none_or(policy::is_registry_tarball);
                        let has_install_script = pkg_manifest.scripts.contains_key("preinstall")
                            || pkg_manifest.scripts.contains_key("install")
                            || pkg_manifest.scripts.contains_key("postinstall");
                        if !has_gyp
                            && !manifest_has_warnable_scripts(&pkg_manifest, pkg_is_registry)
                        {
                            no_script_locations.insert(loc.clone());
                        }
                        if has_install_script {
                            lifecycle_nodes.push(LifecyclePackageNode {
                                package_path: loc.clone(),
                                disk_path: pkg_target.clone(),
                                manifest: pkg_manifest,
                                source: PackageSource::Registry,
                                dependencies: node.dependencies.keys().cloned().collect(),
                                optional: node.flags.optional,
                            });
                        }
                    }
                }
                packages_installed += 1;
                cache_hits += 1;
                collector.record_cache_hit();
            }
            collector.record_phase(Phase::Materialize, t_mat.elapsed());
            warm_packs_keepalive = warm_hits
                .into_iter()
                .map(|(_, loc, pkg_target, pack)| (loc, pkg_target, pack))
                .collect();
            if missing_downloads.is_empty() {
                used_fast_materialize = true;
            }
        }

        if !all_pending_symlinks.is_empty() {
            rnpm_fs::materialize_package_links(&all_pending_symlinks)
                .context("Failed to materialize package links")?;
        }
        materialize_deferred_nm_links(&mut deferred_nm_links, &mut packages_installed)?;
        extraction_guard.disarm();

        // Link all package bins across the tree in shallowest-first order with first-writer-wins
        // per .bin directory in this run, overwriting shims and cleaning up stale ones.
        if self.options.bin_links {
            let mut tree_packages: Vec<String> = graph
                .nodes
                .keys()
                .filter(|loc| {
                    if loc.is_empty() {
                        return false;
                    }
                    if self.options.omit_dev && graph.nodes.get(*loc).is_some_and(|n| n.flags.dev) {
                        return false;
                    }
                    if self.options.omit_optional
                        && graph.nodes.get(*loc).is_some_and(|n| n.flags.optional)
                    {
                        return false;
                    }
                    if self.options.omit_peer && graph.nodes.get(*loc).is_some_and(|n| n.flags.peer) {
                        return false;
                    }
                    if let Some(node) = graph.nodes.get(*loc) {
                        let is_optional = node.flags.optional || node.flags.dev_optional;
                        if is_optional {
                            let host_platform = self.options.platform();
                            let is_compat = rnpm_solver::is_platform_compatible(
                                &host_platform,
                                node.os.as_deref(),
                                node.cpu.as_deref(),
                                node.libc.as_deref(),
                            );
                            if !is_compat {
                                return false;
                            }
                        }
                    }
                    if workspace_members.iter().any(|m| &m.relative_path == *loc) {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            let mut known_bins = HashMap::new();
            for (loc, node) in &graph.nodes {
                if let Some(ref bin) = node.bin {
                    let entries = extract_bin_entries_from_lockfile(&node.name, bin);
                    if !entries.is_empty() {
                        known_bins.insert(loc.clone(), entries);
                    }
                }
            }
            // Bundled children are discovered from their owner's tarball after
            // solving. Their bins belong to the physical tree too.
            for (loc, package) in &lockfile.packages {
                if package.in_bundle != Some(true)
                    || (self.options.omit_dev && package.dev == Some(true))
                    || (self.options.omit_optional && package.optional == Some(true))
                    || (self.options.omit_peer && package.peer == Some(true))
                {
                    continue;
                }
                let Some(bin) = &package.bin else { continue };
                if !loc_base_dir.join(loc).is_dir() {
                    continue;
                }
                let name = package.name.as_deref().unwrap_or_else(|| {
                    loc.rsplit_once("/node_modules/")
                        .map_or(loc.as_str(), |(_, name)| name)
                });
                let entries = extract_bin_entries_from_lockfile(name, bin);
                if !entries.is_empty() {
                    tree_packages.push(loc.clone());
                    known_bins.insert(loc.clone(), entries);
                }
            }
            for member in &workspace_members {
                let entries = member.manifest.bin_entries();
                if !entries.is_empty() {
                    known_bins.insert(format!("node_modules/{}", member.name), entries.clone());
                    known_bins.insert(member.relative_path.clone(), entries);
                }
            }

            let warm_pack_map: HashMap<&str, &rnpm_cache::PackagePack> = warm_packs_keepalive
                .iter()
                .map(|(loc, _, pack)| (loc.as_str(), pack.as_ref()))
                .collect();
            let mut bin_headers: HashMap<(String, String), &[u8]> =
                HashMap::with_capacity(if warm_pack_map.is_empty() { 0 } else { known_bins.len() * 2 });
            if !warm_pack_map.is_empty() {
                for (loc, entries) in &known_bins {
                    if let Some(pack) = warm_pack_map.get(loc.as_str()) {
                        for (_, script_rel) in entries {
                            let norm_rel = crate::link::norm_bin_rel(script_rel);
                            if let Some(slice) = pack
                                .get_file_slice(&norm_rel)
                                .or_else(|| pack.get_file_slice(script_rel))
                            {
                                bin_headers.insert(
                                    (loc.clone(), norm_rel),
                                    &slice[..slice.len().min(512)],
                                );
                            }
                        }
                    }
                }
            }

            link_tree_bins_with_headers(
                tree_packages,
                Some(&known_bins),
                &loc_base_dir,
                &root_bin_dir,
                &node_modules_dir,
                false,
                Some(&collector),
                self.options.force,
                (!bin_headers.is_empty()).then_some(&bin_headers),
            )?;
        } else {
            remove_all_bin_dirs(&node_modules_dir);
            for member in &workspace_members {
                let ws_nm = loc_base_dir.join(&member.relative_path).join("node_modules");
                remove_all_bin_dirs(&ws_nm);
            }
        }

        // npm reify builds dependencies before saving, then install runs root hooks.
        let lifecycle_opts = if !self.options.ignore_scripts {
            let _life_guard = collector.enter_phase(Phase::Lifecycle);
            let lifecycle_opts = self.lifecycle_options();
            let lifecycle_nodes = policy::apply_script_policy(
                lifecycle_nodes,
                &lockfile,
                &loc_base_dir,
                &self.script_policy,
            )?;
            self.run_lifecycle_hooks(rnpm_lifecycle::execute_dependency_hooks(&lifecycle_nodes, &lifecycle_opts)).await?;
            Some(lifecycle_opts)
        } else {
            None
        };

        // Removing empty bin folders changes package directory mtimes. Finish
        // that before saving the hidden lock so our own cleanup cannot stale it.
        clean_empty_bin_dirs(&node_modules_dir);
        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        // npm writes node_modules/.package-lock.json even with package-lock=false
        // (without root metadata); only package-lock.json depends on the flag.
        let package_lock_enabled = self.options.package_lock_enabled();
        {
            let _lock_guard = collector.enter_phase(Phase::Lockfile);
            crate::fast_path::enrich_lockfile_from_installed_manifests(
                &mut lockfile,
                &self.options.project_dir,
                Some(&in_memory_manifests),
            );
            let already_full_names = full_packument_fetched
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            self.enrich_lockfile_from_registry_skipping(&mut lockfile, &already_full_names)
                .await?;
            if let Some(ref existing) = existing_lockfile_for_merge {
                legacy_lock::restore_hydrated_entries(&mut lockfile, existing, &hydrated_locations);
            }
        }

        let pending_pack_tasks = deferred_pack_tasks.take();

        let mut wrote_hidden_lock = false;
        {
            let _lock_guard = collector.enter_phase(Phase::Lockfile);
            let mut lockfile_guard = FileRollbackGuard::new();
            let write_public_lock =
                package_lock_enabled && !self.options.is_global && !self.options.no_save;
            if write_public_lock {
                lockfile_guard.snapshot(&lockfile_path);
            }
            let hidden_path = loc_base_dir.join("node_modules").join(".package-lock.json");
            lockfile_guard.snapshot(&hidden_path);

            // 4. Write deterministic lockfile (only for local projects, not global prefix)
            if write_public_lock {
                lockfile
                    .save_to_file_version_formatted_option(
                        &lockfile_path,
                        self.options.effective_lockfile_version(),
                        self.options.effective_format_package_lock(),
                    )
                    .with_context(|| format!("Failed to save {}", lockfile_path.display()))?;
            }

            // 5. Persist hidden lockfile to node_modules/.package-lock.json
            let has_packages = graph.nodes.keys().any(|k| !k.is_empty());
            if has_packages {
                // The hidden lockfile describes the tree on disk: omitted
                // dev/optional/peer packages are not part of it.
                let (omit_dev, omit_optional, omit_peer) = (
                    self.options.omit_dev,
                    self.options.omit_optional,
                    self.options.omit_peer,
                );
                let link_targets_on_disk: Option<HashSet<&str>> = reify_locations.as_ref().map(|_| {
                    lockfile
                        .packages
                        .iter()
                        .filter_map(|(link_location, package)| {
                            (package.link == Some(true)
                                && loc_base_dir
                                    .join(link_location)
                                    .join("package.json")
                                    .is_file())
                            .then_some(package.resolved.as_deref())
                            .flatten()
                        })
                        .collect()
                });
                lockfile
                    .save_hidden_with_filter(
                        &loc_base_dir,
                        package_lock_enabled && (!self.options.no_save || lockfile_path.exists()),
                        |location, pkg| {
                            let keep_omitted = !((omit_dev && pkg.is_dev())
                                || (omit_optional && pkg.is_optional())
                                || (omit_dev && omit_optional && pkg.is_dev_optional())
                                || (omit_peer && pkg.is_peer()));
                            if !keep_omitted {
                                return false;
                            }
                            if let Some(locations) = &reify_locations {
                                locations.contains(location)
                                    || (is_node_modules_package_path(location)
                                        && loc_base_dir
                                            .join(location)
                                            .join("package.json")
                                            .is_file())
                                    || link_targets_on_disk
                                        .as_ref()
                                        .is_some_and(|targets| targets.contains(location))
                            } else {
                                true
                            }
                        },
                    )
                    .context("Failed to save hidden package-lock.json")?;
                wrote_hidden_lock = true;
            } else {
                if hidden_path.exists() {
                    let _ = std::fs::remove_file(&hidden_path);
                }
                fast_path::remove_fast_path_stamp(&loc_base_dir, &self.options);
                let nm_dir = loc_base_dir.join("node_modules");
                remove_node_modules_if_empty(&nm_dir);
            }

            // Only disarm manifest + lockfile rollback once all metadata persistence succeeds.
            lockfile_guard.disarm();
            self.manifest_rollback.clear();
        }

        let ws_paths: HashSet<String> = workspace_members
            .iter()
            .map(|m| m.relative_path.clone())
            .collect();
        let has_omit_filter =
            self.options.omit_dev || self.options.omit_optional || self.options.omit_peer;
        let has_peer_warnings = reify_report
            .as_ref()
            .is_some_and(|r| !r.peer_warnings.is_empty());
        let will_write_stamp = !self.options.dry_run
            && !self.options.package_lock_only
            && !has_peer_warnings
            && wrote_hidden_lock
            && !has_omit_filter
            && fast_path::is_pre_installer_eligible(&self.options);
        let has_script_warnings = self.check_and_warn_unreviewed_scripts_with_hints(
            &lockfile,
            &loc_base_dir,
            &ws_paths,
            (!in_memory_manifests.is_empty()).then_some(&in_memory_manifests),
            (!no_script_locations.is_empty()).then_some(&no_script_locations),
            will_write_stamp,
        );
        if let Some(opts) = lifecycle_opts {
            let _life_guard = collector.enter_phase(Phase::Lifecycle);
            if self.options.packages.is_empty() && !self.options.is_global && root_has_install_hooks(&manifest) {
                self.run_lifecycle_hooks(rnpm_lifecycle::execute_root_hooks(&manifest, &opts)).await?;
            }
        }

        let computed_funding_count = if nm_clean_slate && !self.options.is_global {
            let platform_skipped =
                lockfile_platform_skipped_packages(&lockfile, &self.options.platform());
            Some(compute_top_level_funding_count(
                &self.options,
                &lockfile,
                &loc_base_dir,
                Some(&platform_skipped),
                &checked_funding_pkgs,
                &in_memory_manifests,
            ))
        } else {
            None
        };
        let cached_script_locs: Option<Vec<String>> =
            if nm_clean_slate && !self.options.is_global {
                Some(
                    lockfile
                        .packages
                        .keys()
                        .filter(|k| !k.is_empty() && !no_script_locations.contains(k.as_str()))
                        .cloned()
                        .collect(),
                )
            } else {
                None
            };

        if !self.options.dry_run && !self.options.package_lock_only {
            let root_bytes_opt = std::fs::read(&manifest_path).ok();
            let preloaded_root = root_bytes_opt.as_deref().map(|b| (b, &manifest));
            if let Ok(fingerprint) = fast_path::compute_project_fingerprint_with_inputs(
                &self.options.project_dir,
                &self.options,
                preloaded_root,
                None,
            ) {
                let stored = format_stored_fingerprint(
                    &fingerprint,
                    computed_funding_count,
                    cached_script_locs.as_deref(),
                );
                let _ = self
                    .cache()
                    .set_project_fingerprint(&self.options.project_dir, &stored);
            }
            let has_peer_warnings = reify_report
                .as_ref()
                .is_some_and(|r| !r.peer_warnings.is_empty());
            if !has_peer_warnings && wrote_hidden_lock {
                let _ = fast_path::write_fast_path_stamp_with_inputs(
                    &self.options.project_dir,
                    &self.options,
                    preloaded_root,
                    Some(&lockfile),
                    true,
                    None,
                    computed_funding_count,
                    (!has_omit_filter).then_some(has_script_warnings),
                    Some(false),
                );
            }
        }

        // Stop and join any unconsumed speculative prefetch producers BEFORE draining cache writes
        // so no producer can enqueue a new background write after the drain completes.
        cancel_and_join_remaining_prefetches(prefetched_tarballs.as_ref()).await;

        // Await background tarball/pack and packument persistence concurrently after lockfile +
        // root hooks + fingerprint so cache writes overlap with post-materialize I/O while still
        // completing durably before `install` returns.
        let (pack_res, ()) = tokio::join!(
            async {
                if !pending_pack_tasks.is_empty() {
                    finish_pack_tasks(pending_pack_tasks).await?;
                    if !used_fast_materialize
                        && self.pack_store().is_block_cloning_eligible(&loc_base_dir)
                    {
                        let cas_pkgs: Vec<(String, String)> = packages_to_download
                            .iter()
                            .filter_map(|(loc, node)| {
                                node.integrity
                                    .as_ref()
                                    .filter(|i| !i.is_empty())
                                    .map(|i| (loc.clone(), i.clone()))
                            })
                            .collect();
                        spawn_populate_cas_from_installed(
                            self.pack_store_arc(),
                            loc_base_dir.clone(),
                            cas_pkgs,
                        );
                    }
                }
                Ok::<(), anyhow::Error>(())
            },
            flush_pending_packument_writes(&pending_packument_writes),
        );
        pack_res?;

        remove_node_modules_if_empty(&node_modules_dir);
        self.last_lockfile = Some(lockfile);

        Ok(InstallSummary {
            reify: reify_report,
            packages_installed,
            cache_hits,
            cache_misses,
            lockfile_path,
            timing: Some(self.finish_timing(&collector)),
            funding_count: computed_funding_count,
        })
    }

    /// Run strict CI installation from committed package-lock.json.
    pub async fn run_ci(&mut self) -> Result<InstallSummary> {
        self.last_lockfile = None;
        let t0 = std::time::Instant::now();
        let res = self.run_ci_internal(true).await;
        let t_internal = t0.elapsed();
        rnpm_fs::writer::wait_all_handles_closed();
        let t_handles = t0.elapsed();
        if self.options.wait_for_trash || !self.options.detached_trash {
            crate::trash::wait_all_trash_deletions();
        }
        let t_trash = t0.elapsed();
        if std::env::var_os("RNPM_TIMING_DEBUG").is_some() {
            eprintln!(
                "[RNPM_TIMING_DEBUG] internal: {:.2}s, handles_closed: {:.2}s, trash_done: {:.2}s",
                t_internal.as_secs_f64(),
                (t_handles - t_internal).as_secs_f64(),
                (t_trash - t_handles).as_secs_f64()
            );
            if let Ok(ref s) = res {
                if let Some(ref t) = s.timing {
                    eprintln!("{}", t.format_table());
                }
            }
        }
        res
    }

    /// `from_scratch` is true for `npm ci`, which removes node_modules first;
    /// the install fast path reifies against the existing tree instead.
    async fn run_ci_internal(&mut self, from_scratch: bool) -> Result<InstallSummary> {
        self.run_ci_internal_with_preloaded(from_scratch, None, None, None)
            .await
    }

    async fn run_ci_internal_with_preloaded(
        &mut self,
        from_scratch: bool,
        preloaded_lockfile: Option<(String, LockfileV3)>,
        preloaded_manifest: Option<Manifest>,
        preloaded_workspaces: Option<Vec<rnpm_core::workspace::WorkspaceMember>>,
    ) -> Result<InstallSummary> {
        if from_scratch && !self.options.dry_run {
            crate::trash::cleanup_leftover_trash_root_only(&self.options.project_dir);
        }
        let collector = TimingCollector::new();
        let plan_start = std::time::Instant::now();
        let _plan_span = tracing::info_span!("plan").entered();

        let manifest_path = self.options.project_dir.join("package.json");
        let (lockfile_path, is_shrinkwrap) = resolve_lockfile_path(&self.options.project_dir);
        let lockfile_name = if is_shrinkwrap {
            "npm-shrinkwrap.json"
        } else {
            "package-lock.json"
        };

        let manifest = match preloaded_manifest {
            Some(m) => m,
            None => {
                if !manifest_path.exists() {
                    return Err(anyhow!(
                        "package.json not found in {}",
                        self.options.project_dir.display()
                    ));
                }
                Manifest::from_file_readonly(&manifest_path)?
            }
        };
        if preloaded_lockfile.is_none() && !lockfile_path.exists() {
            let _ = lockfile_name;
            return Err(anyhow!(
                "npm error code EUSAGE\n{}",
                npm_error_lines(CI_NO_LOCKFILE_USAGE)
            ));
        }

        drop(_plan_span);
        collector.record_phase(Phase::Plan, plan_start.elapsed());

        let metadata_start = std::time::Instant::now();
        let _meta_span = tracing::info_span!("metadata").entered();

        let (lockfile_str, mut lockfile) = match preloaded_lockfile {
            Some((raw, lf)) => (raw, lf),
            None => {
                let raw = std::fs::read_to_string(&lockfile_path)?;
                let lf = if let Ok(lf) = LockfileV3::from_json_str_readonly(&raw) {
                    if lf.lockfile_version == 3 && !lf.packages.is_empty() {
                        lf
                    } else {
                        rnpm_lockfile::parse_and_migrate(&raw)
                            .with_context(|| format!("Failed to parse {lockfile_name}"))?
                    }
                } else {
                    rnpm_lockfile::parse_and_migrate(&raw)
                        .with_context(|| format!("Failed to parse {lockfile_name}"))?
                };
                (raw, lf)
            }
        };
        // 0. Discover workspace members (if any)
        let workspace_members = match preloaded_workspaces {
            Some(members) => members,
            None => discover_workspaces_from_manifest(&self.options.project_dir, &manifest)
                .unwrap_or_default(),
        };
        self.check_source_policy(&lockfile, &manifest, &workspace_members)?;

        // npm ci inflates an old lock internally; the public lock is untouched.
        if legacy_lock::is_old_lockfile(&lockfile_str) {
            self.hydrate_old_lockfile(&mut lockfile, &lockfile_str, &HashSet::new())
                .await;
        }
        let platform_skipped_packages =
            lockfile_platform_skipped_packages(&lockfile, &self.options.platform());

        let ws_graph_opt = if !workspace_members.is_empty() {
            WorkspaceDependencyGraph::construct(&workspace_members).ok()
        } else {
            None
        };

        // Comprehensive bidirectional drift check between manifest and lockfile
        let root_pkg = lockfile.packages.get("").ok_or_else(|| {
            anyhow!("rnpm ERR! code ELOCKFILE_DRIFT: {lockfile_name} missing root package descriptor (EUSAGE)")
        })?;

        // 1. Production dependencies drift check
        let empty_deps = BTreeMap::new();
        let lock_deps = root_pkg.dependencies.as_ref().unwrap_or(&empty_deps);
        let mut key_buf = String::with_capacity(128);

        for (dep_name, dep_spec) in &manifest.dependencies {
            if manifest.optional_dependencies.contains_key(dep_name) {
                continue;
            }
            if let Some(lock_spec) = lock_deps.get(dep_name) {
                if lock_spec != dep_spec {
                    key_buf.clear();
                    key_buf.push_str("node_modules/");
                    key_buf.push_str(dep_name);
                    let satisfies = if let Some(pkg) = lockfile.packages.get(key_buf.as_str()) {
                        lockfile_node_satisfies_spec(&lockfile, dep_name, pkg, dep_spec)
                    } else {
                        false
                    };
                    if !satisfies {
                        return Err(anyhow!(
                            "rnpm ERR! code ELOCKFILE_DRIFT: package.json dependency {}@{} does not match lockfile spec {} (EUSAGE)",
                            dep_name, dep_spec, lock_spec
                        ));
                    }
                }
            } else {
                return Err(anyhow!(
                    "rnpm ERR! code ELOCKFILE_DRIFT: package.json dependency {} missing from {} (EUSAGE)",
                    dep_name,
                    lockfile_name
                ));
            }
        }

        // 2. Dev dependencies drift check
        let lock_dev_deps = root_pkg.dev_dependencies.as_ref().unwrap_or(&empty_deps);

        for (dep_name, dep_spec) in &manifest.dev_dependencies {
            if let Some(lock_spec) = lock_dev_deps.get(dep_name) {
                if lock_spec != dep_spec {
                    key_buf.clear();
                    key_buf.push_str("node_modules/");
                    key_buf.push_str(dep_name);
                    let satisfies = if let Some(pkg) = lockfile.packages.get(key_buf.as_str()) {
                        lockfile_node_satisfies_spec(&lockfile, dep_name, pkg, dep_spec)
                    } else {
                        false
                    };
                    if !satisfies {
                        return Err(anyhow!(
                            "rnpm ERR! code ELOCKFILE_DRIFT: package.json devDependency {}@{} does not match lockfile spec {} (EUSAGE)",
                            dep_name, dep_spec, lock_spec
                        ));
                    }
                }
            } else {
                return Err(anyhow!(
                    "rnpm ERR! code ELOCKFILE_DRIFT: package.json devDependency {} missing from {} (EUSAGE)",
                    dep_name,
                    lockfile_name
                ));
            }
        }

        // 3. Optional dependencies drift check
        let lock_opt_deps = root_pkg
            .optional_dependencies
            .as_ref()
            .unwrap_or(&empty_deps);

        if !self.options.omit_optional {
            for (dep_name, dep_spec) in &manifest.optional_dependencies {
                if let Some(lock_spec) = lock_opt_deps.get(dep_name) {
                    if lock_spec != dep_spec {
                        key_buf.clear();
                        key_buf.push_str("node_modules/");
                        key_buf.push_str(dep_name);
                        let satisfies = if let Some(pkg) = lockfile.packages.get(key_buf.as_str()) {
                            lockfile_node_satisfies_spec(&lockfile, dep_name, pkg, dep_spec)
                        } else {
                            false
                        };
                        if !satisfies {
                            return Err(anyhow!(
                                "rnpm ERR! code ELOCKFILE_DRIFT: package.json optionalDependency {}@{} does not match lockfile spec {} (EUSAGE)",
                                dep_name, dep_spec, lock_spec
                            ));
                        }
                    }
                } else {
                    return Err(anyhow!(
                        "rnpm ERR! code ELOCKFILE_DRIFT: package.json optionalDependency {} missing from {} (EUSAGE)",
                        dep_name,
                        lockfile_name
                    ));
                }
            }
        }

        // 4. Comprehensive lockfile validation via matches_manifest_for_ci
        let effective_manifest = if manifest
            .dependencies
            .keys()
            .any(|k| manifest.optional_dependencies.contains_key(k))
        {
            let mut m = manifest.clone();
            m.dependencies
                .retain(|k, _| !manifest.optional_dependencies.contains_key(k));
            m
        } else {
            manifest.clone()
        };
        if !lockfile.matches_manifest_for_ci_with_workspaces(
            &effective_manifest,
            true,
            Some(&workspace_members),
        ) {
            return Err(anyhow!(
                "rnpm ERR! code ELOCKFILE_DRIFT: package.json and {} are out of sync. Please run `rnpm install` to update your lockfile. (EUSAGE)",
                lockfile_name
            ));
        }

        // 5. Internal lockfile consistency check: every dependency declared in the lockfile
        // must be satisfied by a package resolved according to node_modules lookup rules.
        let overrides = rnpm_solver::Overrides::from_manifest(&manifest).ok();
        let mut missing_dependencies = Vec::new();
        for (pkg_key, pkg_info) in &lockfile.packages {
            if platform_skipped_packages.contains(pkg_key) || pkg_info.is_extraneous() {
                continue;
            }
            if lockfile_entry_omitted(&self.options, &lockfile, pkg_key, pkg_info) {
                continue;
            }
            if let Some(deps) = &pkg_info.dependencies {
                let mut caller_specs = None;
                let mut ancestors_cache: Option<Vec<&str>> = None;
                for (dep_name, range_str) in deps {
                    let effective_range: std::borrow::Cow<'_, str> = if let Some(ref ov) = overrides {
                        let specs = caller_specs.get_or_insert_with(|| pkg_info.all_dependency_specs());
                        let ancestors = ancestors_cache.get_or_insert_with(|| {
                            let mut list: Vec<&str> = Vec::new();
                            for scope in rnpm_solver::hoisting::iter_ancestor_scopes(pkg_key) {
                                if let Some(pkg) = lockfile.packages.get(scope) {
                                    if let Some(ref name) = pkg.name {
                                        list.push(name.as_str());
                                    } else if scope.is_empty() {
                                        list.push(lockfile.name.as_str());
                                    }
                                } else if scope.is_empty() {
                                    list.push(lockfile.name.as_str());
                                }
                            }
                            list.reverse();
                            list
                        });
                        match ov
                            .resolve_override_with_caller(
                                dep_name,
                                range_str,
                                ancestors,
                                Some(specs),
                            )
                            .ok()
                            .flatten()
                        {
                            Some(ov_spec) => std::borrow::Cow::Owned(ov_spec),
                            None => std::borrow::Cow::Borrowed(range_str.as_str()),
                        }
                    } else {
                        std::borrow::Cow::Borrowed(range_str.as_str())
                    };

                    let is_optional_dep = pkg_info
                        .optional_dependencies
                        .as_ref()
                        .is_some_and(|od| od.contains_key(dep_name));

                    let found_node = resolve_lockfile_dependency_path_borrowed(
                        &lockfile,
                        pkg_key,
                        dep_name,
                        &mut key_buf,
                    );

                    if is_optional_dep {
                        if self.options.omit_optional || found_node.is_none() {
                            continue;
                        }
                        if let Some((cand_key, cand_pkg)) = found_node {
                            if platform_skipped_packages.contains(cand_key)
                                || lockfile_entry_omitted(&self.options, &lockfile, cand_key, cand_pkg)
                            {
                                continue;
                            }
                        }
                    }

                    let is_satisfied = if let Some((_, resolved_pkg)) = found_node {
                        lockfile_node_satisfies_spec(
                            &lockfile,
                            dep_name,
                            resolved_pkg,
                            effective_range.as_ref(),
                        )
                    } else {
                        false
                    };

                    if !is_satisfied {
                        missing_dependencies.push(format!("{dep_name}@{range_str}"));
                    }
                }
            }
        }

        if !missing_dependencies.is_empty() {
            missing_dependencies.sort();
            missing_dependencies.dedup();
            return Err(anyhow!(
                "npm error code EUSAGE\nnpm error Missing: {} from lock file",
                missing_dependencies.join(", ")
            ));
        }
        drop(_meta_span);
        collector.record_phase(Phase::Metadata, metadata_start.elapsed());

        // npm ci removes node_modules first, so every placed node is added.
        let mut prevalidated_hidden: Option<LockfileV3> = None;
        let mut reify_report = (!self.options.is_global).then(|| {
            let actual_owned;
            let actual = if from_scratch && !self.options.dry_run {
                actual_owned = BTreeMap::new();
                &actual_owned
            } else {
                let nm_path = self.options.project_dir.join("node_modules");
                let nm_is_link = !self.options.dry_run
                    && (rnpm_fs::is_junction(&nm_path).unwrap_or(false)
                        || std::fs::symlink_metadata(&nm_path)
                            .is_ok_and(|m| m.file_type().is_symlink()));
                if nm_is_link
                    || (!nm_path.exists() && !rnpm_fs::is_junction(&nm_path).unwrap_or(false))
                {
                    actual_owned = BTreeMap::new();
                    &actual_owned
                } else if let Some((hidden, _)) =
                    crate::fast_path::validate_hidden_lockfile_loaded(
                        &self.options.project_dir,
                        Some(&self.options),
                    )
                {
                    prevalidated_hidden = Some(hidden);
                    &prevalidated_hidden.as_ref().expect("just assigned").packages
                } else {
                    actual_owned = reify_report::load_actual(
                        &self.options.project_dir,
                        false,
                        Some(&lockfile.packages),
                    );
                    &actual_owned
                }
            };
            reify_report_for(&self.options, &lockfile, actual, None, None)
        });
        if let Some(report) = &mut reify_report {
            if !self.options.legacy_peer_deps
                && lockfile.packages.values().any(|p| {
                    p.peer_dependencies
                        .as_ref()
                        .is_some_and(|peers| !peers.is_empty())
                })
            {
                let graph = peer_graph_from_lockfile(&lockfile, &manifest);
                report.peer_warnings = self.peer_conflict_warnings(&graph, Some(&lockfile)).await;
            }
        }
        if self.options.dry_run {
            let host_platform = self.options.platform();
            let mut packages_installed = 0;
            for (pkg_key, pkg_info) in &lockfile.packages {
                if pkg_key.is_empty() || pkg_info.is_extraneous() {
                    continue;
                }
                if lockfile_entry_omitted(&self.options, &lockfile, pkg_key, pkg_info) {
                    continue;
                }
                let is_optional = pkg_info.optional.unwrap_or(false)
                    || pkg_info.is_effective_optional()
                    || pkg_info.is_peer_optional();
                if platform_skipped_packages.contains(pkg_key) {
                    continue;
                }
                if is_optional {
                    let os_match = rnpm_solver::is_platform_compatible(
                        &host_platform,
                        pkg_info.os.as_deref(),
                        pkg_info.cpu.as_deref(),
                        pkg_info.libc.as_deref(),
                    );
                    if !os_match {
                        continue;
                    }
                }
                if !pkg_key.contains("node_modules/") && pkg_info.link != Some(true) {
                    continue;
                }
                packages_installed += 1;
            }
            self.last_lockfile = Some(lockfile);
            return Ok(InstallSummary {
                reify: reify_report.clone(),
                packages_installed,
                cache_hits: 0,
                cache_misses: 0,
                lockfile_path,
                timing: Some(self.finish_timing(&collector)),
                funding_count: None,
            });
        }

        let plan2_start = std::time::Instant::now();
        let _plan2_span = tracing::info_span!("plan").entered();

        // Clean-slate: remove node_modules completely using junction-safe removal
        let (node_modules_dir, bin_dir, loc_base_dir) = if self.options.is_global {
            let nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
            let bin = rnpm_config::find_global_bin_dir(&self.options.project_dir);
            let base = if cfg!(windows) {
                self.options.project_dir.clone()
            } else {
                self.options.project_dir.join("lib")
            };
            (nm, bin, base)
        } else {
            let nm = self.options.project_dir.join("node_modules");
            let bin = nm.join(".bin");
            let base = self.options.project_dir.clone();
            (nm, bin, base)
        };
        // Never write package files or shims through a symlinked/junctioned
        // `node_modules` (or `.bin`) directory into an external target.
        if !self.options.is_global {
            unlink_symlinked_dir(&node_modules_dir)?;
            if self.options.bin_links {
                unlink_symlinked_dir(&bin_dir)?;
            }
        }
        // Capture initial absence BEFORE `create_dir_all(&node_modules_dir)` creates
        // the directory, so fresh-dir warm `install` can take `can_fused_warm`.
        let nm_initially_absent = !node_modules_dir.exists()
            && !rnpm_fs::is_junction(&node_modules_dir).unwrap_or(false);
        // `rnpm ci` (`from_scratch == true`) performs a clean wipe of `node_modules`.
        // Incremental `rnpm install` (`from_scratch == false`) preserves `node_modules`
        // and only removes extraneous/mismatched packages in place.
        let mut incremental_skip_packages: HashSet<String> = HashSet::new();
        let mut deferred_incremental_removals: Vec<String> = Vec::new();
        if from_scratch {
            if node_modules_dir.exists()
                || rnpm_fs::is_junction(&node_modules_dir).unwrap_or(false)
            {
                fast_trash_wipe_dir(&node_modules_dir)?;
            }
        } else if self.options.install_strategy != InstallStrategy::Linked
            && !nm_initially_absent
        {
            let loaded_hidden_for_inc = if let Some(hidden) = prevalidated_hidden.take() {
                Some(hidden)
            } else {
                let hidden_path = self.options.project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
                let hidden_mtime_ok = std::fs::symlink_metadata(&hidden_path)
                    .ok()
                    .and_then(|hm| hm.modified().ok())
                    .is_some_and(|hm| {
                        std::fs::symlink_metadata(&node_modules_dir)
                            .ok()
                            .and_then(|nm| nm.modified().ok())
                            .is_none_or(|nm| nm <= hm)
                    });
                if hidden_mtime_ok {
                    LockfileV3::load_from_file_readonly(&hidden_path)
                        .ok()
                        .filter(|hidden| {
                            hidden_lockfile_covers_top_level_disk_dirs(&node_modules_dir, hidden)
                        })
                } else {
                    None
                }
            };
            let hidden_matches_disk = loaded_hidden_for_inc.is_some();
            // Do not backfill `resolved`/`integrity` from `lockfile.packages` when the
            // hidden lockfile is absent or stale vs `node_modules`, or `pkg_matches_on_disk`
            // would compare desired lockfile metadata against itself.
            let actual_packages = match loaded_hidden_for_inc {
                Some(hidden) => hidden.packages,
                None => reify_report::load_actual(&self.options.project_dir, false, None),
            };
            let mut desired_packages: HashMap<&str, &rnpm_lockfile::LockfilePackage> =
                HashMap::new();
            for (pkg_key, pkg_info) in &lockfile.packages {
                if pkg_key.is_empty()
                    || platform_skipped_packages.contains(pkg_key)
                    || pkg_info.is_extraneous()
                    || lockfile_entry_omitted(&self.options, &lockfile, pkg_key, pkg_info)
                {
                    continue;
                }
                if pkg_key.contains("node_modules/") || pkg_info.link == Some(true) {
                    desired_packages.insert(pkg_key.as_str(), pkg_info);
                }
            }

            let pkg_matches_on_disk =
                |pkg_key: &str,
                 desired: &rnpm_lockfile::LockfilePackage,
                 actual: &rnpm_lockfile::LockfilePackage| {
                    if desired.link != actual.link || desired.version != actual.version {
                        return false;
                    }
                    match (desired.integrity.as_deref(), actual.integrity.as_deref()) {
                        (Some(di), Some(ai)) if di != ai => return false,
                        (Some(_), None) | (None, Some(_)) => return false,
                        _ => {}
                    }
                    match (desired.resolved.as_deref(), actual.resolved.as_deref()) {
                        (Some(dr), Some(ar)) if dr != ar => return false,
                        (Some(_), None) | (None, Some(_)) => return false,
                        _ => {}
                    }
                    let target = loc_base_dir.join(pkg_key);
                    if desired.link == Some(true) {
                        return rnpm_fs::is_junction(&target).unwrap_or(false) || target.is_dir();
                    }
                    target.join("package.json").is_file()
                };

            let mut pending_incremental_removals: Vec<String> = Vec::new();
            let mut removed_set: HashSet<String> = HashSet::new();
            for (actual_key, actual_pkg) in &actual_packages {
                if !actual_key.starts_with("node_modules/") {
                    continue;
                }
                let keep = hidden_matches_disk
                    && desired_packages
                        .get(actual_key.as_str())
                        .is_some_and(|desired| pkg_matches_on_disk(actual_key, desired, actual_pkg));
                if !keep {
                    pending_incremental_removals.push(actual_key.clone());
                    removed_set.insert(actual_key.clone());
                }
            }
            // Also check for desired packages that changed (might differ even if an ancestor didn't)
            for desired_key in desired_packages.keys() {
                if !desired_key.starts_with("node_modules/") {
                    continue;
                }
                let has_removed_ancestor = {
                    let mut p = *desired_key;
                    let mut hit = false;
                    while let Some(idx) = p.rfind("/node_modules/") {
                        let parent = &p[..idx];
                        if removed_set.contains(parent) {
                            hit = true;
                            break;
                        }
                        p = parent;
                    }
                    hit
                };
                if has_removed_ancestor {
                    removed_set.insert((*desired_key).to_string());
                } else if hidden_matches_disk {
                    if let Some(actual_pkg) = actual_packages.get(*desired_key) {
                        let desired_pkg = desired_packages[desired_key];
                        if pkg_matches_on_disk(desired_key, desired_pkg, actual_pkg) {
                            incremental_skip_packages.insert((*desired_key).to_string());
                        }
                    }
                }
            }

            // Defer actual deletion of `pending_incremental_removals` until all remote fetches
            // and integrity checks succeed so a failed fetch leaves the existing tree usable.
            pending_incremental_removals.sort_by_key(|p| std::cmp::Reverse(p.len()));
            deferred_incremental_removals = pending_incremental_removals;
        }
        let nm_existed_before = path_exists_or_reparse(&node_modules_dir);
        std::fs::create_dir_all(&node_modules_dir)?;
        let mut extraction_guard =
            ExtractionCleanupGuard::with_nm_existed(&node_modules_dir, nm_existed_before);

        // Pre-create parent and bin directories upfront only for local links/file:/git
        // packages when precreating on a clean slate; registry packages handle their
        // own directory precreation inside `missing_packs` or `all_dirs`.
        {
            let mut dirs_to_precreate = Vec::new();
            for (pkg_key, pkg_info) in &lockfile.packages {
                if pkg_key.is_empty()
                    || platform_skipped_packages.contains(pkg_key)
                    || pkg_info.is_extraneous()
                {
                    continue;
                }
                let needs_early_parent = pkg_info.link == Some(true)
                    || pkg_info
                        .resolved
                        .as_deref()
                        .is_some_and(|r| r.starts_with("file:") || r.starts_with("git+") || r.starts_with("git:"))
                    || pkg_info.integrity.as_deref().is_none_or(|i| i.trim().is_empty());
                if !needs_early_parent {
                    continue;
                }
                let is_dev = pkg_info.dev.unwrap_or(false);
                let is_optional = pkg_info.optional.unwrap_or(false)
                    || pkg_info.is_effective_optional()
                    || pkg_info.is_peer_optional();
                let is_dev_optional = pkg_info.dev_optional.unwrap_or(false);
                if self.options.omit_dev && is_dev {
                    continue;
                }
                if self.options.omit_optional && is_optional && !is_dev_optional {
                    continue;
                }
                if self.options.omit_dev && self.options.omit_optional && is_dev_optional {
                    continue;
                }
                let target_path = self.options.project_dir.join(pkg_key);
                if let Some(parent) = target_path.parent() {
                    dirs_to_precreate.push(parent.to_path_buf());
                }
                let has_bin = match &pkg_info.bin {
                    Some(rnpm_lockfile::PackageBin::Single(_)) => true,
                    Some(rnpm_lockfile::PackageBin::Map(map)) => !map.is_empty(),
                    None => false,
                };
                if self.options.bin_links && has_bin {
                    let pkg_bin_dir =
                        find_enclosing_bin_dir(&target_path, &bin_dir, &node_modules_dir);
                    dirs_to_precreate.push(pkg_bin_dir);
                }
            }
            if !dirs_to_precreate.is_empty() {
                let dir_refs: Vec<&Path> = dirs_to_precreate.iter().map(|p| p.as_path()).collect();
                if let Err(e) = precreate_directories(dir_refs) {
                    warn!("precreate_directories warning: {e}");
                }
            }
        }
        drop(_plan2_span);
        collector.record_phase(Phase::Plan, plan2_start.elapsed());

        if self.options.install_strategy == InstallStrategy::Linked {
            // ci loads every node from the lockfile.
            let trusted_cfg = self.get_trusted_lifecycle_config();
            let added = rnpm_lifecycle::with_trusted_config(
                trusted_cfg,
                self.reify_isolated(&lockfile, Some(&lockfile)),
            )
            .await?;
            self.run_lifecycle_hooks(self.run_linked_root_hooks(&manifest))
                .await?;
            return Ok(InstallSummary {
                reify: None,
                packages_installed: added,
                cache_hits: 0,
                cache_misses: 0,
                lockfile_path: project_lockfile_path(&self.options.project_dir),
                timing: Some(collector.finish()),
                funding_count: None,
            });
        }

        let mut cache_hits = 0;
        let mut cache_misses = 0;
        let mut packages_installed = 0;

        let mut lifecycle_nodes: Vec<LifecyclePackageNode> = Vec::new();

        // Collect lifecycle scripts for workspace members
        for member in &workspace_members {
            let has_scripts = member.manifest.scripts.contains_key("preinstall")
                || member.manifest.scripts.contains_key("install")
                || member.manifest.scripts.contains_key("postinstall")
                || member.manifest.scripts.contains_key("prepare");

            if has_scripts {
                let mut member_deps: Vec<String> =
                    member.manifest.dependencies.keys().cloned().collect();
                if !self.options.omit_dev {
                    for (dep_name, dep_spec) in &member.manifest.dev_dependencies {
                        let is_sibling = ws_graph_opt
                            .as_ref()
                            .map(|g| g.is_member(dep_name))
                            .unwrap_or(false)
                            || dep_spec.starts_with("workspace:")
                            || workspace_members.iter().any(|m| &m.name == dep_name);
                        if is_sibling && !member_deps.contains(dep_name) {
                            member_deps.push(dep_name.clone());
                        }
                    }
                }
                if let Some(ref ws_graph) = ws_graph_opt {
                    if let Some(sibling_map) = ws_graph.dependencies.get(&member.name) {
                        for sibling_name in sibling_map.keys() {
                            if !member_deps.contains(sibling_name) {
                                member_deps.push(sibling_name.clone());
                            }
                        }
                    }
                }

                let mut member_manifest = member.manifest.clone();
                if member_manifest.name.is_none() {
                    member_manifest.name = Some(member.name.clone());
                }

                lifecycle_nodes.push(LifecyclePackageNode {
                    package_path: format!("node_modules/{}", member.name),
                    disk_path: member.path.clone(),
                    manifest: member_manifest,
                    source: PackageSource::Local,
                    dependencies: member_deps,
                    optional: false,
                });
            }
        }

        let mut packages_to_process: Vec<CiPackage> = Vec::new();
        let stage_non_pack_mutations = !from_scratch && !deferred_incremental_removals.is_empty();
        let mut pending_links: Vec<(PathBuf, PathBuf, String)> = Vec::new();
        let mut deferred_nm_links: Vec<(PathBuf, PathBuf)> = Vec::new();
        let mut pending_packed_dirs: Vec<(PathBuf, PathBuf, String)> = Vec::new();
        type PendingGitMaterialization = (PathBuf, PathBuf, String, bool, Option<Vec<String>>);
        let mut pending_git_materializations: Vec<PendingGitMaterialization> = Vec::new();

        for (pkg_key, pkg_info) in &lockfile.packages {
            if pkg_key.is_empty() || pkg_info.is_extraneous() {
                continue;
            }

            // Omit filtering: match Arborist node.js shouldOmit
            if lockfile_entry_omitted(&self.options, &lockfile, pkg_key, pkg_info) {
                continue;
            }

            if platform_skipped_packages.contains(pkg_key) {
                debug!("Skipping lockfile package {pkg_key} because its optional platform ancestor is incompatible");
                continue;
            }

            // Handle workspace links
            if pkg_info.link == Some(true) {
                // Path containment defense (S14): ensure `pkg_key` is a valid package slot under
                // `project_dir` with no traversal, illegal characters, or symlink/junction ancestors
                // before creating parent directories or replacing any existing entry.
                let link_path = validate_safe_nm_removal_path(
                    &self.options.project_dir,
                    pkg_key,
                    false,
                )
                .ok_or_else(|| {
                    anyhow!(
                        "Security error: lockfile link destination '{pkg_key}' is not a valid package slot with safe ancestors"
                    )
                })?;

                let target_rel = pkg_info.resolved.as_ref().ok_or_else(|| {
                    anyhow!("Workspace link {pkg_key} missing resolved target in lockfile")
                })?;
                if target_rel.contains('\0') {
                    return Err(anyhow!(
                        "Security error: lockfile link entry '{pkg_key}' has illegal resolved target '{target_rel}'"
                    ));
                }
                // A self link's target is the root itself; joining "" would
                // leave a trailing separator in the junction.
                let target_dir = if target_rel.is_empty() {
                    self.options.project_dir.clone()
                } else {
                    self.options.project_dir.join(target_rel)
                };
                if !is_trusted_link_target(
                    &self.options.project_dir,
                    &manifest,
                    &workspace_members,
                    &lockfile,
                    pkg_key,
                    target_rel,
                    &target_dir,
                ) {
                    return Err(anyhow!(
                        "Security error: lockfile link entry '{pkg_key}' -> '{target_rel}' is not a trusted workspace member or declared local dependency"
                    ));
                }

                if incremental_skip_packages.contains(pkg_key) {
                    packages_installed += 1;
                } else if is_in_tree_nm_slot(target_rel) {
                    deferred_nm_links.push((link_path, target_dir.clone()));
                } else if stage_non_pack_mutations {
                    pending_links.push((link_path, target_dir.clone(), pkg_key.clone()));
                } else {
                    if let Some(parent) = link_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if link_path.exists() || rnpm_fs::is_junction(&link_path).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(&link_path);
                        if link_path.exists() && !rnpm_fs::is_junction(&link_path).unwrap_or(false) {
                            let _ = rnpm_fs::remove_dir_all_safe(&link_path);
                        }
                    }
                    rnpm_fs::junction::create_directory_link(&link_path, &target_dir).map_err(|e| {
                        anyhow!(
                            "Failed to link workspace package at '{}': {e}",
                            link_path.display()
                        )
                    })?;
                    packages_installed += 1;
                }

                let pkg_manifest_path = target_dir.join("package.json");
                if pkg_manifest_path.exists() {
                    if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                        let clean_pkg_name =
                            pkg_key.strip_prefix("node_modules/").unwrap_or(pkg_key);
                        if !workspace_members.iter().any(|m| m.name == clean_pkg_name) {
                            let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                                || pkg_manifest.scripts.contains_key("install")
                                || pkg_manifest.scripts.contains_key("postinstall")
                                || pkg_manifest.scripts.contains_key("prepare");

                            if has_scripts {
                                let mut member_deps: Vec<String> =
                                    pkg_manifest.dependencies.keys().cloned().collect();
                                for (dep_name, dep_spec) in &pkg_manifest.dev_dependencies {
                                    let is_sibling = dep_spec.starts_with("workspace:")
                                        || lockfile
                                            .packages
                                            .contains_key(&format!("node_modules/{dep_name}"));
                                    if is_sibling && !member_deps.contains(dep_name) {
                                        member_deps.push(dep_name.clone());
                                    }
                                }

                                let mut m = pkg_manifest.clone();
                                if m.name.is_none() {
                                    m.name = Some(clean_pkg_name.to_string());
                                }

                                lifecycle_nodes.push(LifecyclePackageNode {
                                    package_path: pkg_key.clone(),
                                    disk_path: target_dir.clone(),
                                    manifest: m,
                                    source: PackageSource::Local,
                                    dependencies: member_deps,
                                    optional: false,
                                });
                            }
                        }
                    }
                }
                continue;
            }

            // Bundled packages are materialized with their owner's tarball.
            // Entries nested under a workspace member (`packages/a/node_modules/x`)
            // are installed like root ones.
            if bundled_in_tarball(&lockfile, pkg_key, pkg_info)
                || !pkg_key.contains("node_modules/")
            {
                continue;
            }

            // Path containment defense: ensure pkg_key has no traversal, device names, or escapes
            if pkg_key.contains("..")
                || pkg_key.contains(':')
                || pkg_key.contains('\\')
                || pkg_key.contains('\0')
            {
                return Err(anyhow!(
                    "Package lock entry '{pkg_key}' contains illegal path characters"
                ));
            }
            rnpm_fs::validate_entry_path(Path::new(pkg_key))
                .map_err(|e| anyhow!("Invalid package path in lockfile '{pkg_key}': {e}"))?;

            let full_target = loc_base_dir.join(pkg_key);
            let cleaned = path_clean::clean(&full_target);
            if !cleaned.starts_with(&loc_base_dir) {
                return Err(anyhow!(
                    "Package path '{cleaned:?}' escapes project boundary"
                ));
            }
            if pkg_key.starts_with("node_modules/") && !cleaned.starts_with(&node_modules_dir) {
                return Err(anyhow!(
                    "Package path '{cleaned:?}' escapes node_modules boundary"
                ));
            }

            let is_optional = pkg_info.is_effective_optional()
                || pkg_info.is_peer_optional()
                || pkg_info.optional == Some(true);

            // Filter optional dependencies by platform: os, cpu, libc
            if is_optional {
                let host_platform = self.options.platform();
                let os_match = rnpm_solver::is_platform_compatible(
                    &host_platform,
                    pkg_info.os.as_deref(),
                    pkg_info.cpu.as_deref(),
                    pkg_info.libc.as_deref(),
                );
                if !os_match {
                    debug!("Skipping optional dependency {pkg_key} due to platform constraint");
                    continue;
                }
            }

            // Lockfiles written with omit-lockfile-registry-resolved omit
            // `resolved` for registry packages; npm then fetches them from the
            // configured registry by name and version.
            let derived_resolved = if pkg_info.resolved.is_none() && pkg_info.link != Some(true) {
                pkg_info.version.as_ref().map(|version| {
                    let name = pkg_info.name.clone().unwrap_or_else(|| {
                        pkg_key
                            .rsplit_once("node_modules/")
                            .map(|(_, n)| n.to_string())
                            .unwrap_or_default()
                    });
                    let unscoped = name.rsplit('/').next().unwrap_or(&name).to_string();
                    let base = self
                        .registry_client()
                        .registry_for_package(&name)
                        .as_str()
                        .trim_end_matches('/')
                        .to_string();
                    format!("{base}/{name}/-/{unscoped}-{version}.tgz")
                })
            } else {
                None
            };
            let resolved_url = match pkg_info.resolved.as_ref().or(derived_resolved.as_ref()) {
                Some(url) => url,
                None => {
                    if is_optional {
                        warn!(
                            "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} missing resolved URL in lockfile",
                            pkg_key
                        );
                        continue;
                    } else {
                        return Err(anyhow!(
                            "Package {} missing resolved URL in lockfile",
                            pkg_key
                        ));
                    }
                }
            };

            // A packed `file:` directory (`--install-links`) is copied again
            // from its source folder.
            if let Some(rel) = resolved_url.strip_prefix("file:") {
                let src = self.options.project_dir.join(rel);
                if pkg_info.link != Some(true) && src.is_dir() {
                    if incremental_skip_packages.contains(pkg_key) {
                        continue;
                    }
                    if stage_non_pack_mutations {
                        pending_packed_dirs.push((src, full_target, pkg_key.clone()));
                    } else {
                        if full_target.exists() {
                            let _ = rnpm_fs::remove_dir_all_safe(&full_target);
                        }
                        extraction_guard.track_if_new(&full_target);
                        copy_packed_directory(&src, &full_target)?;
                        packages_installed += 1;
                    }
                    continue;
                }
            }

            let is_git = resolved_url.starts_with("git+")
                || resolved_url.starts_with("git:")
                || PackageTarget::parse(resolved_url)
                    .map(|t| t.is_git())
                    .unwrap_or(false);

            if is_git {
                if incremental_skip_packages.contains(pkg_key) {
                    continue;
                }
                let git_fetcher = crate::git::GitFetcher::new(self.cache().root());
                let target = PackageTarget::parse(resolved_url)
                    .map_err(|e| anyhow!("Failed to parse git target in lockfile: {e}"))?;
                let is_opt = pkg_info.is_effective_optional() || pkg_info.is_peer_optional();
                let t_fetch = std::time::Instant::now();
                let _f_span = tracing::info_span!("fetch", package = %pkg_key).entered();
                let checkout_dir = match git_fetcher
                    .checkout_git_dependency(&target, self.options.offline)
                    .await
                {
                    Ok(d) => d,
                    Err(e) => {
                        drop(_f_span);
                        if is_opt {
                            warn!("Failed to checkout optional git dependency '{}': {e}; skipping", pkg_key);
                            continue;
                        }
                        return Err(e);
                    }
                };
                drop(_f_span);
                collector.record_phase(Phase::Fetch, t_fetch.elapsed());

                if stage_non_pack_mutations {
                    let lock_deps = pkg_info
                        .dependencies
                        .as_ref()
                        .map(|d| d.keys().cloned().collect());
                    pending_git_materializations.push((
                        checkout_dir,
                        full_target,
                        pkg_key.clone(),
                        is_opt,
                        lock_deps,
                    ));
                    continue;
                }

                extraction_guard.track_if_new(&full_target);
                let t_mat = std::time::Instant::now();
                let _mat_span = tracing::info_span!("materialize", package = %pkg_key).entered();
                let mat_opts = self.options.git_materialize_options();
                if let Err(e) = crate::git::materialize_git_dependency_with_options(
                    &checkout_dir,
                    &full_target,
                    &mat_opts,
                )
                .await
                {
                    drop(_mat_span);
                    if is_opt {
                        warn!("Failed to materialize optional git dependency '{}': {e}; skipping", pkg_key);
                        let _ = rnpm_fs::remove_dir_all_safe(&full_target);
                        continue;
                    }
                    return Err(e);
                }
                drop(_mat_span);
                collector.record_phase(Phase::Materialize, t_mat.elapsed());

                packages_installed += 1;
                cache_hits += 1;
                collector.record_cache_hit();

                let pkg_manifest_path = full_target.join("package.json");
                if pkg_manifest_path.exists() {
                    if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                        let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                            || pkg_manifest.scripts.contains_key("install")
                            || pkg_manifest.scripts.contains_key("postinstall");
                        if has_scripts {
                            let deps = pkg_info
                                .dependencies
                                .as_ref()
                                .map(|d| d.keys().cloned().collect())
                                .unwrap_or_else(|| {
                                    pkg_manifest.dependencies.keys().cloned().collect()
                                });
                            lifecycle_nodes.push(LifecyclePackageNode {
                                package_path: pkg_key.clone(),
                                disk_path: full_target.clone(),
                                manifest: pkg_manifest,
                                source: PackageSource::Registry,
                                dependencies: deps,
                                optional: is_optional,
                            });
                        }
                    }
                }
                continue;
            }

            // Validate that lockfile packages have non-empty valid integrity hashes
            let integrity_str = match pkg_info.integrity.as_deref() {
                Some(i) if !i.trim().is_empty() => {
                    if let Err(e) = i.trim().parse::<Integrity>() {
                        if is_optional {
                            warn!(
                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} has invalid integrity in lockfile: {}",
                                pkg_key, e
                            );
                            continue;
                        } else {
                            return Err(anyhow!(
                                "Package {} has invalid integrity in lockfile: {}",
                                pkg_key,
                                e
                            ));
                        }
                    }
                    i.trim()
                }
                _ => {
                    if is_optional {
                        warn!(
                            "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} missing or empty integrity in lockfile",
                            pkg_key
                        );
                        continue;
                    } else {
                        return Err(anyhow!(
                            "Package {} missing or empty integrity in lockfile",
                            pkg_key
                        ));
                    }
                }
            };

            let deps = pkg_info
                .dependencies
                .as_ref()
                .map(|d| d.keys().cloned().collect())
                .unwrap_or_default();

            if incremental_skip_packages.contains(pkg_key) {
                continue;
            }

            let has_scripts = pkg_info.has_install_script.unwrap_or(false);
            let has_bins_or_scripts = has_scripts;

            packages_to_process.push((
                pkg_key.clone(),
                resolved_url.clone(),
                integrity_str.to_string(),
                is_optional,
                deps,
                has_bins_or_scripts,
            ));
        }

        if self.options.offline {
            for (pkg_key, resolved_url, integrity_str, is_optional, _, _) in &packages_to_process {
                if resolved_url.starts_with("file:") {
                    continue;
                }
                if !integrity_str.is_empty()
                    && (self.pack_store().has_package_pack(integrity_str)
                        || self.has_cached_tarball_blob(integrity_str))
                {
                    continue;
                }
                match self.cache().get(resolved_url) {
                    Ok(Some((_entry, data))) => {
                        if let Ok(expected) = integrity_str.parse::<Integrity>() {
                            if let Err(e) = expected.verify(&data) {
                                if *is_optional {
                                    warn!(
                                        "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for cached package {pkg_key}: {e}"
                                    );
                                    continue;
                                }
                                return Err(anyhow!(
                                    "npm error code EINTEGRITY\nnpm error Integrity verification failed for cached package {pkg_key}: {e}"
                                ));
                            }
                        }
                    }
                    _ => {
                        if *is_optional {
                            warn!(
                                "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {} not found in local cache (--offline)",
                                pkg_key
                            );
                            continue;
                        }
                        return Err(anyhow!(
                            "npm error code ENOTCACHED\nnpm error request to {resolved_url} failed: cache mode is 'only-if-cached' but no cached response is available."
                        ));
                    }
                }
            }
        }

        if self.options.prefer_online {
            let tarballs = packages_to_process
                .iter()
                .map(|(_, url, integrity, _, _, _)| (url.clone(), integrity.clone()))
                .collect();
            refetch_tarballs_online(self.registry_client(), tarballs).await?;
        }

        let mut custom_cfg = (**self.writer_cfg_arc_ref()).clone();
        if !custom_cfg.is_hdd {
            custom_cfg.worker_threads = 24;
        }
        let ci_writer_cfg = Arc::new(custom_cfg);

        // S15: When incremental removals are deferred, pre-validate every existing warm pack
        // before computing `missing_packs`. Corrupt packs are purged immediately so `missing_packs`
        // re-fetches and rebuilds them BEFORE any live package in `node_modules` is removed.
        let stage_into_pack_store_only =
            !from_scratch && !deferred_incremental_removals.is_empty();
        if stage_into_pack_store_only {
            for (_, _, integrity_str, _, _, _) in &packages_to_process {
                if !integrity_str.is_empty() && self.pack_store().has_package_pack(integrity_str) {
                    let slices_ok = match self
                        .pack_store()
                        .get_package_pack_arc_opt(integrity_str, false)
                    {
                        Ok(Some(pack)) => pack
                            .index
                            .files
                            .iter()
                            .all(|entry| pack.get_entry_slice(entry).is_some()),
                        _ => false,
                    };
                    if !slices_ok {
                        let _ = self.pack_store().purge(integrity_str);
                    }
                }
            }
        }

        let mut missing_pack_results: HashMap<usize, bool> = HashMap::new();
        let mut failed_optional_indices: HashSet<usize> = HashSet::new();
        let mut in_memory_manifests: HashMap<String, Manifest> = HashMap::new();
        let mut no_script_locations: HashSet<String> = HashSet::new();
        let mut checked_funding_pkgs: HashMap<String, bool> = HashMap::new();
        let mut deferred_pack_tasks = AbortTasksOnDrop::new();
        let ci_pack_cancel = deferred_pack_tasks.cancel_flag();
        let mut fused_materialized_keys: HashSet<String> = HashSet::new();
        let mut fused_bin_headers: HashMap<(String, String), Vec<u8>> = HashMap::new();

        let block_cloning = self.pack_store().is_block_cloning_eligible(&loc_base_dir);
        let had_any_packs = self.pack_store().has_any_packs();
        let clean_targets = from_scratch
            || (nm_initially_absent
                && packages_to_process
                    .iter()
                    .all(|(k, ..)| k.starts_with("node_modules/")));
        let is_clean_bin_install = from_scratch
            || (nm_initially_absent
                && !self.options.is_global
                && workspace_members.iter().all(|m| {
                    std::fs::symlink_metadata(
                        loc_base_dir.join(&m.relative_path).join("node_modules"),
                    )
                    .is_err()
                }));
        let use_node_writer = std::env::var("RNPM_WRITER")
            .is_ok_and(|pref| pref.eq_ignore_ascii_case("node"));
        let can_fused_warm = had_any_packs
            && clean_targets
            && !use_node_writer
            && !stage_into_pack_store_only
            && !block_cloning
            && !self.options.offline
            && !self.options.prefer_online
            && !packages_to_process.is_empty();

        // Single-pass fused warm/CI materialization: in one parallel pass over
        // `packages_to_process`, open each `.pack` once (no global mmap_cache write lock),
        // create its package directory, write its files directly, and inspect `package.json`
        // + bin headers while bytes are hot in L1 cache. Any missing or corrupt pack is
        // queued into `missing_packs` for the normal async fetch fallback.
        type MissingPackRow = (usize, String, String, String, bool, bool);
        let missing_packs: Vec<MissingPackRow> = if !had_any_packs {
            packages_to_process
                .iter()
                .enumerate()
                .filter(|(_, (_, _, integrity_str, _, _, _))| !integrity_str.is_empty())
                .map(
                    |(
                        i,
                        (pkg_key, resolved_url, integrity_str, is_optional, _, has_bins_or_scripts),
                    )| {
                        (
                            i,
                            pkg_key.clone(),
                            resolved_url.clone(),
                            integrity_str.clone(),
                            *is_optional,
                            *has_bins_or_scripts,
                        )
                    },
                )
                .collect()
        } else if can_fused_warm {
            for (pkg_key, ..) in &packages_to_process {
                extraction_guard.track_if_new(&loc_base_dir.join(pkg_key));
            }
            let t_fused = std::time::Instant::now();
            let loc_base_dir_v = rnpm_fs::to_verbatim_path(&loc_base_dir);
            let node_modules_dir_v = rnpm_fs::to_verbatim_path(&node_modules_dir);
            let mut parent_dirs: Vec<PathBuf> = Vec::with_capacity(16);
            let mut seen_parents: HashSet<PathBuf> = HashSet::with_capacity(16);
            if seen_parents.insert(node_modules_dir_v.clone()) {
                parent_dirs.push(node_modules_dir_v);
            }
            for (pkg_key, ..) in &packages_to_process {
                let pkg_key_clean = if cfg!(windows) && pkg_key.contains('/') {
                    pkg_key.replace('/', "\\")
                } else {
                    pkg_key.clone()
                };
                let target = loc_base_dir_v.join(pkg_key_clean);
                if let Some(parent) = target.parent() {
                    if !seen_parents.contains(parent) {
                        let p = parent.to_path_buf();
                        seen_parents.insert(p.clone());
                        parent_dirs.push(p);
                    }
                }
            }
            let parent_refs: Vec<&Path> = parent_dirs.iter().map(PathBuf::as_path).collect();
            precreate_directories(parent_refs)
                .map_err(|e| anyhow!("Failed to precreate package parent directories: {e}"))?;

            let known_bins = if self.options.bin_links {
                crate::fast_path::build_known_bins_map(&lockfile)
            } else {
                HashMap::new()
            };
            let pack_store_ref = self.pack_store();
            let lockfile_ref = &lockfile;
            let pkgs_slice = &packages_to_process[..];
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let workers = ci_writer_cfg
                .worker_threads
                .clamp(8, 24)
                .min(pkgs_slice.len());

            struct FusedWorkerOut {
                missing: Vec<MissingPackRow>,
                mat_keys: Vec<String>,
                symlinks: Vec<(PathBuf, PathBuf)>,
                bin_headers: Vec<((String, String), Vec<u8>)>,
                lifecycle: Vec<LifecyclePackageNode>,
                manifests: Vec<(String, Manifest)>,
                no_scripts: Vec<String>,
                funding: Vec<(String, bool)>,
                hits: usize,
            }
            let worker_outputs: std::sync::Mutex<Vec<FusedWorkerOut>> =
                std::sync::Mutex::new(Vec::with_capacity(workers));

            let maint_batch = pack_store_ref
                .acquire_maintenance_shared()
                .map_err(|e| anyhow!("Failed to acquire shared pack store lease: {e}"))?;
            let maint_lease = maint_batch.shared_lease();
            rnpm_fs::run_parallel(workers, &|| {
                let mut out = FusedWorkerOut {
                    missing: Vec::new(),
                    mat_keys: Vec::new(),
                    symlinks: Vec::new(),
                    bin_headers: Vec::new(),
                    lifecycle: Vec::new(),
                    manifests: Vec::new(),
                    no_scripts: Vec::new(),
                    funding: Vec::new(),
                    hits: 0,
                };
                let mut wide_buf: Vec<u16> = Vec::with_capacity(260);
                let mut dir_buf: Vec<u16> = Vec::with_capacity(260);
                let mut local_files: u64 = 0;
                let mut local_bytes: u64 = 0;
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= pkgs_slice.len() {
                        break;
                    }
                    let (
                        pkg_key,
                        resolved_url,
                        integrity_str,
                        is_optional,
                        declared_deps,
                        has_bins_or_scripts,
                    ) = &pkgs_slice[i];
                    if integrity_str.is_empty() {
                        continue;
                    }
                    let pack = match pack_store_ref.get_package_pack_uncached_with_lease(
                        integrity_str,
                        false,
                        maint_lease,
                    ) {
                        Ok(Some(p)) => p,
                        _ => {
                            out.missing.push((
                                i,
                                pkg_key.clone(),
                                resolved_url.clone(),
                                integrity_str.clone(),
                                *is_optional,
                                *has_bins_or_scripts,
                            ));
                            continue;
                        }
                    };
                    let slices_ok = pack
                        .index
                        .files
                        .iter()
                        .all(|entry| pack.get_entry_slice(entry).is_some());
                    if !slices_ok {
                        let _ = pack_store_ref.purge_with_lease(integrity_str, maint_lease);
                        out.missing.push((
                            i,
                            pkg_key.clone(),
                            resolved_url.clone(),
                            integrity_str.clone(),
                            *is_optional,
                            *has_bins_or_scripts,
                        ));
                        continue;
                    }

                    let pkg_key_clean: std::borrow::Cow<'_, str> =
                        if cfg!(windows) && pkg_key.contains('/') {
                            std::borrow::Cow::Owned(pkg_key.replace('/', "\\"))
                        } else {
                            std::borrow::Cow::Borrowed(pkg_key.as_str())
                        };
                    let pkg_target_v = loc_base_dir_v.join(pkg_key_clean.as_ref());
                    let mut write_ok =
                        rnpm_fs::writer::create_dir_fast_buf(&pkg_target_v, &mut dir_buf).is_ok();
                    let mut last_parent: Option<PathBuf> = None;
                    if write_ok {
                        for entry in &pack.index.files {
                            let clean_entry: std::borrow::Cow<'_, str> =
                                if cfg!(windows) && entry.path.contains('/') {
                                    std::borrow::Cow::Owned(entry.path.replace('/', "\\"))
                                } else {
                                    std::borrow::Cow::Borrowed(entry.path.as_str())
                                };
                            let full_path = pkg_target_v.join(clean_entry.as_ref());
                            if entry.path.contains('/') {
                                if let Some(parent) = full_path.parent() {
                                    if last_parent.as_deref() != Some(parent) {
                                        if rnpm_fs::writer::create_dir_fast_buf(
                                            parent,
                                            &mut dir_buf,
                                        )
                                        .is_err()
                                        {
                                            write_ok = false;
                                            break;
                                        }
                                        last_parent = Some(parent.to_path_buf());
                                    }
                                }
                            }
                            let Some(slice) = pack.get_entry_slice(entry) else {
                                write_ok = false;
                                break;
                            };
                            if rnpm_fs::writer::write_file_fast_buf(
                                &full_path,
                                slice,
                                entry.mode,
                                64 * 1024,
                                &mut wide_buf,
                                false,
                            )
                            .is_err()
                            {
                                write_ok = false;
                                break;
                            }
                            local_files += 1;
                            local_bytes += slice.len() as u64;
                        }
                    }
                    if !write_ok {
                        let _ = rnpm_fs::remove_dir_all_safe(&pkg_target_v);
                        out.missing.push((
                            i,
                            pkg_key.clone(),
                            resolved_url.clone(),
                            integrity_str.clone(),
                            *is_optional,
                            *has_bins_or_scripts,
                        ));
                        continue;
                    }

                    let pkg_target = loc_base_dir.join(pkg_key);
                    for (link_rel, target_rel) in &pack.index.symlinks {
                        let clean_link: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && link_rel.contains('/') {
                                std::borrow::Cow::Owned(link_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(link_rel.as_str())
                            };
                        let clean_target: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && target_rel.contains('/') {
                                std::borrow::Cow::Owned(target_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(target_rel.as_str())
                            };
                        out.symlinks.push((
                            pkg_target.join(clean_link.as_ref()),
                            pkg_target.join(clean_target.as_ref()),
                        ));
                    }

                    if let Some(entries) = known_bins.get(pkg_key.as_str()) {
                        for (_, script_rel) in entries {
                            let norm_rel = crate::link::norm_bin_rel(script_rel);
                            if let Some(slice) = pack
                                .get_file_slice(&norm_rel)
                                .or_else(|| pack.get_file_slice(script_rel))
                            {
                                out.bin_headers.push((
                                    (pkg_key.clone(), norm_rel),
                                    slice[..slice.len().min(512)].to_vec(),
                                ));
                            }
                        }
                    }

                    let is_top_pkg = is_top_level_nm_pkg(pkg_key);
                    let pkg_is_registry = lockfile_ref.packages.get(pkg_key.as_str()).is_none_or(|p| {
                        p.link != Some(true)
                            && p.resolved.as_deref().is_none_or(policy::is_registry_tarball)
                    });
                    let has_gyp = pack
                        .index
                        .files
                        .iter()
                        .any(|e| e.path.eq_ignore_ascii_case("binding.gyp"))
                        || pack
                            .index
                            .symlinks
                            .iter()
                            .any(|s| s.0.eq_ignore_ascii_case("binding.gyp"));
                    if *has_bins_or_scripts {
                        let mut found_node = None;
                        let mut parsed_from_pack = false;
                        if let Some(slice) = pack.get_file_slice("package.json") {
                            if is_top_pkg {
                                out.funding
                                    .push((pkg_key.clone(), bytes_has_funding_field(slice)));
                            }
                            if let Ok(pkg_manifest) = Manifest::from_slice_readonly(slice) {
                                parsed_from_pack = true;
                                if !has_gyp
                                    && !manifest_has_warnable_scripts(
                                        &pkg_manifest,
                                        pkg_is_registry,
                                    )
                                {
                                    out.no_scripts.push(pkg_key.clone());
                                }
                                out.manifests
                                    .push((pkg_key.clone(), pkg_manifest.clone()));
                                found_node = lifecycle_node_for_manifest(
                                    &pkg_target,
                                    pkg_key,
                                    resolved_url,
                                    declared_deps,
                                    *is_optional,
                                    pkg_manifest,
                                );
                            }
                        }
                        if !parsed_from_pack {
                            found_node = process_installed_pkg_manifest_without_bins(
                                &pkg_target,
                                pkg_key,
                                resolved_url,
                                declared_deps,
                                *is_optional,
                            );
                        }
                        if let Some(l_node) = found_node {
                            out.lifecycle.push(l_node);
                        }
                    } else if let Some(slice) = pack.get_file_slice("package.json") {
                        if is_top_pkg {
                            out.funding
                                .push((pkg_key.clone(), bytes_has_funding_field(slice)));
                        }
                        if !has_gyp && !policy::may_have_install_scripts(slice, pkg_is_registry) {
                            out.no_scripts.push(pkg_key.clone());
                        }
                    }

                    out.mat_keys.push(pkg_key.clone());
                    out.hits += 1;
                }
                if local_files > 0 {
                    rnpm_fs::tarball::record_files_created_batch(local_files, local_bytes);
                }
                worker_outputs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(out);
            });
            drop(maint_batch);

            let mut missing_all = Vec::new();
            let mut all_symlinks = Vec::new();
            let mut total_fused_hits = 0usize;
            for out in worker_outputs
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
            {
                missing_all.extend(out.missing);
                fused_materialized_keys.extend(out.mat_keys);
                all_symlinks.extend(out.symlinks);
                fused_bin_headers.extend(out.bin_headers);
                lifecycle_nodes.extend(out.lifecycle);
                in_memory_manifests.extend(out.manifests);
                no_script_locations.extend(out.no_scripts);
                checked_funding_pkgs.extend(out.funding);
                total_fused_hits += out.hits;
            }
            rnpm_fs::materialize_package_links(&all_symlinks)
                .context("Failed to materialize cached package links")?;
            if total_fused_hits > 0 {
                collector.record_phase(Phase::Materialize, t_fused.elapsed());
                packages_installed += total_fused_hits;
                cache_hits += total_fused_hits;
                for _ in 0..total_fused_hits {
                    collector.record_cache_hit();
                }
            }
            missing_all.sort_unstable_by_key(|(idx, ..)| *idx);
            missing_all
        } else {
            let pack_store_ref = self.pack_store();
            let pkgs_slice = &packages_to_process[..];
            let next_idx = std::sync::atomic::AtomicUsize::new(0);
            let workers = ci_writer_cfg
                .worker_threads
                .clamp(2, 16)
                .min(pkgs_slice.len().max(1));
            let missing_chunks: std::sync::Mutex<Vec<Vec<MissingPackRow>>> =
                std::sync::Mutex::new(Vec::with_capacity(workers));
            rnpm_fs::run_parallel(workers, &|| {
                let mut local = Vec::new();
                loop {
                    let i = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= pkgs_slice.len() {
                        break;
                    }
                    let (pkg_key, resolved_url, integrity_str, is_optional, _, has_bins_or_scripts) =
                        &pkgs_slice[i];
                    if !integrity_str.is_empty() && !pack_store_ref.has_package_pack(integrity_str)
                    {
                        local.push((
                            i,
                            pkg_key.clone(),
                            resolved_url.clone(),
                            integrity_str.clone(),
                            *is_optional,
                            *has_bins_or_scripts,
                        ));
                    }
                }
                if !local.is_empty() {
                    missing_chunks
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(local);
                }
            });
            let mut missing_all: Vec<MissingPackRow> = missing_chunks
                .into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .into_iter()
                .flatten()
                .collect();
            missing_all.sort_unstable_by_key(|(idx, ..)| *idx);
            missing_all
        };

        let already_materialized_keys: HashSet<String> = if !missing_packs.is_empty() {
            let t_missing_start = std::time::Instant::now();
            let node_modules_dir_v = rnpm_fs::to_verbatim_path(&node_modules_dir);
            let loc_base_dir_v = rnpm_fs::to_verbatim_path(&loc_base_dir);
            let pkg_existed_before_map: HashMap<String, bool> = missing_packs
                .iter()
                .map(|(_, pkg_key, ..)| {
                    let pkg_path = loc_base_dir.join(pkg_key);
                    (pkg_key.clone(), path_exists_or_reparse(&pkg_path))
                })
                .collect();
            let mut dirs_to_precreate = Vec::new();
            if !stage_into_pack_store_only {
                for (_, pkg_key, ..) in &missing_packs {
                    extraction_guard.track_if_new(&loc_base_dir.join(pkg_key));
                }
                dirs_to_precreate.push(node_modules_dir_v.clone());
                if use_node_writer {
                    dirs_to_precreate.reserve(missing_packs.len() * 2);
                    for (_, pkg_key, _, _, is_optional, _) in &missing_packs {
                        if *is_optional {
                            continue;
                        }
                        let pkg_key_clean = if cfg!(windows) && pkg_key.contains('/') {
                            pkg_key.replace('/', "\\")
                        } else {
                            pkg_key.clone()
                        };
                        let target = loc_base_dir_v.join(pkg_key_clean);
                        if let Some(parent) = target.parent() {
                            dirs_to_precreate.push(parent.to_path_buf());
                        }
                        dirs_to_precreate.push(target);
                    }
                } else {
                    let mut seen_parents: HashSet<PathBuf> = HashSet::new();
                    seen_parents.insert(node_modules_dir_v.clone());
                    for (_, pkg_key, _, _, is_optional, _) in &missing_packs {
                        if *is_optional {
                            continue;
                        }
                        let pkg_key_clean = if cfg!(windows) && pkg_key.contains('/') {
                            pkg_key.replace('/', "\\")
                        } else {
                            pkg_key.clone()
                        };
                        let target = loc_base_dir_v.join(pkg_key_clean);
                        if let Some(parent) = target.parent() {
                            if !seen_parents.contains(parent) {
                                let p = parent.to_path_buf();
                                seen_parents.insert(p.clone());
                                dirs_to_precreate.push(p);
                            }
                        }
                    }
                }
                for dir in &dirs_to_precreate {
                    extraction_guard.track_ancestors_if_new(dir, &loc_base_dir_v);
                }
                let dir_refs: Vec<&Path> = dirs_to_precreate.iter().map(|p| p.as_path()).collect();
                let _ = precreate_directories(dir_refs);
            }

            let timing_debug = std::env::var_os("RNPM_TIMING_DEBUG").is_some();
            let tm_nm_count = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let tm_nm_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let tm_first_enqueue = Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX));
            let tm_last_enqueue = Arc::new(std::sync::atomic::AtomicU64::new(0));

            let semaphore = Arc::clone(&self.io_semaphore);
            let active_semaphore = Arc::new(tokio::sync::Semaphore::new(48));
            let cpu_semaphore = Arc::new(tokio::sync::Semaphore::new(16));
            let direct_write_semaphore =
                Arc::new(tokio::sync::Semaphore::new(ci_writer_cfg.worker_threads.max(1)));
            let pack_persist_semaphore = Arc::new(tokio::sync::Semaphore::new(16));
            let mut async_writer = if !stage_into_pack_store_only && use_node_writer {
                rnpm_fs::AsyncFileWriter::spawn_with_config(ci_writer_cfg.worker_threads, 4096).ok()
            } else {
                None
            };
            let writer_sender = async_writer.as_ref().map(|w| w.sender());
            let seen_dirs: Option<Arc<std::sync::RwLock<HashSet<PathBuf>>>> = if writer_sender.is_some() {
                let mut init_dirs = std::collections::HashSet::with_capacity(dirs_to_precreate.len());
                init_dirs.extend(dirs_to_precreate);
                Some(Arc::new(std::sync::RwLock::new(init_dirs)))
            } else {
                drop(dirs_to_precreate);
                None
            };
            let mut join_set = tokio::task::JoinSet::new();

            for (idx, pkg_key, resolved_url, integrity_str, is_optional, has_bins_or_scripts) in
                &missing_packs
            {
                let cleanup_token = extraction_guard.worker_token();
                let pkg_existed_before = pkg_existed_before_map
                    .get(pkg_key)
                    .copied()
                    .unwrap_or(false);
                let sem = Arc::clone(&semaphore);
                let active_sem = Arc::clone(&active_semaphore);
                let cpu_sem = Arc::clone(&cpu_semaphore);
                let direct_write_sem = Arc::clone(&direct_write_semaphore);
                let pack_persist_sem = Arc::clone(&pack_persist_semaphore);
                let seen_dirs = seen_dirs.clone();
                let cache = self.cache().clone();
                let registry_client = self.registry_client().clone();
                let project_dir = loc_base_dir.clone();
                let offline = self.options.offline;
                let worker_collector = collector.clone();
                let pack_store = self.pack_store_arc();
                let idx = *idx;
                let pkg_key = pkg_key.clone();
                let resolved_url = resolved_url.clone();
                let integrity_str = integrity_str.clone();
                let is_optional = *is_optional;
                let parse_manifest_in_mem = *has_bins_or_scripts;
                let pkg_is_registry = lockfile.packages.get(pkg_key.as_str()).is_none_or(|p| {
                    p.link != Some(true)
                        && p.resolved.as_deref().is_none_or(policy::is_registry_tarball)
                });
                let cancel_bg = Arc::clone(&ci_pack_cancel);
                let writer_sender_clone = writer_sender.clone();
                let tm_nm_count = Arc::clone(&tm_nm_count);
                let tm_nm_bytes = Arc::clone(&tm_nm_bytes);
                let tm_first_enqueue = Arc::clone(&tm_first_enqueue);
                let tm_last_enqueue = Arc::clone(&tm_last_enqueue);

                join_set.spawn(async move {
                    let _active_permit = Arc::clone(&active_sem).acquire_owned().await.map_err(|e| anyhow!("{e}"))?;

                    let (bytes, was_hit, to_cache) = if let Some(stripped) = resolved_url.strip_prefix("file:") {
                        let file_path = stripped.trim();
                        if file_path.contains('\0') {
                            return Err(anyhow!(
                                "Resolved file URL contains null bytes: {resolved_url}"
                            ));
                        }
                        let clean_project_dir = path_clean::clean(&project_dir);
                        let candidate_path = if Path::new(file_path).is_absolute() {
                            PathBuf::from(file_path)
                        } else {
                            clean_project_dir.join(file_path)
                        };
                        let clean_file_path = path_clean::clean(&candidate_path);
                        if !clean_file_path.starts_with(&clean_project_dir) {
                            return Err(anyhow!(
                                "Security error: resolved file URL '{}' escapes project directory '{}'",
                                resolved_url,
                                clean_project_dir.display()
                            ));
                        }
                        if let (Ok(canon_proj), Ok(canon_file)) = (
                            clean_project_dir.canonicalize(),
                            clean_file_path.canonicalize(),
                        ) {
                            if !canon_file.starts_with(&canon_proj) {
                                return Err(anyhow!(
                                    "Security error: resolved file path '{}' canonical path '{}' escapes project directory '{}'",
                                    resolved_url,
                                    canon_file.display(),
                                    canon_proj.display()
                                ));
                            }
                        }
                        if !clean_file_path.exists() {
                            if is_optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Archive {} not found",
                                    clean_file_path.display()
                                );
                                return Ok(None);
                            } else {
                                return Err(anyhow!(
                                    "Archive file not found: {}",
                                    clean_file_path.display()
                                ));
                            }
                        }
                        let bytes = std::fs::read(&clean_file_path).with_context(|| {
                            format!(
                                "Failed to read local archive file '{}'",
                                clean_file_path.display()
                            )
                        })?;

                        let expected_integrity: Integrity = integrity_str
                            .parse()
                            .map_err(|e| anyhow!("Invalid integrity hash: {e}"))?;
                        if let Err(e) = expected_integrity.verify(&bytes) {
                            if is_optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for local archive {pkg_key}: {e}"
                                );
                                return Ok(None);
                            } else {
                                return Err(anyhow!(
                                    "Integrity verification failed for local archive {pkg_key}: {e}"
                                ));
                            }
                        }
                        (bytes, true, None)
                    } else {
                        let expected_integrity: Integrity = integrity_str
                            .parse()
                            .map_err(|e| anyhow!("Invalid integrity hash: {e}"))?;

                        let t_fetch = std::time::Instant::now();
                        let cached = cache
                            .get_by_integrity(&expected_integrity)
                            .ok()
                            .flatten()
                            .map_or_else(
                                || cached_tarball_by_url(&cache, &resolved_url, Some(&expected_integrity)),
                                CachedTarball::Hit,
                            );
                        let (data, was_hit, sha_hex) = match cached {
                            CachedTarball::Hit(data) => (data, true, None),
                            miss => {
                                if matches!(miss, CachedTarball::Invalid) {
                                    debug!("Cached blob for {pkg_key} failed integrity, purging and re-fetching");
                                    let _ = cache.purge_key(&resolved_url);
                                    if offline {
                                        if is_optional {
                                            return Ok(None);
                                        }
                                        return Err(anyhow!(
                                            "npm error code EINTEGRITY\nnpm error Integrity verification failed for cached package {pkg_key}"
                                        ));
                                    }
                                } else if offline {
                                    if is_optional {
                                        warn!("npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {pkg_key} not found in local cache (--offline)");
                                        return Ok(None);
                                    }
                                    return Err(anyhow!(
                                        "npm error code ENOTCACHED\nnpm error request to {resolved_url} failed: cache mode is 'only-if-cached' but no cached response is available."
                                    ));
                                }
                                let _io_permit = sem.acquire().await.map_err(|e| anyhow!("{e}"))?;
                                let dl_res = registry_client.download_tarball_bytes(&resolved_url).await;
                                drop(_io_permit);
                                match dl_res {
                                    Ok(fresh_bytes) => {
                                        if let Err(fresh_err) = expected_integrity.verify(&fresh_bytes) {
                                            if is_optional {
                                                warn!(
                                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for {pkg_key}: {fresh_err}"
                                                );
                                                return Ok(None);
                                            } else {
                                                return Err(anyhow!("Integrity verification failed for {pkg_key}: {fresh_err}"));
                                            }
                                        }
                                        let sha_hex = expected_integrity.entries.iter()
                                            .find(|e| e.algorithm == rnpm_core::integrity::Algorithm::Sha512)
                                            .map(|e| data_encoding::HEXLOWER.encode(&e.digest));
                                        (fresh_bytes, false, sha_hex)
                                    }
                                    Err(e) => {
                                        if is_optional {
                                            warn!("npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to download tarball from {resolved_url}: {e}");
                                            return Ok(None);
                                        }
                                        return Err(anyhow!("Failed to download tarball from {resolved_url}: {e}"));
                                    }
                                }
                            }
                        };
                        worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());
                        let to_cache = sha_hex.map(|h| (data.clone(), h));
                        (data, was_hit, to_cache)
                    };

                    let pkg_target_cleanup = project_dir.join(&pkg_key);
                    let decoded_res = {
                        let _cpu_permit = Arc::clone(&cpu_sem).acquire_owned().await.map_err(|e| anyhow!("{e}"))?;
                        let pkg_key_clean = if cfg!(windows) && pkg_key.contains('/') {
                            pkg_key.replace('/', "\\")
                        } else {
                            pkg_key.clone()
                        };
                        let loc_base_dir_v = rnpm_fs::to_verbatim_path(&project_dir);
                        let pkg_target = loc_base_dir_v.join(pkg_key_clean);
                        let pkg_key_for_pack = pkg_key.clone();
                        let mat_collector = worker_collector.clone();
                        let pack_store_bg = Arc::clone(&pack_store);
                        let cache_bg = cache.clone();
                        let pack_sem_bg = Arc::clone(&pack_persist_sem);
                        let cancel_bg_worker = Arc::clone(&cancel_bg);
                        let integrity_bg = integrity_str.clone();
                        let to_cache_bg = to_cache.clone();
                        let tokio_handle = tokio::runtime::Handle::current();
                        let worker_cleanup_token = Arc::clone(&cleanup_token);
                        tokio::task::spawn_blocking(move || {
                            let _hold_cleanup = worker_cleanup_token;
                            let decoded = rnpm_cache::PackStore::decode_package_tarball(&bytes, &pkg_target, &pkg_key_for_pack)
                                .map_err(|e| anyhow!("{e}"))?;
                            drop(_cpu_permit);

                            let pkg_json_target = pkg_target.join("package.json");
                            let has_binding_gyp = decoded.files.iter().any(|f| {
                                f.path.parent() == Some(pkg_target.as_path())
                                    && f.path
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("binding.gyp"))
                            }) || decoded.symlinks.iter().any(|(link, _)| {
                                link.parent() == Some(pkg_target.as_path())
                                    && link
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .is_some_and(|n| n.eq_ignore_ascii_case("binding.gyp"))
                            });
                            let pkg_json_file =
                                decoded.files.iter().find(|f| f.path == pkg_json_target);
                            let has_funding = is_top_level_nm_pkg(&pkg_key_for_pack)
                                && pkg_json_file
                                    .is_some_and(|f| bytes_has_funding_field(&f.data));
                            let has_no_scripts = !has_binding_gyp
                                && pkg_json_file.is_some_and(|f| {
                                    !policy::may_have_install_scripts(&f.data, pkg_is_registry)
                                });
                            let in_mem_manifest = if parse_manifest_in_mem {
                                pkg_json_file
                                    .and_then(|f| Manifest::from_slice_readonly(&f.data).ok())
                            } else {
                                None
                            };
                            let symlinks = decoded.symlinks.clone();

                            // For required packages on the direct Rust extraction path, kick off
                            // pack/blob persistence concurrently with node_modules file writes.
                            let early_pack_task = if !stage_into_pack_store_only
                                && writer_sender_clone.is_none()
                                && !is_optional
                            {
                                let decoded_for_pack = rnpm_cache::DecodedPackage {
                                    files: decoded.files.clone(),
                                    dirs: decoded.dirs.clone(),
                                    symlinks: decoded.symlinks.clone(),
                                    rel_paths: decoded.rel_paths.clone(),
                                };
                                let pkg_target_pack = pkg_target.clone();
                                let pkg_key_pack = pkg_key_for_pack.clone();
                                Some(tokio_handle.spawn(async move {
                                    if cancel_bg_worker.load(std::sync::atomic::Ordering::Relaxed) {
                                        return Ok(());
                                    }
                                    let _permit = pack_sem_bg
                                        .acquire_owned()
                                        .await
                                        .map_err(|e| anyhow!("{e}"))?;
                                    if cancel_bg_worker.load(std::sync::atomic::Ordering::Relaxed) {
                                        return Ok(());
                                    }
                                    tokio::task::spawn_blocking(move || {
                                        let _hold_permit = _permit;
                                        if cancel_bg_worker.load(std::sync::atomic::Ordering::Relaxed)
                                        {
                                            return Ok::<(), anyhow::Error>(());
                                        }
                                        if !integrity_bg.is_empty() {
                                            pack_store_bg
                                                .put_decoded_package_uncached(
                                                    &integrity_bg,
                                                    &pkg_target_pack,
                                                    &decoded_for_pack,
                                                    false,
                                                )
                                                .map_err(|e| {
                                                    anyhow!(
                                                        "Failed to persist pack for {pkg_key_pack} ({integrity_bg}): {e}"
                                                    )
                                                })?;
                                        }
                                        if let Some((blob_bytes, sha512_hex)) = to_cache_bg {
                                            cache_bg.put_blob_direct(&blob_bytes, &sha512_hex).map_err(|e| {
                                                anyhow!(
                                                    "Failed to write cache blob for {pkg_key_pack} ({sha512_hex}): {e}"
                                                )
                                            })?;
                                        }
                                        Ok::<(), anyhow::Error>(())
                                    })
                                    .await
                                    .map_err(|e| anyhow!("pack worker panicked: {e}"))?
                                }))
                            } else {
                                None
                            };

                            if !stage_into_pack_store_only {
                                if let Some(ref sender) = writer_sender_clone {
                                    if let Some(ref seen_dirs) = seen_dirs {
                                        for d in &decoded.dirs {
                                            let already_created = {
                                                let guard = seen_dirs
                                                    .read()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                guard.contains(d)
                                            };
                                            if !already_created {
                                                std::fs::create_dir_all(d).map_err(|e| {
                                                    anyhow!("Failed to create directory '{}': {e}", d.display())
                                                })?;

                                                let mut guard = seen_dirs
                                                    .write()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                guard.insert(d.clone());
                                                let mut curr = d.as_path();
                                                while let Some(parent) = curr.parent() {
                                                    if parent == project_dir || parent.as_os_str().is_empty() {
                                                        break;
                                                    }
                                                    if !guard.insert(parent.to_path_buf()) {
                                                        break;
                                                    }
                                                    curr = parent;
                                                }
                                            }
                                        }
                                    }
                                    if timing_debug {
                                        let now_ms = t_missing_start.elapsed().as_millis() as u64;
                                        tm_first_enqueue.fetch_min(now_ms, std::sync::atomic::Ordering::Relaxed);
                                        tm_last_enqueue.fetch_max(now_ms, std::sync::atomic::Ordering::Relaxed);
                                        tm_nm_count.fetch_add(decoded.files.len() as u64, std::sync::atomic::Ordering::Relaxed);
                                        let b_sum: u64 = decoded.files.iter().map(|f| f.data.len() as u64).sum();
                                        tm_nm_bytes.fetch_add(b_sum, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    for file in &decoded.files {
                                        sender
                                            .send_arc(file.path.clone(), Arc::clone(&file.data), file.mode)
                                            .map_err(|e| anyhow!("{e}"))?;
                                    }
                                    if timing_debug {
                                        let now_ms = t_missing_start.elapsed().as_millis() as u64;
                                        tm_last_enqueue.fetch_max(now_ms, std::sync::atomic::Ordering::Relaxed);
                                    }
                                } else {
                                    let _write_permit = tokio_handle
                                        .block_on(direct_write_sem.acquire())
                                        .map_err(|e| anyhow!("direct writer semaphore closed: {e}"))?;
                                    let t_mat = std::time::Instant::now();
                                    let write_res: anyhow::Result<()> = (|| {
                                        if !clean_targets
                                            && (rnpm_fs::is_junction(&pkg_target).unwrap_or(false)
                                                || std::fs::symlink_metadata(&pkg_target)
                                                    .is_ok_and(|m| m.file_type().is_symlink()))
                                        {
                                            unlink_symlinked_dir(&pkg_target)?;
                                        }
                                        let mut dir_buf: Vec<u16> = Vec::with_capacity(260);
                                        let mut wide_buf: Vec<u16> = Vec::with_capacity(260);
                                        let mut local_dirs: HashSet<PathBuf> =
                                            HashSet::with_capacity(decoded.dirs.len() + 1);
                                        rnpm_fs::writer::create_dir_fast_buf(&pkg_target, &mut dir_buf)
                                            .map_err(|e| {
                                                anyhow!(
                                                    "Failed to create directory '{}': {e}",
                                                    pkg_target.display()
                                                )
                                            })?;
                                        local_dirs.insert(pkg_target.clone());
                                        for d in &decoded.dirs {
                                            if local_dirs.insert(d.clone()) {
                                                rnpm_fs::writer::create_dir_fast_buf(d, &mut dir_buf)
                                                    .map_err(|e| {
                                                        anyhow!(
                                                            "Failed to create directory '{}': {e}",
                                                            d.display()
                                                        )
                                                    })?;
                                            }
                                        }
                                        if timing_debug {
                                            let now_ms = t_missing_start.elapsed().as_millis() as u64;
                                            tm_first_enqueue.fetch_min(now_ms, std::sync::atomic::Ordering::Relaxed);
                                        }
                                        let mut local_files: u64 = 0;
                                        let mut local_bytes: u64 = 0;
                                        for file in &decoded.files {
                                            rnpm_fs::writer::write_file_fast_buf(
                                                &file.path,
                                                &file.data,
                                                file.mode,
                                                65536,
                                                &mut wide_buf,
                                                false,
                                            )
                                            .map_err(|e| {
                                                anyhow!(
                                                    "Failed to write file '{}': {e}",
                                                    file.path.display()
                                                )
                                            })?;
                                            local_files += 1;
                                            local_bytes += file.data.len() as u64;
                                        }
                                        if local_files > 0 {
                                            rnpm_fs::tarball::record_files_created_batch(
                                                local_files,
                                                local_bytes,
                                            );
                                        }
                                        if timing_debug {
                                            let now_ms = t_missing_start.elapsed().as_millis() as u64;
                                            tm_last_enqueue.fetch_max(now_ms, std::sync::atomic::Ordering::Relaxed);
                                            tm_nm_count.fetch_add(local_files, std::sync::atomic::Ordering::Relaxed);
                                            tm_nm_bytes.fetch_add(local_bytes, std::sync::atomic::Ordering::Relaxed);
                                        }
                                        Ok(())
                                    })();
                                    if let Err(err) = write_res {
                                        if let Some(ref handle) = early_pack_task {
                                            handle.abort();
                                        }
                                        // Clean up any partial extraction so a failed write never
                                        // leaves a half-populated package behind on disk.
                                        let _ = rnpm_fs::remove_dir_all_safe(&pkg_target);
                                        return Err(anyhow!("MATERIALIZE_WRITE_ERROR: {err}"));
                                    }
                                    mat_collector.record_phase(Phase::Materialize, t_mat.elapsed());
                                }
                            }

                            Ok::<_, anyhow::Error>((
                                (early_pack_task.is_none()).then_some(decoded),
                                early_pack_task,
                                pkg_target,
                                symlinks,
                                in_mem_manifest,
                                has_no_scripts,
                                has_funding,
                            ))
                        })
                        .await
                        .map_err(|e| anyhow!("decode worker panicked: {e}"))?
                    };

                    let (
                        deferred_decoded,
                        early_pack_task,
                        pkg_target,
                        symlinks,
                        in_mem_manifest,
                        has_no_scripts,
                        has_funding,
                    ) = match decoded_res {
                        Ok(tuple) => tuple,
                        Err(e) => {
                            let is_write_err = e.to_string().starts_with("MATERIALIZE_WRITE_ERROR:");
                            if is_optional && !is_write_err {
                                warn!("npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to decode {pkg_key}: {e}");
                                if !stage_into_pack_store_only && !pkg_existed_before {
                                    let _ = rnpm_fs::remove_dir_all_safe(&pkg_target_cleanup);
                                }
                                return Ok(None);
                            } else {
                                return Err(anyhow!("Failed to decode {pkg_key}: {e}"));
                            }
                        }
                    };

                    let funding_entry = is_top_level_nm_pkg(&pkg_key).then_some((pkg_key.clone(), has_funding));
                    let manifest_entry = in_mem_manifest.map(|m| (pkg_key.clone(), m));
                    let no_scripts_entry = has_no_scripts.then(|| pkg_key.clone());
                    drop(_active_permit);
                    let pack_task = if let Some(handle) = early_pack_task {
                        handle
                    } else {
                        let decoded = deferred_decoded.expect("decoded present when early_pack_task is None");
                        tokio::task::spawn(async move {
                            if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            let _permit = pack_persist_sem
                                .acquire_owned()
                                .await
                                .map_err(|e| anyhow!("{e}"))?;
                            if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                return Ok(());
                            }
                            tokio::task::spawn_blocking(move || {
                                let _hold_permit = _permit;
                                if cancel_bg.load(std::sync::atomic::Ordering::Relaxed) {
                                    return Ok::<(), anyhow::Error>(());
                                }
                                let populate_cas = false;
                                if !integrity_str.is_empty() {
                                    pack_store
                                        .put_decoded_package_uncached(
                                            &integrity_str,
                                            &pkg_target,
                                            &decoded,
                                            populate_cas,
                                        )
                                        .map_err(|e| {
                                            anyhow!(
                                                "Failed to persist pack for {pkg_key} ({integrity_str}): {e}"
                                            )
                                        })?;
                                }

                                if let Some((blob_bytes, sha512_hex)) = to_cache {
                                    cache.put_blob_direct(&blob_bytes, &sha512_hex).map_err(|e| {
                                        anyhow!(
                                            "Failed to write cache blob for {pkg_key} ({sha512_hex}): {e}"
                                        )
                                    })?;
                                }

                                Ok::<(), anyhow::Error>(())
                            })
                            .await
                            .map_err(|e| anyhow!("pack worker panicked: {e}"))?
                        })
                    };

                    Ok(Some((
                        idx,
                        was_hit,
                        manifest_entry,
                        no_scripts_entry,
                        funding_entry,
                        symlinks,
                        pack_task,
                    )))
                });
            }

            let mut all_pending_symlinks = Vec::new();
            let mut all_pack_tasks = Vec::new();
            let mut first_producer_err: Option<anyhow::Error> = None;
            while let Some(join_res) = join_set.join_next().await {
                match join_res {
                    Ok(Ok(Some((
                        idx,
                        was_hit,
                        manifest_entry,
                        no_scripts_entry,
                        funding_entry,
                        symlinks,
                        pack_task,
                    )))) => {
                        missing_pack_results.insert(idx, was_hit);
                        if let Some((pkg_key, m)) = manifest_entry {
                            in_memory_manifests.insert(pkg_key, m);
                        }
                        if let Some(pkg_key) = no_scripts_entry {
                            no_script_locations.insert(pkg_key);
                        }
                        if let Some((pkg_key, has_funding)) = funding_entry {
                            checked_funding_pkgs.insert(pkg_key, has_funding);
                        }
                        all_pending_symlinks.extend(symlinks);
                        all_pack_tasks.push(pack_task);
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => {
                        if first_producer_err.is_none() {
                            first_producer_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if first_producer_err.is_none() {
                            first_producer_err =
                                Some(anyhow!("CI tarball fetch worker panicked: {e}"));
                        }
                    }
                }
            }
            let t_producer_done = t_missing_start.elapsed();
            if stage_into_pack_store_only {
                if let Some(err) = first_producer_err {
                    for handle in all_pack_tasks {
                        handle.abort();
                    }
                    return Err(err);
                }
                for handle in all_pack_tasks {
                    handle
                        .await
                        .map_err(|e| anyhow!("Staged pack persistence task panicked: {e}"))??;
                }
            } else {
                deferred_pack_tasks.extend(all_pack_tasks);
            }

            if let Some(ref mut w) = async_writer {
                w.close_input();
            }

            if let Some(w) = async_writer {
                let t_w = std::time::Instant::now();
                tokio::task::spawn_blocking(move || {
                    w.wait().map_err(|e| anyhow!("AsyncFileWriter failed: {e}"))
                })
                .await
                .map_err(|e| anyhow!("AsyncFileWriter panicked: {e}"))??;
                collector.record_phase(Phase::Materialize, t_w.elapsed());
                let t_writer_done = t_missing_start.elapsed();
                if timing_debug {
                    eprintln!(
                        "[TIMING_PROFILE] async_writer finish wait: {:.2}s",
                        t_w.elapsed().as_secs_f64()
                    );
                    eprintln!("[TIMING_PROFILE] missing_packs timeline:");
                    eprintln!(
                        "[TIMING_PROFILE]   first enqueue:        {:>7} ms",
                        tm_first_enqueue.load(std::sync::atomic::Ordering::Relaxed)
                    );
                    eprintln!(
                        "[TIMING_PROFILE]   last enqueue:         {:>7} ms",
                        tm_last_enqueue.load(std::sync::atomic::Ordering::Relaxed)
                    );
                    eprintln!(
                        "[TIMING_PROFILE]   producer finished:    {:>7.1} ms",
                        t_producer_done.as_secs_f64() * 1000.0
                    );
                    eprintln!(
                        "[TIMING_PROFILE]   writer finished:      {:>7.1} ms",
                        t_writer_done.as_secs_f64() * 1000.0
                    );
                    eprintln!("[TIMING_PROFILE] payload counts & bytes:");
                    eprintln!(
                        "[TIMING_PROFILE]   node_modules files:   {:>7} ({:.1} MiB)",
                        tm_nm_count.load(std::sync::atomic::Ordering::Relaxed),
                        tm_nm_bytes.load(std::sync::atomic::Ordering::Relaxed) as f64
                            / 1024.0
                            / 1024.0
                    );
                }
            }
            if let Some(err) = first_producer_err {
                return Err(err);
            }

            if !stage_into_pack_store_only {
                rnpm_fs::materialize_package_links(&all_pending_symlinks)
                    .context("Failed to materialize package links")?;
            }

            if std::env::var_os("RNPM_TIMING_DEBUG").is_some() {
                eprintln!(
                    "[TIMING_PROFILE] total missing_packs: {:.2}s",
                    t_missing_start.elapsed().as_secs_f64()
                );
            }

            if missing_pack_results.len() < missing_packs.len() {
                for (idx, _, _, _, is_opt, _) in &missing_packs {
                    if !missing_pack_results.contains_key(idx) && *is_opt {
                        failed_optional_indices.insert(*idx);
                    }
                }
            }

            let mut already_materialized_keys: HashSet<String> = HashSet::new();
            if !stage_into_pack_store_only {
                for &idx in missing_pack_results.keys() {
                    if !failed_optional_indices.contains(&idx) {
                        if let Some((pkg_key, ..)) = packages_to_process.get(idx) {
                            already_materialized_keys.insert(pkg_key.clone());
                        }
                    }
                }
            }

            if !failed_optional_indices.is_empty() {
                let mut kept = Vec::new();
                for (i, pkg) in packages_to_process.into_iter().enumerate() {
                    if !failed_optional_indices.contains(&i) {
                        kept.push(pkg);
                    }
                }
                packages_to_process = kept;
            }

            already_materialized_keys
        } else {
            HashSet::new()
        };

        // Account stats and lifecycle metadata ONCE for packages directly materialized by
        // `missing_packs`, even when other packages still come from `pack_store` or fallback.
        if !already_materialized_keys.is_empty() {
            for (
                pkg_key,
                resolved_url,
                _,
                is_optional,
                declared_dependencies,
                has_bins_or_scripts,
            ) in &packages_to_process
            {
                if !already_materialized_keys.contains(pkg_key) {
                    continue;
                }
                let target_path = loc_base_dir.join(pkg_key);
                if *has_bins_or_scripts {
                    let found_node = if let Some(pkg_manifest) = in_memory_manifests.get(pkg_key) {
                        lifecycle_node_for_manifest(
                            &target_path,
                            pkg_key,
                            resolved_url,
                            declared_dependencies,
                            *is_optional,
                            pkg_manifest.clone(),
                        )
                    } else {
                        process_installed_pkg_manifest_without_bins(
                            &target_path,
                            pkg_key,
                            resolved_url,
                            declared_dependencies,
                            *is_optional,
                        )
                    };
                    if let Some(l_node) = found_node {
                        lifecycle_nodes.push(l_node);
                    }
                }
                packages_installed += 1;
            }
            for was_hit in missing_pack_results.values() {
                if *was_hit {
                    cache_hits += 1;
                    collector.record_cache_hit();
                } else {
                    cache_misses += 1;
                    collector.record_cache_miss();
                }
            }
        }

        let mut already_materialized_keys = already_materialized_keys;
        if !fused_materialized_keys.is_empty() {
            already_materialized_keys.extend(fused_materialized_keys);
        }

        let remaining_to_materialize: Vec<_> = if already_materialized_keys.is_empty() {
            packages_to_process.clone()
        } else {
            packages_to_process
                .iter()
                .filter(|(pkg_key, ..)| !already_materialized_keys.contains(pkg_key))
                .cloned()
                .collect()
        };

        let all_direct_materialized =
            !already_materialized_keys.is_empty() && remaining_to_materialize.is_empty();

        let all_packs_available = !all_direct_materialized
            && !remaining_to_materialize.is_empty()
            && remaining_to_materialize
                .iter()
                .all(|(_, _, integrity_str, _, _, _)| !integrity_str.is_empty());

        // S15: Preload and verify warm packs BEFORE running deferred incremental removals so
        // any corrupt pack falls back cleanly without having deleted live packages first.
        let mut preloaded_warm: Option<Vec<(String, PathBuf, Arc<rnpm_cache::PackagePack>)>> = None;
        let warm_packs_verified = if all_packs_available {
            let (loaded_packs, load_success) = crate::fast_path::parallel_load_packs(
                &self.pack_store,
                &loc_base_dir,
                &remaining_to_materialize,
                block_cloning,
            );
            let slices_ok = load_success
                && loaded_packs.iter().all(|(_, _, pack)| {
                    pack.index
                        .files
                        .iter()
                        .all(|entry| pack.get_entry_slice(entry).is_some())
                });
            if slices_ok {
                preloaded_warm = Some(loaded_packs);
                true
            } else {
                false
            }
        } else {
            false
        };

        let mut removals_and_staged_applied = false;
        let ready_to_commit_live =
            all_direct_materialized || remaining_to_materialize.is_empty() || warm_packs_verified;
        if ready_to_commit_live {
            for (_, target_dir, pkg_key) in &pending_links {
                if !target_dir.exists() {
                    return Err(anyhow!(
                        "Cannot link workspace/local package '{pkg_key}': target directory '{}' does not exist",
                        target_dir.display()
                    ));
                }
            }
            for (src, _, _) in &pending_packed_dirs {
                if !src.is_dir() {
                    return Err(anyhow!(
                        "Cannot copy local directory dependency: '{}' does not exist",
                        src.display()
                    ));
                }
            }
            for (checkout_dir, _, pkg_key, is_opt, _) in &pending_git_materializations {
                if !*is_opt && !checkout_dir.is_dir() {
                    return Err(anyhow!(
                        "Cannot materialize git dependency '{pkg_key}': checkout '{}' does not exist",
                        checkout_dir.display()
                    ));
                }
            }
            for rel_dir in &deferred_incremental_removals {
                remove_validated_nm_package(
                    &loc_base_dir,
                    &node_modules_dir,
                    &bin_dir,
                    rel_dir,
                    true,
                );
            }
            for (link_path, target_dir, _) in &pending_links {
                if let Some(parent) = link_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                if link_path.exists() || rnpm_fs::is_junction(link_path).unwrap_or(false) {
                    let _ = rnpm_fs::remove_junction(link_path);
                    if link_path.exists() && !rnpm_fs::is_junction(link_path).unwrap_or(false) {
                        let _ = rnpm_fs::remove_dir_all_safe(link_path);
                    }
                }
                rnpm_fs::junction::create_directory_link(link_path, target_dir).map_err(|e| {
                    anyhow!(
                        "Failed to link workspace package at '{}': {e}",
                        link_path.display()
                    )
                })?;
                packages_installed += 1;
            }
            for (src, full_target, _) in &pending_packed_dirs {
                if full_target.exists() {
                    let _ = rnpm_fs::remove_dir_all_safe(full_target);
                }
                extraction_guard.track_if_new(full_target);
                copy_packed_directory(src, full_target)?;
                packages_installed += 1;
            }
            for (checkout_dir, full_target, pkg_key, is_opt, lock_deps) in
                &pending_git_materializations
            {
                extraction_guard.track_if_new(full_target);
                let t_mat = std::time::Instant::now();
                let mat_opts = self.options.git_materialize_options();
                if let Err(e) = crate::git::materialize_git_dependency_with_options(
                    checkout_dir,
                    full_target,
                    &mat_opts,
                )
                .await
                {
                    if *is_opt {
                        warn!(
                            "Failed to materialize optional git dependency '{}': {e}; skipping",
                            pkg_key
                        );
                        let _ = rnpm_fs::remove_dir_all_safe(full_target);
                        continue;
                    }
                    return Err(e);
                }
                collector.record_phase(Phase::Materialize, t_mat.elapsed());
                packages_installed += 1;
                cache_hits += 1;
                collector.record_cache_hit();
                let pkg_manifest_path = full_target.join("package.json");
                if pkg_manifest_path.exists() {
                    if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                        let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                            || pkg_manifest.scripts.contains_key("install")
                            || pkg_manifest.scripts.contains_key("postinstall");
                        if has_scripts {
                            let deps = lock_deps.clone().unwrap_or_else(|| {
                                pkg_manifest.dependencies.keys().cloned().collect()
                            });
                            lifecycle_nodes.push(LifecyclePackageNode {
                                package_path: pkg_key.clone(),
                                disk_path: full_target.clone(),
                                manifest: pkg_manifest,
                                source: PackageSource::Registry,
                                dependencies: deps,
                                optional: *is_opt,
                            });
                        }
                    }
                }
            }
            removals_and_staged_applied = true;
        }

        let mut used_fast_path = false;
        let mut bin_packages = packages_to_process.clone();
        sort_packages_for_bin_linking(&mut bin_packages);

        if all_direct_materialized {
            // Stats and lifecycle nodes were already recorded above.
        } else if let Some(loaded_packs) = preloaded_warm {
            let t_mat = std::time::Instant::now();
            let mut all_dirs = std::collections::BTreeSet::new();
            all_dirs.insert(rnpm_fs::to_verbatim_path(&node_modules_dir));

            for (pkg_key, _, _, _, _, _) in &remaining_to_materialize {
                let pkg_target = loc_base_dir.join(pkg_key);
                if !(from_scratch && pkg_key.starts_with("node_modules/"))
                    && rnpm_fs::is_junction(&pkg_target).unwrap_or(false)
                {
                    let _ = rnpm_fs::remove_junction(&pkg_target);
                }
                all_dirs.insert(pkg_target.clone());
                if let Some(parent) = pkg_target.parent() {
                    all_dirs.insert(parent.to_path_buf());
                }
            }

            let mut load_success = true;

            if load_success {
                let block_cloning = self.pack_store().is_block_cloning_eligible(&loc_base_dir);
                let t_refs = std::time::Instant::now();
                let mut all_file_refs = Vec::with_capacity(16384);
                let mut all_symlinks = Vec::new();

                'load_files: for (pkg_key, pkg_target, pack) in &loaded_packs {
                    let mut last_parent: Option<PathBuf> = None;
                    for entry in &pack.index.files {
                        let clean_entry_path: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && entry.path.contains('/') {
                                std::borrow::Cow::Owned(entry.path.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(entry.path.as_str())
                            };
                        let full_path = pkg_target.join(clean_entry_path.as_ref());
                        if entry.path.contains('/') {
                            if let Some(parent) = full_path.parent() {
                                if last_parent.as_deref() != Some(parent) {
                                    let p = parent.to_path_buf();
                                    all_dirs.insert(p.clone());
                                    last_parent = Some(p);
                                }
                            }
                        }
                        if let Some(slice) = pack.get_entry_slice(entry) {
                            let source_path = if block_cloning && entry.cas_verified {
                                entry.cas_path.as_deref()
                            } else {
                                None
                            };
                            all_file_refs.push(rnpm_fs::MaterializeFileRef {
                                path: full_path,
                                data: slice,
                                mode: entry.mode,
                                package_id: Some(pkg_key.as_str()),
                                source_path,
                                expected_sha256: entry.sha256.as_deref(),
                                source_verified: block_cloning && entry.cas_verified,
                            });
                        } else {
                            warn!(
                                "Corrupted pack: missing file slice for '{}' in pack '{}'. Falling back to standard extraction.",
                                entry.path, pkg_key
                            );
                            load_success = false;
                            break 'load_files;
                        }
                    }
                    for (link_rel, target_rel) in &pack.index.symlinks {
                        let clean_link: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && link_rel.contains('/') {
                                std::borrow::Cow::Owned(link_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(link_rel.as_str())
                            };
                        let clean_target: std::borrow::Cow<'_, str> =
                            if cfg!(windows) && target_rel.contains('/') {
                                std::borrow::Cow::Owned(target_rel.replace('/', "\\"))
                            } else {
                                std::borrow::Cow::Borrowed(target_rel.as_str())
                            };
                        all_symlinks.push((
                            pkg_target.join(clean_link.as_ref()),
                            pkg_target.join(clean_target.as_ref()),
                        ));
                    }
                }
                if std::env::var_os("RNPM_TIMING_DEBUG").is_some() {
                    eprintln!(
                        "[TIMING_PROFILE] all_file_refs: {:.2}s ({} files)",
                        t_refs.elapsed().as_secs_f64(),
                        all_file_refs.len()
                    );
                }

                if load_success {
                    used_fast_path = true;

                    if !all_file_refs.is_empty() {
                        for (_, pkg_target, _) in &loaded_packs {
                            extraction_guard.track_if_new(pkg_target);
                        }
                        // 1. Precreate all directories breadth-first in a single pass
                        let t_dirs = std::time::Instant::now();
                        let dir_refs: Vec<&Path> = all_dirs.iter().map(|p| p.as_path()).collect();
                        precreate_directories(dir_refs)
                            .map_err(|e| anyhow!("Failed to precreate directories: {e}"))?;
                        if std::env::var_os("RNPM_TIMING_DEBUG").is_some() {
                            eprintln!(
                                "[TIMING_PROFILE] precreate_directories: {:.2}s",
                                t_dirs.elapsed().as_secs_f64()
                            );
                        }

                        // Prepare bin linking and hidden lockfile data to overlap with materialize
                        let ci_tree_packages: Vec<String> = lockfile
                            .packages
                            .keys()
                            .filter(|k| {
                                if k.is_empty() {
                                    return false;
                                }
                                if platform_skipped_packages.contains(*k) {
                                    return false;
                                }
                                if let Some(info) = lockfile.packages.get(*k) {
                                    // Omitted packages are not on disk; npm links no bins for them.
                                    if lockfile_entry_omitted(&self.options, &lockfile, k, info) {
                                        return false;
                                    }
                                    if info.link == Some(true) {
                                        return true;
                                    }
                                }
                                k.contains("node_modules/")
                            })
                            .cloned()
                            .collect();

                        let known_bins = crate::fast_path::build_known_bins_map(&lockfile);
                        let save_hidden_needed =
                            self.options.package_lock_enabled() && !self.options.dry_run;
                        let project_dir_ref = &self.options.project_dir;
                        let lockfile_ref = &lockfile;
                        let loc_base_ref = &loc_base_dir;
                        let bin_dir_ref = &bin_dir;
                        let nm_dir_ref = &node_modules_dir;

                        // Bin shims read script headers, so complete the files
                        // and symlinks before selecting their interpreter.
                        materialize_warm_files(all_file_refs, &ci_writer_cfg)
                            .map_err(|e| anyhow!("{e}"))?;
                        collector.record_phase(Phase::Materialize, t_mat.elapsed());

                        // 3. Recreate symlinks (directories via junctions, files via symlink or copy)
                        rnpm_fs::materialize_package_links(&all_symlinks)
                            .context("Failed to materialize cached package links")?;
                        materialize_deferred_nm_links(
                            &mut deferred_nm_links,
                            &mut packages_installed,
                        )?;
                        let pack_map: HashMap<&str, &rnpm_cache::PackagePack> = loaded_packs
                            .iter()
                            .map(|(k, _, p)| (k.as_str(), p.as_ref()))
                            .collect();
                        if self.options.bin_links {
                            let t_bins = std::time::Instant::now();
                            let mut bin_headers: HashMap<(String, String), &[u8]> =
                                HashMap::with_capacity(known_bins.len() * 2);
                            for (loc, entries) in &known_bins {
                                if let Some(pack) = pack_map.get(loc.as_str()) {
                                    for (_, script_rel) in entries {
                                        let norm_rel = crate::link::norm_bin_rel(script_rel);
                                        if let Some(slice) = pack
                                            .get_file_slice(&norm_rel)
                                            .or_else(|| pack.get_file_slice(script_rel))
                                        {
                                            bin_headers.insert(
                                                (loc.clone(), norm_rel),
                                                &slice[..slice.len().min(512)],
                                            );
                                        }
                                    }
                                }
                            }
                            link_tree_bins_with_headers(
                                ci_tree_packages,
                                Some(&known_bins),
                                loc_base_ref,
                                bin_dir_ref,
                                nm_dir_ref,
                                is_clean_bin_install,
                                None,
                                self.options.force,
                                (!bin_headers.is_empty()).then_some(&bin_headers),
                            )?;
                            collector.record_phase(Phase::Bins, t_bins.elapsed());
                        } else {
                            remove_all_bin_dirs(nm_dir_ref);
                            for member in &workspace_members {
                                let ws_nm = loc_base_ref.join(&member.relative_path).join("node_modules");
                                remove_all_bin_dirs(&ws_nm);
                            }
                            clean_empty_bin_dirs(nm_dir_ref);
                        }
                        if save_hidden_needed {
                            let t_lock = std::time::Instant::now();
                            if self.options.omit_dev || self.options.omit_optional || self.options.omit_peer {
                                lockfile_ref
                                    .save_hidden_with_filter(
                                        project_dir_ref,
                                        true,
                                        |key, info| {
                                            key.is_empty()
                                                || !lockfile_entry_omitted(
                                                    &self.options,
                                                    lockfile_ref,
                                                    key,
                                                    info,
                                                )
                                        },
                                    )
                                    .context("Failed to write hidden lockfile node_modules/.package-lock.json")?;
                            } else {
                                lockfile_ref
                                    .save_hidden(project_dir_ref)
                                    .context("Failed to write hidden lockfile node_modules/.package-lock.json")?;
                            }
                            collector.record_phase(Phase::Lockfile, t_lock.elapsed());
                        }
                    }

                    // 4. Process lifecycle scripts and manifest metadata directly from in-memory pack slices
                    let pack_map: HashMap<&str, &rnpm_cache::PackagePack> = loaded_packs
                        .iter()
                        .map(|(k, _, p)| (k.as_str(), p.as_ref()))
                        .collect();

                    for (
                        pkg_key,
                        resolved_url,
                        _,
                        is_optional,
                        declared_dependencies,
                        has_bins_or_scripts,
                    ) in &bin_packages
                    {
                        if already_materialized_keys.contains(pkg_key) {
                            continue;
                        }
                        let target_path = loc_base_dir.join(pkg_key);
                        let is_top_pkg = is_top_level_nm_pkg(pkg_key);
                        if *has_bins_or_scripts {
                            let mut found_node = None;
                            let mut parsed_from_pack = false;
                            if let Some(pack) = pack_map.get(pkg_key.as_str()) {
                                if let Some(slice) = pack.get_file_slice("package.json") {
                                    if is_top_pkg {
                                        checked_funding_pkgs
                                            .insert(pkg_key.clone(), bytes_has_funding_field(slice));
                                    }
                                    let has_gyp = pack
                                        .index
                                        .files
                                        .iter()
                                        .any(|e| e.path.eq_ignore_ascii_case("binding.gyp"))
                                        || pack
                                            .index
                                            .symlinks
                                            .iter()
                                            .any(|s| s.0.eq_ignore_ascii_case("binding.gyp"));
                                    if let Ok(pkg_manifest) = Manifest::from_slice_readonly(slice) {
                                        parsed_from_pack = true;
                                        let pkg_is_registry =
                                            lockfile.packages.get(pkg_key.as_str()).is_none_or(|p| {
                                                p.link != Some(true)
                                                    && p.resolved
                                                        .as_deref()
                                                        .is_none_or(policy::is_registry_tarball)
                                            });
                                        if !has_gyp
                                            && !manifest_has_warnable_scripts(
                                                &pkg_manifest,
                                                pkg_is_registry,
                                            )
                                        {
                                            no_script_locations.insert(pkg_key.clone());
                                        }
                                        in_memory_manifests
                                            .insert(pkg_key.clone(), pkg_manifest.clone());
                                        found_node = lifecycle_node_for_manifest(
                                            &target_path,
                                            pkg_key,
                                            resolved_url,
                                            declared_dependencies,
                                            *is_optional,
                                            pkg_manifest,
                                        );
                                    }
                                }
                            }
                            if !parsed_from_pack {
                                found_node = process_installed_pkg_manifest_without_bins(
                                    &target_path,
                                    pkg_key,
                                    resolved_url,
                                    declared_dependencies,
                                    *is_optional,
                                );
                            }
                            if let Some(l_node) = found_node {
                                lifecycle_nodes.push(l_node);
                            }
                        } else if let Some(pack) = pack_map.get(pkg_key.as_str()) {
                            let pkg_is_registry = lockfile.packages.get(pkg_key.as_str()).is_none_or(|p| {
                                p.link != Some(true)
                                    && p.resolved.as_deref().is_none_or(policy::is_registry_tarball)
                            });
                            let has_gyp = pack
                                .index
                                .files
                                .iter()
                                .any(|e| e.path.eq_ignore_ascii_case("binding.gyp"))
                                || pack
                                    .index
                                    .symlinks
                                    .iter()
                                    .any(|s| s.0.eq_ignore_ascii_case("binding.gyp"));
                            if let Some(slice) = pack.get_file_slice("package.json") {
                                if is_top_pkg {
                                    checked_funding_pkgs
                                        .insert(pkg_key.clone(), bytes_has_funding_field(slice));
                                }
                                if !has_gyp
                                    && !policy::may_have_install_scripts(slice, pkg_is_registry)
                                {
                                    no_script_locations.insert(pkg_key.clone());
                                }
                            }
                        }
                        packages_installed += 1;
                        cache_hits += 1;
                        collector.record_cache_hit();
                    }
                }
            }
            if !used_fast_path {
                collector.record_phase(Phase::Materialize, t_mat.elapsed());
            }
        }

        if !used_fast_path && !all_direct_materialized {
            for (pkg_key, ..) in &remaining_to_materialize {
                extraction_guard.track_if_new(&loc_base_dir.join(pkg_key));
            }
            let semaphore = Arc::clone(&self.io_semaphore);
            let deferred_inc_set: HashSet<String> = if removals_and_staged_applied {
                HashSet::new()
            } else {
                deferred_incremental_removals.iter().cloned().collect()
            };
            let rem_locs: HashSet<&str> = remaining_to_materialize
                .iter()
                .map(|(k, ..)| k.as_str())
                .collect();
            let needs_ci_waves = !removals_and_staged_applied
                && remaining_to_materialize
                    .iter()
                    .any(|(k, ..)| has_proper_ancestor_in(k, &rem_locs));
            let ci_waves: Vec<Vec<usize>> = if needs_ci_waves {
                let mut by_depth: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
                for (i, (k, ..)) in remaining_to_materialize.iter().enumerate() {
                    by_depth
                        .entry(k.matches("/node_modules/").count())
                        .or_default()
                        .push(i);
                }
                by_depth.into_values().collect()
            } else if remaining_to_materialize.is_empty() {
                Vec::new()
            } else {
                vec![(0..remaining_to_materialize.len()).collect()]
            };

            let mut ci_written_locations: HashSet<String> = HashSet::new();
            let mut first_err: Option<anyhow::Error> = None;

            for wave_indices in ci_waves {
                let wave_written_arc = Arc::new(ci_written_locations.clone());
                let mut join_set = tokio::task::JoinSet::new();

                for idx in wave_indices {
                    let (
                        pkg_key,
                        resolved_url,
                        integrity_str,
                        is_optional,
                        declared_dependencies,
                        has_bins_or_scripts,
                    ) = &remaining_to_materialize[idx];
                    let sem = Arc::clone(&semaphore);
                    let cache = self.cache().clone();
                    let pack_store = self.pack_store_arc();
                    let registry_client = self.registry_client().clone();
                    let project_dir = loc_base_dir.clone();
                    let offline = self.options.offline;
                    let worker_collector = collector.clone();
                    let pkg_writer_cfg = Arc::clone(&ci_writer_cfg);
                    let pkg_key = pkg_key.clone();
                    let resolved_url = resolved_url.clone();
                    let integrity_str = integrity_str.clone();
                    let is_optional = *is_optional;
                    let declared_dependencies = declared_dependencies.clone();
                    let has_bins_or_scripts = *has_bins_or_scripts;
                    let overwriting_existing = deferred_inc_set.contains(&pkg_key);
                    let worker_written_ci = Arc::clone(&wave_written_arc);
                    let cleanup_token = extraction_guard.worker_token();

                    join_set.spawn(async move {
                        let _permit = sem.acquire().await.map_err(|e| anyhow!("{e}"))?;

                        let target_path = project_dir.join(&pkg_key);

                        // 1. Warm CI Pack Store check: if pack exists, materialize directly from pack!
                        if !integrity_str.is_empty() && pack_store.has_package_pack(&integrity_str) {
                            let t_mat = std::time::Instant::now();
                            let target_clone = target_path.clone();
                            let ps_clone = Arc::clone(&pack_store);
                            let integ_clone = integrity_str.clone();
                            let cfg_clone = Arc::clone(&pkg_writer_cfg);
                            let key_clone = pkg_key.clone();
                            let mat_cleanup_token = Arc::clone(&cleanup_token);
                            let mat_written_ci = Arc::clone(&worker_written_ci);

                            let mat_res = tokio::task::spawn_blocking(move || {
                                let _hold_cleanup = mat_cleanup_token;
                                let _mat_span =
                                    tracing::info_span!("materialize", package = %key_clone).entered();
                                if overwriting_existing {
                                    clean_stale_package_dir_preserving(
                                        &target_clone,
                                        &key_clone,
                                        None,
                                        Some(&mat_written_ci),
                                    );
                                } else if rnpm_fs::is_junction(&target_clone).unwrap_or(false) {
                                    let _ = rnpm_fs::remove_junction(&target_clone);
                                }
                                let res = ps_clone.materialize_pack_opt(
                                    &integ_clone,
                                    &target_clone,
                                    Some(&cfg_clone),
                                    true,
                                );
                                drop(_mat_span);
                                res
                            })
                            .await?;
                            worker_collector.record_phase(Phase::Materialize, t_mat.elapsed());

                            match mat_res {
                                Ok(_) => {
                                    let lifecycle_node = if has_bins_or_scripts {
                                        process_installed_pkg_manifest_without_bins(
                                            &target_path,
                                            &pkg_key,
                                            &resolved_url,
                                            &declared_dependencies,
                                            is_optional,
                                        )
                                    } else {
                                        None
                                    };
                                    return Ok(Some((pkg_key, true, lifecycle_node)));
                                }
                            Err(e) => {
                                if e.is_pack_corruption() {
                                    warn!("Warm CI materialize_pack failed for {pkg_key}: {e}. Purging pack and falling back to tarball fetch.");
                                    let _ = pack_store.purge(&integrity_str);
                                    let _ = rnpm_fs::remove_dir_all_safe(&target_path);
                                } else {
                                    return Err(anyhow!(
                                        "Warm CI materialize_pack failed for {pkg_key}: {e}"
                                    ));
                                }
                            }
                        }
                    }

                    // 2. Local archive or registry download
                    let (bytes, was_hit) = if let Some(stripped) = resolved_url.strip_prefix("file:") {
                        let file_path = stripped.trim();
                        if file_path.contains('\0') {
                            return Err(anyhow!(
                                "Resolved file URL contains null bytes: {resolved_url}"
                            ));
                        }
                        let clean_project_dir = path_clean::clean(&project_dir);
                        let candidate_path = if Path::new(file_path).is_absolute() {
                            PathBuf::from(file_path)
                        } else {
                            clean_project_dir.join(file_path)
                        };
                        let clean_file_path = path_clean::clean(&candidate_path);
                        if !clean_file_path.starts_with(&clean_project_dir) {
                            return Err(anyhow!(
                                "Security error: resolved file URL '{}' escapes project directory '{}'",
                                resolved_url,
                                clean_project_dir.display()
                            ));
                        }
                        if let (Ok(canon_proj), Ok(canon_file)) = (
                            clean_project_dir.canonicalize(),
                            clean_file_path.canonicalize(),
                        ) {
                            if !canon_file.starts_with(&canon_proj) {
                                return Err(anyhow!(
                                    "Security error: resolved file path '{}' canonical path '{}' escapes project directory '{}'",
                                    resolved_url,
                                    canon_file.display(),
                                    canon_proj.display()
                                ));
                            }
                        }
                        if !clean_file_path.exists() {
                            if is_optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Archive {} not found",
                                    clean_file_path.display()
                                );
                                return Ok(None);
                            } else {
                                return Err(anyhow!(
                                    "Archive file not found: {}",
                                    clean_file_path.display()
                                ));
                            }
                        }
                        let bytes = std::fs::read(&clean_file_path).with_context(|| {
                            format!(
                                "Failed to read local archive file '{}'",
                                clean_file_path.display()
                            )
                        })?;

                        let expected_integrity: Integrity = integrity_str
                            .parse()
                            .map_err(|e| anyhow!("Invalid integrity hash: {e}"))?;
                        if let Err(e) = expected_integrity.verify(&bytes) {
                            if is_optional {
                                warn!(
                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for local archive {pkg_key}: {e}"
                                );
                                return Ok(None);
                            } else {
                                return Err(anyhow!(
                                    "Integrity verification failed for local archive {pkg_key}: {e}"
                                ));
                            }
                        }
                        (bytes, true)
                    } else {
                        let expected_integrity: Integrity = integrity_str
                            .parse()
                            .map_err(|e| anyhow!("Invalid integrity hash: {e}"))?;

                        let t_fetch = std::time::Instant::now();
                        let fetch_res = match cached_tarball_by_url(&cache, &resolved_url, Some(&expected_integrity)) {
                            CachedTarball::Hit(data) => Ok((data, true)),
                            miss => {
                                if matches!(miss, CachedTarball::Invalid) {
                                    debug!("Cached blob for {pkg_key} failed integrity, purging and re-fetching");
                                    let _ = cache.purge_key(&resolved_url);
                                    if offline {
                                        if is_optional {
                                            return Ok(None);
                                        }
                                        return Err(anyhow!(
                                            "npm error code EINTEGRITY\nnpm error Integrity verification failed for cached package {pkg_key}"
                                        ));
                                    }
                                } else if offline {
                                    if is_optional {
                                        warn!("npm warn optional SKIPPING OPTIONAL DEPENDENCY: Package {pkg_key} not found in local cache (--offline)");
                                        return Ok(None);
                                    }
                                    return Err(anyhow!(
                                        "npm error code ENOTCACHED\nnpm error request to {resolved_url} failed: cache mode is 'only-if-cached' but no cached response is available."
                                    ));
                                }
                                match registry_client.download_tarball_bytes(&resolved_url).await {
                                    Ok(fresh_bytes) => {
                                        if let Err(fresh_err) = expected_integrity.verify(&fresh_bytes) {
                                            if is_optional {
                                                warn!(
                                                    "npm warn optional SKIPPING OPTIONAL DEPENDENCY: Integrity verification failed for {pkg_key}: {fresh_err}"
                                                );
                                                return Ok(None);
                                            } else {
                                                return Err(anyhow!("Integrity verification failed for {pkg_key}: {fresh_err}"));
                                            }
                                        }
                                        let t_sw = std::time::Instant::now();
                                        let _ = cache.put_with_integrity(&resolved_url, &fresh_bytes, Some(&expected_integrity), None);
                                        worker_collector.record_phase(Phase::StoreWrite, t_sw.elapsed());
                                        Ok((fresh_bytes, false))
                                    }
                                    Err(e) => Err(anyhow!("Failed to download tarball from {resolved_url}: {e}")),
                                }
                            }
                        };
                        worker_collector.record_phase(Phase::Fetch, t_fetch.elapsed());

                        match fetch_res {
                            Ok(res) => res,
                            Err(err) => {
                                if is_optional {
                                    warn!("npm warn optional SKIPPING OPTIONAL DEPENDENCY: Failed to fetch {pkg_key}: {err}");
                                    return Ok(None);
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    };

                    // Construct pack in pack store if not present
                    if !integrity_str.is_empty() && !pack_store.has_package_pack(&integrity_str) {
                        let t_sw = std::time::Instant::now();
                        let _ = pack_store.put_package_from_tarball_opt(&integrity_str, &bytes, false);
                        worker_collector.record_phase(Phase::StoreWrite, t_sw.elapsed());
                    }

                    // Materialize via spawn_blocking
                    let target_clone = target_path.clone();
                    let cfg_clone = Arc::clone(&pkg_writer_cfg);
                    let ps_clone = Arc::clone(&pack_store);
                    let integ_clone = integrity_str.clone();
                    let key_clone = pkg_key.clone();
                    let extract_cleanup_token = Arc::clone(&cleanup_token);
                    let extract_written_ci = Arc::clone(&worker_written_ci);

                    let extract_res = tokio::task::spawn_blocking(move || {
                        let _hold_cleanup = extract_cleanup_token;
                        if overwriting_existing {
                            clean_stale_package_dir_preserving(
                                &target_clone,
                                &key_clone,
                                None,
                                Some(&extract_written_ci),
                            );
                        } else if rnpm_fs::is_junction(&target_clone).unwrap_or(false) {
                            let _ = rnpm_fs::remove_junction(&target_clone);
                        }
                        if !integ_clone.is_empty() && ps_clone.has_package_pack(&integ_clone) {
                            match ps_clone.materialize_pack(&integ_clone, &target_clone, Some(&cfg_clone)) {
                                Ok(sum) => Ok(sum),
                                Err(e) => {
                                    if e.is_pack_corruption() {
                                        warn!("materialize_pack failed: {e}, purging pack and falling back to tarball extraction");
                                        let _ = ps_clone.purge(&integ_clone);
                                        let _ = rnpm_fs::remove_dir_all_safe(&target_clone);
                                        extract_tarball_direct(Cursor::new(&bytes), &target_clone, None, Some(&cfg_clone))
                                            .map_err(|e| anyhow!("{e}"))
                                    } else {
                                        Err(anyhow!("Failed to materialize package {key_clone}: {e}"))
                                    }
                                }
                            }
                        } else {
                            extract_tarball_direct(Cursor::new(&bytes), &target_clone, None, Some(&cfg_clone))
                                .map_err(|e| anyhow!("{e}"))
                        }
                    }).await??;

                    worker_collector.record_phase(Phase::Materialize, extract_res.materialize_duration);
                    worker_collector.record_phase(Phase::Inflate, extract_res.inflate_duration);

                    let lifecycle_node = if has_bins_or_scripts {
                        process_installed_pkg_manifest_without_bins(
                            &target_path,
                            &pkg_key,
                            &resolved_url,
                            &declared_dependencies,
                            is_optional,
                        )
                    } else {
                        None
                    };

                    Ok(Some((pkg_key, was_hit, lifecycle_node)))
                });
            }

                while let Some(join_res) = join_set.join_next().await {
                    match join_res {
                        Ok(Ok(Some((written_key, was_hit, lifecycle_node)))) => {
                            ci_written_locations.insert(written_key);
                            if was_hit {
                                cache_hits += 1;
                                collector.record_cache_hit();
                            } else {
                                cache_misses += 1;
                                collector.record_cache_miss();
                            }
                            packages_installed += 1;
                            if let Some(l_node) = lifecycle_node {
                                lifecycle_nodes.push(l_node);
                            }
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(e)) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(anyhow!("CI reification worker panicked: {e}"));
                            }
                        }
                    }
                }
                if first_err.is_some() {
                    break;
                }
            }
            if let Some(e) = first_err {
                return Err(e);
            }

            // S5 + S15: Fallback fetches have all succeeded; now safely remove remaining
            // extraneous packages and apply any staged links, packed dirs, or git checkouts.
            if !removals_and_staged_applied {
                let fallback_written: HashSet<&str> = remaining_to_materialize
                    .iter()
                    .map(|(k, ..)| k.as_str())
                    .collect();
                for rel_dir in &deferred_incremental_removals {
                    if fallback_written.contains(rel_dir.as_str()) {
                        continue;
                    }
                    remove_validated_nm_package(
                        &loc_base_dir,
                        &node_modules_dir,
                        &bin_dir,
                        rel_dir,
                        true,
                    );
                }
                for (link_path, target_dir, _) in &pending_links {
                    if let Some(parent) = link_path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    if link_path.exists() || rnpm_fs::is_junction(link_path).unwrap_or(false) {
                        let _ = rnpm_fs::remove_junction(link_path);
                        if link_path.exists() && !rnpm_fs::is_junction(link_path).unwrap_or(false)
                        {
                            let _ = rnpm_fs::remove_dir_all_safe(link_path);
                        }
                    }
                    rnpm_fs::junction::create_directory_link(link_path, target_dir).map_err(
                        |e| {
                            anyhow!(
                                "Failed to link workspace package at '{}': {e}",
                                link_path.display()
                            )
                        },
                    )?;
                    packages_installed += 1;
                }
                for (src, full_target, _) in &pending_packed_dirs {
                    if full_target.exists() {
                        let _ = rnpm_fs::remove_dir_all_safe(full_target);
                    }
                    extraction_guard.track_if_new(full_target);
                    copy_packed_directory(src, full_target)?;
                    packages_installed += 1;
                }
                for (checkout_dir, full_target, pkg_key, is_opt, lock_deps) in
                    &pending_git_materializations
                {
                    extraction_guard.track_if_new(full_target);
                    let t_mat = std::time::Instant::now();
                    let mat_opts = self.options.git_materialize_options();
                    if let Err(e) = crate::git::materialize_git_dependency_with_options(
                        checkout_dir,
                        full_target,
                        &mat_opts,
                    )
                    .await
                    {
                        if *is_opt {
                            warn!(
                                "Failed to materialize optional git dependency '{}': {e}; skipping",
                                pkg_key
                            );
                            let _ = rnpm_fs::remove_dir_all_safe(full_target);
                            continue;
                        }
                        return Err(e);
                    }
                    collector.record_phase(Phase::Materialize, t_mat.elapsed());
                    packages_installed += 1;
                    cache_hits += 1;
                    collector.record_cache_hit();
                    let pkg_manifest_path = full_target.join("package.json");
                    if pkg_manifest_path.exists() {
                        if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                            let has_scripts = pkg_manifest.scripts.contains_key("preinstall")
                                || pkg_manifest.scripts.contains_key("install")
                                || pkg_manifest.scripts.contains_key("postinstall");
                            if has_scripts {
                                let deps = lock_deps.clone().unwrap_or_else(|| {
                                    pkg_manifest.dependencies.keys().cloned().collect()
                                });
                                lifecycle_nodes.push(LifecyclePackageNode {
                                    package_path: pkg_key.clone(),
                                    disk_path: full_target.clone(),
                                    manifest: pkg_manifest,
                                    source: PackageSource::Registry,
                                    dependencies: deps,
                                    optional: *is_opt,
                                });
                            }
                        }
                    }
                }
            }
        }
        materialize_deferred_nm_links(&mut deferred_nm_links, &mut packages_installed)?;
        extraction_guard.disarm();

        if !used_fast_path
            && !all_direct_materialized
            && missing_packs.is_empty()
            && self.pack_store().is_block_cloning_eligible(&loc_base_dir)
        {
            let cas_pkgs: Vec<(String, String)> = packages_to_process
                .iter()
                .filter(|(_, _, integrity_str, _, _, _)| !integrity_str.is_empty())
                .map(|(pkg_key, _, integrity_str, _, _, _)| {
                    (pkg_key.clone(), integrity_str.clone())
                })
                .collect();
            spawn_populate_cas_from_installed(
                self.pack_store_arc(),
                loc_base_dir.clone(),
                cas_pkgs,
            );
        }

        if !used_fast_path {
            // Link all package bins across the tree in shallowest-first order with first-writer-wins
            // per .bin directory in this run, overwriting shims and cleaning up stale ones.
            let ci_tree_packages: Vec<String> = lockfile
                .packages
                .keys()
                .filter(|k| {
                    if k.is_empty() {
                        return false;
                    }
                    if platform_skipped_packages.contains(*k) {
                        return false;
                    }
                    if let Some(info) = lockfile.packages.get(*k) {
                        // Omitted packages are not on disk; npm links no bins for them.
                        if lockfile_entry_omitted(&self.options, &lockfile, k, info) {
                            return false;
                        }
                        if info.link == Some(true) {
                            return true;
                        }
                    }
                    // Includes packages nested under a workspace member.
                    k.contains("node_modules/")
                })
                .cloned()
                .collect();

            let known_bins = crate::fast_path::build_known_bins_map(&lockfile);

            if self.options.bin_links {
                let t_bin_link = std::time::Instant::now();
                let bin_header_refs: HashMap<(String, String), &[u8]> = fused_bin_headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_slice()))
                    .collect();
                link_tree_bins_with_headers(
                    ci_tree_packages,
                    Some(&known_bins),
                    &loc_base_dir,
                    &bin_dir,
                    &node_modules_dir,
                    is_clean_bin_install,
                    Some(&collector),
                    self.options.force,
                    (!bin_header_refs.is_empty()).then_some(&bin_header_refs),
                )?;
                if std::env::var_os("RNPM_TIMING_DEBUG").is_some() {
                    eprintln!(
                        "[TIMING_PROFILE] bin link finished: {:.1} ms",
                        t_bin_link.elapsed().as_secs_f64() * 1000.0
                    );
                }
            } else {
                remove_all_bin_dirs(&node_modules_dir);
                for member in &workspace_members {
                    let ws_nm = loc_base_dir.join(&member.relative_path).join("node_modules");
                    remove_all_bin_dirs(&ws_nm);
                }
            }
        }
        // As with install, complete dependency builds and save the actual tree
        // before root hooks can fail.
        let lifecycle_opts = if !self.options.ignore_scripts {
            let _life_guard = collector.enter_phase(Phase::Lifecycle);
            let lifecycle_opts = self.lifecycle_options();
            let lifecycle_nodes = policy::apply_script_policy(
                lifecycle_nodes,
                &lockfile,
                &self.options.project_dir,
                &self.script_policy,
            )?;
            self.run_lifecycle_hooks(rnpm_lifecycle::execute_dependency_hooks(&lifecycle_nodes, &lifecycle_opts)).await?;
            Some(lifecycle_opts)
        } else {
            None
        };

        if !self.options.bin_links {
            clean_empty_bin_dirs(&node_modules_dir);
        } else {
            let root_bin = node_modules_dir.join(".bin");
            if let Ok(mut bin_entries) = std::fs::read_dir(&root_bin) {
                if bin_entries.next().is_none() {
                    let _ = std::fs::remove_dir(&root_bin);
                }
            }
        }

        let pending_pack_tasks = deferred_pack_tasks.take();
        if !pending_pack_tasks.is_empty() {
            finish_pack_tasks(pending_pack_tasks).await?;
            // Fill CAS by copying from node_modules on 16 threads for cold installs (offloaded if eligible)
            if missing_packs.is_empty()
                && self.pack_store().is_block_cloning_eligible(&loc_base_dir)
            {
                let cas_pkgs: Vec<(String, String)> = packages_to_process
                    .iter()
                    .filter(|(_, _, integrity_str, _, _, _)| !integrity_str.is_empty())
                    .map(|(pkg_key, _, integrity_str, _, _, _)| {
                        (pkg_key.clone(), integrity_str.clone())
                    })
                    .collect();
                spawn_populate_cas_from_installed(
                    self.pack_store_arc(),
                    loc_base_dir.clone(),
                    cas_pkgs,
                );
            }
        }

        // Persist hidden lockfile to node_modules/.package-lock.json unless package-lock is disabled
        let has_packages = lockfile.packages.keys().any(|k| !k.is_empty());
        if !used_fast_path
            && self.options.package_lock_enabled()
            && !self.options.dry_run
            && has_packages
        {
            let _lock_guard = collector.enter_phase(Phase::Lockfile);
            retain_not_omitted(&self.options, &mut lockfile);
            lockfile.packages.retain(|_, pkg| !pkg.is_extraneous());
            lockfile
                .save_hidden(&self.options.project_dir)
                .context("Failed to save hidden package-lock.json")?;
        }

        let ws_paths: HashSet<String> = workspace_members
            .iter()
            .map(|m| m.relative_path.clone())
            .collect();
        // When `used_fast_path` was taken in `ci()`, `retain_not_omitted` was not applied to
        // `lockfile`; fall back to `.package-lock.json` for `has_script_warnings` if omit flags are active.
        let lockfile_is_omit_filtered = !used_fast_path
            || (!self.options.omit_dev && !self.options.omit_optional && !self.options.omit_peer);
        let has_peer_warnings = reify_report
            .as_ref()
            .is_some_and(|r| !r.peer_warnings.is_empty());
        let will_write_stamp = !self.options.dry_run
            && !self.options.package_lock_only
            && !self.options.is_global
            && !has_peer_warnings
            && lockfile_is_omit_filtered
            && fast_path::is_pre_installer_eligible(&self.options);
        let has_script_warnings = self.check_and_warn_unreviewed_scripts_with_hints(
            &lockfile,
            &self.options.project_dir,
            &ws_paths,
            (!in_memory_manifests.is_empty()).then_some(&in_memory_manifests),
            (!no_script_locations.is_empty()).then_some(&no_script_locations),
            will_write_stamp,
        );
        if let Some(opts) = lifecycle_opts {
            let _life_guard = collector.enter_phase(Phase::Lifecycle);
            if root_has_install_hooks(&manifest) {
                self.run_lifecycle_hooks(rnpm_lifecycle::execute_root_hooks(&manifest, &opts))
                    .await?;
            }
        }

        let computed_funding_count = if (used_fast_path
            || !missing_pack_results.is_empty()
            || !checked_funding_pkgs.is_empty())
            && !self.options.is_global
        {
            Some(compute_top_level_funding_count(
                &self.options,
                &lockfile,
                &loc_base_dir,
                Some(&platform_skipped_packages),
                &checked_funding_pkgs,
                &in_memory_manifests,
            ))
        } else {
            None
        };
        let cached_script_locs: Option<Vec<String>> = if (used_fast_path || !missing_pack_results.is_empty()) && !self.options.is_global {
            Some(
                lockfile
                    .packages
                    .keys()
                    .filter(|k| !k.is_empty() && !no_script_locations.contains(k.as_str()))
                    .cloned()
                    .collect(),
            )
        } else {
            None
        };

        if !self.options.dry_run && !self.options.package_lock_only {
            let root_bytes_opt = std::fs::read(&manifest_path).ok();
            let preloaded_root = root_bytes_opt.as_deref().map(|b| (b, &manifest));
            let preloaded_lock = Some((lockfile_path.as_path(), lockfile_str.as_bytes()));
            if let Ok(fingerprint) = fast_path::compute_project_fingerprint_with_inputs(
                &self.options.project_dir,
                &self.options,
                preloaded_root,
                preloaded_lock,
            ) {
                let stored = format_stored_fingerprint(
                    &fingerprint,
                    computed_funding_count,
                    cached_script_locs.as_deref(),
                );
                let _ = self
                    .cache()
                    .set_project_fingerprint(&self.options.project_dir, &stored);
            }
            if !has_peer_warnings && !self.options.is_global {
                let _ = fast_path::write_fast_path_stamp_with_inputs(
                    &self.options.project_dir,
                    &self.options,
                    preloaded_root,
                    Some(&lockfile),
                    true,
                    preloaded_lock,
                    computed_funding_count,
                    lockfile_is_omit_filtered.then_some(has_script_warnings),
                    Some(false),
                );
            }
        }

        remove_node_modules_if_empty(&node_modules_dir);
        self.last_lockfile = Some(lockfile);

        Ok(InstallSummary {
            reify: reify_report,
            packages_installed,
            cache_hits,
            cache_misses,
            lockfile_path,
            timing: Some(self.finish_timing(&collector)),
            funding_count: computed_funding_count,
        })
    }

    /// Fill lockfile metadata that the abbreviated install packument omits.
    /// Requests are deduplicated and run concurrently; offline installs keep
    /// the metadata already available in the lockfile/cache.
    async fn enrich_lockfile_from_registry(&mut self, lockfile: &mut LockfileV3) -> Result<()> {
        let empty = HashSet::new();
        self.enrich_lockfile_from_registry_skipping(lockfile, &empty)
            .await
    }

    async fn enrich_lockfile_from_registry_skipping(
        &mut self,
        lockfile: &mut LockfileV3,
        already_full_names: &HashSet<String>,
    ) -> Result<()> {
        if self.options.offline {
            return Ok(());
        }

        let mut names = std::collections::BTreeSet::new();
        for (location, package) in &lockfile.packages {
            if location.is_empty()
                || package.link == Some(true)
                || !is_node_modules_package_path(location)
            {
                continue;
            }
            let is_linux_package = package
                .os
                .as_ref()
                .map(|os_list| os_list.iter().any(|os| os == "linux"))
                .unwrap_or(false);
            let needs_license = package.license.is_none();
            let needs_libc = is_linux_package && package.libc.is_none();
            if !needs_license && !needs_libc {
                continue;
            }
            let name = package.name.clone().or_else(|| {
                location.strip_prefix("node_modules/").map(|leaf| {
                    leaf.rsplit("/node_modules/")
                        .next()
                        .unwrap_or(leaf)
                        .to_string()
                })
            });
            if let Some(name) = name {
                if !already_full_names.contains(&name) {
                    names.insert(name);
                }
            }
        }

        if names.is_empty() {
            return Ok(());
        }

        #[derive(serde::Deserialize, Default)]
        struct MinimalEnrichVersion {
            #[serde(default)]
            license: Option<serde_json::Value>,
            #[serde(default)]
            libc: Option<serde_json::Value>,
            #[serde(default)]
            workspaces: Option<serde_json::Value>,
        }
        #[derive(serde::Deserialize, Default)]
        struct MinimalEnrichPackument {
            #[serde(default)]
            versions: HashMap<String, MinimalEnrichVersion>,
        }

        let npm_cacache_path = std::env::var("LOCALAPPDATA").ok().map(|l| {
            std::path::PathBuf::from(l)
                .join("npm-cache")
                .join("_cacache")
        });
        let npm_cacache = npm_cacache_path
            .as_ref()
            .filter(|p| p.exists())
            .and_then(|p| rnpm_cache::Cache::new(p).ok());

        let work_items: Vec<(String, String, bool)> = names
            .into_iter()
            .map(|name| {
                let reg_url = self
                    .registry_client()
                    .registry_for_package(&name)
                    .as_str()
                    .to_string();
                let need_meta = !self.metadata_cache.contains_key(&name);
                (name, reg_url, need_meta)
            })
            .collect();

        let cache_ref = self.cache();
        let npm_cacache_ref = npm_cacache.as_ref();
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        type EnrichEntry = (
            String,
            Option<MinimalEnrichPackument>,
            Option<AbbreviatedPackageMetadata>,
        );
        let parsed_results: std::sync::Mutex<Vec<EnrichEntry>> =
            std::sync::Mutex::new(Vec::with_capacity(work_items.len()));

        let workers = work_items.len().clamp(1, 8);
        rnpm_fs::run_parallel(workers, &|| {
            let mut local = Vec::new();
            loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= work_items.len() {
                    break;
                }
                let (name, registry_url, need_meta) = &work_items[idx];
                let encoded_name = rnpm_registry::encode_package_name(name);
                let base_reg = registry_url.trim_end_matches('/');
                let full_url_enc = format!("{base_reg}/{encoded_name}");
                let cacache_key_enc = format!("make-fetch-happen:request-cache:{full_url_enc}");
                let full_url_raw = format!("{base_reg}/{name}");
                let cacache_key_raw = format!("make-fetch-happen:request-cache:{full_url_raw}");

                let cached_bytes = cache_ref
                    .get(&cacache_key_enc)
                    .ok()
                    .flatten()
                    .or_else(|| cache_ref.get(&cacache_key_raw).ok().flatten())
                    .or_else(|| cache_ref.get(&full_url_enc).ok().flatten())
                    .or_else(|| cache_ref.get(&full_url_raw).ok().flatten())
                    .or_else(|| {
                        npm_cacache_ref.and_then(|c| {
                            c.get(&cacache_key_enc)
                                .ok()
                                .flatten()
                                .or_else(|| c.get(&cacache_key_raw).ok().flatten())
                                .or_else(|| c.get(&full_url_enc).ok().flatten())
                                .or_else(|| c.get(&full_url_raw).ok().flatten())
                        })
                    })
                    .or_else(|| {
                        cache_ref
                            .get_packument_with_accept(
                                registry_url,
                                name,
                                Some(INSTALL_PACKUMENT_ACCEPT),
                            )
                            .ok()
                            .flatten()
                            .or_else(|| {
                                cache_ref.get_packument(registry_url, name).ok().flatten()
                            })
                    })
                    .map(|(_entry, bytes)| bytes);

                let mut minimal = None;
                let mut abbr = None;
                if let Some(bytes) = cached_bytes {
                    minimal = serde_json::from_slice::<MinimalEnrichPackument>(&bytes).ok();
                    if *need_meta {
                        abbr = serde_json::from_slice::<AbbreviatedPackageMetadata>(&bytes).ok();
                    }
                }
                if minimal.is_none() {
                    if let Some(c) = npm_cacache_ref {
                        if let Some((_, full_bytes)) = c
                            .get(&cacache_key_enc)
                            .ok()
                            .flatten()
                            .or_else(|| c.get(&cacache_key_raw).ok().flatten())
                        {
                            minimal =
                                serde_json::from_slice::<MinimalEnrichPackument>(&full_bytes).ok();
                        }
                    }
                }
                if minimal.is_some() || abbr.is_some() {
                    local.push((name.clone(), minimal, abbr));
                }
            }
            if !local.is_empty() {
                parsed_results
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .extend(local);
            }
        });

        let mut full_packument_cache: HashMap<String, MinimalEnrichPackument> = HashMap::new();
        for (name, minimal, abbr) in parsed_results
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
        {
            if let Some(m) = minimal {
                full_packument_cache.insert(name.clone(), m);
            }
            if let Some(a) = abbr {
                self.metadata_cache.entry(name).or_insert(a);
            }
        }

        for (location, package) in &mut lockfile.packages {
            if location.is_empty() {
                continue;
            }
            let Some(name) = package.name.clone().or_else(|| {
                location.strip_prefix("node_modules/").map(|leaf| {
                    leaf.rsplit("/node_modules/")
                        .next()
                        .unwrap_or(leaf)
                        .to_string()
                })
            }) else {
                continue;
            };
            let Some(version) = package.version.as_deref() else {
                continue;
            };

            // 1. Try filling license, libc, and workspaces from cached minimal packument
            if let Some(packument) = full_packument_cache.get(&name) {
                if let Some(ver_val) = packument.versions.get(version) {
                    // arborist pkgMetaKeys records a non-empty `workspaces`.
                    if !package.extra.contains_key("workspaces") {
                        if let Some(ws) = ver_val.workspaces.as_ref().filter(|ws| {
                            ws.as_array().map_or(
                                ws.is_object() && ws.as_object().is_some_and(|o| !o.is_empty()),
                                |a| !a.is_empty(),
                            )
                        }) {
                            package.extra.insert("workspaces".to_string(), ws.clone());
                        }
                    }
                    if package.license.is_none() {
                        if let Some(lic) = ver_val.license.as_ref().and_then(|l| l.as_str()) {
                            package.license = Some(lic.to_string());
                        } else if let Some(lic_obj) =
                            ver_val.license.as_ref().and_then(|l| l.as_object())
                        {
                            if let Some(t) = lic_obj.get("type").and_then(|t| t.as_str()) {
                                package.license = Some(t.to_string());
                            }
                        }
                    }
                    if package.libc.is_none() {
                        if let Some(libc_val) = ver_val.libc.as_ref() {
                            if let Some(s) = libc_val.as_str() {
                                package.libc = Some(s.to_string().into());
                            } else if let Some(arr) = libc_val.as_array() {
                                let list: Vec<String> = arr
                                    .iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect();
                                if !list.is_empty() {
                                    package.libc = Some(list.into());
                                }
                            }
                        }
                    }
                }
            }

            let Some(metadata) = self.metadata_cache.get(&name) else {
                continue;
            };
            let Some(version_meta) = metadata.versions.get(version) else {
                continue;
            };

            if package.license.is_none() {
                package.license = version_meta.license.clone();
            }
            if package.engines.is_none() && !version_meta.engines.is_empty() {
                package.engines = Some(rnpm_lockfile::PackageEngines::Map(
                    version_meta
                        .engines
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect(),
                ));
            }
            if package.os.is_none() && !version_meta.os.is_empty() {
                package.os = Some(version_meta.os.clone());
            }
            if package.cpu.is_none() && !version_meta.cpu.is_empty() {
                package.cpu = Some(version_meta.cpu.clone());
            }
            if package.libc.is_none() && !version_meta.libc.is_empty() {
                package.libc = Some(version_meta.libc.clone());
            }
            for key in ["funding", "deprecated"] {
                if let Some(value) = version_meta.extra.get(key) {
                    if key == "deprecated"
                        && (value == &serde_json::Value::Bool(false)
                            || value.is_null()
                            || value == "")
                    {
                        continue;
                    }
                    let value = if key == "funding" && value.is_string() {
                        serde_json::json!({ "url": value })
                    } else {
                        value.clone()
                    };
                    package.extra.insert(key.to_string(), value);
                }
            }
        }

        Ok(())
    }

    async fn populate_custom_target_metadata(
        &self,
        manifest: &Manifest,
        cache: &Arc<std::sync::Mutex<HashMap<String, PackageMetadata>>>,
        root_declared: &Arc<HashSet<String>>,
        is_root_pass: bool,
    ) -> Result<()> {
        let mut all_deps = Vec::new();
        for (name, spec) in &manifest.dependencies {
            all_deps.push((name, spec));
        }
        for (name, spec) in &manifest.dev_dependencies {
            all_deps.push((name, spec));
        }
        for (name, spec) in &manifest.optional_dependencies {
            all_deps.push((name, spec));
        }
        for (name, spec) in &manifest.peer_dependencies {
            all_deps.push((name, spec));
        }

        for (name, spec) in all_deps {
            if let Ok(locked) = cache.lock() {
                if locked.contains_key(name) {
                    continue;
                }
            }

            let parsed = match PackageTarget::parse(spec) {
                Ok(p) => p,
                Err(_) => continue,
            };

            let is_root = if self.options.force_non_root_policy {
                false
            } else {
                is_root_pass
            };

            let effective_target = match &parsed {
                PackageTarget::Alias { target, .. } => target.as_ref(),
                t => t,
            };

            let git_target_opt = match effective_target {
                PackageTarget::Git { .. } => Some(effective_target.clone()),
                _ => None,
            };

            let is_optional = manifest.optional_dependencies.contains_key(name);
            if let Some(git_target) = git_target_opt {
                if let Err(e) = policy::check_source_gate(&self.source_policy, policy::SourceKind::Git, is_root) {
                    if is_optional {
                        warn!("Skipping optional git dependency '{name}': {e}");
                        continue;
                    }
                    return Err(e);
                }
                let git_fetcher = crate::git::GitFetcher::new(self.cache().root());
                let resolved = match git_fetcher
                    .resolve_git_dependency(&git_target, self.options.offline)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        if is_optional {
                            warn!("Failed to resolve optional git dependency '{name}': {e}; continuing without it");
                            continue;
                        }
                        return Err(e);
                    }
                };

                let m = resolved.manifest;
                let version = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());

                let bin = m.bin.as_ref().map(|b| match b {
                    rnpm_core::manifest::PackageBin::Single(s) => {
                        rnpm_lockfile::PackageBin::Single(s.clone())
                    }
                    rnpm_core::manifest::PackageBin::Map(map) => {
                        rnpm_lockfile::PackageBin::Map(map.clone())
                    }
                });

                let ver_meta = PackageVersionMetadata {
                    name: name.clone(),
                    version: version.clone(),
                    dist_tarball: Some(resolved.resolved_url.clone()),
                    dist_integrity: None,
                    dependencies: m.dependencies.clone(),
                    dependency_order: m.dependencies.keys().cloned().collect(),
                    dev_dependencies: m.dev_dependencies.clone(),
                    peer_dependencies: m.peer_dependencies.clone(),
                    peer_dependencies_meta: m.peer_dependencies_meta.clone(),
                    optional_dependencies: m.optional_dependencies.clone(),
                    os: m.os.clone(),
                    cpu: m.cpu.clone(),
                    libc: m.libc.clone(),
                    bin,
                    license: m
                        .extra
                        .get("license")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    engines: m.engines.clone(),
                    has_install_script: m.scripts.contains_key("install")
                        || m.scripts.contains_key("postinstall")
                        || m.scripts.contains_key("preinstall"),
                    deprecated: None,
                    extra: m.extra.clone(),
                };

                let meta = if let Ok(locked) = cache.lock() {
                    locked.get(name).cloned()
                } else {
                    None
                };

                let mut pkg_meta = meta.unwrap_or_else(|| PackageMetadata {
                    name: name.clone(),
                    dist_tags: BTreeMap::new(),
                    versions: BTreeMap::new(),
                });

                pkg_meta.versions.insert(version.clone(), ver_meta);
                if pkg_meta.dist_tags.is_empty() {
                    pkg_meta
                        .dist_tags
                        .insert("latest".to_string(), version.clone());
                }

                if let Ok(mut locked) = cache.lock() {
                    locked.insert(name.clone(), pkg_meta);
                }

                Box::pin(self.populate_custom_target_metadata(&m, cache, root_declared, false)).await?;
                continue;
            }

            match effective_target {
                PackageTarget::File(ref rel_path) => {
                    let file_spec_clean = spec.strip_prefix("file:").unwrap_or(spec).trim();
                    let abs_path = if rel_path.is_absolute() {
                        rel_path.clone()
                    } else {
                        self.options.project_dir.join(rel_path)
                    };

                    let is_archive = file_spec_clean.ends_with(".tgz")
                        || file_spec_clean.ends_with(".tar.gz")
                        || file_spec_clean.ends_with(".tar")
                        || (abs_path.exists() && abs_path.is_file());

                    if is_archive {
                        policy::check_source_gate(&self.source_policy, policy::SourceKind::File, is_root)?;
                        if abs_path.exists() {
                            if let Ok(archive_bytes) = std::fs::read(&abs_path) {
                                let integrity = Integrity::from_bytes(
                                    &archive_bytes,
                                    rnpm_core::integrity::Algorithm::Sha512,
                                )
                                .to_string();

                                let m =
                                    inspect_manifest_from_tarball(&archive_bytes).unwrap_or_default();
                                let version = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());
                                let posix_rel = rnpm_core::to_posix_path(file_spec_clean);
                                let resolved_url = format!("file:{posix_rel}");

                                let bin = m.bin.as_ref().map(|b| match b {
                                    rnpm_core::manifest::PackageBin::Single(s) => {
                                        rnpm_lockfile::PackageBin::Single(s.clone())
                                    }
                                    rnpm_core::manifest::PackageBin::Map(map) => {
                                        rnpm_lockfile::PackageBin::Map(map.clone())
                                    }
                                });

                                let ver_meta = PackageVersionMetadata {
                                    name: name.clone(),
                                    version: version.clone(),
                                    dist_tarball: Some(resolved_url),
                                    dist_integrity: Some(integrity),
                                    dependencies: m.dependencies.clone(),
                                    dependency_order: m.dependencies.keys().cloned().collect(),
                                    dev_dependencies: m.dev_dependencies.clone(),
                                    peer_dependencies: m.peer_dependencies.clone(),
                                    peer_dependencies_meta: m.peer_dependencies_meta.clone(),
                                    optional_dependencies: m.optional_dependencies.clone(),
                                    os: m.os.clone(),
                                    cpu: m.cpu.clone(),
                                    libc: m.libc.clone(),
                                    bin,
                                    license: m
                                        .extra
                                        .get("license")
                                        .and_then(|v| v.as_str())
                                        .map(str::to_owned),
                                    engines: m.engines.clone(),
                                    has_install_script: m.scripts.contains_key("install")
                                        || m.scripts.contains_key("postinstall")
                                        || m.scripts.contains_key("preinstall"),
                                    deprecated: None,
                                    extra: m.extra.clone(),
                                };

                                let meta = if let Ok(locked) = cache.lock() {
                                    locked.get(name).cloned()
                                } else {
                                    None
                                };

                                let mut pkg_meta = meta.unwrap_or_else(|| PackageMetadata {
                                    name: name.clone(),
                                    dist_tags: BTreeMap::new(),
                                    versions: BTreeMap::new(),
                                });

                                pkg_meta.versions.insert(version.clone(), ver_meta);
                                if pkg_meta.dist_tags.is_empty() {
                                    pkg_meta
                                        .dist_tags
                                        .insert("latest".to_string(), version.clone());
                                }

                                if let Ok(mut locked) = cache.lock() {
                                    locked.insert(name.clone(), pkg_meta);
                                }

                                Box::pin(self.populate_custom_target_metadata(&m, cache, root_declared, false)).await?;
                            }
                        }
                    } else {
                        policy::check_source_gate(&self.source_policy, policy::SourceKind::Directory, is_root)?;
                        let manifest_path = abs_path.join("package.json");
                        let m = if manifest_path.exists() {
                            Manifest::from_file(&manifest_path).unwrap_or_default()
                        } else {
                            Manifest::default()
                        };

                        let version = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());
                        let posix_rel = rnpm_core::to_posix_path(file_spec_clean);
                        let resolved_url = format!("file:{posix_rel}");

                        let bin = m.bin.as_ref().map(|b| match b {
                            rnpm_core::manifest::PackageBin::Single(s) => {
                                rnpm_lockfile::PackageBin::Single(s.clone())
                            }
                            rnpm_core::manifest::PackageBin::Map(map) => {
                                rnpm_lockfile::PackageBin::Map(map.clone())
                            }
                        });

                        let ver_meta = PackageVersionMetadata {
                            name: name.clone(),
                            version: version.clone(),
                            dist_tarball: Some(resolved_url),
                            dist_integrity: None,
                            dependencies: m.dependencies.clone(),
                            dependency_order: m.dependencies.keys().cloned().collect(),
                            dev_dependencies: m.dev_dependencies.clone(),
                            peer_dependencies: m.peer_dependencies.clone(),
                            peer_dependencies_meta: m.peer_dependencies_meta.clone(),
                            optional_dependencies: m.optional_dependencies.clone(),
                            os: m.os.clone(),
                            cpu: m.cpu.clone(),
                            libc: m.libc.clone(),
                            bin,
                            license: m
                                .extra
                                .get("license")
                                .and_then(|v| v.as_str())
                                .map(str::to_owned),
                            engines: m.engines.clone(),
                            has_install_script: m.scripts.contains_key("install")
                                || m.scripts.contains_key("postinstall")
                                || m.scripts.contains_key("preinstall"),
                            deprecated: None,
                            extra: m.extra.clone(),
                        };

                        let meta = if let Ok(locked) = cache.lock() {
                            locked.get(name).cloned()
                        } else {
                            None
                        };

                        let mut pkg_meta = meta.unwrap_or_else(|| PackageMetadata {
                            name: name.clone(),
                            dist_tags: BTreeMap::new(),
                            versions: BTreeMap::new(),
                        });

                        pkg_meta.versions.insert(version.clone(), ver_meta);
                        if pkg_meta.dist_tags.is_empty() {
                            pkg_meta
                                .dist_tags
                                .insert("latest".to_string(), version.clone());
                        }

                        if let Ok(mut locked) = cache.lock() {
                            locked.insert(name.clone(), pkg_meta);
                        }

                        Box::pin(self.populate_custom_target_metadata(&m, cache, root_declared, false)).await?;
                    }
                }
                PackageTarget::Url(ref url) => {
                    let kind = policy::SourceKind::Remote;
                    policy::check_source_gate(&self.source_policy, kind, is_root)?;

                    let url_str = url.as_str();
                    let archive_bytes_res = if self.options.offline {
                        if let Ok(Some((_entry, data))) = self.cache().get(url_str) {
                            Ok(data)
                        } else {
                            return Err(anyhow!(
                                "npm error code ENOTCACHED\nnpm error request to {url_str} failed: cache mode is 'only-if-cached' but no cached response is available."
                            ));
                        }
                    } else if self.options.prefer_offline {
                        if let Ok(Some((_entry, data))) = self.cache().get(url_str) {
                            Ok(data)
                        } else {
                            self.registry_client()
                                .download_tarball_bytes(url_str)
                                .await
                                .map_err(|e| anyhow!("{e}"))
                        }
                    } else {
                        self.registry_client()
                            .download_tarball_bytes(url_str)
                            .await
                            .map_err(|e| anyhow!("{e}"))
                    };
                    let (m, integrity) = if let Ok(archive_bytes) = archive_bytes_res {
                        let integrity = Integrity::from_bytes(
                            &archive_bytes,
                            rnpm_core::integrity::Algorithm::Sha512,
                        )
                        .to_string();
                        let m = inspect_manifest_from_tarball(&archive_bytes).unwrap_or_default();
                        (m, Some(integrity))
                    } else {
                        (Manifest::default(), None)
                    };

                    let version = m.version.clone().unwrap_or_else(|| "1.0.0".to_string());
                    let bin = m.bin.as_ref().map(|b| match b {
                        rnpm_core::manifest::PackageBin::Single(s) => {
                            rnpm_lockfile::PackageBin::Single(s.clone())
                        }
                        rnpm_core::manifest::PackageBin::Map(map) => {
                            rnpm_lockfile::PackageBin::Map(map.clone())
                        }
                    });

                    let ver_meta = PackageVersionMetadata {
                        name: name.clone(),
                        version: version.clone(),
                        dist_tarball: Some(url.to_string()),
                        dist_integrity: integrity,
                        dependencies: m.dependencies.clone(),
                        dependency_order: m.dependencies.keys().cloned().collect(),
                        dev_dependencies: m.dev_dependencies.clone(),
                        peer_dependencies: m.peer_dependencies.clone(),
                        peer_dependencies_meta: m.peer_dependencies_meta.clone(),
                        optional_dependencies: m.optional_dependencies.clone(),
                        os: m.os.clone(),
                        cpu: m.cpu.clone(),
                        libc: m.libc.clone(),
                        bin,
                        license: m
                            .extra
                            .get("license")
                            .and_then(|v| v.as_str())
                            .map(str::to_owned),
                        engines: m.engines.clone(),
                        has_install_script: m.scripts.contains_key("install")
                            || m.scripts.contains_key("postinstall")
                            || m.scripts.contains_key("preinstall"),
                        deprecated: None,
                        extra: m.extra.clone(),
                    };

                    let meta = if let Ok(locked) = cache.lock() {
                        locked.get(name).cloned()
                    } else {
                        None
                    };

                    let mut pkg_meta = meta.unwrap_or_else(|| PackageMetadata {
                        name: name.clone(),
                        dist_tags: BTreeMap::new(),
                        versions: BTreeMap::new(),
                    });

                    pkg_meta.versions.insert(version.clone(), ver_meta);
                    if pkg_meta.dist_tags.is_empty() {
                        pkg_meta
                            .dist_tags
                            .insert("latest".to_string(), version.clone());
                    }

                    if let Ok(mut locked) = cache.lock() {
                        locked.insert(name.clone(), pkg_meta);
                    }

                    Box::pin(self.populate_custom_target_metadata(&m, cache, root_declared, false)).await?;
                }
                PackageTarget::Tag(_) | PackageTarget::Range(_) | PackageTarget::Version(_) => {
                    policy::check_source_gate(&self.source_policy, policy::SourceKind::Registry, is_root)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[allow(dead_code)]
    async fn resolve_package(
        &mut self,
        name: &str,
        range_str: &str,
        is_optional: bool,
    ) -> Result<ResolvedNode> {
        let parsed_target = PackageTarget::parse(range_str)?;
        match parsed_target {
            PackageTarget::File(ref rel_path) => {
                let file_spec_clean = range_str.strip_prefix("file:").unwrap_or(range_str).trim();
                let abs_path = if rel_path.is_absolute() {
                    rel_path.clone()
                } else {
                    self.options.project_dir.join(rel_path)
                };

                let is_archive = file_spec_clean.ends_with(".tgz")
                    || file_spec_clean.ends_with(".tar.gz")
                    || file_spec_clean.ends_with(".tar")
                    || (abs_path.exists() && abs_path.is_file());

                if is_archive {
                    if !abs_path.exists() {
                        return Err(anyhow!(
                            "Archive file not found for dependency '{}' at '{}'",
                            name,
                            abs_path.display()
                        ));
                    }
                    let archive_bytes = std::fs::read(&abs_path).with_context(|| {
                        format!("Failed to read local archive file '{}'", abs_path.display())
                    })?;
                    let integrity = Integrity::from_bytes(
                        &archive_bytes,
                        rnpm_core::integrity::Algorithm::Sha512,
                    )
                    .to_string();

                    let manifest = match inspect_manifest_from_tarball(&archive_bytes) {
                        Ok(m) => m,
                        Err(_) => Manifest {
                            name: Some(name.to_string()),
                            version: Some("1.0.0".to_string()),
                            ..Default::default()
                        },
                    };

                    let version = manifest
                        .version
                        .clone()
                        .unwrap_or_else(|| "1.0.0".to_string());
                    let posix_rel = rnpm_core::to_posix_path(file_spec_clean);
                    let resolved_url = format!("file:{posix_rel}");

                    return Ok(ResolvedNode {
                        name: manifest.name.clone().unwrap_or_else(|| name.to_string()),
                        version,
                        resolved_url,
                        integrity,
                        dependencies: manifest.dependencies,
                        optional_dependencies: manifest.optional_dependencies,
                        optional: is_optional,
                        skipped: false,
                        os: manifest.os.unwrap_or_default().into_vec(),
                        cpu: manifest.cpu.unwrap_or_default().into_vec(),
                        libc: manifest.libc.unwrap_or_default().into_vec(),
                        is_file_dir: false,
                        is_file_archive: true,
                        local_path: Some(abs_path),
                    });
                } else {
                    let manifest_path = abs_path.join("package.json");
                    if !manifest_path.exists() {
                        return Err(anyhow!(
                            "package.json not found in local file dependency '{}' at '{}'",
                            name,
                            abs_path.display()
                        ));
                    }
                    let manifest = Manifest::from_file(&manifest_path).with_context(|| {
                        format!(
                            "Failed to parse package.json at '{}'",
                            manifest_path.display()
                        )
                    })?;

                    let version = manifest
                        .version
                        .clone()
                        .unwrap_or_else(|| "1.0.0".to_string());
                    let posix_rel = rnpm_core::to_posix_path(file_spec_clean);
                    let resolved_url = format!("file:{posix_rel}");

                    return Ok(ResolvedNode {
                        name: manifest.name.clone().unwrap_or_else(|| name.to_string()),
                        version,
                        resolved_url,
                        integrity: String::new(),
                        dependencies: manifest.dependencies,
                        optional_dependencies: manifest.optional_dependencies,
                        optional: is_optional,
                        skipped: false,
                        os: manifest.os.unwrap_or_default().into_vec(),
                        cpu: manifest.cpu.unwrap_or_default().into_vec(),
                        libc: manifest.libc.unwrap_or_default().into_vec(),
                        is_file_dir: true,
                        is_file_archive: false,
                        local_path: Some(abs_path),
                    });
                }
            }
            PackageTarget::Url(ref url) => {
                return Ok(ResolvedNode {
                    name: name.to_string(),
                    version: "1.0.0".to_string(),
                    resolved_url: url.to_string(),
                    integrity: String::new(),
                    dependencies: BTreeMap::new(),
                    optional_dependencies: BTreeMap::new(),
                    optional: is_optional,
                    skipped: false,
                    os: Vec::new(),
                    cpu: Vec::new(),
                    libc: Vec::new(),
                    is_file_dir: false,
                    is_file_archive: false,
                    local_path: None,
                });
            }
            PackageTarget::Git { ref committish, .. } => {
                let ver = committish.clone().unwrap_or_else(|| "1.0.0".to_string());
                return Ok(ResolvedNode {
                    name: name.to_string(),
                    version: ver,
                    resolved_url: range_str.to_string(),
                    integrity: String::new(),
                    dependencies: BTreeMap::new(),
                    optional_dependencies: BTreeMap::new(),
                    optional: is_optional,
                    skipped: false,
                    os: Vec::new(),
                    cpu: Vec::new(),
                    libc: Vec::new(),
                    is_file_dir: false,
                    is_file_archive: false,
                    local_path: None,
                });
            }
            _ => {}
        }

        let (lookup_name, target_to_match) = match parsed_target {
            PackageTarget::Alias {
                ref name,
                ref target,
            } => (name.as_str(), target.as_ref()),
            ref other => (name, other),
        };

        let metadata = if let Some(cached) = self.metadata_cache.get(lookup_name) {
            cached.clone()
        } else {
            let meta = if self.options.before_cutoff.is_some() {
                self.registry_client()
                    .get_package_metadata_full(lookup_name)
                    .await
            } else {
                self.registry_client()
                    .get_package_metadata_install(lookup_name)
                    .await
            }
            .map_err(|e| anyhow!("Failed to fetch metadata for {lookup_name}: {e}"))?;
            self.metadata_cache
                .insert(lookup_name.to_string(), meta.clone());
            meta
        };

        let best_ver_str = match target_to_match {
            PackageTarget::Tag(tag) => {
                metadata.dist_tags.get(tag).cloned().ok_or_else(|| {
                    anyhow!("No matching dist-tag '{tag}' found for {lookup_name}")
                })?
            }
            PackageTarget::Version(v) => {
                let v_str = v.to_string();
                if metadata.versions.contains_key(&v_str) {
                    v_str
                } else {
                    return Err(anyhow!("Exact version {v_str} not found for {lookup_name}"));
                }
            }
            PackageTarget::Range(range) => {
                let latest_match = metadata.dist_tags.get("latest").and_then(|latest_version| {
                    metadata.versions.get(latest_version).and_then(|latest| {
                        latest
                            .version
                            .parse::<Version>()
                            .ok()
                            .filter(|v| range.satisfies(v))
                            .map(|_| latest_version.clone())
                    })
                });
                if let Some(latest) = latest_match {
                    latest
                } else {
                    let mut matching: Vec<(Version, String)> = Vec::new();
                    for ver_str in metadata.versions.keys() {
                        if let Ok(ver) = ver_str.parse::<Version>() {
                            if range.satisfies(&ver) {
                                matching.push((ver, ver_str.clone()));
                            }
                        }
                    }
                    if matching.is_empty() {
                        return Err(anyhow!(
                            "No matching version found for {}@{}",
                            lookup_name,
                            range
                        ));
                    }
                    matching.sort_by(|a, b| a.0.cmp(&b.0));
                    let Some((_, best)) = matching.last() else {
                        return Err(anyhow!(
                            "No matching version found for {}@{}",
                            lookup_name,
                            range
                        ));
                    };
                    best.clone()
                }
            }
            _ => {
                if let Some(latest) = metadata.dist_tags.get("latest") {
                    latest.clone()
                } else if let Some(last) = metadata.versions.keys().last() {
                    last.clone()
                } else {
                    return Err(anyhow!("No versions found for {lookup_name}"));
                }
            }
        };

        let ver_info = metadata
            .versions
            .get(&best_ver_str)
            .ok_or_else(|| anyhow!("Version info missing for {}", best_ver_str))?;

        let integrity = ver_info.dist.integrity.clone().unwrap_or_default();

        let mut deps = BTreeMap::new();
        for (d_name, d_range) in &ver_info.dependencies {
            deps.insert(d_name.clone(), d_range.clone());
        }

        let mut opt_deps = BTreeMap::new();
        for (d_name, d_range) in &ver_info.optional_dependencies {
            opt_deps.insert(d_name.clone(), d_range.clone());
        }

        let os_list = if ver_info.os.is_empty() {
            None
        } else {
            Some(ver_info.os.as_slice())
        };
        let cpu_list = if ver_info.cpu.is_empty() {
            None
        } else {
            Some(ver_info.cpu.as_slice())
        };
        let libc_list = if ver_info.libc.is_empty() {
            None
        } else {
            Some(ver_info.libc.as_slice())
        };

        let host_platform = self.options.platform();
        let compatible = host_platform.matches_with_libc(os_list, cpu_list, libc_list);
        if !compatible && !is_optional && !self.options.force {
            return Err(anyhow!(
                "rnpm ERR! code EBADPLATFORM: Unsupported platform for {}@{}: wanted os: {:?}, cpu: {:?}, libc: {:?}",
                name, best_ver_str, ver_info.os, ver_info.cpu, ver_info.libc
            ));
        }
        let skipped = is_optional && !compatible;

        Ok(ResolvedNode {
            name: name.to_string(),
            version: best_ver_str,
            resolved_url: ver_info.dist.tarball.clone(),
            integrity,
            dependencies: deps,
            optional_dependencies: opt_deps,
            optional: is_optional,
            skipped,
            os: ver_info.os.to_vec(),
            cpu: ver_info.cpu.to_vec(),
            libc: ver_info.libc.to_vec(),
            is_file_dir: false,
            is_file_archive: false,
            local_path: None,
        })
    }

    /// Prefetch package metadata concurrently for a set of package names.
    pub async fn prefetch_metadata(&mut self, names: &[&str]) -> Result<()> {
        let missing: Vec<String> = names
            .iter()
            .filter(|n| !self.metadata_cache.contains_key(**n))
            .map(|n| n.to_string())
            .collect();

        if missing.is_empty() {
            return Ok(());
        }

        let results = if self.options.before_cutoff.is_some() {
            let reqs: Vec<(String, Option<String>)> =
                missing.iter().map(|s| (s.clone(), None)).collect();
            self.registry_client()
                .get_package_metadata_full_conditional_concurrent(&reqs)
                .await
                .into_iter()
                .map(|r| match r {
                    Ok(rnpm_registry::client::MetadataFetchResult::Fresh { metadata, .. }) => {
                        Ok(metadata)
                    }
                    Ok(rnpm_registry::client::MetadataFetchResult::NotModified { .. }) => {
                        Err(rnpm_registry::RegistryError::Other(
                            "Unexpected 304 Not Modified response for unconditional request".into(),
                        ))
                    }
                    Err(e) => Err(e),
                })
                .collect()
        } else {
            self.registry_client()
                .get_package_metadata_install_concurrent(&missing)
                .await
        };

        for (name, res) in missing.into_iter().zip(results) {
            if let Ok(meta) = res {
                self.metadata_cache.insert(name, meta);
            }
        }

        Ok(())
    }

    /// Fetch multiple tarballs concurrently with bounded semaphore limits and local disk cache.
    /// Does NOT write unverified tarballs into the cache. Cache writing must be performed
    /// by callers only after SSRI integrity verification.
    pub async fn fetch_tarballs_concurrent(&self, urls: &[&str]) -> Vec<Result<(Vec<u8>, bool)>> {
        let mut join_set = tokio::task::JoinSet::new();
        let offline = self.options.offline;

        let sem = Arc::clone(&self.io_semaphore);
        for (idx, url) in urls.iter().enumerate() {
            let cache = self.cache().clone();
            let registry_client = self.registry_client().clone();
            let url_str = url.to_string();
            let task_sem = Arc::clone(&sem);

            join_set.spawn(async move {
                let _permit = task_sem.acquire().await;
                if let Ok(Some((_entry, data))) = cache.get(&url_str) {
                    debug!("Cache hit for {}", url_str);
                    return (idx, Ok((data, true)));
                }

                if offline {
                    return (
                        idx,
                        Err(anyhow!(
                            "npm error code ENOTCACHED\nnpm error request to {url_str} failed: cache mode is 'only-if-cached' but no cached response is available."
                        )),
                    );
                }

                info!("Downloading {}", url_str);
                match registry_client.download_tarball_bytes(&url_str).await {
                    Ok(bytes) => {
                        // Do not pollute cache with unverified bytes!
                        // Caching must be performed after integrity verification by the caller.
                        (idx, Ok((bytes, false)))
                    }
                    Err(e) => (idx, Err(anyhow!("Failed to download tarball from {url_str}: {e}"))),
                }
            });
        }

        type DownloadItemResult = Result<(Vec<u8>, bool)>;
        let mut results: Vec<Option<DownloadItemResult>> = (0..urls.len()).map(|_| None).collect();
        while let Some(res) = join_set.join_next().await {
            if let Ok((idx, result)) = res {
                results[idx] = Some(result);
            }
        }

        results
            .into_iter()
            .map(|r| r.unwrap_or_else(|| Err(anyhow!("Download task cancelled"))))
            .collect()
    }

    #[allow(dead_code)]
    async fn fetch_tarball(&self, tarball_url: &str) -> Result<(Vec<u8>, bool)> {
        if let Ok(Some((_entry, data))) = self.cache().get(tarball_url) {
            debug!("Cache hit for {}", tarball_url);
            return Ok((data, true));
        }

        info!("Downloading {}", tarball_url);
        let bytes = self
            .registry_client()
            .download_tarball_bytes(tarball_url)
            .await
            .map_err(|e| anyhow!("Failed to download tarball from {tarball_url}: {e}"))?;

        // Do not pollute the cache with unverified bytes!

        Ok((bytes, false))
    }

    /// Helper to reify a package with pre-downloaded or cached bytes.
    fn reify_package_with_bytes(
        &self,
        node: &ResolvedNode,
        bytes: &[u8],
        was_hit: bool,
        node_modules_dir: &std::path::Path,
        bin_dir: &std::path::Path,
    ) -> Result<(usize, usize, LockfilePackage, Option<LifecyclePackageNode>)> {
        let cache_hits = if was_hit { 1 } else { 0 };
        let cache_misses = if was_hit { 0 } else { 1 };

        let expected_integrity: Integrity = node
            .integrity
            .parse()
            .map_err(|e| anyhow!("Invalid integrity string: {e}"))?;
        expected_integrity
            .verify(bytes)
            .map_err(|e| anyhow!("Integrity verification failed for {}: {e}", node.name))?;

        if !was_hit {
            let _ = self.cache().put_with_integrity(
                &node.resolved_url,
                bytes,
                Some(&expected_integrity),
                None,
            );
        }

        // Path containment defense: ensure node.name has no traversal, device names, or escapes
        if node.name.contains("..")
            || node.name.contains(':')
            || node.name.contains('\\')
            || node.name.contains('\0')
        {
            return Err(anyhow!(
                "Package name '{}' contains illegal path characters",
                node.name
            ));
        }
        rnpm_fs::validate_entry_path(Path::new(&node.name))
            .map_err(|e| anyhow!("Invalid package name '{}': {e}", node.name))?;

        let dest_dir = node_modules_dir.join(&node.name);
        if rnpm_fs::is_junction(&dest_dir).unwrap_or(false) {
            let _ = rnpm_fs::remove_junction(&dest_dir);
        }
        let cleaned_dest = path_clean::clean(&dest_dir);
        if !cleaned_dest.starts_with(node_modules_dir) {
            return Err(anyhow!(
                "Package installation path '{cleaned_dest:?}' escapes node_modules"
            ));
        }
        if dest_dir.is_dir() {
            clean_stale_package_dir(&dest_dir, &format!("node_modules/{}", node.name), None);
        }
        let writer_cfg = self.writer_config_arc();
        let pack_store = self.pack_store();
        if !pack_store.has_package_pack(&node.integrity) {
            let _ = pack_store.put_package_from_tarball(&node.integrity, bytes);
        }
        let extract_res = if pack_store.has_package_pack(&node.integrity) {
            match pack_store.materialize_pack(&node.integrity, &dest_dir, Some(&writer_cfg)) {
                Ok(_) => Ok(()),
                Err(e) => {
                    if e.is_pack_corruption() {
                        warn!("materialize_pack failed: {e}, purging pack and falling back to tarball extraction");
                        let _ = pack_store.purge(&node.integrity);
                        let _ = rnpm_fs::remove_dir_all_safe(&dest_dir);
                        extract_tarball_direct(
                            Cursor::new(bytes),
                            &dest_dir,
                            None,
                            Some(&writer_cfg),
                        )
                        .map(|_| ())
                        .map_err(|e| anyhow!("{e}"))
                    } else {
                        return Err(anyhow!("Failed to materialize package {}: {e}", node.name));
                    }
                }
            }
        } else {
            extract_tarball_direct(Cursor::new(bytes), &dest_dir, None, Some(&writer_cfg))
                .map(|_| ())
                .map_err(|e| anyhow!("{e}"))
        };
        extract_res.map_err(|e| anyhow!("Failed to extract package {}: {e}", node.name))?;

        let pkg_manifest_path = dest_dir.join("package.json");
        let mut has_install_script = false;
        let mut lifecycle_node = None;

        if pkg_manifest_path.exists() {
            if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                if self.options.bin_links {
                    let pkg_bin_dir = find_enclosing_bin_dir(&dest_dir, bin_dir, node_modules_dir);
                    let _ = std::fs::create_dir_all(&pkg_bin_dir);
                    for (bin_name, script_rel) in pkg_manifest.bin_entries() {
                        let target_rel = compute_bin_target_rel(&dest_dir, &pkg_bin_dir, &script_rel);
                        let script_path = dest_dir.join(&script_rel);
                        let _ = normalize_shebang(&script_path);
                        create_shims_with_force(&pkg_bin_dir, &bin_name, &target_rel, self.options.force)?;
                    }
                }

                let is_git = node.resolved_url.starts_with("git+")
                    || node.resolved_url.starts_with("git:")
                    || PackageTarget::parse(&node.resolved_url)
                        .map(|t| t.is_git())
                        .unwrap_or(false);
                let is_file_archive = node.resolved_url.starts_with("file:");
                let source = if is_git {
                    PackageSource::Git
                } else if is_file_archive {
                    PackageSource::LocalTarball
                } else {
                    PackageSource::Registry
                };

                has_install_script = pkg_manifest.scripts.contains_key("preinstall")
                    || pkg_manifest.scripts.contains_key("install")
                    || pkg_manifest.scripts.contains_key("postinstall")
                    || (source.runs_prepare() && pkg_manifest.scripts.contains_key("prepare"));

                lifecycle_node = Some(LifecyclePackageNode {
                    package_path: format!("node_modules/{}", node.name),
                    disk_path: dest_dir.clone(),
                    manifest: pkg_manifest,
                    source,
                    dependencies: node.dependencies.keys().cloned().collect(),
                    optional: false,
                });
            }
        }

        let mut lock_entry = LockfilePackage {
            version: Some(node.version.clone()),
            resolved: Some(node.resolved_url.clone()),
            integrity: Some(node.integrity.clone()),
            ..Default::default()
        };

        if has_install_script {
            lock_entry.has_install_script = Some(true);
        }

        if !node.dependencies.is_empty() {
            lock_entry.dependencies = Some(node.dependencies.clone());
        }

        Ok((cache_hits, cache_misses, lock_entry, lifecycle_node))
    }

    /// Helper to reify a single package node into node_modules and return lifecycle node and lockfile package.
    #[allow(dead_code)]
    async fn reify_package(
        &self,
        node: &ResolvedNode,
        node_modules_dir: &std::path::Path,
        bin_dir: &std::path::Path,
    ) -> Result<(usize, usize, LockfilePackage, Option<LifecyclePackageNode>)> {
        let (bytes, was_hit) = self.fetch_tarball(&node.resolved_url).await?;
        self.reify_package_with_bytes(node, &bytes, was_hit, node_modules_dir, bin_dir)
    }

    /// Run package update workflow.
    /// If `targets` is non-empty, only update those specified packages.
    /// Otherwise, update all top-level dependencies declared in `package.json`.
    pub async fn update(&mut self, targets: &[String]) -> Result<UpdateSummary> {
        self.update_with_constraints(targets, &HashMap::new()).await
    }

    /// Run package update workflow with optional vulnerability avoidance constraints.
    pub async fn update_with_constraints(
        &mut self,
        targets: &[String],
        vulnerability_constraints: &HashMap<String, Vec<rnpm_core::semver::Range>>,
    ) -> Result<UpdateSummary> {
        let manifest_path = self.options.project_dir.join("package.json");
        if !manifest_path.exists() {
            return Err(anyhow!(
                "package.json not found in {}",
                self.options.project_dir.display()
            ));
        }

        let manifest = Manifest::from_file_readonly(&manifest_path)
            .context("Failed to parse project package.json")?;

        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        let existing_lockfile_opt = if lockfile_path.exists() {
            LockfileV3::load_from_file_readonly(&lockfile_path).ok()
        } else {
            None
        };

        // Determine which packages to unlock
        let mut unlocked: HashSet<String> = HashSet::new();
        if targets.is_empty() {
            for k in manifest.dependencies.keys() {
                unlocked.insert(k.clone());
            }
            for k in manifest.dev_dependencies.keys() {
                unlocked.insert(k.clone());
            }
            for k in manifest.optional_dependencies.keys() {
                unlocked.insert(k.clone());
            }
        } else {
            for target in targets {
                let pkg_name = if let Some(idx) = target.rfind("/node_modules/") {
                    &target[idx + "/node_modules/".len()..]
                } else if let Some(stripped) = target.strip_prefix("node_modules/") {
                    stripped
                } else if let Some(at) = target.find('@') {
                    if at > 0 && !target.starts_with('@') {
                        &target[..at]
                    } else if let Some(rest) = target.strip_prefix('@') {
                        if let Some(second_at) = rest.find('@') {
                            &target[..second_at + 1]
                        } else {
                            target.as_str()
                        }
                    } else {
                        target.as_str()
                    }
                } else {
                    target.as_str()
                };
                unlocked.insert(pkg_name.to_string());
            }
        }

        for pkg in vulnerability_constraints.keys() {
            unlocked.insert(pkg.clone());
        }

        self.options.unlocked_packages = unlocked;
        self.options.vulnerability_constraints = vulnerability_constraints.clone();

        let install_summary = self.install().await?;

        // Compare old lockfile with newly written lockfile to construct UpdateSummary
        let new_lockfile_owned;
        let new_lockfile = match self.last_lockfile() {
            Some(lf) => lf,
            None => {
                new_lockfile_owned =
                    LockfileV3::load_from_file_readonly(&install_summary.lockfile_path)?;
                &new_lockfile_owned
            }
        };
        let mut updated_packages = Vec::new();
        let mut old_versions = HashMap::new();
        let mut new_versions = HashMap::new();

        if let Some(ref old_lock) = existing_lockfile_opt {
            for (loc, new_pkg) in &new_lockfile.packages {
                if loc.is_empty() {
                    continue;
                }
                let old_ver = old_lock.packages.get(loc).and_then(|p| p.version.clone());
                let new_ver = new_pkg.version.clone();
                if let (Some(ov), Some(nv)) = (old_ver, new_ver) {
                    if ov != nv {
                        let name = new_pkg.name.clone().unwrap_or_else(|| {
                            loc.strip_prefix("node_modules/").unwrap_or(loc).to_string()
                        });
                        old_versions.insert(name.clone(), ov);
                        new_versions.insert(name.clone(), nv);
                        updated_packages.push(name);
                    }
                }
            }
        } else {
            for (loc, new_pkg) in &new_lockfile.packages {
                if loc.is_empty() {
                    continue;
                }
                let name = new_pkg.name.clone().unwrap_or_else(|| {
                    loc.strip_prefix("node_modules/").unwrap_or(loc).to_string()
                });
                if let Some(nv) = &new_pkg.version {
                    new_versions.insert(name.clone(), nv.clone());
                }
                updated_packages.push(name);
            }
        }

        Ok(UpdateSummary {
            packages_updated: updated_packages.len(),
            updated_packages,
            old_versions,
            new_versions,
            cache_hits: install_summary.cache_hits,
            cache_misses: install_summary.cache_misses,
            lockfile_path: install_summary.lockfile_path,
        })
    }

    /// Uninstall packages from project:
    /// 1. Removes specified package names from package.json (`dependencies`, `devDependencies`, `optionalDependencies`).
    /// 2. Prunes unreferenced dependencies from the in-memory dependency graph and lockfile.
    /// 3. Deletes the corresponding package directories from `node_modules` (including nested packages that are no longer referenced).
    /// 4. Writes updated deterministic `package.json` and `package-lock.json`.
    pub fn uninstall(&self, options: &UninstallOptions) -> Result<UninstallSummary> {
        let is_global = options.is_global || self.options.is_global;

        // Validate package names against malformed inputs or path traversal attacks
        for pkg in &options.packages {
            let trimmed = pkg.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("..") || trimmed.contains('\\') || trimmed.starts_with('/') {
                return Err(anyhow!(
                    "Invalid package name '{trimmed}': path traversal not permitted"
                ));
            }
        }

        if is_global {
            return self.uninstall_global(options);
        }

        let manifest_path = self.options.project_dir.join("package.json");
        if !manifest_path.exists() {
            return Err(anyhow!(
                "package.json not found in {}",
                self.options.project_dir.display()
            ));
        }

        let mut manifest =
            Manifest::from_file(&manifest_path).context("Failed to parse project package.json")?;

        let mut workspace_members =
            discover_workspaces_from_manifest(&self.options.project_dir, &manifest)
                .unwrap_or_default();

        let (targeted_workspace_indices, target_root) = save::resolve_targeted_workspaces(
            &workspace_members,
            &options.workspace,
            options.workspaces,
            options.workspace_root,
        );

        let mut removed_packages = Vec::new();

        // Determine which sections to target
        let target_all = !options.save_dev && !options.save_optional && !options.save_prod && !options.save_peer;

        for raw_pkg in &options.packages {
            let pkg = raw_pkg.trim();
            if pkg.is_empty() {
                continue;
            }

            let mut removed = false;

            if target_root {
                if (options.save_dev || target_all)
                    && manifest.dev_dependencies.remove(pkg).is_some()
                {
                    removed = true;
                }

                if (options.save_optional || target_all)
                    && manifest.optional_dependencies.remove(pkg).is_some()
                {
                    removed = true;
                }

                if (options.save_prod || target_all) && manifest.dependencies.remove(pkg).is_some()
                {
                    removed = true;
                }

                if (options.save_peer || target_all) && manifest.peer_dependencies.remove(pkg).is_some() {
                    removed = true;
                }

                if let Some(ref mut bundled) = manifest.bundled_dependencies {
                    match bundled {
                        rnpm_core::BundledDependencies::List(list) => {
                            let old_len = list.len();
                            list.retain(|x| x != pkg);
                            if list.len() != old_len {
                                removed = true;
                            }
                        }
                        rnpm_core::BundledDependencies::Boolean(_) => {}
                    }
                }
                if let Some(rnpm_core::BundledDependencies::List(list)) = &manifest.bundled_dependencies {
                    if list.is_empty() {
                        manifest.bundled_dependencies = None;
                        if let Some(rnpm_core::OrderedJsonValue::Object(map)) = &mut manifest.raw_json {
                            map.shift_remove("bundleDependencies");
                            map.shift_remove("bundledDependencies");
                        }
                    }
                }
            }

            for &idx in &targeted_workspace_indices {
                let m = &mut workspace_members[idx].manifest;
                if (options.save_dev || target_all) && m.dev_dependencies.remove(pkg).is_some() {
                    removed = true;
                }

                if (options.save_optional || target_all)
                    && m.optional_dependencies.remove(pkg).is_some()
                {
                    removed = true;
                }

                if (options.save_prod || target_all) && m.dependencies.remove(pkg).is_some() {
                    removed = true;
                }

                if (options.save_peer || target_all) && m.peer_dependencies.remove(pkg).is_some() {
                    removed = true;
                }

                if let Some(ref mut bundled) = m.bundled_dependencies {
                    match bundled {
                        rnpm_core::BundledDependencies::List(list) => {
                            let old_len = list.len();
                            list.retain(|x| x != pkg);
                            if list.len() != old_len {
                                removed = true;
                            }
                        }
                        rnpm_core::BundledDependencies::Boolean(_) => {}
                    }
                }
                if let Some(rnpm_core::BundledDependencies::List(list)) = &m.bundled_dependencies {
                    if list.is_empty() {
                        m.bundled_dependencies = None;
                        if let Some(rnpm_core::OrderedJsonValue::Object(map)) = &mut m.raw_json {
                            map.shift_remove("bundleDependencies");
                            map.shift_remove("bundledDependencies");
                        }
                    }
                }
            }

            if removed || options.is_global || self.options.is_global {
                removed_packages.push(pkg.to_string());
            }
        }

        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        let existing_lockfile = match std::fs::read_to_string(&lockfile_path) {
            Ok(content) => {
                let lockfile = LockfileV3::from_json_str(&content)
                    .with_context(|| format!("Failed to parse {}", lockfile_path.display()))?;
                save::check_file_writable(&lockfile_path)?;
                Some(lockfile)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).with_context(|| format!("Failed to read {}", lockfile_path.display())),
        };

        let mut rollback_guard = FileRollbackGuard::new();
        if target_root {
            rollback_guard.snapshot(self.options.project_dir.join("package.json"));
        }
        for &idx in &targeted_workspace_indices {
            let rel = &workspace_members[idx].relative_path;
            rollback_guard.snapshot(self.options.project_dir.join(rel).join("package.json"));
        }
        rollback_guard.snapshot(&lockfile_path);
        let hidden_lock_path = self
            .options
            .project_dir
            .join("node_modules")
            .join(".package-lock.json");
        rollback_guard.snapshot(&hidden_lock_path);

        // Validate the lockfile before saving any manifest changes.
        save::save_manifests(
            &self.options.project_dir,
            &manifest,
            target_root,
            &workspace_members,
            &targeted_workspace_indices,
        )?;

        let mut pruned_nodes: HashSet<String> = HashSet::new();
        let has_lockfile = existing_lockfile.is_some();
        let mut remaining_lockfile_keys: HashSet<String> = HashSet::new();

        if let Some(mut lockfile) = existing_lockfile {
            // Build and prune in-memory dependency graph
            let mut in_memory_graph = DependencyGraph::from_lockfile_v3(&lockfile);
            if target_root {
                for pkg in &removed_packages {
                    in_memory_graph.remove_root_dependency(pkg);
                }
            }
            let graph_pruned = in_memory_graph.prune_unreferenced();

            // Sync root package metadata with updated manifest
            if let Some(root_pkg) = lockfile.root_package_mut() {
                if target_root {
                    save::sync_lockfile_package_entry(root_pkg, &manifest);
                }
                if !manifest.workspace_patterns().is_empty() {
                    root_pkg.workspaces = Some(manifest.workspace_patterns());
                }
            }

            // Sync targeted workspace packages in lockfile
            for &idx in &targeted_workspace_indices {
                let m = &workspace_members[idx];
                if let Some(pkg_entry) = lockfile.packages.get_mut(&m.relative_path) {
                    save::sync_lockfile_package_entry(pkg_entry, &m.manifest);
                }
            }

            // Prune unreferenced dependencies using reachability graph
            pruned_nodes = prune_lockfile(&mut lockfile, &manifest);
            pruned_nodes.extend(graph_pruned);
            remaining_lockfile_keys = lockfile.packages.keys().cloned().collect();

            // Write updated deterministic lockfile
            lockfile
                .save_to_file_version_formatted_option(
                    &lockfile_path,
                    self.options.effective_lockfile_version(),
                    self.options.effective_format_package_lock(),
                )
                .with_context(|| format!("Failed to save updated {}", lockfile_path.display()))?;

            // Persist hidden lockfile to node_modules/.package-lock.json when node_modules exists.
            // Skip only if node_modules does not exist; propagate errors on invalid paths (e.g. a file).
            match std::fs::symlink_metadata(self.options.project_dir.join("node_modules")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    lockfile
                        .save_hidden(&self.options.project_dir)
                        .context("Failed to save hidden package-lock.json")?;
                }
            }
        } else if self.options.package_lock_enabled()
            && !self.options.no_save
            && manifest.dependencies.is_empty()
            && manifest.dev_dependencies.is_empty()
            && manifest.optional_dependencies.is_empty()
            && manifest.peer_dependencies.is_empty()
            && workspace_members.is_empty()
        {
            LockfileV3::from_manifest(&manifest).save_to_file_version_formatted_option(
                &lockfile_path,
                self.options.effective_lockfile_version(),
                self.options.effective_format_package_lock(),
            )?;
        }

        // All manifest and lockfile writes succeeded; commit metadata changes.
        rollback_guard.disarm();

        // Remove deleted package directories from node_modules
        let (node_modules_dir, bin_dir, loc_base_dir) =
            if options.is_global || self.options.is_global {
                let nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
                let bin = rnpm_config::find_global_bin_dir(&self.options.project_dir);
                let base = if cfg!(windows) {
                    self.options.project_dir.clone()
                } else {
                    self.options.project_dir.join("lib")
                };
                (nm, bin, base)
            } else {
                let nm = self.options.project_dir.join("node_modules");
                let bin = nm.join(".bin");
                let base = self.options.project_dir.clone();
                (nm, bin, base)
            };

        // Only remove uninstalled packages if no lockfile / remaining dependency still requires them.
        let mut dirs_to_remove = HashSet::new();
        if has_lockfile {
            for pruned in &pruned_nodes {
                if pruned.contains("node_modules/") && !remaining_lockfile_keys.contains(pruned) {
                    dirs_to_remove.insert(pruned.clone());
                }
            }
            for pkg in &removed_packages {
                if target_root {
                    let top_key = format!("node_modules/{pkg}");
                    if !remaining_lockfile_keys.contains(&top_key) {
                        dirs_to_remove.insert(top_key);
                    }
                }
                for &idx in &targeted_workspace_indices {
                    let ws_key = format!("{}/node_modules/{pkg}", workspace_members[idx].relative_path);
                    if !remaining_lockfile_keys.contains(&ws_key) {
                        dirs_to_remove.insert(ws_key);
                    }
                }
            }
        } else {
            // No lockfile: build removal candidates per selected scope and compute full
            // transitive BFS reachability from retained roots/packages so dependencies of
            // retained candidates (e.g. retained C -> candidate B -> candidate A) survive.
            let candidate_pkg_names: HashSet<String> = removed_packages.iter().cloned().collect();

            if target_root {
                let mut root_seeds: Vec<String> = manifest
                    .dependencies
                    .keys()
                    .chain(manifest.dev_dependencies.keys())
                    .chain(manifest.optional_dependencies.keys())
                    .chain(manifest.peer_dependencies.keys())
                    .cloned()
                    .collect();
                for ws in &workspace_members {
                    if let Ok(ws_manifest) =
                        Manifest::from_file_readonly(ws.path.join("package.json"))
                    {
                        root_seeds.extend(
                            ws_manifest
                                .dependencies
                                .keys()
                                .chain(ws_manifest.dev_dependencies.keys())
                                .chain(ws_manifest.optional_dependencies.keys())
                                .chain(ws_manifest.peer_dependencies.keys())
                                .cloned(),
                        );
                    }
                }
                let root_reachable = collect_reachable_packages_in_scope(
                    &self.options.project_dir,
                    &root_seeds,
                    &candidate_pkg_names,
                );
                for pkg in &removed_packages {
                    if !root_reachable.contains(pkg) {
                        dirs_to_remove.insert(format!("node_modules/{pkg}"));
                    }
                }
            }

            for &idx in &targeted_workspace_indices {
                let ws = &workspace_members[idx];
                let ws_seeds: Vec<String> =
                    Manifest::from_file_readonly(ws.path.join("package.json"))
                        .map(|ws_manifest| {
                            ws_manifest
                                .dependencies
                                .keys()
                                .chain(ws_manifest.dev_dependencies.keys())
                                .chain(ws_manifest.optional_dependencies.keys())
                                .chain(ws_manifest.peer_dependencies.keys())
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();
                let ws_reachable = collect_reachable_packages_in_scope(
                    &ws.path,
                    &ws_seeds,
                    &candidate_pkg_names,
                );
                for pkg in &removed_packages {
                    if !ws_reachable.contains(pkg) {
                        dirs_to_remove.insert(format!("{}/node_modules/{pkg}", ws.relative_path));
                    }
                }
            }
        }

        // Sort descending by length so nested subdirectories are deleted before parent directories
        let mut sorted_dirs: Vec<String> = dirs_to_remove.into_iter().collect();
        sorted_dirs.sort_by_key(|b| std::cmp::Reverse(b.len()));

        for rel_dir in sorted_dirs {
            remove_validated_nm_package(
                &loc_base_dir,
                &node_modules_dir,
                &bin_dir,
                &rel_dir,
                false,
            );
        }

        // Clean up .bin if empty
        if bin_dir.exists() && bin_dir.file_name().is_some_and(|f| f == ".bin") {
            if let Ok(mut entries) = std::fs::read_dir(&bin_dir) {
                if entries.next().is_none() {
                    let _ = std::fs::remove_dir(&bin_dir);
                }
            }
        }
        clean_empty_bin_dirs(&node_modules_dir);

        if self.options.wait_for_trash || !self.options.detached_trash {
            crate::trash::wait_all_trash_deletions();
        }

        Ok(UninstallSummary {
            removed_packages,
            pruned_dependencies: pruned_nodes.into_iter().collect(),
            lockfile_path,
        })
    }

    fn uninstall_global(&self, options: &UninstallOptions) -> Result<UninstallSummary> {
        let (node_modules_dir, bin_dir, _loc_base_dir) = {
            let nm = rnpm_config::find_global_node_modules(&self.options.project_dir);
            let bin = rnpm_config::find_global_bin_dir(&self.options.project_dir);
            let base = if cfg!(windows) {
                self.options.project_dir.clone()
            } else {
                self.options.project_dir.join("lib")
            };
            (nm, bin, base)
        };

        let mut removed_packages = Vec::new();

        for raw_pkg in &options.packages {
            let pkg = raw_pkg.trim();
            if pkg.is_empty() {
                continue;
            }

            let target_path = node_modules_dir.join(pkg);
            let is_junc = is_junction(&target_path).unwrap_or(false);

            if target_path.exists() || is_junc {
                // Remove shims from global bin dir if package had bin entries
                let pkg_manifest_path = target_path.join("package.json");
                if let Ok(pkg_manifest) = Manifest::from_file_readonly(&pkg_manifest_path) {
                    for (bin_name, _) in pkg_manifest.bin_entries() {
                        let shim_path = bin_dir.join(&bin_name);
                        let _ = std::fs::remove_file(&shim_path);
                        #[cfg(windows)]
                        {
                            let _ = std::fs::remove_file(bin_dir.join(format!("{bin_name}.cmd")));
                            let _ = std::fs::remove_file(bin_dir.join(format!("{bin_name}.ps1")));
                        }
                    }
                }

                // Delete package directory (which includes all its nested dependencies)
                if is_junc {
                    let _ = remove_junction(&target_path);
                } else if target_path.is_dir() {
                    let _ = rnpm_fs::remove_dir_all_safe(&target_path);
                } else {
                    let _ = std::fs::remove_file(&target_path);
                }

                // If package was scoped (e.g. @scope/pkg) and scope dir is now empty, remove scope dir
                if let Some(parent) = target_path.parent() {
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

                removed_packages.push(pkg.to_string());
            }
        }

        // Update hidden lockfile if it exists
        let loc_base_dir = if cfg!(windows) {
            self.options.project_dir.clone()
        } else {
            self.options.project_dir.join("lib")
        };
        if let Ok(mut lockfile) = LockfileV3::load_hidden(&loc_base_dir) {
            let prefix = "node_modules/";
            for pkg in &removed_packages {
                let pkg_key = format!("{prefix}{pkg}");
                let nested_prefix = format!("{pkg_key}/node_modules/");
                lockfile
                    .packages
                    .retain(|k, _| k != &pkg_key && !k.starts_with(&nested_prefix));
            }
            lockfile
                .save_hidden(&loc_base_dir)
                .context("Failed to update hidden lockfile node_modules/.package-lock.json")?;
        }

        // Clean up .bin if empty
        if bin_dir.exists() && bin_dir.file_name().is_some_and(|f| f == ".bin") {
            if let Ok(mut entries) = std::fs::read_dir(&bin_dir) {
                if entries.next().is_none() {
                    let _ = std::fs::remove_dir(&bin_dir);
                }
            }
        }
        clean_empty_bin_dirs(&node_modules_dir);

        if self.options.wait_for_trash || !self.options.detached_trash {
            crate::trash::wait_all_trash_deletions();
        }

        let lockfile_path = project_lockfile_path(&self.options.project_dir);
        Ok(UninstallSummary {
            removed_packages,
            pruned_dependencies: Vec::new(),
            lockfile_path,
        })
    }
    /// Prunes extraneous dependencies from node_modules based on reachability from package.json.
    pub fn prune(&self, options: &PruneOptions) -> Result<PruneSummary> {
        let mut opts = options.clone();
        opts.project_dir = self.options.project_dir.clone();
        let analysis = prune::discover_extraneous_packages(&self.options.project_dir, &opts)?;
        self.prune_with_analysis(&analysis)
    }

    /// Executes pruning using a previously computed `PruneAnalysis` without re-scanning disk.
    pub fn prune_with_analysis(&self, analysis: &PruneAnalysis) -> Result<PruneSummary> {
        let summary =
            prune::execute_prune(&self.options.project_dir, &analysis.extraneous_packages)?;
        if self.options.wait_for_trash || !self.options.detached_trash {
            crate::trash::wait_all_trash_deletions();
        }
        Ok(summary)
    }

    /// Discovers extraneous dependencies in node_modules without modifying the filesystem.
    pub fn analyze_prune(&self, options: &PruneOptions) -> Result<PruneAnalysis> {
        let mut opts = options.clone();
        opts.project_dir = self.options.project_dir.clone();
        prune::discover_extraneous_packages(&self.options.project_dir, &opts)
    }

    /// Re-runs compilation and lifecycle build scripts for installed packages.
    pub async fn rebuild(&self, options: &RebuildOptions) -> Result<RebuildSummary> {
        let mut opts = options.clone();
        if opts.project_dir.as_os_str().is_empty() || opts.project_dir == Path::new(".") {
            opts.project_dir = self.options.project_dir.clone();
        }
        rebuild::execute_rebuild(&opts).await
    }

    /// Reduces duplicate packages in node_modules and package-lock.json by hoisting compatible versions.
    pub fn dedupe(&self, options: &DedupeOptions) -> Result<DedupeSummary> {
        let mut opts = options.clone();
        if opts.project_dir.as_os_str().is_empty() || opts.project_dir == Path::new(".") {
            opts.project_dir = self.options.project_dir.clone();
        }
        dedupe::execute_dedupe(&opts)
    }

    /// Inspects and reports duplicate packages without modifying the filesystem or lockfile.
    pub fn find_dupes(&self, options: &DedupeOptions) -> Result<DedupeSummary> {
        let mut opts = options.clone();
        if opts.project_dir.as_os_str().is_empty() || opts.project_dir == Path::new(".") {
            opts.project_dir = self.options.project_dir.clone();
        }
        opts.dry_run = true;
        dedupe::execute_dedupe(&opts)
    }
}

/// Options for running rnpm uninstall.
#[derive(Debug, Clone, Default)]
pub struct UninstallOptions {
    pub packages: Vec<String>,
    pub save_dev: bool,
    pub save_optional: bool,
    pub save_prod: bool,
    pub save_peer: bool,
    pub is_global: bool,
    pub workspace: Vec<String>,
    pub workspaces: bool,
    pub workspace_root: bool,
}

/// Result of an uninstall run.
#[derive(Debug, Clone)]
pub struct UninstallSummary {
    pub removed_packages: Vec<String>,
    pub pruned_dependencies: Vec<String>,
    pub lockfile_path: PathBuf,
}

/// Cleans up stale files and directories in a package directory that is being replaced,
/// while preserving any nested `node_modules` packages that are marked `Unchanged`.
///
/// If `dest_dir` is an NTFS junction or symlink (e.g. leftover from `--install-strategy=linked`),
/// it is unlinked/removed immediately to prevent writing through into the linked store.
fn remove_stale_entry_path(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if rnpm_fs::is_reparse_or_symlink_meta(&meta) || rnpm_fs::is_junction(path).unwrap_or(false) {
        #[cfg(windows)]
        {
            if rnpm_fs::remove_junction(path).is_err() && std::fs::remove_dir(path).is_err() {
                let _ = std::fs::remove_file(path);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = std::fs::remove_file(path);
        }
        return;
    }
    if meta.is_dir() {
        let _ = rnpm_fs::remove_dir_all_safe(path);
    } else {
        #[cfg(windows)]
        {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        let _ = std::fs::remove_file(path);
    }
}

fn has_proper_ancestor_in(loc: &str, locs: &HashSet<&str>) -> bool {
    let mut search_from = 0;
    while let Some(rel_idx) = loc[search_from..].find("/node_modules/") {
        let split_at = search_from + rel_idx;
        let ancestor = &loc[..split_at];
        if locs.contains(ancestor) {
            return true;
        }
        search_from = split_at + "/node_modules/".len();
    }
    false
}

fn prepare_case_colliding_target(
    loc_base_dir: &Path,
    node_modules_dir: &Path,
    root_bin_dir: &Path,
    rem_loc: &str,
    new_loc: &str,
    tree_diff_opt: Option<&TreeDiff>,
    preserve_children: Option<&HashSet<String>>,
) {
    let Some(old_target) =
        validate_safe_nm_removal_path(loc_base_dir, rem_loc, rem_loc.starts_with("node_modules/"))
    else {
        return;
    };
    if std::fs::symlink_metadata(&old_target).is_err()
        && !rnpm_fs::is_junction(&old_target).unwrap_or(false)
    {
        return;
    }
    let pkg_bin_dir = find_enclosing_bin_dir(&old_target, root_bin_dir, node_modules_dir);
    if validate_safe_bin_dir(loc_base_dir, &pkg_bin_dir) {
        if let Ok(pkg_m) = Manifest::from_file_readonly(old_target.join("package.json")) {
            for (bin_name, _) in pkg_m.bin_entries() {
                if !is_safe_bin_filename(&bin_name) {
                    continue;
                }
                let _ = std::fs::remove_file(pkg_bin_dir.join(&bin_name));
                let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.cmd")));
                let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.ps1")));
            }
            clean_empty_bin_dir_at(&pkg_bin_dir);
        }
    }

    clean_stale_package_dir_preserving(&old_target, new_loc, tree_diff_opt, preserve_children);
    let new_dest = loc_base_dir.join(new_loc);
    if old_target.join("node_modules").is_dir() && old_target != new_dest {
        let tmp_case = old_target.with_file_name(format!(
            ".rnpm-case-{}",
            crate::trash::generate_trash_id()
        ));
        if std::fs::rename(&old_target, &tmp_case).is_ok() {
            if let Some(parent) = new_dest.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if std::fs::rename(&tmp_case, &new_dest).is_err() {
                let _ = std::fs::rename(&tmp_case, &old_target);
            }
        }
    } else if std::fs::symlink_metadata(&old_target).is_ok()
        || rnpm_fs::is_junction(&old_target).unwrap_or(false)
    {
        let _ = fast_trash_delete(&old_target, node_modules_dir);
        if let Some(parent) = old_target.parent() {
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
    }
}

fn clean_stale_package_dir(dest_dir: &Path, loc: &str, tree_diff_opt: Option<&TreeDiff>) {
    clean_stale_package_dir_preserving(dest_dir, loc, tree_diff_opt, None);
}

fn clean_stale_package_dir_preserving(
    dest_dir: &Path,
    loc: &str,
    tree_diff_opt: Option<&TreeDiff>,
    preserve_children: Option<&HashSet<String>>,
) {
    let Ok(meta) = std::fs::symlink_metadata(dest_dir) else {
        return;
    };
    if rnpm_fs::is_reparse_or_symlink_meta(&meta)
        || rnpm_fs::is_junction(dest_dir).unwrap_or(false)
        || !meta.is_dir()
    {
        remove_stale_entry_path(dest_dir);
        return;
    }

    let should_preserve = |child_loc: &str| -> bool {
        if tree_diff_opt
            .and_then(|diff| diff.get(child_loc))
            .is_some_and(|action| action.is_unchanged())
        {
            return true;
        }
        if let Some(preserved) = preserve_children {
            if preserved.contains(child_loc) {
                return true;
            }
            let nested_prefix = format!("{child_loc}/node_modules/");
            if preserved.iter().any(|p| p.starts_with(&nested_prefix)) {
                return true;
            }
        }
        false
    };

    let nested_nm = dest_dir.join("node_modules");
    let nested_nm_is_real_dir = std::fs::symlink_metadata(&nested_nm)
        .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m));
    if nested_nm_is_real_dir {
        if let Ok(entries) = std::fs::read_dir(&nested_nm) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let sub_path = entry.path();
                if name_str.starts_with('@')
                    && std::fs::symlink_metadata(&sub_path)
                        .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m))
                {
                    // Scoped package directory
                    if let Ok(scoped_entries) = std::fs::read_dir(&sub_path) {
                        for scoped_entry in scoped_entries.flatten() {
                            let scoped_name = scoped_entry.file_name();
                            let scoped_name_str = scoped_name.to_string_lossy();
                            let child_loc =
                                format!("{loc}/node_modules/{name_str}/{scoped_name_str}");
                            if !should_preserve(&child_loc) {
                                remove_stale_entry_path(&scoped_entry.path());
                            }
                        }
                    }
                    if let Ok(mut remaining) = std::fs::read_dir(&sub_path) {
                        if remaining.next().is_none() {
                            let _ = std::fs::remove_dir(&sub_path);
                        }
                    }
                } else {
                    let child_loc = format!("{loc}/node_modules/{name_str}");
                    if !should_preserve(&child_loc) {
                        remove_stale_entry_path(&sub_path);
                    }
                }
            }
        }
    }

    // Remove all non-node_modules files and directories in dest_dir
    if let Ok(entries) = std::fs::read_dir(dest_dir) {
        for entry in entries.flatten() {
            if nested_nm_is_real_dir && entry.file_name() == "node_modules" {
                continue;
            }
            remove_stale_entry_path(&entry.path());
        }
    }

    if nested_nm_is_real_dir {
        clean_empty_bin_dirs(&nested_nm);
        if let Ok(mut remaining) = std::fs::read_dir(&nested_nm) {
            if remaining.next().is_none() {
                let _ = std::fs::remove_dir(&nested_nm);
            }
        }
    }
}

/// On Windows, finds any directory junctions inside `stage_root` whose absolute target lies
/// inside `stage_root`, detaches them, and returns `(rel_link, rel_target)` pairs so they can
/// be recreated pointing at the final published package directory.
#[cfg(windows)]
fn detach_stage_relative_junctions(stage_root: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    fn strip_win_prefix(p: &Path) -> PathBuf {
        let s = p.to_string_lossy();
        let trimmed = s
            .strip_prefix(r"\\?\")
            .or_else(|| s.strip_prefix(r"\??\"))
            .unwrap_or(&s);
        PathBuf::from(trimmed)
    }

    let clean_root = path_clean::clean(strip_win_prefix(stage_root));
    let mut found = Vec::new();
    let mut stack = vec![stage_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            anyhow!("Failed to read staged directory '{}' for junction scan: {e}", dir.display())
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                anyhow!("Failed to enumerate staged directory '{}': {e}", dir.display())
            })?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                anyhow!("Failed to inspect staged path '{}': {e}", path.display())
            })?;
            if rnpm_fs::is_junction(&path).map_err(|e| {
                anyhow!("Failed to check junction status for '{}': {e}", path.display())
            })? {
                let target = rnpm_fs::junction::read_junction_target(&path).map_err(|e| {
                    anyhow!("Failed to read junction target for '{}': {e}", path.display())
                })?;
                let clean_target = path_clean::clean(strip_win_prefix(&target));
                if let (Ok(rel_link), Ok(rel_target)) = (
                    path.strip_prefix(stage_root),
                    clean_target.strip_prefix(&clean_root),
                ) {
                    found.push((rel_link.to_path_buf(), rel_target.to_path_buf()));
                    rnpm_fs::remove_junction(&path).map_err(|e| {
                        anyhow!("Failed to detach staged junction '{}': {e}", path.display())
                    })?;
                }
            } else if meta.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&meta) {
                stack.push(path);
            }
        }
    }
    Ok(found)
}

#[cfg(not(windows))]
fn detach_stage_relative_junctions(_stage_root: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    Ok(Vec::new())
}

/// Atomically publishes an extracted staging directory into `dest_dir` with full rollback:
/// 1. Detaches Windows stage-relative junctions and recreates them against `dest_dir` after publish.
/// 2. Backs up any live directory/colliding entry to a sibling backup dir before touching `dest_dir`.
/// 3. Moves preserved nested `node_modules` children into `stage_dir` without clobbering bundled deps.
/// 4. Publishes `stage_dir` -> `dest_dir` via directory rename; rolls back backup + children on failure.
#[allow(clippy::too_many_arguments)]
fn publish_staged_package_dir(
    stage_dir: tempfile::TempDir,
    dest_dir: &Path,
    loc: &str,
    tree_diff_opt: Option<&TreeDiff>,
    preserve_children: Option<&HashSet<String>>,
    colliding_removal: Option<&str>,
    project_dir: &Path,
    nm_dir: &Path,
    bin_dir: &Path,
    is_replace: bool,
    nm_clean_slate: bool,
    cleanup_state: &ExtractionCleanupState,
) -> Result<()> {
    static PUBLISH_BACKUP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let stage_root = stage_dir.path().to_path_buf();
    let rel_junctions = detach_stage_relative_junctions(&stage_root)?;
    let parent = dest_dir
        .parent()
        .ok_or_else(|| anyhow!("Invalid package destination '{}'", dest_dir.display()))?;
    std::fs::create_dir_all(parent)?;

    let should_preserve = |child_loc: &str| -> bool {
        if tree_diff_opt
            .and_then(|diff| diff.get(child_loc))
            .is_some_and(|action| action.is_unchanged())
        {
            return true;
        }
        if let Some(preserved) = preserve_children {
            if preserved.contains(child_loc) {
                return true;
            }
            let nested_prefix = format!("{child_loc}/node_modules/");
            if preserved.iter().any(|p| p.starts_with(&nested_prefix)) {
                return true;
            }
        }
        false
    };

    let live_path: Option<PathBuf> = if let Some(rem_loc) = colliding_removal {
        let p = project_dir.join(rem_loc);
        std::fs::symlink_metadata(&p).ok().map(|_| p)
    } else if std::fs::symlink_metadata(dest_dir).is_ok() {
        Some(dest_dir.to_path_buf())
    } else {
        None
    };

    let pid = std::process::id();
    let seq = PUBLISH_BACKUP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tx_id = format!("p{pid}-{seq}");
    let journal_path = parent.join(format!(".rnpm-tx-{tx_id}.json"));
    let dest_name = dest_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("Invalid package destination '{}'", dest_dir.display()))?
        .to_string();
    let stage_name = stage_root
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("Invalid staging directory '{}'", stage_root.display()))?
        .to_string();

    let mut backup_entry: Option<(PathBuf, PathBuf)> = None;
    let mut removed_junction_target: Option<(PathBuf, PathBuf)> = None;
    let mut journal_written = false;
    // Pairs of (relative_path_under_pkg, path_inside_backup)
    let mut moved_preserved: Vec<(PathBuf, PathBuf)> = Vec::new();

    if let Some(orig_path) = live_path {
        let meta = std::fs::symlink_metadata(&orig_path)?;
        let is_junc = rnpm_fs::is_reparse_or_symlink_meta(&meta)
            || rnpm_fs::is_junction(&orig_path).unwrap_or(false);
        if is_junc {
            if !(nm_clean_slate && loc.starts_with("node_modules/"))
                || is_replace
                || colliding_removal.is_some()
            {
                if let Ok(target) = rnpm_fs::junction::read_junction_target(&orig_path) {
                    removed_junction_target = Some((orig_path.clone(), target));
                }
                let _ = rnpm_fs::remove_junction(&orig_path);
            }
        } else if meta.is_dir() {
            let backup_path = parent.join(format!(".rnpm-backup-{tx_id}"));
            let pre_journal = crate::trash::PublishTransactionJournal {
                pid,
                backup_name: Some(format!(".rnpm-backup-{tx_id}")),
                orig_name: orig_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string),
                dest_name: dest_name.clone(),
                stage_name: stage_name.clone(),
                preserved_moves: Vec::new(),
                committed: false,
            };
            crate::trash::write_publish_journal_atomic(&journal_path, &pre_journal).map_err(
                |e| anyhow!("Failed to write publish transaction journal for {loc}: {e}"),
            )?;
            journal_written = true;
            if let Err(e) = rnpm_fs::replace_dir_with_retries(&orig_path, &backup_path, 10) {
                let _ = std::fs::remove_file(&journal_path);
                return Err(anyhow!(
                    "Failed to back up existing package '{}' before publishing {loc}: {e}",
                    orig_path.display()
                ));
            }
            backup_entry = Some((backup_path, orig_path));
        } else {
            let backup_path = parent.join(format!(".rnpm-backup-{tx_id}"));
            let pre_journal = crate::trash::PublishTransactionJournal {
                pid,
                backup_name: Some(format!(".rnpm-backup-{tx_id}")),
                orig_name: orig_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string),
                dest_name: dest_name.clone(),
                stage_name: stage_name.clone(),
                preserved_moves: Vec::new(),
                committed: false,
            };
            crate::trash::write_publish_journal_atomic(&journal_path, &pre_journal).map_err(
                |e| anyhow!("Failed to write publish transaction journal for {loc}: {e}"),
            )?;
            journal_written = true;
            if let Err(e) = std::fs::rename(&orig_path, &backup_path) {
                let _ = std::fs::remove_file(&journal_path);
                return Err(anyhow!("Failed to back up existing entry for {loc}: {e}"));
            }
            backup_entry = Some((backup_path, orig_path));
        }
    }

    let rollback = |stage_dir: tempfile::TempDir,
                    moved: &[(PathBuf, PathBuf)],
                    backup: &Option<(PathBuf, PathBuf)>,
                    junc: &Option<(PathBuf, PathBuf)>,
                    published_dest: bool,
                    has_journal: bool| {
        let active_root = if published_dest { dest_dir } else { &stage_root };
        let mut all_children_restored = true;
        for (rel_under_pkg, in_backup) in moved.iter().rev() {
            let cur_path = active_root.join(rel_under_pkg);
            if let Some(p) = in_backup.parent() {
                if std::fs::create_dir_all(p).is_err() {
                    all_children_restored = false;
                    continue;
                }
            }
            let restored = rnpm_fs::replace_dir_with_retries(&cur_path, in_backup, 10).is_ok()
                || std::fs::rename(&cur_path, in_backup).is_ok();
            if !restored {
                all_children_restored = false;
            }
        }
        if !all_children_restored {
            if published_dest {
                cleanup_state.exempt_target(dest_dir);
            }
            let _ = stage_dir.keep();
            warn!(
                "Incomplete rollback while publishing {loc}; leaving journal and staging/backup directories intact for recovery"
            );
            return;
        }
        if published_dest && rnpm_fs::remove_dir_all_safe(dest_dir).is_err() {
            cleanup_state.exempt_target(dest_dir);
            let _ = stage_dir.keep();
            return;
        }
        if let Some((ref bak, ref orig)) = backup {
            if rnpm_fs::replace_dir_with_retries(bak, orig, 10).is_err() {
                cleanup_state.exempt_target(orig);
                warn!(
                    "Failed to restore backup '{}' -> '{}' during rollback; keeping journal and backup intact",
                    bak.display(),
                    orig.display()
                );
                return;
            }
        } else if let Some((ref orig, ref target)) = junc {
            let _ = rnpm_fs::create_junction(orig, target);
        }
        if has_journal {
            let _ = std::fs::remove_file(&journal_path);
        }
    };

    // Plan preserved nested `node_modules` child moves first, record them in the transaction
    // journal BEFORE moving any child, then perform the moves.
    let mut planned_move_rels: Vec<String> = Vec::new();
    if let Some((ref backup_path, ref orig_path)) = backup_entry {
        let backup_nm = backup_path.join("node_modules");
        let backup_nm_meta = match std::fs::symlink_metadata(&backup_nm) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                rollback(
                    stage_dir,
                    &moved_preserved,
                    &backup_entry,
                    &removed_junction_target,
                    false,
                    journal_written,
                );
                return Err(anyhow!(
                    "Failed to inspect backed-up node_modules '{}' while publishing {loc}: {e}",
                    backup_nm.display()
                ));
            }
        };
        let backup_nm_real = backup_nm_meta
            .is_some_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m));
        if backup_nm_real {
            let mut planned_moves: Vec<(PathBuf, PathBuf, String)> = Vec::new();
            let mut collect_err: Option<anyhow::Error> = None;
            match std::fs::read_dir(&backup_nm) {
                Ok(entries) => {
                    'outer: for entry_res in entries {
                        let entry = match entry_res {
                            Ok(e) => e,
                            Err(e) => {
                                collect_err = Some(anyhow!(
                                    "Failed to enumerate '{}': {e}",
                                    backup_nm.display()
                                ));
                                break 'outer;
                            }
                        };
                        let name = entry.file_name();
                        let name_str = name.to_string_lossy();
                        let sub_path = entry.path();
                        if name_str.starts_with('@') {
                            let is_scope_dir = match std::fs::symlink_metadata(&sub_path) {
                                Ok(m) => m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                                Err(e) => {
                                    collect_err = Some(anyhow!(
                                        "Failed to inspect scope directory '{}': {e}",
                                        sub_path.display()
                                    ));
                                    break 'outer;
                                }
                            };
                            if is_scope_dir {
                                match std::fs::read_dir(&sub_path) {
                                    Ok(scoped) => {
                                        for s_entry_res in scoped {
                                            let s_entry = match s_entry_res {
                                                Ok(e) => e,
                                                Err(e) => {
                                                    collect_err = Some(anyhow!(
                                                        "Failed to enumerate '{}': {e}",
                                                        sub_path.display()
                                                    ));
                                                    break 'outer;
                                                }
                                            };
                                            let s_name = s_entry.file_name();
                                            let s_name_str = s_name.to_string_lossy();
                                            let child_loc = format!(
                                                "{loc}/node_modules/{name_str}/{s_name_str}"
                                            );
                                            if should_preserve(&child_loc) {
                                                let rel = PathBuf::from("node_modules")
                                                    .join(&name)
                                                    .join(&s_name);
                                                let dst_child = stage_root.join(&rel);
                                                match std::fs::symlink_metadata(&dst_child) {
                                                    Ok(_) => {}
                                                    Err(e)
                                                        if e.kind()
                                                            == std::io::ErrorKind::NotFound =>
                                                    {
                                                        planned_moves.push((
                                                            s_entry.path(),
                                                            rel,
                                                            format!(
                                                                "node_modules/{name_str}/{s_name_str}"
                                                            ),
                                                        ));
                                                    }
                                                    Err(e) => {
                                                        collect_err = Some(anyhow!(
                                                            "Failed to inspect staged child '{}': {e}",
                                                            dst_child.display()
                                                        ));
                                                        break 'outer;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        collect_err = Some(anyhow!(
                                            "Failed to read scope directory '{}': {e}",
                                            sub_path.display()
                                        ));
                                        break 'outer;
                                    }
                                }
                                continue;
                            }
                        }
                        let child_loc = format!("{loc}/node_modules/{name_str}");
                        if should_preserve(&child_loc) {
                            let rel = PathBuf::from("node_modules").join(&name);
                            let dst_child = stage_root.join(&rel);
                            match std::fs::symlink_metadata(&dst_child) {
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    planned_moves.push((
                                        sub_path,
                                        rel,
                                        format!("node_modules/{name_str}"),
                                    ));
                                }
                                Err(e) => {
                                    collect_err = Some(anyhow!(
                                        "Failed to inspect staged child '{}': {e}",
                                        dst_child.display()
                                    ));
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    collect_err = Some(anyhow!(
                        "Failed to read backed-up node_modules '{}': {e}",
                        backup_nm.display()
                    ));
                }
            }
            if let Some(e) = collect_err {
                rollback(
                    stage_dir,
                    &moved_preserved,
                    &backup_entry,
                    &removed_junction_target,
                    false,
                    journal_written,
                );
                return Err(anyhow!(
                    "Failed to preserve nested children while publishing {loc}: {e}"
                ));
            }

            if !planned_moves.is_empty() {
                planned_move_rels = planned_moves.iter().map(|(_, _, s)| s.clone()).collect();
                let moves_journal = crate::trash::PublishTransactionJournal {
                    pid,
                    backup_name: Some(format!(".rnpm-backup-{tx_id}")),
                    orig_name: orig_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(ToString::to_string),
                    dest_name: dest_name.clone(),
                    stage_name: stage_name.clone(),
                    preserved_moves: planned_move_rels.clone(),
                    committed: false,
                };
                if let Err(e) =
                    crate::trash::write_publish_journal_atomic(&journal_path, &moves_journal)
                {
                    rollback(
                        stage_dir,
                        &moved_preserved,
                        &backup_entry,
                        &removed_junction_target,
                        false,
                        journal_written,
                    );
                    return Err(anyhow!(
                        "Failed to record preserved child moves in journal for {loc}: {e}"
                    ));
                }
                for (src_child, rel_under_pkg, _) in planned_moves {
                    let dst_child = stage_root.join(&rel_under_pkg);
                    let move_res = dst_child
                        .parent()
                        .map(std::fs::create_dir_all)
                        .transpose()
                        .and_then(|_| std::fs::rename(&src_child, &dst_child));
                    if let Err(e) = move_res {
                        rollback(
                            stage_dir,
                            &moved_preserved,
                            &backup_entry,
                            &removed_junction_target,
                            false,
                            journal_written,
                        );
                        return Err(anyhow!(
                            "Failed to preserve nested children while publishing {loc}: {e}"
                        ));
                    }
                    moved_preserved.push((rel_under_pkg, src_child));
                }
            }
        }
    }

    if let Err(e) = rnpm_fs::replace_dir_with_retries(&stage_root, dest_dir, 10) {
        rollback(
            stage_dir,
            &moved_preserved,
            &backup_entry,
            &removed_junction_target,
            false,
            journal_written,
        );
        return Err(anyhow!("Failed to publish staged package {loc}: {e}"));
    }

    // Recreate Windows junctions in dependency order (chained junctions whose targets pass
    // through another junction succeed on the next pass once the intermediate junction exists).
    let mut pending_junctions = rel_junctions;
    while !pending_junctions.is_empty() {
        let mut next_pending = Vec::new();
        let mut last_err: Option<(PathBuf, PathBuf, rnpm_fs::FsError)> = None;
        let before = pending_junctions.len();
        for (rel_link, rel_target) in pending_junctions {
            let final_link = dest_dir.join(&rel_link);
            let final_target = dest_dir.join(&rel_target);
            match rnpm_fs::create_junction(&final_link, &final_target) {
                Ok(()) => {}
                Err(e) => {
                    last_err = Some((final_link, final_target, e));
                    next_pending.push((rel_link, rel_target));
                }
            }
        }
        if next_pending.len() == before {
            rollback(
                stage_dir,
                &moved_preserved,
                &backup_entry,
                &removed_junction_target,
                true,
                journal_written,
            );
            let (final_link, final_target, e) = last_err.expect("non-empty pending junctions");
            return Err(anyhow!(
                "Failed to recreate junction '{}' -> '{}' for {loc}: {e}",
                final_link.display(),
                final_target.display()
            ));
        }
        pending_junctions = next_pending;
    }

    // Commit the transaction ONLY after both directory rename and junction recreation succeeded.
    if journal_written {
        let committed_journal = crate::trash::PublishTransactionJournal {
            pid,
            backup_name: backup_entry
                .as_ref()
                .and_then(|(b, _)| b.file_name())
                .and_then(|n| n.to_str())
                .map(ToString::to_string),
            orig_name: backup_entry
                .as_ref()
                .and_then(|(_, o)| o.file_name())
                .and_then(|n| n.to_str())
                .map(ToString::to_string),
            dest_name,
            stage_name,
            preserved_moves: planned_move_rels,
            committed: true,
        };
        let _ = crate::trash::write_publish_journal_atomic(&journal_path, &committed_journal);
    }

    let _ = stage_dir.keep();
    if let Some(rem_loc) = colliding_removal {
        let old_target = project_dir.join(rem_loc);
        let manifest_root = backup_entry
            .as_ref()
            .map(|(bak, _)| bak.as_path())
            .unwrap_or(old_target.as_path());
        let pkg_bin_dir = find_enclosing_bin_dir(&old_target, bin_dir, nm_dir);
        if validate_safe_bin_dir(project_dir, &pkg_bin_dir) {
            if let Ok(pkg_m) = Manifest::from_file_readonly(manifest_root.join("package.json")) {
                for (bin_name, _) in pkg_m.bin_entries() {
                    if !is_safe_bin_filename(&bin_name) {
                        continue;
                    }
                    let _ = std::fs::remove_file(pkg_bin_dir.join(&bin_name));
                    let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.cmd")));
                    let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.ps1")));
                }
                clean_empty_bin_dir_at(&pkg_bin_dir);
            }
        }
    }
    if let Some((ref bak, _)) = backup_entry {
        let _ = rnpm_fs::remove_dir_all_safe(bak);
        let _ = std::fs::remove_file(bak);
    }
    if journal_written {
        let _ = std::fs::remove_file(&journal_path);
    }
    Ok(())
}

/// Computes lockfile entries that must be skipped because they are incompatible optional
/// platform packages or reachable only below an incompatible optional platform package.
/// npm retains these records for cross-platform lockfile parity but does not extract their
/// tarballs on the current host.
pub fn lockfile_platform_skipped_packages(
    lockfile: &LockfileV3,
    platform: &Platform,
) -> HashSet<String> {
    const ACTIVE: u8 = 0b01;
    const SKIPPED: u8 = 0b10;

    let mut children: HashMap<String, Vec<(String, bool)>> = HashMap::new();
    let mut key_buf = String::with_capacity(128);
    for (parent_key, parent_pkg) in &lockfile.packages {
        let mut dep_entries: Vec<(&String, bool)> = Vec::new();

        if let Some(deps) = &parent_pkg.dependencies {
            for dep_name in deps.keys() {
                dep_entries.push((dep_name, false));
            }
        }
        if let Some(deps) = &parent_pkg.dev_dependencies {
            for dep_name in deps.keys() {
                dep_entries.push((dep_name, false));
            }
        }
        if let Some(deps) = &parent_pkg.optional_dependencies {
            for dep_name in deps.keys() {
                dep_entries.push((dep_name, true));
            }
        }
        if let Some(deps) = &parent_pkg.peer_dependencies {
            for dep_name in deps.keys() {
                let is_opt_peer = parent_pkg
                    .peer_dependencies_meta
                    .as_ref()
                    .and_then(|m| m.get(dep_name))
                    .is_some_and(|v| v.get("optional").and_then(|o| o.as_bool()).unwrap_or(false));
                dep_entries.push((dep_name, is_opt_peer));
            }
        }

        for (dep_name, is_opt_edge) in dep_entries {
            if let Some((child_key, _)) =
                resolve_lockfile_dependency_path_borrowed(lockfile, parent_key, dep_name, &mut key_buf)
            {
                children
                    .entry(parent_key.clone())
                    .or_default()
                    .push((child_key.to_string(), is_opt_edge));
            }
        }
    }

    let mut states: HashMap<String, u8> = HashMap::new();
    // Entry points: root package "" and any workspace members
    states.insert(String::new(), ACTIVE);
    for key in lockfile.packages.keys() {
        if !key.is_empty() && !key.starts_with("node_modules/") {
            states.insert(key.clone(), ACTIVE);
        }
    }

    // Direct platform compatibility check: mark incompatible optional packages as SKIPPED
    for (key, pkg) in &lockfile.packages {
        if key.is_empty() {
            continue;
        }
        let is_optional =
            pkg.is_effective_optional() || pkg.is_peer_optional() || pkg.optional == Some(true);
        if !is_optional {
            continue;
        }
        let compatible = rnpm_solver::is_platform_compatible(
            platform,
            pkg.os.as_deref(),
            pkg.cpu.as_deref(),
            pkg.libc.as_deref(),
        );
        if !compatible {
            *states.entry(key.clone()).or_default() |= SKIPPED;
        }
    }

    let mut queue: VecDeque<String> = states.keys().cloned().collect();
    while let Some(parent_key) = queue.pop_front() {
        let parent_state = states.get(&parent_key).copied().unwrap_or(0);
        let Some(dependent_entries) = children.get(&parent_key) else {
            continue;
        };
        for (child_key, is_opt_edge) in dependent_entries {
            let child_pkg = match lockfile.packages.get(child_key) {
                Some(p) => p,
                None => continue,
            };
            let child_is_optional = *is_opt_edge
                || child_pkg.is_effective_optional()
                || child_pkg.is_peer_optional()
                || child_pkg.optional == Some(true);
            let child_compatible = rnpm_solver::is_platform_compatible(
                platform,
                child_pkg.os.as_deref(),
                child_pkg.cpu.as_deref(),
                child_pkg.libc.as_deref(),
            );

            let child_state = states.entry(child_key.clone()).or_default();
            let mut next = 0;

            if parent_state & ACTIVE != 0 {
                if child_is_optional && !child_compatible {
                    next |= SKIPPED;
                } else {
                    next |= ACTIVE;
                }
            }
            if parent_state & SKIPPED != 0 {
                next |= SKIPPED;
            }

            let changed = (*child_state | next) != *child_state;
            *child_state |= next;
            if changed {
                queue.push_back(child_key.clone());
            }
        }
    }

    states
        .into_iter()
        .filter_map(|(key, state)| ((state & SKIPPED != 0) && (state & ACTIVE == 0)).then_some(key))
        .collect()
}

#[inline]
pub(crate) fn resolve_lockfile_dependency_path_borrowed<'l>(
    lockfile: &'l LockfileV3,
    parent_key: &str,
    dependency_name: &str,
    key_buf: &mut String,
) -> Option<(&'l str, &'l LockfilePackage)> {
    for scope in rnpm_solver::hoisting::iter_ancestor_scopes(parent_key) {
        key_buf.clear();
        if !scope.is_empty() {
            key_buf.push_str(scope);
            key_buf.push('/');
        }
        key_buf.push_str("node_modules/");
        key_buf.push_str(dependency_name);
        if let Some((k, p)) = lockfile.packages.get_key_value(key_buf.as_str()) {
            return Some((k.as_str(), p));
        }
    }
    None
}

pub fn resolve_lockfile_dependency_path(
    lockfile: &LockfileV3,
    parent_key: &str,
    dependency_name: &str,
) -> Option<String> {
    let mut key_buf = String::with_capacity(parent_key.len() + dependency_name.len() + 16);
    resolve_lockfile_dependency_path_borrowed(lockfile, parent_key, dependency_name, &mut key_buf)
        .map(|(k, _)| k.to_string())
}

/// Prunes unreferenced packages from lockfile based on reachability from manifest direct dependencies.
/// Returns the set of lockfile package paths (e.g. "node_modules/foo") that were pruned.
pub fn prune_lockfile(lockfile: &mut LockfileV3, manifest: &Manifest) -> HashSet<String> {
    // 1. Collect all root direct dependency names
    let mut root_dep_names = HashSet::new();
    for name in manifest.dependencies.keys() {
        root_dep_names.insert(name.clone());
    }
    for name in manifest.dev_dependencies.keys() {
        root_dep_names.insert(name.clone());
    }
    for name in manifest.optional_dependencies.keys() {
        root_dep_names.insert(name.clone());
    }
    for name in manifest.peer_dependencies.keys() {
        root_dep_names.insert(name.clone());
    }

    // 2. Breadth-First-Search from root to mark reachable lockfile keys
    let mut reachable_keys = HashSet::new();
    reachable_keys.insert(String::new()); // Root package "" is always reachable

    let mut queue: VecDeque<String> = VecDeque::new();

    // Direct root dependencies point to "node_modules/<name>"
    for dep_name in &root_dep_names {
        let key = format!("node_modules/{dep_name}");
        if lockfile.packages.contains_key(&key) {
            reachable_keys.insert(key.clone());
            queue.push_back(key);
        }
    }

    // Workspace packages and workspace links are entry points; external file links
    // (`node_modules/foo` with `link: true` not pointing at a workspace package)
    // must remain reachable from a manifest dependency to survive pruning.
    for (key, pkg) in &lockfile.packages {
        let is_workspace_link = pkg.link == Some(true)
            && pkg.resolved.as_deref().is_some_and(|target| {
                !target.contains("node_modules/") && lockfile.packages.contains_key(target)
            });
        if !key.contains("node_modules/") || is_workspace_link {
            reachable_keys.insert(key.clone());
            queue.push_back(key.clone());
        }
    }

    while let Some(current_key) = queue.pop_front() {
        if let Some(pkg) = lockfile.packages.get(&current_key) {
            if pkg.link == Some(true) {
                if let Some(target_rel) = &pkg.resolved {
                    if !reachable_keys.contains(target_rel) {
                        reachable_keys.insert(target_rel.clone());
                        queue.push_back(target_rel.clone());
                    }
                }
            }
            let mut all_deps = Vec::new();
            if let Some(deps) = &pkg.dependencies {
                all_deps.extend(deps.keys().cloned());
            }
            if !current_key.contains("node_modules/") {
                if let Some(dev_deps) = &pkg.dev_dependencies {
                    all_deps.extend(dev_deps.keys().cloned());
                }
            }
            if let Some(opt_deps) = &pkg.optional_dependencies {
                all_deps.extend(opt_deps.keys().cloned());
            }
            if let Some(peer_deps) = &pkg.peer_dependencies {
                all_deps.extend(peer_deps.keys().cloned());
            }

            for dep_name in all_deps {
                // Resolution in node_modules tree: check closest scope up through parent ancestors to root
                let target_key = resolve_lockfile_dependency_path(lockfile, &current_key, &dep_name);
                if let Some(k) = target_key {
                    if !reachable_keys.contains(&k) {
                        reachable_keys.insert(k.clone());
                        queue.push_back(k);
                    }
                }
            }
        }
    }

    // 3. Remove all unreachable keys (excluding "" and workspace package entries)
    let mut pruned = HashSet::new();
    let all_keys: Vec<String> = lockfile.packages.keys().cloned().collect();

    for key in all_keys {
        if !key.is_empty() && key.contains("node_modules/") && !reachable_keys.contains(&key) {
            lockfile.packages.remove(&key);
            pruned.insert(key);
        }
    }

    pruned
}

fn is_safe_bin_filename(bin_name: &str) -> bool {
    !bin_name.is_empty()
        && bin_name != "."
        && bin_name != ".."
        && !bin_name.contains('/')
        && !bin_name.contains('\\')
        && !bin_name.contains("..")
        && !bin_name.contains(':')
        && !bin_name.contains('\0')
}

/// Strictly verify that `rel_dir` refers to an exact package installation slot under a
/// `node_modules` directory (e.g. `node_modules/pkg`, `node_modules/@scope/pkg`,
/// `packages/ws/node_modules/pkg`, or nested `.../node_modules/a/node_modules/b`),
/// rejecting substring matches (`foo_node_modules/bar`), `.bin`, or arbitrary paths.
fn is_valid_package_slot(rel_dir: &str, require_root_nm: bool) -> bool {
    if rel_dir.is_empty()
        || rel_dir.starts_with('/')
        || rel_dir.ends_with('/')
        || rel_dir.contains("..")
        || rel_dir.contains(':')
        || rel_dir.contains('\\')
        || rel_dir.contains('\0')
    {
        return false;
    }
    let segs: Vec<&str> = rel_dir.split('/').collect();
    if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return false;
    }
    let Some(first_nm) = segs.iter().position(|&s| s == "node_modules") else {
        return false;
    };
    if require_root_nm && first_nm != 0 {
        return false;
    }
    let mut i = first_nm;
    while i < segs.len() {
        if segs[i] != "node_modules" {
            return false;
        }
        i += 1;
        if i >= segs.len() {
            return false;
        }
        let first = segs[i];
        if first.starts_with('@') {
            if first.len() <= 1 || i + 1 >= segs.len() {
                return false;
            }
            let pkg = segs[i + 1];
            if pkg.is_empty() || pkg.starts_with('.') || pkg == "node_modules" {
                return false;
            }
            i += 2;
        } else {
            if first.starts_with('.') || first == "node_modules" {
                return false;
            }
            i += 1;
        }
    }
    true
}

/// Return true iff no existing path component from `base` down through `path` (inclusive,
/// or exclusive of the leaf when `include_leaf == false`) is a symlink or NTFS junction.
fn has_no_symlink_components(base: &Path, path: &Path, include_leaf: bool) -> bool {
    let clean_base = path_clean::clean(base);
    let clean_path = path_clean::clean(path);
    let Ok(rel) = clean_path.strip_prefix(&clean_base) else {
        return false;
    };
    let comps: Vec<_> = rel.components().collect();
    let check_len = if include_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    let mut cursor = clean_base;
    for comp in &comps[..check_len] {
        cursor.push(comp.as_os_str());
        if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
            if meta.file_type().is_symlink() || is_junction(&cursor).unwrap_or(false) {
                return false;
            }
        }
    }
    true
}

/// Verify that `target_bin_dir` lies under `loc_base_dir` and neither `target_bin_dir`
/// itself nor any ancestor between `loc_base_dir` and `target_bin_dir` is a symlink/junction.
fn validate_safe_bin_dir(loc_base_dir: &Path, target_bin_dir: &Path) -> bool {
    let clean_base = path_clean::clean(loc_base_dir);
    let clean_bin = path_clean::clean(target_bin_dir);
    clean_bin.starts_with(&clean_base)
        && clean_bin != clean_base
        && has_no_symlink_components(&clean_base, &clean_bin, true)
}

/// Validate that a relative package removal/link path is a genuine package slot strictly
/// under `loc_base_dir`, contains no traversal/illegal path components, and traverses no
/// symlink or NTFS junction ancestors that could redirect operations outside.
fn validate_safe_nm_removal_path(
    loc_base_dir: &Path,
    rel_dir: &str,
    require_root_nm: bool,
) -> Option<PathBuf> {
    if !is_valid_package_slot(rel_dir, require_root_nm) {
        return None;
    }
    if rnpm_fs::validate_entry_path(Path::new(rel_dir)).is_err() {
        return None;
    }
    let clean_base = path_clean::clean(loc_base_dir);
    let target_path = path_clean::clean(clean_base.join(rel_dir));
    if !target_path.starts_with(&clean_base) || target_path == clean_base {
        return None;
    }
    if require_root_nm {
        let clean_nm = clean_base.join("node_modules");
        if !target_path.starts_with(&clean_nm) || target_path == clean_nm {
            return None;
        }
    }
    if !has_no_symlink_components(&clean_base, &target_path, false) {
        return None;
    }
    Some(target_path)
}

fn manifest_declares_file_target(
    manifest_dir: &Path,
    manifest: &Manifest,
    cleaned_target: &Path,
) -> Option<PathBuf> {
    let clean_base = path_clean::clean(manifest_dir);
    manifest
        .dependencies
        .values()
        .chain(manifest.dev_dependencies.values())
        .chain(manifest.optional_dependencies.values())
        .chain(manifest.peer_dependencies.values())
        .filter_map(|spec| spec.strip_prefix("file:"))
        .find_map(|rel| {
            let rel_trimmed = rel.trim();
            if rel_trimmed.contains('\0') {
                return None;
            }
            let authorized = path_clean::clean(clean_base.join(rel_trimmed));
            (authorized == cleaned_target).then_some(authorized)
        })
}

/// Verify that if `target_dir` exists on disk, its canonical target matches `authorized_path`
/// (or stays inside `canon_bound` with no symlink escapes when verifying an in-project path).
fn verify_canonical_link_target(target_dir: &Path, authorized_path: &Path) -> bool {
    match (target_dir.canonicalize(), authorized_path.canonicalize()) {
        (Ok(ct), Ok(ca)) => ct == ca,
        (Err(e1), Err(e2))
            if e1.kind() == std::io::ErrorKind::NotFound
                && e2.kind() == std::io::ErrorKind::NotFound =>
        {
            true
        }
        _ => false,
    }
}

fn is_trusted_link_target(
    project_dir: &Path,
    root_manifest: &Manifest,
    workspace_members: &[rnpm_core::workspace::WorkspaceMember],
    lockfile: &LockfileV3,
    pkg_key: &str,
    target_rel: &str,
    target_dir: &Path,
) -> bool {
    let clean_proj = path_clean::clean(project_dir);
    let cleaned_target = path_clean::clean(target_dir);

    // 1. Self-link pointing at the root project itself.
    if target_rel.is_empty() || cleaned_target == clean_proj {
        let expected_name = root_manifest
            .name
            .as_deref()
            .or((!lockfile.name.is_empty()).then_some(lockfile.name.as_str()));
        let link_name = pkg_key
            .rsplit_once("node_modules/")
            .map(|(_, name)| name)
            .unwrap_or(pkg_key);
        if expected_name.is_some_and(|n| n == link_name)
            && verify_canonical_link_target(target_dir, &clean_proj)
        {
            return true;
        }
    }

    // 2. Discovered workspace member or path matching declared root `workspaces` patterns
    //    (npm 11.20.0 allows absent workspace folders declared in `package-lock.json`),
    //    rejecting any symlink/junction component that redirects outside `project_dir`.
    if let Some(ws_member) = workspace_members
        .iter()
        .find(|m| path_clean::clean(&m.path) == cleaned_target)
    {
        if has_no_symlink_components(&clean_proj, &cleaned_target, true)
            && verify_canonical_link_target(target_dir, &ws_member.path)
        {
            return true;
        }
    }
    if cleaned_target.starts_with(&clean_proj)
        && cleaned_target != clean_proj
        && has_no_symlink_components(&clean_proj, &cleaned_target, true)
        && root_manifest.workspaces.as_ref().is_some_and(|ws| {
            let patterns = match ws {
                rnpm_core::manifest::PackageWorkspaces::List(p) => p.as_slice(),
                rnpm_core::manifest::PackageWorkspaces::Config { packages } => packages.as_slice(),
            };
            rnpm_core::workspace::path_matches_workspace_patterns(target_rel, patterns)
        })
    {
        if let Ok(canon_proj) = clean_proj.canonicalize() {
            let canon_ok = match target_dir.canonicalize() {
                Ok(ct) => ct.starts_with(&canon_proj),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            };
            if canon_ok {
                return true;
            }
        }
    }

    // 3. Explicitly declared `file:` dependency in the root manifest or a workspace manifest.
    if let Some(auth) = manifest_declares_file_target(&clean_proj, root_manifest, &cleaned_target) {
        if verify_canonical_link_target(target_dir, &auth) {
            return true;
        }
    }
    for ws in workspace_members {
        if let Some(auth) = manifest_declares_file_target(&ws.path, &ws.manifest, &cleaned_target) {
            if verify_canonical_link_target(target_dir, &auth) {
                return true;
            }
        }
    }

    // 4. Transitive in-project `file:` dependency verified against the parent package's actual
    //    on-disk `package.json` manifest (never trusting lockfile self-authorization) with
    //    no symlink/junction escapes outside `project_dir`.
    if cleaned_target.starts_with(&clean_proj)
        && cleaned_target != clean_proj
        && has_no_symlink_components(&clean_proj, &cleaned_target, true)
    {
        if let Ok(canon_proj) = clean_proj.canonicalize() {
            let target_canon_ok = match target_dir.canonicalize() {
                Ok(ct) => ct.starts_with(&canon_proj),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(_) => false,
            };
            if target_canon_ok {
                for (entry_key, entry_pkg) in &lockfile.packages {
                    if entry_key.is_empty()
                        || entry_pkg.link == Some(true)
                        || entry_key.contains("..")
                        || entry_key.contains('\0')
                    {
                        continue;
                    }
                    let entry_base = path_clean::clean(clean_proj.join(entry_key));
                    if !entry_base.starts_with(&clean_proj)
                        || !has_no_symlink_components(&clean_proj, &entry_base, true)
                    {
                        continue;
                    }
                    let parent_manifest_path = entry_base.join("package.json");
                    if let Ok(parent_manifest) =
                        Manifest::from_file_readonly(&parent_manifest_path)
                    {
                        if let Some(auth) = manifest_declares_file_target(
                            &entry_base,
                            &parent_manifest,
                            &cleaned_target,
                        ) {
                            if verify_canonical_link_target(target_dir, &auth) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. In-tree cycle-closing link from a nested `node_modules/` slot to an existing non-link
    //    `node_modules/` package entry (at root or under a workspace) for the same package inside
    //    `project_dir`.
    if pkg_key.contains("/node_modules/")
        && is_in_tree_nm_slot(target_rel)
        && !target_rel.contains("..")
        && cleaned_target.starts_with(&clean_proj)
        && has_no_symlink_components(&clean_proj, &cleaned_target, true)
    {
        let link_install_name = pkg_key.rsplit_once("node_modules/").map(|(_, n)| n);
        let target_install_name = target_rel.rsplit_once("node_modules/").map(|(_, n)| n);
        if let (Some(link_name), Some(target_pkg)) =
            (link_install_name, lockfile.packages.get(target_rel))
        {
            let target_matches_name = target_pkg.name.as_deref() == Some(link_name)
                || target_install_name == Some(link_name);
            if target_pkg.link != Some(true) && target_matches_name {
                if let Ok(canon_proj) = clean_proj.canonicalize() {
                    let canon_ok = match target_dir.canonicalize() {
                        Ok(ct) => ct.starts_with(&canon_proj),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    };
                    if canon_ok {
                        return true;
                    }
                }
            }
        }
    }

    false
}

#[inline]
fn is_in_tree_nm_slot(rel: &str) -> bool {
    rel.starts_with("node_modules/") || rel.contains("/node_modules/")
}

fn materialize_deferred_nm_links(
    deferred: &mut Vec<(PathBuf, PathBuf)>,
    packages_installed: &mut usize,
) -> Result<()> {
    for (link_path, target_dir) in deferred.drain(..) {
        if let Some(parent) = link_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if link_path.exists() || rnpm_fs::is_junction(&link_path).unwrap_or(false) {
            let _ = rnpm_fs::remove_junction(&link_path);
            if link_path.exists() && !rnpm_fs::is_junction(&link_path).unwrap_or(false) {
                let _ = rnpm_fs::remove_dir_all_safe(&link_path);
            }
        }
        rnpm_fs::junction::create_directory_link(&link_path, &target_dir).map_err(|e| {
            anyhow!(
                "Failed to link package at '{}' -> '{}': {e}",
                link_path.display(),
                target_dir.display()
            )
        })?;
        *packages_installed += 1;
    }
    Ok(())
}

/// BFS reachability over `scope_dir/node_modules` for lockfile-less `rnpm uninstall`:
/// starts from `root_seeds` plus every retained non-candidate package and traverses
/// through any reached candidate packages' own manifests so transitive deps of retained
/// packages (e.g. retained C -> candidate B -> candidate A) are preserved.
fn collect_reachable_packages_in_scope(
    scope_dir: &Path,
    root_seeds: &[String],
    candidate_pkg_names: &HashSet<String>,
) -> HashSet<String> {
    let mut pkg_dirs_by_name: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut retained_top_level: Vec<String> = Vec::new();
    for rel_path in crate::prune::scan_node_modules(scope_dir).unwrap_or_default() {
        let Some(pkg_name) = rel_path
            .rsplit_once("node_modules/")
            .map(|(_, name)| name.to_string())
        else {
            continue;
        };
        let is_top_level = rel_path == format!("node_modules/{pkg_name}");
        if is_top_level && !candidate_pkg_names.contains(&pkg_name) {
            retained_top_level.push(pkg_name.clone());
        }
        pkg_dirs_by_name
            .entry(pkg_name)
            .or_default()
            .push(scope_dir.join(&rel_path));
    }

    let mut reachable: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for seed in root_seeds.iter().chain(retained_top_level.iter()) {
        if reachable.insert(seed.clone()) {
            queue.push_back(seed.clone());
        }
    }

    while let Some(current_pkg) = queue.pop_front() {
        if let Some(dirs) = pkg_dirs_by_name.get(&current_pkg) {
            for dir in dirs {
                if let Ok(dep_manifest) = Manifest::from_file_readonly(dir.join("package.json")) {
                    for dep in dep_manifest
                        .dependencies
                        .keys()
                        .chain(dep_manifest.optional_dependencies.keys())
                        .chain(dep_manifest.peer_dependencies.keys())
                    {
                        if reachable.insert(dep.clone()) {
                            queue.push_back(dep.clone());
                        }
                    }
                }
            }
        }
    }

    reachable
}

/// Remove a validated package directory and its shims from its enclosing `.bin` directory,
/// never following symlinks or junctions on either the package ancestors or `.bin`.
fn remove_validated_nm_package(
    loc_base_dir: &Path,
    node_modules_dir: &Path,
    root_bin_dir: &Path,
    rel_dir: &str,
    require_root_nm: bool,
) {
    let Some(target_path) = validate_safe_nm_removal_path(loc_base_dir, rel_dir, require_root_nm)
    else {
        warn!("Skipping unsafe package removal path '{rel_dir}'");
        return;
    };
    let is_junc = is_junction(&target_path).unwrap_or(false);
    if target_path.exists() || is_junc {
        let pkg_bin_dir =
            crate::link::find_enclosing_bin_dir(&target_path, root_bin_dir, node_modules_dir);
        if validate_safe_bin_dir(loc_base_dir, &pkg_bin_dir) {
            if let Ok(pkg_manifest) =
                Manifest::from_file_readonly(target_path.join("package.json"))
            {
                for (bin_name, _) in pkg_manifest.bin_entries() {
                    if !is_safe_bin_filename(&bin_name) {
                        continue;
                    }
                    let _ = std::fs::remove_file(pkg_bin_dir.join(&bin_name));
                    #[cfg(windows)]
                    {
                        let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.cmd")));
                        let _ = std::fs::remove_file(pkg_bin_dir.join(format!("{bin_name}.ps1")));
                    }
                }
            }
        }
        if is_junc {
            let _ = remove_junction(&target_path);
        } else if target_path.is_dir() {
            let _ = rnpm_fs::remove_dir_all_safe(&target_path);
        } else {
            let _ = std::fs::remove_file(&target_path);
        }
        // Clean up empty parent `@scope` directory if applicable.
        if let Some(parent) = target_path.parent() {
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
    }
}

/// Unlinks `path` if it is a symlink or NTFS junction without touching its target.
fn unlink_symlinked_dir(path: &Path) -> Result<()> {
    if rnpm_fs::is_junction(path).unwrap_or(false)
        || std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
    {
        rnpm_fs::remove_junction(path).with_context(|| {
            format!(
                "Failed to unlink symlinked directory at {}",
                path.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
