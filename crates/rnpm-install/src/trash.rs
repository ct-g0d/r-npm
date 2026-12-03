//! Fast background trash deletion engine.
//!
//! When removing package directories or wiping `node_modules` in `ci`:
//! - Atomically renames the directory to `node_modules/.rnpm-trash-<uuid>`
//!   (or `.rnpm-trash-<uuid>` in parent directory). This is a single, instantaneous
//!   directory metadata move on NTFS/Windows.
//! - Spawns a background thread to asynchronously remove the directory off the
//!   critical path (~0ms critical path latency).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

static TRASH_COUNTER: AtomicU64 = AtomicU64::new(1);
static ACTIVE_HANDLES: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());
static ACTIVE_TRASH_PATHS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

struct ActiveTrashPathGuard(PathBuf);

impl ActiveTrashPathGuard {
    // Register before rename makes the trash path visible to a concurrent cleanup sweep.
    fn register(path: PathBuf) -> Self {
        let mut set = ACTIVE_TRASH_PATHS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.insert(path.clone());
        Self(path)
    }
}

impl Drop for ActiveTrashPathGuard {
    fn drop(&mut self) {
        let mut set = ACTIVE_TRASH_PATHS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        set.remove(&self.0);
    }
}

fn unlink_reparse_or_symlink(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if rnpm_fs::remove_junction(path).is_ok()
            || std::fs::remove_dir(path).is_ok()
            || std::fs::remove_file(path).is_ok()
        {
            return Ok(());
        }
        std::fs::remove_file(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::remove_file(path)
    }
}

/// Generates a unique UUID-style identifier for trash directories.
pub fn generate_trash_id() -> String {
    let count = TRASH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let part1 = pid;
    let part2 = ((nanos >> 32) & 0xffff) as u16;
    let part3 = 0x4000 | ((count & 0x0fff) as u16); // UUID v4-ish version bits
    let part4 = 0x8000 | (((nanos >> 16) & 0x3fff) as u16); // UUID variant bits
    let part5 = (nanos & 0xffffffffffff) as u64;

    format!("{part1:08x}-{part2:04x}-{part3:04x}-{part4:04x}-{part5:012x}")
}

/// A handle to an active background trash deletion.
pub struct TrashHandle {
    pub trash_path: PathBuf,
    thread_handle: Option<std::thread::JoinHandle<()>>,
}

impl TrashHandle {
    /// Wait for the background deletion thread to finish.
    pub fn wait(&mut self) -> std::thread::Result<()> {
        if let Some(handle) = self.thread_handle.take() {
            handle.join()
        } else {
            Ok(())
        }
    }

    /// Check if background thread has finished.
    pub fn is_finished(&self) -> bool {
        self.thread_handle
            .as_ref()
            .map(|h| h.is_finished())
            .unwrap_or(true)
    }
}

/// Registers an active background trash deletion handle.
fn register_active_handle(handle: std::thread::JoinHandle<()>) {
    let mut list = ACTIVE_HANDLES.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|h| !h.is_finished());
    list.push(handle);
}

/// Waits for all currently active background trash deletions to complete.
pub fn wait_all_trash_deletions() {
    let handles: Vec<_> = {
        let mut list = ACTIVE_HANDLES.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *list)
    };

    for handle in handles {
        let _ = handle.join();
    }
}

/// Spawns a detached background child process to delete `trash_path` off the critical path.
///
/// On Windows, this creates a detached process with `DETACHED_PROCESS` and `CREATE_NEW_PROCESS_GROUP`,
/// allowing the deletion to outlive the calling `rnpm` process without blocking exit.
pub fn spawn_detached_worker(trash_path: &Path) -> bool {
    spawn_detached_worker_for_paths(std::iter::once(trash_path))
}

fn spawn_detached_worker_for_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };

    let is_rnpm = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("rnpm"))
        .unwrap_or(false);

    if !is_rnpm {
        return false;
    }

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("__internal_clean_trash").args(paths);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS (0x00000008) | CREATE_NEW_PROCESS_GROUP (0x00000200) | CREATE_NO_WINDOW (0x08000000)
        cmd.creation_flags(0x08000208);
    }

    cmd.spawn().is_ok()
}

/// Scans `project_dir` (skipping `node_modules`, which `ci` is about to replace wholesale)
/// for any leftover `.rnpm-trash-*` directories from previous runs and removes them.
pub fn cleanup_leftover_trash_root_only(project_dir: &Path) {
    let mut paths = Vec::new();
    collect_stale_trash_paths(project_dir, &mut paths);
    clean_stale_trash_paths(paths);
}

/// Scans `project_dir` and `project_dir/node_modules` for any leftover `.rnpm-trash-*` directories
/// from previous runs, recovers any interrupted `.rnpm-restore-*` package backups, and removes stale trash.
pub fn cleanup_leftover_trash(project_dir: &Path) -> std::io::Result<()> {
    let nm = project_dir.join("node_modules");
    let mut paths = Vec::new();
    if nm.is_dir() {
        recover_interrupted_package_backups(&nm)?;
        collect_stale_trash_paths(&nm, &mut paths);
    }
    collect_stale_trash_paths(project_dir, &mut paths);
    clean_stale_trash_paths(paths);
    Ok(())
}

/// Crash-recovery journal for oversized-package publication.
/// Written atomically before moving preserved nested `node_modules` children into staging,
/// marked `committed: true` only after directory publication and Windows junction recreation
/// both succeed, and deleted once cleanup finishes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct PublishTransactionJournal {
    pub pid: u32,
    pub backup_name: Option<String>,
    /// Project-`node_modules`-relative path of the original live entry (e.g. `@Scope/pkg`,
    /// `lodash`, or `parent/node_modules/child`) so case-only `@Scope` -> `@scope` replacements
    /// restore strictly to the original path on case-sensitive volumes.
    pub orig_rel_path: Option<String>,
    pub dest_name: String,
    pub stage_name: String,
    pub preserved_moves: Vec<String>,
    pub committed: bool,
}

pub(crate) fn write_publish_journal_atomic(
    journal_path: &Path,
    journal: &PublishTransactionJournal,
) -> std::io::Result<()> {
    let data = serde_json::to_vec(journal)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let tmp_path = journal_path.with_extension("json.tmp");
    std::fs::write(&tmp_path, &data)?;
    if let Err(e) = std::fs::rename(&tmp_path, journal_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn is_safe_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && rnpm_fs::validate_entry_path(Path::new(name)).is_ok()
}

pub(crate) fn is_safe_nm_rel_path(rel: &str) -> bool {
    rel.split('/').all(is_safe_single_component)
}

fn is_safe_preserved_rel(rel: &str) -> bool {
    let Some(rest) = rel.strip_prefix("node_modules/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    match parts.as_slice() {
        [pkg] => is_safe_single_component(pkg),
        [scope, pkg] => {
            scope.starts_with('@') && is_safe_single_component(scope) && is_safe_single_component(pkg)
        }
        _ => false,
    }
}

fn path_exists_strict(path: &Path) -> Result<bool, std::io::Error> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn parse_orphan_stage_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(".rnpm-stage-")?;
    let after_p = rest.strip_prefix('p')?;
    let digits = after_p.split('-').next()?;
    digits.parse::<u32>().ok()
}

fn acquire_cross_process_recovery_lock(nm_root: &Path) -> std::io::Result<std::fs::File> {
    // Keep the lock in the project across temp-directory changes and node_modules swaps.
    let lock_path = nm_root.with_file_name(".rnpm-recovery.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

fn is_publish_journal(name: &str) -> bool {
    name.starts_with(".rnpm-tx-") && name.ends_with(".json")
}

fn read_publish_journal(path: &Path) -> Result<PublishTransactionJournal, ()> {
    let bytes = std::fs::read(path).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn read_inactive_publish_journal(
    path: &Path,
    owner_is_alive: impl FnOnce(u32) -> bool,
) -> Result<Option<PublishTransactionJournal>, ()> {
    let observed = read_publish_journal(path)?;
    if owner_is_alive(observed.pid) {
        return Ok(None);
    }
    // The owner could have updated the journal before exiting.
    let finalized = read_publish_journal(path)?;
    if finalized.pid != observed.pid || finalized.stage_name != observed.stage_name {
        return Err(());
    }
    Ok(Some(finalized))
}

fn is_safe_restore_parent(nm_root: &Path, orig: &Path) -> bool {
    orig.ancestors()
        .skip(1)
        .take_while(|ancestor| *ancestor != nm_root)
        .all(|ancestor| match std::fs::symlink_metadata(ancestor) {
            Ok(meta) => meta.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&meta),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        })
}

fn has_recovery_artifacts_in_dir(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_publish_journal(&name_str) || parse_orphan_stage_pid(&name_str).is_some()
        {
            return true;
        }
        let path = entry.path();
        if !name_str.starts_with('.')
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m))
        {
            if name_str.starts_with('@') {
                if has_recovery_artifacts_in_dir(&path) {
                    return true;
                }
            } else {
                let nested_nm = path.join("node_modules");
                if std::fs::symlink_metadata(&nested_nm)
                    .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m))
                    && has_recovery_artifacts_in_dir(&nested_nm)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn recover_journal_transaction(
    nm_root: &Path,
    dir: &Path,
    journal_path: &Path,
) -> Result<(), ()> {
    match path_exists_strict(journal_path) {
        Ok(false) => return Ok(()),
        Ok(true) => {}
        Err(_) => return Err(()),
    }
    let Some(journal) = read_inactive_publish_journal(journal_path, is_process_alive)? else {
        return Ok(());
    };
    if !is_safe_single_component(&journal.dest_name)
        || !is_safe_single_component(&journal.stage_name)
        || journal.backup_name.is_some() != journal.orig_rel_path.is_some()
        || journal
            .backup_name
            .as_deref()
            .is_some_and(|n| !is_safe_single_component(n))
        || journal
            .orig_rel_path
            .as_deref()
            .is_some_and(|rel| !is_safe_nm_rel_path(rel))
        || journal
            .preserved_moves
            .iter()
            .any(|rel| !is_safe_preserved_rel(rel))
    {
        return Err(());
    }

    let stage_path = dir.join(&journal.stage_name);
    let dest_path = dir.join(&journal.dest_name);
    let backup_path = journal.backup_name.as_deref().map(|n| dir.join(n));
    let orig_path = if let Some(orig_rel) = journal.orig_rel_path.as_deref() {
        let dest_rel = dest_path.strip_prefix(nm_root).map_err(|_| ())?;
        let dest_rel = dest_rel
            .to_str()
            .ok_or(())?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let orig = nm_root.join(orig_rel);
        if !orig_rel.eq_ignore_ascii_case(&dest_rel) || !is_safe_restore_parent(nm_root, &orig) {
            return Err(());
        }
        Some(orig)
    } else {
        None
    };

    if journal.committed {
        if let Some(ref bak) = backup_path {
            match path_exists_strict(bak) {
                Ok(true) => {
                    let removed = rnpm_fs::remove_dir_all_safe(bak).is_ok()
                        || rnpm_fs::remove_junction(bak).is_ok()
                        || std::fs::remove_file(bak).is_ok();
                    if !removed {
                        return Ok(());
                    }
                }
                Ok(false) => {}
                Err(_) => return Ok(()),
            }
        }
        match path_exists_strict(&stage_path) {
            Ok(true) => {
                if rnpm_fs::remove_dir_all_safe(&stage_path).is_err() {
                    return Ok(());
                }
            }
            Ok(false) => {}
            Err(_) => return Ok(()),
        }
        let _ = std::fs::remove_file(journal_path);
        return Ok(());
    }

    // Uncommitted transaction: reverse ONLY the recorded `preserved_moves` back into backup,
    // keeping every directory and the journal intact if any metadata check or restore fails.
    if let Some(ref bak) = backup_path {
        let bak_exists = match path_exists_strict(bak) {
            Ok(b) => b,
            Err(_) => return Ok(()),
        };
        if bak_exists {
            for rel in journal.preserved_moves.iter().rev() {
                let dst_in_bak = bak.join(rel);
                match path_exists_strict(&dst_in_bak) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(_) => return Ok(()),
                }
                let src_in_stage = stage_path.join(rel);
                let src_in_dest = dest_path.join(rel);
                let src_to_move = match path_exists_strict(&src_in_stage) {
                    Ok(true) => Some(src_in_stage),
                    Ok(false) => match path_exists_strict(&src_in_dest) {
                        Ok(true) => Some(src_in_dest),
                        Ok(false) => None,
                        Err(_) => return Ok(()),
                    },
                    Err(_) => return Ok(()),
                };
                let Some(src_path) = src_to_move else {
                    return Ok(());
                };
                if let Some(p) = dst_in_bak.parent() {
                    if std::fs::create_dir_all(p).is_err() {
                        return Ok(());
                    }
                }
                let moved = rnpm_fs::replace_dir_with_retries(&src_path, &dst_in_bak, 10).is_ok()
                    || std::fs::rename(&src_path, &dst_in_bak).is_ok();
                if !moved {
                    return Ok(());
                }
            }

            // All recorded preserved children are back in `bak`. Remove any partial published
            // `dest_path` before restoring `bak` -> `orig_path`.
            match path_exists_strict(&dest_path) {
                Ok(true) => {
                    let removed = rnpm_fs::remove_dir_all_safe(&dest_path).is_ok()
                        || rnpm_fs::remove_junction(&dest_path).is_ok()
                        || std::fs::remove_file(&dest_path).is_ok();
                    if !removed {
                        return Ok(());
                    }
                }
                Ok(false) => {}
                Err(_) => return Ok(()),
            }

            if let Some(ref orig) = orig_path {
                if let Some(orig_parent) = orig.parent() {
                    if std::fs::create_dir_all(orig_parent).is_err() {
                        return Ok(());
                    }
                }
                let restored = std::fs::rename(bak, orig).is_ok()
                    || rnpm_fs::replace_dir_with_retries(bak, orig, 10).is_ok();
                if !restored {
                    return Ok(());
                }
            }
        }
    }

    match path_exists_strict(&stage_path) {
        Ok(true) => {
            if rnpm_fs::remove_dir_all_safe(&stage_path).is_err() {
                return Ok(());
            }
        }
        Ok(false) => {}
        Err(_) => return Ok(()),
    }
    let _ = std::fs::remove_file(journal_path);
    Ok(())
}

fn sweep_orphan_stages(dir: &Path, mut candidates: Vec<(u32, PathBuf)>) -> Result<(), ()> {
    candidates.retain(|(pid, _)| !is_process_alive(*pid));
    if candidates.is_empty() {
        return Ok(());
    }

    // An owner may have written its journal after the first scan and then exited.
    // Inspect the directory again after observing that each candidate's owner is dead.
    let mut journaled_stages = std::collections::HashSet::new();
    for entry in std::fs::read_dir(dir).map_err(|_| ())? {
        let entry = entry.map_err(|_| ())?;
        if is_publish_journal(&entry.file_name().to_string_lossy()) {
            journaled_stages.insert(read_publish_journal(&entry.path())?.stage_name);
        }
    }
    for (_, stage) in candidates {
        if stage.file_name().is_some_and(|name| {
            !journaled_stages.contains(name.to_string_lossy().as_ref())
        }) {
            let _ = rnpm_fs::remove_dir_all_safe(&stage);
        }
    }
    Ok(())
}

fn recover_interrupted_backups_in_dir(nm_root: &Path, dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut journals: Vec<std::path::PathBuf> = Vec::new();
    let mut orphan_stages = Vec::new();
    let mut sub_dirs: Vec<std::path::PathBuf> = Vec::new();
    let mut safe_to_sweep_orphans = true;

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            safe_to_sweep_orphans = false;
            continue;
        };
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        if is_publish_journal(&name_str) {
            journals.push(path);
        } else if let Some(pid) = parse_orphan_stage_pid(&name_str) {
            orphan_stages.push((pid, path));
        } else if !name_str.starts_with('.')
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m))
        {
            if name_str.starts_with('@') {
                sub_dirs.push(path);
            } else {
                let nested_nm = path.join("node_modules");
                if std::fs::symlink_metadata(&nested_nm)
                    .is_ok_and(|m| m.is_dir() && !rnpm_fs::is_reparse_or_symlink_meta(&m))
                {
                    sub_dirs.push(nested_nm);
                }
            }
        }
    }

    for jp in journals {
        if recover_journal_transaction(nm_root, dir, &jp).is_err() {
            // An unreadable or malformed journal may protect a stage holding preserved children.
            safe_to_sweep_orphans = false;
        }
    }

    if safe_to_sweep_orphans {
        let _ = sweep_orphan_stages(dir, orphan_stages);
    }

    for sub in sub_dirs {
        recover_interrupted_backups_in_dir(nm_root, &sub);
    }
}

/// Recovers any interrupted oversized-package publication transactions recorded in
/// `.rnpm-tx-*.json` under a cross-process exclusive recovery lock, reversing only the
/// recorded preserved child moves on uncommitted transactions and cleaning up stale backups
/// only on committed transactions.
pub fn recover_interrupted_package_backups(node_modules_dir: &Path) -> std::io::Result<()> {
    if !has_recovery_artifacts_in_dir(node_modules_dir) {
        return Ok(());
    }
    let _lock = acquire_cross_process_recovery_lock(node_modules_dir).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!(
                "Cannot acquire install recovery lock for '{}': {e}",
                node_modules_dir.display()
            ),
        )
    })?;
    recover_interrupted_backups_in_dir(node_modules_dir, node_modules_dir);
    Ok(())
}

fn clean_stale_trash_paths(mut paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    {
        let active = ACTIVE_TRASH_PATHS.lock().unwrap_or_else(|e| e.into_inner());
        paths.retain(|path| !active.contains(path));
    }
    // Leave room for the executable and argument quoting in Windows' command-line limit.
    const ARGUMENT_BUDGET: usize = 16 * 1024;
    let mut start = 0;
    let mut argument_length = 0;
    for (index, path) in paths.iter().enumerate() {
        let path_length = path.as_os_str().len().saturating_mul(2).saturating_add(3);
        if index > start && argument_length + path_length > ARGUMENT_BUDGET {
            clean_stale_trash_batch(&paths[start..index]);
            start = index;
            argument_length = 0;
        }
        argument_length += path_length;
    }
    if start < paths.len() {
        clean_stale_trash_batch(&paths[start..]);
    }
}

fn clean_stale_trash_batch(paths: &[PathBuf]) {
    if !spawn_detached_worker_for_paths(paths.iter().map(PathBuf::as_path)) {
        for path in paths {
            let _ = rnpm_fs::remove_dir_all_safe(path);
        }
    }
}

fn collect_stale_trash_paths(parent: &Path, paths: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(parent) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if name_str.starts_with(".rnpm-trash") {
                paths.push(entry.path());
            } else if name_str.starts_with('@') && entry.file_type().is_ok_and(|t| t.is_dir()) {
                if let Ok(scoped_entries) = std::fs::read_dir(entry.path()) {
                    for scoped_entry in scoped_entries.flatten() {
                        let s_name = scoped_entry.file_name();
                        if s_name.to_string_lossy().starts_with(".rnpm-trash") {
                            paths.push(scoped_entry.path());
                        }
                    }
                }
            }
        }
    }
}

fn parse_staging_owner_pid(name: &str) -> Option<u32> {
    let (_, after) = name.rsplit_once(".tmp-p")?;
    let digits = after.split('-').next()?;
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(windows)]
    {
        extern "system" {
            fn OpenProcess(
                dwDesiredAccess: u32,
                bInheritHandle: i32,
                dwProcessId: u32,
            ) -> *mut std::ffi::c_void;
            fn GetExitCodeProcess(hProcess: *mut std::ffi::c_void, lpExitCode: *mut u32) -> i32;
            fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: u32 = 5;
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe { CloseHandle(handle) };
        ok != 0 && exit_code == STILL_ACTIVE
    }
    #[cfg(unix)]
    {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const EPERM: i32 = 1;
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        let rc = unsafe { kill(pid_i32, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(EPERM)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = pid;
        true
    }
}

/// Returns `true` when `name` is a `.store` staging directory owned by a currently live process
/// and therefore must not be deleted by concurrent cleanup or store sweeps.
pub fn is_live_store_staging_name(name: &str) -> bool {
    name.starts_with('.')
        && name.contains(".tmp-")
        && parse_staging_owner_pid(name).is_some_and(is_process_alive)
}

fn should_clean_store_staging_entry(name: &str) -> bool {
    if !name.starts_with('.') || !name.contains(".tmp-") {
        return false;
    }
    !is_live_store_staging_name(name)
}

/// Removes interrupted `.store` staging temporary directories (`.*.tmp-*`) left behind by
/// crashed isolated extractions, skipping staging dirs owned by live processes and checking
/// both top-level `store_dir` and `@scope` directories.
pub fn cleanup_leftover_store_staging(store_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(store_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if should_clean_store_staging_entry(&name_str) {
            let _ = rnpm_fs::remove_dir_all_safe(&entry.path());
        } else if name_str.starts_with('@') && entry.file_type().is_ok_and(|t| t.is_dir()) {
            if let Ok(sub_entries) = std::fs::read_dir(entry.path()) {
                for sub_entry in sub_entries.flatten() {
                    let s_name = sub_entry.file_name();
                    let s_str = s_name.to_string_lossy();
                    if should_clean_store_staging_entry(&s_str) {
                        let _ = rnpm_fs::remove_dir_all_safe(&sub_entry.path());
                    }
                }
            }
        }
    }
}

/// Atomically renames `target` to `.rnpm-trash-<uuid>` inside `trash_parent`
/// and spawns a background thread to remove the files off the critical path.
///
/// If `target` is a junction or symlink, it removes the link directly since
/// removing a reparse point does not recurse into target files and is already ~0ms.
pub fn fast_trash_delete(
    target: &Path,
    trash_parent: &Path,
) -> std::io::Result<Option<TrashHandle>> {
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return Ok(None);
    };

    if rnpm_fs::is_reparse_or_symlink_meta(&meta) || rnpm_fs::is_junction(target).unwrap_or(false) {
        unlink_reparse_or_symlink(target)?;
        return Ok(None);
    }

    let trash_name = format!(".rnpm-trash-{}", generate_trash_id());
    let trash_path = trash_parent.join(&trash_name);
    let active_guard = ActiveTrashPathGuard::register(trash_path.clone());

    // Atomically rename target -> trash_path on the same volume with retry backoff
    let mut attempt = 0;
    let mut delay = std::time::Duration::from_millis(5);
    loop {
        attempt += 1;
        match std::fs::rename(target, &trash_path) {
            Ok(()) => break,
            Err(err) => {
                if attempt >= 10 {
                    // Fall back to safe removal if atomic rename failed
                    tracing::warn!(
                        "Fast rename failed for {} -> {}: {err}. Attempting safe removal fallback.",
                        target.display(),
                        trash_path.display()
                    );
                    let remove_res = rnpm_fs::remove_dir_all_safe(target);
                    if std::fs::symlink_metadata(target).is_ok() {
                        return Err(match remove_res {
                            Err(e) => std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                e.to_string(),
                            ),
                            Ok(()) => err,
                        });
                    }
                    return Ok(None);
                }
                std::thread::sleep(delay);
                delay = delay
                    .saturating_mul(2)
                    .min(std::time::Duration::from_millis(100));
            }
        }
    }

    // Try spawning detached child worker process so deletion survives parent process exit.
    // Only fall back to background deletion thread if detached worker spawn fails.
    if !spawn_detached_worker(&trash_path) {
        let trash_to_delete = trash_path.clone();
        let thread_handle = std::thread::spawn(move || {
            let _guard = active_guard;
            let _ = rnpm_fs::remove_dir_all_safe(&trash_to_delete);
        });

        register_active_handle(thread_handle);
    }

    Ok(Some(TrashHandle {
        trash_path,
        thread_handle: None,
    }))
}

/// Fast trash deletion with explicit handle returned (useful for tests to wait on thread).
pub fn fast_trash_delete_with_handle(
    target: &Path,
    trash_parent: &Path,
) -> std::io::Result<Option<TrashHandle>> {
    let Ok(meta) = std::fs::symlink_metadata(target) else {
        return Ok(None);
    };

    if rnpm_fs::is_reparse_or_symlink_meta(&meta) || rnpm_fs::is_junction(target).unwrap_or(false) {
        unlink_reparse_or_symlink(target)?;
        return Ok(None);
    }

    let trash_name = format!(".rnpm-trash-{}", generate_trash_id());
    let trash_path = trash_parent.join(&trash_name);
    let active_guard = ActiveTrashPathGuard::register(trash_path.clone());

    std::fs::rename(target, &trash_path)?;

    let trash_to_delete = trash_path.clone();
    let thread_handle = std::thread::spawn(move || {
        let _guard = active_guard;
        let _ = rnpm_fs::remove_dir_all_safe(&trash_to_delete);
    });

    Ok(Some(TrashHandle {
        trash_path,
        thread_handle: Some(thread_handle),
    }))
}

/// Atomically renames a whole directory (e.g. `node_modules` during `ci`) to `.rnpm-trash-<uuid>`
/// in its parent directory and spawns a background thread to delete it.
///
/// This moves the directory wipe off the critical path, immediately freeing the original path.
pub fn fast_trash_wipe_dir(dir: &Path) -> std::io::Result<Option<TrashHandle>> {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Ok(None);
    };

    if rnpm_fs::is_reparse_or_symlink_meta(&meta) || rnpm_fs::is_junction(dir).unwrap_or(false) {
        unlink_reparse_or_symlink(dir)?;
        return Ok(None);
    }

    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
    let trash_name = format!(".rnpm-trash-{}", generate_trash_id());
    let trash_path = parent.join(&trash_name);
    let active_guard = ActiveTrashPathGuard::register(trash_path.clone());

    let mut attempt = 0;
    let mut delay = std::time::Duration::from_millis(5);
    loop {
        attempt += 1;
        match std::fs::rename(dir, &trash_path) {
            Ok(()) => break,
            Err(err) => {
                if attempt >= 10 {
                    tracing::warn!(
                        "Wipe rename failed for {} -> {}: {err}. Attempting safe removal fallback.",
                        dir.display(),
                        trash_path.display()
                    );
                    let remove_res = rnpm_fs::remove_dir_all_safe(dir);
                    if std::fs::symlink_metadata(dir).is_ok() {
                        return Err(match remove_res {
                            Err(e) => std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                e.to_string(),
                            ),
                            Ok(()) => err,
                        });
                    }
                    return Ok(None);
                }
                std::thread::sleep(delay);
                delay = delay
                    .saturating_mul(2)
                    .min(std::time::Duration::from_millis(100));
            }
        }
    }

    // Try spawning detached child worker process so deletion survives parent process exit.
    // Only fall back to background deletion thread if detached worker spawn fails.
    if !spawn_detached_worker(&trash_path) {
        let trash_to_delete = trash_path.clone();
        let thread_handle = std::thread::spawn(move || {
            let _guard = active_guard;
            let _ = rnpm_fs::remove_dir_all_safe(&trash_to_delete);
        });

        register_active_handle(thread_handle);
    }

    Ok(Some(TrashHandle {
        trash_path,
        thread_handle: None,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_generate_trash_id_is_unique() {
        let id1 = generate_trash_id();
        let id2 = generate_trash_id();
        assert_ne!(id1, id2);
        assert!(id1.contains('-'));
        assert_eq!(id1.len(), 36);
    }

    #[test]
    fn test_fast_trash_delete_moves_and_cleans_up() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let pkg = nm.join("test-package");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("file.js"), b"console.log('hi')").unwrap();
        assert!(pkg.exists());

        // Fast trash delete with handle
        let mut handle = fast_trash_delete_with_handle(&pkg, &nm).unwrap().unwrap();

        // 1. Target directory must be gone immediately
        assert!(
            !pkg.exists(),
            "Original package directory must be gone immediately"
        );

        // 2. Trash directory path in nm has .rnpm-trash- prefix
        assert!(handle
            .trash_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".rnpm-trash-"));

        // 3. Wait for background thread
        handle.wait().unwrap();

        // 4. Trash directory is now completely gone
        assert!(
            !handle.trash_path.exists(),
            "Trash directory must be cleaned up"
        );
    }

    #[test]
    fn test_fast_trash_wipe_dir_moves_and_cleans_up() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        // Create deep hierarchy with many files
        for i in 0..5 {
            let sub = nm.join(format!("pkg-{}", i));
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("package.json"), r#"{"name": "test"}"#).unwrap();
            std::fs::write(sub.join("index.js"), b"export default 42;").unwrap();
        }
        assert!(nm.exists());

        let res = fast_trash_wipe_dir(&nm).unwrap();
        assert!(res.is_some());
        let trash_handle = res.unwrap();

        // 1. node_modules was immediately unlinked/renamed
        assert!(
            !nm.exists(),
            "node_modules must be immediately gone on critical path"
        );

        // 2. Trash directory path starts with .rnpm-trash-
        assert!(trash_handle
            .trash_path
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(".rnpm-trash-"));

        // 3. Wait for background deletions to complete
        wait_all_trash_deletions();

        // 4. Trash directory is gone
        assert!(
            !trash_handle.trash_path.exists(),
            "Wiped trash directory must be cleaned up"
        );
    }

    #[test]
    fn test_trash_delete_nonexistent_returns_none() {
        let tmp = tempdir().unwrap();
        let non_existent = tmp.path().join("does_not_exist");
        let res = fast_trash_delete(&non_existent, tmp.path()).unwrap();
        assert!(res.is_none());
    }

    #[test]
    #[cfg(windows)]
    fn test_fast_trash_wipe_dir_propagates_error_on_locked_file() {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;

        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let locked_file_path = nm.join("locked.node");
        std::fs::write(&locked_file_path, b"native addon binary").unwrap();

        // Open directory handle without FILE_SHARE_DELETE (using FILE_FLAG_BACKUP_SEMANTICS)
        // This locks the directory against atomic rename and deletion on Windows NTFS.
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_SHARE_READ: u32 = 0x0000_0001;

        let _locked_dir = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ)
            .open(&nm)
            .unwrap();

        // fast_trash_wipe_dir must fail and propagate the error rather than continuing
        let res = fast_trash_wipe_dir(&nm);
        assert!(
            res.is_err(),
            "Must return Err when locked directory prevents renaming or deletion"
        );
    }

    #[test]
    fn test_cleanup_leftover_trash_removes_stale_directories() {
        let tmp = tempdir().unwrap();
        let project_dir = tmp.path();

        let stale1 = project_dir.join(".rnpm-trash-1111-2222-3333");
        std::fs::create_dir_all(&stale1).unwrap();
        std::fs::write(stale1.join("leftover.txt"), b"stale data").unwrap();

        let nm = project_dir.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();
        let stale2 = nm.join(".rnpm-trash-4444-5555-6666");
        std::fs::create_dir_all(&stale2).unwrap();
        std::fs::write(stale2.join("leftover2.txt"), b"stale data 2").unwrap();

        let scope = nm.join("@scope");
        let scoped_trash = scope.join(".rnpm-trash-scoped");
        std::fs::create_dir_all(&scoped_trash).unwrap();
        std::fs::write(scoped_trash.join("leftover.txt"), b"scoped stale data").unwrap();

        cleanup_leftover_trash(project_dir).unwrap();

        assert!(
            !stale1.exists(),
            "Stale trash in project_dir should be removed"
        );
        assert!(
            !stale2.exists(),
            "Stale trash in node_modules should be removed"
        );
        assert!(!scoped_trash.exists());
        assert!(scope.is_dir());
    }

    #[test]
    fn orphan_sweep_rechecks_journals_after_collecting_candidates() {
        let tmp = tempdir().unwrap();
        let stage_name = ".rnpm-stage-p0-preserved";
        let stage = tmp.path().join(stage_name);
        let orphan = tmp.path().join(".rnpm-stage-p0-orphan");
        std::fs::create_dir(&stage).unwrap();
        std::fs::create_dir(&orphan).unwrap();
        let candidates = vec![(0, stage.clone()), (0, orphan.clone())];
        let journal = PublishTransactionJournal {
            pid: 0,
            backup_name: Some(".rnpm-backup-p0-1".into()),
            orig_rel_path: Some("pkg".into()),
            dest_name: "pkg".into(),
            stage_name: stage_name.into(),
            preserved_moves: vec!["node_modules/child".into()],
            committed: false,
        };
        let journal_path = tmp.path().join(".rnpm-tx-p0-1.json");
        write_publish_journal_atomic(&journal_path, &journal).unwrap();
        let bad_journal = tmp.path().join(".rnpm-tx-p0-2.json");
        std::fs::write(&bad_journal, b"incomplete").unwrap();

        assert!(sweep_orphan_stages(tmp.path(), candidates.clone()).is_err());
        assert!(orphan.is_dir());
        std::fs::remove_file(bad_journal).unwrap();
        sweep_orphan_stages(tmp.path(), candidates).unwrap();

        assert!(stage.is_dir());
        assert!(!orphan.exists());
    }

    #[test]
    fn recovery_uses_the_record_written_before_the_owner_exited() {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join(".rnpm-tx-p0-1.json");
        let mut journal = PublishTransactionJournal {
            pid: 0,
            backup_name: Some(".rnpm-backup-p0-1".into()),
            orig_rel_path: Some("pkg".into()),
            dest_name: "pkg".into(),
            stage_name: ".rnpm-stage-p0-staged".into(),
            preserved_moves: Vec::new(),
            committed: false,
        };
        write_publish_journal_atomic(&path, &journal).unwrap();

        let record = read_inactive_publish_journal(&path, |_| {
            journal.preserved_moves.push("node_modules/child".into());
            write_publish_journal_atomic(&path, &journal).unwrap();
            false
        })
        .unwrap()
        .unwrap();

        assert_eq!(record.preserved_moves, journal.preserved_moves);
    }

    #[test]
    fn recovery_keeps_destination_and_backup_when_restore_path_is_invalid() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path();
        let dest = nm.join("pkg");
        let backup = nm.join(".rnpm-backup-p0-1");
        let stage = nm.join(".rnpm-stage-p0-staged");
        for path in [&dest, &backup, &stage] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(backup.join("original.txt"), b"original").unwrap();
        let mut journal = PublishTransactionJournal {
            pid: 0,
            backup_name: Some(".rnpm-backup-p0-1".into()),
            orig_rel_path: None,
            dest_name: "pkg".into(),
            stage_name: ".rnpm-stage-p0-staged".into(),
            preserved_moves: Vec::new(),
            committed: false,
        };
        let journal_path = nm.join(".rnpm-tx-p0-1.json");
        for invalid in [
            None,
            Some("C:pkg".into()),
            Some("scope/C:pkg".into()),
            Some("different-package".into()),
        ] {
            journal.orig_rel_path = invalid;
            write_publish_journal_atomic(&journal_path, &journal).unwrap();

            recover_interrupted_backups_in_dir(nm, nm);

            assert!(dest.is_dir());
            assert!(backup.is_dir());
            assert!(stage.is_dir());
            assert!(journal_path.is_file());
        }

        journal.orig_rel_path = Some("Pkg".into());
        write_publish_journal_atomic(&journal_path, &journal).unwrap();
        recover_interrupted_backups_in_dir(nm, nm);

        assert_eq!(std::fs::read(nm.join("Pkg/original.txt")).unwrap(), b"original");
        assert!(!backup.exists());
        assert!(!stage.exists());
        assert!(!journal_path.exists());
    }

    #[test]
    fn recovery_lock_survives_node_modules_replacement() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir(&nm).unwrap();
        let lock = acquire_cross_process_recovery_lock(&nm).unwrap();
        std::fs::rename(&nm, tmp.path().join("old-node_modules")).unwrap();
        std::fs::create_dir(&nm).unwrap();

        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(tmp.path().join(".rnpm-recovery.lock"))
            .unwrap();
        assert!(matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(lock);
        other.try_lock().unwrap();
    }

    #[test]
    fn cleanup_reports_a_recovery_lock_it_cannot_open() {
        let tmp = tempdir().unwrap();
        let stage = tmp.path().join("node_modules/.rnpm-stage-p0-staged");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::create_dir(tmp.path().join(".rnpm-recovery.lock")).unwrap();

        let error = cleanup_leftover_trash(tmp.path()).unwrap_err();

        assert!(error
            .to_string()
            .contains("Cannot acquire install recovery lock"));
        assert!(stage.is_dir());
    }

    #[test]
    fn test_cleanup_leftover_trash_skips_active_in_process_paths() {
        let tmp = tempdir().unwrap();
        let project_dir = tmp.path();

        let active_dir = project_dir.join(".rnpm-trash-active-test");
        let stale_dir = project_dir.join(".rnpm-trash-stale-test");
        std::fs::create_dir_all(&active_dir).unwrap();
        std::fs::create_dir_all(&stale_dir).unwrap();
        std::fs::write(active_dir.join("keep.txt"), b"active").unwrap();
        std::fs::write(stale_dir.join("drop.txt"), b"stale").unwrap();

        let _guard = ActiveTrashPathGuard::register(active_dir.clone());
        cleanup_leftover_trash(project_dir).unwrap();

        assert!(
            active_dir.join("keep.txt").exists(),
            "Active in-process trash directory must not be touched by leftover cleanup"
        );
        assert!(
            !stale_dir.exists(),
            "Stale trash directory should still be cleaned up"
        );
    }
}
