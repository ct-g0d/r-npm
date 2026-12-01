use fs4::fs_std::FileExt;
use path_clean::clean;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

/// Cross-process file lock guard that releases its lock automatically upon drop.
#[derive(Debug)]
pub struct CacheLock {
    path: PathBuf,
    file: Option<File>,
}

impl CacheLock {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
    pub const DEFAULT_STALE_THRESHOLD: Duration = Duration::from_secs(60);

    /// Acquire an exclusive cross-process lock on the specified file path, with retry backoff and default timeout.
    pub fn acquire_exclusive(path: &Path) -> Result<Self, std::io::Error> {
        Self::acquire_exclusive_with_options(
            path,
            Self::DEFAULT_TIMEOUT,
            Self::DEFAULT_STALE_THRESHOLD,
        )
    }

    /// Acquire an exclusive cross-process lock with a specific timeout duration.
    pub fn acquire_exclusive_timeout(
        path: &Path,
        timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        Self::acquire_exclusive_with_options(path, timeout, Self::DEFAULT_STALE_THRESHOLD)
    }

    /// Acquire an exclusive cross-process lock with specific timeout duration and stale threshold.
    pub fn acquire_exclusive_with_options(
        path: &Path,
        timeout: Duration,
        stale_threshold: Duration,
    ) -> Result<Self, std::io::Error> {
        let start = Instant::now();
        let mut attempt = 0u64;
        let mut delay = Duration::from_micros(300);
        let self_pid = std::process::id();
        let pid_mix = (self_pid as u64).wrapping_mul(2654435761);

        loop {
            attempt += 1;
            match Self::try_acquire_exclusive_inner(path, true)? {
                Some(lock) => return Ok(lock),
                None => {
                    // Defer stale-PID inspection past the first few fast yields so active
                    // short-lived holders don't trigger extra open+read+OpenProcess calls.
                    if attempt >= 8 && attempt.is_multiple_of(8) {
                        if let Some(pid) = Self::read_lock_pid(path) {
                            if pid != self_pid && !is_process_alive(pid) {
                                warn!(
                                    "Lock owner process PID {pid} for {} no longer exists. Breaking and reclaiming stale lock.",
                                    path.display()
                                );
                                if let Ok(Some(recovered)) = Self::force_recover_stale_lock(path) {
                                    return Ok(recovered);
                                }
                            }
                        }
                    }

                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        // Check if lock file can be recovered (e.g. stale lock recovery)
                        if Self::is_lock_stale(path, stale_threshold) {
                            warn!(
                                "Lock on {} appears stale (older than {:?}). Attempting recovery...",
                                path.display(),
                                stale_threshold
                            );
                            if let Ok(Some(recovered)) = Self::force_recover_stale_lock(path) {
                                return Ok(recovered);
                            }
                        }

                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!(
                                "Timed out acquiring exclusive lock on {} after {:?} ({attempt} attempts)",
                                path.display(),
                                elapsed
                            ),
                        ));
                    }

                    if attempt <= 2 {
                        std::thread::yield_now();
                    } else {
                        let jitter_us = pid_mix.wrapping_add(attempt.wrapping_mul(97)) % 400;
                        let remaining = timeout.saturating_sub(elapsed);
                        let sleep_dur = (delay + Duration::from_micros(jitter_us)).min(remaining);
                        sleep(sleep_dur);
                        delay = delay.saturating_mul(2).min(Duration::from_millis(50));
                    }
                }
            }
        }
    }

    /// Try to acquire an exclusive cross-process lock without blocking.
    /// Returns `Ok(Some(lock))` if acquired, or `Ok(None)` if another process holds the lock.
    pub fn try_acquire_exclusive(path: &Path) -> Result<Option<Self>, std::io::Error> {
        Self::try_acquire_exclusive_inner(path, true)
    }

    fn try_acquire_exclusive_inner(
        path: &Path,
        ensure_parent: bool,
    ) -> Result<Option<Self>, std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);

        let mut file_res = opts.open(path);
        if let Err(ref e) = file_res {
            if ensure_parent && e.kind() == std::io::ErrorKind::NotFound {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                file_res = opts.open(path);
            }
            #[cfg(windows)]
            if let Err(ref e2) = file_res {
                if e2.kind() == std::io::ErrorKind::PermissionDenied
                    || e2.raw_os_error() == Some(5)
                {
                    if let Ok(meta) = std::fs::metadata(path) {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = std::fs::set_permissions(path, perms);
                            file_res = opts.open(path);
                        }
                    }
                }
            }
        }

        let mut file = match file_res {
            Ok(f) => f,
            Err(e) if is_transient_lock_error(&e) => {
                debug!(
                    "Transient file lock / sharing violation opening {}",
                    path.display()
                );
                return Ok(None);
            }
            Err(e) => return Err(e),
        };

        match file.try_lock_exclusive() {
            Ok(()) => {
                debug!("Acquired non-blocking exclusive lock on {}", path.display());
                let pid = std::process::id();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut buf = [0u8; 64];
                let mut cur = std::io::Cursor::new(&mut buf[..]);
                if writeln!(cur, "pid={pid} time={now}").is_ok() {
                    let len = cur.position() as usize;
                    let _ = file.seek(SeekFrom::Start(0));
                    let _ = file.write_all(&buf[..len]);
                    let _ = file.set_len(len as u64);
                }

                Ok(Some(Self {
                    path: path.to_path_buf(),
                    file: Some(file),
                }))
            }
            Err(e) if is_would_block(&e) => {
                debug!(
                    "Lock on {} is already held by another process",
                    path.display()
                );
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Parse owner PID from the lock file if present (e.g. `pid=1234 time=...`).
    pub fn read_lock_pid(path: &Path) -> Option<u32> {
        let content = std::fs::read_to_string(path).ok()?;
        for token in content.split_whitespace() {
            if let Some(pid_str) = token.strip_prefix("pid=") {
                if let Ok(pid) = pid_str.parse::<u32>() {
                    return Some(pid);
                }
            }
        }
        None
    }

    /// Check whether a lock file exists and belongs to a dead process or is older than the stale threshold.
    pub fn is_lock_stale(path: &Path, threshold: Duration) -> bool {
        if let Some(pid) = Self::read_lock_pid(path) {
            // Never unlink a lock file belonging to a live holder process even if mtime is old.
            return !is_process_alive(pid);
        }
        if let Ok(meta) = std::fs::metadata(path) {
            if let Ok(mtime) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(mtime) {
                    return age >= threshold;
                }
            }
        }
        false
    }

    /// Attempt to recover a stale lock by reclaiming an abandoned lock file in place.
    ///
    /// Never unlinks the lock path on failure: both Unix `flock` and Windows `LockFileEx`
    /// automatically release locks when a dead owner process exits, whereas unlinking a
    /// live lock path on Unix splits lock coordination across two different inodes.
    pub fn force_recover_stale_lock(path: &Path) -> Result<Option<Self>, std::io::Error> {
        #[cfg(windows)]
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }

        Self::try_acquire_exclusive(path)
    }

    /// Acquire a shared (read) cross-process lock on the specified file path.
    pub fn acquire_shared(path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;

        debug!("Acquiring shared lock on {}", path.display());
        file.lock_shared()?;
        debug!("Acquired shared lock on {}", path.display());

        Ok(Self {
            path: path.to_path_buf(),
            file: Some(file),
        })
    }

    /// The path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn is_would_block(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        return code == 33; // ERROR_LOCK_VIOLATION
    }
    false
}

fn is_transient_lock_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::PermissionDenied
        | ErrorKind::WouldBlock
        | ErrorKind::Interrupted
        | ErrorKind::ResourceBusy => true,
        _ => {
            #[cfg(windows)]
            if let Some(code) = err.raw_os_error() {
                return code == 5      // ERROR_ACCESS_DENIED
                    || code == 32     // ERROR_SHARING_VIOLATION
                    || code == 33     // ERROR_LOCK_VIOLATION
                    || code == 170    // ERROR_BUSY
                    || code == 1224; // ERROR_USER_MAPPED_FILE
            }
            false
        }
    }
}

impl Drop for CacheLock {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            debug!("Releasing lock on {}", self.path.display());
            let _ = file.unlock();
        }
    }
}

#[derive(Debug, Default)]
struct MaintenanceLockState {
    shared_holders: usize,
    excl_held: bool,
    pending_excl: usize,
    file: Option<File>,
}

#[derive(Debug, Default)]
struct ProcessMaintenanceLock {
    state: Mutex<MaintenanceLockState>,
    condvar: Condvar,
}

static MAINTENANCE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<ProcessMaintenanceLock>>>> =
    OnceLock::new();

thread_local! {
    // Per-thread `(shared_depth, excl_depth)` keyed by normalized lock path for reentrancy.
    static THREAD_MAINT_DEPTHS: RefCell<HashMap<PathBuf, (u32, u32)>> = RefCell::new(HashMap::new());
}

fn normalize_maintenance_lock_key(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let cleaned = clean(abs);
    let canonical = match (cleaned.parent(), cleaned.file_name()) {
        (Some(parent), Some(name)) => match std::fs::canonicalize(parent) {
            Ok(canon_parent) => canon_parent.join(name),
            Err(_) => cleaned,
        },
        _ => cleaned,
    };
    #[cfg(windows)]
    {
        let s = canonical.to_string_lossy();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        canonical
    }
}

fn get_process_maintenance_lock(key: &Path) -> Arc<ProcessMaintenanceLock> {
    let map = MAINTENANCE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key.to_path_buf())
            .or_insert_with(|| Arc::new(ProcessMaintenanceLock::default())),
    )
}

fn open_maintenance_lock_file(path: &Path, clear_readonly: bool) -> Result<File, std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);

    let mut res = opts.open(path);
    if let Err(ref e) = res {
        if e.kind() == std::io::ErrorKind::NotFound {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            res = opts.open(path);
        }
    }
    #[cfg(windows)]
    if clear_readonly {
        if let Err(ref e) = res {
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(5) {
                if let Ok(meta) = std::fs::metadata(path) {
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        perms.set_readonly(false);
                        let _ = std::fs::set_permissions(path, perms);
                        res = opts.open(path);
                    }
                }
            }
        }
    }
    #[cfg(not(windows))]
    let _ = clear_readonly;

    res
}

fn ensure_lock_parent_dir(path: &Path) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Pre-resolved maintenance lock handle cached on `Cache` and `PackStore` so hot-path
/// shared leases avoid per-call `canonicalize`, `create_dir_all`, and global map lookups.
#[derive(Debug, Clone)]
pub struct CachedMaintenanceLock {
    path: PathBuf,
    key: PathBuf,
    entry: Arc<ProcessMaintenanceLock>,
}

impl CachedMaintenanceLock {
    /// Resolve and bind to the process-wide coordinator for `path`.
    pub fn new(path: PathBuf) -> Self {
        let key = normalize_maintenance_lock_key(&path);
        let entry = get_process_maintenance_lock(&key);
        Self { path, key, entry }
    }

    /// Acquire a shared maintenance lease with a bounded timeout.
    pub fn acquire_shared_timeout(
        &self,
        timeout: Duration,
    ) -> Result<MaintenanceLockGuard, std::io::Error> {
        MaintenanceLockGuard::acquire_shared_with_entry(
            &self.path,
            &self.key,
            &self.entry,
            timeout,
        )
    }

    /// Acquire an exclusive maintenance lock with a bounded timeout.
    pub fn acquire_exclusive_timeout(
        &self,
        timeout: Duration,
    ) -> Result<MaintenanceLockGuard, std::io::Error> {
        MaintenanceLockGuard::acquire_exclusive_with_entry(
            &self.path,
            &self.key,
            &self.entry,
            timeout,
        )
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaintenanceGuardKind {
    Shared,
    Exclusive,
    ReentrantShared,
    ReentrantExclusive,
}

/// Two-tier (in-process + cross-process `fs4`) maintenance lock guard.
///
/// Coordinates cache/store writers and verifiers (shared leases) against `clean`/`clean_at`
/// (exclusive lock) on a persistent `.maintenance.lock` file outside wiped subdirectories.
/// Supports safe same-thread reentrancy and prevents Windows/Unix same-process handle deadlocks.
#[derive(Debug)]
pub struct MaintenanceLockGuard {
    key: PathBuf,
    entry: Option<Arc<ProcessMaintenanceLock>>,
    kind: MaintenanceGuardKind,
    // Keep guard `!Send` so thread-local reentrancy depth matches the dropping thread.
    _not_send: PhantomData<*const ()>,
}

impl MaintenanceLockGuard {
    /// Acquire a shared maintenance lease with the default timeout.
    pub fn acquire_shared(path: &Path) -> Result<Self, std::io::Error> {
        Self::acquire_shared_timeout(path, CacheLock::DEFAULT_TIMEOUT)
    }

    /// Acquire a shared maintenance lease with a bounded timeout.
    pub fn acquire_shared_timeout(path: &Path, timeout: Duration) -> Result<Self, std::io::Error> {
        ensure_lock_parent_dir(path)?;
        let key = normalize_maintenance_lock_key(path);
        let entry = get_process_maintenance_lock(&key);
        Self::acquire_shared_with_entry(path, &key, &entry, timeout)
    }

    fn acquire_shared_with_entry(
        path: &Path,
        key: &Path,
        entry: &Arc<ProcessMaintenanceLock>,
        timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        let reentrant = THREAD_MAINT_DEPTHS.with(|cell| {
            let mut map = cell.borrow_mut();
            if let Some(depths) = map.get_mut(key) {
                if depths.0 > 0 || depths.1 > 0 {
                    depths.0 += 1;
                    return true;
                }
            }
            false
        });
        if reentrant {
            return Ok(Self {
                key: key.to_path_buf(),
                entry: None,
                kind: MaintenanceGuardKind::ReentrantShared,
                _not_send: PhantomData,
            });
        }

        let start = Instant::now();
        let mut attempt = 0u64;
        let mut delay = Duration::from_micros(300);
        let pid_mix = (std::process::id() as u64).wrapping_mul(2654435761);

        loop {
            attempt += 1;
            let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            while guard.excl_held || guard.pending_excl > 0 {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "Timed out waiting for shared maintenance lock on {} after {:?}",
                            path.display(),
                            elapsed
                        ),
                    ));
                }
                let remaining = timeout.saturating_sub(elapsed);
                let (next_guard, _) = entry
                    .condvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            }

            if guard.shared_holders > 0 {
                guard.shared_holders += 1;
                drop(guard);
                THREAD_MAINT_DEPTHS.with(|cell| {
                    let mut map = cell.borrow_mut();
                    map.entry(key.to_path_buf()).or_insert((0, 0)).0 += 1;
                });
                return Ok(Self {
                    key: key.to_path_buf(),
                    entry: Some(Arc::clone(entry)),
                    kind: MaintenanceGuardKind::Shared,
                    _not_send: PhantomData,
                });
            }

            // `shared_holders == 0 && !excl_held && pending_excl == 0`: try OS shared lock once.
            let file_res = open_maintenance_lock_file(path, false).and_then(|f| {
                f.try_lock_shared()?;
                Ok(f)
            });
            match file_res {
                Ok(file) => {
                    guard.file = Some(file);
                    guard.shared_holders = 1;
                    drop(guard);
                    THREAD_MAINT_DEPTHS.with(|cell| {
                        let mut map = cell.borrow_mut();
                        map.entry(key.to_path_buf()).or_insert((0, 0)).0 += 1;
                    });
                    return Ok(Self {
                        key: key.to_path_buf(),
                        entry: Some(Arc::clone(entry)),
                        kind: MaintenanceGuardKind::Shared,
                        _not_send: PhantomData,
                    });
                }
                Err(e) if is_would_block(&e) || is_transient_lock_error(&e) => {
                    drop(guard);
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!(
                                "Timed out acquiring shared maintenance lock on {} after {:?} ({attempt} attempts)",
                                path.display(),
                                elapsed
                            ),
                        ));
                    }
                    if attempt <= 2 {
                        std::thread::yield_now();
                    } else {
                        let jitter_us = pid_mix.wrapping_add(attempt.wrapping_mul(97)) % 400;
                        let remaining = timeout.saturating_sub(elapsed);
                        let sleep_dur = (delay + Duration::from_micros(jitter_us)).min(remaining);
                        sleep(sleep_dur);
                        delay = delay.saturating_mul(2).min(Duration::from_millis(50));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Acquire an exclusive maintenance lock with the default timeout.
    pub fn acquire_exclusive(path: &Path) -> Result<Self, std::io::Error> {
        Self::acquire_exclusive_timeout(path, CacheLock::DEFAULT_TIMEOUT)
    }

    /// Acquire an exclusive maintenance lock with a bounded timeout.
    pub fn acquire_exclusive_timeout(
        path: &Path,
        timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        ensure_lock_parent_dir(path)?;
        let key = normalize_maintenance_lock_key(path);
        let entry = get_process_maintenance_lock(&key);
        Self::acquire_exclusive_with_entry(path, &key, &entry, timeout)
    }

    fn acquire_exclusive_with_entry(
        path: &Path,
        key: &Path,
        entry: &Arc<ProcessMaintenanceLock>,
        timeout: Duration,
    ) -> Result<Self, std::io::Error> {
        let reentrant_status = THREAD_MAINT_DEPTHS.with(|cell| {
            let mut map = cell.borrow_mut();
            let depths = map.entry(key.to_path_buf()).or_insert((0, 0));
            if depths.1 > 0 {
                depths.1 += 1;
                Ok(true)
            } else if depths.0 > 0 {
                Err(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    format!(
                        "Cannot upgrade shared maintenance lock to exclusive on same thread for {}",
                        path.display()
                    ),
                ))
            } else {
                Ok(false)
            }
        })?;
        if reentrant_status {
            return Ok(Self {
                key: key.to_path_buf(),
                entry: None,
                kind: MaintenanceGuardKind::ReentrantExclusive,
                _not_send: PhantomData,
            });
        }

        struct PendingReset<'a> {
            entry: &'a ProcessMaintenanceLock,
            pending_armed: bool,
            excl_armed: bool,
        }
        impl Drop for PendingReset<'_> {
            fn drop(&mut self) {
                if self.pending_armed || self.excl_armed {
                    let mut guard = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    if self.pending_armed {
                        guard.pending_excl = guard.pending_excl.saturating_sub(1);
                    }
                    if self.excl_armed {
                        if let Some(f) = guard.file.take() {
                            let _ = f.unlock();
                        }
                        guard.excl_held = false;
                    }
                    self.entry.condvar.notify_all();
                }
            }
        }

        let start = Instant::now();
        let mut reset = PendingReset {
            entry,
            pending_armed: false,
            excl_armed: false,
        };

        {
            let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.pending_excl += 1;
            reset.pending_armed = true;
            while guard.shared_holders > 0 || guard.excl_held {
                let elapsed = start.elapsed();
                if elapsed >= timeout {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "Timed out waiting for in-process maintenance leases on {} after {:?}",
                            path.display(),
                            elapsed
                        ),
                    ));
                }
                let remaining = timeout.saturating_sub(elapsed);
                let (next_guard, _) = entry
                    .condvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            }
            guard.pending_excl = guard.pending_excl.saturating_sub(1);
            reset.pending_armed = false;
            guard.excl_held = true;
            reset.excl_armed = true;
        }

        let mut attempt = 0u64;
        let mut delay = Duration::from_micros(300);
        let self_pid = std::process::id();
        let pid_mix = (self_pid as u64).wrapping_mul(2654435761);

        loop {
            attempt += 1;
            let file_res = open_maintenance_lock_file(path, true).and_then(|mut f| {
                f.try_lock_exclusive()?;
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut buf = [0u8; 64];
                let mut cur = std::io::Cursor::new(&mut buf[..]);
                if writeln!(cur, "pid={self_pid} time={now}").is_ok() {
                    let len = cur.position() as usize;
                    let _ = f.seek(SeekFrom::Start(0));
                    let _ = f.write_all(&buf[..len]);
                    let _ = f.set_len(len as u64);
                }
                Ok(f)
            });

            match file_res {
                Ok(file) => {
                    let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.file = Some(file);
                    drop(guard);
                    reset.excl_armed = false;
                    THREAD_MAINT_DEPTHS.with(|cell| {
                        let mut map = cell.borrow_mut();
                        map.entry(key.to_path_buf()).or_insert((0, 0)).1 += 1;
                    });
                    return Ok(Self {
                        key: key.to_path_buf(),
                        entry: Some(Arc::clone(entry)),
                        kind: MaintenanceGuardKind::Exclusive,
                        _not_send: PhantomData,
                    });
                }
                Err(e) if is_would_block(&e) || is_transient_lock_error(&e) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!(
                                "Timed out acquiring exclusive maintenance lock on {} after {:?} ({attempt} attempts)",
                                path.display(),
                                elapsed
                            ),
                        ));
                    }
                    if attempt <= 2 {
                        std::thread::yield_now();
                    } else {
                        let jitter_us = pid_mix.wrapping_add(attempt.wrapping_mul(97)) % 400;
                        let remaining = timeout.saturating_sub(elapsed);
                        let sleep_dur = (delay + Duration::from_micros(jitter_us)).min(remaining);
                        sleep(sleep_dur);
                        delay = delay.saturating_mul(2).min(Duration::from_millis(50));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for MaintenanceLockGuard {
    fn drop(&mut self) {
        THREAD_MAINT_DEPTHS.with(|cell| {
            let mut map = cell.borrow_mut();
            if let Some(depths) = map.get_mut(&self.key) {
                match self.kind {
                    MaintenanceGuardKind::Shared | MaintenanceGuardKind::ReentrantShared => {
                        depths.0 = depths.0.saturating_sub(1);
                    }
                    MaintenanceGuardKind::Exclusive | MaintenanceGuardKind::ReentrantExclusive => {
                        depths.1 = depths.1.saturating_sub(1);
                    }
                }
                if depths.0 == 0 && depths.1 == 0 {
                    map.remove(&self.key);
                }
            }
        });

        let Some(entry) = self.entry.take() else {
            return;
        };

        let mut guard = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        match self.kind {
            MaintenanceGuardKind::Shared => {
                if guard.shared_holders <= 1 {
                    if let Some(file) = guard.file.take() {
                        let _ = file.unlock();
                    }
                    guard.shared_holders = 0;
                    entry.condvar.notify_all();
                } else {
                    guard.shared_holders -= 1;
                }
            }
            MaintenanceGuardKind::Exclusive => {
                if let Some(file) = guard.file.take() {
                    let _ = file.unlock();
                }
                guard.excl_held = false;
                entry.condvar.notify_all();
            }
            MaintenanceGuardKind::ReentrantShared | MaintenanceGuardKind::ReentrantExclusive => {}
        }
    }
}

/// Inspects whether a process with the given PID is alive.
#[cfg(windows)]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    type HANDLE = *mut std::ffi::c_void;
    type BOOL = i32;
    type DWORD = u32;

    const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
    const STILL_ACTIVE: DWORD = 259;
    const ERROR_ACCESS_DENIED: DWORD = 5;

    extern "system" {
        fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
        fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
        fn CloseHandle(hObject: HANDLE) -> BOOL;
        fn GetLastError() -> DWORD;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            let err = GetLastError();
            // Access denied implies process exists under another security context
            return err == ERROR_ACCESS_DENIED;
        }

        let mut exit_code: DWORD = 0;
        let success = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);

        if success != 0 {
            exit_code == STILL_ACTIVE
        } else {
            true
        }
    }
}

/// Inspects whether a process with the given PID is alive on Unix using kill(pid, 0).
#[cfg(not(windows))]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe {
        let res = kill(pid as i32, 0);
        if res == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            // EPERM (code 1) means process exists but owned by someone else
            err.raw_os_error() == Some(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    #[test]
    fn live_pid_lock_not_considered_stale_even_when_mtime_is_old() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("live.lock");
        let file = std::fs::File::create(&lock_path).unwrap();
        std::io::Write::write_all(
            &mut &file,
            format!("pid={} time=0\n", std::process::id()).as_bytes(),
        )
        .unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        file.set_modified(old_time).unwrap();
        drop(file);

        assert!(
            !CacheLock::is_lock_stale(&lock_path, Duration::from_secs(1)),
            "Lock held by live PID must NEVER be treated as stale even with old mtime"
        );
    }

    #[test]
    fn dead_or_missing_pid_stale_check_behaves_correctly() {
        let dir = tempfile::tempdir().unwrap();
        let no_pid_path = dir.path().join("nopid.lock");
        let file = std::fs::File::create(&no_pid_path).unwrap();
        assert!(!CacheLock::is_lock_stale(&no_pid_path, Duration::from_secs(60)));

        let old_time = SystemTime::now() - Duration::from_secs(3600);
        file.set_modified(old_time).unwrap();
        assert!(CacheLock::is_lock_stale(&no_pid_path, Duration::from_secs(1)));
    }

    #[test]
    fn maintenance_lock_reentrancy_and_upgrade_guard() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(".maintenance.lock");

        // Shared -> nested shared succeeds, shared -> exclusive on same thread returns WouldBlock
        {
            let s1 = MaintenanceLockGuard::acquire_shared(&lock_path).unwrap();
            let s2 = MaintenanceLockGuard::acquire_shared(&lock_path).unwrap();
            let err = MaintenanceLockGuard::acquire_exclusive_timeout(
                &lock_path,
                Duration::from_millis(50),
            )
            .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            drop(s2);
            drop(s1);
        }

        // Exclusive -> nested exclusive & nested shared succeed without deadlock
        {
            let e1 = MaintenanceLockGuard::acquire_exclusive(&lock_path).unwrap();
            let e2 = MaintenanceLockGuard::acquire_exclusive(&lock_path).unwrap();
            let s_in_e = MaintenanceLockGuard::acquire_shared(&lock_path).unwrap();
            drop(s_in_e);
            drop(e2);
            drop(e1);
        }

        // Subsequent shared still works cleanly after exclusive release
        let _s_after = MaintenanceLockGuard::acquire_shared(&lock_path).unwrap();
    }

    #[test]
    fn maintenance_lock_coordinates_shared_and_exclusive_across_threads() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join(".maintenance.lock");

        let shared = MaintenanceLockGuard::acquire_shared(&lock_path).unwrap();
        let excl_entered = Arc::new(AtomicBool::new(false));
        let excl_entered_bg = Arc::clone(&excl_entered);
        let lp = lock_path.clone();

        let handle = std::thread::spawn(move || {
            let _excl = MaintenanceLockGuard::acquire_exclusive(&lp).unwrap();
            excl_entered_bg.store(true, Ordering::SeqCst);
        });

        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !excl_entered.load(Ordering::SeqCst),
            "Exclusive lock must wait for active shared holder"
        );
        drop(shared);
        handle.join().unwrap();
        assert!(excl_entered.load(Ordering::SeqCst));
    }
}
