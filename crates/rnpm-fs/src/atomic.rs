pub use rnpm_core::{
    atomic_write_file, atomic_write_file_with_options, resolve_atomic_write_target,
    AtomicWriteOptions,
};

use crate::error::FsError;
use crate::tarball::{extract_tar_gz, ExtractionSummary, TarLimits};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

const BACKUP_DIR: &str = ".rnpm-replacement-backups";

fn replacement_parent(destination: &Path) -> &Path {
    destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Extracts a tarball into a temporary staging directory on the same filesystem as `destination`,
/// then atomically replaces `destination` with exponential backoff retries for Windows file locking.
pub fn extract_and_replace<R: Read>(
    reader: R,
    destination: &Path,
    limits: Option<TarLimits>,
) -> Result<ExtractionSummary, FsError> {
    let dest_v = crate::path::to_verbatim_path(destination);
    let parent = replacement_parent(&dest_v);
    fs::create_dir_all(parent)?;

    // Create staging directory in the same parent directory (guarantees same filesystem)
    let staging_temp = tempfile::Builder::new()
        .prefix(".rnpm-staging-")
        .tempdir_in(parent)?;

    let staging_path = staging_temp.path();

    // Extract into staging directory.
    // If extraction fails or a tar-bomb limit is violated, staging_temp is dropped and cleaned up.
    let mut summary = extract_tar_gz(reader, staging_path, limits).inspect_err(|_err| {
        // Explicitly clean up staging directory on error
        let _ = crate::junction::remove_dir_all_safe(staging_path);
    })?;

    // Staging succeeded: replace destination with staging directory
    let t_rename = std::time::Instant::now();
    replace_dir_with_retries(staging_path, &dest_v, 30)?;
    summary.materialize_duration += t_rename.elapsed();

    // Extraction and atomic rename succeeded; disable tempdir auto-deletion
    let _ = staging_temp.keep();

    Ok(summary)
}

/// Replaces `destination` with `staging` using atomic directory rename with exponential backoff.
/// Handles Windows EBUSY / EPERM / AccessDenied retries and serializes concurrent replacements
/// at the same destination path so rollback cannot clobber a concurrent replacement.
pub fn replace_dir_with_retries(
    staging: &Path,
    destination: &Path,
    max_retries: usize,
) -> Result<(), FsError> {
    let staging_v = crate::path::to_verbatim_path(staging);
    let destination_v = crate::path::to_verbatim_path(destination);
    let parent = replacement_parent(&destination_v);
    let name = destination_v.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Missing replacement destination name",
        )
    })?;
    let backup = parent.join(BACKUP_DIR).join(name);
    let _lock = lock_replacement_parent(parent)?;

    let mut attempt = 0;
    let mut delay = Duration::from_millis(10);
    let effective_retries = max_retries.max(1);

    loop {
        attempt += 1;

        let result = recover_replacement(&destination_v, &backup)
            .and_then(|()| try_replace_dir(&staging_v, &destination_v, &backup));
        match result {
            Ok(()) => return Ok(()),
            Err(err) => {
                if attempt >= effective_retries || !is_retryable_error(&err) {
                    return Err(FsError::AtomicReplacementFailed {
                        path: destination.to_path_buf(),
                        retries: attempt,
                        source: err,
                    });
                }
                let jitter_ms = (attempt as u64 * 13 + 7) % 29;
                sleep(delay + Duration::from_millis(jitter_ms));
                delay = delay.saturating_mul(2).min(Duration::from_millis(500));
            }
        }
    }
}

fn is_missing(path: &Path) -> std::io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn clear_readonly_if_set(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

use replacement_lock::lock_replacement_parent;

#[cfg(unix)]
mod replacement_lock {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    pub(super) struct ReplacementLock {
        file: File,
        path: PathBuf,
    }

    fn is_current_lock(file: &File, path: &Path) -> io::Result<bool> {
        let held = file.metadata()?;
        match fs::symlink_metadata(path) {
            Ok(current) if current.is_file() => {
                Ok(held.dev() == current.dev() && held.ino() == current.ino())
            }
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Replacement lock is not a regular file",
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    impl Drop for ReplacementLock {
        fn drop(&mut self) {
            // Unlink before closing. Any waiter on this inode will reopen the current file.
            if is_current_lock(&self.file, &self.path).unwrap_or(false) {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    pub(super) fn lock_replacement_parent(parent: &Path) -> io::Result<ReplacementLock> {
        let path = parent.join(".rnpm-replacement.lock");
        loop {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&path)?;
            file.lock()?;
            if is_current_lock(&file, &path)? {
                return Ok(ReplacementLock { file, path });
            }
        }
    }
}

#[cfg(windows)]
mod replacement_lock {
    use sha2::{Digest, Sha256};
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            attributes: *const std::ffi::c_void,
            owner: i32,
            name: *const u16,
        ) -> RawHandle;
        fn WaitForSingleObject(handle: RawHandle, timeout_ms: u32) -> u32;
        fn ReleaseMutex(handle: RawHandle) -> i32;
    }

    // Windows mutex ownership belongs to the thread that performed the wait.
    pub(super) struct ReplacementMutex(OwnedHandle, std::marker::PhantomData<*mut ()>);

    impl Drop for ReplacementMutex {
        fn drop(&mut self) {
            // This guard is constructed only after the calling thread acquires the mutex.
            unsafe { ReleaseMutex(self.0.as_raw_handle()) };
        }
    }

    pub(super) fn lock_replacement_parent(parent: &Path) -> io::Result<ReplacementMutex> {
        let parent = parent.canonicalize()?;
        let key = Sha256::digest(parent.as_os_str().to_string_lossy().to_lowercase().as_bytes());
        let name: Vec<u16> = format!("Global\\rnpm-replacement-{:x}", key)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // The name is NUL-terminated and CreateMutexW does not retain its address.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // CreateMutexW returned an owned handle. The wait also grants ownership after abandonment.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        const WAIT_OBJECT_0: u32 = 0;
        const WAIT_ABANDONED: u32 = 0x80;
        match unsafe { WaitForSingleObject(handle.as_raw_handle(), u32::MAX) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(ReplacementMutex(handle, std::marker::PhantomData)),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Restore a previous directory if a process stopped before publishing its replacement.
pub fn recover_dir_replacement(destination: &Path) -> Result<(), FsError> {
    let destination = crate::path::to_verbatim_path(destination);
    let parent = replacement_parent(&destination);
    let Some(name) = destination.file_name() else {
        return Ok(());
    };
    let backup = parent.join(BACKUP_DIR).join(name);
    if is_missing(&backup)? {
        return Ok(());
    }
    let _lock = lock_replacement_parent(parent)?;
    recover_replacement(&destination, &backup)?;
    Ok(())
}

fn recover_replacement(destination: &Path, backup: &Path) -> std::io::Result<()> {
    if is_missing(backup)? {
        return Ok(());
    }
    if is_missing(destination)? {
        #[cfg(windows)]
        clear_readonly_if_set(backup);
        fs::rename(backup, destination)
    } else {
        crate::junction::remove_dir_all_safe(backup).map_err(std::io::Error::other)
    }
}

fn try_replace_dir(staging: &Path, destination: &Path, backup: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    clear_readonly_if_set(staging);

    if let Err(err) = fs::symlink_metadata(destination) {
        if err.kind() == std::io::ErrorKind::NotFound {
            // Fast-path: Direct atomic rename when destination does not exist
            match fs::rename(staging, destination) {
                Ok(()) => return Ok(()),
                Err(e)
                    if e.kind() == std::io::ErrorKind::DirectoryNotEmpty
                        || e.raw_os_error() == Some(39)
                        || e.raw_os_error() == Some(66)
                        || e.raw_os_error() == Some(145) =>
                {
                    // Another concurrent worker just placed destination; fall through to trash rename
                }
                Err(e) => return Err(e),
            }
        }
    }

    // If destination already exists:
    // Keep the old directory in a destination-specific backup outside disposable trash.
    let backup_parent = backup.parent().expect("replacement backup has a parent");
    fs::create_dir_all(backup_parent)?;

    #[cfg(windows)]
    clear_readonly_if_set(destination);

    match fs::rename(destination, backup) {
        Ok(()) => {
            // Rename staging -> destination
            if let Err(rename_err) = fs::rename(staging, destination) {
                // Safe rollback: serialize via destination lock and re-verify destination absence
                // on every retry attempt. Only delete the backup if a valid replacement is
                // confirmed to exist at `destination`; preserve the backup on any metadata error
                // or failed restore.
                let mut rollback_delay = Duration::from_millis(5);
                for attempt in 0..6 {
                    match fs::symlink_metadata(destination) {
                        Ok(_) => {
                            let _ = crate::junction::remove_dir_all_safe(backup);
                            break;
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {
                            match fs::rename(backup, destination) {
                                Ok(()) => break,
                                Err(ref re) if attempt < 5 && is_retryable_error(re) => {
                                    std::thread::sleep(rollback_delay);
                                    rollback_delay = rollback_delay.saturating_mul(2);
                                }
                                Err(ref re) => {
                                    tracing::warn!(
                                        "Failed to restore backup '{}' to '{}' after staging failure: {}; preserving backup on disk",
                                        backup.display(),
                                        destination.display(),
                                        re
                                    );
                                    break;
                                }
                            }
                        }
                        Err(ref meta_err) => {
                            tracing::warn!(
                                "Could not verify destination '{}' during rollback ({}); preserving backup '{}'",
                                destination.display(),
                                meta_err,
                                backup.display()
                            );
                            break;
                        }
                    }
                }
                return Err(rename_err);
            }

            // Successfully replaced; safely cleanup trash using non-recursive junction pruning
            let _ = crate::junction::remove_dir_all_safe(backup);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Race condition: another concurrent thread just renamed or removed destination!
            // Directly rename staging -> destination
            fs::rename(staging, destination)
        }
        Err(e) => Err(e),
    }
}

/// Recovers and cleans any leftover staging or trash directories from aborted or crashed operations.
pub fn recover_atomic_writes(parent: &Path) {
    let parent_v = crate::path::to_verbatim_path(parent);
    if let Ok(backups) = fs::read_dir(parent_v.join(BACKUP_DIR)) {
        for backup in backups.flatten() {
            let _ = recover_dir_replacement(&parent_v.join(backup.file_name()));
        }
    }
    if let Ok(entries) = fs::read_dir(&parent_v) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name_str = file_name.to_string_lossy();
            if name_str.starts_with(".rnpm-trash-") || name_str.starts_with(".rnpm-staging-") {
                let _ = crate::junction::remove_dir_all_safe(&entry.path());
            }
        }
    }
}

#[cfg(test)]
#[test]
fn restores_interrupted_replacement_before_retry() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("package");
    let backup = root.path().join(BACKUP_DIR).join("package");
    fs::create_dir_all(&backup).unwrap();
    fs::write(backup.join("original"), b"existing data").unwrap();

    let result = replace_dir_with_retries(&root.path().join("missing-staging"), &destination, 1);

    assert!(result.is_err());
    assert_eq!(fs::read(destination.join("original")).unwrap(), b"existing data");
    assert!(!backup.exists());
}

#[cfg(test)]
#[test]
fn direct_recovery_restores_backup_and_fresh_publish_leaves_no_sidecars() {
    let root = tempfile::tempdir().unwrap();
    let destination = root.path().join("package");
    let staging = root.path().join("staging");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join("original"), b"existing data").unwrap();
    replace_dir_with_retries(&staging, &destination, 1).unwrap();
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);

    let backup = root.path().join(BACKUP_DIR).join("package");
    fs::create_dir(backup.parent().unwrap()).unwrap();
    fs::rename(&destination, &backup).unwrap();
    recover_dir_replacement(&destination).unwrap();
    assert_eq!(fs::read(destination.join("original")).unwrap(), b"existing data");
    assert!(!backup.exists());
}

/// Returns true if a Win32 error code represents a transient file lock / AV scan / sharing contention.
#[cfg(windows)]
#[inline]
pub(crate) fn is_transient_lock_code(code: u32) -> bool {
    // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33),
    // ERROR_DIR_NOT_EMPTY (145), ERROR_BUSY (170), ERROR_DELETE_PENDING (303),
    // ERROR_USER_MAPPED_FILE (1224)
    matches!(code, 5 | 32 | 33 | 145 | 170 | 303 | 1224)
}

/// Sleeps for an exponentially increasing delay with bounded deterministic jitter.
#[inline]
pub(crate) fn retry_sleep_bounded(attempt: usize, base_ms: u64, max_ms: u64) {
    let shift = (attempt.saturating_sub(1) as u32).min(10);
    let backoff = base_ms.saturating_mul(1u64 << shift).min(max_ms);
    let jitter_ms = ((attempt as u64).wrapping_mul(7).wrapping_add(3)) % (base_ms.max(2) + 3);
    sleep(Duration::from_millis(backoff.saturating_add(jitter_ms)));
}

pub(crate) fn is_retryable_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::PermissionDenied
        | ErrorKind::WouldBlock
        | ErrorKind::Interrupted
        | ErrorKind::ResourceBusy
        | ErrorKind::NotFound
        | ErrorKind::AlreadyExists
        | ErrorKind::DirectoryNotEmpty => true,
        _ => {
            if let Some(code) = err.raw_os_error() {
                // Windows codes:
                // ERROR_FILE_NOT_FOUND (2), ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32),
                // ERROR_LOCK_VIOLATION (33), ERROR_DIR_NOT_EMPTY (145), ERROR_FILE_CHECKED_OUT (149),
                // ERROR_BUSY (170), ERROR_ALREADY_EXISTS (183), ERROR_DELETE_PENDING (303),
                // ERROR_USER_MAPPED_FILE (1224)
                #[cfg(windows)]
                if matches!(code, 2 | 5 | 32 | 33 | 145 | 149 | 170 | 183 | 303 | 1224) {
                    return true;
                }

                // Unix codes:
                // ENOENT (2), EAGAIN (11 Linux), EACCES (13), EBUSY (16), EEXIST (17),
                // EAGAIN/EWOULDBLOCK (35 macOS), ENOTEMPTY (39 Linux, 66 macOS)
                #[cfg(not(windows))]
                if matches!(code, 2 | 11 | 13 | 16 | 17 | 35 | 39 | 66) {
                    return true;
                }
            }
            let kind_debug = format!("{:?}", err.kind());
            if kind_debug == "DirectoryNotEmpty" {
                return true;
            }
            false
        }
    }
}
