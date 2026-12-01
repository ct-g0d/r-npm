use crate::error::FsError;
use crate::tarball::{extract_tar_gz, ExtractionSummary, TarLimits};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

const BACKUP_DIR: &str = ".rnpm-replacement-backups";

/// Extracts a tarball into a temporary staging directory on the same filesystem as `destination`,
/// then atomically replaces `destination` with exponential backoff retries for Windows file locking.
pub fn extract_and_replace<R: Read>(
    reader: R,
    destination: &Path,
    limits: Option<TarLimits>,
) -> Result<ExtractionSummary, FsError> {
    let dest_v = crate::path::to_verbatim_path(destination);
    let parent = dest_v.parent().unwrap_or_else(|| Path::new("."));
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
        let _ = fs::remove_dir_all(staging_path);
    })?;

    // Staging succeeded: replace destination with staging directory
    let t_rename = std::time::Instant::now();
    replace_dir_with_retries(staging_path, &dest_v, 30)?;
    summary.materialize_duration += t_rename.elapsed();

    // Extraction and atomic rename succeeded; disable tempdir auto-deletion
    let _ = staging_temp.keep();

    Ok(summary)
}

fn destination_replace_lock(destination: &Path) -> &'static std::sync::Mutex<()> {
    use std::hash::{Hash, Hasher};
    use std::sync::{Mutex, OnceLock};
    static STRIPES: OnceLock<Vec<Mutex<()>>> = OnceLock::new();
    let stripes = STRIPES.get_or_init(|| (0..64).map(|_| Mutex::new(())).collect());
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    path_clean::clean(destination).hash(&mut hasher);
    &stripes[(hasher.finish() as usize) % stripes.len()]
}

/// Replaces `destination` with `staging` using atomic directory rename with exponential backoff.
/// Handles Windows EBUSY / EPERM / AccessDenied retries and serializes concurrent replacements
/// at the same destination path so rollback cannot clobber a concurrent replacement.
pub fn replace_dir_with_retries(
    staging: &Path,
    destination: &Path,
    max_retries: usize,
) -> Result<(), FsError> {
    let _guard = destination_replace_lock(destination)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let staging_v = crate::path::to_verbatim_path(staging);
    let destination_v = crate::path::to_verbatim_path(destination);
    let parent = destination_v.parent().unwrap_or_else(|| Path::new("."));
    let name = destination_v.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Missing replacement destination name",
        )
    })?;
    let backup = parent.join(BACKUP_DIR).join(name);
    let _lock = open_replacement_lock(parent, name)?;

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

fn open_replacement_lock(parent: &Path, name: &std::ffi::OsStr) -> std::io::Result<fs::File> {
    let destination = fs::canonicalize(parent)?.join(name);
    #[cfg(windows)]
    let digest = Sha256::digest(destination.as_os_str().to_string_lossy().to_lowercase().as_bytes());
    #[cfg(not(windows))]
    let digest = Sha256::digest(destination.as_os_str().as_encoded_bytes());
    let lock_dir = std::env::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".rnpm")
        .join("replacement-locks");
    fs::create_dir_all(&lock_dir)?;
    // A fixed number of advisory lock files also bounds state for short-lived projects.
    let lock = fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create(true)
        .truncate(false)
        .open(lock_dir.join(format!("{:02x}.lock", digest[0])))?;
    lock.lock()?;
    Ok(lock)
}

/// Restore a previous directory if a process stopped before publishing its replacement.
pub fn recover_dir_replacement(destination: &Path) -> Result<(), FsError> {
    let destination = crate::path::to_verbatim_path(destination);
    let parent = destination.parent().unwrap_or_else(|| Path::new("."));
    let Some(name) = destination.file_name() else {
        return Ok(());
    };
    let backup = parent.join(BACKUP_DIR).join(name);
    if is_missing(&backup)? {
        return Ok(());
    }
    let _lock = open_replacement_lock(parent, name)?;
    recover_replacement(&destination, &backup)?;
    Ok(())
}

fn recover_replacement(destination: &Path, backup: &Path) -> std::io::Result<()> {
    if is_missing(backup)? {
        return Ok(());
    }
    if is_missing(destination)? {
        fs::rename(backup, destination)
    } else {
        crate::junction::remove_dir_all_safe(backup).map_err(std::io::Error::other)
    }
}

fn try_replace_dir(staging: &Path, destination: &Path, backup: &Path) -> std::io::Result<()> {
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
    if let Ok(meta) = fs::symlink_metadata(destination) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(destination, perms);
        }
    }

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
    if let Ok(backups) = fs::read_dir(parent.join(BACKUP_DIR)) {
        for backup in backups.flatten() {
            let _ = recover_dir_replacement(&parent.join(backup.file_name()));
        }
    }
    if let Ok(entries) = fs::read_dir(parent) {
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
                // ERROR_FILE_NOT_FOUND (2), ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33),
                // ERROR_DIR_NOT_EMPTY (145), ERROR_FILE_CHECKED_OUT (149),
                // ERROR_BUSY (170), ERROR_ALREADY_EXISTS (183), ERROR_USER_MAPPED_FILE (1224)
                #[cfg(windows)]
                if code == 2
                    || code == 5
                    || code == 32
                    || code == 33
                    || code == 145
                    || code == 149
                    || code == 170
                    || code == 183
                    || code == 1224
                {
                    return true;
                }

                // Unix codes:
                // ENOENT (2), EAGAIN (11 Linux), EACCES (13), EBUSY (16), EEXIST (17),
                // EAGAIN/EWOULDBLOCK (35 macOS), ENOTEMPTY (39 Linux, 66 macOS)
                #[cfg(not(windows))]
                if code == 2
                    || code == 11
                    || code == 13
                    || code == 16
                    || code == 17
                    || code == 35
                    || code == 39
                    || code == 66
                {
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
