use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Options controlling atomic file persistence behavior.
#[derive(Debug, Clone, Copy, Default)]
pub struct AtomicWriteOptions {
    /// Explicit Unix permission mode bits (for example `0o755` for executable shims).
    /// When `None`, overwriting an existing regular file on Unix preserves its existing mode bits.
    pub unix_mode: Option<u32>,
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            let _ = fs::remove_file(path);
        }
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn open_unique_temp_file(parent: &Path) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let mut created_parent = false;

    for _ in 0..64 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".rnpm-{pid}-{seq}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.access_mode(win32::FILE_GENERIC_WRITE | win32::DELETE)
                .share_mode(win32::FILE_SHARE_ALL);
        }

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) if err.kind() == io::ErrorKind::NotFound && !created_parent => {
                fs::create_dir_all(parent)?;
                created_parent = true;
            }
            Err(err) => return Err(err),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "Failed to allocate unique temporary file in {}",
            parent.display()
        ),
    ))
}

/// Atomically writes `content` to `path` via a unique sibling temporary file and atomic replace.
pub fn atomic_write_file(path: impl AsRef<Path>, content: &[u8]) -> io::Result<()> {
    atomic_write_file_with_options(path, content, AtomicWriteOptions::default())
}

/// Atomically writes `content` to `path` with explicit [`AtomicWriteOptions`].
pub fn atomic_write_file_with_options(
    path: impl AsRef<Path>,
    content: &[u8],
    options: AtomicWriteOptions,
) -> io::Result<()> {
    #[cfg(windows)]
    let dest_owned = win32::to_verbatim_path(path.as_ref())?;
    #[cfg(windows)]
    let dest: &Path = &dest_owned;
    #[cfg(not(windows))]
    let dest: &Path = path.as_ref();

    let existing_meta = match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("Cannot overwrite directory {}", dest.display()),
                ));
            }
            if meta.permissions().readonly() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Cannot overwrite read-only file {}", dest.display()),
                ));
            }
            Some(meta)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };

    #[cfg(unix)]
    let target_mode = {
        use std::os::unix::fs::PermissionsExt;
        options.unix_mode.or_else(|| {
            existing_meta
                .as_ref()
                .filter(|m| m.is_file())
                .map(|m| m.permissions().mode() & 0o7777)
        })
    };

    #[cfg(not(unix))]
    let _ = (&existing_meta, options.unix_mode);

    let parent = parent_dir(dest);
    let (tmp_path, file) = open_unique_temp_file(parent)?;

    // Declare guard before file handle so file closes before cleanup on any error/panic.
    let mut guard = TempFileGuard::new(tmp_path.clone());
    let mut file = Some(file);

    let write_res = (|| -> io::Result<()> {
        let f = file.as_mut().expect("temp file handle is open");
        f.write_all(content)?;
        f.flush()?;

        #[cfg(unix)]
        if let Some(mode) = target_mode {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
        }

        Ok(())
    })();

    if let Err(err) = write_res {
        drop(file.take());
        return Err(err);
    }

    #[cfg(not(windows))]
    {
        drop(file.take());
        fs::rename(&tmp_path, dest)?;
        guard.disarm();
        Ok(())
    }

    #[cfg(windows)]
    {
        let res = win32::replace_file_atomically(&mut file, &tmp_path, dest);
        drop(file.take());
        if res.is_ok() {
            guard.disarm();
        }
        res
    }
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    use std::fs::{self, File};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::thread::sleep;
    use std::time::Duration;

    pub(super) const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    pub(super) const DELETE: u32 = 0x0001_0000;
    pub(super) const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

    const FILE_RENAME_INFO_EX: i32 = 22;
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x0000_0002;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileInformationByHandle(
            file: RawHandle,
            file_information_class: i32,
            file_information: *const c_void,
            buffer_size: u32,
        ) -> i32;

        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
    }

    #[repr(C)]
    struct FileRenameInfo {
        flags: u32,
        root_directory: RawHandle,
        file_name_length: u32,
        file_name: [u16; 1],
    }

    fn clean_windows_tail(tail: &str, min_preserve: usize) -> String {
        let mut parts: Vec<&str> = Vec::new();
        for part in tail.split('\\') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                if parts.len() > min_preserve {
                    parts.pop();
                }
            } else {
                parts.push(part);
            }
        }
        parts.join("\\")
    }

    pub(super) fn to_verbatim_path(path: &Path) -> io::Result<PathBuf> {
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\?\") || raw.starts_with(r"\??\") {
            let normalized = raw.replace('/', "\\");
            if let Some(unc_tail) = normalized
                .strip_prefix(r"\\?\UNC\")
                .or_else(|| normalized.strip_prefix(r"\??\UNC\"))
            {
                let cleaned = clean_windows_tail(unc_tail, 2);
                return Ok(PathBuf::from(format!(r"\\?\UNC\{cleaned}")));
            }
            let prefix = &normalized[..4];
            let tail = &normalized[4..];
            if tail.len() >= 2
                && tail.as_bytes()[0].is_ascii_alphabetic()
                && tail.as_bytes()[1] == b':'
            {
                let drive = (tail.as_bytes()[0] as char).to_ascii_uppercase();
                let cleaned = clean_windows_tail(&tail[2..], 0);
                return if cleaned.is_empty() {
                    Ok(PathBuf::from(format!(r"{prefix}{drive}:\")))
                } else {
                    Ok(PathBuf::from(format!(r"{prefix}{drive}:\{cleaned}")))
                };
            }
            let cleaned = clean_windows_tail(tail, 1);
            return Ok(PathBuf::from(format!("{prefix}{cleaned}")));
        }
        if raw.starts_with(r"\\.\") {
            return Ok(PathBuf::from(raw.replace('/', "\\")));
        }

        let abs = std::path::absolute(path)?;
        let abs_str = abs.to_string_lossy().replace('/', "\\");
        if let Some(unc_tail) = abs_str.strip_prefix(r"\\") {
            let cleaned = clean_windows_tail(unc_tail, 2);
            Ok(PathBuf::from(format!(r"\\?\UNC\{cleaned}")))
        } else if abs_str.len() >= 2
            && abs_str.as_bytes()[0].is_ascii_alphabetic()
            && abs_str.as_bytes()[1] == b':'
        {
            let drive = (abs_str.as_bytes()[0] as char).to_ascii_uppercase();
            let cleaned = clean_windows_tail(&abs_str[2..], 0);
            if cleaned.is_empty() {
                Ok(PathBuf::from(format!(r"\\?\{drive}:\")))
            } else {
                Ok(PathBuf::from(format!(r"\\?\{drive}:\{cleaned}")))
            }
        } else {
            Ok(abs)
        }
    }

    fn encode_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn try_posix_rename(file: &File, dest_wide: &[u16]) -> io::Result<()> {
        let header_offset = std::mem::offset_of!(FileRenameInfo, file_name);
        let name_bytes_no_nul = dest_wide.len().saturating_sub(1) * std::mem::size_of::<u16>();
        let total_bytes = header_offset + std::mem::size_of_val(dest_wide);
        let name_len = u32::try_from(name_bytes_no_nul).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Destination path is too long")
        })?;
        let buffer_size = u32::try_from(total_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "Destination path is too long")
        })?;

        let mut aligned_buf = vec![0u64; total_bytes.div_ceil(std::mem::size_of::<u64>())];
        // SAFETY: `aligned_buf` is 8-byte aligned and sized to `total_bytes >= size_of::<FileRenameInfo>()`.
        unsafe {
            let info = &mut *(aligned_buf.as_mut_ptr() as *mut FileRenameInfo);
            info.flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
            info.root_directory = std::ptr::null_mut();
            info.file_name_length = name_len;
            std::ptr::copy_nonoverlapping(
                dest_wide.as_ptr(),
                (aligned_buf.as_mut_ptr() as *mut u8).add(header_offset) as *mut u16,
                dest_wide.len(),
            );
        }

        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_RENAME_INFO_EX,
                aligned_buf.as_ptr().cast(),
                buffer_size,
            )
        };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn is_posix_rename_unsupported(err: &io::Error) -> bool {
        matches!(
            err.raw_os_error(),
            Some(
                ERROR_INVALID_FUNCTION
                    | ERROR_NOT_SUPPORTED
                    | ERROR_INVALID_PARAMETER
                    | ERROR_CALL_NOT_IMPLEMENTED
            )
        )
    }

    fn is_retryable_replace_error(err: &io::Error, dest: &Path) -> bool {
        match err.raw_os_error() {
            Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION) => true,
            Some(ERROR_ACCESS_DENIED) => {
                // Fail immediately if destination is genuinely read-only; retry transient locks.
                !fs::symlink_metadata(dest).is_ok_and(|m| m.permissions().readonly())
            }
            _ => false,
        }
    }

    pub(super) fn replace_file_atomically(
        file: &mut Option<File>,
        tmp_path: &Path,
        dest: &Path,
    ) -> io::Result<()> {
        let dest_wide = encode_wide_nul(dest);
        let tmp_wide = encode_wide_nul(&to_verbatim_path(tmp_path)?);

        let mut use_move_file_fallback = false;
        let mut delay = Duration::from_millis(2);
        const MAX_ATTEMPTS: usize = 7;

        for attempt in 1..=MAX_ATTEMPTS {
            let result = if !use_move_file_fallback {
                let f = file
                    .as_ref()
                    .expect("temp file handle remains open for FileRenameInfoEx");
                match try_posix_rename(f, &dest_wide) {
                    Ok(()) => Ok(()),
                    Err(err) if is_posix_rename_unsupported(&err) => {
                        use_move_file_fallback = true;
                        drop(file.take());
                        let ok = unsafe {
                            MoveFileExW(
                                tmp_wide.as_ptr(),
                                dest_wide.as_ptr(),
                                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                            )
                        };
                        if ok != 0 {
                            Ok(())
                        } else {
                            Err(io::Error::last_os_error())
                        }
                    }
                    Err(err) => Err(err),
                }
            } else {
                let ok = unsafe {
                    MoveFileExW(
                        tmp_wide.as_ptr(),
                        dest_wide.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
                if ok != 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            };

            match result {
                Ok(()) => return Ok(()),
                Err(err) if attempt < MAX_ATTEMPTS && is_retryable_replace_error(&err, dest) => {
                    sleep(delay);
                    delay = (delay * 2).min(Duration::from_millis(64));
                }
                Err(err) => return Err(err),
            }
        }

        unreachable!("replace_file_atomically loop always returns on MAX_ATTEMPTS")
    }
}
