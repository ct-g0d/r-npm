use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Options controlling atomic file persistence behavior.
#[derive(Debug, Clone, Copy)]
pub struct AtomicWriteOptions {
    /// Explicit Unix permission mode bits (for example `0o755` for executable shims).
    /// When `None`, overwriting an existing regular file on Unix preserves its existing mode bits.
    pub unix_mode: Option<u32>,
    /// When `true` (default), writing through a symlink updates the final symlink target
    /// instead of replacing the symlink entry itself. Set `false` for shims/entries that
    /// intentionally replace a symlink at the destination path.
    pub follow_symlinks: bool,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            unix_mode: None,
            follow_symlinks: true,
        }
    }
}

/// Resolves symlink chains to the final write destination path so manifests and lockfiles
/// update their symlink targets in place instead of clobbering symlinks with regular files.
pub fn resolve_atomic_write_target(path: &Path) -> io::Result<PathBuf> {
    #[cfg(windows)]
    let mut current = win32::to_verbatim_path(path)?;
    #[cfg(not(windows))]
    let mut current = path.to_path_buf();
    for _ in 0..40 {
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let link_target = fs::read_link(&current)?;
                let next = if link_target.is_absolute() {
                    link_target
                } else {
                    parent_dir(&current).join(link_target)
                };
                #[cfg(windows)]
                {
                    current = win32::to_verbatim_path(&next)?;
                }
                #[cfg(not(windows))]
                {
                    current = next;
                }
            }
            Ok(_) => return Ok(current),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(current),
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("Too many symlink levels while resolving {}", path.display()),
    ))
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

fn open_unique_temp_file(
    parent: &Path,
    #[cfg(unix)] initial_unix_mode: Option<u32>,
) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let mut created_parent = false;

    for _ in 0..64 {
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".rnpm-{pid}-{seq}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        if let Some(mode) = initial_unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            // Create temp file with restrictive owner-only bits (never wider than target mode)
            // before writing any content; final permissions are applied before rename.
            opts.mode(mode & 0o600);
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.access_mode(win32::FILE_GENERIC_WRITE | win32::DELETE | win32::WRITE_DAC)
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
    let resolved_path;
    let effective_input: &Path = if options.follow_symlinks {
        resolved_path = resolve_atomic_write_target(path.as_ref())?;
        &resolved_path
    } else {
        path.as_ref()
    };

    #[cfg(windows)]
    let dest_owned = win32::to_verbatim_path(effective_input)?;
    #[cfg(windows)]
    let dest: &Path = &dest_owned;
    #[cfg(not(windows))]
    let dest: &Path = effective_input;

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
    let _ = options.unix_mode;

    let parent = parent_dir(dest);
    #[cfg(unix)]
    let (tmp_path, file) = open_unique_temp_file(parent, target_mode)?;
    #[cfg(not(unix))]
    let (tmp_path, file) = open_unique_temp_file(parent)?;

    // Declare guard before file handle so file closes before cleanup on any error/panic.
    let mut guard = TempFileGuard::new(tmp_path.clone());
    let mut file = Some(file);

    let write_res = (|| -> io::Result<()> {
        let Some(f) = file.as_mut() else {
            return Err(io::Error::other("temp file handle is not open"));
        };
        f.write_all(content)?;
        f.flush()?;

        #[cfg(unix)]
        if let Some(mode) = target_mode {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
        }

        #[cfg(windows)]
        if existing_meta.as_ref().is_some_and(|m| m.is_file()) {
            win32::copy_dacl_best_effort(dest, &tmp_path);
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
    use std::ffi::{c_void, OsString};
    use std::fs::{self, File};
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, RawHandle};
    use std::path::{Path, PathBuf};
    use std::thread::sleep;
    use std::time::Duration;

    pub(super) const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    pub(super) const DELETE: u32 = 0x0001_0000;
    pub(super) const WRITE_DAC: u32 = 0x0004_0000;
    pub(super) const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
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

    #[link(name = "advapi32")]
    extern "system" {
        fn GetFileSecurityW(
            file_name: *const u16,
            requested_information: u32,
            security_descriptor: *mut c_void,
            length: u32,
            length_needed: *mut u32,
        ) -> i32;

        fn SetFileSecurityW(
            file_name: *const u16,
            security_information: u32,
            security_descriptor: *const c_void,
        ) -> i32;
    }

    /// Best-effort preservation of an existing destination file's DACL on the staged temp file.
    pub(super) fn copy_dacl_best_effort(src: &Path, dst: &Path) {
        let src_wide = encode_wide_nul(src);
        let mut needed: u32 = 0;
        // SAFETY: querying required buffer size with null pointer and length 0.
        unsafe {
            GetFileSecurityW(
                src_wide.as_ptr(),
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 || needed > 1024 * 1024 {
            return;
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
        // SAFETY: `buf` is 8-byte aligned and holds at least `needed` bytes.
        let ok = unsafe {
            GetFileSecurityW(
                src_wide.as_ptr(),
                DACL_SECURITY_INFORMATION,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return;
        }
        let dst_wide = encode_wide_nul(dst);
        // SAFETY: `buf` holds a valid self-relative security descriptor populated by `GetFileSecurityW`.
        unsafe {
            SetFileSecurityW(
                dst_wide.as_ptr(),
                DACL_SECURITY_INFORMATION,
                buf.as_ptr().cast(),
            );
        }
    }

    #[repr(C)]
    struct FileRenameInfo {
        flags: u32,
        root_directory: RawHandle,
        file_name_length: u32,
        file_name: [u16; 1],
    }

    fn clean_windows_tail_utf16(tail: &[u16], min_preserve: usize) -> Vec<u16> {
        let mut parts: Vec<&[u16]> = Vec::new();
        for part in tail.split(|&c| c == b'\\' as u16) {
            if part.is_empty() || part == [b'.' as u16] {
                continue;
            }
            if part == [b'.' as u16, b'.' as u16] {
                if parts.len() > min_preserve {
                    parts.pop();
                }
            } else {
                parts.push(part);
            }
        }
        let mut out = Vec::with_capacity(tail.len());
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                out.push(b'\\' as u16);
            }
            out.extend_from_slice(part);
        }
        out
    }

    fn utf16_starts_with_ascii(slice: &[u16], prefix: &[u8]) -> bool {
        slice.len() >= prefix.len()
            && slice
                .iter()
                .zip(prefix.iter())
                .all(|(&w, &b)| w == u16::from(b))
    }

    fn utf16_starts_with_ascii_ignore_case(slice: &[u16], prefix: &[u8]) -> bool {
        slice.len() >= prefix.len()
            && slice.iter().zip(prefix.iter()).all(|(&w, &b)| {
                w <= 0x7F && (w as u8).eq_ignore_ascii_case(&b)
            })
    }

    fn utf16_push_ascii(out: &mut Vec<u16>, s: &[u8]) {
        out.extend(s.iter().map(|&b| u16::from(b)));
    }

    pub(super) fn to_verbatim_path(path: &Path) -> io::Result<PathBuf> {
        let mut units: Vec<u16> = path.as_os_str().encode_wide().collect();
        for u in &mut units {
            if *u == b'/' as u16 {
                *u = b'\\' as u16;
            }
        }
        if utf16_starts_with_ascii(&units, br"\\?\") || utf16_starts_with_ascii(&units, br"\??\") {
            if utf16_starts_with_ascii_ignore_case(&units, br"\\?\UNC\")
                || utf16_starts_with_ascii_ignore_case(&units, br"\??\UNC\")
            {
                let cleaned = clean_windows_tail_utf16(&units[8..], 2);
                let mut out = Vec::with_capacity(8 + cleaned.len());
                utf16_push_ascii(&mut out, br"\\?\UNC\");
                out.extend_from_slice(&cleaned);
                return Ok(PathBuf::from(OsString::from_wide(&out)));
            }
            let prefix = &units[..4];
            let tail = &units[4..];
            if tail.len() >= 2
                && tail[0] <= 0x7F
                && (tail[0] as u8).is_ascii_alphabetic()
                && tail[1] == b':' as u16
            {
                let drive = (tail[0] as u8).to_ascii_uppercase();
                let cleaned = clean_windows_tail_utf16(&tail[2..], 0);
                let mut out = Vec::with_capacity(7 + cleaned.len());
                out.extend_from_slice(prefix);
                out.push(u16::from(drive));
                utf16_push_ascii(&mut out, br":\");
                out.extend_from_slice(&cleaned);
                return Ok(PathBuf::from(OsString::from_wide(&out)));
            }
            let cleaned = clean_windows_tail_utf16(tail, 1);
            let mut out = Vec::with_capacity(4 + cleaned.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(&cleaned);
            return Ok(PathBuf::from(OsString::from_wide(&out)));
        }
        if utf16_starts_with_ascii(&units, br"\\.\") {
            return Ok(PathBuf::from(OsString::from_wide(&units)));
        }

        let abs = std::path::absolute(path)?;
        let mut abs_units: Vec<u16> = abs.as_os_str().encode_wide().collect();
        for u in &mut abs_units {
            if *u == b'/' as u16 {
                *u = b'\\' as u16;
            }
        }
        if utf16_starts_with_ascii(&abs_units, br"\\") {
            let cleaned = clean_windows_tail_utf16(&abs_units[2..], 2);
            let mut out = Vec::with_capacity(8 + cleaned.len());
            utf16_push_ascii(&mut out, br"\\?\UNC\");
            out.extend_from_slice(&cleaned);
            Ok(PathBuf::from(OsString::from_wide(&out)))
        } else if abs_units.len() >= 2
            && abs_units[0] <= 0x7F
            && (abs_units[0] as u8).is_ascii_alphabetic()
            && abs_units[1] == b':' as u16
        {
            let drive = (abs_units[0] as u8).to_ascii_uppercase();
            let cleaned = clean_windows_tail_utf16(&abs_units[2..], 0);
            let mut out = Vec::with_capacity(7 + cleaned.len());
            utf16_push_ascii(&mut out, br"\\?\");
            out.push(u16::from(drive));
            utf16_push_ascii(&mut out, br":\");
            out.extend_from_slice(&cleaned);
            Ok(PathBuf::from(OsString::from_wide(&out)))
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
                let Some(f) = file.as_ref() else {
                    return Err(io::Error::other(
                        "temp file handle closed before FileRenameInfoEx",
                    ));
                };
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
