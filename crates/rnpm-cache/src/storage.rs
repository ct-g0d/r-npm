use crate::error::CacheError;
use crate::index::{
    encode_hex_lower, legacy_index_path_from_npm, npm_index_path_from_hash, sha256_hex_stack,
    IndexEntry,
};
use crate::lock::{CacheLock, CachedMaintenanceLock, MaintenanceLockGuard};
use data_encoding::{BASE64, HEXLOWER};
use rnpm_core::{Algorithm, Integrity, IntegrityError};
use serde::{Deserialize, Serialize};
use sha1::Digest as _;
#[cfg(windows)]
use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{sleep, yield_now};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static PROCESS_START_NANOS: OnceLock<u128> = OnceLock::new();
const LOCK_SHARD_COUNT: usize = 64;
const LEGACY_BLOBS_UNKNOWN: u8 = 0;
const LEGACY_BLOBS_ABSENT: u8 = 1;
const LEGACY_BLOBS_PRESENT: u8 = 2;

#[inline]
fn sha512_digest(data: &[u8]) -> [u8; 64] {
    let d = ring::digest::digest(&ring::digest::SHA512, data);
    d.as_ref().try_into().expect("SHA-512 digest is 64 bytes")
}

#[inline]
fn process_start_nanos() -> u128 {
    *PROCESS_START_NANOS.get_or_init(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    })
}

#[inline]
fn prefix_index_and_mask(hex: &str) -> Option<(usize, u64)> {
    let b = hex.as_bytes();
    if b.len() < 4 {
        return None;
    }
    let idx16 = ((hex_nibble(b[0])? as usize) << 12)
        | ((hex_nibble(b[1])? as usize) << 8)
        | ((hex_nibble(b[2])? as usize) << 4)
        | (hex_nibble(b[3])? as usize);
    Some((idx16 >> 6, 1u64 << (idx16 & 63)))
}

#[inline]
fn prefix_bitset_has(bits: &[AtomicU64; 1024], hex: &str) -> bool {
    let Some((word, mask)) = prefix_index_and_mask(hex) else {
        return false;
    };
    (bits[word].load(Ordering::Relaxed) & mask) != 0
}

#[inline]
fn prefix_bitset_set(bits: &[AtomicU64; 1024], hex: &str) {
    if let Some((word, mask)) = prefix_index_and_mask(hex) {
        bits[word].fetch_or(mask, Ordering::Relaxed);
    }
}

fn clear_prefix_bitset(bits: &[AtomicU64; 1024]) {
    for slot in bits {
        slot.store(0, Ordering::Relaxed);
    }
}

#[inline]
fn prefix_bitset_clear(bits: &[AtomicU64; 1024], hex: &str) {
    if let Some((word, mask)) = prefix_index_and_mask(hex) {
        bits[word].fetch_and(!mask, Ordering::Relaxed);
    }
}

#[cfg(windows)]
#[inline]
fn p1_index_and_mask(hex: &str) -> Option<(usize, u64)> {
    let b = hex.as_bytes();
    if b.len() < 2 {
        return None;
    }
    let byte = ((hex_nibble(b[0])? as usize) << 4) | (hex_nibble(b[1])? as usize);
    Some((byte >> 6, 1u64 << (byte & 63)))
}

#[cfg(windows)]
#[inline]
fn p1_bitset_has(bits: &[AtomicU64; 4], hex: &str) -> bool {
    let Some((word, mask)) = p1_index_and_mask(hex) else {
        return false;
    };
    (bits[word].load(Ordering::Relaxed) & mask) != 0
}

#[cfg(windows)]
#[inline]
fn p1_bitset_set(bits: &[AtomicU64; 4], hex: &str) {
    if let Some((word, mask)) = p1_index_and_mask(hex) {
        bits[word].fetch_or(mask, Ordering::Relaxed);
    }
}

#[cfg(windows)]
fn clear_p1_bitset(bits: &[AtomicU64; 4]) {
    for slot in bits {
        slot.store(0, Ordering::Relaxed);
    }
}

#[cfg(windows)]
fn clear_p1_and_p12_for_hex(p1_bits: &[AtomicU64; 4], p12_bits: &[AtomicU64; 1024], hex: &str) {
    if let Some((word, mask)) = p1_index_and_mask(hex) {
        p1_bits[word].fetch_and(!mask, Ordering::Relaxed);
    }
    let b = hex.as_bytes();
    if b.len() >= 2 {
        if let (Some(h0), Some(h1)) = (hex_nibble(b[0]), hex_nibble(b[1])) {
            let p1_byte = ((h0 as usize) << 4) | (h1 as usize);
            let base_word = p1_byte << 2;
            for slot in &p12_bits[base_word..base_word + 4] {
                slot.store(0, Ordering::Relaxed);
            }
            return;
        }
    }
    prefix_bitset_clear(p12_bits, hex);
}

#[inline]
fn shard_index_for_str(s: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in s.as_bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as usize) & (LOCK_SHARD_COUNT - 1)
}

#[inline]
fn is_path_not_found(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        // ERROR_PATH_NOT_FOUND (3): parent directory does not exist, so sibling files cannot exist either.
        err.raw_os_error() == Some(3)
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn decode_sha512_hex_stack(hex: &str) -> Option<[u8; 64]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn constant_time_eq_64(a: &[u8; 64], b: &[u8]) -> bool {
    if b.len() != 64 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[inline]
fn sha512_matches_integrity(digest: &[u8; 64], expected: &Integrity) -> Option<bool> {
    if expected.strongest_algorithm() != Some(Algorithm::Sha512) {
        return None;
    }
    for entry in &expected.entries {
        if entry.algorithm == Algorithm::Sha512 && constant_time_eq_64(digest, &entry.digest) {
            return Some(true);
        }
    }
    Some(false)
}

#[inline]
fn retry_backoff(attempt: u32, delay: &mut Duration, max_delay: Duration) {
    if attempt <= 2 {
        yield_now();
    } else {
        let jitter = (attempt as u64 * 73) % 300;
        sleep(*delay + Duration::from_micros(jitter));
        *delay = delay.saturating_mul(2).min(max_delay);
    }
}

/// Clear readonly attribute on Windows or Unix.
fn make_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path).or_else(|_| fs::metadata(path)) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Recursively clear readonly attribute on all files and subdirectories without following symlinks or junctions.
fn clear_readonly_recursive(path: &Path) {
    make_writable(path);
    if let Ok(meta) = fs::symlink_metadata(path) {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (meta.file_attributes() & 0x400) != 0 {
                return; // Reparse point / junction / symlink: do not traverse
            }
        }
        #[cfg(not(windows))]
        {
            if meta.file_type().is_symlink() {
                return;
            }
        }
        if meta.is_dir() {
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    clear_readonly_recursive(&entry.path());
                }
            }
        }
    }
}

/// Helper to reliably remove a file, clearing Windows readonly attributes and retrying on transient locks.
fn remove_file_with_retries(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {}
    }

    make_writable(path);

    let mut attempts = 0u32;
    let mut delay = Duration::from_micros(500);
    loop {
        attempts += 1;
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                if attempts >= 10 {
                    return Err(e);
                }
                make_writable(path);
                retry_backoff(attempts, &mut delay, Duration::from_millis(100));
            }
        }
    }
}

/// Helper to reliably remove a directory tree, clearing Windows readonly attributes and retrying on transient locks.
/// Uses `rnpm_fs::remove_dir_all_safe` to ensure junctions/symlinks are never followed into external targets.
fn remove_dir_all_with_retries(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }

    let mut attempts = 0;
    let mut delay = Duration::from_millis(5);
    loop {
        attempts += 1;
        match rnpm_fs::remove_dir_all_safe(dir) {
            Ok(()) => return Ok(()),
            Err(_) if !dir.exists() => return Ok(()),
            Err(e) => {
                if attempts >= 10 {
                    return Err(std::io::Error::other(e.to_string()));
                }
                clear_readonly_recursive(dir);
                let jitter = (attempts as u64 * 3) % 7;
                sleep(delay + Duration::from_millis(jitter));
                delay = delay.saturating_mul(2).min(Duration::from_millis(250));
            }
        }
    }
}

/// Recursively collect all files under a directory without extra stat syscalls.
pub(crate) fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                collect_files_recursive(&entry.path(), out);
            } else if ft.is_file() {
                out.push(entry.path());
            }
        }
    }
}

/// Detailed report returned by `Cache::verify`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Number of valid content-addressable blobs verified against their SHA-512 digests.
    pub verified_blobs: usize,
    /// Number of corrupted or unreadable blobs purged.
    pub corrupted_blobs: usize,
    /// Total byte size of verified content blobs.
    pub total_blob_bytes: u64,
    /// Number of valid index entries verified against existing blobs.
    pub verified_indices: usize,
    /// Number of corrupted or unreadable index entries purged.
    pub corrupted_indices: usize,
    /// Number of orphaned index entries purged (pointed to missing or corrupted blobs).
    pub orphaned_indices: usize,
    /// Number of stale temporary files cleaned up from `tmp`.
    pub stale_temp_files_cleaned: usize,
}

impl VerifyReport {
    /// Check whether the cache was completely healthy and required no purging.
    pub fn is_clean(&self) -> bool {
        self.corrupted_blobs == 0
            && self.corrupted_indices == 0
            && self.orphaned_indices == 0
            && self.stale_temp_files_cleaned == 0
    }

    /// Total number of purged items (corrupted blobs, corrupted indices, orphaned indices, and stale temp files).
    pub fn total_purged(&self) -> usize {
        self.corrupted_blobs
            + self.corrupted_indices
            + self.orphaned_indices
            + self.stale_temp_files_cleaned
    }

    /// Total number of verified valid items (blobs and index entries).
    pub fn total_verified(&self) -> usize {
        self.verified_blobs + self.verified_indices
    }
}

impl std::fmt::Display for VerifyReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Cache Verify: {} blobs verified ({} bytes), {} corrupted blobs purged, {} index entries verified, {} corrupted indices purged, {} orphaned indices purged, {} stale temp files cleaned",
            self.verified_blobs,
            self.total_blob_bytes,
            self.corrupted_blobs,
            self.verified_indices,
            self.corrupted_indices,
            self.orphaned_indices,
            self.stale_temp_files_cleaned,
        )
    }
}

/// Helper to reliably rename a temporary file to its target path with retries on Windows transient locks.
fn rename_with_retries(from: &Path, to: &Path) -> std::io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = to.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::rename(from, to).is_ok() {
                return Ok(());
            }
        }
        Err(_) => {}
    }

    let mut attempts = 0u32;
    let mut delay = Duration::from_micros(500);
    loop {
        attempts += 1;
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = to.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if attempts >= 10 {
                    return Err(e);
                }
                retry_backoff(attempts, &mut delay, Duration::from_millis(100));
            }
            Err(e) => {
                if attempts >= 10 {
                    return Err(e);
                }
                // If destination exists as a file, clear readonly and remove before retrying rename
                if to.is_file() {
                    let _ = remove_file_with_retries(to);
                }
                retry_backoff(attempts, &mut delay, Duration::from_millis(100));
            }
        }
    }
}

#[cfg(windows)]
#[inline]
fn append_os_wide_fast(os: &std::ffi::OsStr, buf: &mut Vec<u16>) {
    use std::os::windows::ffi::OsStrExt;
    let b = os.as_encoded_bytes();
    if b.is_ascii() {
        buf.reserve(b.len() + 1);
        buf.extend(b.iter().map(|&c| c as u16));
    } else {
        buf.extend(os.encode_wide());
    }
}

#[cfg(windows)]
#[inline]
pub(crate) fn with_verbatim_wide_stack<R>(path: &Path, f: impl FnOnce(&[u16]) -> R) -> R {
    let os = path.as_os_str();
    let bytes = os.as_encoded_bytes();
    const STACK_CAP: usize = 320;
    if bytes.is_ascii()
        && bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && bytes.len() + 6 <= STACK_CAP
        && !bytes.contains(&b'/')
        && !bytes[3..].windows(2).any(|w| w == b"\\\\")
        && !bytes.windows(3).any(|w| w == b"\\.\\")
        && !bytes.windows(4).any(|w| w == b"\\..\\")
        && !bytes.ends_with(br"\.")
        && !bytes.ends_with(br"\..")
        && !bytes.ends_with(b"\\")
    {
        let mut stack = [0u16; STACK_CAP];
        stack[0] = b'\\' as u16;
        stack[1] = b'\\' as u16;
        stack[2] = b'?' as u16;
        stack[3] = b'\\' as u16;
        let mut idx = 4;
        for &b in bytes {
            stack[idx] = b as u16;
            idx += 1;
        }
        stack[idx] = 0;
        return f(&stack[..=idx]);
    }
    let mut wide = Vec::with_capacity(260);
    encode_verbatim_wide_into(path, &mut wide);
    f(&wide)
}

#[cfg(windows)]
#[inline]
pub(crate) fn encode_verbatim_wide_into(path: &Path, buf: &mut Vec<u16>) {
    buf.clear();
    let os = path.as_os_str();
    let bytes = os.as_encoded_bytes();
    if bytes.starts_with(br"\\?\")
        && !bytes.contains(&b'/')
        && !bytes[4..].windows(2).any(|w| w == b"\\\\")
        && !bytes.windows(3).any(|w| w == b"\\.\\")
        && !bytes.windows(4).any(|w| w == b"\\..\\")
    {
        append_os_wide_fast(os, buf);
        buf.push(0);
        return;
    }
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && !bytes.contains(&b'/')
        && !bytes[3..].windows(2).any(|w| w == b"\\\\")
        && !bytes.windows(3).any(|w| w == b"\\.\\")
        && !bytes.windows(4).any(|w| w == b"\\..\\")
        && !bytes.ends_with(br"\.")
        && !bytes.ends_with(br"\..")
        && !bytes.ends_with(b"\\")
    {
        buf.extend_from_slice(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
        append_os_wide_fast(os, buf);
        buf.push(0);
        return;
    }
    let verb = rnpm_fs::to_verbatim_path(path);
    append_os_wide_fast(verb.as_os_str(), buf);
    buf.push(0);
}

/// Fast parent-directory creator for two-level sharded cache paths (`.../<p1>/<p2>/<file>`).
#[cfg(windows)]
fn ensure_sharded_parent_win32_cached(
    wide_file_null: &[u16],
    file_hint: &Path,
    p1_bits: Option<&[AtomicU64; 4]>,
    p12_bits: Option<&[AtomicU64; 1024]>,
    hex_key: &str,
) -> std::io::Result<()> {
    extern "system" {
        fn CreateDirectoryW(
            lpPathName: *const u16,
            lpSecurityAttributes: *mut std::ffi::c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_PATH_NOT_FOUND: u32 = 3;

    if p12_bits.is_some_and(|b| prefix_bitset_has(b, hex_key)) {
        return Ok(());
    }

    // Strip trailing NUL and filename
    let without_null = &wide_file_null[..wide_file_null.len().saturating_sub(1)];
    let Some(last_sep) = without_null.iter().rposition(|&c| c == b'\\' as u16) else {
        return Ok(());
    };
    let parent = &without_null[..last_sep];
    let grand_sep_opt = parent.iter().rposition(|&c| c == b'\\' as u16);

    let ensure_p1 = || -> std::io::Result<bool> {
        if let Some(grand_sep) = grand_sep_opt {
            let mut gp_buf = [0u16; 320];
            if grand_sep < gp_buf.len() {
                gp_buf[..grand_sep].copy_from_slice(&parent[..grand_sep]);
                gp_buf[grand_sep] = 0;
                let ok_gp = unsafe { CreateDirectoryW(gp_buf.as_ptr(), std::ptr::null_mut()) };
                if ok_gp == 0 {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_ALREADY_EXISTS {
                        if err == ERROR_PATH_NOT_FOUND {
                            return Ok(false);
                        }
                        return Err(std::io::Error::from_raw_os_error(err as i32));
                    }
                }
                if let Some(bits) = p1_bits {
                    p1_bitset_set(bits, hex_key);
                }
                return Ok(true);
            }
        }
        Ok(false)
    };

    if !p1_bits.is_some_and(|b| p1_bitset_has(b, hex_key)) && !ensure_p1()? {
        if let Some(p) = file_hint.parent() {
            fs::create_dir_all(p)?;
            if let Some(bits) = p1_bits {
                p1_bitset_set(bits, hex_key);
            }
            if let Some(bits) = p12_bits {
                prefix_bitset_set(bits, hex_key);
            }
            return Ok(());
        }
    }

    let mut p_buf = [0u16; 320];
    if parent.len() < p_buf.len() {
        p_buf[..parent.len()].copy_from_slice(parent);
        p_buf[parent.len()] = 0;
        let ok = unsafe { CreateDirectoryW(p_buf.as_ptr(), std::ptr::null_mut()) };
        if ok != 0 {
            if let Some(bits) = p12_bits {
                prefix_bitset_set(bits, hex_key);
            }
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            if let Some(bits) = p12_bits {
                prefix_bitset_set(bits, hex_key);
            }
            return Ok(());
        }
        if err == ERROR_PATH_NOT_FOUND && ensure_p1()? {
            let ok2 = unsafe { CreateDirectoryW(p_buf.as_ptr(), std::ptr::null_mut()) };
            if ok2 != 0 || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                if let Some(bits) = p12_bits {
                    prefix_bitset_set(bits, hex_key);
                }
                return Ok(());
            }
        }
    }
    if let Some(p) = file_hint.parent() {
        fs::create_dir_all(p)?;
        if let Some(bits) = p1_bits {
            p1_bitset_set(bits, hex_key);
        }
        if let Some(bits) = p12_bits {
            prefix_bitset_set(bits, hex_key);
        }
    }
    Ok(())
}

#[cfg(windows)]
#[allow(dead_code)]
pub(crate) enum WinAttrStat {
    File { size: u64, mtime: Option<u64> },
    Dir,
    NotFound { path_not_found: bool },
    Error(u32),
}

#[cfg(windows)]
#[inline]
pub(crate) fn query_win_attr_wide(wide_null: &[u16]) -> WinAttrStat {
    #[repr(C)]
    #[allow(non_snake_case)]
    struct FILETIME {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    }
    #[repr(C)]
    #[allow(non_snake_case)]
    struct WIN32_FILE_ATTRIBUTE_DATA {
        dwFileAttributes: u32,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        nFileSizeHigh: u32,
        nFileSizeLow: u32,
    }
    extern "system" {
        fn GetFileAttributesExW(
            lpFileName: *const u16,
            fInfoLevelId: i32,
            lpFileInformation: *mut std::ffi::c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    const GET_FILE_EX_INFO_STANDARD: i32 = 0;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const WINDOWS_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

    let mut data = std::mem::MaybeUninit::<WIN32_FILE_ATTRIBUTE_DATA>::uninit();
    let ok = unsafe {
        GetFileAttributesExW(
            wide_null.as_ptr(),
            GET_FILE_EX_INFO_STANDARD,
            data.as_mut_ptr() as *mut std::ffi::c_void,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_PATH_NOT_FOUND {
            return WinAttrStat::NotFound {
                path_not_found: true,
            };
        }
        if err == ERROR_FILE_NOT_FOUND {
            return WinAttrStat::NotFound {
                path_not_found: false,
            };
        }
        return WinAttrStat::Error(err);
    }
    let info = unsafe { data.assume_init() };
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return WinAttrStat::Dir;
    }
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    let ft = ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
        | (info.ftLastWriteTime.dwLowDateTime as u64);
    let mtime = ft.checked_sub(WINDOWS_EPOCH_OFFSET).map(|t| t * 100);
    WinAttrStat::File { size, mtime }
}

#[cfg(windows)]
#[inline]
fn push_u128_wide_slice(buf: &mut [u16], pos: &mut usize, mut val: u128) {
    let mut digits = [0u16; 40];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = (b'0' + (val % 10) as u8) as u16;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    let len = digits.len() - i;
    buf[*pos..*pos + len].copy_from_slice(&digits[i..]);
    *pos += len;
}

#[cfg(windows)]
#[inline]
pub(crate) fn with_sibling_temp_wide_stack<R>(
    wide_target_null: &[u16],
    prefix: &str,
    f: impl FnOnce(&[u16], Option<&Path>) -> R,
) -> R {
    let count = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let without_null = &wide_target_null[..wide_target_null.len().saturating_sub(1)];
    if let Some(last_sep) = without_null.iter().rposition(|&c| c == b'\\' as u16) {
        let dir_len = last_sep + 1;
        const STACK_CAP: usize = 352;
        // dir + "." + prefix + "_" + pid(10) + "_" + count(20) + ".tmp\0" = dir_len + prefix + 38
        if prefix.is_ascii() && dir_len + prefix.len() + 38 <= STACK_CAP {
            let mut stack = [0u16; STACK_CAP];
            stack[..dir_len].copy_from_slice(&without_null[..dir_len]);
            let mut pos = dir_len;
            stack[pos] = b'.' as u16;
            pos += 1;
            for &b in prefix.as_bytes() {
                stack[pos] = b as u16;
                pos += 1;
            }
            stack[pos] = b'_' as u16;
            pos += 1;
            push_u128_wide_slice(&mut stack, &mut pos, pid as u128);
            stack[pos] = b'_' as u16;
            pos += 1;
            push_u128_wide_slice(&mut stack, &mut pos, count as u128);
            for &b in b".tmp\0" {
                stack[pos] = b as u16;
                pos += 1;
            }
            return f(&stack[..pos], None);
        }
        let mut wide = Vec::with_capacity(dir_len + prefix.len() + 40);
        wide.extend_from_slice(&without_null[..dir_len]);
        let mut suffix = String::with_capacity(prefix.len() + 36);
        let _ = write!(&mut suffix, ".{prefix}_{pid}_{count}.tmp");
        wide.extend(suffix.bytes().map(|b| b as u16));
        wide.push(0);
        return f(&wide, None);
    }
    f(wide_target_null, None)
}

#[cfg(windows)]
#[inline]
#[allow(dead_code)]
pub(crate) fn with_temp_wide_stack<R>(
    root: &Path,
    prefix: &str,
    f: impl FnOnce(&[u16], Option<&Path>) -> R,
) -> R {
    let root_bytes = root.as_os_str().as_encoded_bytes();
    let count = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let now = process_start_nanos();
    const STACK_CAP: usize = 320;
    // "\\?\" (4) + root + "\tmp\" (5) + prefix + "_" (1) + 10 + "_" (1) + 39 + "_" (1) + 20 + ".tmp\0" (5) = root + prefix + 87
    if prefix.is_ascii()
        && root_bytes.is_ascii()
        && root_bytes.len() >= 3
        && root_bytes[0].is_ascii_alphabetic()
        && root_bytes[1] == b':'
        && root_bytes[2] == b'\\'
        && root_bytes.len() + prefix.len() + 87 <= STACK_CAP
        && !root_bytes.contains(&b'/')
        && !root_bytes[3..].windows(2).any(|w| w == b"\\\\")
        && !root_bytes.windows(3).any(|w| w == b"\\.\\")
        && !root_bytes.windows(4).any(|w| w == b"\\..\\")
        && !root_bytes.ends_with(br"\.")
        && !root_bytes.ends_with(br"\..")
        && !root_bytes.ends_with(b"\\")
    {
        let mut stack = [0u16; STACK_CAP];
        stack[0] = b'\\' as u16;
        stack[1] = b'\\' as u16;
        stack[2] = b'?' as u16;
        stack[3] = b'\\' as u16;
        let mut pos = 4;
        for &b in root_bytes {
            stack[pos] = b as u16;
            pos += 1;
        }
        for &b in br"\tmp\" {
            stack[pos] = b as u16;
            pos += 1;
        }
        for &b in prefix.as_bytes() {
            stack[pos] = b as u16;
            pos += 1;
        }
        stack[pos] = b'_' as u16;
        pos += 1;
        push_u128_wide_slice(&mut stack, &mut pos, pid as u128);
        stack[pos] = b'_' as u16;
        pos += 1;
        push_u128_wide_slice(&mut stack, &mut pos, now);
        stack[pos] = b'_' as u16;
        pos += 1;
        push_u128_wide_slice(&mut stack, &mut pos, count as u128);
        for &b in b".tmp\0" {
            stack[pos] = b as u16;
            pos += 1;
        }
        return f(&stack[..pos], None);
    }

    let mut name = String::with_capacity(prefix.len() + 48);
    let _ = write!(&mut name, "{prefix}_{pid}_{now}_{count}.tmp");
    let mut path = PathBuf::with_capacity(root.as_os_str().len() + 8 + name.len());
    path.push(root);
    path.push("tmp");
    path.push(&name);
    let mut wide = Vec::with_capacity(260);
    encode_verbatim_wide_into(&path, &mut wide);
    f(&wide, Some(&path))
}

#[cfg(windows)]
fn rename_handle_win32(
    handle: *mut std::ffi::c_void,
    wide_target_null: &[u16],
    target_hint: &Path,
) -> std::io::Result<()> {
    extern "system" {
        fn SetFileInformationByHandle(
            hFile: *mut std::ffi::c_void,
            FileInformationClass: i32,
            lpFileInformation: *const std::ffi::c_void,
            dwBufferSize: u32,
        ) -> i32;
        fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
        fn GetLastError() -> u32;
    }
    const FILE_RENAME_INFO: i32 = 3;
    const FILE_RENAME_INFO_EX: i32 = 22;
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x01;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x02;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_SHARING_VIOLATION: u32 = 32;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct FileRenameInfoRaw {
        Flags: u32,
        RootDirectory: *mut std::ffi::c_void,
        FileNameLength: u32,
        FileName: [u16; 1],
    }

    let target_chars = wide_target_null.len().saturating_sub(1);
    let name_bytes = (target_chars * 2) as u32;
    let header_offset = std::mem::offset_of!(FileRenameInfoRaw, FileName);
    let total_bytes = header_offset + (target_chars + 1) * 2;
    let total_u64s = total_bytes.div_ceil(8);

    let mut stack_buf = [0u64; 256];
    let mut heap_buf: Vec<u64>;
    let buf_ptr: *mut u8 = if total_u64s <= stack_buf.len() {
        stack_buf.as_mut_ptr() as *mut u8
    } else {
        heap_buf = vec![0u64; total_u64s];
        heap_buf.as_mut_ptr() as *mut u8
    };

    unsafe {
        let info = &mut *(buf_ptr as *mut FileRenameInfoRaw);
        info.Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
        info.RootDirectory = std::ptr::null_mut();
        info.FileNameLength = name_bytes;
        std::ptr::copy_nonoverlapping(
            wide_target_null.as_ptr(),
            buf_ptr.add(header_offset) as *mut u16,
            target_chars,
        );
        *(buf_ptr.add(header_offset) as *mut u16).add(target_chars) = 0;
    }

    let struct_size = (header_offset + (target_chars + 1) * 2)
        .max(std::mem::size_of::<FileRenameInfoRaw>()) as u32;

    let try_rename = |info_class: i32, flags: u32| -> Result<(), u32> {
        unsafe {
            (*(buf_ptr as *mut FileRenameInfoRaw)).Flags = flags;
            if SetFileInformationByHandle(handle, info_class, buf_ptr as *const _, struct_size) != 0
            {
                Ok(())
            } else {
                Err(GetLastError())
            }
        }
    };

    let mut created_parent = false;
    let mut cleared_ro = false;
    let mut yield_retries = 0u32;
    let mut sleep_retries = 0u32;
    loop {
        let res = match try_rename(
            FILE_RENAME_INFO_EX,
            FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS,
        ) {
            Ok(()) => Ok(()),
            Err(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED) => try_rename(FILE_RENAME_INFO, 1),
            Err(e) => Err(e),
        };
        match res {
            Ok(()) => return Ok(()),
            Err(ERROR_PATH_NOT_FOUND) if !created_parent => {
                created_parent = true;
                ensure_sharded_parent_win32_cached(wide_target_null, target_hint, None, None, "")?;
            }
            Err(ERROR_ACCESS_DENIED) if !cleared_ro => {
                cleared_ro = true;
                unsafe {
                    SetFileAttributesW(wide_target_null.as_ptr(), FILE_ATTRIBUTE_NORMAL);
                }
            }
            Err(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION) if yield_retries < 8 => {
                yield_retries += 1;
                yield_now();
            }
            Err(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION) if sleep_retries < 6 => {
                sleep(Duration::from_millis(1u64 << sleep_retries));
                sleep_retries += 1;
            }
            Err(e) => return Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }
}

/// Fast-path cold write: creates a brand-new file directly with `CREATE_NEW` and exclusive
/// share mode (`0`), avoiding sibling temp file + `SetFileInformationByHandle(FileRenameInfoEx)`
/// NTFS rename journal overhead on pristine caches. Callers must fall back to
#[cfg(windows)]
fn write_win32_handle_parts(handle: *mut std::ffi::c_void, parts: &[&[u8]]) -> std::io::Result<()> {
    extern "system" {
        fn WriteFile(
            hFile: *mut std::ffi::c_void,
            lpBuffer: *const std::ffi::c_void,
            nNumberOfBytesToWrite: u32,
            lpNumberOfBytesWritten: *mut u32,
            lpOverlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn GetLastError() -> u32;
    }
    let write_slice = |data: &[u8]| -> std::io::Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk = ((data.len() - offset).min(u32::MAX as usize)) as u32;
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    handle,
                    data[offset..].as_ptr() as *const _,
                    chunk,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(std::io::Error::from_raw_os_error(
                    unsafe { GetLastError() } as i32,
                ));
            }
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "WriteFile returned 0 bytes written",
                ));
            }
            offset += written as usize;
        }
        Ok(())
    };

    if parts.len() <= 2 {
        for &data in parts {
            write_slice(data)?;
        }
        return Ok(());
    }

    // Coalesce many small slices (e.g. streamed file payloads + 4 KiB padding) into
    // bounded 256 KiB writes using a reusable thread-local staging buffer.
    const STAGE_CAP: usize = 256 * 1024;
    thread_local! {
        static WRITE_STAGE_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(STAGE_CAP));
    }
    let write_staged = |stage: &mut Vec<u8>| -> std::io::Result<()> {
        stage.clear();
        if stage.capacity() < STAGE_CAP {
            stage.reserve(STAGE_CAP - stage.capacity());
        }
        for &data in parts {
            if data.is_empty() {
                continue;
            }
            if data.len() >= STAGE_CAP {
                if !stage.is_empty() {
                    write_slice(stage)?;
                    stage.clear();
                }
                write_slice(data)?;
                continue;
            }
            if stage.len() + data.len() > STAGE_CAP {
                write_slice(stage)?;
                stage.clear();
            }
            stage.extend_from_slice(data);
        }
        if !stage.is_empty() {
            write_slice(stage)?;
            stage.clear();
        }
        Ok(())
    };
    WRITE_STAGE_BUF.with(|cell| {
        if let Ok(mut stage) = cell.try_borrow_mut() {
            write_staged(&mut stage)
        } else {
            let mut stage = Vec::with_capacity(STAGE_CAP);
            write_staged(&mut stage)
        }
    })
}

#[cfg(windows)]
pub(crate) fn write_create_new_wide_set_mtime(
    wide_target_null: &[u16],
    data: &[u8],
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<()> {
    write_create_new_wide_set_mtime_parts(wide_target_null, &[data], set_mtime_nanos)
}

#[cfg(windows)]
pub(crate) fn write_create_new_wide_set_mtime_parts(
    wide_target_null: &[u16],
    parts: &[&[u8]],
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<()> {
    write_create_new_wide_impl(wide_target_null, parts, false, set_mtime_nanos).map(|_| ())
}

#[cfg(windows)]
fn write_create_new_wide_impl(
    wide_target_null: &[u16],
    parts: &[&[u8]],
    capture_mtime: bool,
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<Option<u64>> {
    #[repr(C)]
    #[allow(non_snake_case)]
    struct FileTimeRaw {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    }
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut std::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn GetFileTime(
            hFile: *mut std::ffi::c_void,
            lpCreationTime: *mut FileTimeRaw,
            lpLastAccessTime: *mut FileTimeRaw,
            lpLastWriteTime: *mut FileTimeRaw,
        ) -> i32;
        fn SetFileTime(
            hFile: *mut std::ffi::c_void,
            lpCreationTime: *const FileTimeRaw,
            lpLastAccessTime: *const FileTimeRaw,
            lpLastWriteTime: *const FileTimeRaw,
        ) -> i32;
        fn SetFileInformationByHandle(
            hFile: *mut std::ffi::c_void,
            FileInformationClass: i32,
            lpFileInformation: *const std::ffi::c_void,
            dwBufferSize: u32,
        ) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_DISPOSITION_INFO: i32 = 4;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;
    const WINDOWS_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

    let access = if capture_mtime {
        GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE_ACCESS
    } else {
        GENERIC_WRITE | DELETE_ACCESS
    };

    let handle = unsafe {
        CreateFileW(
            wide_target_null.as_ptr(),
            access,
            0, // Exclusive during the brief write so concurrent readers retry until complete.
            std::ptr::null_mut(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }

    let cleanup_and_close = |h: *mut std::ffi::c_void| unsafe {
        let del: u8 = 1;
        SetFileInformationByHandle(h, FILE_DISPOSITION_INFO, &del as *const u8 as *const _, 1);
        CloseHandle(h);
    };

    if let Err(err) = write_win32_handle_parts(handle, parts) {
        cleanup_and_close(handle);
        return Err(err);
    }

    let effective_mtime = set_mtime_nanos.or_else(|| {
        capture_mtime.then(|| {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            (ns / 100) * 100
        })
    });

    let mut set_ok = false;
    if let Some(ns) = effective_mtime {
        let ft_100ns = (ns / 100).saturating_add(WINDOWS_EPOCH_OFFSET);
        let ft = FileTimeRaw {
            dwLowDateTime: ft_100ns as u32,
            dwHighDateTime: (ft_100ns >> 32) as u32,
        };
        set_ok = unsafe { SetFileTime(handle, std::ptr::null(), std::ptr::null(), &ft) } != 0;
    }

    let mtime = if capture_mtime {
        let mut lwt = FileTimeRaw {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        if unsafe { GetFileTime(handle, std::ptr::null_mut(), std::ptr::null_mut(), &mut lwt) } != 0
        {
            let ft = ((lwt.dwHighDateTime as u64) << 32) | (lwt.dwLowDateTime as u64);
            ft.checked_sub(WINDOWS_EPOCH_OFFSET).map(|t| t * 100)
        } else if set_ok {
            effective_mtime
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        CloseHandle(handle);
    }
    Ok(mtime)
}

#[cfg(windows)]
fn append_existing_if_small_wide(
    wide_target_null: &[u16],
    data: &[u8],
    max_bytes: u64,
) -> std::io::Result<bool> {
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut std::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn GetFileSizeEx(hFile: *mut std::ffi::c_void, lpFileSize: *mut i64) -> i32;
        fn ReadFile(
            hFile: *mut std::ffi::c_void,
            lpBuffer: *mut std::ffi::c_void,
            nNumberOfBytesToRead: u32,
            lpNumberOfBytesRead: *mut u32,
            lpOverlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_APPEND_DATA: u32 = 0x0004;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_ALL: u32 = 1 | 2 | 4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_SHARING_VIOLATION: u32 = 32;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;

    let mut handle = INVALID_HANDLE_VALUE;
    for attempt in 0..4 {
        handle = unsafe {
            CreateFileW(
                wide_target_null.as_ptr(),
                FILE_READ_DATA | FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                FILE_SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            break;
        }
        let err = unsafe { GetLastError() };
        if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED) && attempt < 3 {
            yield_now();
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }

    let mut size: i64 = 0;
    if unsafe { GetFileSizeEx(handle, &mut size) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    let existing_len = usize::try_from(size.max(0)).unwrap_or(usize::MAX);
    if size <= 0
        || existing_len > 4096
        || (size as u64).saturating_add(data.len() as u64) > max_bytes
    {
        unsafe { CloseHandle(handle) };
        return Ok(false);
    }

    let mut existing = [0u8; 4096];
    let mut total_read = 0usize;
    while total_read < existing_len {
        let mut n_read = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                existing.as_mut_ptr().add(total_read) as *mut _,
                (existing_len - total_read) as u32,
                &mut n_read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || n_read == 0 {
            unsafe { CloseHandle(handle) };
            return Ok(false);
        }
        total_read += n_read as usize;
    }

    // Compact instead of appending if the existing file is non-UTF-8, ends without `\n`,
    // is a pretty-printed legacy JSON object, contains a tombstone, or has a crash-truncated/corrupt
    // line that `verify()` would purge.
    let existing_slice = &existing[..total_read];
    if !existing_slice.ends_with(b"\n")
        || parse_index_bytes(existing_slice, None, true).is_none()
    {
        unsafe { CloseHandle(handle) };
        return Ok(false);
    }

    let write_res = write_win32_handle_parts(handle, &[data]);
    unsafe { CloseHandle(handle) };
    write_res.map(|()| true)
}

#[cfg(windows)]
pub(crate) fn write_and_rename_atomic_wide(
    wide_tmp_null: &[u16],
    wide_target_null: &[u16],
    tmp_hint: Option<&Path>,
    target_hint: &Path,
    data: &[u8],
) -> std::io::Result<()> {
    write_and_rename_atomic_wide_impl(
        wide_tmp_null,
        wide_target_null,
        tmp_hint,
        target_hint,
        &[data],
        false,
        None,
    )
    .map(|_| ())
}

#[cfg(windows)]
pub(crate) fn write_and_rename_atomic_wide_set_mtime_parts(
    wide_tmp_null: &[u16],
    wide_target_null: &[u16],
    tmp_hint: Option<&Path>,
    target_hint: &Path,
    parts: &[&[u8]],
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<()> {
    write_and_rename_atomic_wide_impl(
        wide_tmp_null,
        wide_target_null,
        tmp_hint,
        target_hint,
        parts,
        false,
        set_mtime_nanos,
    )
    .map(|_| ())
}

#[cfg(windows)]
pub(crate) fn write_and_rename_atomic_wide_with_mtime(
    wide_tmp_null: &[u16],
    wide_target_null: &[u16],
    tmp_hint: &Path,
    target_hint: &Path,
    data: &[u8],
) -> std::io::Result<Option<u64>> {
    write_and_rename_atomic_wide_impl(
        wide_tmp_null,
        wide_target_null,
        Some(tmp_hint),
        target_hint,
        &[data],
        true,
        None,
    )
}

#[cfg(windows)]
fn write_and_rename_atomic_wide_impl(
    wide_tmp_null: &[u16],
    wide_target_null: &[u16],
    tmp_hint: Option<&Path>,
    target_hint: &Path,
    parts: &[&[u8]],
    capture_mtime: bool,
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<Option<u64>> {
    #[repr(C)]
    #[allow(non_snake_case)]
    struct FileTimeRaw {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    }
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut std::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn CreateDirectoryW(
            lpPathName: *const u16,
            lpSecurityAttributes: *mut std::ffi::c_void,
        ) -> i32;
        fn GetFileTime(
            hFile: *mut std::ffi::c_void,
            lpCreationTime: *mut FileTimeRaw,
            lpLastAccessTime: *mut FileTimeRaw,
            lpLastWriteTime: *mut FileTimeRaw,
        ) -> i32;
        fn SetFileTime(
            hFile: *mut std::ffi::c_void,
            lpCreationTime: *const FileTimeRaw,
            lpLastAccessTime: *const FileTimeRaw,
            lpLastWriteTime: *const FileTimeRaw,
        ) -> i32;
        fn SetFileInformationByHandle(
            hFile: *mut std::ffi::c_void,
            FileInformationClass: i32,
            lpFileInformation: *const std::ffi::c_void,
            dwBufferSize: u32,
        ) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const DELETE_ACCESS: u32 = 0x0001_0000;
    const FILE_SHARE_ALL: u32 = 1 | 2 | 4;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_DISPOSITION_INFO: i32 = 4;
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;
    const WINDOWS_EPOCH_OFFSET: u64 = 116_444_736_000_000_000;

    let access = if capture_mtime {
        GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE_ACCESS
    } else {
        GENERIC_WRITE | DELETE_ACCESS
    };

    let mut handle = unsafe {
        CreateFileW(
            wide_tmp_null.as_ptr(),
            access,
            FILE_SHARE_ALL,
            std::ptr::null_mut(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == ERROR_PATH_NOT_FOUND {
            if let Some(hint) = tmp_hint {
                if let Some(parent) = hint.parent() {
                    fs::create_dir_all(parent)?;
                }
            } else {
                let without_null = &wide_tmp_null[..wide_tmp_null.len().saturating_sub(1)];
                if let Some(last_sep) = without_null.iter().rposition(|&c| c == b'\\' as u16) {
                    let mut dir_buf = Vec::with_capacity(last_sep + 1);
                    dir_buf.extend_from_slice(&without_null[..last_sep]);
                    dir_buf.push(0);
                    let ok = unsafe { CreateDirectoryW(dir_buf.as_ptr(), std::ptr::null_mut()) };
                    if ok == 0 && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                        use std::os::windows::ffi::OsStringExt;
                        let p = PathBuf::from(std::ffi::OsString::from_wide(
                            &dir_buf[..dir_buf.len() - 1],
                        ));
                        fs::create_dir_all(p)?;
                    }
                }
            }
            handle = unsafe {
                CreateFileW(
                    wide_tmp_null.as_ptr(),
                    access,
                    FILE_SHARE_ALL,
                    std::ptr::null_mut(),
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
    }

    let cleanup_and_close = |h: *mut std::ffi::c_void| unsafe {
        let del: u8 = 1;
        SetFileInformationByHandle(h, FILE_DISPOSITION_INFO, &del as *const u8 as *const _, 1);
        CloseHandle(h);
    };

    if let Err(err) = write_win32_handle_parts(handle, parts) {
        cleanup_and_close(handle);
        return Err(err);
    }

    if let Some(ns) = set_mtime_nanos {
        let ft_100ns = (ns / 100).saturating_add(WINDOWS_EPOCH_OFFSET);
        let ft = FileTimeRaw {
            dwLowDateTime: ft_100ns as u32,
            dwHighDateTime: (ft_100ns >> 32) as u32,
        };
        unsafe {
            SetFileTime(handle, std::ptr::null(), std::ptr::null(), &ft);
        }
    }

    if let Err(e) = rename_handle_win32(handle, wide_target_null, target_hint) {
        cleanup_and_close(handle);
        return Err(e);
    }

    let mtime = if capture_mtime {
        let mut lwt = FileTimeRaw {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        if unsafe { GetFileTime(handle, std::ptr::null_mut(), std::ptr::null_mut(), &mut lwt) } != 0
        {
            let ft = ((lwt.dwHighDateTime as u64) << 32) | (lwt.dwLowDateTime as u64);
            ft.checked_sub(WINDOWS_EPOCH_OFFSET).map(|t| t * 100)
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        CloseHandle(handle);
    }
    Ok(mtime)
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn write_and_rename_atomic(
    temp_path: &Path,
    target_path: &Path,
    data: &[u8],
) -> std::io::Result<()> {
    write_and_rename_atomic_parts_with_set_mtime(temp_path, target_path, &[data], None)
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn write_and_rename_atomic_parts_with_set_mtime(
    temp_path: &Path,
    target_path: &Path,
    parts: &[&[u8]],
    set_mtime_nanos: Option<u64>,
) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        with_verbatim_wide_stack(temp_path, |wide_tmp| {
            with_verbatim_wide_stack(target_path, |wide_target| {
                write_and_rename_atomic_wide_impl(
                    wide_tmp,
                    wide_target,
                    Some(temp_path),
                    target_path,
                    parts,
                    false,
                    set_mtime_nanos,
                )
                .map(|_| ())
            })
        })
    }
    #[cfg(not(windows))]
    {
        let mut file = match OpenOptions::new().write(true).create_new(true).open(temp_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = temp_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                OpenOptions::new().write(true).create_new(true).open(temp_path)?
            }
            Err(e) => return Err(e),
        };
        let write_res = if parts.len() <= 2 {
            parts.iter().try_for_each(|&part| file.write_all(part))
        } else {
            let mut writer = std::io::BufWriter::with_capacity(256 * 1024, &mut file);
            parts
                .iter()
                .try_for_each(|&part| writer.write_all(part))
                .and_then(|()| writer.flush())
        };
        if let Err(e) = write_res {
            drop(file);
            let _ = fs::remove_file(temp_path);
            return Err(e);
        }
        if let Some(ns) = set_mtime_nanos {
            let _ = file.set_modified(UNIX_EPOCH + Duration::from_nanos(ns));
        }
        drop(file);
        match fs::rename(temp_path, target_path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                match fs::rename(temp_path, target_path) {
                    Ok(()) => Ok(()),
                    Err(e2) => {
                        let _ = fs::remove_file(temp_path);
                        Err(e2)
                    }
                }
            }
            Err(e) => {
                let _ = fs::remove_file(temp_path);
                Err(e)
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn read_file_win32_once_wide(wide_null: &[u16]) -> std::io::Result<Vec<u8>> {
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut std::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn GetFileSizeEx(hFile: *mut std::ffi::c_void, lpFileSize: *mut i64) -> i32;
        fn ReadFile(
            hFile: *mut std::ffi::c_void,
            lpBuffer: *mut std::ffi::c_void,
            nNumberOfBytesToRead: u32,
            lpNumberOfBytesRead: *mut u32,
            lpOverlapped: *mut std::ffi::c_void,
        ) -> i32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
        fn GetLastError() -> u32;
    }
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_ALL: u32 = 1 | 2 | 4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    const ERROR_SHARING_VIOLATION: u32 = 32;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;

    let mut handle = INVALID_HANDLE_VALUE;
    for attempt in 0..8 {
        handle = unsafe {
            CreateFileW(
                wide_null.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_ALL,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_SEQUENTIAL_SCAN,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            break;
        }
        let last_err = unsafe { GetLastError() };
        if last_err != ERROR_SHARING_VIOLATION || attempt == 7 {
            return Err(std::io::Error::from_raw_os_error(last_err as i32));
        }
        if attempt < 4 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    let mut file_size: i64 = 0;
    if unsafe { GetFileSizeEx(handle, &mut file_size) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe { CloseHandle(handle) };
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }
    let expected_len = usize::try_from(file_size.max(0)).unwrap_or(0);
    let mut out = Vec::<u8>::with_capacity(expected_len);
    let mut total_read = 0usize;

    // Fast path: read the known exact size in a single ReadFile without an EOF probe.
    while total_read < expected_len {
        let remaining = expected_len - total_read;
        let to_read = remaining.min(u32::MAX as usize) as u32;
        let mut n_read = 0u32;
        let ok = unsafe {
            ReadFile(
                handle,
                out.as_mut_ptr().add(total_read) as *mut _,
                to_read,
                &mut n_read,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe {
                out.set_len(total_read);
                CloseHandle(handle);
            }
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
        if n_read == 0 {
            break;
        }
        total_read += n_read as usize;
    }
    unsafe {
        out.set_len(total_read);
        CloseHandle(handle);
    }
    Ok(out)
}

#[cfg(windows)]
fn read_file_win32_once(path: &Path) -> std::io::Result<Vec<u8>> {
    with_verbatim_wide_stack(path, read_file_win32_once_wide)
}

/// Helper to reliably read a file with retries on Windows transient file sharing locks.
pub(crate) fn read_file_with_retries(path: &Path) -> std::io::Result<Vec<u8>> {
    #[cfg(windows)]
    let read_once = read_file_win32_once;
    #[cfg(not(windows))]
    let read_once = |p: &Path| fs::read(p);
    with_file_read_retries(path, read_once)
}

#[inline]
fn is_transient_open_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ResourceBusy => true,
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

/// Open a file for reading with retries on Windows sharing/access violations and POSIX interruptions.
pub(crate) fn open_file_read_with_retries(path: &Path) -> std::io::Result<fs::File> {
    let open_once = |p: &Path| {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0x1 | 0x2 | 0x4);
        }
        opts.open(p)
    };
    match open_once(path) {
        Ok(f) => return Ok(f),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
        Err(e) if !is_transient_open_error(&e) => return Err(e),
        Err(_) => {}
    }
    for _ in 0..8 {
        yield_now();
        match open_once(path) {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) if !is_transient_open_error(&e) => return Err(e),
            Err(_) => {}
        }
    }
    let mut attempts = 1u32;
    let mut delay = Duration::from_micros(500);
    loop {
        retry_backoff(attempts, &mut delay, Duration::from_millis(100));
        attempts += 1;
        match open_once(path) {
            Ok(f) => return Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) => {
                if attempts >= 10 || !is_transient_open_error(&e) {
                    return Err(e);
                }
            }
        }
    }
}

fn with_file_read_retries<T>(
    path: &Path,
    read_once: impl Fn(&Path) -> std::io::Result<T>,
) -> std::io::Result<T> {
    match read_once(path) {
        Ok(bytes) => return Ok(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
        Err(_) => {}
    }
    for _ in 0..8 {
        yield_now();
        match read_once(path) {
            Ok(bytes) => return Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(_) => {}
        }
    }
    let mut attempts = 1u32;
    let mut delay = Duration::from_micros(500);
    loop {
        retry_backoff(attempts, &mut delay, Duration::from_millis(100));
        attempts += 1;
        match read_once(path) {
            Ok(bytes) => return Ok(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) => {
                if attempts >= 10 {
                    return Err(e);
                }
            }
        }
    }
}

fn digest_file_with_retries(path: &Path) -> std::io::Result<([u8; 64], u64)> {
    with_file_read_retries(path, |path| {
        let mut file = open_file_read_with_retries(&rnpm_fs::to_verbatim_path(path))?;
        let mut hasher = ring::digest::Context::new(&ring::digest::SHA512);
        let mut buf = [0u8; 65536];
        let mut total = 0u64;
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    total += n as u64;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let mut digest = [0u8; 64];
        digest.copy_from_slice(hasher.finish().as_ref());
        Ok((digest, total))
    })
}

fn parse_metadata_bytes(metadata: Option<&[u8]>) -> Option<serde_json::Value> {
    metadata.map(|m| match serde_json::from_slice::<serde_json::Value>(m) {
        Ok(val) => val,
        Err(_) => match std::str::from_utf8(m) {
            Ok(s) => serde_json::Value::String(s.to_string()),
            Err(_) => serde_json::Value::String(HEXLOWER.encode(m)),
        },
    })
}

enum ParsedIntegrity {
    Sha512([u8; 64]),
    Full(Integrity),
}

#[inline]
fn fast_parse_sha512_sri(s: &str) -> Option<[u8; 64]> {
    let trimmed = s.trim();
    let b64 = trimmed.strip_prefix("sha512-")?;
    if b64.len() != 88 || b64.as_bytes().iter().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let mut decoded = [0u8; 66];
    if BASE64.decode_mut(b64.as_bytes(), &mut decoded).ok()? != 64 {
        return None;
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&decoded[..64]);
    Some(out)
}

fn parse_index_integrity(entry: &mut IndexEntry) -> Option<ParsedIntegrity> {
    if let Some(digest) = fast_parse_sha512_sri(&entry.integrity) {
        if entry.sha512_hex.is_empty() {
            let mut hex_buf = [0u8; 128];
            entry.sha512_hex = encode_hex_lower(&digest, &mut hex_buf).to_string();
        }
        return Some(ParsedIntegrity::Sha512(digest));
    }
    let parsed = Integrity::parse(&entry.integrity).ok()?;
    if entry.sha512_hex.is_empty() {
        if let Some(sha512) = parsed
            .entries
            .iter()
            .find(|e| e.algorithm == Algorithm::Sha512)
        {
            let mut hex_buf = [0u8; 128];
            if sha512.digest.len() == 64 {
                entry.sha512_hex = encode_hex_lower(&sha512.digest, &mut hex_buf).to_string();
            } else {
                entry.sha512_hex = HEXLOWER.encode(&sha512.digest);
            }
        }
    }
    Some(ParsedIntegrity::Full(parsed))
}

#[allow(clippy::large_enum_variant)]
enum ParsedIndexLine {
    Entry(IndexEntry, ParsedIntegrity),
    Tombstone,
    Invalid,
}

fn parse_index_line_status(trimmed: &str, expected_key: Option<&str>) -> ParsedIndexLine {
    let json_str = match trimmed.find('\t') {
        Some(tab_pos) => &trimmed[tab_pos + 1..],
        None => trimmed,
    };
    if let Ok(mut entry) = serde_json::from_str::<IndexEntry>(json_str) {
        if let Some(k) = expected_key {
            if entry.key != k {
                return ParsedIndexLine::Invalid;
            }
        }
        return match parse_index_integrity(&mut entry) {
            Some(parsed) => ParsedIndexLine::Entry(entry, parsed),
            None => ParsedIndexLine::Invalid,
        };
    }
    // Recognize cacache deletion tombstones (`{"key":"...","integrity":null,...}`) so
    // recovery never skips a tombstone and resurrects a deleted entry.
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
        if let Some(obj) = val.as_object() {
            let key_matches = match expected_key {
                Some(k) => obj.get("key").and_then(|v| v.as_str()) == Some(k),
                None => obj.get("key").and_then(|v| v.as_str()).is_some(),
            };
            if key_matches && obj.get("integrity").is_some_and(|v| v.is_null()) {
                return ParsedIndexLine::Tombstone;
            }
        }
    }
    ParsedIndexLine::Invalid
}

fn parse_index_line(trimmed: &str, expected_key: Option<&str>) -> Option<(IndexEntry, ParsedIntegrity)> {
    match parse_index_line_status(trimmed, expected_key) {
        ParsedIndexLine::Entry(entry, parsed) => Some((entry, parsed)),
        ParsedIndexLine::Tombstone | ParsedIndexLine::Invalid => None,
    }
}

fn parse_index_bytes(
    bytes: &[u8],
    expected_key: Option<&str>,
    strict_all_lines: bool,
) -> Option<(IndexEntry, ParsedIntegrity)> {
    if strict_all_lines {
        let mut last: Option<(IndexEntry, ParsedIntegrity)> = None;
        for line_bytes in bytes.split(|&b| b == b'\n') {
            let line = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            let trimmed = std::str::from_utf8(line).ok()?.trim();
            last = Some(parse_index_line(trimmed, expected_key)?);
        }
        return last;
    }

    // Validate lines from the end: recognize tombstones immediately and tolerate ONLY a single
    // incomplete/corrupt trailing line (e.g. crash mid-write or mid-UTF-8 at EOF).
    let mut last_line: Option<&[u8]> = None;
    let mut prev_line: Option<&[u8]> = None;
    for line_bytes in bytes.rsplit(|&b| b == b'\n') {
        let line = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if last_line.is_none() {
            last_line = Some(line);
        } else {
            prev_line = Some(line);
            break;
        }
    }
    let last = last_line?;
    let last_status = match std::str::from_utf8(last) {
        Ok(s) => parse_index_line_status(s.trim(), expected_key),
        Err(_) => ParsedIndexLine::Invalid,
    };
    match last_status {
        ParsedIndexLine::Entry(entry, parsed) => Some((entry, parsed)),
        ParsedIndexLine::Tombstone => None,
        ParsedIndexLine::Invalid => {
            let prev = prev_line?;
            let prev_str = std::str::from_utf8(prev).ok()?;
            parse_index_line(prev_str.trim(), expected_key)
        }
    }
}

fn parse_index_content_bytes(
    bytes: &[u8],
    expected_key: Option<&str>,
    strict_all_lines: bool,
) -> Option<(IndexEntry, ParsedIntegrity)> {
    if let Some(pair) = parse_index_bytes(bytes, expected_key, strict_all_lines) {
        return Some(pair);
    }
    if let Ok(content) = std::str::from_utf8(bytes) {
        if content.trim_start().starts_with('{') {
            if let Ok(mut entry) = serde_json::from_str::<IndexEntry>(content) {
                if let Some(k) = expected_key {
                    if entry.key != k {
                        return None;
                    }
                }
                if let Some(parsed) = parse_index_integrity(&mut entry) {
                    return Some((entry, parsed));
                }
            }
        }
    }
    None
}

type VerifiedBlobResult = Option<(Vec<u8>, [u8; 64])>;

fn parse_index_content(
    content: &str,
    expected_key: Option<&str>,
    strict_all_lines: bool,
) -> Option<(IndexEntry, ParsedIntegrity)> {
    parse_index_content_bytes(content.as_bytes(), expected_key, strict_all_lines)
}

#[inline]
fn verify_sha512_and_integrity(
    data: &[u8],
    expected_integrity: &Integrity,
    key_for_err: &str,
) -> Result<[u8; 64], CacheError> {
    if expected_integrity.strongest_algorithm() == Some(Algorithm::Sha512) {
        let actual_digest = sha512_digest(data);
        if sha512_matches_integrity(&actual_digest, expected_integrity) == Some(true) {
            return Ok(actual_digest);
        }
        let expected_b64 = expected_integrity
            .entries
            .iter()
            .find(|e| e.algorithm == Algorithm::Sha512)
            .map(|e| e.digest_base64.as_str())
            .unwrap_or_default();
        return Err(CacheError::IntegrityMismatch {
            key: key_for_err.to_string(),
            expected: format!("sha512-{expected_b64}"),
            actual: format!("sha512-{}", BASE64.encode(&actual_digest)),
        });
    }

    expected_integrity.verify(data).map_err(|e| match e {
        IntegrityError::Mismatch {
            expected, actual, ..
        } => CacheError::IntegrityMismatch {
            key: key_for_err.to_string(),
            expected,
            actual,
        },
        other => CacheError::Core(rnpm_core::CoreError::Integrity(other)),
    })?;
    Ok(sha512_digest(data))
}

/// Content-addressable cache manager.
#[derive(Debug, Clone)]
pub struct Cache {
    root: PathBuf,
    lock_timeout: Duration,
    stale_threshold: Duration,
    #[cfg(windows)]
    blob_p1_dirs: Arc<[AtomicU64; 4]>,
    blob_prefix_dirs: Arc<[AtomicU64; 1024]>,
    #[cfg(windows)]
    index_p1_dirs: Arc<[AtomicU64; 4]>,
    index_prefix_dirs: Arc<[AtomicU64; 1024]>,
    #[cfg(windows)]
    known_empty_blobs: Arc<std::sync::atomic::AtomicBool>,
    legacy_blob_state: Arc<AtomicU8>,
    maintenance_lock: CachedMaintenanceLock,
    lock_shards: Arc<[Mutex<()>; LOCK_SHARD_COUNT]>,
    canonical_dirs: Arc<Mutex<std::collections::HashMap<PathBuf, PathBuf>>>,
}

impl Cache {
    /// Initialize a cache instance at the given root directory.
    pub fn new(root: impl AsRef<Path>) -> Result<Self, CacheError> {
        let root = root.as_ref().to_path_buf();
        let locks_dir = root.join("locks");
        let fresh_cache = !locks_dir.is_dir();
        let legacy_state = if fresh_cache && !root.join("content-v2").join("sha512").is_dir() {
            LEGACY_BLOBS_ABSENT
        } else {
            LEGACY_BLOBS_UNKNOWN
        };
        if fresh_cache {
            fs::create_dir_all(root.join("content-v2").join("sha512"))?;
            fs::create_dir_all(root.join("index-v5"))?;
            fs::create_dir_all(root.join("tmp"))?;
            fs::create_dir_all(&locks_dir)?;
        }
        let maintenance_lock = CachedMaintenanceLock::new(root.join(".maintenance.lock"));
        Ok(Self {
            root,
            lock_timeout: CacheLock::DEFAULT_TIMEOUT,
            stale_threshold: CacheLock::DEFAULT_STALE_THRESHOLD,
            #[cfg(windows)]
            blob_p1_dirs: Arc::new([const { AtomicU64::new(0) }; 4]),
            blob_prefix_dirs: Arc::new([const { AtomicU64::new(0) }; 1024]),
            #[cfg(windows)]
            index_p1_dirs: Arc::new([const { AtomicU64::new(0) }; 4]),
            index_prefix_dirs: Arc::new([const { AtomicU64::new(0) }; 1024]),
            #[cfg(windows)]
            known_empty_blobs: Arc::new(std::sync::atomic::AtomicBool::new(fresh_cache)),
            legacy_blob_state: Arc::new(AtomicU8::new(legacy_state)),
            maintenance_lock,
            lock_shards: Arc::new(std::array::from_fn(|_| Mutex::new(()))),
            canonical_dirs: Arc::new(Mutex::new(std::collections::HashMap::new())),
        })
    }

    #[cfg(test)]
    fn maintenance_lock_path(&self) -> &Path {
        self.maintenance_lock.path()
    }

    /// Acquire an exclusive cross-process maintenance lock for this cache root.
    pub fn acquire_maintenance_exclusive(&self) -> Result<MaintenanceLockGuard, CacheError> {
        self.maintenance_lock
            .acquire_exclusive_timeout(self.lock_timeout)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    CacheError::LockFailed(self.maintenance_lock.path().display().to_string())
                } else {
                    CacheError::Io(e)
                }
            })
    }

    /// Acquire a shared cross-process maintenance lease for this cache root.
    ///
    /// Callers performing batched cache operations can hold a single guard across the batch
    /// to amortize OS lock syscalls down to fast same-thread reentrancy checks.
    pub fn acquire_maintenance_shared(&self) -> Result<MaintenanceLockGuard, CacheError> {
        self.maintenance_lock
            .acquire_shared_timeout(self.lock_timeout)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    CacheError::LockFailed(self.maintenance_lock.path().display().to_string())
                } else {
                    CacheError::Io(e)
                }
            })
    }

    /// Configure custom lock acquisition timeout.
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Configure custom stale lock threshold.
    pub fn with_stale_threshold(mut self, threshold: Duration) -> Self {
        self.stale_threshold = threshold;
        self
    }

    /// Root directory of this cache.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Temp directory located on the SAME filesystem/volume for atomic renames.
    pub fn tmp_dir(&self) -> PathBuf {
        self.root.join("tmp")
    }

    /// Fast O(1) check whether `index-v5` contains at least one entry directory.
    pub fn has_any_index_entries(&self) -> bool {
        fs::read_dir(self.root.join("index-v5"))
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
    }

    /// Fast O(1) check whether `content-v2/sha512` contains at least one blob shard directory.
    pub fn has_any_blobs(&self) -> bool {
        let has_any = fs::read_dir(self.root.join("content-v2").join("sha512"))
            .ok()
            .and_then(|mut it| it.next())
            .is_some();
        #[cfg(windows)]
        if !has_any {
            self.known_empty_blobs.store(true, Ordering::Relaxed);
        }
        has_any
    }

    /// Compute storage path for a SHA-512 digest hex string.
    pub fn blob_path(&self, sha512_hex: &str) -> PathBuf {
        self.blob_path_for_algo(Algorithm::Sha512, sha512_hex)
    }

    fn npm_blob_path_for_algo(&self, algo: Algorithm, hex_str: &str) -> PathBuf {
        let mut stack_buf = [0u8; 128];
        let owned_hex;
        let hex: &str = if hex_str.is_ascii() && hex_str.len() <= 128 {
            for (i, &b) in hex_str.as_bytes().iter().enumerate() {
                stack_buf[i] = b.to_ascii_lowercase();
            }
            std::str::from_utf8(&stack_buf[..hex_str.len()]).unwrap_or(hex_str)
        } else {
            owned_hex = hex_str.to_ascii_lowercase();
            &owned_hex
        };

        let mut npm_style = PathBuf::with_capacity(self.root.as_os_str().len() + hex.len() + 32);
        npm_style.push(&self.root);
        npm_style.push("content-v2");
        npm_style.push(algo.as_str());
        if hex.is_ascii() {
            let p1 = if hex.len() >= 2 { &hex[0..2] } else { "xx" };
            let p2 = if hex.len() >= 4 { &hex[2..4] } else { "yy" };
            npm_style.push(p1);
            npm_style.push(p2);
            npm_style.push(if hex.len() >= 4 { &hex[4..] } else { hex });
        } else {
            let mut chars = hex.chars();
            let p1: String = chars.by_ref().take(2).collect();
            let p2: String = chars.by_ref().take(2).collect();
            let rest: String = chars.collect();
            npm_style.push(if p1.len() == 2 { &p1 } else { "xx" });
            npm_style.push(if p2.len() == 2 { &p2 } else { "yy" });
            npm_style.push(if rest.is_empty() { hex } else { &rest });
        }
        npm_style
    }

    fn legacy_blob_path_from_npm(npm_path: &Path, hex_str: &str) -> PathBuf {
        let mut legacy = npm_path.to_path_buf();
        if hex_str.bytes().any(|b| b.is_ascii_uppercase()) {
            legacy.set_file_name(hex_str.to_ascii_lowercase());
        } else {
            legacy.set_file_name(hex_str);
        }
        legacy
    }

    /// Compute storage path for a digest hex string under a specific algorithm (cacache content-v2/<algo> layout).
    pub fn blob_path_for_algo(&self, algo: Algorithm, hex_str: &str) -> PathBuf {
        let npm_style = self.npm_blob_path_for_algo(algo, hex_str);
        if npm_style.exists() {
            return npm_style;
        }
        let legacy_style = Self::legacy_blob_path_from_npm(&npm_style, hex_str);
        if legacy_style.exists() {
            legacy_style
        } else {
            npm_style
        }
    }

    /// Compute lock file path for a given resource name.
    pub fn lock_path(&self, name: &str) -> PathBuf {
        let mut path = PathBuf::with_capacity(self.root.as_os_str().len() + name.len() + 16);
        path.push(&self.root);
        path.push("locks");
        if name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            let mut file = String::with_capacity(name.len() + 5);
            file.push_str(name);
            file.push_str(".lock");
            path.push(file);
            return path;
        }
        let mut file = String::with_capacity(name.len() + 5);
        for c in name.chars() {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                file.push(c);
            } else {
                file.push('_');
            }
        }
        file.push_str(".lock");
        path.push(file);
        path
    }

    fn lock_key_by_hash_with_options(
        &self,
        hash: &str,
        timeout: Duration,
        stale_threshold: Duration,
    ) -> Result<CacheLock, CacheError> {
        let mut name = String::with_capacity(4 + hash.len());
        name.push_str("idx_");
        name.push_str(hash);
        let lock_path = self.lock_path(&name);
        CacheLock::acquire_exclusive_with_options(&lock_path, timeout, stale_threshold).map_err(
            |e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    CacheError::LockFailed(lock_path.display().to_string())
                } else {
                    CacheError::Io(e)
                }
            },
        )
    }

    /// Acquire an exclusive cross-process lock for a key with custom options.
    pub fn lock_key_with_options(
        &self,
        key: &str,
        timeout: Duration,
        stale_threshold: Duration,
    ) -> Result<CacheLock, CacheError> {
        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        self.lock_key_by_hash_with_options(hash, timeout, stale_threshold)
    }

    /// Acquire an exclusive cross-process lock for a key.
    pub fn lock_key(&self, key: &str) -> Result<CacheLock, CacheError> {
        self.lock_key_with_options(key, self.lock_timeout, self.stale_threshold)
    }

    /// Acquire an exclusive cross-process lock for a blob digest with custom options.
    pub fn lock_blob_with_options(
        &self,
        sha512_hex: &str,
        timeout: Duration,
        stale_threshold: Duration,
    ) -> Result<CacheLock, CacheError> {
        let lock_path = self.lock_path(&format!("blob_{sha512_hex}"));
        CacheLock::acquire_exclusive_with_options(&lock_path, timeout, stale_threshold).map_err(
            |e| {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    CacheError::LockFailed(lock_path.display().to_string())
                } else {
                    CacheError::Io(e)
                }
            },
        )
    }

    /// Acquire an exclusive cross-process lock for a blob digest.
    pub fn lock_blob(&self, sha512_hex: &str) -> Result<CacheLock, CacheError> {
        self.lock_blob_with_options(sha512_hex, self.lock_timeout, self.stale_threshold)
    }

    /// Create a unique temporary file path within `<cache_root>/tmp` (guaranteed on same volume).
    fn create_temp_path(&self, prefix: &str) -> PathBuf {
        let count = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let now = process_start_nanos();
        let mut name = String::with_capacity(prefix.len() + 48);
        let _ = write!(&mut name, "{prefix}_{pid}_{now}_{count}.tmp");
        let mut path = PathBuf::with_capacity(self.root.as_os_str().len() + 8 + name.len());
        path.push(&self.root);
        path.push("tmp");
        path.push(&name);
        path
    }

    fn write_temp_file(&self, prefix: &str, data: &[u8]) -> Result<PathBuf, CacheError> {
        let temp_path = self.create_temp_path(prefix);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(self.tmp_dir())?;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temp_path)?
            }
            Err(e) => return Err(CacheError::Io(e)),
        };
        file.write_all(data)?;
        Ok(temp_path)
    }

    /// Atomically store raw bytes into content-addressable storage.
    ///
    /// Writes to a temporary file in `<cache_root>/tmp`, verifies the checksum,
    /// and then renames to the final content-addressable path.
    pub fn put_blob(
        &self,
        data: &[u8],
        expected_integrity: Option<&Integrity>,
    ) -> Result<String, CacheError> {
        let sha512_bytes: [u8; 64] = if let Some(expected) = expected_integrity {
            verify_sha512_and_integrity(data, expected, "blob")?
        } else {
            sha512_digest(data)
        };
        let mut hex_buf = [0u8; 128];
        let sha512_hex = encode_hex_lower(&sha512_bytes, &mut hex_buf).to_string();

        self.put_blob_direct(data, &sha512_hex)?;
        Ok(sha512_hex)
    }

    /// Store a pre-verified blob atomically by its known SHA-512 hex digest.
    pub fn put_blob_direct(&self, data: &[u8], sha512_hex: &str) -> Result<(), CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, sha512_hex);

        #[cfg(windows)]
        {
            let fast_res: Result<Option<()>, CacheError> =
                with_verbatim_wide_stack(&npm_path, |wide_target| {
                    // Cold-cache fast path: when `content-v2/sha512` started empty and this
                    // `<p1>/<p2>` shard has never been written in this process, skip the
                    // guaranteed-miss `GetFileAttributesExW` stat and go straight to parent
                    // creation (with `blob_p1_dirs` memoization) + atomic sibling-temp write.
                    if self.known_empty_blobs.load(Ordering::Relaxed)
                        && !prefix_bitset_has(&self.blob_prefix_dirs, sha512_hex)
                        && ensure_sharded_parent_win32_cached(
                            wide_target,
                            &npm_path,
                            Some(&self.blob_p1_dirs),
                            Some(&self.blob_prefix_dirs),
                            sha512_hex,
                        )
                        .is_ok()
                    {
                        if write_create_new_wide_set_mtime(wide_target, data, None).is_ok() {
                            debug!("Directly stored cold blob {}", npm_path.display());
                            return Ok(Some(()));
                        }
                        let atomic_ok = with_sibling_temp_wide_stack(
                            wide_target,
                            "b",
                            |wide_tmp, tmp_hint| {
                                write_and_rename_atomic_wide(
                                    wide_tmp,
                                    wide_target,
                                    tmp_hint,
                                    &npm_path,
                                    data,
                                )
                            },
                        );
                        if atomic_ok.is_ok() {
                            debug!("Atomically stored cold blob {}", npm_path.display());
                            return Ok(Some(()));
                        }
                    }

                    match query_win_attr_wide(wide_target) {
                    WinAttrStat::Dir => Err(CacheError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("Blob path is a directory: {}", npm_path.display()),
                    ))),
                    WinAttrStat::File { size, .. } => {
                        if size == data.len() as u64 {
                            if let Ok(existing) = read_file_win32_once_wide(wide_target) {
                                if existing.as_slice() == data {
                                    p1_bitset_set(&self.blob_p1_dirs, sha512_hex);
                                    prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                                    return Ok(Some(()));
                                }
                            }
                        }
                        Ok(None)
                    }
                    WinAttrStat::NotFound { path_not_found } => {
                        if !path_not_found {
                            p1_bitset_set(&self.blob_p1_dirs, sha512_hex);
                            prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                            let legacy_state = self.legacy_blob_state.load(Ordering::Relaxed);
                            if legacy_state != LEGACY_BLOBS_ABSENT {
                                let legacy_path =
                                    Self::legacy_blob_path_from_npm(&npm_path, sha512_hex);
                                let mut found_legacy_file = false;
                                let legacy_match = with_verbatim_wide_stack(&legacy_path, |wide_leg| {
                                    match query_win_attr_wide(wide_leg) {
                                        WinAttrStat::Dir => {
                                            found_legacy_file = true;
                                            Err(CacheError::Io(std::io::Error::new(
                                                std::io::ErrorKind::AlreadyExists,
                                                format!(
                                                    "Blob path is a directory: {}",
                                                    legacy_path.display()
                                                ),
                                            )))
                                        }
                                        WinAttrStat::File { size, .. } => {
                                            found_legacy_file = true;
                                            if size == data.len() as u64 {
                                                Ok(read_file_win32_once_wide(wide_leg)
                                                    .is_ok_and(|existing| existing.as_slice() == data))
                                            } else {
                                                Ok(false)
                                            }
                                        }
                                        _ => Ok(false),
                                    }
                                })?;
                                if found_legacy_file {
                                    self.legacy_blob_state
                                        .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                                }
                                if legacy_match {
                                    return Ok(Some(()));
                                }
                            }
                        } else {
                            // `GetFileAttributesExW` reported `ERROR_PATH_NOT_FOUND`, so clear any
                            // stale directory-existence bits and recreate `<p1>/<p2>` before staging.
                            clear_p1_and_p12_for_hex(
                                &self.blob_p1_dirs,
                                &self.blob_prefix_dirs,
                                sha512_hex,
                            );
                            ensure_sharded_parent_win32_cached(
                                wide_target,
                                &npm_path,
                                None,
                                None,
                                sha512_hex,
                            )?;
                        }

                        if write_create_new_wide_set_mtime(wide_target, data, None).is_ok() {
                            p1_bitset_set(&self.blob_p1_dirs, sha512_hex);
                            prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                            debug!("Directly stored blob {}", npm_path.display());
                            return Ok(Some(()));
                        }

                        let atomic_ok =
                            with_sibling_temp_wide_stack(wide_target, "b", |wide_tmp, tmp_hint| {
                                write_and_rename_atomic_wide(
                                    wide_tmp,
                                    wide_target,
                                    tmp_hint,
                                    &npm_path,
                                    data,
                                )
                            });
                        match atomic_ok {
                            Ok(()) => {
                                p1_bitset_set(&self.blob_p1_dirs, sha512_hex);
                                prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                                debug!("Atomically stored blob {}", npm_path.display());
                                Ok(Some(()))
                            }
                            Err(_) if npm_path.is_dir() => Err(CacheError::Io(std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                format!("Blob path is a directory: {}", npm_path.display()),
                            ))),
                            Err(_) => Ok(None),
                        }
                    }
                    WinAttrStat::Error(_) => Ok(None),
                    }
                });
            if let Some(()) = fast_res? {
                return Ok(());
            }
        }

        #[cfg(not(windows))]
        {
            let mut npm_definitely_missing = false;
            match fs::File::open(&npm_path) {
                Ok(mut f) => {
                    if let Ok(meta) = f.metadata() {
                        if meta.is_dir() {
                            return Err(CacheError::Io(std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                format!("Blob path is a directory: {}", npm_path.display()),
                            )));
                        }
                        if meta.len() == data.len() as u64 {
                            let mut existing = Vec::with_capacity(data.len());
                            if f.read_to_end(&mut existing).is_ok() && existing.as_slice() == data {
                                return Ok(());
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    npm_definitely_missing = true;
                    if !is_path_not_found(&e) {
                        let legacy_state = self.legacy_blob_state.load(Ordering::Relaxed);
                        if legacy_state != LEGACY_BLOBS_ABSENT {
                            let legacy_path =
                                Self::legacy_blob_path_from_npm(&npm_path, sha512_hex);
                            if let Ok(meta) = fs::metadata(&legacy_path) {
                                self.legacy_blob_state
                                    .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                                if meta.is_dir() {
                                    return Err(CacheError::Io(std::io::Error::new(
                                        std::io::ErrorKind::AlreadyExists,
                                        format!(
                                            "Blob path is a directory: {}",
                                            legacy_path.display()
                                        ),
                                    )));
                                }
                                if meta.len() == data.len() as u64 {
                                    if let Ok(existing) = read_file_with_retries(&legacy_path) {
                                        if existing.as_slice() == data {
                                            return Ok(());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    if let Ok(meta) = fs::metadata(&npm_path) {
                        if meta.is_dir() {
                            return Err(CacheError::Io(std::io::Error::new(
                                std::io::ErrorKind::AlreadyExists,
                                format!("Blob path is a directory: {}", npm_path.display()),
                            )));
                        }
                        if meta.len() == data.len() as u64 {
                            if let Ok(existing) = read_file_with_retries(&npm_path) {
                                if existing.as_slice() == data {
                                    return Ok(());
                                }
                            }
                        }
                    }
                }
            }

            if npm_definitely_missing || fs::symlink_metadata(&npm_path).is_err() {
                if !prefix_bitset_has(&self.blob_prefix_dirs, sha512_hex) {
                    if let Some(parent) = npm_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                }
                let temp_path = self.create_temp_path("blob");
                match write_and_rename_atomic(&temp_path, &npm_path, data) {
                    Ok(()) => {
                        prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
                        debug!("Atomically stored blob {}", npm_path.display());
                        return Ok(());
                    }
                    Err(_) if npm_path.is_dir() => {
                        return Err(CacheError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!("Blob path is a directory: {}", npm_path.display()),
                        )));
                    }
                    Err(_) => {}
                }
            }
        }

        // Fallback staging step: Write to temporary file on the SAME filesystem/volume
        let temp_path = self.write_temp_file("blob", data)?;

        // Serialize in-process writers on the same shard before touching the lockfile.
        let _shard_guard = self.lock_shards[shard_index_for_str(sha512_hex)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _blob_lock = self.lock_blob(sha512_hex)?;
        if let Ok(meta) = fs::metadata(&npm_path) {
            if meta.is_dir() {
                let _ = remove_file_with_retries(&temp_path);
                return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("Blob path is a directory: {}", npm_path.display()),
                )));
            }
            if meta.len() == data.len() as u64 {
                if let Ok(existing) = read_file_with_retries(&npm_path) {
                    if existing.as_slice() == data {
                        let _ = remove_file_with_retries(&temp_path);
                        return Ok(());
                    }
                }
            }
            let _ = remove_file_with_retries(&npm_path);
        } else if self.legacy_blob_state.load(Ordering::Relaxed) != LEGACY_BLOBS_ABSENT {
            let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, sha512_hex);
            if legacy_path.is_file() {
                self.legacy_blob_state
                    .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                let _ = remove_file_with_retries(&legacy_path);
            }
        }

        if let Err(err) = rename_with_retries(&temp_path, &npm_path) {
            let _ = remove_file_with_retries(&temp_path);
            return Err(CacheError::Io(err));
        }
        prefix_bitset_set(&self.blob_prefix_dirs, sha512_hex);
        debug!("Atomically stored blob {}", npm_path.display());

        Ok(())
    }

    fn read_and_verify_sha512(&self, sha512_hex: &str) -> Result<VerifiedBlobResult, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, sha512_hex);
        let (bytes, used_path) = match read_file_with_retries(&npm_path) {
            Ok(b) => (b, npm_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if is_path_not_found(&e) {
                    return Ok(None);
                }
                let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, sha512_hex);
                match read_file_with_retries(&legacy_path) {
                    Ok(b) => {
                        self.legacy_blob_state
                            .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                        (b, legacy_path)
                    }
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e2) => {
                        warn!(
                            "Unreadable or corrupt blob at {} ({e2}). Purging corrupted entry.",
                            legacy_path.display()
                        );
                        let _ = remove_file_with_retries(&legacy_path);
                        return Ok(None);
                    }
                }
            }
            Err(e) => {
                warn!(
                    "Unreadable or corrupt blob at {} ({e}). Purging corrupted entry.",
                    npm_path.display()
                );
                let _ = remove_file_with_retries(&npm_path);
                return Ok(None);
            }
        };

        let actual_digest = sha512_digest(&bytes);
        let matches = match decode_sha512_hex_stack(sha512_hex) {
            Some(expected) => actual_digest == expected,
            None => {
                let mut hex_buf = [0u8; 128];
                encode_hex_lower(&actual_digest, &mut hex_buf).eq_ignore_ascii_case(sha512_hex)
            }
        };

        if !matches {
            let mut hex_buf = [0u8; 128];
            let actual_hex = encode_hex_lower(&actual_digest, &mut hex_buf);
            warn!(
                "Cached blob {} is corrupted (expected {}, got {})! Purging corrupt entry and signaling cache miss.",
                used_path.display(),
                sha512_hex,
                actual_hex
            );
            let _ = remove_file_with_retries(&used_path);
            return Ok(None);
        }

        Ok(Some((bytes, actual_digest)))
    }

    /// Retrieve a blob by its SHA-512 hex digest.
    ///
    /// If the file on disk is corrupted (checksum mismatch or unreadable), it is automatically
    /// PURGED and `Ok(None)` is returned (signaling a cache miss for re-fetch).
    pub fn get_by_sha512(&self, sha512_hex: &str) -> Result<Option<Vec<u8>>, CacheError> {
        Ok(self.read_and_verify_sha512(sha512_hex)?.map(|(b, _)| b))
    }

    /// Retrieve an index entry by key.
    ///
    /// If the index file is corrupted (invalid JSON, non-UTF-8, or mismatched key),
    /// it is automatically PURGED and `Ok(None)` is returned.
    pub fn get_index_entry(&self, key: &str) -> Result<Option<IndexEntry>, CacheError> {
        Ok(self.get_index_entry_with_parsed(key)?.map(|(e, _)| e))
    }

    fn get_index_entry_with_parsed(
        &self,
        key: &str,
    ) -> Result<Option<(IndexEntry, ParsedIntegrity)>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        // First try exact key
        if let Some(pair) = self.get_index_entry_internal(key)? {
            return Ok(Some(pair));
        }

        // Try npm cacache / pacote key aliases
        if key.starts_with("http://") || key.starts_with("https://") {
            let alias = format!("make-fetch-happen:request-cache:{key}");
            if let Some(pair) = self.get_index_entry_internal(&alias)? {
                return Ok(Some(pair));
            }
        } else if let Some(stripped) = key.strip_prefix("make-fetch-happen:request-cache:") {
            if let Some(pair) = self.get_index_entry_internal(stripped)? {
                return Ok(Some(pair));
            }
        } else if !key.contains(':') {
            let alias = format!("pacote:packument:{key}");
            if let Some(pair) = self.get_index_entry_internal(&alias)? {
                return Ok(Some(pair));
            }
        } else if let Some(stripped) = key.strip_prefix("pacote:packument:") {
            if let Some(pair) = self.get_index_entry_internal(stripped)? {
                return Ok(Some(pair));
            }
            if stripped.contains("://") {
                if let Some((protocol, rest)) = stripped.split_once("://") {
                    if let Some((host_part, name_part)) = rest.split_once(':') {
                        if host_part.ends_with('/') {
                            let trimmed_host = host_part.trim_end_matches('/');
                            let alt_key =
                                format!("pacote:packument:{protocol}://{trimmed_host}:{name_part}");
                            if let Some(pair) = self.get_index_entry_internal(&alt_key)? {
                                return Ok(Some(pair));
                            }
                        } else {
                            let alt_key =
                                format!("pacote:packument:{protocol}://{host_part}/:{name_part}");
                            if let Some(pair) = self.get_index_entry_internal(&alt_key)? {
                                return Ok(Some(pair));
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }

    fn get_index_entry_internal(
        &self,
        key: &str,
    ) -> Result<Option<(IndexEntry, ParsedIntegrity)>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let npm_path = npm_index_path_from_hash(&self.root, hash);
        let (bytes, index_path) = match read_file_with_retries(&npm_path) {
            Ok(b) => (b, npm_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if is_path_not_found(&e) {
                    return Ok(None);
                }
                let legacy_path = legacy_index_path_from_npm(&npm_path, hash);
                match read_file_with_retries(&legacy_path) {
                    Ok(b) => (b, legacy_path),
                    Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e2) => {
                        warn!(
                            "Unreadable index entry at {} ({e2}). Purging corrupt index.",
                            legacy_path.display()
                        );
                        let _ = remove_file_with_retries(&legacy_path);
                        return Ok(None);
                    }
                }
            }
            Err(e) => {
                warn!(
                    "Unreadable index entry at {} ({e}). Purging corrupt index.",
                    npm_path.display()
                );
                let _ = remove_file_with_retries(&npm_path);
                return Ok(None);
            }
        };

        if let Some(pair) = parse_index_content_bytes(&bytes, Some(key), false) {
            return Ok(Some(pair));
        }

        warn!(
            "Corrupt or mismatched index entry at {}. Purging corrupt index.",
            index_path.display()
        );
        let _ = self.purge_key_index_files(key);
        Ok(None)
    }

    /// Store a pre-verified blob and its URL-keyed index entry without re-hashing SHA-512.
    pub fn put_verified_blob_and_index(
        &self,
        key: &str,
        data: &[u8],
        integrity: &str,
        sha512_hex: &str,
    ) -> Result<(), CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        self.put_blob_direct(data, sha512_hex)?;
        let entry = IndexEntry::new(
            key.to_string(),
            integrity.to_string(),
            sha512_hex.to_string(),
            data.len() as u64,
            None,
        );
        self.write_index_entry(key, &entry)
    }

    fn write_index_entry(&self, key: &str, entry: &IndexEntry) -> Result<(), CacheError> {
        const INDEX_COMPACT_MAX_BYTES: u64 = 4096;
        let _maint = self.acquire_maintenance_shared()?;
        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let npm_path = npm_index_path_from_hash(&self.root, hash);

        let mut buf = Vec::with_capacity(256 + key.len());
        buf.resize(41, 0u8);
        serde_json::to_writer(&mut buf, entry)?;
        let sha1_digest = sha1::Sha1::digest(&buf[41..]);
        encode_hex_lower(&sha1_digest, &mut buf[..40]);
        buf[40] = b'\t';
        buf.push(b'\n');

        let _shard_guard = self.lock_shards[shard_index_for_str(hash)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        #[cfg(windows)]
        {
            const ERROR_FILE_EXISTS: i32 = 80;
            const ERROR_ALREADY_EXISTS: i32 = 183;
            let res: Result<bool, CacheError> = with_verbatim_wide_stack(&npm_path, |wide_target| {
                ensure_sharded_parent_win32_cached(
                    wide_target,
                    &npm_path,
                    Some(&self.index_p1_dirs),
                    Some(&self.index_prefix_dirs),
                    hash,
                )?;
                let ok = match write_create_new_wide_set_mtime(wide_target, &buf, None) {
                    Ok(()) => true,
                    Err(e) if is_path_not_found(&e) => {
                        clear_p1_and_p12_for_hex(
                            &self.index_p1_dirs,
                            &self.index_prefix_dirs,
                            hash,
                        );
                        ensure_sharded_parent_win32_cached(
                            wide_target,
                            &npm_path,
                            None,
                            None,
                            hash,
                        )?;
                        p1_bitset_set(&self.index_p1_dirs, hash);
                        prefix_bitset_set(&self.index_prefix_dirs, hash);
                        write_create_new_wide_set_mtime(wide_target, &buf, None).is_ok()
                            || append_existing_if_small_wide(
                                wide_target,
                                &buf,
                                INDEX_COMPACT_MAX_BYTES,
                            )
                            .unwrap_or(false)
                            || with_sibling_temp_wide_stack(
                                wide_target,
                                "i",
                                |wide_tmp, tmp_hint| {
                                    write_and_rename_atomic_wide(
                                        wide_tmp,
                                        wide_target,
                                        tmp_hint,
                                        &npm_path,
                                        &buf,
                                    )
                                    .is_ok()
                                },
                            )
                    }
                    Err(e)
                        if matches!(
                            e.raw_os_error(),
                            Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS)
                        ) =>
                    {
                        if append_existing_if_small_wide(
                            wide_target,
                            &buf,
                            INDEX_COMPACT_MAX_BYTES,
                        )
                        .unwrap_or(false)
                        {
                            true
                        } else {
                            with_sibling_temp_wide_stack(
                                wide_target,
                                "i",
                                |wide_tmp, tmp_hint| {
                                    write_and_rename_atomic_wide(
                                        wide_tmp,
                                        wide_target,
                                        tmp_hint,
                                        &npm_path,
                                        &buf,
                                    )
                                    .is_ok()
                                },
                            )
                        }
                    }
                    Err(_) => {
                        with_sibling_temp_wide_stack(wide_target, "i", |wide_tmp, tmp_hint| {
                            write_and_rename_atomic_wide(
                                wide_tmp,
                                wide_target,
                                tmp_hint,
                                &npm_path,
                                &buf,
                            )
                            .is_ok()
                        })
                    }
                };
                Ok(ok)
            });
            if res? {
                return Ok(());
            }
        }

        #[cfg(not(windows))]
        {
            if let Ok(mut f) = OpenOptions::new().read(true).append(true).open(&npm_path) {
                if let Ok(meta) = f.metadata() {
                    let size = meta.len();
                    if size > 0
                        && size <= 4096
                        && size.saturating_add(buf.len() as u64) <= INDEX_COMPACT_MAX_BYTES
                    {
                        let existing_len = size as usize;
                        let mut existing = [0u8; 4096];
                        if f.read_exact(&mut existing[..existing_len]).is_ok()
                            && existing[..existing_len].ends_with(b"\n")
                            && parse_index_bytes(&existing[..existing_len], None, true)
                                .is_some()
                            && f.write_all(&buf).is_ok()
                        {
                            return Ok(());
                        }
                    }
                }
            }

            let temp_path = self.create_temp_path("index");
            if !prefix_bitset_has(&self.index_prefix_dirs, hash) {
                if let Some(parent) = npm_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                prefix_bitset_set(&self.index_prefix_dirs, hash);
            }
            match write_and_rename_atomic(&temp_path, &npm_path, &buf) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    prefix_bitset_clear(&self.index_prefix_dirs, hash);
                    if let Some(parent) = npm_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    prefix_bitset_set(&self.index_prefix_dirs, hash);
                    let retry_tmp = self.create_temp_path("index");
                    if write_and_rename_atomic(&retry_tmp, &npm_path, &buf).is_ok() {
                        return Ok(());
                    }
                }
                Err(_) => {}
            }
        }

        let staged = self.write_temp_file("index", &buf)?;
        let _key_lock = self.lock_key_by_hash_with_options(
            hash,
            self.lock_timeout,
            self.stale_threshold,
        )?;
        if let Err(err) = rename_with_retries(&staged, &npm_path) {
            let _ = remove_file_with_retries(&staged);
            return Err(CacheError::Io(err));
        }
        Ok(())
    }

    /// Store an entry into the cache with key mapping and strict integrity verification.
    ///
    /// If `expected_integrity` is provided, verifies it BEFORE writing blob or index entry;
    /// if mismatch, returns `CacheError::IntegrityMismatch` immediately without touching cache files!
    pub fn put_with_integrity(
        &self,
        key: &str,
        data: &[u8],
        expected_integrity: Option<&Integrity>,
        metadata: Option<&[u8]>,
    ) -> Result<IndexEntry, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let (sha512_bytes, integrity) = if let Some(expected) = expected_integrity {
            let bytes = verify_sha512_and_integrity(data, expected, key)?;
            (bytes, expected.to_string())
        } else {
            let bytes = sha512_digest(data);
            let integ = format!("sha512-{}", BASE64.encode(&bytes));
            (bytes, integ)
        };

        let mut hex_buf = [0u8; 128];
        let sha512_hex = encode_hex_lower(&sha512_bytes, &mut hex_buf).to_string();
        self.put_blob_direct(data, &sha512_hex)?;

        let entry = IndexEntry::new(
            key.to_string(),
            integrity,
            sha512_hex,
            data.len() as u64,
            parse_metadata_bytes(metadata),
        );
        self.write_index_entry(key, &entry)?;
        Ok(entry)
    }

    /// Store an entry into the cache with key mapping.
    ///
    /// Stores the blob content, creates the index metadata, and writes both atomically.
    pub fn put(
        &self,
        key: &str,
        data: &[u8],
        metadata: Option<serde_json::Value>,
    ) -> Result<IndexEntry, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let sha512_bytes = sha512_digest(data);
        let mut hex_buf = [0u8; 128];
        let sha512_hex = encode_hex_lower(&sha512_bytes, &mut hex_buf).to_string();
        let integrity = format!("sha512-{}", BASE64.encode(&sha512_bytes));

        self.put_blob_direct(data, &sha512_hex)?;

        let entry = IndexEntry::new(
            key.to_string(),
            integrity,
            sha512_hex,
            data.len() as u64,
            metadata,
        );
        self.write_index_entry(key, &entry)?;
        Ok(entry)
    }

    fn purge_key_index_files(&self, key: &str) -> std::io::Result<()> {
        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let npm_path = npm_index_path_from_hash(&self.root, hash);
        let legacy_path = legacy_index_path_from_npm(&npm_path, hash);
        let npm_result = remove_file_with_retries(&npm_path);
        let legacy_result = remove_file_with_retries(&legacy_path);
        npm_result.and(legacy_result)
    }

    fn purge_blob_files(&self, sha512_hex: &str) {
        if sha512_hex.is_empty() {
            return;
        }
        let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, sha512_hex);
        let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, sha512_hex);
        let _ = remove_file_with_retries(&npm_path);
        let _ = remove_file_with_retries(&legacy_path);
    }

    fn get_with_entry_and_parsed(
        &self,
        entry: IndexEntry,
        parsed_integrity: ParsedIntegrity,
    ) -> Result<Option<(IndexEntry, Vec<u8>)>, CacheError> {
        if !entry.sha512_hex.is_empty() {
            if let Some((bytes, actual_digest)) = self.read_and_verify_sha512(&entry.sha512_hex)? {
                let valid = match &parsed_integrity {
                    ParsedIntegrity::Sha512(expected_digest) => {
                        constant_time_eq_64(&actual_digest, expected_digest)
                    }
                    ParsedIntegrity::Full(parsed) => {
                        match sha512_matches_integrity(&actual_digest, parsed) {
                            Some(ok) => ok,
                            None => parsed.verify(&bytes).is_ok(),
                        }
                    }
                };
                if !valid {
                    warn!(
                        "SSRI integrity mismatch for key '{}'. Auto-purging corrupt entry and treating as cache miss.",
                        entry.key
                    );
                    let _ = self.purge_key_index_files(&entry.key);
                    self.purge_blob_files(&entry.sha512_hex);
                    return Ok(None);
                }
                return Ok(Some((entry, bytes)));
            }
        }

        let parsed = match parsed_integrity {
            ParsedIntegrity::Full(p) => p,
            ParsedIntegrity::Sha512(_) => match Integrity::parse(&entry.integrity) {
                Ok(p) => p,
                Err(_) => {
                    let _ = self.purge_key_index_files(&entry.key);
                    return Ok(None);
                }
            },
        };
        if let Some(bytes) = self.get_by_integrity(&parsed)? {
            return Ok(Some((entry, bytes)));
        }

        let _ = self.purge_key_index_files(&entry.key);
        warn!(
            "Blob for index key '{}' was corrupted or missing. Stale index purged.",
            entry.key
        );
        Ok(None)
    }

    /// Retrieve cached data and index metadata by key.
    ///
    /// If the blob is missing or corrupted, both the blob and index entry are purged,
    /// and `Ok(None)` is returned to signal a cache miss for re-fetching.
    pub fn get(&self, key: &str) -> Result<Option<(IndexEntry, Vec<u8>)>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let Some((entry, parsed_integrity)) = self.get_index_entry_with_parsed(key)? else {
            return Ok(None);
        };
        self.get_with_entry_and_parsed(entry, parsed_integrity)
    }

    fn get_exact(&self, key: &str) -> Result<Option<(IndexEntry, Vec<u8>)>, CacheError> {
        let Some((entry, parsed_integrity)) = self.get_index_entry_internal(key)? else {
            return Ok(None);
        };
        self.get_with_entry_and_parsed(entry, parsed_integrity)
    }

    /// Retrieve the local filesystem path to a cached blob without reading the contents into memory.
    /// This enables zero-copy streaming extraction and inspection.
    pub fn get_blob_path(&self, key: &str) -> Result<Option<(IndexEntry, PathBuf)>, CacheError> {
        let (entry, parsed_integrity) = match self.get_index_entry_with_parsed(key)? {
            Some(pair) => pair,
            None => return Ok(None),
        };

        if !entry.sha512_hex.is_empty() {
            let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, &entry.sha512_hex);
            if npm_path.exists() {
                return Ok(Some((entry, npm_path)));
            }
            let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, &entry.sha512_hex);
            if legacy_path.exists() {
                self.legacy_blob_state
                    .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                return Ok(Some((entry, legacy_path)));
            }
        }

        let mut sorted_entries = match parsed_integrity {
            ParsedIntegrity::Full(p) => p.entries,
            ParsedIntegrity::Sha512(_) => return Ok(None),
        };
        if sorted_entries.len() > 1 {
            sorted_entries.sort_by_key(|a| std::cmp::Reverse(a.algorithm));
        }

        for ssri in sorted_entries {
            let hex = HEXLOWER.encode(&ssri.digest);
            let npm_path = self.npm_blob_path_for_algo(ssri.algorithm, &hex);
            if npm_path.exists() {
                return Ok(Some((entry, npm_path)));
            }
            let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, &hex);
            if legacy_path.exists() {
                self.legacy_blob_state
                    .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                return Ok(Some((entry, legacy_path)));
            }
        }

        Ok(None)
    }

    /// Store a local file into content-addressable storage with key mapping and strict integrity verification.
    /// Streams content from `source_path` in bounded chunks to avoid buffering the whole file in memory.
    pub fn put_file_with_integrity(
        &self,
        key: &str,
        source_path: &Path,
        expected_integrity: Option<&Integrity>,
        metadata: Option<&[u8]>,
    ) -> Result<IndexEntry, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let mut src_file = fs::File::open(source_path).map_err(CacheError::Io)?;
        let temp_blob = self.create_temp_path("blob");
        let mut dst_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_blob)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(self.tmp_dir())?;
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&temp_blob)?
            }
            Err(e) => return Err(CacheError::Io(e)),
        };

        let mut hasher = ring::digest::Context::new(&ring::digest::SHA512);
        let mut buffer = [0u8; 131072];
        let mut total_size = 0u64;

        let read_res: Result<(), CacheError> = (|| {
            loop {
                let bytes_read = src_file.read(&mut buffer).map_err(CacheError::Io)?;
                if bytes_read == 0 {
                    break;
                }
                hasher.update(&buffer[..bytes_read]);
                dst_file.write_all(&buffer[..bytes_read])?;
                total_size += bytes_read as u64;
            }
            Ok(())
        })();
        drop(dst_file);

        if let Err(err) = read_res {
            let _ = remove_file_with_retries(&temp_blob);
            return Err(err);
        }

        let digest = hasher.finish();
        let sha512_bytes: [u8; 64] = digest
            .as_ref()
            .try_into()
            .expect("SHA-512 digest is 64 bytes");
        let mut hex_buf = [0u8; 128];
        let sha512_hex = encode_hex_lower(&sha512_bytes, &mut hex_buf).to_string();

        if let Some(expected) = expected_integrity {
            let mut verified = false;
            if expected.strongest_algorithm() == Some(Algorithm::Sha512) {
                if sha512_matches_integrity(&sha512_bytes, expected) == Some(true) {
                    verified = true;
                } else {
                    let _ = remove_file_with_retries(&temp_blob);
                    let expected_str = expected
                        .entries
                        .iter()
                        .find(|e| e.algorithm == Algorithm::Sha512)
                        .map(ToString::to_string)
                        .unwrap_or_else(|| expected.to_string());
                    return Err(CacheError::IntegrityMismatch {
                        key: key.to_string(),
                        expected: expected_str,
                        actual: format!("sha512-{}", BASE64.encode(&sha512_bytes)),
                    });
                }
            }
            if !verified {
                let staged_file = match fs::File::open(&temp_blob) {
                    Ok(f) => f,
                    Err(e) => {
                        let _ = remove_file_with_retries(&temp_blob);
                        return Err(CacheError::Io(e));
                    }
                };
                if let Err(e) = expected.verify_reader(std::io::BufReader::new(staged_file)) {
                    let _ = remove_file_with_retries(&temp_blob);
                    return Err(CacheError::IntegrityMismatch {
                        key: key.to_string(),
                        expected: expected.to_string(),
                        actual: e.to_string(),
                    });
                }
            }
        }

        let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, &sha512_hex);
        let mut stored = false;
        if fs::symlink_metadata(&npm_path).is_err() {
            if !prefix_bitset_has(&self.blob_prefix_dirs, &sha512_hex) {
                if let Some(parent) = npm_path.parent() {
                    if let Err(dir_err) = fs::create_dir_all(parent) {
                        let _ = remove_file_with_retries(&temp_blob);
                        return Err(CacheError::Io(dir_err));
                    }
                }
                prefix_bitset_set(&self.blob_prefix_dirs, &sha512_hex);
            }
            match fs::rename(&temp_blob, &npm_path) {
                Ok(()) => stored = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = npm_path.parent() {
                        if let Err(dir_err) = fs::create_dir_all(parent) {
                            let _ = remove_file_with_retries(&temp_blob);
                            return Err(CacheError::Io(dir_err));
                        }
                    }
                    if fs::rename(&temp_blob, &npm_path).is_ok() {
                        stored = true;
                    }
                }
                Err(e) if npm_path.is_dir() => {
                    let _ = remove_file_with_retries(&temp_blob);
                    return Err(CacheError::Io(e));
                }
                Err(_) => {}
            }
        }

        if !stored {
            let _shard_guard = self.lock_shards[shard_index_for_str(&sha512_hex)]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let _blob_lock = match self.lock_blob(&sha512_hex) {
                Ok(l) => l,
                Err(e) => {
                    let _ = remove_file_with_retries(&temp_blob);
                    return Err(e);
                }
            };
            let existing_valid = match fs::metadata(&npm_path) {
                Ok(meta) if meta.is_dir() => {
                    let _ = remove_file_with_retries(&temp_blob);
                    return Err(CacheError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("Blob path is a directory: {}", npm_path.display()),
                    )));
                }
                Ok(meta) => {
                    let ok = meta.len() == total_size
                        && read_file_with_retries(&npm_path)
                            .is_ok_and(|b| sha512_digest(&b).as_slice() == sha512_bytes.as_slice());
                    if !ok {
                        let _ = remove_file_with_retries(&npm_path);
                    }
                    ok
                }
                Err(_) => false,
            };
            if existing_valid {
                let _ = remove_file_with_retries(&temp_blob);
            } else if let Err(err) = rename_with_retries(&temp_blob, &npm_path) {
                let _ = remove_file_with_retries(&temp_blob);
                return Err(CacheError::Io(err));
            }
        }

        let integrity = if let Some(expected) = expected_integrity {
            expected.to_string()
        } else {
            format!("sha512-{}", BASE64.encode(&sha512_bytes))
        };

        let entry = IndexEntry::new(
            key.to_string(),
            integrity,
            sha512_hex,
            total_size,
            parse_metadata_bytes(metadata),
        );
        self.write_index_entry(key, &entry)?;
        Ok(entry)
    }

    /// Retrieve a blob by its SSRI Integrity descriptor.
    /// If corrupted, auto-purges the corrupt blob, logs a diagnostic, and returns `Ok(None)` for clean re-fetching.
    pub fn get_by_integrity(&self, integrity: &Integrity) -> Result<Option<Vec<u8>>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        if integrity.entries.len() == 1 {
            let entry = &integrity.entries[0];
            if entry.algorithm == Algorithm::Sha512 {
                let mut hex_buf = [0u8; 128];
                if entry.digest.len() == 64 {
                    let hex = encode_hex_lower(&entry.digest, &mut hex_buf);
                    return self.get_by_sha512(hex);
                }
            }
            let hex = HEXLOWER.encode(&entry.digest);
            let npm_path = self.npm_blob_path_for_algo(entry.algorithm, &hex);
            let (bytes, used_path) = match read_file_with_retries(&npm_path) {
                Ok(b) => (b, npm_path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if is_path_not_found(&e) {
                        return Ok(None);
                    }
                    let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, &hex);
                    match read_file_with_retries(&legacy_path) {
                        Ok(b) => {
                            self.legacy_blob_state
                                .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                            (b, legacy_path)
                        }
                        Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                        Err(e2) => {
                            warn!(
                                "Unreadable or corrupt blob at {} ({e2}). Purging corrupted entry.",
                                legacy_path.display()
                            );
                            let _ = remove_file_with_retries(&legacy_path);
                            return Ok(None);
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "Unreadable or corrupt blob at {} ({e}). Purging corrupted entry.",
                        npm_path.display()
                    );
                    let _ = remove_file_with_retries(&npm_path);
                    return Ok(None);
                }
            };
            if let Err(err) = integrity.verify(&bytes) {
                warn!("SSRI verification failed for blob {hex}: {err}. Auto-purging.");
                let _ = remove_file_with_retries(&used_path);
                return Ok(None);
            }
            return Ok(Some(bytes));
        }

        let mut sorted_entries = integrity.entries.clone();
        sorted_entries.sort_by_key(|a| std::cmp::Reverse(a.algorithm));

        for entry in sorted_entries {
            let hex = HEXLOWER.encode(&entry.digest);
            let npm_path = self.npm_blob_path_for_algo(entry.algorithm, &hex);
            let (bytes, used_path) = match read_file_with_retries(&npm_path) {
                Ok(b) => (b, npm_path),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if is_path_not_found(&e) {
                        continue;
                    }
                    let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, &hex);
                    match read_file_with_retries(&legacy_path) {
                        Ok(b) => {
                            self.legacy_blob_state
                                .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                            (b, legacy_path)
                        }
                        Err(e2) if e2.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e2) => {
                            warn!(
                                "Unreadable or corrupt blob at {} ({e2}). Purging corrupted entry.",
                                legacy_path.display()
                            );
                            let _ = remove_file_with_retries(&legacy_path);
                            continue;
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "Unreadable or corrupt blob at {} ({e}). Purging corrupted entry.",
                        npm_path.display()
                    );
                    let _ = remove_file_with_retries(&npm_path);
                    continue;
                }
            };
            if let Err(err) = integrity.verify(&bytes) {
                warn!("SSRI verification failed for blob {hex}: {err}. Auto-purging.");
                let _ = remove_file_with_retries(&used_path);
            } else {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// Stream-copy a cached blob matching `integrity` directly into `dest` and verify it via
    /// a streaming reader without buffering the full payload in memory. Auto-purges corrupt blobs.
    pub fn copy_by_integrity_to_file(
        &self,
        integrity: &Integrity,
        dest: &Path,
        max_bytes: u64,
    ) -> Result<Option<u64>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let mut sorted_entries = integrity.entries.clone();
        if sorted_entries.len() > 1 {
            sorted_entries.sort_by_key(|a| std::cmp::Reverse(a.algorithm));
        }

        for entry in sorted_entries {
            let hex = HEXLOWER.encode(&entry.digest);
            let npm_path = self.npm_blob_path_for_algo(entry.algorithm, &hex);
            let src_path = if npm_path.is_file() {
                npm_path
            } else {
                let legacy_path = Self::legacy_blob_path_from_npm(&npm_path, &hex);
                if legacy_path.is_file() {
                    self.legacy_blob_state
                        .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                    legacy_path
                } else {
                    continue;
                }
            };
            let meta = match fs::metadata(&src_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.len() > max_bytes {
                return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Cached blob exceeds maximum allowed size of {} bytes",
                        max_bytes
                    ),
                )));
            }
            let copied = match fs::copy(&src_path, dest) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    let _ = fs::remove_file(dest);
                    return Err(CacheError::Io(e));
                }
            };
            if copied > max_bytes {
                let _ = fs::remove_file(dest);
                return Err(CacheError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "Cached blob exceeds maximum allowed size of {} bytes",
                        max_bytes
                    ),
                )));
            }
            let staged_file = match fs::File::open(dest) {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_file(dest);
                    return Err(CacheError::Io(e));
                }
            };
            if let Err(err) = integrity.verify_reader(std::io::BufReader::new(staged_file)) {
                // Distinguish digest mismatches from transient staging I/O errors, and never
                // unlink the shared cache blob under a shared lease (a concurrent writer may
                // replace/repair it; leave deletion to exclusive `purge_corrupted` / `verify`).
                let own_integrity = Integrity {
                    entries: vec![entry.clone()],
                };
                let staged_matches_own = fs::File::open(dest).is_ok_and(|f| {
                    own_integrity
                        .verify_reader(std::io::BufReader::new(f))
                        .is_ok()
                });
                let _ = fs::remove_file(dest);
                if staged_matches_own {
                    continue;
                }
                let src_corrupt = fs::File::open(&src_path).is_ok_and(|sf| {
                    matches!(
                        own_integrity.verify_reader(std::io::BufReader::new(sf)),
                        Err(rnpm_core::error::IntegrityError::Mismatch { ref actual, .. })
                            if !actual.starts_with("i/o error reading stream:")
                    )
                });
                if src_corrupt {
                    warn!("SSRI verification failed for cached blob {hex}: {err}. Treating as cache miss.");
                    continue;
                }
                return Err(CacheError::Io(std::io::Error::other(format!(
                    "Failed to verify staged copy of cached blob {hex}: {err}"
                ))));
            }
            return Ok(Some(copied));
        }
        Ok(None)
    }

    /// Remove the URL index entry. Other URLs can still reference its blob.
    pub fn purge_key(&self, key: &str) -> Result<(), CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let _key_lock = self.lock_key(key)?;
        self.purge_key_index_files(key)?;
        Ok(())
    }

    /// Helper to construct a registry-scoped cache key for packument metadata.
    pub fn packument_key(registry: &str, name: &str, accept: Option<&str>) -> String {
        packument_key(registry, name, accept)
    }

    /// Retrieve packument metadata scoped by registry URL and optional accept header.
    ///
    /// Preserves isolation so cached metadata from a test registry or private registry
    /// is not served for registry.npmjs.org or other registries.
    pub fn get_packument(
        &self,
        registry: &str,
        name: &str,
    ) -> Result<Option<(IndexEntry, Vec<u8>)>, CacheError> {
        self.get_packument_with_accept(registry, name, None)
    }

    /// Retrieve packument metadata scoped by registry URL and specific accept header.
    pub fn get_packument_with_accept(
        &self,
        registry: &str,
        name: &str,
        accept: Option<&str>,
    ) -> Result<Option<(IndexEntry, Vec<u8>)>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let accept = accept.filter(|a| !a.is_empty());
        let key = Self::packument_key(registry, name, accept);
        if let Some(res) = self.get_exact(&key)? {
            return Ok(Some(res));
        }

        // Try trailing slash alternative on registry URL
        let reg_with_slash = format!("{}/", registry.trim_end_matches('/'));
        let alt_key = match accept {
            Some(a) => format!("pacote:packument:{reg_with_slash}:{name}:{a}"),
            None => format!("pacote:packument:{reg_with_slash}:{name}"),
        };
        if alt_key != key {
            if let Some(res) = self.get_exact(&alt_key)? {
                return Ok(Some(res));
            }
        }

        // If an accept header was provided, fallback to the default (full) unkeyed entry,
        // and if full metadata was requested (accept == None), optionally match explicit
        // application/json, but NEVER serve an abbreviated install-v1 packument for a full request.
        if accept.is_some() {
            let key_no_accept = Self::packument_key(registry, name, None);
            if let Some(res) = self.get_exact(&key_no_accept)? {
                return Ok(Some(res));
            }
            let alt_no_accept = format!("pacote:packument:{reg_with_slash}:{name}");
            if alt_no_accept != key_no_accept {
                if let Some(res) = self.get_exact(&alt_no_accept)? {
                    return Ok(Some(res));
                }
            }
        } else {
            let key_full_json = Self::packument_key(registry, name, Some("application/json"));
            if let Some(res) = self.get_exact(&key_full_json)? {
                return Ok(Some(res));
            }
            let alt_full_json = format!("pacote:packument:{reg_with_slash}:{name}:application/json");
            if alt_full_json != key_full_json {
                if let Some(res) = self.get_exact(&alt_full_json)? {
                    return Ok(Some(res));
                }
            }
        }

        Ok(None)
    }

    /// Store packument metadata scoped by registry URL.
    pub fn put_packument(
        &self,
        registry: &str,
        name: &str,
        data: &[u8],
        metadata: Option<serde_json::Value>,
    ) -> Result<IndexEntry, CacheError> {
        self.put_packument_with_accept(registry, name, None, data, metadata)
    }

    /// Store packument metadata scoped by registry URL and optional accept header.
    pub fn put_packument_with_accept(
        &self,
        registry: &str,
        name: &str,
        accept: Option<&str>,
        data: &[u8],
        metadata: Option<serde_json::Value>,
    ) -> Result<IndexEntry, CacheError> {
        let key = Self::packument_key(registry, name, accept);
        self.put(&key, data, metadata)
    }

    /// Store packument metadata scoped by registry URL and optional accept header with strict integrity verification.
    pub fn put_packument_with_integrity(
        &self,
        registry: &str,
        name: &str,
        accept: Option<&str>,
        data: &[u8],
        expected_integrity: Option<&Integrity>,
        metadata: Option<&[u8]>,
    ) -> Result<IndexEntry, CacheError> {
        let key = Self::packument_key(registry, name, accept);
        self.put_with_integrity(&key, data, expected_integrity, metadata)
    }

    /// Retrieve the local filesystem path to a cached packument blob without reading it into memory.
    pub fn get_packument_blob_path(
        &self,
        registry: &str,
        name: &str,
        accept: Option<&str>,
    ) -> Result<Option<(IndexEntry, PathBuf)>, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let accept = accept.filter(|a| !a.is_empty());
        let key = Self::packument_key(registry, name, accept);
        if let Some(res) = self.get_blob_path(&key)? {
            return Ok(Some(res));
        }

        let reg_with_slash = format!("{}/", registry.trim_end_matches('/'));
        let alt_key = match accept {
            Some(a) => format!("pacote:packument:{reg_with_slash}:{name}:{a}"),
            None => format!("pacote:packument:{reg_with_slash}:{name}"),
        };
        if alt_key != key {
            if let Some(res) = self.get_blob_path(&alt_key)? {
                return Ok(Some(res));
            }
        }

        if accept.is_some() {
            let key_no_accept = Self::packument_key(registry, name, None);
            if let Some(res) = self.get_blob_path(&key_no_accept)? {
                return Ok(Some(res));
            }
            let alt_no_accept = format!("pacote:packument:{reg_with_slash}:{name}");
            if alt_no_accept != key_no_accept {
                if let Some(res) = self.get_blob_path(&alt_no_accept)? {
                    return Ok(Some(res));
                }
            }
        } else {
            let key_full_json = Self::packument_key(registry, name, Some("application/json"));
            if let Some(res) = self.get_blob_path(&key_full_json)? {
                return Ok(Some(res));
            }
            let alt_full_json = format!("pacote:packument:{reg_with_slash}:{name}:application/json");
            if alt_full_json != key_full_json {
                if let Some(res) = self.get_blob_path(&alt_full_json)? {
                    return Ok(Some(res));
                }
            }
        }

        Ok(None)
    }

    /// Purge a scoped packument entry from the cache.
    pub fn purge_packument(
        &self,
        registry: &str,
        name: &str,
        accept: Option<&str>,
    ) -> Result<(), CacheError> {
        let key = Self::packument_key(registry, name, accept);
        self.purge_key(&key)
    }

    /// Clean up any orphaned temporary files in `<cache_root>/tmp` older than `max_age`.
    pub fn clean_stale_temp_files(&self, max_age: Duration) -> Result<usize, CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        self.clean_stale_temp_files_unlocked(max_age)
    }

    fn clean_stale_temp_files_unlocked(&self, max_age: Duration) -> Result<usize, CacheError> {
        let mut count = 0;
        let clean_entry = |path: &Path, now: SystemTime| -> bool {
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if Self::has_live_temp_owner(file_name) {
                return false;
            }
            let Ok(meta) = fs::metadata(path) else {
                return false;
            };
            let mtime = meta.modified().unwrap_or(now);
            let age = now.duration_since(mtime).unwrap_or(Duration::ZERO);
            if age < max_age {
                return false;
            }
            if path.is_dir() {
                remove_dir_all_with_retries(path).is_ok()
            } else {
                remove_file_with_retries(path).is_ok()
            }
        };

        if let Ok(entries) = fs::read_dir(self.tmp_dir()) {
            let now = SystemTime::now();
            for entry in entries.flatten() {
                let path = entry.path();
                let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let is_shard_dir = file_name.len() == 1
                    && file_name.as_bytes()[0].is_ascii_hexdigit()
                    && path.is_dir();
                if is_shard_dir {
                    if let Ok(sub_entries) = fs::read_dir(&path) {
                        for sub in sub_entries.flatten() {
                            if clean_entry(&sub.path(), now) {
                                count += 1;
                            }
                        }
                    }
                    continue;
                }
                if clean_entry(&path, now) {
                    count += 1;
                }
            }
        }
        Ok(count)
    }

    /// Purge known cache subdirectories (`_cacache`, `content-v2`, `index-v5`, `tmp`, `_tmp`, `locks`, `_locks`, `_fingerprints`, `packs`, `cas`)
    /// cleanly handling Windows file attributes without touching unrelated files in `self.root`
    /// or `.maintenance.lock`.
    pub fn clean(&self) -> Result<(), CacheError> {
        // `Cache` and `PackStore` share `<root>/.maintenance.lock` when their roots coincide.
        let _maint = self.acquire_maintenance_exclusive()?;
        let targets = [
            self.root.join("_cacache"),
            self.root.join("content-v2"),
            self.root.join("index-v5"),
            self.root.join("tmp"),
            self.root.join("_tmp"),
            self.root.join("locks"),
            self.root.join("_locks"),
            self.root.join("_fingerprints"),
            self.root.join("packs"),
            self.root.join("cas"),
            self.root.join(".rnpm-fast-noop"),
        ];

        for dir in &targets {
            if dir.exists() {
                if dir.is_file() {
                    remove_file_with_retries(dir)?;
                } else {
                    remove_dir_all_with_retries(dir)?;
                }
            }
        }

        // Recreate essential cache directory layout
        #[cfg(windows)]
        {
            clear_p1_bitset(&self.blob_p1_dirs);
            clear_p1_bitset(&self.index_p1_dirs);
            self.known_empty_blobs.store(true, Ordering::Relaxed);
        }
        clear_prefix_bitset(&self.blob_prefix_dirs);
        clear_prefix_bitset(&self.index_prefix_dirs);
        self.legacy_blob_state
            .store(LEGACY_BLOBS_ABSENT, Ordering::Relaxed);
        fs::create_dir_all(self.root.join("content-v2").join("sha512"))?;
        fs::create_dir_all(self.root.join("index-v5"))?;
        fs::create_dir_all(self.root.join("tmp"))?;
        fs::create_dir_all(self.root.join("locks"))?;
        fs::create_dir_all(self.root.join("_fingerprints"))?;

        Ok(())
    }

    fn expected_blob_digest(path: &Path) -> Option<[u8; 64]> {
        let file_name = path.file_name()?.to_str()?;
        if file_name.len() == 128 {
            return decode_sha512_hex_stack(file_name);
        }
        if file_name.len() == 124 {
            let p2 = path.parent()?.file_name()?.to_str()?;
            let p1 = path.parent()?.parent()?.file_name()?.to_str()?;
            if p1.len() == 2 && p2.len() == 2 {
                let mut combined = [0u8; 128];
                combined[0..2].copy_from_slice(p1.as_bytes());
                combined[2..4].copy_from_slice(p2.as_bytes());
                combined[4..128].copy_from_slice(file_name.as_bytes());
                let s = std::str::from_utf8(&combined).ok()?;
                return decode_sha512_hex_stack(s);
            }
        }
        None
    }

    fn is_sibling_temp_file(path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        name.ends_with(".tmp")
            && (name.starts_with(".b_") || name.starts_with(".i_") || name.starts_with(".p_"))
    }

    fn has_live_temp_owner(name: &str) -> bool {
        let Some(stem) = name.strip_suffix(".tmp") else {
            return false;
        };
        let mut parts = stem.split('_');
        if !matches!(parts.next(), Some("blob" | "index" | "pk" | ".b" | ".i" | ".p")) {
            return false;
        }
        parts
            .next()
            .and_then(|pid| pid.parse::<u32>().ok())
            .is_some_and(|pid| pid != 0 && crate::lock::is_process_alive(pid))
    }

    fn handle_sibling_temp_file(path: &Path) -> bool {
        if !Self::is_sibling_temp_file(path) {
            return false;
        }
        let stale = fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mt| SystemTime::now().duration_since(mt).ok())
            .is_some_and(|age| age >= Duration::from_secs(5));
        let has_owner = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(Self::has_live_temp_owner);
        if stale && !has_owner {
            let _ = remove_file_with_retries(path);
        }
        true
    }

    fn verify_single_blob(path: &Path) -> (usize, usize, u64, Option<[u8; 64]>) {
        if Self::handle_sibling_temp_file(path) {
            return (0, 0, 0, None);
        }
        let Some(expected) = Self::expected_blob_digest(path) else {
            warn!(
                "Invalid blob file name '{}' in content-v2. Purging.",
                path.display()
            );
            let _ = remove_file_with_retries(path);
            return (0, 1, 0, None);
        };

        match digest_file_with_retries(path) {
            Ok((actual, bytes)) => {
                if actual == expected {
                    (1, 0, bytes, Some(actual))
                } else {
                    let mut exp_buf = [0u8; 128];
                    let mut act_buf = [0u8; 128];
                    warn!(
                        "Corrupted blob detected at {} (expected {}, got {}). Purging.",
                        path.display(),
                        encode_hex_lower(&expected, &mut exp_buf),
                        encode_hex_lower(&actual, &mut act_buf)
                    );
                    let _ = remove_file_with_retries(path);
                    (0, 1, 0, None)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, 0, 0, None),
            Err(e) => {
                warn!("Unreadable blob at {} ({}). Purging.", path.display(), e);
                let _ = remove_file_with_retries(path);
                (0, 1, 0, None)
            }
        }
    }

    fn verify_single_index(
        &self,
        path: &Path,
        valid_blobs: &HashSet<[u8; 64]>,
    ) -> (usize, usize, usize, Option<[u8; 64]>) {
        if Self::handle_sibling_temp_file(path) {
            return (0, 0, 0, None);
        }
        let bytes = match read_file_with_retries(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, 0, 0, None),
            Err(e) => {
                warn!(
                    "Unreadable index file at {} ({}). Purging.",
                    path.display(),
                    e
                );
                let _ = remove_file_with_retries(path);
                return (0, 1, 0, None);
            }
        };

        let Ok(content) = std::str::from_utf8(&bytes) else {
            warn!(
                "Non-UTF8 index file at {}. Purging.",
                path.display()
            );
            let _ = remove_file_with_retries(path);
            return (0, 1, 0, None);
        };

        let parsed_entry = parse_index_content(content, None, true);
        let entry = match parsed_entry {
            Some((e, _)) if !e.key.is_empty() && !e.sha512_hex.is_empty() => e,
            _ => {
                warn!(
                    "Corrupted or malformed index entry at {}. Purging.",
                    path.display()
                );
                let _ = remove_file_with_retries(path);
                return (0, 1, 0, None);
            }
        };

        if let Some(digest) = decode_sha512_hex_stack(&entry.sha512_hex) {
            if valid_blobs.contains(&digest) {
                return (1, 0, 0, None);
            }
            let npm_path = self.npm_blob_path_for_algo(Algorithm::Sha512, &entry.sha512_hex);
            let digest_res = match digest_file_with_retries(&npm_path) {
                Ok(result) => Ok(result),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !is_path_not_found(&e) => {
                    let legacy_path =
                        Self::legacy_blob_path_from_npm(&npm_path, &entry.sha512_hex);
                    let res = digest_file_with_retries(&legacy_path);
                    if res.is_ok() {
                        self.legacy_blob_state
                            .store(LEGACY_BLOBS_PRESENT, Ordering::Relaxed);
                    }
                    res
                }
                Err(e) => Err(e),
            };
            if let Ok((actual, _)) = digest_res {
                if actual == digest {
                    return (1, 0, 0, Some(digest));
                }
            }
        }

        warn!(
            "Orphaned index entry at {} points to missing blob {}. Purging.",
            path.display(),
            entry.sha512_hex
        );
        let _ = remove_file_with_retries(path);
        (0, 0, 1, None)
    }

    /// Verify all `content-v2` SHA-512 blobs against their digests, purge corrupted blobs,
    /// scan `index-v5` entries, purge corrupted indices or orphaned indices pointing to missing blobs,
    /// clean stale temporary files in `tmp`, and return a detailed `VerifyReport`.
    pub fn verify(&self) -> Result<VerifyReport, CacheError> {
        let _maint = self.acquire_maintenance_exclusive()?;
        let mut report = VerifyReport::default();
        let mut valid_blobs: HashSet<[u8; 64]> = HashSet::new();

        // 1. Verify content-v2 blobs against their digests and purge corrupted ones
        let content_dir = self.root.join("content-v2").join("sha512");
        if content_dir.exists() {
            let mut blob_paths = Vec::new();
            collect_files_recursive(&content_dir, &mut blob_paths);
            valid_blobs.reserve(blob_paths.len());

            if blob_paths.len() >= 4 {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 16))
                    .unwrap_or(8)
                    .min(blob_paths.len());
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let results = Mutex::new(Vec::with_capacity(workers));
                rnpm_fs::run_parallel(workers, &|| {
                    let mut v = 0usize;
                    let mut c = 0usize;
                    let mut b = 0u64;
                    let mut digests = Vec::new();
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= blob_paths.len() {
                            break;
                        }
                        let (vi, ci, bi, dg) = Self::verify_single_blob(&blob_paths[idx]);
                        v += vi;
                        c += ci;
                        b += bi;
                        if let Some(d) = dg {
                            digests.push(d);
                        }
                    }
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((v, c, b, digests));
                });
                for (v, c, b, digests) in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    report.verified_blobs += v;
                    report.corrupted_blobs += c;
                    report.total_blob_bytes += b;
                    valid_blobs.extend(digests);
                }
            } else {
                for path in &blob_paths {
                    let (v, c, b, dg) = Self::verify_single_blob(path);
                    report.verified_blobs += v;
                    report.corrupted_blobs += c;
                    report.total_blob_bytes += b;
                    if let Some(d) = dg {
                        valid_blobs.insert(d);
                    }
                }
            }
        }

        // 2. Scan index-v5 entries, purge corrupted indices or orphaned indices pointing to missing blobs
        let index_dir = self.root.join("index-v5");
        if index_dir.exists() {
            let mut index_paths = Vec::new();
            collect_files_recursive(&index_dir, &mut index_paths);

            if index_paths.len() >= 4 {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 16))
                    .unwrap_or(8)
                    .min(index_paths.len());
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let results = Mutex::new(Vec::with_capacity(workers));
                rnpm_fs::run_parallel(workers, &|| {
                    let mut v = 0usize;
                    let mut c = 0usize;
                    let mut o = 0usize;
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= index_paths.len() {
                            break;
                        }
                        let (vi, ci, oi, _) =
                            self.verify_single_index(&index_paths[idx], &valid_blobs);
                        v += vi;
                        c += ci;
                        o += oi;
                    }
                    results
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((v, c, o));
                });
                for (v, c, o) in results.into_inner().unwrap_or_else(|e| e.into_inner()) {
                    report.verified_indices += v;
                    report.corrupted_indices += c;
                    report.orphaned_indices += o;
                }
            } else {
                for path in &index_paths {
                    let (v, c, o, new_digest) = self.verify_single_index(path, &valid_blobs);
                    report.verified_indices += v;
                    report.corrupted_indices += c;
                    report.orphaned_indices += o;
                    if let Some(d) = new_digest {
                        valid_blobs.insert(d);
                    }
                }
            }
        }

        // 3. Clean stale temporary files in tmp
        report.stale_temp_files_cleaned =
            self.clean_stale_temp_files_unlocked(Duration::from_secs(0))?;

        Ok(report)
    }

    /// Audit and purge all corrupted entries in the cache (blobs and index entries).
    /// Returns the number of purged corrupted files.
    pub fn purge_corrupted(&self) -> Result<usize, CacheError> {
        let _maint = self.acquire_maintenance_exclusive()?;
        let mut purged = 0;

        // 1. Audit content blobs in parallel using streaming SHA-512 verification
        // and skipping active sibling temporary files.
        let content_dir = self.root.join("content-v2").join("sha512");
        if content_dir.exists() {
            let mut blob_paths = Vec::new();
            collect_files_recursive(&content_dir, &mut blob_paths);
            if blob_paths.len() >= 4 {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 16))
                    .unwrap_or(8)
                    .min(blob_paths.len());
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let purged_count = std::sync::atomic::AtomicUsize::new(0);
                rnpm_fs::run_parallel(workers, &|| {
                    let mut local_purged = 0usize;
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= blob_paths.len() {
                            break;
                        }
                        let (_, c, _, _) = Self::verify_single_blob(&blob_paths[idx]);
                        local_purged += c;
                    }
                    if local_purged > 0 {
                        purged_count.fetch_add(local_purged, Ordering::Relaxed);
                    }
                });
                purged += purged_count.load(Ordering::Relaxed);
            } else {
                for path in &blob_paths {
                    let (_, c, _, _) = Self::verify_single_blob(path);
                    purged += c;
                }
            }
        }

        // 2. Audit index entries in parallel, skipping active sibling temporary files.
        let index_dir = self.root.join("index-v5");
        if index_dir.exists() {
            let mut index_paths = Vec::new();
            collect_files_recursive(&index_dir, &mut index_paths);
            let audit_index_file = |path: &Path| -> usize {
                if Self::handle_sibling_temp_file(path) {
                    return 0;
                }
                match read_file_with_retries(path) {
                    Ok(bytes) => {
                        if parse_index_content_bytes(&bytes, None, true).is_none() {
                            let _ = remove_file_with_retries(path);
                            1
                        } else {
                            0
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                    Err(_) => {
                        let _ = remove_file_with_retries(path);
                        1
                    }
                }
            };
            if index_paths.len() >= 4 {
                let workers = std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 16))
                    .unwrap_or(8)
                    .min(index_paths.len());
                let next_idx = std::sync::atomic::AtomicUsize::new(0);
                let purged_count = std::sync::atomic::AtomicUsize::new(0);
                rnpm_fs::run_parallel(workers, &|| {
                    let mut local_purged = 0usize;
                    loop {
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= index_paths.len() {
                            break;
                        }
                        local_purged += audit_index_file(&index_paths[idx]);
                    }
                    if local_purged > 0 {
                        purged_count.fetch_add(local_purged, Ordering::Relaxed);
                    }
                });
                purged += purged_count.load(Ordering::Relaxed);
            } else {
                for path in &index_paths {
                    purged += audit_index_file(path);
                }
            }
        }

        Ok(purged)
    }

    fn canonical_project_dir(&self, project_dir: &Path) -> PathBuf {
        {
            let guard = self
                .canonical_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(project_dir) {
                return cached.clone();
            }
        }
        let canonical = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf());
        let mut guard = self
            .canonical_dirs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 64 && !guard.contains_key(project_dir) {
            guard.clear();
        }
        guard.insert(project_dir.to_path_buf(), canonical.clone());
        canonical
    }

    fn fingerprint_path_from_canonical(&self, canonical: &Path) -> PathBuf {
        let path_str = canonical.to_string_lossy();
        let normalized = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
        #[cfg(windows)]
        let normalized_str = normalized.to_ascii_lowercase().replace('\\', "/");
        #[cfg(not(windows))]
        let normalized_str = normalized.to_string();

        let mut hex_buf = [0u8; 64];
        let key = sha256_hex_stack(normalized_str.as_bytes(), &mut hex_buf);
        self.root
            .join("_fingerprints")
            .join(format!("{key}.json"))
    }

    /// Compute storage path for a project fast-path fingerprint keyed by its canonical directory.
    pub fn fingerprint_path(&self, project_dir: &Path) -> PathBuf {
        let canonical = self.canonical_project_dir(project_dir);
        self.fingerprint_path_from_canonical(&canonical)
    }

    /// Retrieve the cached project fingerprint for a project directory.
    pub fn get_project_fingerprint(
        &self,
        project_dir: &Path,
    ) -> Result<Option<String>, CacheError> {
        let path = self.fingerprint_path(project_dir);
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        #[derive(Deserialize)]
        struct FingerprintRecord {
            fingerprint: String,
        }
        if let Ok(record) = serde_json::from_slice::<FingerprintRecord>(&data) {
            Ok(Some(record.fingerprint))
        } else {
            Ok(None)
        }
    }

    /// Store a project fingerprint in cache keyed by canonical project directory.
    pub fn set_project_fingerprint(
        &self,
        project_dir: &Path,
        fingerprint: &str,
    ) -> Result<(), CacheError> {
        let _maint = self.acquire_maintenance_shared()?;
        let canonical = self.canonical_project_dir(project_dir);
        let target_path = self.fingerprint_path_from_canonical(&canonical);
        let record = serde_json::json!({
            "project_path": canonical.to_string_lossy(),
            "fingerprint": fingerprint,
            "updated_at": SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        });
        let serialized = serde_json::to_vec_pretty(&record)?;
        let temp_path = self.write_temp_file("fingerprint", &serialized)?;

        if let Err(err) = rename_with_retries(&temp_path, &target_path) {
            let _ = remove_file_with_retries(&temp_path);
            return Err(CacheError::Io(err));
        }
        Ok(())
    }
}

/// Helper to construct a registry-scoped cache key for packument metadata.
/// Scopes the key by registry URL and optional accept header.
pub fn packument_key(registry: &str, name: &str, accept: Option<&str>) -> String {
    let reg = registry.trim_end_matches('/');
    match accept {
        Some(a) if !a.is_empty() => format!("pacote:packument:{reg}:{name}:{a}"),
        _ => format!("pacote:packument:{reg}:{name}"),
    }
}

#[cfg(test)]
mod atomic_win_tests {
    use super::*;

    #[test]
    fn write_and_rename_atomic_creates_and_replaces_while_reading() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("tmp1.tmp");
        let target = dir.path().join("sub").join("target.txt");
        write_and_rename_atomic(&tmp, &target, b"hello").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello");
        assert!(!tmp.exists());

        // Hold reader open while replacing target atomically
        let _reader = fs::File::open(&target).unwrap();
        let tmp2 = dir.path().join("tmp2.tmp");
        write_and_rename_atomic(&tmp2, &target, b"world").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"world");
        assert!(!tmp2.exists());
    }

    #[test]
    fn multi_hash_sri_and_corrupt_index_blob_auto_repair() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let payload = b"multi-hash integrity test payload";
        let s512 = Integrity::from_bytes(payload, Algorithm::Sha512);
        let s256 = Integrity::from_bytes(payload, Algorithm::Sha256);
        let combined: Integrity = format!("{s256} {s512}").parse().unwrap();

        let key = "https://registry.npmjs.org/multi-sri/-/m-1.0.0.tgz";
        let entry = cache.put_with_integrity(key, payload, Some(&combined), None).unwrap();
        let (got_entry, got_bytes) = cache.get(key).unwrap().unwrap();
        assert_eq!(got_entry.sha512_hex, entry.sha512_hex);
        assert_eq!(got_bytes, payload);

        // Corrupt the blob -> cache.get must auto-purge and return Ok(None)
        let blob_path = cache.blob_path(&entry.sha512_hex);
        fs::write(&blob_path, b"corrupted payload bytes").unwrap();
        assert!(cache.get(key).unwrap().is_none());
        assert!(!blob_path.exists());

        // Re-put and corrupt the index file -> cache.get must purge and return Ok(None)
        cache.put_with_integrity(key, payload, Some(&combined), None).unwrap();
        let idx_path = IndexEntry::path_for_key(cache.root(), key);
        fs::write(&idx_path, [0xffu8, 0xfe, 0x00]).unwrap();
        assert!(cache.get(key).unwrap().is_none());
        assert!(!idx_path.exists());
    }

    #[test]
    fn put_blob_recovers_after_external_shard_dir_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let payload1 = b"first blob payload in shard";
        let sha1 = cache.put_blob(payload1, None).unwrap();
        let blob1 = cache.blob_path(&sha1);
        assert!(blob1.is_file());

        // Delete the `<p1>` parent shard externally while in-process bitsets still think it exists.
        let p2_dir = blob1.parent().unwrap().to_path_buf();
        let p1_dir = p2_dir.parent().unwrap().to_path_buf();
        fs::remove_dir_all(&p1_dir).unwrap();
        assert!(!p1_dir.exists());

        // Putting another blob with the same `<p1>`/`<p2>` prefix must succeed cleanly.
        cache.put_blob_direct(payload1, &sha1).unwrap();
        assert_eq!(fs::read(&blob1).unwrap(), payload1);
    }

    #[test]
    fn clean_preserves_unrelated_user_files_in_root() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        cache.put("test-key", b"cached bytes", None).unwrap();

        let user_file = cache.root().join("user-notes.txt");
        let user_dir = cache.root().join("custom-backup");
        fs::create_dir_all(&user_dir).unwrap();
        fs::write(&user_file, b"important user notes").unwrap();
        fs::write(user_dir.join("keep.dat"), b"important backup").unwrap();

        cache.clean().unwrap();

        assert!(cache.get("test-key").unwrap().is_none());
        assert_eq!(fs::read(&user_file).unwrap(), b"important user notes");
        assert_eq!(fs::read(user_dir.join("keep.dat")).unwrap(), b"important backup");
    }

    #[test]
    fn full_packument_lookup_never_returns_abbreviated_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let registry = "https://registry.npmjs.org";
        let abbrev = br#"{"name":"demo","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"demo","version":"1.0.0"}}}"#;
        let full = br#"{"name":"demo","readme":"full readme","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"demo","version":"1.0.0"}}}"#;

        cache
            .put_packument_with_accept(
                registry,
                "demo",
                Some("application/vnd.npm.install-v1+json"),
                abbrev,
                None,
            )
            .unwrap();

        // Full metadata queries MUST NOT collide onto the abbreviated install-v1 cache entry.
        assert!(cache.get_packument(registry, "demo").unwrap().is_none());
        assert!(cache
            .get_packument_with_accept(registry, "demo", Some("application/json"))
            .unwrap()
            .is_none());
        assert!(cache
            .get_packument_blob_path(registry, "demo", None)
            .unwrap()
            .is_none());
        assert!(cache
            .get_packument_blob_path(registry, "demo", Some("application/json"))
            .unwrap()
            .is_none());
        assert!(cache
            .get_packument_with_accept(
                registry,
                "demo",
                Some("application/vnd.npm.install-v1+json")
            )
            .unwrap()
            .is_some());

        // Storing full packument under explicit application/json satisfies accept: None.
        cache
            .put_packument_with_accept(registry, "demo", Some("application/json"), full, None)
            .unwrap();
        let (_, got_full) = cache.get_packument(registry, "demo").unwrap().unwrap();
        assert_eq!(got_full, full);
    }

    #[test]
    fn truncated_eof_index_line_recovers_valid_preceding_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let key = "recover-truncated-eof";
        cache.put(key, b"valid payload", None).unwrap();

        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let idx_path = npm_index_path_from_hash(cache.root(), hash);
        let mut raw = fs::read(&idx_path).unwrap();
        raw.extend_from_slice(b"deadbeef\t{\"key\":\"partial-crash-write");
        fs::write(&idx_path, &raw).unwrap();

        let (_, got) = cache
            .get(key)
            .unwrap()
            .expect("valid earlier index line must survive truncated trailing line");
        assert_eq!(got, b"valid payload");

        // Re-putting over an existing entry with a corrupt/truncated tail must compact
        // cleanly so subsequent verify() and purge_corrupted() do not purge the live entry.
        cache.put(key, b"updated payload", None).unwrap();
        let (_, updated) = cache.get(key).unwrap().unwrap();
        assert_eq!(updated, b"updated payload");
        assert!(cache.verify().unwrap().is_clean());
        assert_eq!(cache.purge_corrupted().unwrap(), 0);

        // Mid-UTF-8 truncated trailing line must still recover the valid preceding line.
        let mut raw_utf8 = fs::read(&idx_path).unwrap();
        raw_utf8.extend_from_slice(b"deadbeef\t{\"key\":\"partial-\xff\xfe");
        fs::write(&idx_path, &raw_utf8).unwrap();
        let (_, recovered) = cache
            .get(key)
            .unwrap()
            .expect("mid-UTF-8 truncated tail must recover preceding valid line");
        assert_eq!(recovered, b"updated payload");

        // Re-putting over a non-UTF-8 corrupt tail must also compact rather than leaving
        // invalid bytes behind the live line.
        cache.put(key, b"healed after non-utf8 tail", None).unwrap();
        assert!(cache.verify().unwrap().is_clean());
        assert_eq!(cache.purge_corrupted().unwrap(), 0);
        assert_eq!(
            cache.get(key).unwrap().unwrap().1,
            b"healed after non-utf8 tail"
        );

        // A valid `integrity: null` tombstone must NOT resurrect the preceding entry.
        cache.put(key, b"before tombstone", None).unwrap();
        let mut raw_tombstone = fs::read(&idx_path).unwrap();
        if !raw_tombstone.ends_with(b"\n") {
            raw_tombstone.push(b'\n');
        }
        raw_tombstone.extend_from_slice(
            format!("0000000000000000000000000000000000000000\t{{\"key\":\"{key}\",\"integrity\":null,\"time\":1}}\n")
                .as_bytes(),
        );
        fs::write(&idx_path, &raw_tombstone).unwrap();
        assert!(
            cache.get(key).unwrap().is_none(),
            "tombstone must not resurrect earlier index entry"
        );

        // Even if a truncated line follows a tombstone, recovery must stop at the tombstone.
        raw_tombstone.extend_from_slice(b"deadbeef\t{\"key\":\"partial-\xff\xfe");
        fs::write(&idx_path, &raw_tombstone).unwrap();
        assert!(
            cache.get(key).unwrap().is_none(),
            "truncated tail after tombstone must not resurrect earlier index entry"
        );
    }

    #[test]
    fn write_index_entry_heals_stale_bitsets_after_external_shard_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let key = "https://registry.npmjs.org/heal-index/-/heal-index-1.0.0.tgz";
        let payload = b"heal index payload";
        cache.put(key, payload, None).unwrap();

        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let idx_path = npm_index_path_from_hash(cache.root(), hash);
        let p2_dir = idx_path.parent().unwrap().to_path_buf();
        let p1_dir = p2_dir.parent().unwrap().to_path_buf();
        assert!(idx_path.is_file());

        // Delete `<p1>` externally while `index_p1_dirs` / `index_prefix_dirs` still have bits set.
        fs::remove_dir_all(&p1_dir).unwrap();
        assert!(!p1_dir.exists());
        assert!(prefix_bitset_has(&cache.index_prefix_dirs, hash));

        // Re-putting must heal the stale bitsets, recreate `<p1>/<p2>`, and persist cleanly.
        cache.put(key, payload, None).unwrap();
        assert!(idx_path.is_file());
        assert!(prefix_bitset_has(&cache.index_prefix_dirs, hash));
        let (_, got) = cache.get(key).unwrap().unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn legacy_blob_state_detects_existing_legacy_blobs_and_skips_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        assert_eq!(
            cache.legacy_blob_state.load(Ordering::Relaxed),
            LEGACY_BLOBS_ABSENT
        );

        let data1 = b"modern blob one";
        let sha1 = cache.put_blob(data1, None).unwrap();
        assert_eq!(
            cache.legacy_blob_state.load(Ordering::Relaxed),
            LEGACY_BLOBS_ABSENT
        );

        // Move one blob to its legacy 128-hex filename and reopen Cache on the existing directory.
        let npm_path = cache.npm_blob_path_for_algo(Algorithm::Sha512, &sha1);
        let legacy_path = Cache::legacy_blob_path_from_npm(&npm_path, &sha1);
        fs::rename(&npm_path, &legacy_path).unwrap();

        let reopened = Cache::new(dir.path()).unwrap();
        assert_eq!(
            reopened.legacy_blob_state.load(Ordering::Relaxed),
            LEGACY_BLOBS_UNKNOWN
        );
        // Putting the same blob again probes legacy_path, sees the 128-hex file, and reuses it.
        reopened.put_blob_direct(data1, &sha1).unwrap();
        assert_eq!(
            reopened.legacy_blob_state.load(Ordering::Relaxed),
            LEGACY_BLOBS_PRESENT
        );
        assert!(!npm_path.exists());
        assert_eq!(reopened.get_by_sha512(&sha1).unwrap().as_deref(), Some(&data1[..]));

        // After clean(), legacy_blob_state resets to ABSENT and .maintenance.lock survives.
        reopened.clean().unwrap();
        assert_eq!(
            reopened.legacy_blob_state.load(Ordering::Relaxed),
            LEGACY_BLOBS_ABSENT
        );
        assert!(reopened.maintenance_lock_path().is_file());
    }

    #[test]
    fn purge_corrupted_preserves_live_sibling_temp_files_and_purges_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let valid_key = "https://registry.npmjs.org/valid-keep/-/valid-keep-1.0.0.tgz";
        let valid_data = b"valid payload keep me";
        let valid_entry = cache.put(valid_key, valid_data, None).unwrap();
        let valid_blob = cache.blob_path(&valid_entry.sha512_hex);
        let valid_idx = IndexEntry::path_for_key(cache.root(), valid_key);

        let bad_key = "https://registry.npmjs.org/bad-purge/-/bad-purge-1.0.0.tgz";
        let bad_entry = cache.put(bad_key, b"will be corrupted", None).unwrap();
        let bad_blob = cache.blob_path(&bad_entry.sha512_hex);
        let bad_idx = IndexEntry::path_for_key(cache.root(), bad_key);
        fs::write(&bad_blob, b"corrupted blob bytes").unwrap();
        fs::write(&bad_idx, b"{bad json").unwrap();

        // Active sibling temp files owned by a live PID must not be purged.
        let pid = std::process::id();
        let live_blob_tmp = valid_blob.parent().unwrap().join(format!(".b_{pid}_999.tmp"));
        let live_idx_tmp = valid_idx.parent().unwrap().join(format!(".i_{pid}_999.tmp"));
        fs::write(&live_blob_tmp, b"in-flight blob tmp").unwrap();
        fs::write(&live_idx_tmp, b"in-flight idx tmp").unwrap();

        let purged = cache.purge_corrupted().unwrap();
        assert_eq!(purged, 2, "only the corrupted blob and corrupted index should be purged");
        assert!(!bad_blob.exists());
        assert!(!bad_idx.exists());
        assert!(valid_blob.is_file());
        assert!(valid_idx.is_file());
        assert!(live_blob_tmp.is_file(), "live sibling blob temp file must be preserved");
        assert!(live_idx_tmp.is_file(), "live sibling index temp file must be preserved");
    }

    #[test]
    fn index_append_reput_and_compaction_crash_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let key = "https://registry.npmjs.org/reput-compact/-/reput-compact-1.0.0.tgz";

        let mut hex_buf = [0u8; 64];
        let hash = sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let idx_path = npm_index_path_from_hash(cache.root(), hash);

        for i in 0..50usize {
            let payload = format!("packument-revision-{i:02}").into_bytes();
            cache.put(key, &payload, None).unwrap();
            let (_, got) = cache.get(key).unwrap().unwrap();
            assert_eq!(got, payload);
        }

        let len = fs::metadata(&idx_path).unwrap().len();
        assert!(
            len <= 4096,
            "compaction must keep index file bounded (<= 4096 bytes), got {len}"
        );
        assert!(cache.verify().unwrap().is_clean());

        // Simulate a partial crash write appended at EOF and verify recovery to latest complete entry.
        let mut raw = fs::read(&idx_path).unwrap();
        raw.extend_from_slice(b"deadbeef\t{\"key\":\"partial-tail");
        fs::write(&idx_path, &raw).unwrap();
        let (_, recovered) = cache.get(key).unwrap().unwrap();
        assert_eq!(recovered, b"packument-revision-49");
    }
}
