use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const POSITIVE_PATH_TTL_SECS: u64 = 120;
const NEGATIVE_TTL_SECS: u64 = 5;
const MAX_CACHE_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeEntry {
    pub path_var: String,
    pub pathext_var: String,
    pub ts_secs: u64,
    pub node_exe: Option<PathBuf>,
    pub node_mtime_ns: u128,
    pub node_len: u64,
    pub node_version: Option<String>,
    pub standalone_node_gyp_checked: bool,
    pub standalone_node_gyp: Option<PathBuf>,
    pub bundled_npm_node_gyp_checked: bool,
    pub bundled_npm_node_gyp: Option<PathBuf>,
}

fn fnv1a_64(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn file_stamp(path: &Path) -> Option<(u128, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((mtime_ns, meta.len()))
}

fn current_env_key() -> Option<(String, String, PathBuf)> {
    if cfg!(test) || std::env::var_os("RNPM_NO_PROBE_CACHE").is_some() {
        return None;
    }
    let path_os = std::env::var_os("PATH")
        .or_else(|| std::env::var_os("Path"))
        .unwrap_or_default();
    let path_var = path_os.to_str()?.to_string();
    if path_var.contains(['\n', '\r']) {
        return None;
    }
    let pathext_var = if cfg!(windows) {
        std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".to_string())
    } else {
        String::new()
    };
    if pathext_var.contains(['\n', '\r']) {
        return None;
    }
    let hash = fnv1a_64(&[&path_var, &pathext_var]);
    #[cfg(unix)]
    let name = format!("rnpm-probe-v1-{}-{hash:016x}.dat", unsafe {
        libc::geteuid()
    });
    #[cfg(not(unix))]
    let name = format!("rnpm-probe-v1-{hash:016x}.dat");
    Some((path_var, pathext_var, std::env::temp_dir().join(name)))
}

fn parse_entry(content: &str, path_var: &str, pathext_var: &str) -> Option<ProbeEntry> {
    let mut lines = content.split('\n');
    if lines.next()? != "v1" {
        return None;
    }
    if lines.next()? != path_var {
        return None;
    }
    if lines.next()? != pathext_var {
        return None;
    }
    let ts_secs = lines.next()?.parse::<u64>().ok()?;
    let node_str = lines.next()?;
    let node_exe = (!node_str.is_empty()).then(|| PathBuf::from(node_str));
    let stamp_str = lines.next()?;
    let (node_mtime_ns, node_len) = if stamp_str.is_empty() {
        (0, 0)
    } else {
        let (m, l) = stamp_str.split_once(':')?;
        (m.parse::<u128>().ok()?, l.parse::<u64>().ok()?)
    };
    let ver_str = lines.next()?;
    let node_version = (!ver_str.is_empty()).then(|| ver_str.to_string());
    let gyp_checked = lines.next()? == "1";
    let gyp_str = lines.next()?;
    let standalone_node_gyp = (!gyp_str.is_empty()).then(|| PathBuf::from(gyp_str));
    let bundled_checked = lines.next()? == "1";
    let bundled_str = lines.next()?;
    let bundled_npm_node_gyp = (!bundled_str.is_empty()).then(|| PathBuf::from(bundled_str));

    Some(ProbeEntry {
        path_var: path_var.to_string(),
        pathext_var: pathext_var.to_string(),
        ts_secs,
        node_exe,
        node_mtime_ns,
        node_len,
        node_version,
        standalone_node_gyp_checked: gyp_checked,
        standalone_node_gyp,
        bundled_npm_node_gyp_checked: bundled_checked,
        bundled_npm_node_gyp,
    })
}

fn serialize_entry(e: &ProbeEntry) -> String {
    let node_str = e
        .node_exe
        .as_ref()
        .map(|p| p.to_string_lossy())
        .unwrap_or_default();
    let stamp_str = if e.node_exe.is_some() {
        format!("{}:{}", e.node_mtime_ns, e.node_len)
    } else {
        String::new()
    };
    let ver_str = e.node_version.as_deref().unwrap_or("");
    let gyp_checked = if e.standalone_node_gyp_checked {
        "1"
    } else {
        "0"
    };
    let gyp_str = e
        .standalone_node_gyp
        .as_ref()
        .map(|p| p.to_string_lossy())
        .unwrap_or_default();
    let bundled_checked = if e.bundled_npm_node_gyp_checked {
        "1"
    } else {
        "0"
    };
    let bundled_str = e
        .bundled_npm_node_gyp
        .as_ref()
        .map(|p| p.to_string_lossy())
        .unwrap_or_default();

    format!(
        "v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        e.path_var,
        e.pathext_var,
        e.ts_secs,
        node_str,
        stamp_str,
        ver_str,
        gyp_checked,
        gyp_str,
        bundled_checked,
        bundled_str
    )
}

#[cfg(unix)]
fn read_safe_cache_file(path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || (meta.mode() & 0o077) != 0
        || meta.len() > MAX_CACHE_FILE_BYTES
    {
        return None;
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf).ok()?;
    Some(buf)
}

#[cfg(not(unix))]
fn read_safe_cache_file(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn write_cache_file_atomic(key_path: &Path, payload: &str) {
    let Some(parent) = key_path.parent() else {
        return;
    };
    if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent) {
        if tmp.write_all(payload.as_bytes()).is_ok() {
            let _ = tmp.persist(key_path);
        }
    }
}

struct CacheState {
    key_path: PathBuf,
    entry: ProbeEntry,
    dirty: bool,
}

static STATE: OnceLock<Mutex<Option<CacheState>>> = OnceLock::new();
static HAS_DIRTY: AtomicBool = AtomicBool::new(false);

fn mark_dirty(state: &mut CacheState) {
    state.dirty = true;
    HAS_DIRTY.store(true, Ordering::Release);
}

fn with_state<R>(f: impl FnOnce(&mut Option<CacheState>) -> R) -> R {
    let lock = STATE.get_or_init(|| {
        let loaded = current_env_key().map(|(path_var, pathext_var, key_path)| {
            let entry = read_safe_cache_file(&key_path)
                .and_then(|s| parse_entry(&s, &path_var, &pathext_var))
                .unwrap_or_else(|| ProbeEntry {
                    path_var,
                    pathext_var,
                    ts_secs: now_unix_secs(),
                    ..Default::default()
                });
            CacheState {
                key_path,
                entry,
                dirty: false,
            }
        });
        Mutex::new(loaded)
    });
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut guard)
}

fn validate_node_in_entry_at(entry: &mut ProbeEntry, now: u64) -> Option<Option<PathBuf>> {
    match &entry.node_exe {
        Some(p) => {
            if now.saturating_sub(entry.ts_secs) <= POSITIVE_PATH_TTL_SECS {
                if let Some((mtime_ns, len)) = file_stamp(p) {
                    if mtime_ns == entry.node_mtime_ns && len == entry.node_len {
                        return Some(Some(p.clone()));
                    }
                }
            }
            // Expired TTL or binary changed/missing on disk -> invalidate node_version and bundled_npm_node_gyp.
            entry.node_exe = None;
            entry.node_mtime_ns = 0;
            entry.node_len = 0;
            entry.node_version = None;
            entry.bundled_npm_node_gyp_checked = false;
            entry.bundled_npm_node_gyp = None;
            None
        }
        None => None,
    }
}

fn validate_node_in_entry(entry: &mut ProbeEntry) -> Option<Option<PathBuf>> {
    validate_node_in_entry_at(entry, now_unix_secs())
}

pub(crate) fn get_cached_node_executable() -> Option<PathBuf> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        validate_node_in_entry(&mut state.entry).flatten()
    })
}

pub(crate) fn store_node_executable(node_exe: Option<&Path>) {
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        if let Some(p) = node_exe {
            if let Some((mtime_ns, len)) = file_stamp(p) {
                if state.entry.node_exe.as_deref() != Some(p)
                    || state.entry.node_mtime_ns != mtime_ns
                    || state.entry.node_len != len
                {
                    state.entry.node_exe = Some(p.to_path_buf());
                    state.entry.node_mtime_ns = mtime_ns;
                    state.entry.node_len = len;
                    state.entry.node_version = None;
                    state.entry.bundled_npm_node_gyp_checked = false;
                    state.entry.bundled_npm_node_gyp = None;
                    state.entry.ts_secs = now_unix_secs();
                    mark_dirty(state);
                }
            }
        }
    });
}

pub(crate) fn get_cached_node_version(node_exe: &Path) -> Option<String> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        let valid = validate_node_in_entry(&mut state.entry).flatten()?;
        if valid == node_exe {
            state.entry.node_version.clone()
        } else {
            None
        }
    })
}

pub(crate) fn store_node_version(node_exe: &Path, version: &str) {
    if version.is_empty() {
        return;
    }
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        if state.entry.node_exe.is_none() {
            if let Some((mtime_ns, len)) = file_stamp(node_exe) {
                state.entry.node_exe = Some(node_exe.to_path_buf());
                state.entry.node_mtime_ns = mtime_ns;
                state.entry.node_len = len;
            }
        }
        if state.entry.node_exe.as_deref() == Some(node_exe)
            && state.entry.node_version.as_deref() != Some(version)
        {
            state.entry.node_version = Some(version.to_string());
            state.entry.ts_secs = now_unix_secs();
            mark_dirty(state);
        }
    });
}

fn check_standalone_node_gyp_entry(entry: &mut ProbeEntry, now: u64) -> Option<Option<PathBuf>> {
    if !entry.standalone_node_gyp_checked {
        return None;
    }
    if let Some(ref p) = entry.standalone_node_gyp {
        if now.saturating_sub(entry.ts_secs) <= POSITIVE_PATH_TTL_SECS && p.is_file() {
            return Some(Some(p.clone()));
        }
        entry.standalone_node_gyp_checked = false;
        entry.standalone_node_gyp = None;
        return None;
    }
    if now.saturating_sub(entry.ts_secs) <= NEGATIVE_TTL_SECS {
        Some(None)
    } else {
        entry.standalone_node_gyp_checked = false;
        None
    }
}

pub(crate) fn get_cached_standalone_node_gyp() -> Option<Option<PathBuf>> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        check_standalone_node_gyp_entry(&mut state.entry, now_unix_secs())
    })
}

pub(crate) fn store_standalone_node_gyp(found: Option<&Path>) {
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        let next = found.map(Path::to_path_buf);
        if !state.entry.standalone_node_gyp_checked || state.entry.standalone_node_gyp != next {
            state.entry.standalone_node_gyp_checked = true;
            state.entry.standalone_node_gyp = next;
            state.entry.ts_secs = now_unix_secs();
            mark_dirty(state);
        }
    });
}

fn check_bundled_npm_node_gyp_entry(entry: &mut ProbeEntry, now: u64) -> Option<Option<PathBuf>> {
    // Tied to node_exe validity; validate node_exe first.
    let _ = validate_node_in_entry_at(entry, now)?;
    if !entry.bundled_npm_node_gyp_checked {
        return None;
    }
    match &entry.bundled_npm_node_gyp {
        Some(p) if p.is_file() => Some(Some(p.clone())),
        Some(_) => {
            entry.bundled_npm_node_gyp_checked = false;
            entry.bundled_npm_node_gyp = None;
            None
        }
        None if now.saturating_sub(entry.ts_secs) <= NEGATIVE_TTL_SECS => Some(None),
        None => {
            entry.bundled_npm_node_gyp_checked = false;
            None
        }
    }
}

pub(crate) fn get_cached_bundled_npm_node_gyp() -> Option<Option<PathBuf>> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        check_bundled_npm_node_gyp_entry(&mut state.entry, now_unix_secs())
    })
}

pub(crate) fn store_bundled_npm_node_gyp(found: Option<&Path>) {
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        let next = found.map(Path::to_path_buf);
        if !state.entry.bundled_npm_node_gyp_checked || state.entry.bundled_npm_node_gyp != next {
            state.entry.bundled_npm_node_gyp_checked = true;
            state.entry.bundled_npm_node_gyp = next;
            state.entry.ts_secs = now_unix_secs();
            mark_dirty(state);
        }
    });
}

pub(crate) fn flush_if_dirty() {
    if !HAS_DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        if !state.dirty {
            return;
        }
        state.dirty = false;
        let payload = serialize_entry(&state.entry);
        write_cache_file_atomic(&state.key_path, &payload);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_probe_cache_positive_and_negative_ttls() {
        let dir = tempfile::tempdir().unwrap();
        let fake_node = dir.path().join("node.exe");
        let fake_gyp = dir.path().join("node-gyp.cmd");
        std::fs::write(&fake_node, b"stub-node").unwrap();
        std::fs::write(&fake_gyp, b"@echo off\r\n").unwrap();
        let (mtime_ns, len) = file_stamp(&fake_node).unwrap();

        let mut entry = ProbeEntry {
            ts_secs: 1_000,
            node_exe: Some(fake_node.clone()),
            node_mtime_ns: mtime_ns,
            node_len: len,
            standalone_node_gyp_checked: true,
            standalone_node_gyp: Some(fake_gyp.clone()),
            bundled_npm_node_gyp_checked: true,
            bundled_npm_node_gyp: None,
            ..Default::default()
        };

        // Within NEGATIVE_TTL_SECS and POSITIVE_PATH_TTL_SECS: both hit
        assert_eq!(
            check_bundled_npm_node_gyp_entry(&mut entry, 1_003),
            Some(None)
        );
        assert_eq!(
            check_standalone_node_gyp_entry(&mut entry, 1_003),
            Some(Some(fake_gyp.clone()))
        );
        assert_eq!(
            validate_node_in_entry_at(&mut entry, 1_003),
            Some(Some(fake_node.clone()))
        );

        // Beyond NEGATIVE_TTL_SECS: bundled_npm_node_gyp: None expires & resets checked flag
        assert_eq!(check_bundled_npm_node_gyp_entry(&mut entry, 1_010), None);
        assert!(!entry.bundled_npm_node_gyp_checked);

        // Positive PATH hits still valid inside POSITIVE_PATH_TTL_SECS
        assert_eq!(
            check_standalone_node_gyp_entry(&mut entry, 1_050),
            Some(Some(fake_gyp))
        );
        assert_eq!(
            validate_node_in_entry_at(&mut entry, 1_050),
            Some(Some(fake_node))
        );

        // Beyond POSITIVE_PATH_TTL_SECS: positive PATH entries expire & invalidate
        assert_eq!(
            check_standalone_node_gyp_entry(&mut entry, 1_000 + POSITIVE_PATH_TTL_SECS + 1),
            None
        );
        assert!(!entry.standalone_node_gyp_checked);
        assert_eq!(
            validate_node_in_entry_at(&mut entry, 1_000 + POSITIVE_PATH_TTL_SECS + 1),
            None
        );
        assert!(entry.node_exe.is_none());
    }

    #[test]
    fn test_probe_cache_atomic_write_and_safe_read() {
        let dir = tempfile::tempdir().unwrap();
        let cache_file = dir.path().join("rnpm-probe-v1-test.dat");
        write_cache_file_atomic(&cache_file, "hello\nworld");
        assert_eq!(read_safe_cache_file(&cache_file).as_deref(), Some("hello\nworld"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&cache_file).unwrap();
            assert_eq!(meta.permissions().mode() & 0o077, 0);

            std::fs::set_permissions(&cache_file, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(read_safe_cache_file(&cache_file), None);

            let link = dir.path().join("symlink-probe.dat");
            std::os::unix::fs::symlink(&cache_file, &link).unwrap();
            assert_eq!(read_safe_cache_file(&link), None);
        }
    }
}
