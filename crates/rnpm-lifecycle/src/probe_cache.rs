use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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
fn is_safe_cache_file(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.is_file() && meta.uid() == unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn is_safe_cache_file(path: &Path) -> bool {
    path.is_file()
}

struct CacheState {
    key_path: PathBuf,
    entry: ProbeEntry,
    dirty: bool,
}

static STATE: OnceLock<Mutex<Option<CacheState>>> = OnceLock::new();

fn with_state<R>(f: impl FnOnce(&mut Option<CacheState>) -> R) -> R {
    let lock = STATE.get_or_init(|| {
        let loaded = current_env_key().map(|(path_var, pathext_var, key_path)| {
            let entry = if is_safe_cache_file(&key_path) {
                std::fs::read_to_string(&key_path)
                    .ok()
                    .and_then(|s| parse_entry(&s, &path_var, &pathext_var))
            } else {
                None
            }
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

fn validate_node_in_entry(entry: &mut ProbeEntry) -> Option<Option<PathBuf>> {
    let now = now_unix_secs();
    match &entry.node_exe {
        Some(p) => {
            if let Some((mtime_ns, len)) = file_stamp(p) {
                if mtime_ns == entry.node_mtime_ns && len == entry.node_len {
                    return Some(Some(p.clone()));
                }
            }
            // Node binary changed on disk -> invalidate node_version and bundled_npm_node_gyp.
            entry.node_exe = None;
            entry.node_version = None;
            entry.bundled_npm_node_gyp_checked = false;
            entry.bundled_npm_node_gyp = None;
            None
        }
        None => {
            if entry.node_version.is_none() && entry.ts_secs > 0 && now.saturating_sub(entry.ts_secs) <= 2
            {
                // Negative cache is only valid briefly.
                None
            } else {
                None
            }
        }
    }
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
                    state.dirty = true;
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
            state.dirty = true;
        }
    });
}

pub(crate) fn get_cached_standalone_node_gyp() -> Option<Option<PathBuf>> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        if !state.entry.standalone_node_gyp_checked {
            return None;
        }
        if let Some(ref p) = state.entry.standalone_node_gyp {
            if p.is_file() {
                return Some(Some(p.clone()));
            }
            state.entry.standalone_node_gyp_checked = false;
            state.entry.standalone_node_gyp = None;
            return None;
        }
        let now = now_unix_secs();
        if now.saturating_sub(state.entry.ts_secs) <= 5 {
            Some(None)
        } else {
            None
        }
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
            state.dirty = true;
        }
    });
}

pub(crate) fn get_cached_bundled_npm_node_gyp() -> Option<Option<PathBuf>> {
    with_state(|opt| {
        let state = opt.as_mut()?;
        // Tied to node_exe validity; validate node_exe first.
        let _ = validate_node_in_entry(&mut state.entry)?;
        if !state.entry.bundled_npm_node_gyp_checked {
            return None;
        }
        match &state.entry.bundled_npm_node_gyp {
            Some(p) if p.is_file() => Some(Some(p.clone())),
            Some(_) => {
                state.entry.bundled_npm_node_gyp_checked = false;
                state.entry.bundled_npm_node_gyp = None;
                None
            }
            None => Some(None),
        }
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
            state.dirty = true;
        }
    });
}

pub(crate) fn flush_if_dirty() {
    with_state(|opt| {
        let Some(state) = opt.as_mut() else {
            return;
        };
        if !state.dirty {
            return;
        }
        state.dirty = false;
        let payload = serialize_entry(&state.entry);
        let Some(parent) = state.key_path.parent() else {
            return;
        };
        let file_name = state
            .key_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("rnpm-probe.dat");
        let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, payload).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }
            if std::fs::rename(&tmp, &state.key_path).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    });
}
