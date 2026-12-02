use anyhow::{anyhow, Context, Result};
use data_encoding::HEXLOWER;
use rnpm_cache::{PackStore, PackagePack};
use rnpm_config::Config;
use rnpm_core::manifest::Manifest;
use rnpm_core::workspace::discover_workspaces_from_manifest;
use rnpm_lockfile::LockfileV3;
use rnpm_solver::Platform;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tracing::{debug, warn};

use crate::linked::InstallStrategy;
use crate::InstallOptions;

/// On Windows and macOS, confirms a case-folded directory match actually resolves via the OS
/// filesystem to the selected candidate directory without following symlinks/junctions.
/// Prevents certifying the wrong entry on case-sensitive APFS or per-directory case-sensitive NTFS.
#[cfg(any(windows, target_os = "macos"))]
fn case_folded_path_resolves_to(
    project_dir: &Path,
    requested_rel: &str,
    candidate_path: &Path,
) -> bool {
    let requested_path = project_dir.join(requested_rel);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(req_meta) = std::fs::symlink_metadata(&requested_path) else {
            return false;
        };
        let Ok(cand_meta) = std::fs::symlink_metadata(candidate_path) else {
            return false;
        };
        req_meta.dev() == cand_meta.dev() && req_meta.ino() == cand_meta.ino()
    }
    #[cfg(windows)]
    {
        fn win_file_id_no_follow(path: &Path) -> Option<(u32, u32, u32)> {
            use std::os::windows::ffi::OsStrExt;
            #[repr(C)]
            #[allow(non_snake_case, clippy::upper_case_acronyms)]
            struct FILETIME {
                dwLowDateTime: u32,
                dwHighDateTime: u32,
            }
            #[repr(C)]
            #[allow(non_snake_case)]
            struct BY_HANDLE_FILE_INFORMATION {
                dwFileAttributes: u32,
                ftCreationTime: FILETIME,
                ftLastAccessTime: FILETIME,
                ftLastWriteTime: FILETIME,
                dwVolumeSerialNumber: u32,
                nFileSizeHigh: u32,
                nFileSizeLow: u32,
                nNumberOfLinks: u32,
                nFileIndexHigh: u32,
                nFileIndexLow: u32,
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
                fn GetFileInformationByHandle(
                    hFile: *mut std::ffi::c_void,
                    lpFileInformation: *mut BY_HANDLE_FILE_INFORMATION,
                ) -> i32;
                fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
            }
            const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;
            const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
            const OPEN_EXISTING: u32 = 3;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

            let verbatim = rnpm_fs::to_verbatim_path(path);
            let wide: Vec<u16> = verbatim
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    0,
                    FILE_SHARE_ALL,
                    std::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return None;
            }
            let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
            let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
            unsafe { CloseHandle(handle) };
            if ok == 0 {
                return None;
            }
            let info = unsafe { info.assume_init() };
            Some((
                info.dwVolumeSerialNumber,
                info.nFileIndexHigh,
                info.nFileIndexLow,
            ))
        }

        let Some(req_id) = win_file_id_no_follow(&requested_path) else {
            return false;
        };
        let Some(cand_id) = win_file_id_no_follow(candidate_path) else {
            return false;
        };
        req_id == cand_id
    }
}

/// Calculate deterministic fingerprint hash of all install inputs:
/// - Root `package.json`
/// - Workspace manifests if in monorepo
/// - Lockfile (`package-lock.json` or `npm-shrinkwrap.json`)
/// - `.npmrc` settings
/// - Resolution-impacting CLI / install options (install strategy, omit/include, target platform, workspaces)
pub use compute_project_fingerprint as compute_input_fingerprint;

pub fn compute_project_fingerprint(project_dir: &Path, options: &InstallOptions) -> Result<String> {
    compute_project_fingerprint_with_inputs(project_dir, options, None, None)
}

pub(crate) fn compute_project_fingerprint_with_inputs(
    project_dir: &Path,
    options: &InstallOptions,
    preloaded_pkg_json: Option<(&[u8], &Manifest)>,
    preloaded_lockfile: Option<(&Path, &[u8])>,
) -> Result<String> {
    let owned_pkg_json: Vec<u8>;
    let owned_manifest: Manifest;
    let (pkg_json_bytes, manifest): (&[u8], &Manifest) = match preloaded_pkg_json {
        Some((bytes, m)) => (bytes, m),
        None => {
            let manifest_path = project_dir.join("package.json");
            owned_pkg_json = match std::fs::read(&manifest_path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(anyhow!(
                        "package.json not found in {}",
                        project_dir.display()
                    ));
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("Failed to read {}", manifest_path.display()));
                }
            };
            owned_manifest = Manifest::from_slice_readonly(&owned_pkg_json)
                .context("Failed to parse project package.json")?;
            (&owned_pkg_json, &owned_manifest)
        }
    };

    let mut hasher = Sha256::new();

    // 1. Root package.json content
    hasher.update(b"manifest:package.json:\n");
    hasher.update(pkg_json_bytes);

    // 2. Monorepo workspace manifests (if any)
    let mut workspace_members =
        discover_workspaces_from_manifest(project_dir, manifest).unwrap_or_default();
    workspace_members.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    for member in &workspace_members {
        let member_pkg_json = member.path.join("package.json");
        if let Ok(bytes) = std::fs::read(&member_pkg_json) {
            hasher
                .update(format!("\nworkspace:{}:package.json:\n", member.relative_path).as_bytes());
            hasher.update(&bytes);
        }
        let member_npmrc = member.path.join(".npmrc");
        if let Ok(bytes) = std::fs::read(&member_npmrc) {
            hasher.update(format!("\nworkspace:{}:.npmrc:\n", member.relative_path).as_bytes());
            hasher.update(&bytes);
        }
    }

    // 3. Lockfile: npm-shrinkwrap.json takes precedence over package-lock.json in npm
    let shrinkwrap_path = project_dir.join("npm-shrinkwrap.json");
    let lockfile_path = project_dir.join("package-lock.json");
    let mut lockfile_version_num: Option<u32> = None;
    let mut lockfile_bytes_owned: Option<Vec<u8>> = None;
    let lockfile_bytes_ref: Option<&[u8]> = if let Some((pre_path, pre_bytes)) = preloaded_lockfile {
        if pre_path == shrinkwrap_path {
            hasher.update(b"\nlockfile:npm-shrinkwrap.json:\n");
            hasher.update(pre_bytes);
            Some(pre_bytes)
        } else if pre_path == lockfile_path && !shrinkwrap_path.is_file() {
            hasher.update(b"\nlockfile:package-lock.json:\n");
            hasher.update(pre_bytes);
            Some(pre_bytes)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(bytes) = lockfile_bytes_ref {
        lockfile_version_num = std::str::from_utf8(bytes)
            .ok()
            .and_then(crate::detect_lockfile_version);
    } else {
        match std::fs::read(&shrinkwrap_path) {
            Ok(bytes) => {
                hasher.update(b"\nlockfile:npm-shrinkwrap.json:\n");
                hasher.update(&bytes);
                lockfile_bytes_owned = Some(bytes);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::read(&lockfile_path) {
                    Ok(bytes) => {
                        hasher.update(b"\nlockfile:package-lock.json:\n");
                        hasher.update(&bytes);
                        lockfile_bytes_owned = Some(bytes);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        hasher.update(b"\nlockfile:none\n");
                    }
                    Err(_) => {
                        hasher.update(b"\nlockfile:package-lock.json:unreadable\n");
                    }
                }
            }
            Err(_) => {
                hasher.update(b"\nlockfile:npm-shrinkwrap.json:unreadable\n");
            }
        }
        if let Some(ref bytes) = lockfile_bytes_owned {
            lockfile_version_num = std::str::from_utf8(bytes)
                .ok()
                .and_then(crate::detect_lockfile_version);
        }
    }

    // 4. .npmrc configuration & registry settings + 5. Options impacting resolution and tree structure
    hash_config_and_options(&mut hasher, project_dir, options, lockfile_version_num);

    let digest = hasher.finalize();
    Ok(HEXLOWER.encode(&digest))
}

fn hash_config_and_options(
    hasher: &mut Sha256,
    project_dir: &Path,
    options: &InstallOptions,
    lockfile_version_num: Option<u32>,
) {
    let mut rc_file_cache: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::with_capacity(8);
    hash_config_and_options_with_rc_cache(
        hasher,
        project_dir,
        options,
        lockfile_version_num,
        &mut rc_file_cache,
    );
}

fn hash_config_and_options_with_rc_cache(
    hasher: &mut Sha256,
    project_dir: &Path,
    options: &InstallOptions,
    lockfile_version_num: Option<u32>,
    rc_file_cache: &mut HashMap<PathBuf, Option<Vec<u8>>>,
) {
    // 4. .npmrc configuration & registry settings
    let config: std::borrow::Cow<'_, Config> = if let Some(ref c) = options.config_override {
        std::borrow::Cow::Borrowed(c)
    } else {
        let mut config_opts = rnpm_config::ConfigOptions::new().project_dir(project_dir);
        if let Some(userconfig) = rnpm_config::get_process_userconfig() {
            config_opts = config_opts.userconfig(userconfig);
        }
        if let Some(globalconfig) = rnpm_config::get_process_globalconfig() {
            config_opts = config_opts.globalconfig(globalconfig);
        }
        if let Some(cli_overrides) = rnpm_config::get_process_cli_overrides() {
            config_opts = config_opts.cli_overrides(cli_overrides);
        }
        if let Some(ref reg) = options.registry_url {
            config_opts = config_opts.with_cli("registry", reg.clone());
        }
        let ws_root = rnpm_config::find_workspace_root(project_dir);
        if let Some(ref ws) = ws_root {
            config_opts = config_opts.workspace_root(ws.as_path());
        }
        std::borrow::Cow::Owned(
            Config::load_with_options(config_opts)
                .or_else(|_| Config::load(Some(project_dir)))
                .unwrap_or_default(),
        )
    };
    hasher.update(format!("\nnpmrc:registry:{}\n", config.npmrc.registry).as_bytes());
    let mut sorted_scoped: Vec<_> = config.npmrc.scoped_registries.iter().collect();
    sorted_scoped.sort_by_key(|(k, _)| *k);
    for (scope, url) in sorted_scoped {
        hasher.update(format!("npmrc:scoped:{scope}={url}\n").as_bytes());
    }
    let mut sorted_settings: Vec<_> = config.npmrc.settings.iter().collect();
    sorted_settings.sort_by_key(|(k, _)| *k);
    for (k, v) in sorted_settings {
        hasher.update(format!("npmrc:setting:{k}={v}\n").as_bytes());
    }

    // Hash raw configuration file sources from loaded layers (project, workspace, user, global, builtin),
    // deduplicating file reads when process configs or project/workspace .npmrc match layer paths.
    fn read_rc_cached<'a>(
        cache: &'a mut HashMap<PathBuf, Option<Vec<u8>>>,
        path: &Path,
    ) -> Option<&'a [u8]> {
        if !cache.contains_key(path) {
            cache.insert(path.to_path_buf(), std::fs::read(path).ok());
        }
        cache.get(path).and_then(|o| o.as_deref())
    }

    for layer in &config.layers {
        if let Some(ref src) = layer.source {
            if let Some(bytes) = read_rc_cached(rc_file_cache, src) {
                hasher.update(
                    format!("\nconfig_layer:{}:{}:\n", layer.name, src.display()).as_bytes(),
                );
                hasher.update(bytes);
            }
        }
    }

    // Process-level userconfig, globalconfig, and CLI overrides
    if let Some(user_cfg) = rnpm_config::get_process_userconfig() {
        hasher.update(format!("\nprocess_userconfig:{:?}:\n", user_cfg).as_bytes());
        if let Some(bytes) = read_rc_cached(rc_file_cache, &user_cfg) {
            hasher.update(b"userconfig_bytes:\n");
            hasher.update(bytes);
        }
    }
    if let Some(global_cfg) = rnpm_config::get_process_globalconfig() {
        hasher.update(format!("\nprocess_globalconfig:{:?}:\n", global_cfg).as_bytes());
        if let Some(bytes) = read_rc_cached(rc_file_cache, &global_cfg) {
            hasher.update(b"globalconfig_bytes:\n");
            hasher.update(bytes);
        }
    }
    if let Some(cli_map) = rnpm_config::get_process_cli_overrides() {
        for (k, v) in cli_map {
            hasher.update(format!("\nprocess_cli_override:{k}={v}\n").as_bytes());
        }
    }

    let project_npmrc = project_dir.join(".npmrc");
    if let Some(bytes) = read_rc_cached(rc_file_cache, &project_npmrc) {
        hasher.update(b"\nproject_npmrc_bytes:\n");
        hasher.update(bytes);
    }

    let ws_npmrc_opt = if let Some(ref cfg) = options.config_override {
        cfg.layers
            .iter()
            .find(|l| l.name == "workspace")
            .and_then(|l| l.source.clone())
    } else {
        rnpm_config::find_workspace_root(project_dir).map(|ws_root| ws_root.join(".npmrc"))
    };
    if let Some(ws_npmrc) = ws_npmrc_opt {
        if let Some(bytes) = read_rc_cached(rc_file_cache, &ws_npmrc) {
            hasher.update(b"\nworkspace_root_npmrc_bytes:\n");
            hasher.update(bytes);
        }
    }

    // 5. Options impacting resolution and tree structure
    let target_platform = options.platform();
    let mut sorted_include = options.include.clone();
    sorted_include.sort();
    let mut sorted_workspace = options.workspace.clone();
    sorted_workspace.sort();
    let mut sorted_min_release_age_exclude = options.min_release_age_exclude.clone();
    sorted_min_release_age_exclude.sort();

    let effective_lock_ver = if let Some(v) = options.lockfile_version {
        v
    } else if let Some(v) = lockfile_version_num {
        if v == 2 { 2 } else { 3 }
    } else {
        3
    };

    hasher.update(
        format!(
            "\noptions:install_strategy={:?}:omit_dev={}:omit_opt={}:omit_peer={}:legacy_peer={}:strict_peer={}:global={}:os={:?}:cpu={:?}:libc={:?}:target_os={}:target_cpu={}:target_libc={:?}:lock_ver={}:include={:?}:workspaces={}:workspace_root={}:workspace={:?}:bin_links={}:force={}:ignore_scripts={}:offline={}:prefer_offline={}:prefer_online={}:prefer_dedupe={}:install_links={}:package_lock_only={}:pkg_lock={}:no_pkg_lock={}:registry_url={:?}:before={:?}:release_age_ex={:?}:store_dir={:?}:strict_sandbox={}:foreground_scripts={}:source_policy={:?}:force_non_root={}:config_override={}\n",
            options.install_strategy,
            options.omit_dev,
            options.omit_optional,
            options.omit_peer,
            options.legacy_peer_deps,
            options.strict_peer_deps,
            options.is_global,
            options.os,
            options.cpu,
            options.libc,
            target_platform.os,
            target_platform.cpu,
            target_platform.libc,
            effective_lock_ver,
            sorted_include,
            options.workspaces,
            options.workspace_root,
            sorted_workspace,
            options.bin_links,
            options.force,
            options.ignore_scripts,
            options.offline,
            options.prefer_offline,
            options.prefer_online,
            options.prefer_dedupe,
            options.install_links,
            options.package_lock_only,
            options.package_lock,
            options.no_package_lock,
            options.registry_url,
            options.before_cutoff,
            sorted_min_release_age_exclude,
            options.store_dir,
            options.strict_sandbox,
            options.foreground_scripts,
            options.source_policy_override,
            options.force_non_root_policy,
            options.config_override.is_some(),
        )
        .as_bytes(),
    );
}

/// Validate hidden lockfile (`node_modules/.package-lock.json`).
///
/// Applies npm's trust rule:
/// The hidden lockfile is valid when it exists AND its mtime is at least as new as
/// the root `node_modules` directory, any scope directory, and every active package
/// folder on disk.
///
/// Packages that were skipped for the current platform (e.g. optional packages
/// with incompatible os/cpu/libc) or omitted via `--omit` are not required to exist
/// on disk.
///
/// In linked mode (`--install-strategy=linked`), transitive packages live in the
/// global store, so only top-level direct packages exist in `project_dir/node_modules`
/// as directory junctions.
pub fn validate_hidden_lockfile(project_dir: &Path, options: Option<&InstallOptions>) -> bool {
    validate_hidden_lockfile_loaded(project_dir, options).is_some()
}

pub(crate) fn validate_hidden_lockfile_loaded(
    project_dir: &Path,
    options: Option<&InstallOptions>,
) -> Option<(LockfileV3, Option<Manifest>)> {
    validate_hidden_lockfile_loaded_with_root(project_dir, options, None)
}

pub(crate) fn validate_hidden_lockfile_loaded_with_root(
    project_dir: &Path,
    options: Option<&InstallOptions>,
    preloaded_root: Option<(&[u8], &Manifest)>,
) -> Option<(LockfileV3, Option<Manifest>)> {
    validate_hidden_lockfile_loaded_inner(project_dir, options, preloaded_root, true)
}

/// Validates that `node_modules/.package-lock.json` still matches the files and
/// junctions on disk without invalidating it just because `package.json` or
/// `package-lock.json` was edited since the last install. Used as the actual
/// tree baseline for `diff_trees` and `reify_report`.
pub(crate) fn validate_hidden_lockfile_actual_tree(
    project_dir: &Path,
    options: Option<&InstallOptions>,
) -> Option<LockfileV3> {
    validate_hidden_lockfile_loaded_inner(project_dir, options, None, false).map(|(l, _)| l)
}

fn validate_hidden_lockfile_loaded_inner(
    project_dir: &Path,
    options: Option<&InstallOptions>,
    preloaded_root: Option<(&[u8], &Manifest)>,
    check_root_inputs: bool,
) -> Option<(LockfileV3, Option<Manifest>)> {
    let node_modules = project_dir.join("node_modules");
    if !node_modules.is_dir() {
        debug!("Hidden lockfile invalid: node_modules directory does not exist");
        return None;
    }

    let hidden_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    let hidden_meta = match std::fs::symlink_metadata(&hidden_path) {
        Ok(m) => m,
        Err(_) => {
            debug!(
                "Hidden lockfile does not exist at {}",
                hidden_path.display()
            );
            return None;
        }
    };
    let hidden_mtime = match hidden_meta.modified() {
        Ok(t) => t,
        Err(_) => return None,
    };

    // Check modification time of root node_modules directory:
    // If files or folders were added or removed directly in node_modules after the
    // hidden lockfile was written, node_modules mtime will be newer than hidden_mtime.
    if let Ok(nm_meta) = std::fs::symlink_metadata(&node_modules) {
        if let Ok(nm_mtime) = nm_meta.modified() {
            if nm_mtime > hidden_mtime {
                debug!(
                    "Hidden lockfile invalid: node_modules directory mtime ({:?}) is newer than hidden lockfile ({:?})",
                    nm_mtime, hidden_mtime
                );
                return None;
            }
        }
    }

    // Check modification time of root package-lock.json or npm-shrinkwrap.json if present
    if check_root_inputs {
        let lockfile_path = project_dir.join("package-lock.json");
        if let Ok(meta) = std::fs::symlink_metadata(&lockfile_path) {
            if let Ok(mtime) = meta.modified() {
                if mtime > hidden_mtime {
                    debug!(
                        "Hidden lockfile invalid: package-lock.json mtime ({:?}) is newer than hidden lockfile ({:?})",
                        mtime, hidden_mtime
                    );
                    return None;
                }
            }
        }
        let shrinkwrap_path = project_dir.join("npm-shrinkwrap.json");
        if let Ok(meta) = std::fs::symlink_metadata(&shrinkwrap_path) {
            if let Ok(mtime) = meta.modified() {
                if mtime > hidden_mtime {
                    debug!(
                        "Hidden lockfile invalid: npm-shrinkwrap.json mtime ({:?}) is newer than hidden lockfile ({:?})",
                        mtime, hidden_mtime
                    );
                    return None;
                }
            }
        }
    }

    // Load lockfile using zero-DOM read-only loader (avoids Value allocations and raw_value cloning)
    let lockfile = match LockfileV3::from_file_readonly(&hidden_path) {
        Ok(l) => l,
        Err(_) => {
            debug!("Hidden lockfile is not valid JSON / LockfileV3");
            return None;
        }
    };

    // Resolve target platform and filtering flags
    let platform = options
        .map(|o| o.platform())
        .unwrap_or_else(Platform::current);

    let omit_dev = options.map(|o| o.omit_dev && !o.include.iter().any(|i| i == "dev")).unwrap_or(false);
    let omit_optional = options.map(|o| o.omit_optional && !o.include.iter().any(|i| i == "optional")).unwrap_or(false);
    let omit_peer = options.map(|o| o.omit_peer && !o.include.iter().any(|i| i == "peer")).unwrap_or(false);

    // Platform-skipped lockfile packages (incompatible optional packages and their descendants)
    let platform_skipped = crate::lockfile_platform_skipped_packages(&lockfile, &platform);

    // Verify root package.json if present on disk (skipped when validating actual disk tree only)
    let (root_manifest, root_may_have_overrides) = if !check_root_inputs {
        (None, false)
    } else {
        let pkg_json_path = project_dir.join("package.json");
        if let Some((bytes, pre_manifest)) = preloaded_root {
            if let Ok(meta) = std::fs::symlink_metadata(&pkg_json_path) {
                if let Ok(mtime) = meta.modified() {
                    if mtime > hidden_mtime {
                        debug!(
                            "Hidden lockfile invalid: package.json mtime ({:?}) is newer than hidden lockfile ({:?})",
                            mtime, hidden_mtime
                        );
                        return None;
                    }
                }
            }
            let has_overrides = bytes.windows(9).any(|w| w == b"overrides");
            (Some(pre_manifest.clone()), has_overrides)
        } else {
            match std::fs::read(&pkg_json_path) {
                Ok(bytes) => {
                    if let Ok(meta) = std::fs::symlink_metadata(&pkg_json_path) {
                        if let Ok(mtime) = meta.modified() {
                            if mtime > hidden_mtime {
                                debug!(
                                    "Hidden lockfile invalid: package.json mtime ({:?}) is newer than hidden lockfile ({:?})",
                                    mtime, hidden_mtime
                                );
                                return None;
                            }
                        }
                    }
                    let has_overrides = bytes.windows(9).any(|w| w == b"overrides");
                    (Manifest::from_slice_readonly(&bytes).ok(), has_overrides)
                }
                Err(_) => (None, false),
            }
        }
    };

    if let (Some(manifest), Some(root_pkg)) = (&root_manifest, lockfile.packages.get("")) {
        if let Some(lock_deps) = &root_pkg.dependencies {
            for (name, spec) in &manifest.dependencies {
                if manifest.optional_dependencies.contains_key(name) {
                    continue;
                }
                if lock_deps.get(name) != Some(spec) {
                    debug!(
                        "Hidden lockfile invalid: dependency '{}' spec mismatch between package.json ({:?}) and hidden lockfile ({:?})",
                        name, Some(spec), lock_deps.get(name)
                    );
                    return None;
                }
            }
            for name in lock_deps.keys() {
                if !manifest.dependencies.contains_key(name)
                    && !manifest.optional_dependencies.contains_key(name)
                {
                    debug!(
                        "Hidden lockfile invalid: dependency '{}' in hidden lockfile removed from package.json",
                        name
                    );
                    return None;
                }
            }
        } else if !manifest.dependencies.is_empty() {
            debug!("Hidden lockfile invalid: package.json has dependencies but hidden lockfile has none");
            return None;
        }

        if !omit_dev {
            if let Some(lock_dev) = &root_pkg.dev_dependencies {
                for (name, spec) in &manifest.dev_dependencies {
                    if lock_dev.get(name) != Some(spec) {
                        debug!(
                            "Hidden lockfile invalid: devDependency '{}' spec mismatch between package.json ({:?}) and hidden lockfile ({:?})",
                            name, Some(spec), lock_dev.get(name)
                        );
                        return None;
                    }
                }
                for name in lock_dev.keys() {
                    if !manifest.dev_dependencies.contains_key(name) {
                        debug!(
                            "Hidden lockfile invalid: devDependency '{}' in hidden lockfile removed from package.json",
                            name
                        );
                        return None;
                    }
                }
            } else if !manifest.dev_dependencies.is_empty() {
                debug!("Hidden lockfile invalid: package.json has devDependencies but hidden lockfile has none");
                return None;
            }
        }

        if !omit_optional {
            if let Some(lock_opt) = &root_pkg.optional_dependencies {
                for (name, spec) in &manifest.optional_dependencies {
                    if lock_opt.get(name) != Some(spec) {
                        debug!(
                            "Hidden lockfile invalid: optionalDependency '{}' spec mismatch between package.json ({:?}) and hidden lockfile ({:?})",
                            name, Some(spec), lock_opt.get(name)
                        );
                        return None;
                    }
                }
                for name in lock_opt.keys() {
                    if !manifest.optional_dependencies.contains_key(name) {
                        debug!(
                            "Hidden lockfile invalid: optionalDependency '{}' in hidden lockfile removed from package.json",
                            name
                        );
                        return None;
                    }
                }
            } else if !manifest.optional_dependencies.is_empty() {
                debug!("Hidden lockfile invalid: package.json has optionalDependencies but hidden lockfile has none");
                return None;
            }
        }
    }

    // Direct top-level packages declared on root
    let mut direct_top_level_deps: HashSet<String> = HashSet::new();
    let mut optional_or_opt_peer_direct_deps: HashSet<String> = HashSet::new();
    if let Some(root_pkg) = lockfile.packages.get("") {
        if let Some(deps) = &root_pkg.dependencies {
            for name in deps.keys() {
                if root_pkg
                    .optional_dependencies
                    .as_ref()
                    .is_some_and(|od| od.contains_key(name))
                {
                    continue;
                }
                direct_top_level_deps.insert(format!("node_modules/{name}"));
            }
        }
        if !omit_dev {
            if let Some(dev_deps) = &root_pkg.dev_dependencies {
                for name in dev_deps.keys() {
                    direct_top_level_deps.insert(format!("node_modules/{name}"));
                }
            }
        }
        if !omit_optional {
            if let Some(opt_deps) = &root_pkg.optional_dependencies {
                for name in opt_deps.keys() {
                    let key = format!("node_modules/{name}");
                    direct_top_level_deps.insert(key.clone());
                    optional_or_opt_peer_direct_deps.insert(key);
                }
            }
        }
        if !omit_peer {
            if let Some(peer_deps) = &root_pkg.peer_dependencies {
                for name in peer_deps.keys() {
                    let is_opt_peer = root_pkg
                        .peer_dependencies_meta
                        .as_ref()
                        .and_then(|m| m.get(name))
                        .and_then(|pm| pm.get("optional"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if !is_opt_peer || !omit_optional {
                        let key = format!("node_modules/{name}");
                        direct_top_level_deps.insert(key.clone());
                        if is_opt_peer {
                            optional_or_opt_peer_direct_deps.insert(key);
                        }
                    }
                }
            }
        }
    } else if let Some(manifest) = &root_manifest {
        let check_direct_spec = |key: &str, name: &str, spec: &str| -> bool {
            if root_may_have_overrides || platform_skipped.contains(key) {
                return true;
            }
            let Some(pkg) = lockfile.packages.get(key) else {
                return true;
            };
            if pkg.link == Some(true) || pkg.name.as_deref().is_some_and(|n| n != name) {
                return true;
            }
            let Some(ver_str) = pkg.version.as_deref() else {
                return true;
            };
            if let (Ok(range), Ok(ver)) = (
                rnpm_core::semver::Range::parse(spec),
                rnpm_core::semver::Version::parse(ver_str),
            ) {
                if !range.satisfies(&ver) {
                    debug!(
                        "Hidden lockfile invalid: installed {}@{} does not satisfy package.json spec '{}'",
                        name, ver_str, spec
                    );
                    return false;
                }
            }
            true
        };

        for (name, spec) in &manifest.dependencies {
            if manifest.optional_dependencies.contains_key(name) {
                continue;
            }
            let key = format!("node_modules/{name}");
            if !check_direct_spec(&key, name, spec) {
                return None;
            }
            direct_top_level_deps.insert(key);
        }
        if !omit_dev {
            for (name, spec) in &manifest.dev_dependencies {
                let key = format!("node_modules/{name}");
                if !check_direct_spec(&key, name, spec) {
                    return None;
                }
                direct_top_level_deps.insert(key);
            }
        }
        if !omit_optional {
            for (name, spec) in &manifest.optional_dependencies {
                let key = format!("node_modules/{name}");
                if !check_direct_spec(&key, name, spec) {
                    return None;
                }
                direct_top_level_deps.insert(key.clone());
                optional_or_opt_peer_direct_deps.insert(key);
            }
        }
        if !omit_peer {
            for name in manifest.peer_dependencies.keys() {
                let is_opt_peer = manifest.peer_dependencies_meta.get(name).map(|pm| pm.optional).unwrap_or(false);
                if !is_opt_peer || !omit_optional {
                    let key = format!("node_modules/{name}");
                    direct_top_level_deps.insert(key.clone());
                    if is_opt_peer {
                        optional_or_opt_peer_direct_deps.insert(key);
                    }
                }
            }
        }
    }

    struct DiskEntry {
        path: PathBuf,
        is_symlink: bool,
    }

    let mut disk_packages: HashMap<String, DiskEntry> = HashMap::with_capacity(lockfile.packages.len());

    let mut detected_junction = false;

    // Fast directory scan: populate entries for top-level and scoped package directories in node_modules,
    // and verify scope directory modification times. Non-directory files are ignored.
    let nm_entries = match std::fs::read_dir(&node_modules) {
        Ok(e) => e,
        Err(_) => return None,
    };

    for entry in nm_entries.flatten() {
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let is_symlink = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &file_type);
        if is_symlink {
            detected_junction = true;
        }

        if name_str.starts_with('@') {
            // Check scope directory mtime:
            // If a package was added to or removed from @scope, scope directory mtime is updated
            if let Ok(meta) = entry.metadata() {
                if let Ok(mtime) = meta.modified() {
                    if mtime > hidden_mtime {
                        debug!(
                            "Hidden lockfile invalid: scope directory '{}' mtime ({:?}) is newer than hidden lockfile ({:?})",
                            name_str, mtime, hidden_mtime
                        );
                        return None;
                    }
                }
            }
            if let Ok(scoped_entries) = std::fs::read_dir(entry.path()) {
                for scoped_entry in scoped_entries.flatten() {
                    let sub_name = scoped_entry.file_name();
                    let sub_str = sub_name.to_string_lossy();
                    if sub_str.starts_with('.') {
                        continue;
                    }
                    let Ok(sub_type) = scoped_entry.file_type() else {
                        continue;
                    };
                    let sub_is_symlink =
                        rnpm_fs::is_dir_entry_reparse_or_symlink(&scoped_entry, &sub_type);
                    if sub_is_symlink {
                        detected_junction = true;
                    }
                    let is_sub_dir = sub_type.is_dir() || sub_is_symlink;
                    if !is_sub_dir {
                        continue;
                    }

                    let mtime = scoped_entry.metadata().ok().and_then(|m| m.modified().ok());
                    if let Some(m) = mtime {
                        if m > hidden_mtime {
                            debug!(
                                "Hidden lockfile invalid: package folder 'node_modules/{}/{}' mtime ({:?}) is newer than hidden lockfile ({:?})",
                                name_str, sub_str, m, hidden_mtime
                            );
                            return None;
                        }
                    }

                    let key = format!("node_modules/{}/{}", name_str, sub_str);
                    disk_packages.insert(key, DiskEntry {
                        path: scoped_entry.path(),
                        is_symlink: sub_is_symlink,
                    });
                }
            }
        } else {
            let is_dir = file_type.is_dir() || is_symlink;
            if !is_dir {
                continue;
            }

            let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
            if let Some(m) = mtime {
                if m > hidden_mtime {
                    debug!(
                        "Hidden lockfile invalid: package folder 'node_modules/{}' mtime ({:?}) is newer than hidden lockfile ({:?})",
                        name_str, m, hidden_mtime
                    );
                    return None;
                }
            }

            let key = format!("node_modules/{}", name_str);
            disk_packages.insert(key, DiskEntry {
                path: entry.path(),
                is_symlink,
            });
        }
    }

    let is_linked = options
        .map(|o| o.install_strategy == InstallStrategy::Linked)
        .unwrap_or(detected_junction);

    // Verify there are no extraneous package directories in node_modules
    let has_backslash_keys = lockfile.packages.keys().any(|k| k.contains('\\'));
    let normalized_lockfile_keys_owned: HashSet<String> = if has_backslash_keys {
        lockfile
            .packages
            .keys()
            .map(|k| k.replace('\\', "/"))
            .collect()
    } else {
        HashSet::new()
    };

    #[cfg(any(windows, target_os = "macos"))]
    let disk_packages_lower_cell: std::cell::OnceCell<HashMap<String, String>> =
        std::cell::OnceCell::new();
    #[cfg(any(windows, target_os = "macos"))]
    let get_disk_packages_lower = || {
        disk_packages_lower_cell.get_or_init(|| {
            disk_packages
                .keys()
                .map(|k| (k.to_ascii_lowercase(), k.clone()))
                .collect()
        })
    };

    #[cfg(any(windows, target_os = "macos"))]
    let normalized_lockfile_keys_lower_cell: std::cell::OnceCell<HashMap<String, Vec<String>>> =
        std::cell::OnceCell::new();
    #[cfg(any(windows, target_os = "macos"))]
    let get_normalized_lockfile_keys_lower = || {
        normalized_lockfile_keys_lower_cell.get_or_init(|| {
            let mut map: HashMap<String, Vec<String>> = HashMap::new();
            if has_backslash_keys {
                for k in &normalized_lockfile_keys_owned {
                    map.entry(k.to_ascii_lowercase())
                        .or_default()
                        .push(k.clone());
                }
            } else {
                for k in lockfile.packages.keys() {
                    map.entry(k.to_ascii_lowercase())
                        .or_default()
                        .push(k.clone());
                }
            }
            map
        })
    };

    for (key, entry) in &disk_packages {
        let is_known = if has_backslash_keys {
            normalized_lockfile_keys_owned.contains(key)
        } else {
            lockfile.packages.contains_key(key)
        };
        #[cfg(any(windows, target_os = "macos"))]
        let is_known = is_known
            || get_normalized_lockfile_keys_lower()
                .get(&key.to_ascii_lowercase())
                .is_some_and(|lock_keys| {
                    lock_keys
                        .iter()
                        .any(|lk| case_folded_path_resolves_to(project_dir, lk, &entry.path))
                });
        #[cfg(not(any(windows, target_os = "macos")))]
        let _ = entry;

        if !is_known {
            debug!(
                "Hidden lockfile invalid: extraneous directory '{}' found on disk",
                key
            );
            return None;
        }
    }

    // Verify all non-omitted, non-skipped direct dependencies exist in lockfile and on disk
    for dep_key in &direct_top_level_deps {
        let pkg_info = lockfile.packages.get(dep_key)
            .or_else(|| lockfile.packages.get(&dep_key.replace('/', "\\")));

        let on_disk = disk_packages.contains_key(dep_key);
        #[cfg(any(windows, target_os = "macos"))]
        let on_disk = on_disk
            || get_disk_packages_lower()
                .get(&dep_key.to_ascii_lowercase())
                .and_then(|k| disk_packages.get(k))
                .is_some_and(|entry| {
                    case_folded_path_resolves_to(project_dir, dep_key, &entry.path)
                });

        let Some(pkg_info) = pkg_info else {
            // Platform-skipped optional / optional-peer direct dependencies (e.g. fsevents on Windows/Linux)
            // are stripped from `node_modules/.package-lock.json` by `save_hidden` and are not on disk.
            if optional_or_opt_peer_direct_deps.contains(dep_key) && !on_disk {
                continue;
            }
            debug!(
                "Hidden lockfile invalid: declared direct dependency '{}' missing from hidden lockfile",
                dep_key
            );
            return None;
        };

        let is_platform_skipped = platform_skipped.contains(dep_key)
            || pkg_info.extra.get("skipped").and_then(|v| v.as_bool()).unwrap_or(false)
            || ((pkg_info.is_effective_optional() || pkg_info.is_peer_optional())
                && !platform.matches_with_libc(
                    pkg_info.os.as_deref(),
                    pkg_info.cpu.as_deref(),
                    pkg_info.libc.as_deref(),
                ));
        let dev_opt = pkg_info.dev_optional.unwrap_or(false);
        let is_dev = (pkg_info.is_dev() || pkg_info.dev.unwrap_or(false)) && !dev_opt;
        let is_opt = (pkg_info.is_effective_optional() || pkg_info.is_peer_optional()) && !dev_opt;
        let is_peer = pkg_info.peer.unwrap_or(false) || pkg_info.peer_optional.unwrap_or(false);
        let is_omitted = (omit_dev && is_dev)
            || (omit_optional && is_opt)
            || (omit_dev && omit_optional && dev_opt)
            || (omit_peer && is_peer);

        if is_platform_skipped || is_omitted {
            continue;
        }

        if !on_disk {
            debug!(
                "Hidden lockfile invalid: declared direct dependency '{}' missing on disk",
                dep_key
            );
            return None;
        }
    }

    struct PackageDiskCheck<'a> {
        folder_path: Cow<'a, Path>,
        is_link_or_junction: bool,
        check_mtime: Option<SystemTime>,
    }

    let mut checks: Vec<PackageDiskCheck> = Vec::with_capacity(lockfile.packages.len());
    let mut present_packages: HashSet<String> = HashSet::with_capacity(lockfile.packages.len());
    #[cfg(any(windows, target_os = "macos"))]
    let mut present_packages_lower: HashSet<String> = HashSet::with_capacity(lockfile.packages.len());

    // Verify every package folder listed in lockfile:
    // - If it exists on disk, its mtime must be <= hidden_mtime
    // - If it does not exist on disk, check if it was platform-skipped, omitted,
    //   or is a transitive package in linked mode (which lives in the store).
    for (pkg_key, pkg_info) in &lockfile.packages {
        if pkg_key.is_empty() {
            continue;
        }
        let normalized_key: Cow<str> = if pkg_key.contains('\\') {
            Cow::Owned(pkg_key.replace('\\', "/"))
        } else {
            Cow::Borrowed(pkg_key)
        };

        if !normalized_key.starts_with("node_modules/") && !normalized_key.contains("/node_modules/") {
            // Workspace member directory (e.g. "packages/a")
            let ws_folder = project_dir.join(normalized_key.as_ref());
            checks.push(PackageDiskCheck {
                folder_path: Cow::Owned(ws_folder),
                is_link_or_junction: false,
                check_mtime: None,
            });
            continue;
        }

        let is_platform_skipped = platform_skipped.contains(pkg_key)
            || pkg_info
                .extra
                .get("skipped")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || ((pkg_info.is_effective_optional() || pkg_info.is_peer_optional())
                && !platform.matches_with_libc(
                    pkg_info.os.as_deref(),
                    pkg_info.cpu.as_deref(),
                    pkg_info.libc.as_deref(),
                ));

        let is_dev_optional = pkg_info.dev_optional.unwrap_or(false);
        let is_dev = (pkg_info.is_dev() || pkg_info.dev.unwrap_or(false)) && !is_dev_optional;
        let is_optional = (pkg_info.is_effective_optional() || pkg_info.is_peer_optional()) && !is_dev_optional;
        let is_peer = pkg_info.peer.unwrap_or(false) || pkg_info.peer_optional.unwrap_or(false);

        let is_omitted = (omit_dev && is_dev)
            || (omit_optional && is_optional)
            || (omit_dev && omit_optional && is_dev_optional)
            || (omit_peer && is_peer);

        let is_top_level = direct_top_level_deps.contains(normalized_key.as_ref());
        let is_transitive_in_linked = is_linked && !is_top_level;

        let is_nested = normalized_key.contains("/node_modules/");
        let is_link = pkg_info.link == Some(true);

        if !is_nested {
            let disk_pkg = disk_packages.get(normalized_key.as_ref());
            #[cfg(any(windows, target_os = "macos"))]
            let disk_pkg = disk_pkg.or_else(|| {
                get_disk_packages_lower()
                    .get(&normalized_key.to_ascii_lowercase())
                    .and_then(|k| disk_packages.get(k))
                    .filter(|entry| {
                        case_folded_path_resolves_to(
                            project_dir,
                            normalized_key.as_ref(),
                            &entry.path,
                        )
                    })
            });

            if let Some(entry) = disk_pkg {
                if is_omitted {
                    debug!(
                        "Hidden lockfile invalid: package folder '{}' exists on disk but is omitted by options",
                        normalized_key
                    );
                    return None;
                }

                // In linked mode, top-level non-link packages MUST be junctions to the store
                if is_linked && is_top_level && !is_link && !entry.is_symlink {
                    debug!(
                        "Hidden lockfile invalid: top-level package '{}' is a directory instead of a junction in linked mode",
                        normalized_key
                    );
                    return None;
                }

                present_packages.insert(normalized_key.to_string());
                #[cfg(any(windows, target_os = "macos"))]
                present_packages_lower.insert(normalized_key.to_ascii_lowercase());

                checks.push(PackageDiskCheck {
                    folder_path: Cow::Borrowed(&entry.path),
                    is_link_or_junction: entry.is_symlink || is_link,
                    check_mtime: None,
                });
            } else {
                // Missing on disk
                if is_platform_skipped || is_omitted || is_transitive_in_linked {
                    continue;
                }
                debug!(
                    "Hidden lockfile invalid: package folder '{}' missing from disk",
                    normalized_key
                );
                return None;
            }
        } else {
            // Nested package
            let folder_path = project_dir.join(normalized_key.as_ref());
            let is_junction = rnpm_fs::is_junction(&folder_path).unwrap_or(false);
            let exists_on_disk = folder_path.exists() || is_junction;

            if exists_on_disk {
                if is_omitted {
                    debug!(
                        "Hidden lockfile invalid: nested package folder '{}' exists on disk but is omitted by options",
                        normalized_key
                    );
                    return None;
                }

                let folder_mtime = match std::fs::symlink_metadata(&folder_path) {
                    Ok(meta) => meta.modified().ok(),
                    Err(_) => return None,
                };

                present_packages.insert(normalized_key.to_string());
                #[cfg(any(windows, target_os = "macos"))]
                present_packages_lower.insert(normalized_key.to_ascii_lowercase());

                checks.push(PackageDiskCheck {
                    folder_path: Cow::Owned(folder_path),
                    is_link_or_junction: is_junction || is_link,
                    check_mtime: folder_mtime,
                });
            } else {
                if is_platform_skipped || is_omitted || is_transitive_in_linked {
                    continue;
                }
                debug!(
                    "Hidden lockfile invalid: nested package folder '{}' missing from disk",
                    normalized_key
                );
                return None;
            }
        }
    }

    // Execute package disk checks (package.json presence/length, junction target existence, mtime)
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let num_threads = checks.len().div_ceil(48).min(avail).min(4);

    if checks.len() <= 48 || num_threads <= 1 {
        for check in &checks {
            if check.is_link_or_junction && !check.folder_path.exists() {
                debug!(
                    "Hidden lockfile invalid: junction or link target for '{:?}' is missing on disk",
                    check.folder_path
                );
                return None;
            }
            if let Some(mtime) = check.check_mtime {
                if mtime > hidden_mtime {
                    debug!(
                        "Hidden lockfile invalid: package folder '{:?}' mtime ({:?}) is newer than hidden lockfile ({:?})",
                        check.folder_path, mtime, hidden_mtime
                    );
                    return None;
                }
            }
            let pkg_json = check.folder_path.join("package.json");
            let is_valid = match std::fs::metadata(&pkg_json) {
                Ok(m) => m.is_file() && m.len() > 0,
                Err(_) => false,
            };
            if !is_valid {
                debug!(
                    "Hidden lockfile invalid: package.json missing or 0 bytes in package folder '{:?}'",
                    check.folder_path
                );
                return None;
            }
        }
    } else {
        let chunk_size = checks.len().div_ceil(num_threads);
        let failed = std::sync::atomic::AtomicBool::new(false);

        std::thread::scope(|scope| {
            for chunk in checks.chunks(chunk_size) {
                let failed_ref = &failed;
                scope.spawn(move || {
                    for check in chunk {
                        if failed_ref.load(std::sync::atomic::Ordering::Relaxed) {
                            return;
                        }
                        if check.is_link_or_junction && !check.folder_path.exists() {
                            failed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            return;
                        }
                        if let Some(mtime) = check.check_mtime {
                            if mtime > hidden_mtime {
                                failed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                                return;
                            }
                        }
                        let pkg_json = check.folder_path.join("package.json");
                        let is_valid = match std::fs::metadata(&pkg_json) {
                            Ok(m) => m.is_file() && m.len() > 0,
                            Err(_) => false,
                        };
                        if !is_valid {
                            failed_ref.store(true, std::sync::atomic::Ordering::Relaxed);
                            return;
                        }
                    }
                });
            }
        });

        if failed.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
    }

    // Check bin shims when bin_links is active
    let check_bin_links = options.map(|o| o.bin_links).unwrap_or(true);
    if check_bin_links {
        let known_bins = build_known_bins_map(&lockfile);
        let bin_dir = node_modules.join(".bin");
        let mut bin_files = HashSet::new();
        let bin_dir_is_dir = bin_dir.is_dir();
        if bin_dir_is_dir {
            if let Ok(entries) = std::fs::read_dir(&bin_dir) {
                for entry in entries.flatten() {
                    let s = entry.file_name().to_string_lossy().to_string();
                    #[cfg(windows)]
                    bin_files.insert(s.to_ascii_lowercase());
                    #[cfg(not(windows))]
                    bin_files.insert(s);
                }
            }
        }

        let mut has_expected_bins = false;

        for (loc, bins) in &known_bins {
            let normalized: Cow<str> = if loc.contains('\\') {
                Cow::Owned(loc.replace('\\', "/"))
            } else {
                Cow::Borrowed(loc)
            };
            if !normalized.starts_with("node_modules/") && !normalized.contains("/node_modules/") {
                continue;
            }

            let exists_pkg = present_packages.contains(normalized.as_ref());
            #[cfg(any(windows, target_os = "macos"))]
            let exists_pkg = exists_pkg || present_packages_lower.contains(&normalized.to_ascii_lowercase());
            if !exists_pkg {
                continue;
            }

            if let Some(pkg_info) = lockfile.packages.get(loc) {
                let is_skipped = platform_skipped.contains(loc)
                    || pkg_info.extra.get("skipped").and_then(|v| v.as_bool()).unwrap_or(false)
                    || ((pkg_info.is_effective_optional() || pkg_info.is_peer_optional())
                        && !platform.matches_with_libc(
                            pkg_info.os.as_deref(),
                            pkg_info.cpu.as_deref(),
                            pkg_info.libc.as_deref(),
                        ));
                let dev_opt = pkg_info.dev_optional.unwrap_or(false);
                let is_dev = (pkg_info.is_dev() || pkg_info.dev.unwrap_or(false)) && !dev_opt;
                let is_opt = (pkg_info.is_effective_optional() || pkg_info.is_peer_optional()) && !dev_opt;
                let is_peer = pkg_info.peer.unwrap_or(false) || pkg_info.peer_optional.unwrap_or(false);
                let is_omitted = (omit_dev && is_dev)
                    || (omit_optional && is_opt)
                    || (omit_dev && omit_optional && dev_opt)
                    || (omit_peer && is_peer);
                if is_skipped || is_omitted {
                    continue;
                }
            }

            let is_top_level = direct_top_level_deps.contains(normalized.as_ref())
                || normalized
                    .strip_prefix("node_modules/")
                    .is_some_and(|rest| !rest.contains("/node_modules/"));
            if is_top_level {
                for (bin_name, _) in bins {
                    has_expected_bins = true;
                    #[cfg(windows)]
                    let bin_exists = {
                        let lower = bin_name.to_ascii_lowercase();
                        bin_files.contains(&format!("{lower}.cmd"))
                            || bin_files.contains(&lower)
                            || bin_files.contains(&format!("{lower}.ps1"))
                    };
                    #[cfg(not(windows))]
                    let bin_exists = bin_files.contains(bin_name);

                    if !bin_exists {
                        debug!(
                            "Hidden lockfile invalid: expected bin shim '{}' for '{}' is missing in {}",
                            bin_name,
                            normalized,
                            bin_dir.display()
                        );
                        return None;
                    }
                }
            }
        }

        if has_expected_bins && !bin_dir_is_dir {
            debug!("Hidden lockfile invalid: node_modules/.bin directory missing");
            return None;
        }
    }

    Some((lockfile, root_manifest))
}

/// Convenience helper for validating hidden lockfile with default or no explicit options.
pub fn validate_hidden_lockfile_simple(project_dir: &Path) -> bool {
    validate_hidden_lockfile(project_dir, None)
}

/// Loads package packs in parallel across workers without deep-cloning pack indices.
pub(crate) fn parallel_load_packs(
    pack_store: &Arc<PackStore>,
    loc_base_dir: &Path,
    packages_to_process: &[crate::link::CiPackage],
    verify_cas: bool,
) -> (Vec<(String, PathBuf, Arc<PackagePack>)>, bool) {
    let total_pkgs = packages_to_process.len();
    let num_workers = 16.min(total_pkgs);
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let load_failed = std::sync::atomic::AtomicBool::new(false);
    let pack_store = Arc::clone(pack_store);

    type LoadedPackItem = (usize, String, PathBuf, Arc<PackagePack>);
    let mut loaded_packs = Vec::with_capacity(total_pkgs);
    let load_success = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            handles.push(scope.spawn(|| -> Result<Vec<LoadedPackItem>, ()> {
                    let mut local = Vec::new();
                    while !load_failed.load(std::sync::atomic::Ordering::Relaxed) {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= total_pkgs {
                            break;
                        }
                        let (pkg_key, _, integrity_str, _, _, _) = &packages_to_process[idx];
                        let pkg_target = loc_base_dir.join(pkg_key);
                        match pack_store.get_package_pack_uncached(integrity_str, verify_cas) {
                            Ok(Some(pack)) => {
                                local.push((idx, pkg_key.clone(), pkg_target, pack));
                            }
                            Err(e) => {
                                warn!("get_package_pack_uncached failed for {pkg_key}: {e}. Falling back to standard pipeline.");
                                load_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                                return Err(());
                            }
                            Ok(None) => {
                                warn!("Package pack missing for {pkg_key}. Falling back to standard pipeline.");
                                load_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                                return Err(());
                            }
                        }
                    }
                    Ok(local)
                }));
        }

        let mut all_results = Vec::with_capacity(total_pkgs);
        let mut any_err = false;
        for handle in handles {
            match handle.join() {
                Ok(Ok(items)) => all_results.extend(items),
                _ => any_err = true,
            }
        }
        if any_err || all_results.len() != total_pkgs {
            false
        } else {
            all_results.sort_by_key(|(idx, _, _, _)| *idx);
            for (_, pkg_key, pkg_target, pack) in all_results {
                loaded_packs.push((pkg_key, pkg_target, pack));
            }
            true
        }
    });

    (loaded_packs, load_success)
}

/// Builds in-memory lookup map of known package bins from lockfile metadata.
pub(crate) fn build_known_bins_map(
    lockfile: &LockfileV3,
) -> HashMap<String, Vec<(String, String)>> {
    let mut known_bins = HashMap::new();
    for (loc, pkg_info) in &lockfile.packages {
        if let Some(ref bin) = pkg_info.bin {
            let pkg_name = pkg_info
                .name
                .as_deref()
                .unwrap_or_else(|| crate::link::package_name_from_loc(loc));
            let entries = crate::link::extract_bin_entries_from_lockfile(pkg_name, bin);
            if !entries.is_empty() {
                known_bins.insert(loc.clone(), entries);
            }
        } else if pkg_info.link == Some(true) {
            if let Some(ref resolved) = pkg_info.resolved {
                if let Some(target) = lockfile.packages.get(resolved) {
                    if let Some(ref bin) = target.bin {
                        let pkg_name = target
                            .name
                            .as_deref()
                            .unwrap_or_else(|| crate::link::package_name_from_loc(loc));
                        let entries = crate::link::extract_bin_entries_from_lockfile(pkg_name, bin);
                        if !entries.is_empty() {
                            known_bins.insert(loc.clone(), entries);
                        }
                    }
                }
            }
        }
    }
    known_bins
}

fn parse_engines_fallback_from_bytes(bytes: &[u8]) -> Option<rnpm_lockfile::PackageEngines> {
    if !bytes.windows(9).any(|w| w == b"\"engines\"") && !bytes.windows(2).any(|w| w == b"\\u") {
        return None;
    }
    let clean = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let json: serde_json::Value = serde_json::from_slice(clean).ok()?;
    let engines_val = json.get("engines")?;
    let engines: rnpm_lockfile::PackageEngines = serde_json::from_value(engines_val.clone()).ok()?;
    (!engines.is_empty()).then_some(engines)
}

/// Enrich lockfile entries with author/funding/license/engines from installed manifests
pub fn enrich_lockfile_from_installed_manifests(
    lockfile: &mut LockfileV3,
    project_dir: &Path,
    manifest_cache: Option<&HashMap<String, Manifest>>,
) {
    let mut manifests_by_loc: HashMap<String, Manifest> = HashMap::new();
    let mut raw_engines_by_loc: HashMap<String, rnpm_lockfile::PackageEngines> = HashMap::new();
    let mut missing_locations = Vec::new();

    for (location, package) in &lockfile.packages {
        if location.is_empty() || package.link == Some(true) {
            continue;
        }
        // A cached manifest costs no IO, so always use it: npm also records
        // fields such as `workspaces` that the registry metadata lacks.
        if let Some(cache) = manifest_cache {
            if let Some(m) = cache.get(location) {
                manifests_by_loc.insert(location.clone(), m.clone());
                continue;
            }
        }
        // Registry metadata never carries `workspaces`, so even entries with
        // license and engines need their package.json read.
        missing_locations.push(location.clone());
    }

    if !missing_locations.is_empty() {
        let num_threads = 16.min(missing_locations.len());
        let chunk_size = missing_locations.len().div_ceil(num_threads);
        let (disk_manifests, disk_engines) = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(num_threads);
            for chunk in missing_locations.chunks(chunk_size) {
                handles.push(scope.spawn(move || {
                    let mut local = Vec::with_capacity(chunk.len());
                    let mut local_engines = Vec::new();
                    for loc in chunk {
                        let manifest_path = if loc.is_empty() {
                            project_dir.join("package.json")
                        } else {
                            project_dir.join(loc).join("package.json")
                        };
                        if let Ok(bytes) = std::fs::read(&manifest_path) {
                            if let Ok(m) = Manifest::from_slice_readonly(&bytes) {
                                if m.engines.is_empty() && !m.extra.contains_key("engines") {
                                    if let Some(engines) = parse_engines_fallback_from_bytes(&bytes) {
                                        local_engines.push((loc.clone(), engines));
                                    }
                                }
                                local.push((loc.clone(), m));
                            }
                        }
                    }
                    (local, local_engines)
                }));
            }
            let mut results = HashMap::with_capacity(missing_locations.len());
            let mut engines_results = HashMap::new();
            for handle in handles {
                if let Ok((items, eng_items)) = handle.join() {
                    results.extend(items);
                    engines_results.extend(eng_items);
                }
            }
            (results, engines_results)
        });
        manifests_by_loc.extend(disk_manifests);
        raw_engines_by_loc.extend(disk_engines);
    }

    for (location, manifest) in manifests_by_loc {
        let Some(package) = lockfile.packages.get_mut(&location) else {
            continue;
        };

        if package.license.is_none() {
            package.license = manifest.extra.get("license").and_then(|value| {
                if let Some(s) = value.as_str() {
                    Some(s.to_string())
                } else if let Some(obj) = value.as_object() {
                    obj.get("type").and_then(|t| t.as_str()).map(str::to_owned)
                } else {
                    None
                }
            });
        }

        // arborist pkgMetaKeys: the abbreviated packument has no `workspaces`,
        // so npm records it from the installed package.json.
        if !location.is_empty() && !package.extra.contains_key("workspaces") {
            let workspaces = match &manifest.workspaces {
                Some(rnpm_core::manifest::PackageWorkspaces::List(list)) if !list.is_empty() => {
                    serde_json::to_value(list).ok()
                }
                Some(config @ rnpm_core::manifest::PackageWorkspaces::Config { .. }) => {
                    serde_json::to_value(config).ok()
                }
                _ => None,
            };
            if let Some(value) = workspaces {
                package.extra.insert("workspaces".to_string(), value);
            }
        }

        // Parity with npm Arborist: populate bundleDependencies from installed manifest
        if package.bundle_dependencies.is_none() {
            if let Some(ref bundled) = manifest.bundled_dependencies {
                package.bundle_dependencies = Some(bundled.clone());
            }
        }

        if package.engines.is_none() {
            if let Some(engines_val) = manifest.extra.get("engines") {
                if let Ok(engines) = serde_json::from_value::<rnpm_lockfile::PackageEngines>(
                    engines_val.clone(),
                ) {
                    if !engines.is_empty() {
                        package.engines = Some(engines);
                    }
                }
            } else if !manifest.engines.is_empty() {
                package.engines =
                    Some(rnpm_lockfile::PackageEngines::Map(manifest.engines.clone()));
            } else if let Some(engines) = raw_engines_by_loc.remove(&location) {
                package.engines = Some(engines);
            } else if let Some(engines) = manifest
                .raw_text
                .as_deref()
                .and_then(|raw| parse_engines_fallback_from_bytes(raw.as_bytes()))
            {
                package.engines = Some(engines);
            }
        }
        if package.bin.is_none() {
            if let Some(bin) = &manifest.bin {
                let lock_bin = match bin {
                    rnpm_core::manifest::PackageBin::Single(s) => {
                        let clean = s.strip_prefix("./").unwrap_or(s);
                        let pkg_name = manifest.name.as_deref().unwrap_or("");
                        let bin_name = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
                        let mut m = std::collections::BTreeMap::new();
                        m.insert(bin_name.to_string(), clean.to_string());
                        rnpm_lockfile::PackageBin::Map(m)
                    }
                    rnpm_core::manifest::PackageBin::Map(m) => {
                        rnpm_lockfile::PackageBin::Map(m.clone())
                    }
                };
                package.bin = Some(lock_bin);
            }
        } else if let Some(rnpm_lockfile::PackageBin::Single(s)) = &package.bin {
            let clean = s.strip_prefix("./").unwrap_or(s);
            let pkg_name = manifest.name.as_deref().unwrap_or("");
            let bin_name = pkg_name.rsplit('/').next().unwrap_or(pkg_name);
            let mut m = std::collections::BTreeMap::new();
            m.insert(bin_name.to_string(), clean.to_string());
            package.bin = Some(rnpm_lockfile::PackageBin::Map(m));
        }
        if package.os.is_none() {
            if let Some(os) = &manifest.os {
                package.os = Some(os.clone());
            }
        }
        if package.cpu.is_none() {
            if let Some(cpu) = &manifest.cpu {
                package.cpu = Some(cpu.clone());
            }
        }
        if package.libc.is_none() {
            if let Some(libc) = &manifest.libc {
                package.libc = Some(libc.clone());
            }
        }
        let funding_val_opt = manifest
            .extra
            .get("funding")
            .or_else(|| package.extra.get("funding"));
        if let Some(value) = funding_val_opt {
            let normalized_val = if let Some(url_str) = value.as_str() {
                let mut map = serde_json::Map::new();
                map.insert(
                    "url".to_string(),
                    serde_json::Value::String(url_str.to_string()),
                );
                serde_json::Value::Object(map)
            } else {
                value.clone()
            };
            package.extra.insert("funding".to_string(), normalized_val);
        }
        if !package.extra.contains_key("deprecated") {
            if let Some(value) = manifest.extra.get("deprecated") {
                if value != &serde_json::Value::Bool(false) && !value.is_null() && value != "" {
                    package
                        .extra
                        .insert("deprecated".to_string(), value.clone());
                }
            }
        }
    }
}

const FAST_NOOP_CACHE_SUBDIR: &str = ".rnpm-fast-noop";
const STAMP_MAGIC: &[u8; 8] = b"RNFNP003";
static TEMP_STAMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn canonical_project_dir_key(project_dir: &Path) -> String {
    let resolved = std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let cleaned = path_clean::clean(resolved);
    #[cfg(windows)]
    {
        let s = cleaned.to_string_lossy();
        let stripped = s
            .strip_prefix(r"\\?\UNC\")
            .map(|rest| format!(r"\\{rest}"))
            .or_else(|| s.strip_prefix(r"\\?\").map(str::to_string))
            .unwrap_or_else(|| s.into_owned());
        stripped.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        cleaned.to_string_lossy().into_owned()
    }
}

fn env_npm_config_cache_dir() -> Option<PathBuf> {
    let mut fallback: Option<PathBuf> = None;
    for (k_os, v_os) in std::env::vars_os() {
        let k = k_os.to_string_lossy();
        if k.eq_ignore_ascii_case("npm_config_cache") && !v_os.is_empty() {
            let p = PathBuf::from(v_os);
            if k == "npm_config_cache" {
                return Some(p);
            }
            if fallback.is_none() {
                fallback = Some(p);
            }
        }
    }
    fallback
}

fn resolve_fast_noop_stamp_path_inner(
    project_dir: &Path,
    explicit_cache_dir: Option<&Path>,
    config: Option<&Config>,
) -> (PathBuf, String) {
    let cache_root = explicit_cache_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| {
            rnpm_config::get_process_cli_overrides()
                .as_ref()
                .and_then(|o| o.get("cache"))
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| {
            config.and_then(|cfg| {
                cfg.npmrc
                    .settings
                    .get("cache")
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
        })
        .or_else(env_npm_config_cache_dir)
        .or_else(|| {
            std::env::var_os("LOCALAPPDATA")
                .filter(|v| !v.is_empty())
                .map(|a| PathBuf::from(a).join("rnpm").join("cache"))
        })
        .unwrap_or_else(|| std::env::temp_dir().join(".rnpm-cache"));

    let key = canonical_project_dir_key(project_dir);
    let digest: [u8; 32] = Sha256::digest(key.as_bytes()).into();
    let hex = HEXLOWER.encode(&digest);
    (
        cache_root
            .join(FAST_NOOP_CACHE_SUBDIR)
            .join(format!("{hex}.v1")),
        key,
    )
}

/// Resolve the out-of-tree sidecar stamp path in rnpm's cache directory for `project_dir`.
pub fn resolve_fast_noop_stamp_path(project_dir: &Path, cache_dir: Option<&Path>) -> PathBuf {
    resolve_fast_noop_stamp_path_inner(project_dir, cache_dir, None).0
}

pub(crate) fn remove_fast_path_stamp(project_dir: &Path, options: &InstallOptions) {
    let (stamp_path, _) = resolve_fast_noop_stamp_path_inner(
        project_dir,
        options.cache_dir.as_deref(),
        options.config_override.as_ref(),
    );
    let _ = std::fs::remove_file(stamp_path);
}

pub(crate) fn fast_path_stamp_is_fresh(project_dir: &Path, options: &InstallOptions) -> bool {
    if !is_pre_installer_eligible(options) {
        return false;
    }

    let mut normalized_opts;
    let effective_opts: &InstallOptions = if options.config_override.is_some() {
        options
    } else {
        normalized_opts = options.clone();
        let cfg = if normalized_opts.force_non_root_policy {
            Config::load(None).unwrap_or_default()
        } else {
            Config::load(Some(project_dir)).unwrap_or_default()
        };
        normalized_opts.config_override = Some(cfg.clone());
        if crate::normalize_install_options_with_config(&mut normalized_opts, &cfg).is_err() {
            return false;
        }
        &normalized_opts
    };

    let (stamp_path, canonical_project_dir) = resolve_fast_noop_stamp_path_inner(
        project_dir,
        effective_opts.cache_dir.as_deref(),
        effective_opts.config_override.as_ref(),
    );
    let Ok(stamp_bytes) = std::fs::read(&stamp_path) else {
        return false;
    };
    let Some(stamp) = FastPathStamp::decode_and_verify(&stamp_bytes) else {
        return false;
    };

    if stamp.rnpm_version != env!("CARGO_PKG_VERSION")
        || stamp.host_os != std::env::consts::OS
        || stamp.host_arch != std::env::consts::ARCH
        || stamp.canonical_project_dir != canonical_project_dir
        || stamp.default_force
        || stamp.has_dev_engines
        || stamp.root_has_install_hooks
        || stamp.has_unsatisfied_peer_deps
        || stamp.bin_links_enabled != effective_opts.bin_links
    {
        return false;
    }

    let expected_cli_fp = effective_opts
        .cli_flags_fingerprint
        .unwrap_or_else(|| cli_flags_fingerprint_from_options(effective_opts));
    if stamp.cli_flags_fp != expected_cli_fp
        || stamp.env_fingerprint != compute_relevant_env_fingerprint()
        || stamp.process_cli_fp != compute_process_cli_fingerprint()
    {
        return false;
    }
    for (name, expected_val) in &stamp.npmrc_env_vars {
        if std::env::var(name).ok().as_deref() != expected_val.as_deref() {
            return false;
        }
    }

    let probe_matches = |probe: &NpmrcProbe| -> bool {
        let p = Path::new(&probe.path);
        match &probe.stamp {
            Some(exp) => verify_file_stamp_meta(p, exp).is_some(),
            None => std::fs::symlink_metadata(p).is_err(),
        }
    };
    if !stamp.npmrc_probes.iter().all(probe_matches)
        || !stamp.ancestor_probes.iter().all(probe_matches)
    {
        return false;
    }

    if verify_file_stamp_meta(&project_dir.join("package.json"), &stamp.root_manifest).is_none() {
        return false;
    }

    let hidden_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    let Some(hidden_mtime) = verify_file_stamp_meta(&hidden_path, &stamp.hidden_lock) else {
        return false;
    };
    let node_modules = project_dir.join("node_modules");
    let Ok(nm_meta) = std::fs::symlink_metadata(&node_modules) else {
        return false;
    };
    if !nm_meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&nm_meta) {
        return false;
    }
    let Ok(nm_mtime) = nm_meta.modified() else {
        return false;
    };
    let Some((nm_secs, nm_nanos)) = system_time_to_pair_opt(nm_mtime) else {
        return false;
    };
    if nm_secs != stamp.nm_dir_mtime_secs
        || nm_nanos != stamp.nm_dir_mtime_nanos
        || nm_mtime > hidden_mtime
    {
        return false;
    }

    let shrinkwrap_path = project_dir.join("npm-shrinkwrap.json");
    let lockfile_path = project_dir.join("package-lock.json");
    let mut lockfile_version_num = None;
    match &stamp.shrinkwrap {
        Some(exp) => {
            let Some((_, sw_bytes)) = verify_file_stamp(&shrinkwrap_path, exp) else {
                return false;
            };
            lockfile_version_num = std::str::from_utf8(&sw_bytes)
                .ok()
                .and_then(crate::detect_lockfile_version);
        }
        None => {
            if std::fs::symlink_metadata(&shrinkwrap_path).is_ok() {
                return false;
            }
        }
    }
    match &stamp.package_lock {
        Some(exp) => {
            let Some((_, pl_bytes)) = verify_file_stamp(&lockfile_path, exp) else {
                return false;
            };
            if lockfile_version_num.is_none() {
                lockfile_version_num = std::str::from_utf8(&pl_bytes)
                    .ok()
                    .and_then(crate::detect_lockfile_version);
            }
        }
        None => {
            if std::fs::symlink_metadata(&lockfile_path).is_ok() {
                return false;
            }
        }
    }

    if stamp.has_workspaces {
        for ws in &stamp.workspaces {
            let ws_dir = project_dir.join(&ws.relative_path);
            let pkg_ok = match &ws.pkg_json {
                Some(exp) => verify_file_stamp_meta(&ws_dir.join("package.json"), exp).is_some(),
                None => std::fs::symlink_metadata(ws_dir.join("package.json")).is_err(),
            };
            let npmrc_ok = match &ws.npmrc {
                Some(exp) => verify_file_stamp_meta(&ws_dir.join(".npmrc"), exp).is_some(),
                None => std::fs::symlink_metadata(ws_dir.join(".npmrc")).is_err(),
            };
            if !pkg_ok || !npmrc_ok {
                return false;
            }
        }
    }

    let current_opts_hash =
        compute_fast_path_options_config_hash(project_dir, effective_opts, lockfile_version_num);
    current_opts_hash == stamp.options_config_hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WorkspaceStamp {
    relative_path: String,
    pkg_json: Option<FileStamp>,
    npmrc: Option<FileStamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmrcProbe {
    path: String,
    stamp: Option<FileStamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InstalledPkgStamp {
    rel_path: String,
    dir_mtime_secs: u64,
    dir_mtime_nanos: u32,
    must_be_symlink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FastPathStamp {
    canonical_project_dir: String,
    rnpm_version: String,
    host_os: String,
    host_arch: String,
    options_config_hash: [u8; 32],
    env_fingerprint: [u8; 32],
    npmrc_env_vars: Vec<(String, Option<String>)>,
    process_cli_fp: [u8; 32],
    cli_flags_fp: [u8; 32],
    npmrc_probes: Vec<NpmrcProbe>,
    ancestor_probes: Vec<NpmrcProbe>,
    default_audit: bool,
    default_fund: bool,
    default_silent: bool,
    default_force: bool,
    default_offline: bool,
    default_ignore_scripts: bool,
    default_registry: String,
    root_manifest: FileStamp,
    shrinkwrap: Option<FileStamp>,
    package_lock: Option<FileStamp>,
    hidden_lock: FileStamp,
    nm_dir_mtime_secs: u64,
    nm_dir_mtime_nanos: u32,
    top_level_count: u32,
    inventory: u64,
    funding_count: Option<u64>,
    has_dev_engines: bool,
    root_has_install_hooks: bool,
    has_script_warnings: bool,
    has_unsatisfied_peer_deps: bool,
    bin_links_enabled: bool,
    bin_dir_stamp: Option<(u64, u32, u32)>,
    expected_bin_cmds: Vec<String>,
    expected_bin_files: Vec<String>,
    has_workspaces: bool,
    workspaces: Vec<WorkspaceStamp>,
    scope_dirs: Vec<(String, u64, u32, u32)>,
    nested_nm_dirs: Vec<(String, u64, u32, u32)>,
    nested_scope_dirs: Vec<(String, u64, u32, u32)>,
    top_level_symlinks: Vec<String>,
    installed_packages: Vec<InstalledPkgStamp>,
    workspace_targets: Vec<(String, u64, u64, u32)>,
}

struct StampWriter(Vec<u8>);

impl StampWriter {
    fn new() -> Self {
        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(STAMP_MAGIC);
        Self(buf)
    }

    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes32(&mut self, b: &[u8; 32]) {
        self.0.extend_from_slice(b);
    }

    fn str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.u32(bytes.len() as u32);
        self.0.extend_from_slice(bytes);
    }

    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(n) => {
                self.u8(1);
                self.u64(n);
            }
            None => self.u8(0),
        }
    }

    fn file_stamp(&mut self, fs: &FileStamp) {
        self.u64(fs.len);
        self.u64(fs.mtime_secs);
        self.u32(fs.mtime_nanos);
        self.bytes32(&fs.sha256);
    }

    fn opt_file_stamp(&mut self, opt: Option<&FileStamp>) {
        match opt {
            Some(fs) => {
                self.u8(1);
                self.file_stamp(fs);
            }
            None => self.u8(0),
        }
    }

    fn finish_with_checksum(mut self) -> Vec<u8> {
        let checksum: [u8; 32] = Sha256::digest(&self.0).into();
        self.0.extend_from_slice(&checksum);
        self.0
    }
}

struct StampReader<'a>(&'a [u8]);

impl<'a> StampReader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Option<u64> {
        let b: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    }

    fn bytes32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }

    fn str(&mut self) -> Option<String> {
        let len = self.u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).ok().map(str::to_string)
    }

    fn opt_u64(&mut self) -> Option<Option<u64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.u64()?)),
            _ => None,
        }
    }

    fn file_stamp(&mut self) -> Option<FileStamp> {
        Some(FileStamp {
            len: self.u64()?,
            mtime_secs: self.u64()?,
            mtime_nanos: self.u32()?,
            sha256: self.bytes32()?,
        })
    }

    fn opt_file_stamp(&mut self) -> Option<Option<FileStamp>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.file_stamp()?)),
            _ => None,
        }
    }
}

impl FastPathStamp {
    fn encode(&self) -> Vec<u8> {
        let mut w = StampWriter::new();
        w.str(&self.canonical_project_dir);
        w.str(&self.rnpm_version);
        w.str(&self.host_os);
        w.str(&self.host_arch);
        w.bytes32(&self.options_config_hash);
        w.bytes32(&self.env_fingerprint);
        w.u32(self.npmrc_env_vars.len() as u32);
        for (name, val) in &self.npmrc_env_vars {
            w.str(name);
            match val {
                Some(v) => {
                    w.u8(1);
                    w.str(v);
                }
                None => w.u8(0),
            }
        }
        w.bytes32(&self.process_cli_fp);
        w.bytes32(&self.cli_flags_fp);
        w.u32(self.npmrc_probes.len() as u32);
        for probe in &self.npmrc_probes {
            w.str(&probe.path);
            w.opt_file_stamp(probe.stamp.as_ref());
        }
        w.u32(self.ancestor_probes.len() as u32);
        for probe in &self.ancestor_probes {
            w.str(&probe.path);
            w.opt_file_stamp(probe.stamp.as_ref());
        }
        w.bool(self.default_audit);
        w.bool(self.default_fund);
        w.bool(self.default_silent);
        w.bool(self.default_force);
        w.bool(self.default_offline);
        w.bool(self.default_ignore_scripts);
        w.str(&self.default_registry);
        w.file_stamp(&self.root_manifest);
        w.opt_file_stamp(self.shrinkwrap.as_ref());
        w.opt_file_stamp(self.package_lock.as_ref());
        w.file_stamp(&self.hidden_lock);
        w.u64(self.nm_dir_mtime_secs);
        w.u32(self.nm_dir_mtime_nanos);
        w.u32(self.top_level_count);
        w.u64(self.inventory);
        w.opt_u64(self.funding_count);
        w.bool(self.has_dev_engines);
        w.bool(self.root_has_install_hooks);
        w.bool(self.has_script_warnings);
        w.bool(self.has_unsatisfied_peer_deps);
        w.bool(self.bin_links_enabled);
        match self.bin_dir_stamp {
            Some((secs, nanos, count)) => {
                w.u8(1);
                w.u64(secs);
                w.u32(nanos);
                w.u32(count);
            }
            None => w.u8(0),
        }
        w.u32(self.expected_bin_cmds.len() as u32);
        for cmd in &self.expected_bin_cmds {
            w.str(cmd);
        }
        w.u32(self.expected_bin_files.len() as u32);
        for f in &self.expected_bin_files {
            w.str(f);
        }
        w.bool(self.has_workspaces);
        w.u32(self.workspaces.len() as u32);
        for ws in &self.workspaces {
            w.str(&ws.relative_path);
            w.opt_file_stamp(ws.pkg_json.as_ref());
            w.opt_file_stamp(ws.npmrc.as_ref());
        }
        w.u32(self.scope_dirs.len() as u32);
        for (name, secs, nanos, count) in &self.scope_dirs {
            w.str(name);
            w.u64(*secs);
            w.u32(*nanos);
            w.u32(*count);
        }
        w.u32(self.nested_nm_dirs.len() as u32);
        for (path, secs, nanos, count) in &self.nested_nm_dirs {
            w.str(path);
            w.u64(*secs);
            w.u32(*nanos);
            w.u32(*count);
        }
        w.u32(self.nested_scope_dirs.len() as u32);
        for (path, secs, nanos, count) in &self.nested_scope_dirs {
            w.str(path);
            w.u64(*secs);
            w.u32(*nanos);
            w.u32(*count);
        }
        w.u32(self.top_level_symlinks.len() as u32);
        for s in &self.top_level_symlinks {
            w.str(s);
        }
        w.u32(self.installed_packages.len() as u32);
        for pkg in &self.installed_packages {
            w.str(&pkg.rel_path);
            w.u64(pkg.dir_mtime_secs);
            w.u32(pkg.dir_mtime_nanos);
            w.bool(pkg.must_be_symlink);
        }
        w.u32(self.workspace_targets.len() as u32);
        for (path, len, secs, nanos) in &self.workspace_targets {
            w.str(path);
            w.u64(*len);
            w.u64(*secs);
            w.u32(*nanos);
        }
        w.finish_with_checksum()
    }

    fn decode_and_verify(raw: &[u8]) -> Option<Self> {
        if raw.len() < STAMP_MAGIC.len() + 32 || !raw.starts_with(STAMP_MAGIC) {
            return None;
        }
        let (payload, checksum) = raw.split_at(raw.len() - 32);
        let expected: [u8; 32] = Sha256::digest(payload).into();
        if checksum != expected {
            return None;
        }
        let mut r = StampReader(&payload[STAMP_MAGIC.len()..]);
        let canonical_project_dir = r.str()?;
        let rnpm_version = r.str()?;
        let host_os = r.str()?;
        let host_arch = r.str()?;
        let options_config_hash = r.bytes32()?;
        let env_fingerprint = r.bytes32()?;
        let npmrc_env_len = r.u32()? as usize;
        if npmrc_env_len > 4096 {
            return None;
        }
        let mut npmrc_env_vars = Vec::with_capacity(npmrc_env_len);
        for _ in 0..npmrc_env_len {
            let name = r.str()?;
            let val = match r.u8()? {
                0 => None,
                1 => Some(r.str()?),
                _ => return None,
            };
            npmrc_env_vars.push((name, val));
        }
        let process_cli_fp = r.bytes32()?;
        let cli_flags_fp = r.bytes32()?;

        let npmrc_len = r.u32()? as usize;
        if npmrc_len > 1024 {
            return None;
        }
        let mut npmrc_probes = Vec::with_capacity(npmrc_len);
        for _ in 0..npmrc_len {
            npmrc_probes.push(NpmrcProbe {
                path: r.str()?,
                stamp: r.opt_file_stamp()?,
            });
        }

        let anc_len = r.u32()? as usize;
        if anc_len > 1024 {
            return None;
        }
        let mut ancestor_probes = Vec::with_capacity(anc_len);
        for _ in 0..anc_len {
            ancestor_probes.push(NpmrcProbe {
                path: r.str()?,
                stamp: r.opt_file_stamp()?,
            });
        }

        let default_audit = r.bool()?;
        let default_fund = r.bool()?;
        let default_silent = r.bool()?;
        let default_force = r.bool()?;
        let default_offline = r.bool()?;
        let default_ignore_scripts = r.bool()?;
        let default_registry = r.str()?;

        let root_manifest = r.file_stamp()?;
        let shrinkwrap = r.opt_file_stamp()?;
        let package_lock = r.opt_file_stamp()?;
        let hidden_lock = r.file_stamp()?;
        let nm_dir_mtime_secs = r.u64()?;
        let nm_dir_mtime_nanos = r.u32()?;
        let top_level_count = r.u32()?;
        let inventory = r.u64()?;
        let funding_count = r.opt_u64()?;
        let has_dev_engines = r.bool()?;
        let root_has_install_hooks = r.bool()?;
        let has_script_warnings = r.bool()?;
        let has_unsatisfied_peer_deps = r.bool()?;
        let bin_links_enabled = r.bool()?;
        let bin_dir_stamp = match r.u8()? {
            0 => None,
            1 => Some((r.u64()?, r.u32()?, r.u32()?)),
            _ => return None,
        };

        let bin_cmd_len = r.u32()? as usize;
        if bin_cmd_len > 65_536 {
            return None;
        }
        let mut expected_bin_cmds = Vec::with_capacity(bin_cmd_len);
        for _ in 0..bin_cmd_len {
            expected_bin_cmds.push(r.str()?);
        }

        let bin_file_len = r.u32()? as usize;
        if bin_file_len > 131_072 {
            return None;
        }
        let mut expected_bin_files = Vec::with_capacity(bin_file_len);
        for _ in 0..bin_file_len {
            expected_bin_files.push(r.str()?);
        }

        let has_workspaces = r.bool()?;
        let ws_len = r.u32()? as usize;
        if ws_len > 65_536 {
            return None;
        }
        let mut workspaces = Vec::with_capacity(ws_len);
        for _ in 0..ws_len {
            workspaces.push(WorkspaceStamp {
                relative_path: r.str()?,
                pkg_json: r.opt_file_stamp()?,
                npmrc: r.opt_file_stamp()?,
            });
        }

        let scope_len = r.u32()? as usize;
        if scope_len > 65_536 {
            return None;
        }
        let mut scope_dirs = Vec::with_capacity(scope_len);
        for _ in 0..scope_len {
            scope_dirs.push((r.str()?, r.u64()?, r.u32()?, r.u32()?));
        }

        let nested_nm_len = r.u32()? as usize;
        if nested_nm_len > 65_536 {
            return None;
        }
        let mut nested_nm_dirs = Vec::with_capacity(nested_nm_len);
        for _ in 0..nested_nm_len {
            nested_nm_dirs.push((r.str()?, r.u64()?, r.u32()?, r.u32()?));
        }

        let nested_scope_len = r.u32()? as usize;
        if nested_scope_len > 65_536 {
            return None;
        }
        let mut nested_scope_dirs = Vec::with_capacity(nested_scope_len);
        for _ in 0..nested_scope_len {
            nested_scope_dirs.push((r.str()?, r.u64()?, r.u32()?, r.u32()?));
        }

        let sym_len = r.u32()? as usize;
        if sym_len > 65_536 {
            return None;
        }
        let mut top_level_symlinks = Vec::with_capacity(sym_len);
        for _ in 0..sym_len {
            top_level_symlinks.push(r.str()?);
        }

        let inst_len = r.u32()? as usize;
        if inst_len > 131_072 {
            return None;
        }
        let mut installed_packages = Vec::with_capacity(inst_len);
        for _ in 0..inst_len {
            installed_packages.push(InstalledPkgStamp {
                rel_path: r.str()?,
                dir_mtime_secs: r.u64()?,
                dir_mtime_nanos: r.u32()?,
                must_be_symlink: r.bool()?,
            });
        }

        let ws_target_len = r.u32()? as usize;
        if ws_target_len > 65_536 {
            return None;
        }
        let mut workspace_targets = Vec::with_capacity(ws_target_len);
        for _ in 0..ws_target_len {
            workspace_targets.push((r.str()?, r.u64()?, r.u64()?, r.u32()?));
        }

        if !r.0.is_empty() {
            return None;
        }

        Some(Self {
            canonical_project_dir,
            rnpm_version,
            host_os,
            host_arch,
            options_config_hash,
            env_fingerprint,
            npmrc_env_vars,
            process_cli_fp,
            cli_flags_fp,
            npmrc_probes,
            ancestor_probes,
            default_audit,
            default_fund,
            default_silent,
            default_force,
            default_offline,
            default_ignore_scripts,
            default_registry,
            root_manifest,
            shrinkwrap,
            package_lock,
            hidden_lock,
            nm_dir_mtime_secs,
            nm_dir_mtime_nanos,
            top_level_count,
            inventory,
            funding_count,
            has_dev_engines,
            root_has_install_hooks,
            has_script_warnings,
            has_unsatisfied_peer_deps,
            bin_links_enabled,
            bin_dir_stamp,
            expected_bin_cmds,
            expected_bin_files,
            has_workspaces,
            workspaces,
            scope_dirs,
            nested_nm_dirs,
            nested_scope_dirs,
            top_level_symlinks,
            installed_packages,
            workspace_targets,
        })
    }
}

fn system_time_to_pair_opt(t: SystemTime) -> Option<(u64, u32)> {
    t.duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| (d.as_secs(), d.subsec_nanos()))
}

fn file_stamp_from_bytes(meta: &std::fs::Metadata, bytes: &[u8]) -> Option<FileStamp> {
    if !meta.is_file() {
        return None;
    }
    let (mtime_secs, mtime_nanos) = system_time_to_pair_opt(meta.modified().ok()?)?;
    Some(FileStamp {
        len: meta.len(),
        mtime_secs,
        mtime_nanos,
        sha256: Sha256::digest(bytes).into(),
    })
}

fn file_stamp_from_path(path: &Path) -> Option<FileStamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    file_stamp_from_bytes(&meta, &bytes)
}

fn file_stamp_from_path_with_bytes(path: &Path, bytes: &[u8]) -> Option<FileStamp> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.len() != bytes.len() as u64 {
        return file_stamp_from_path(path);
    }
    file_stamp_from_bytes(&meta, bytes)
}

fn verify_file_stamp_meta(path: &Path, expected: &FileStamp) -> Option<SystemTime> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() != expected.len {
        return None;
    }
    let mtime = meta.modified().ok()?;
    let (secs, nanos) = system_time_to_pair_opt(mtime)?;
    if secs != expected.mtime_secs || nanos != expected.mtime_nanos {
        return None;
    }
    Some(mtime)
}

fn verify_file_stamp(path: &Path, expected: &FileStamp) -> Option<(SystemTime, Vec<u8>)> {
    let mtime = verify_file_stamp_meta(path, expected)?;
    let bytes = std::fs::read(path).ok()?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != expected.sha256 {
        return None;
    }
    Some((mtime, bytes))
}

/// Query parameters for the pre-`Config::load` hot-noop sidecar check.
#[derive(Debug, Clone)]
pub struct PreConfigNoopQuery<'a> {
    pub project_dir: &'a Path,
    pub omit: &'a [String],
    pub include: &'a [String],
    pub ignore_scripts: bool,
    pub foreground_scripts: bool,
    pub strict_sandbox: bool,
    pub legacy_peer_deps: bool,
    pub strict_peer_deps: bool,
    pub offline: bool,
    pub bin_links_override: Option<bool>,
    pub silent: bool,
    pub install_strategy: Option<&'a str>,
    pub os: Option<&'a str>,
    pub cpu: Option<&'a str>,
    pub libc: Option<&'a str>,
    pub registry_url: Option<&'a str>,
    pub cache_dir: Option<&'a Path>,
    pub package_lock_override: Option<bool>,
    pub no_package_lock: bool,
    pub format_package_lock_override: Option<bool>,
    pub no_format_package_lock: bool,
    pub lockfile_version: Option<u32>,
}

impl<'a> PreConfigNoopQuery<'a> {
    pub fn new(project_dir: &'a Path) -> Self {
        Self {
            project_dir,
            omit: &[],
            include: &[],
            ignore_scripts: false,
            foreground_scripts: false,
            strict_sandbox: false,
            legacy_peer_deps: false,
            strict_peer_deps: false,
            offline: false,
            bin_links_override: None,
            silent: false,
            install_strategy: None,
            os: None,
            cpu: None,
            libc: None,
            registry_url: None,
            cache_dir: None,
            package_lock_override: None,
            no_package_lock: false,
            format_package_lock_override: None,
            no_format_package_lock: false,
            lockfile_version: None,
        }
    }
}

/// Summary returned by [`try_pre_config_hot_noop_sync`] on a verified hit.
#[derive(Debug, Clone)]
pub struct PreConfigHotNoopHit {
    pub inventory: usize,
    pub funding_count: Option<usize>,
    pub default_audit: bool,
    pub default_fund: bool,
    pub default_silent: bool,
    pub default_offline: bool,
    pub default_registry: String,
    pub lockfile_path: PathBuf,
}

fn parse_omit_flags(omit: &[String], include: &[String]) -> (bool, bool, bool) {
    let mut omit_dev = std::env::var("NODE_ENV").is_ok_and(|v| v == "production");
    let mut omit_optional = false;
    let mut omit_peer = false;

    for val in omit {
        for part in val.split(',') {
            match part.trim().to_ascii_lowercase().as_str() {
                "dev" | "development" | "prod" | "production" => omit_dev = true,
                "optional" => omit_optional = true,
                "peer" => omit_peer = true,
                _ => {}
            }
        }
    }

    for val in include {
        for part in val.split(',') {
            match part.trim().to_ascii_lowercase().as_str() {
                "dev" | "development" | "prod" | "production" => omit_dev = false,
                "optional" => omit_optional = false,
                "peer" => omit_peer = false,
                _ => {}
            }
        }
    }

    (omit_dev, omit_optional, omit_peer)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_cli_flags_fingerprint(
    omit_dev: bool,
    omit_optional: bool,
    omit_peer: bool,
    include: &[String],
    ignore_scripts: bool,
    foreground_scripts: bool,
    strict_sandbox: bool,
    legacy_peer_deps: bool,
    strict_peer_deps: bool,
    offline: bool,
    bin_links_override: Option<bool>,
    install_strategy: Option<&str>,
    os: Option<&str>,
    cpu: Option<&str>,
    libc: Option<&str>,
    registry_url: Option<&str>,
    cache_dir: Option<&Path>,
    package_lock_override: Option<bool>,
    no_package_lock: bool,
    format_package_lock_override: Option<bool>,
    no_format_package_lock: bool,
    lockfile_version: Option<u32>,
) -> [u8; 32] {
    let mut sorted_include: Vec<String> = include
        .iter()
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    sorted_include.sort();
    sorted_include.dedup();
    let mut hasher = Sha256::new();
    hasher.update(
        format!(
            "omit={omit_dev},{omit_optional},{omit_peer}|inc={sorted_include:?}|is={ignore_scripts}|fg={foreground_scripts}|sb={strict_sandbox}|lp={legacy_peer_deps}|sp={strict_peer_deps}|off={offline}|bl={bin_links_override:?}|st={install_strategy:?}|os={os:?}|cpu={cpu:?}|libc={libc:?}|reg={registry_url:?}|cache={:?}|pl={package_lock_override:?}|npl={no_package_lock}|fpl={format_package_lock_override:?}|nfpl={no_format_package_lock}|lv={lockfile_version:?}",
            cache_dir.map(|p| p.to_string_lossy().into_owned()),
        )
        .as_bytes(),
    );
    hasher.finalize().into()
}

/// Compute the pre-config CLI flags fingerprint from [`InstallOptions`] before config merging.
pub fn cli_flags_fingerprint_from_options(options: &InstallOptions) -> [u8; 32] {
    let (omit_dev, omit_optional, omit_peer) = effective_omit_flags(options);
    let bin_links_override = (!options.bin_links).then_some(false);
    let install_strategy = match options.install_strategy {
        InstallStrategy::Hoisted => None,
        InstallStrategy::Linked => Some("linked"),
        InstallStrategy::Nested => Some("nested"),
        InstallStrategy::Shallow => Some("shallow"),
    };
    let pkg_lock_override = (!options.package_lock).then_some(false);
    compute_cli_flags_fingerprint(
        omit_dev,
        omit_optional,
        omit_peer,
        &options.include,
        options.ignore_scripts,
        options.foreground_scripts,
        options.strict_sandbox,
        options.legacy_peer_deps,
        options.strict_peer_deps,
        options.offline,
        bin_links_override,
        install_strategy,
        options.os.as_deref(),
        options.cpu.as_deref(),
        options.libc.as_deref(),
        options.registry_url.as_deref(),
        options.cache_dir.as_deref(),
        pkg_lock_override,
        options.no_package_lock,
        options.format_package_lock,
        options.format_package_lock == Some(false),
        options.lockfile_version,
    )
}

fn compute_relevant_env_fingerprint() -> [u8; 32] {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (k_os, v_os) in std::env::vars_os() {
        let k = k_os.to_string_lossy();
        let lower = k.to_ascii_lowercase();
        let is_relevant = lower.starts_with("npm_config_")
            || lower.starts_with("rnpm_")
            || matches!(
                lower.as_str(),
                "node_env"
                    | "home"
                    | "userprofile"
                    | "appdata"
                    | "localappdata"
                    | "prefix"
                    | "userconfig"
                    | "globalconfig"
                    | "http_proxy"
                    | "https_proxy"
                    | "no_proxy"
                    | "all_proxy"
                    | "ci"
            );
        if is_relevant {
            pairs.push((k.into_owned(), v_os.to_string_lossy().into_owned()));
        }
    }
    pairs.sort();
    let mut hasher = Sha256::new();
    for (k, v) in pairs {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().into()
}

fn compute_process_cli_fingerprint() -> [u8; 32] {
    let mut hasher = Sha256::new();
    if let Some(uc) = rnpm_config::get_process_userconfig() {
        hasher.update(b"uc=");
        hasher.update(uc.to_string_lossy().as_bytes());
        hasher.update(b"\0");
    }
    if let Some(gc) = rnpm_config::get_process_globalconfig() {
        hasher.update(b"gc=");
        hasher.update(gc.to_string_lossy().as_bytes());
        hasher.update(b"\0");
    }
    if let Some(cli_map) = rnpm_config::get_process_cli_overrides() {
        for (k, v) in cli_map {
            hasher.update(b"cli=");
            hasher.update(k.as_bytes());
            hasher.update(b"=");
            hasher.update(v.as_bytes());
            hasher.update(b"\0");
        }
    }
    hasher.finalize().into()
}

fn extract_npmrc_referenced_env_vars(bytes: &[u8], out: &mut HashSet<String>) {
    if !bytes.contains(&b'$') {
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut chars = text.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some(&(_, '$')) = chars.peek() {
                chars.next();
            }
            continue;
        }
        if ch == '$' {
            if let Some(&(_, '{')) = chars.peek() {
                chars.next();
                let rest = &text[idx + 2..];
                let end = rest.find('}').unwrap_or(rest.len());
                let inner = &rest[..end];
                let name_end = inner
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(inner.len());
                let name = &inner[..name_end];
                if !name.is_empty() {
                    out.insert(name.to_string());
                }
            } else {
                let rest = &text[idx + 1..];
                let name_end = rest
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(rest.len());
                let name = &rest[..name_end];
                if !name.is_empty() {
                    out.insert(name.to_string());
                }
            }
        }
    }
}

fn file_stamp_and_bytes_from_path(path: &Path) -> Option<(FileStamp, Vec<u8>)> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let stamp = file_stamp_from_bytes(&meta, &bytes)?;
    Some((stamp, bytes))
}

struct NpmrcAndAncestorProbes {
    npmrc_probes: Vec<NpmrcProbe>,
    ancestor_probes: Vec<NpmrcProbe>,
    npmrc_env_vars: Vec<(String, Option<String>)>,
}

fn collect_npmrc_and_ancestor_probes(
    project_dir: &Path,
    config: &Config,
) -> (NpmrcAndAncestorProbes, HashMap<PathBuf, Option<Vec<u8>>>) {
    let mut rc_file_cache: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::with_capacity(8);
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_candidate = |p: PathBuf| {
        if !p.as_os_str().is_empty() && p.as_os_str() != "false" && seen.insert(p.clone()) {
            candidate_paths.push(p);
        }
    };

    let cli_map = rnpm_config::get_process_cli_overrides();
    let builtin_path = cli_map
        .as_ref()
        .and_then(|cli| cli.get("builtinconfig").or_else(|| cli.get("--builtinconfig")))
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("npm_config_builtinconfig")
                .or_else(|| std::env::var_os("NPM_CONFIG_BUILTINCONFIG"))
                .map(PathBuf::from)
        });
    if let Some(p) = builtin_path {
        push_candidate(p);
    }

    let disable_global = rnpm_config::get_process_globalconfig()
        .is_some_and(|p| p.as_os_str() == "false")
        || cli_map
            .as_ref()
            .and_then(|cli| cli.get("globalconfig").or_else(|| cli.get("--globalconfig")))
            .is_some_and(|v| v == "false");
    if !disable_global {
        let explicit_global = rnpm_config::get_process_globalconfig()
            .or_else(|| {
                cli_map
                    .as_ref()
                    .and_then(|cli| cli.get("globalconfig").or_else(|| cli.get("--globalconfig")))
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("npm_config_globalconfig")
                    .or_else(|| std::env::var_os("NPM_CONFIG_GLOBALCONFIG"))
                    .map(PathBuf::from)
            });
        if let Some(p) = explicit_global {
            push_candidate(p);
        } else {
            push_candidate(rnpm_config::find_global_prefix().join("etc").join("npmrc"));
            #[cfg(unix)]
            push_candidate(PathBuf::from("/etc/npmrc"));
        }
    }

    let disable_user = rnpm_config::get_process_userconfig()
        .is_some_and(|p| p.as_os_str() == "false")
        || cli_map
            .as_ref()
            .and_then(|cli| cli.get("userconfig").or_else(|| cli.get("--userconfig")))
            .is_some_and(|v| v == "false");
    if !disable_user {
        let user_path = rnpm_config::get_process_userconfig()
            .or_else(|| {
                cli_map
                    .as_ref()
                    .and_then(|cli| cli.get("userconfig").or_else(|| cli.get("--userconfig")))
                    .map(PathBuf::from)
            })
            .or_else(|| {
                std::env::var_os("npm_config_userconfig")
                    .or_else(|| std::env::var_os("NPM_CONFIG_USERCONFIG"))
                    .map(PathBuf::from)
            })
            .or_else(|| config.npmrc.settings.get("userconfig").map(PathBuf::from))
            .or_else(rnpm_config::find_user_npmrc);
        if let Some(p) = user_path {
            push_candidate(p);
        }
    }

    let ws_root = rnpm_config::find_workspace_root(project_dir);
    if let Some(ref ws) = ws_root {
        push_candidate(ws.join(".npmrc"));
    }
    push_candidate(project_dir.join(".npmrc"));
    for layer in &config.layers {
        if let Some(ref src) = layer.source {
            push_candidate(src.clone());
        }
    }

    let mut env_var_names: HashSet<String> = HashSet::new();
    let npmrc_probes = candidate_paths
        .into_iter()
        .map(|p| {
            let stamp = match file_stamp_and_bytes_from_path(&p) {
                Some((s, bytes)) => {
                    extract_npmrc_referenced_env_vars(&bytes, &mut env_var_names);
                    rc_file_cache.insert(p.clone(), Some(bytes));
                    Some(s)
                }
                None => {
                    if matches!(
                        std::fs::symlink_metadata(&p),
                        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                    ) {
                        rc_file_cache.insert(p.clone(), None);
                    }
                    None
                }
            };
            NpmrcProbe {
                path: p.to_string_lossy().into_owned(),
                stamp,
            }
        })
        .collect();

    let mut ancestor_probes = Vec::new();
    for anc in project_dir.ancestors().skip(1) {
        let pkg = anc.join("package.json");
        ancestor_probes.push(NpmrcProbe {
            path: pkg.to_string_lossy().into_owned(),
            stamp: file_stamp_from_path(&pkg),
        });
        let rc = anc.join(".npmrc");
        let rc_stamp = match file_stamp_and_bytes_from_path(&rc) {
            Some((s, bytes)) => {
                extract_npmrc_referenced_env_vars(&bytes, &mut env_var_names);
                rc_file_cache.insert(rc.clone(), Some(bytes));
                Some(s)
            }
            None => {
                if matches!(
                    std::fs::symlink_metadata(&rc),
                    Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
                ) {
                    rc_file_cache.insert(rc.clone(), None);
                }
                None
            }
        };
        ancestor_probes.push(NpmrcProbe {
            path: rc.to_string_lossy().into_owned(),
            stamp: rc_stamp,
        });
        if ws_root.as_deref() == Some(anc) {
            break;
        }
    }

    let mut npmrc_env_vars: Vec<(String, Option<String>)> = env_var_names
        .into_iter()
        .map(|k| {
            let val = std::env::var(&k).ok();
            (k, val)
        })
        .collect();
    npmrc_env_vars.sort_by(|a, b| a.0.cmp(&b.0));

    (
        NpmrcAndAncestorProbes {
            npmrc_probes,
            ancestor_probes,
            npmrc_env_vars,
        },
        rc_file_cache,
    )
}

fn has_dev_engines_field(bytes: &[u8]) -> bool {
    if !bytes.windows(12).any(|w| w == b"\"devEngines\"")
        && !bytes.windows(2).any(|w| w == b"\\u")
    {
        return false;
    }
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    serde_json::from_slice::<serde_json::Value>(clean)
        .ok()
        .is_some_and(|v| v.get("devEngines").is_some())
}

fn dir_has_leftover_trash(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return true;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(".rnpm-trash") {
            return true;
        }
    }
    false
}

fn compute_fast_path_options_config_hash(
    project_dir: &Path,
    options: &InstallOptions,
    lockfile_version_num: Option<u32>,
) -> [u8; 32] {
    let mut rc_file_cache: HashMap<PathBuf, Option<Vec<u8>>> = HashMap::with_capacity(8);
    compute_fast_path_options_config_hash_with_rc_cache(
        project_dir,
        options,
        lockfile_version_num,
        &mut rc_file_cache,
    )
}

fn compute_fast_path_options_config_hash_with_rc_cache(
    project_dir: &Path,
    options: &InstallOptions,
    lockfile_version_num: Option<u32>,
    rc_file_cache: &mut HashMap<PathBuf, Option<Vec<u8>>>,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hash_config_and_options_with_rc_cache(
        &mut hasher,
        project_dir,
        options,
        lockfile_version_num,
        rc_file_cache,
    );
    if let Ok(node_env) = std::env::var("NODE_ENV") {
        hasher.update(b"\nNODE_ENV=");
        hasher.update(node_env.as_bytes());
    }
    if let Ok(store_env) = std::env::var("RNPM_STORE_DIR") {
        hasher.update(b"\nRNPM_STORE_DIR=");
        hasher.update(store_env.as_bytes());
    }
    if let Some(ref cache_dir) = options.cache_dir {
        hasher.update(b"\ncache_dir=");
        hasher.update(cache_dir.to_string_lossy().as_bytes());
    }
    hasher.update(format!("\nno_save={}", options.no_save).as_bytes());
    if let Some(ref cfg) = options.config_override {
        hasher.update(
            format!(
                "\npolicy_cfg:engine_strict={}:strict_allow={}:allow_all={}:allow_scripts={:?}:json={:?}:loglevel={:?}",
                cfg.get_bool("engine-strict").unwrap_or(false),
                cfg.get_bool("strict-allow-scripts").unwrap_or(false),
                cfg.get_bool("dangerously-allow-all-scripts").unwrap_or(false),
                cfg.get("allow-scripts"),
                cfg.get_bool("json"),
                cfg.get("loglevel"),
            )
            .as_bytes(),
        );
    }
    hasher.finalize().into()
}

pub(crate) fn is_pre_installer_eligible(options: &InstallOptions) -> bool {
    !options.is_global
        && options.packages.is_empty()
        && !options.force
        && !options.dry_run
        && !options.package_lock_only
        && options.unlocked_packages.is_empty()
        && options.vulnerability_constraints.is_empty()
        && options.workspace.is_empty()
        && !options.workspaces
        && !options.workspace_root
        && options.install_strategy != InstallStrategy::Linked
}

fn effective_omit_flags(options: &InstallOptions) -> (bool, bool, bool) {
    let omit_dev = options.omit_dev && !options.include.iter().any(|i| i == "dev");
    let omit_optional = options.omit_optional && !options.include.iter().any(|i| i == "optional");
    let omit_peer = options.omit_peer && !options.include.iter().any(|i| i == "peer");
    (omit_dev, omit_optional, omit_peer)
}

fn is_lockfile_pkg_skipped_or_omitted(
    lockfile: &LockfileV3,
    omit_opts: &InstallOptions,
    pkg_key: &str,
    pkg_info: &rnpm_lockfile::LockfilePackage,
    platform: &Platform,
    platform_skipped: &HashSet<String>,
) -> bool {
    let target_info = match pkg_info.resolved.as_deref() {
        Some(target) if pkg_info.link == Some(true) && !target.is_empty() => {
            lockfile.packages.get(target).unwrap_or(pkg_info)
        }
        _ => pkg_info,
    };
    let is_platform_skipped = platform_skipped.contains(pkg_key)
        || target_info
            .extra
            .get("skipped")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || ((target_info.is_effective_optional() || target_info.is_peer_optional())
            && !platform.matches_with_libc(
                target_info.os.as_deref(),
                target_info.cpu.as_deref(),
                target_info.libc.as_deref(),
            ));

    is_platform_skipped || crate::lockfile_entry_omitted(omit_opts, lockfile, pkg_key, pkg_info)
}

fn bin_shim_exists(bin_files: &HashSet<String>, bin_name: &str) -> bool {
    #[cfg(windows)]
    {
        let lower = bin_name.to_ascii_lowercase();
        bin_files.contains(&format!("{lower}.cmd"))
            || bin_files.contains(&lower)
            || bin_files.contains(&format!("{lower}.ps1"))
    }
    #[cfg(not(windows))]
    {
        bin_files.contains(bin_name)
    }
}

/// Write or refresh `node_modules/.rnpm-fastpath.stamp` for the current installed tree.
///
/// Ensures `node_modules` directory mtime never exceeds `.package-lock.json` mtime.
/// Silently skips writing the stamp if the tree is incomplete, ineligible, or invalid.
pub fn write_fast_path_stamp(
    project_dir: &Path,
    options: &InstallOptions,
    preloaded_root: Option<(&[u8], &Manifest)>,
    preloaded_hidden: Option<&LockfileV3>,
    funding_count: Option<usize>,
    has_script_warnings: Option<bool>,
    has_unsatisfied_peer_deps: Option<bool>,
) -> Result<()> {
    write_fast_path_stamp_with_inputs(
        project_dir,
        options,
        preloaded_root,
        preloaded_hidden,
        false,
        None,
        funding_count,
        has_script_warnings,
        has_unsatisfied_peer_deps,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write_fast_path_stamp_with_inputs(
    project_dir: &Path,
    options: &InstallOptions,
    preloaded_root: Option<(&[u8], &Manifest)>,
    preloaded_hidden: Option<&LockfileV3>,
    preloaded_hidden_is_full_lockfile: bool,
    preloaded_lockfile: Option<(&Path, &[u8])>,
    funding_count: Option<usize>,
    has_script_warnings: Option<bool>,
    has_unsatisfied_peer_deps: Option<bool>,
) -> Result<()> {
    if !is_pre_installer_eligible(options) {
        return Ok(());
    }
    let node_modules = project_dir.join("node_modules");
    let hidden_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    if !node_modules.is_dir() || !hidden_path.is_file() {
        return Ok(());
    }
    if has_unsatisfied_peer_deps == Some(true) {
        return Ok(());
    }

    let mut normalized_opts;
    let effective_opts: &InstallOptions = if options.config_override.is_some() {
        options
    } else {
        normalized_opts = options.clone();
        let cfg = if normalized_opts.force_non_root_policy {
            Config::load(None).unwrap_or_default()
        } else {
            Config::load(Some(project_dir)).unwrap_or_default()
        };
        normalized_opts.config_override = Some(cfg.clone());
        crate::normalize_install_options_with_config(&mut normalized_opts, &cfg)?;
        &normalized_opts
    };

    let manifest_path = project_dir.join("package.json");
    let root_bytes_owned;
    let root_manifest_owned;
    let (pkg_json_bytes, root_manifest): (&[u8], &Manifest) = match preloaded_root {
        Some((b, m)) => (b, m),
        None => {
            let Ok(bytes) = std::fs::read(&manifest_path) else {
                return Ok(());
            };
            root_bytes_owned = bytes;
            let Ok(m) = Manifest::from_slice_readonly(&root_bytes_owned) else {
                return Ok(());
            };
            root_manifest_owned = m;
            (&root_bytes_owned, &root_manifest_owned)
        }
    };
    let Ok(root_meta) = std::fs::symlink_metadata(&manifest_path) else {
        return Ok(());
    };
    let Some(root_manifest_stamp) = file_stamp_from_bytes(&root_meta, pkg_json_bytes) else {
        return Ok(());
    };

    let shrinkwrap_path = project_dir.join("npm-shrinkwrap.json");
    let lockfile_path = project_dir.join("package-lock.json");
    let mut shrinkwrap_version_opt: Option<u32> = None;
    let mut package_lock_version_opt: Option<u32> = None;
    let shrinkwrap_stamp = match preloaded_lockfile {
        Some((p, bytes)) if p == shrinkwrap_path => {
            shrinkwrap_version_opt = std::str::from_utf8(bytes)
                .ok()
                .and_then(crate::detect_lockfile_version);
            file_stamp_from_path_with_bytes(&shrinkwrap_path, bytes)
        }
        _ => file_stamp_and_bytes_from_path(&shrinkwrap_path).map(|(stamp, bytes)| {
            shrinkwrap_version_opt = std::str::from_utf8(&bytes)
                .ok()
                .and_then(crate::detect_lockfile_version);
            stamp
        }),
    };
    let package_lock_stamp = match preloaded_lockfile {
        Some((p, bytes)) if p == lockfile_path => {
            if shrinkwrap_stamp.is_none() {
                package_lock_version_opt = std::str::from_utf8(bytes)
                    .ok()
                    .and_then(crate::detect_lockfile_version);
            }
            file_stamp_from_path_with_bytes(&lockfile_path, bytes)
        }
        _ => file_stamp_and_bytes_from_path(&lockfile_path).map(|(stamp, bytes)| {
            if shrinkwrap_stamp.is_none() {
                package_lock_version_opt = std::str::from_utf8(&bytes)
                    .ok()
                    .and_then(crate::detect_lockfile_version);
            }
            stamp
        }),
    };
    let lockfile_version_num = shrinkwrap_version_opt.or(package_lock_version_opt);

    let actual_owned;
    let actual: &LockfileV3 = match preloaded_hidden {
        Some(l) => l,
        None => {
            let Ok(l) = LockfileV3::from_file_readonly(&hidden_path) else {
                return Ok(());
            };
            actual_owned = l;
            &actual_owned
        }
    };

    if has_unsatisfied_peer_deps.is_none()
        && !effective_opts.legacy_peer_deps
        && actual.packages.values().any(|p| {
            p.peer_dependencies
                .as_ref()
                .is_some_and(|peers| !peers.is_empty())
        })
    {
        let proj_lock_path = crate::project_lockfile_path(project_dir);
        let proj_lock = if effective_opts.package_lock_enabled() {
            LockfileV3::load_from_file_readonly(&proj_lock_path).ok()
        } else {
            None
        };
        let peer_lock = proj_lock.as_ref().unwrap_or(actual);
        let graph = crate::peer_graph_from_lockfile(peer_lock, root_manifest);
        if crate::has_unsatisfied_peer_dependency(&graph) {
            return Ok(());
        }
    }

    let Ok(workspace_members) = discover_workspaces_from_manifest(project_dir, root_manifest)
    else {
        return Ok(());
    };
    let has_workspaces = root_manifest.workspaces.is_some() || !workspace_members.is_empty();
    let mut workspaces: Vec<WorkspaceStamp> = workspace_members
        .iter()
        .map(|member| WorkspaceStamp {
            relative_path: member.relative_path.clone(),
            pkg_json: file_stamp_from_path(&member.path.join("package.json")),
            npmrc: file_stamp_from_path(&member.path.join(".npmrc")),
        })
        .collect();
    workspaces.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    let script_warnings_flag = match has_script_warnings {
        Some(v) => v,
        None => {
            let cfg = effective_opts
                .config_override
                .as_ref()
                .expect("config_override set");
            let sp = crate::policy::ScriptPolicy::load(project_dir, cfg, false);
            let ws_paths: HashSet<String> = workspace_members
                .iter()
                .map(|m| m.relative_path.clone())
                .collect();
            !sp.warnings.is_empty()
                || crate::policy::unreviewed_scripts_warning_with_hints(
                    actual,
                    project_dir,
                    &ws_paths,
                    &sp,
                    false,
                    None,
                    None,
                )
                .is_some()
        }
    };

    let platform = effective_opts.platform();
    let (omit_dev, omit_optional, omit_peer) = effective_omit_flags(effective_opts);
    let omit_opts_owned;
    let omit_opts: &InstallOptions = if effective_opts.omit_dev == omit_dev
        && effective_opts.omit_optional == omit_optional
        && effective_opts.omit_peer == omit_peer
    {
        effective_opts
    } else {
        omit_opts_owned = InstallOptions {
            omit_dev,
            omit_optional,
            omit_peer,
            ..effective_opts.clone()
        };
        &omit_opts_owned
    };
    let platform_skipped = crate::lockfile_platform_skipped_packages(actual, &platform);

    let (stamp_path, canonical_project_dir) = resolve_fast_noop_stamp_path_inner(
        project_dir,
        effective_opts.cache_dir.as_deref(),
        effective_opts.config_override.as_ref(),
    );

    let Ok(nm_meta) = std::fs::symlink_metadata(&node_modules) else {
        return Ok(());
    };
    if !nm_meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&nm_meta) {
        return Ok(());
    }
    let Ok(nm_mtime) = nm_meta.modified() else {
        return Ok(());
    };
    let Some((nm_dir_mtime_secs, nm_dir_mtime_nanos)) = system_time_to_pair_opt(nm_mtime) else {
        return Ok(());
    };
    let Ok(hidden_bytes) = std::fs::read(&hidden_path) else {
        return Ok(());
    };
    let Ok(hidden_meta) = std::fs::symlink_metadata(&hidden_path) else {
        return Ok(());
    };
    let Ok(hidden_mtime) = hidden_meta.modified() else {
        return Ok(());
    };
    if nm_mtime > hidden_mtime {
        return Ok(());
    }
    let Some(hidden_lock_stamp) = file_stamp_from_bytes(&hidden_meta, &hidden_bytes) else {
        return Ok(());
    };
    let mtime_ceiling = hidden_mtime;

    // Scan node_modules on disk and match against hidden lockfile entries.
    // Capture directory mtime from `entry.metadata()` so top-level packages avoid a second stat.
    type CachedTopDirInfo = (PathBuf, bool, Option<(u64, u32, SystemTime)>);
    let mut disk_top_dirs: HashMap<String, CachedTopDirInfo> = HashMap::new();
    let mut scope_dirs: Vec<(String, u64, u32, u32)> = Vec::new();
    let Ok(nm_entries) = std::fs::read_dir(&node_modules) else {
        return Ok(());
    };
    let mut top_level_count: u32 = 0;
    for entry in nm_entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".rnpm-trash") {
            return Ok(());
        }
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_symlink = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &ft);
        if name_str.starts_with('@') {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                return Ok(());
            };
            if !meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&meta) {
                return Ok(());
            }
            let Ok(mtime) = meta.modified() else {
                return Ok(());
            };
            if mtime > mtime_ceiling {
                return Ok(());
            }
            let Some((secs, nanos)) = system_time_to_pair_opt(mtime) else {
                return Ok(());
            };
            let Ok(sub_entries) = std::fs::read_dir(entry.path()) else {
                return Ok(());
            };
            let mut sub_count: u32 = 0;
            for sub in sub_entries.flatten() {
                let sub_name = sub.file_name();
                let sub_str = sub_name.to_string_lossy();
                if sub_str.starts_with(".rnpm-trash") {
                    return Ok(());
                }
                if sub_str.starts_with('.') {
                    continue;
                }
                let Ok(sub_ft) = sub.file_type() else {
                    continue;
                };
                let sub_sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&sub, &sub_ft);
                if !(sub_ft.is_dir() || sub_sym) {
                    continue;
                }
                let mtime_pair = if !sub_sym {
                    sub.metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|mt| system_time_to_pair_opt(mt).map(|(s, ns)| (s, ns, mt)))
                } else {
                    None
                };
                sub_count = sub_count.saturating_add(1);
                top_level_count = top_level_count.saturating_add(1);
                disk_top_dirs.insert(
                    format!("{name_str}/{sub_str}"),
                    (sub.path(), sub_sym, mtime_pair),
                );
            }
            scope_dirs.push((name_str.to_string(), secs, nanos, sub_count));
        } else if ft.is_dir() || is_symlink {
            let mtime_pair = if !is_symlink {
                entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mt| system_time_to_pair_opt(mt).map(|(s, ns)| (s, ns, mt)))
            } else {
                None
            };
            top_level_count = top_level_count.saturating_add(1);
            disk_top_dirs.insert(
                name_str.to_string(),
                (entry.path(), is_symlink, mtime_pair),
            );
        }
    }
    scope_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    struct PendingPkgStat {
        pkg_path: PathBuf,
        rel_path: String,
        norm_key: String,
        disk_rel_name: Option<String>,
        is_sym: Option<bool>,
        dir_mtime_cached: Option<(u64, u32, SystemTime)>,
        is_link: bool,
    }

    let mut top_level_symlinks = Vec::new();
    let mut nested_nm_dir_paths = HashSet::new();
    let mut nested_scope_dir_paths = HashSet::new();
    let mut workspace_targets = Vec::new();
    let mut matched_top_keys = HashSet::new();
    let mut present_packages = HashSet::new();
    let mut pending_stats: Vec<PendingPkgStat> = Vec::with_capacity(actual.packages.len());

    for (pkg_key, pkg_info) in &actual.packages {
        if pkg_key.is_empty() || pkg_info.is_extraneous() {
            continue;
        }
        let normalized_key: Cow<str> = if pkg_key.contains('\\') {
            Cow::Owned(pkg_key.replace('\\', "/"))
        } else {
            Cow::Borrowed(pkg_key)
        };
        if !normalized_key.starts_with("node_modules/")
            && !normalized_key.contains("/node_modules/")
        {
            let ws_pkg_json = project_dir.join(normalized_key.as_ref()).join("package.json");
            let Ok(m) = std::fs::metadata(&ws_pkg_json) else {
                return Ok(());
            };
            if !m.is_file() || m.len() == 0 {
                return Ok(());
            }
            let Some((secs, nanos)) = m.modified().ok().and_then(system_time_to_pair_opt) else {
                return Ok(());
            };
            workspace_targets.push((normalized_key.into_owned(), m.len(), secs, nanos));
            continue;
        }

        if is_lockfile_pkg_skipped_or_omitted(
            actual,
            omit_opts,
            pkg_key,
            pkg_info,
            &platform,
            &platform_skipped,
        ) {
            continue;
        }

        let is_nested = normalized_key.contains("/node_modules/");
        let is_link = pkg_info.link == Some(true);
        if !is_nested {
            let rel_name = normalized_key
                .strip_prefix("node_modules/")
                .unwrap_or(normalized_key.as_ref());
            let found = disk_top_dirs.get(rel_name).map(|v| (rel_name.to_string(), v));
            #[cfg(any(windows, target_os = "macos"))]
            let found = found.or_else(|| {
                disk_top_dirs
                    .iter()
                    .find(|(k, (pkg_path, _, _))| {
                        k.eq_ignore_ascii_case(rel_name)
                            && case_folded_path_resolves_to(
                                project_dir,
                                normalized_key.as_ref(),
                                pkg_path,
                            )
                    })
                    .map(|(k, v)| (k.clone(), v))
            });
            let Some((disk_rel_name, (pkg_path, is_sym, dir_mtime_cached))) = found else {
                return Ok(());
            };
            if is_link && !*is_sym {
                return Ok(());
            }
            pending_stats.push(PendingPkgStat {
                pkg_path: pkg_path.clone(),
                rel_path: format!("node_modules/{disk_rel_name}"),
                norm_key: normalized_key.into_owned(),
                disk_rel_name: Some(disk_rel_name),
                is_sym: Some(*is_sym),
                dir_mtime_cached: *dir_mtime_cached,
                is_link,
            });
        } else {
            let folder_path = project_dir.join(normalized_key.as_ref());
            let norm_owned = normalized_key.into_owned();
            pending_stats.push(PendingPkgStat {
                pkg_path: folder_path,
                rel_path: norm_owned.clone(),
                norm_key: norm_owned,
                disk_rel_name: None,
                is_sym: None,
                dir_mtime_cached: None,
                is_link,
            });
        }
    }

    fn stat_pending_pkg(
        item: &PendingPkgStat,
        mtime_ceiling: SystemTime,
    ) -> Option<(u64, u32, bool)> {
        let ((dir_secs, dir_nanos, dir_mtime), actual_is_sym) =
            if let (Some(false), Some(cached)) = (item.is_sym, item.dir_mtime_cached) {
                (cached, false)
            } else {
                let dir_meta = std::fs::symlink_metadata(&item.pkg_path).ok()?;
                let is_sym = item
                    .is_sym
                    .unwrap_or_else(|| rnpm_fs::is_reparse_or_symlink_meta(&dir_meta));
                let dir_mtime = dir_meta.modified().ok()?;
                let (s, ns) = system_time_to_pair_opt(dir_mtime)?;
                ((s, ns, dir_mtime), is_sym)
            };
        if item.is_link && !actual_is_sym {
            return None;
        }
        if (actual_is_sym || item.is_link) && !item.pkg_path.exists() {
            return None;
        }
        if dir_mtime > mtime_ceiling {
            return None;
        }
        let pj_meta = std::fs::metadata(item.pkg_path.join("package.json")).ok()?;
        if !pj_meta.is_file() || pj_meta.len() == 0 {
            return None;
        }
        Some((dir_secs, dir_nanos, actual_is_sym || item.is_link))
    }

    let mut installed_packages: Vec<InstalledPkgStamp> = Vec::with_capacity(pending_stats.len());
    if pending_stats.len() >= 24 {
        type StatResult = (usize, u64, u32, bool);
        let workers = (pending_stats.len() / 8).clamp(2, 8);
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let aborted = std::sync::atomic::AtomicBool::new(false);
        let chunks: std::sync::Mutex<Vec<Vec<StatResult>>> =
            std::sync::Mutex::new(Vec::with_capacity(workers));
        rnpm_fs::run_parallel(workers, &|| {
            let mut local = Vec::new();
            while !aborted.load(std::sync::atomic::Ordering::Relaxed) {
                let start = next_idx.fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                if start >= pending_stats.len() {
                    break;
                }
                let end = (start + 4).min(pending_stats.len());
                for (offset, item) in pending_stats[start..end].iter().enumerate() {
                    let Some((secs, nanos, must_sym)) = stat_pending_pkg(item, mtime_ceiling)
                    else {
                        aborted.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    };
                    local.push((start + offset, secs, nanos, must_sym));
                }
            }
            if !local.is_empty() {
                chunks.lock().unwrap_or_else(|e| e.into_inner()).push(local);
            }
        });
        if aborted.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let mut flat: Vec<StatResult> = chunks
            .into_inner()
            .unwrap_or_else(|e| e.into_inner())
            .into_iter()
            .flatten()
            .collect();
        flat.sort_unstable_by_key(|(idx, ..)| *idx);
        if flat.len() != pending_stats.len() {
            return Ok(());
        }
        for ((_, dir_secs, dir_nanos, must_be_symlink), item) in
            flat.into_iter().zip(pending_stats)
        {
            if let Some(disk_rel_name) = item.disk_rel_name {
                matched_top_keys.insert(disk_rel_name.clone());
                if must_be_symlink {
                    top_level_symlinks.push(disk_rel_name);
                }
            } else if let Some(idx) = item.norm_key.rfind("/node_modules/") {
                let nm_rel = &item.norm_key[..idx + "/node_modules".len()];
                nested_nm_dir_paths.insert(nm_rel.to_string());
                let pkg_part = &item.norm_key[idx + "/node_modules/".len()..];
                if let Some((scope, _)) = pkg_part.split_once('/') {
                    if scope.starts_with('@') {
                        nested_scope_dir_paths.insert(format!("{nm_rel}/{scope}"));
                    }
                }
            }
            present_packages.insert(item.norm_key);
            installed_packages.push(InstalledPkgStamp {
                rel_path: item.rel_path,
                dir_mtime_secs: dir_secs,
                dir_mtime_nanos: dir_nanos,
                must_be_symlink,
            });
        }
    } else {
        for item in pending_stats {
            let Some((dir_secs, dir_nanos, must_be_symlink)) =
                stat_pending_pkg(&item, mtime_ceiling)
            else {
                return Ok(());
            };
            if let Some(disk_rel_name) = item.disk_rel_name {
                matched_top_keys.insert(disk_rel_name.clone());
                if must_be_symlink {
                    top_level_symlinks.push(disk_rel_name);
                }
            } else if let Some(idx) = item.norm_key.rfind("/node_modules/") {
                let nm_rel = &item.norm_key[..idx + "/node_modules".len()];
                nested_nm_dir_paths.insert(nm_rel.to_string());
                let pkg_part = &item.norm_key[idx + "/node_modules/".len()..];
                if let Some((scope, _)) = pkg_part.split_once('/') {
                    if scope.starts_with('@') {
                        nested_scope_dir_paths.insert(format!("{nm_rel}/{scope}"));
                    }
                }
            }
            present_packages.insert(item.norm_key);
            installed_packages.push(InstalledPkgStamp {
                rel_path: item.rel_path,
                dir_mtime_secs: dir_secs,
                dir_mtime_nanos: dir_nanos,
                must_be_symlink,
            });
        }
    }

    // Refuse to stamp if there are extraneous directories on disk.
    if matched_top_keys.len() != disk_top_dirs.len() {
        return Ok(());
    }

    top_level_symlinks.sort();
    installed_packages.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut nested_nm_dirs = Vec::new();
    for nm_rel in nested_nm_dir_paths {
        let p = project_dir.join(&nm_rel);
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            return Ok(());
        };
        if !m.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&m) {
            return Ok(());
        }
        let Ok(mtime) = m.modified() else {
            return Ok(());
        };
        if mtime > mtime_ceiling {
            return Ok(());
        }
        let Some((secs, nanos)) = system_time_to_pair_opt(mtime) else {
            return Ok(());
        };
        let Ok(entries) = std::fs::read_dir(&p) else {
            return Ok(());
        };
        let mut count: u32 = 0;
        for entry in entries.flatten() {
            let n = entry.file_name();
            let ns = n.to_string_lossy();
            if ns.starts_with(".rnpm-trash") {
                return Ok(());
            }
            if !ns.starts_with('.') {
                count = count.saturating_add(1);
            }
        }
        nested_nm_dirs.push((nm_rel, secs, nanos, count));
    }

    let mut nested_scope_dirs = Vec::new();
    for scope_rel in nested_scope_dir_paths {
        let p = project_dir.join(&scope_rel);
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            return Ok(());
        };
        if !m.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&m) {
            return Ok(());
        }
        let Ok(mtime) = m.modified() else {
            return Ok(());
        };
        if mtime > mtime_ceiling {
            return Ok(());
        }
        let Some((secs, nanos)) = system_time_to_pair_opt(mtime) else {
            return Ok(());
        };
        let Ok(entries) = std::fs::read_dir(&p) else {
            return Ok(());
        };
        let mut count: u32 = 0;
        for entry in entries.flatten() {
            let n = entry.file_name();
            let ns = n.to_string_lossy();
            if ns.starts_with(".rnpm-trash") {
                return Ok(());
            }
            if !ns.starts_with('.') {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                let sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &ft);
                if ft.is_dir() || sym {
                    count = count.saturating_add(1);
                }
            }
        }
        nested_scope_dirs.push((scope_rel, secs, nanos, count));
    }

    nested_nm_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    nested_scope_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    workspace_targets.sort_by(|a, b| a.0.cmp(&b.0));

    let mut expected_bin_cmds = Vec::new();
    let mut expected_bin_files = Vec::new();
    let bin_dir = node_modules.join(".bin");
    let bin_dir_meta = std::fs::symlink_metadata(&bin_dir).ok();
    let bin_dir_exists = bin_dir_meta.as_ref().is_some_and(|m| m.is_dir());
    let mut bin_dir_stamp: Option<(u64, u32, u32)> = None;
    if effective_opts.bin_links {
        let known_bins = build_known_bins_map(actual);
        let mut bin_files_on_disk = HashSet::new();
        let mut bin_entry_count: u32 = 0;
        if bin_dir_exists {
            if let Ok(entries) = std::fs::read_dir(&bin_dir) {
                for entry in entries.flatten() {
                    bin_entry_count = bin_entry_count.saturating_add(1);
                    let s = entry.file_name().to_string_lossy().to_string();
                    #[cfg(windows)]
                    bin_files_on_disk.insert(s.to_ascii_lowercase());
                    #[cfg(not(windows))]
                    bin_files_on_disk.insert(s);
                }
            }
            if let Some((secs, nanos)) = bin_dir_meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(system_time_to_pair_opt)
            {
                bin_dir_stamp = Some((secs, nanos, bin_entry_count));
            }
        }
        let mut cmd_set = HashSet::new();
        for (loc, bins) in &known_bins {
            let normalized: Cow<str> = if loc.contains('\\') {
                Cow::Owned(loc.replace('\\', "/"))
            } else {
                Cow::Borrowed(loc)
            };
            if !present_packages.contains(normalized.as_ref()) {
                continue;
            }
            let is_top_level = normalized
                .strip_prefix("node_modules/")
                .is_some_and(|rest| !rest.contains("/node_modules/"));
            if !is_top_level {
                continue;
            }
            for (bin_name, _) in bins {
                if !bin_dir_exists || !bin_shim_exists(&bin_files_on_disk, bin_name) {
                    return Ok(());
                }
                cmd_set.insert(bin_name.clone());
            }
        }
        expected_bin_cmds = cmd_set.into_iter().collect();
        expected_bin_cmds.sort();

        if bin_dir_exists && !expected_bin_cmds.is_empty() {
            let mut files_set = HashSet::new();
            for cmd in &expected_bin_cmds {
                #[cfg(windows)]
                {
                    let lower = cmd.to_ascii_lowercase();
                    for candidate in [format!("{lower}.cmd"), lower.clone(), format!("{lower}.ps1")] {
                        if bin_files_on_disk.contains(&candidate) {
                            files_set.insert(candidate);
                        }
                    }
                }
                #[cfg(not(windows))]
                {
                    if bin_files_on_disk.contains(cmd) {
                        files_set.insert(cmd.clone());
                    }
                }
            }
            expected_bin_files = files_set.into_iter().collect();
            expected_bin_files.sort();
        }
    }

    let resolved_funding = match funding_count {
        Some(c) => Some(c as u64),
        None => Some(crate::compute_top_level_funding_count(
            effective_opts,
            actual,
            project_dir,
            Some(&platform_skipped),
            &HashMap::new(),
            &HashMap::new(),
        ) as u64),
    };

    let cfg = effective_opts
        .config_override
        .as_ref()
        .expect("config_override set");
    let (
        NpmrcAndAncestorProbes {
            npmrc_probes,
            ancestor_probes,
            npmrc_env_vars,
        },
        mut rc_file_cache,
    ) = collect_npmrc_and_ancestor_probes(project_dir, cfg);
    let env_fingerprint = compute_relevant_env_fingerprint();
    let process_cli_fp = compute_process_cli_fingerprint();
    let cli_flags_fp = effective_opts
        .cli_flags_fingerprint
        .unwrap_or_else(|| cli_flags_fingerprint_from_options(effective_opts));
    let has_dev_engines = has_dev_engines_field(pkg_json_bytes);
    let inventory = if preloaded_hidden_is_full_lockfile {
        (present_packages.len() + workspace_targets.len() + 1) as u64
    } else {
        (actual.packages.len() + usize::from(!actual.packages.contains_key(""))) as u64
    };
    let options_config_hash = compute_fast_path_options_config_hash_with_rc_cache(
        project_dir,
        effective_opts,
        lockfile_version_num,
        &mut rc_file_cache,
    );

    let default_audit = cfg.get_bool("audit").unwrap_or(true);
    let default_fund = cfg.get_bool("fund").unwrap_or(true);
    let default_silent =
        cfg.get("loglevel") == Some("silent") || cfg.get_bool("silent").unwrap_or(false);
    let default_force = cfg.get_bool("force").unwrap_or(false)
        || cfg.get_bool("json").unwrap_or(false)
        || cfg.get_bool("long").unwrap_or(false)
        || cfg.get_bool("timing").unwrap_or(false)
        || cfg.get_bool("global").unwrap_or(false)
        || cfg.get_bool("dry-run").unwrap_or(false)
        || cfg.get_bool("workspaces").unwrap_or(false)
        || cfg.get("workspace").is_some_and(|v| !v.is_empty());
    let default_offline = effective_opts.offline;
    let default_ignore_scripts = effective_opts.ignore_scripts;
    let default_registry = effective_opts
        .registry_url
        .clone()
        .unwrap_or_else(|| cfg.npmrc.registry.to_string());

    let stamp = FastPathStamp {
        canonical_project_dir,
        rnpm_version: env!("CARGO_PKG_VERSION").to_string(),
        host_os: std::env::consts::OS.to_string(),
        host_arch: std::env::consts::ARCH.to_string(),
        options_config_hash,
        env_fingerprint,
        npmrc_env_vars,
        process_cli_fp,
        cli_flags_fp,
        npmrc_probes,
        ancestor_probes,
        default_audit,
        default_fund,
        default_silent,
        default_force,
        default_offline,
        default_ignore_scripts,
        default_registry,
        root_manifest: root_manifest_stamp,
        shrinkwrap: shrinkwrap_stamp,
        package_lock: package_lock_stamp,
        hidden_lock: hidden_lock_stamp,
        nm_dir_mtime_secs,
        nm_dir_mtime_nanos,
        top_level_count,
        inventory,
        funding_count: resolved_funding,
        has_dev_engines,
        root_has_install_hooks: crate::root_has_install_hooks(root_manifest),
        has_script_warnings: script_warnings_flag,
        has_unsatisfied_peer_deps: false,
        bin_links_enabled: effective_opts.bin_links,
        bin_dir_stamp,
        expected_bin_cmds,
        expected_bin_files,
        has_workspaces,
        workspaces,
        scope_dirs,
        nested_nm_dirs,
        nested_scope_dirs,
        top_level_symlinks,
        installed_packages,
        workspace_targets,
    };

    // Never write into node_modules/ — persist atomically under <cache_dir>/.rnpm-fast-noop/.
    if let Some(parent) = stamp_path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return Ok(());
        }
    }
    let encoded = stamp.encode();
    let seq = TEMP_STAMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        stamp_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("stamp"),
        std::process::id(),
        seq
    );
    let tmp_path = stamp_path.with_file_name(tmp_name);
    let write_ok = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(&encoded)?;
            f.flush()
        })
        .is_ok();
    if !write_ok {
        let _ = std::fs::remove_file(&tmp_path);
        return Ok(());
    }
    if std::fs::rename(&tmp_path, &stamp_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }

    Ok(())
}

fn verify_stamp_filesystem_and_inputs(
    project_dir: &Path,
    canonical_project_dir: &str,
    stamp: &FastPathStamp,
    ignore_scripts: bool,
    silent: bool,
    verify_npmrc_and_env: bool,
) -> Option<(Option<u32>, Vec<u8>)> {
    if stamp.rnpm_version != env!("CARGO_PKG_VERSION")
        || stamp.host_os != std::env::consts::OS
        || stamp.host_arch != std::env::consts::ARCH
        || stamp.canonical_project_dir != canonical_project_dir
    {
        return None;
    }
    if stamp.default_force
        || stamp.has_dev_engines
        || stamp.root_has_install_hooks
        || stamp.has_unsatisfied_peer_deps
    {
        return None;
    }
    if stamp.has_script_warnings && !ignore_scripts && !silent {
        return None;
    }

    if verify_npmrc_and_env {
        if compute_relevant_env_fingerprint() != stamp.env_fingerprint
            || compute_process_cli_fingerprint() != stamp.process_cli_fp
        {
            return None;
        }
        for (name, expected_val) in &stamp.npmrc_env_vars {
            if std::env::var(name).ok().as_deref() != expected_val.as_deref() {
                return None;
            }
        }
        for probe in &stamp.npmrc_probes {
            let p = Path::new(&probe.path);
            match &probe.stamp {
                Some(exp) => {
                    verify_file_stamp(p, exp)?;
                }
                None => {
                    if std::fs::symlink_metadata(p).is_ok() {
                        return None;
                    }
                }
            }
        }
    }

    for anc in &stamp.ancestor_probes {
        let p = Path::new(&anc.path);
        match &anc.stamp {
            Some(exp) => {
                verify_file_stamp(p, exp)?;
            }
            None => {
                if std::fs::symlink_metadata(p).is_ok() {
                    return None;
                }
            }
        }
    }

    let manifest_path = project_dir.join("package.json");
    let (_, root_bytes) = verify_file_stamp(&manifest_path, &stamp.root_manifest)?;

    let shrinkwrap_path = project_dir.join("npm-shrinkwrap.json");
    let lockfile_path = project_dir.join("package-lock.json");
    let mut lockfile_version_num = None;

    match &stamp.shrinkwrap {
        Some(expected_sw) => {
            let (_, sw_bytes) = verify_file_stamp(&shrinkwrap_path, expected_sw)?;
            lockfile_version_num = std::str::from_utf8(&sw_bytes)
                .ok()
                .and_then(crate::detect_lockfile_version);
        }
        None => {
            if std::fs::symlink_metadata(&shrinkwrap_path).is_ok() {
                return None;
            }
        }
    }

    match &stamp.package_lock {
        Some(expected_pl) => {
            let (_, pl_bytes) = verify_file_stamp(&lockfile_path, expected_pl)?;
            if lockfile_version_num.is_none() {
                lockfile_version_num = std::str::from_utf8(&pl_bytes)
                    .ok()
                    .and_then(crate::detect_lockfile_version);
            }
        }
        None => {
            if std::fs::symlink_metadata(&lockfile_path).is_ok() {
                return None;
            }
        }
    }

    let hidden_path = project_dir.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
    let (hidden_mtime, _) = verify_file_stamp(&hidden_path, &stamp.hidden_lock)?;

    let node_modules = project_dir.join("node_modules");
    let nm_meta = std::fs::symlink_metadata(&node_modules).ok()?;
    if !nm_meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&nm_meta) {
        return None;
    }
    let nm_mtime = nm_meta.modified().ok()?;
    let (nm_secs, nm_nanos) = system_time_to_pair_opt(nm_mtime)?;
    if nm_secs != stamp.nm_dir_mtime_secs
        || nm_nanos != stamp.nm_dir_mtime_nanos
        || nm_mtime > hidden_mtime
    {
        return None;
    }

    if dir_has_leftover_trash(project_dir) {
        return None;
    }

    if stamp.has_workspaces {
        let manifest = Manifest::from_slice_readonly(&root_bytes).ok()?;
        let mut current_members =
            discover_workspaces_from_manifest(project_dir, &manifest).ok()?;
        current_members.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        if current_members.len() != stamp.workspaces.len() {
            return None;
        }
        for (member, expected_ws) in current_members.iter().zip(&stamp.workspaces) {
            if member.relative_path != expected_ws.relative_path {
                return None;
            }
            let member_pkg = member.path.join("package.json");
            match &expected_ws.pkg_json {
                Some(exp) => {
                    verify_file_stamp(&member_pkg, exp)?;
                }
                None => {
                    if std::fs::symlink_metadata(&member_pkg).is_ok() {
                        return None;
                    }
                }
            }
            let member_npmrc = member.path.join(".npmrc");
            match &expected_ws.npmrc {
                Some(exp) => {
                    verify_file_stamp(&member_npmrc, exp)?;
                }
                None => {
                    if std::fs::symlink_metadata(&member_npmrc).is_ok() {
                        return None;
                    }
                }
            }
        }
    }

    let scope_map: HashMap<&str, (u64, u32, u32)> = stamp
        .scope_dirs
        .iter()
        .map(|(n, s, ns, c)| (n.as_str(), (*s, *ns, *c)))
        .collect();
    let sym_set: HashSet<&str> = stamp.top_level_symlinks.iter().map(String::as_str).collect();

    let nm_entries = std::fs::read_dir(&node_modules).ok()?;
    let mut matched_scopes = 0usize;
    let mut top_count: u32 = 0;
    let mut seen_symlinks = 0usize;
    let mut top_pkg_stats: HashMap<String, (u64, u32, bool, SystemTime)> =
        HashMap::with_capacity(stamp.top_level_count as usize);
    for entry in nm_entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".rnpm-trash") {
            return None;
        }
        if name_str.starts_with('.') {
            continue;
        }
        let ft = entry.file_type().ok()?;
        let is_sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &ft);
        if name_str.starts_with('@') {
            let &(exp_secs, exp_nanos, exp_count) = scope_map.get(name_str.as_ref())?;
            let meta = std::fs::symlink_metadata(entry.path()).ok()?;
            if !meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&meta) {
                return None;
            }
            let (secs, nanos) = meta.modified().ok().and_then(system_time_to_pair_opt)?;
            if secs != exp_secs || nanos != exp_nanos {
                return None;
            }
            matched_scopes += 1;
            let sub_entries = std::fs::read_dir(entry.path()).ok()?;
            let mut sub_count: u32 = 0;
            for sub in sub_entries.flatten() {
                let sub_name = sub.file_name();
                let sub_str = sub_name.to_string_lossy();
                if sub_str.starts_with(".rnpm-trash") {
                    return None;
                }
                if sub_str.starts_with('.') {
                    continue;
                }
                let sub_ft = sub.file_type().ok()?;
                let sub_sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&sub, &sub_ft);
                if !(sub_ft.is_dir() || sub_sym) {
                    continue;
                }
                sub_count = sub_count.saturating_add(1);
                top_count = top_count.saturating_add(1);
                let rel = format!("{name_str}/{sub_str}");
                if sym_set.contains(rel.as_str()) {
                    if !sub_sym {
                        return None;
                    }
                    seen_symlinks += 1;
                }
                if !sub_sym {
                    if let Some((s, ns, mt)) = sub
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|mt| system_time_to_pair_opt(mt).map(|(s, ns)| (s, ns, mt)))
                    {
                        top_pkg_stats.insert(rel, (s, ns, false, mt));
                    }
                }
            }
            if sub_count != exp_count {
                return None;
            }
        } else if ft.is_dir() || is_sym {
            top_count = top_count.saturating_add(1);
            if sym_set.contains(name_str.as_ref()) {
                if !is_sym {
                    return None;
                }
                seen_symlinks += 1;
            }
            if !is_sym {
                if let Some((s, ns, mt)) = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mt| system_time_to_pair_opt(mt).map(|(s, ns)| (s, ns, mt)))
                {
                    top_pkg_stats.insert(name_str.into_owned(), (s, ns, false, mt));
                }
            }
        }
    }
    if matched_scopes != stamp.scope_dirs.len()
        || top_count != stamp.top_level_count
        || seen_symlinks != stamp.top_level_symlinks.len()
    {
        return None;
    }

    if stamp.bin_links_enabled {
        let bin_dir = node_modules.join(".bin");
        match stamp.bin_dir_stamp {
            Some((exp_secs, exp_nanos, exp_count)) => {
                let b_meta = std::fs::symlink_metadata(&bin_dir).ok()?;
                if !b_meta.is_dir() {
                    return None;
                }
                let (secs, nanos) = b_meta.modified().ok().and_then(system_time_to_pair_opt)?;
                if secs != exp_secs || nanos != exp_nanos {
                    return None;
                }
                let mut count: u32 = 0;
                for _ in std::fs::read_dir(&bin_dir).ok()?.flatten() {
                    count = count.saturating_add(1);
                }
                if count != exp_count {
                    return None;
                }
            }
            None => {
                if !stamp.expected_bin_cmds.is_empty()
                    || !stamp.expected_bin_files.is_empty()
                    || std::fs::symlink_metadata(&bin_dir).is_ok()
                {
                    return None;
                }
            }
        }
    }

    fn verify_one_installed_pkg(
        project_dir: &Path,
        pkg: &InstalledPkgStamp,
        hidden_mtime: SystemTime,
        top_pkg_stats: &HashMap<String, (u64, u32, bool, SystemTime)>,
    ) -> bool {
        let pkg_dir = project_dir.join(&pkg.rel_path);
        let cached = if !pkg.must_be_symlink {
            pkg.rel_path
                .strip_prefix("node_modules/")
                .filter(|rest| !rest.contains("/node_modules/"))
                .and_then(|rest| top_pkg_stats.get(rest))
        } else {
            None
        };
        if let Some(&(secs, nanos, is_sym, mtime)) = cached {
            if is_sym
                || secs != pkg.dir_mtime_secs
                || nanos != pkg.dir_mtime_nanos
                || mtime > hidden_mtime
            {
                return false;
            }
        } else {
            let Ok(meta) = std::fs::symlink_metadata(&pkg_dir) else {
                return false;
            };
            let is_sym = rnpm_fs::is_reparse_or_symlink_meta(&meta);
            if pkg.must_be_symlink {
                if !is_sym || !pkg_dir.exists() {
                    return false;
                }
            } else if !meta.is_dir() || is_sym {
                return false;
            }
            let Ok(mtime) = meta.modified() else {
                return false;
            };
            let Some((secs, nanos)) = system_time_to_pair_opt(mtime) else {
                return false;
            };
            if secs != pkg.dir_mtime_secs || nanos != pkg.dir_mtime_nanos || mtime > hidden_mtime {
                return false;
            }
        }
        let Ok(pj_meta) = std::fs::metadata(pkg_dir.join("package.json")) else {
            return false;
        };
        pj_meta.is_file() && pj_meta.len() > 0
    }

    if stamp.installed_packages.len() >= 24 {
        let workers = (stamp.installed_packages.len() / 8).clamp(2, 8);
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicBool::new(false);
        let pkgs = &stamp.installed_packages[..];
        let stats_ref = &top_pkg_stats;
        rnpm_fs::run_parallel(workers, &|| {
            while !failed.load(std::sync::atomic::Ordering::Relaxed) {
                let start = next_idx.fetch_add(4, std::sync::atomic::Ordering::Relaxed);
                if start >= pkgs.len() {
                    break;
                }
                let end = (start + 4).min(pkgs.len());
                for pkg in &pkgs[start..end] {
                    if !verify_one_installed_pkg(project_dir, pkg, hidden_mtime, stats_ref) {
                        failed.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                }
            }
        });
        if failed.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
    } else {
        for pkg in &stamp.installed_packages {
            if !verify_one_installed_pkg(project_dir, pkg, hidden_mtime, &top_pkg_stats) {
                return None;
            }
        }
    }

    for (nm_rel, exp_secs, exp_nanos, exp_count) in &stamp.nested_nm_dirs {
        let p = project_dir.join(nm_rel);
        let meta = std::fs::symlink_metadata(&p).ok()?;
        if !meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&meta) {
            return None;
        }
        let (secs, nanos) = meta.modified().ok().and_then(system_time_to_pair_opt)?;
        if secs != *exp_secs || nanos != *exp_nanos {
            return None;
        }
        let mut count: u32 = 0;
        for entry in std::fs::read_dir(&p).ok()?.flatten() {
            let n = entry.file_name();
            let ns = n.to_string_lossy();
            if ns.starts_with(".rnpm-trash") {
                return None;
            }
            if !ns.starts_with('.') {
                count = count.saturating_add(1);
            }
        }
        if count != *exp_count {
            return None;
        }
    }

    for (scope_rel, exp_secs, exp_nanos, exp_count) in &stamp.nested_scope_dirs {
        let p = project_dir.join(scope_rel);
        let meta = std::fs::symlink_metadata(&p).ok()?;
        if !meta.is_dir() || rnpm_fs::is_reparse_or_symlink_meta(&meta) {
            return None;
        }
        let (secs, nanos) = meta.modified().ok().and_then(system_time_to_pair_opt)?;
        if secs != *exp_secs || nanos != *exp_nanos {
            return None;
        }
        let mut count: u32 = 0;
        for entry in std::fs::read_dir(&p).ok()?.flatten() {
            let n = entry.file_name();
            let ns = n.to_string_lossy();
            if ns.starts_with(".rnpm-trash") {
                return None;
            }
            if !ns.starts_with('.') {
                let ft = entry.file_type().ok()?;
                let sym = rnpm_fs::is_dir_entry_reparse_or_symlink(&entry, &ft);
                if ft.is_dir() || sym {
                    count = count.saturating_add(1);
                }
            }
        }
        if count != *exp_count {
            return None;
        }
    }

    for (ws_rel, exp_len, exp_secs, exp_nanos) in &stamp.workspace_targets {
        let pj = project_dir.join(ws_rel).join("package.json");
        let meta = std::fs::metadata(&pj).ok()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() != *exp_len {
            return None;
        }
        let (secs, nanos) = meta.modified().ok().and_then(system_time_to_pair_opt)?;
        if secs != *exp_secs || nanos != *exp_nanos {
            return None;
        }
    }

    Some((lockfile_version_num, root_bytes))
}

/// Ultra-lightweight pre-`Config::load` hot-noop sidecar check stored under `<cache_dir>/.rnpm-fast-noop/`.
///
/// Validates CLI flags, relevant env vars, `.npmrc` chain (including absent files), manifests,
/// lockfiles, and `node_modules` tree integrity without calling `Config::load`, `Installer::new`,
/// `Cache::new`, `PackStore::new`, `ScriptPolicy::load`, or spawning Tokio/worker threads.
pub fn try_pre_config_hot_noop_sync(
    query: &PreConfigNoopQuery<'_>,
) -> Result<Option<PreConfigHotNoopHit>> {
    let (stamp_path, canonical_dir_key) =
        resolve_fast_noop_stamp_path_inner(query.project_dir, query.cache_dir, None);
    let Ok(stamp_bytes) = std::fs::read(&stamp_path) else {
        return Ok(None);
    };
    let Some(stamp) = FastPathStamp::decode_and_verify(&stamp_bytes) else {
        return Ok(None);
    };

    let (omit_dev, omit_optional, omit_peer) = parse_omit_flags(query.omit, query.include);
    let query_cli_fp = compute_cli_flags_fingerprint(
        omit_dev,
        omit_optional,
        omit_peer,
        query.include,
        query.ignore_scripts,
        query.foreground_scripts,
        query.strict_sandbox,
        query.legacy_peer_deps,
        query.strict_peer_deps,
        query.offline,
        query.bin_links_override,
        query.install_strategy,
        query.os,
        query.cpu,
        query.libc,
        query.registry_url,
        query.cache_dir,
        query.package_lock_override,
        query.no_package_lock,
        query.format_package_lock_override,
        query.no_format_package_lock,
        query.lockfile_version,
    );
    if query_cli_fp != stamp.cli_flags_fp {
        debug!("Pre-config fast path miss: CLI flags mismatch");
        return Ok(None);
    }

    let effective_ignore = query.ignore_scripts || stamp.default_ignore_scripts;
    let effective_silent = query.silent || stamp.default_silent;
    if verify_stamp_filesystem_and_inputs(
        query.project_dir,
        &canonical_dir_key,
        &stamp,
        effective_ignore,
        effective_silent,
        true,
    )
    .is_none()
    {
        return Ok(None);
    }

    let (lockfile_path, _) = crate::resolve_lockfile_path(query.project_dir);
    Ok(Some(PreConfigHotNoopHit {
        inventory: stamp.inventory as usize,
        funding_count: stamp.funding_count.map(|c| c as usize),
        default_audit: stamp.default_audit,
        default_fund: stamp.default_fund,
        default_silent: stamp.default_silent,
        default_offline: stamp.default_offline,
        default_registry: stamp.default_registry,
        lockfile_path,
    }))
}

/// Pre-`Installer::new` hot-noop fast path using the out-of-tree sidecar in `<cache_dir>/.rnpm-fast-noop/`.
///
/// Validates all project manifests, lockfiles, configs, CLI options, `node_modules` tree,
/// package manifests, and `.bin` shims without initializing `Installer`, `Cache`, `PackStore`,
/// or `RegistryClient`. Returns `Ok(None)` on any mismatch or ineligible condition.
pub fn try_pre_installer_hot_noop_sync(
    options: &InstallOptions,
) -> Result<Option<crate::InstallSummary>> {
    if !is_pre_installer_eligible(options) {
        debug!("Pre-installer fast path miss: ineligible options");
        return Ok(None);
    }
    let project_dir = &options.project_dir;

    let mut normalized_opts;
    let effective_opts: &InstallOptions;
    let (stamp_path, canonical_dir_key, stamp_bytes) = if options.config_override.is_some() {
        effective_opts = options;
        let (path, key) = resolve_fast_noop_stamp_path_inner(
            project_dir,
            options.cache_dir.as_deref(),
            options.config_override.as_ref(),
        );
        let Ok(bytes) = std::fs::read(&path) else {
            debug!("Pre-installer fast path miss: stamp unreadable");
            return Ok(None);
        };
        (path, key, bytes)
    } else {
        // When cache root is pinned via explicit options/CLI/env, it cannot be overridden
        // by `.npmrc`, so a missing stamp lets cold callers return before calling `Config::load`.
        let cache_pinned_outside_npmrc = options
            .cache_dir
            .as_deref()
            .is_some_and(|p| !p.as_os_str().is_empty())
            || rnpm_config::get_process_cli_overrides()
                .as_ref()
                .and_then(|o| o.get("cache"))
                .is_some_and(|s| !s.is_empty())
            || env_npm_config_cache_dir().is_some();
        let (pre_path, _) =
            resolve_fast_noop_stamp_path_inner(project_dir, options.cache_dir.as_deref(), None);
        let pre_bytes = if cache_pinned_outside_npmrc {
            match std::fs::read(&pre_path) {
                Ok(b) => Some(b),
                Err(_) => {
                    debug!("Pre-installer fast path miss: stamp unreadable");
                    return Ok(None);
                }
            }
        } else {
            None
        };

        normalized_opts = options.clone();
        let cfg = if normalized_opts.force_non_root_policy {
            Config::load(None).unwrap_or_default()
        } else {
            Config::load(Some(project_dir)).unwrap_or_default()
        };
        normalized_opts.config_override = Some(cfg.clone());
        if crate::normalize_install_options_with_config(&mut normalized_opts, &cfg).is_err() {
            debug!("Pre-installer fast path miss: normalize options failed");
            return Ok(None);
        }
        effective_opts = &normalized_opts;

        let (cfg_path, cfg_key) = resolve_fast_noop_stamp_path_inner(
            project_dir,
            effective_opts.cache_dir.as_deref(),
            effective_opts.config_override.as_ref(),
        );
        let bytes = if let Some(b) = pre_bytes.filter(|_| cfg_path == pre_path) {
            b
        } else {
            let Ok(b) = std::fs::read(&cfg_path) else {
                debug!("Pre-installer fast path miss: stamp unreadable");
                return Ok(None);
            };
            b
        };
        (cfg_path, cfg_key, bytes)
    };
    let _ = &stamp_path;
    let Some(stamp) = FastPathStamp::decode_and_verify(&stamp_bytes) else {
        debug!("Pre-installer fast path miss: stamp decode/checksum failed");
        return Ok(None);
    };

    if stamp.bin_links_enabled != effective_opts.bin_links {
        debug!("Pre-installer fast path miss: bin_links mismatch");
        return Ok(None);
    }

    let Some((lockfile_version_num, _)) = verify_stamp_filesystem_and_inputs(
        project_dir,
        &canonical_dir_key,
        &stamp,
        effective_opts.ignore_scripts,
        effective_opts.silent,
        false,
    ) else {
        return Ok(None);
    };

    let current_opts_hash =
        compute_fast_path_options_config_hash(project_dir, effective_opts, lockfile_version_num);
    if current_opts_hash != stamp.options_config_hash {
        debug!("Pre-installer fast path miss: options/config hash mismatch");
        return Ok(None);
    }

    debug!("Pre-installer fast path HIT (inventory={})", stamp.inventory);
    let (resolved_lock_path, _) = crate::resolve_lockfile_path(project_dir);
    Ok(Some(crate::InstallSummary {
        reify: Some(crate::ReifyReport {
            changes: Vec::new(),
            inventory: stamp.inventory as usize,
            peer_warnings: Vec::new(),
        }),
        packages_installed: 0,
        cache_hits: 0,
        cache_misses: 0,
        lockfile_path: resolved_lock_path,
        timing: None,
        funding_count: stamp.funding_count.map(|c| c as usize),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rnpm_lockfile::LockfilePackage;
    use std::collections::BTreeMap;
    use tempfile::tempdir;

    #[test]
    fn test_compute_project_fingerprint_includes_strategy() {
        let tmp = tempdir().unwrap();
        let pkg_json = tmp.path().join("package.json");
        std::fs::write(&pkg_json, r#"{"name": "test-pkg", "version": "1.0.0"}"#).unwrap();

        let mut opts1 = InstallOptions::default();
        opts1.project_dir = tmp.path().to_path_buf();
        opts1.install_strategy = InstallStrategy::Hoisted;

        let mut opts2 = opts1.clone();
        opts2.install_strategy = InstallStrategy::Linked;

        let mut opts3 = opts1.clone();
        opts3.install_strategy = InstallStrategy::Nested;

        let fp1 = compute_project_fingerprint(tmp.path(), &opts1).unwrap();
        let fp2 = compute_project_fingerprint(tmp.path(), &opts2).unwrap();
        let fp3 = compute_project_fingerprint(tmp.path(), &opts3).unwrap();

        assert_ne!(
            fp1, fp2,
            "Hoisted vs Linked strategy must produce different fingerprints"
        );
        assert_ne!(
            fp1, fp3,
            "Hoisted vs Nested strategy must produce different fingerprints"
        );
        assert_ne!(
            fp2, fp3,
            "Linked vs Nested strategy must produce different fingerprints"
        );
    }

    #[test]
    fn test_compute_project_fingerprint_includes_include_and_workspaces_and_platform() {
        let tmp = tempdir().unwrap();
        let pkg_json = tmp.path().join("package.json");
        std::fs::write(&pkg_json, r#"{"name": "test-pkg", "version": "1.0.0"}"#).unwrap();

        let mut opts_base = InstallOptions::default();
        opts_base.project_dir = tmp.path().to_path_buf();
        let base_fp = compute_project_fingerprint(tmp.path(), &opts_base).unwrap();

        // 1. Changing include
        let mut opts_include = opts_base.clone();
        opts_include.include = vec!["dev".to_string()];
        let include_fp = compute_project_fingerprint(tmp.path(), &opts_include).unwrap();
        assert_ne!(
            base_fp, include_fp,
            "include options must impact fingerprint"
        );

        // 2. Changing workspace flags
        let mut opts_ws = opts_base.clone();
        opts_ws.workspaces = true;
        let ws_fp = compute_project_fingerprint(tmp.path(), &opts_ws).unwrap();
        assert_ne!(base_fp, ws_fp, "workspaces flag must impact fingerprint");

        let mut opts_ws_root = opts_base.clone();
        opts_ws_root.workspace_root = true;
        let ws_root_fp = compute_project_fingerprint(tmp.path(), &opts_ws_root).unwrap();
        assert_ne!(
            base_fp, ws_root_fp,
            "workspace_root flag must impact fingerprint"
        );

        let mut opts_ws_member = opts_base.clone();
        opts_ws_member.workspace = vec!["packages/a".to_string()];
        let ws_member_fp = compute_project_fingerprint(tmp.path(), &opts_ws_member).unwrap();
        assert_ne!(
            base_fp, ws_member_fp,
            "workspace filter must impact fingerprint"
        );

        // 3. Changing target platform
        let mut opts_os = opts_base.clone();
        opts_os.os = Some("linux".to_string());
        let os_fp = compute_project_fingerprint(tmp.path(), &opts_os).unwrap();
        assert_ne!(base_fp, os_fp, "target os must impact fingerprint");

        let mut opts_cpu = opts_base.clone();
        opts_cpu.cpu = Some("arm64".to_string());
        let cpu_fp = compute_project_fingerprint(tmp.path(), &opts_cpu).unwrap();
        assert_ne!(base_fp, cpu_fp, "target cpu must impact fingerprint");
    }

    #[test]
    fn test_compute_project_fingerprint_includes_bin_links() {
        let tmp = tempdir().unwrap();
        let pkg_json = tmp.path().join("package.json");
        std::fs::write(&pkg_json, r#"{"name": "test-pkg", "version": "1.0.0"}"#).unwrap();

        let mut opts_true = InstallOptions::default();
        opts_true.project_dir = tmp.path().to_path_buf();
        opts_true.bin_links = true;

        let mut opts_false = opts_true.clone();
        opts_false.bin_links = false;

        let fp_true = compute_project_fingerprint(tmp.path(), &opts_true).unwrap();
        let fp_false = compute_project_fingerprint(tmp.path(), &opts_false).unwrap();

        assert_ne!(
            fp_true, fp_false,
            "bin_links true vs false must produce different fingerprints"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_ignores_platform_skipped_optional_package() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        // Package present on disk: foo
        let foo_dir = nm.join("foo");
        std::fs::create_dir_all(&foo_dir).unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .unwrap();

        // Package missing on disk: darwin-native (optional, incompatible os)
        // Note: we do NOT create nm.join("darwin-native") on disk!

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("foo".to_string(), "^1.0.0".to_string());
        let mut root_opt = BTreeMap::new();
        root_opt.insert("darwin-native".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        root_pkg.optional_dependencies = Some(root_opt);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut foo_pkg = LockfilePackage::default();
        foo_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_pkg);

        let mut darwin_pkg = LockfilePackage::default();
        darwin_pkg.version = Some("1.0.0".to_string());
        darwin_pkg.optional = Some(true);
        darwin_pkg.os = Some(vec!["darwin".to_string()].into()); // incompatible on Windows
        lockfile
            .packages
            .insert("node_modules/darwin-native".to_string(), darwin_pkg);

        // Save hidden lockfile after creating files
        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        let mut opts = InstallOptions::default();
        opts.project_dir = tmp.path().to_path_buf();
        opts.os = Some("win32".to_string()); // Host is win32, darwin is incompatible

        // Must be VALID even though darwin-native is missing on disk!
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "validate_hidden_lockfile must succeed when missing package was platform-skipped"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_ignores_omitted_packages() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        // Package present on disk: prod-dep
        let prod_dir = nm.join("prod-dep");
        std::fs::create_dir_all(&prod_dir).unwrap();
        std::fs::write(
            prod_dir.join("package.json"),
            r#"{"name": "prod-dep", "version": "1.0.0"}"#,
        )
        .unwrap();

        // Package missing on disk: dev-dep (omitted)
        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("prod-dep".to_string(), "^1.0.0".to_string());
        let mut root_dev = BTreeMap::new();
        root_dev.insert("dev-dep".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        root_pkg.dev_dependencies = Some(root_dev);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut prod_pkg = LockfilePackage::default();
        prod_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/prod-dep".to_string(), prod_pkg);

        let mut dev_pkg = LockfilePackage::default();
        dev_pkg.version = Some("1.0.0".to_string());
        dev_pkg.dev = Some(true);
        lockfile
            .packages
            .insert("node_modules/dev-dep".to_string(), dev_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        // When omit_dev is false: missing dev-dep makes it invalid
        let mut opts_include_dev = InstallOptions::default();
        opts_include_dev.project_dir = tmp.path().to_path_buf();
        opts_include_dev.omit_dev = false;
        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts_include_dev)),
            "Must be invalid if dev package is missing and omit_dev is false"
        );

        // When omit_dev is true: missing dev-dep is ignored and validation succeeds!
        let mut opts_omit_dev = InstallOptions::default();
        opts_omit_dev.project_dir = tmp.path().to_path_buf();
        opts_omit_dev.omit_dev = true;
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts_omit_dev)),
            "Must be valid when missing dev package is omitted via omit_dev: true"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_linked_mode_handles_transitive_packages_in_store() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        // Direct dependency: top-dep (installed as junction to store)
        let store_dir = tmp
            .path()
            .join("store")
            .join("top-dep@1.0.0-123456")
            .join("node_modules")
            .join("top-dep");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::write(
            store_dir.join("package.json"),
            r#"{"name": "top-dep", "version": "1.0.0"}"#,
        )
        .unwrap();

        let top_link = nm.join("top-dep");
        rnpm_fs::create_junction(&top_link, &store_dir).unwrap();

        // Transitive dependency: trans-dep (exists in store, NOT in project_dir/node_modules)
        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("top-dep".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut top_pkg = LockfilePackage::default();
        top_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/top-dep".to_string(), top_pkg);

        let mut trans_pkg = LockfilePackage::default();
        trans_pkg.version = Some("2.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/trans-dep".to_string(), trans_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        let mut opts = InstallOptions::default();
        opts.project_dir = tmp.path().to_path_buf();
        opts.install_strategy = InstallStrategy::Linked;

        // In linked mode, transitive package absence in project_dir/node_modules must NOT invalidate!
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Linked mode must succeed when transitive packages live in store and are absent from project node_modules"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_invalidated_when_unexpected_files_added() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let foo_dir = nm.join("foo");
        std::fs::create_dir_all(&foo_dir).unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("foo".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut foo_pkg = LockfilePackage::default();
        foo_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        // Valid initially
        assert!(validate_hidden_lockfile_simple(tmp.path()));

        // Add unexpected folder or file to node_modules later
        std::thread::sleep(std::time::Duration::from_millis(50));
        let unexpected = nm.join("unexpected-folder");
        std::fs::create_dir_all(&unexpected).unwrap();

        // Root node_modules mtime is now newer than hidden lockfile mtime
        assert!(
            !validate_hidden_lockfile_simple(tmp.path()),
            "Hidden lockfile must be invalidated when unexpected files/folders are added to node_modules"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_detects_missing_bin_shims() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let foo_dir = nm.join("foo");
        std::fs::create_dir_all(&foo_dir).unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name": "foo", "version": "1.0.0"}"#,
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("foo".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut foo_pkg = LockfilePackage::default();
        foo_pkg.version = Some("1.0.0".to_string());
        let mut bin_map = BTreeMap::new();
        bin_map.insert("foo-cli".to_string(), "bin/cli.js".to_string());
        foo_pkg.bin = Some(rnpm_lockfile::PackageBin::Map(bin_map));
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_pkg);

        // Case 1: node_modules/.bin not created yet
        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        let mut opts = InstallOptions::default();
        opts.project_dir = tmp.path().to_path_buf();
        opts.bin_links = false;

        // When bin_links=false, missing bin shims must NOT invalidate!
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be valid when bin_links=false even if node_modules/.bin is missing"
        );

        // When bin_links=true, missing bin shims MUST invalidate!
        opts.bin_links = true;
        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be invalid when bin_links=true and node_modules/.bin is missing"
        );

        // Case 2: Create bin shims and re-save hidden lockfile
        let bin_dir = nm.join(".bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        #[cfg(windows)]
        let shim_path = bin_dir.join("foo-cli.cmd");
        #[cfg(not(windows))]
        let shim_path = bin_dir.join("foo-cli");
        std::fs::write(&shim_path, "@echo off\n").unwrap();

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        // Valid initially with bin shims present
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be valid when bin shims exist"
        );

        // Remove the individual bin shim (without touching node_modules directory mtime)
        std::fs::remove_file(&shim_path).unwrap();
        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be invalid when bin shim was deleted and bin_links=true"
        );

        // With bin_links=false, missing shim must NOT invalidate!
        opts.bin_links = false;
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be valid when bin_links=false even if shim was removed"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_detects_corrupted_zero_byte_package_json() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let foo_dir = nm.join("foo");
        std::fs::create_dir_all(&foo_dir).unwrap();
        // 0-byte package.json (corrupted)
        std::fs::write(foo_dir.join("package.json"), b"").unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("foo".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut foo_pkg = LockfilePackage::default();
        foo_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        let mut opts = InstallOptions::default();
        opts.project_dir = tmp.path().to_path_buf();

        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be invalid when package.json is 0 bytes (corrupted)"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_detects_dangling_workspace_link() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let ws_dir = tmp.path().join("packages").join("pkg-a");
        std::fs::create_dir_all(&ws_dir).unwrap();
        std::fs::write(
            ws_dir.join("package.json"),
            r#"{"name": "pkg-a", "version": "1.0.0"}"#,
        )
        .unwrap();

        let link_path = nm.join("pkg-a");
        rnpm_fs::create_junction(&link_path, &ws_dir).unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("pkg-a".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut ws_pkg = LockfilePackage::default();
        ws_pkg.version = Some("1.0.0".to_string());
        ws_pkg.link = Some(true);
        ws_pkg.resolved = Some("packages/pkg-a".to_string());
        lockfile
            .packages
            .insert("node_modules/pkg-a".to_string(), ws_pkg);

        let mut target_pkg = LockfilePackage::default();
        target_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("packages/pkg-a".to_string(), target_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        let mut opts = InstallOptions::default();
        opts.project_dir = tmp.path().to_path_buf();

        // Valid initially
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be valid when workspace link and target exist"
        );

        // Delete the workspace target folder -> dangling junction
        std::fs::remove_dir_all(&ws_dir).unwrap();

        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts)),
            "Must be invalid when workspace junction target was deleted"
        );
    }

    #[test]
    fn test_validate_hidden_lockfile_dev_optional_not_omitted_by_omit_dev_alone() {
        let tmp = tempdir().unwrap();
        let nm = tmp.path().join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let dep_dir = nm.join("dev-opt-dep");
        std::fs::create_dir_all(&dep_dir).unwrap();
        std::fs::write(
            dep_dir.join("package.json"),
            r#"{"name": "dev-opt-dep", "version": "1.0.0"}"#,
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut root_deps = BTreeMap::new();
        root_deps.insert("dev-opt-dep".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(root_deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut dep_pkg = LockfilePackage::default();
        dep_pkg.version = Some("1.0.0".to_string());
        dep_pkg.dev_optional = Some(true); // devOptional package
        lockfile
            .packages
            .insert("node_modules/dev-opt-dep".to_string(), dep_pkg);

        std::thread::sleep(std::time::Duration::from_millis(50));
        lockfile.save_hidden(tmp.path()).unwrap();

        // 1. Under omit_dev=true only: devOptional is NOT omitted in npm Arborist, so staying on disk is VALID!
        let mut opts_omit_dev = InstallOptions::default();
        opts_omit_dev.project_dir = tmp.path().to_path_buf();
        opts_omit_dev.omit_dev = true;
        opts_omit_dev.omit_optional = false;
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts_omit_dev)),
            "devOptional package on disk must NOT be considered omitted under omit_dev=true alone"
        );

        // 2. Under omit_optional=true only: devOptional is also NOT omitted!
        let mut opts_omit_opt = InstallOptions::default();
        opts_omit_opt.project_dir = tmp.path().to_path_buf();
        opts_omit_opt.omit_dev = false;
        opts_omit_opt.omit_optional = true;
        assert!(
            validate_hidden_lockfile(tmp.path(), Some(&opts_omit_opt)),
            "devOptional package on disk must NOT be considered omitted under omit_optional=true alone"
        );

        // 3. Under BOTH omit_dev=true AND omit_optional=true: devOptional IS omitted!
        // Because it's on disk, validate_hidden_lockfile must return false so prune runs!
        let mut opts_omit_both = InstallOptions::default();
        opts_omit_both.project_dir = tmp.path().to_path_buf();
        opts_omit_both.omit_dev = true;
        opts_omit_both.omit_optional = true;
        assert!(
            !validate_hidden_lockfile(tmp.path(), Some(&opts_omit_both)),
            "devOptional package on disk MUST be considered omitted when BOTH omit_dev and omit_optional are true"
        );
    }

    #[test]
    fn test_enrich_lockfile_enriches_bundle_dependencies() {
        let tmp = tempdir().unwrap();
        let pkg_dir = tmp.path().join("node_modules").join("bundler-pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            serde_json::json!({
                "name": "bundler-pkg",
                "version": "1.0.0",
                "dependencies": {
                    "bundled-dep": "1.0.0"
                },
                "bundleDependencies": ["bundled-dep"]
            })
            .to_string(),
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("test-project", Some("1.0.0".to_string()));
        let mut bundler_pkg = LockfilePackage::default();
        bundler_pkg.version = Some("1.0.0".to_string());
        bundler_pkg.bundle_dependencies = None; // initially not set
        lockfile
            .packages
            .insert("node_modules/bundler-pkg".to_string(), bundler_pkg);

        enrich_lockfile_from_installed_manifests(&mut lockfile, tmp.path(), None);

        let enriched = lockfile.packages.get("node_modules/bundler-pkg").unwrap();
        assert!(
            enriched.bundle_dependencies.is_some(),
            "bundle_dependencies must be enriched from installed package.json"
        );
        match &enriched.bundle_dependencies {
            Some(rnpm_core::manifest::BundledDependencies::List(list)) => {
                assert_eq!(list, &vec!["bundled-dep".to_string()]);
            }
            _ => panic!("Expected BundledDependencies::List"),
        }
    }

    #[test]
    fn test_pre_installer_sidecar_roundtrip_and_invalidations() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let nm = root.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"sidecar-test","version":"1.0.0","dependencies":{"foo":"^1.0.0"}}"#,
        )
        .unwrap();
        let foo_dir = nm.join("foo");
        std::fs::create_dir_all(&foo_dir).unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name":"foo","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("sidecar-test", Some("1.0.0".to_string()));
        let mut root_pkg = LockfilePackage::default();
        let mut deps = BTreeMap::new();
        deps.insert("foo".to_string(), "^1.0.0".to_string());
        root_pkg.dependencies = Some(deps);
        lockfile.packages.insert("".to_string(), root_pkg);

        let mut foo_pkg = LockfilePackage::default();
        foo_pkg.version = Some("1.0.0".to_string());
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_pkg);
        lockfile.save_to_file(&root.join("package-lock.json")).unwrap();
        lockfile.save_hidden(root).unwrap();

        let cache_dir = root.join("cache");
        let mut opts = InstallOptions::default();
        opts.project_dir = root.to_path_buf();
        opts.cache_dir = Some(cache_dir.clone());
        let cfg = Config::default();
        opts.config_override = Some(cfg.clone());
        crate::normalize_install_options_with_config(&mut opts, &cfg).unwrap();

        write_fast_path_stamp(root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();
        assert!(!root.join("node_modules/.rnpm-fast-noop.v1").exists());
        let stamp_path = resolve_fast_noop_stamp_path(root, Some(&cache_dir));
        assert!(stamp_path.is_file());
        assert!(validate_hidden_lockfile(root, Some(&opts)));

        let hit = try_pre_installer_hot_noop_sync(&opts).unwrap();
        assert!(hit.is_some(), "Expected pre-installer sidecar fast path hit");
        assert_eq!(hit.unwrap().reify.unwrap().inventory, 2);

        // Corrupt stamp -> safe miss
        let orig_stamp = std::fs::read(&stamp_path).unwrap();
        std::fs::write(&stamp_path, b"corrupt").unwrap();
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
        std::fs::write(&stamp_path, &orig_stamp).unwrap();
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_some());

        // Same-length edit to package.json -> safe miss
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"sidecar-test","version":"1.0.0","dependencies":{"foo":"^2.0.0"}}"#,
        )
        .unwrap();
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
    }

    #[test]
    fn test_pre_config_sidecar_roundtrip_and_all_invalidations() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let nm = root.join("node_modules");
        let scope_dir = nm.join("@scope");
        let bin_dir = nm.join(".bin");
        let foo_dir = nm.join("foo");
        let nested_dir = foo_dir.join("node_modules").join("nested-dep");
        let scoped_dir = scope_dir.join("bar");
        let ws_dir = root.join("packages").join("ws-a");

        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::create_dir_all(&scoped_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&ws_dir).unwrap();

        let root_pkg_orig = r#"{"name":"precfg-test","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"foo":"^1.0.0","@scope/bar":"^1.0.0"}}"#;
        std::fs::write(root.join("package.json"), root_pkg_orig).unwrap();
        std::fs::write(
            ws_dir.join("package.json"),
            r#"{"name":"@ws/a","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name":"foo","version":"1.0.0","bin":{"foo-cli":"cli.js"}}"#,
        )
        .unwrap();
        std::fs::write(foo_dir.join("cli.js"), "console.log('hi');\n").unwrap();
        std::fs::write(
            nested_dir.join("package.json"),
            r#"{"name":"nested-dep","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            scoped_dir.join("package.json"),
            r#"{"name":"@scope/bar","version":"1.0.0"}"#,
        )
        .unwrap();

        #[cfg(windows)]
        let shim_paths = vec![bin_dir.join("foo-cli.cmd"), bin_dir.join("foo-cli")];
        #[cfg(not(windows))]
        let shim_paths = vec![bin_dir.join("foo-cli")];
        for sp in &shim_paths {
            std::fs::write(sp, "#!/bin/sh\n").unwrap();
        }

        let mut lockfile = LockfileV3::new("precfg-test", Some("1.0.0".to_string()));
        let mut root_lp = LockfilePackage::default();
        root_lp.dependencies = Some(BTreeMap::from([
            ("foo".to_string(), "^1.0.0".to_string()),
            ("@scope/bar".to_string(), "^1.0.0".to_string()),
        ]));
        lockfile.packages.insert("".to_string(), root_lp);
        lockfile.packages.insert(
            "packages/ws-a".to_string(),
            LockfilePackage {
                name: Some("@ws/a".to_string()),
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        let mut foo_lp = LockfilePackage::default();
        foo_lp.version = Some("1.0.0".to_string());
        foo_lp.bin = Some(rnpm_lockfile::PackageBin::Map(BTreeMap::from([(
            "foo-cli".to_string(),
            "cli.js".to_string(),
        )])));
        lockfile
            .packages
            .insert("node_modules/foo".to_string(), foo_lp);
        lockfile.packages.insert(
            "node_modules/foo/node_modules/nested-dep".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.packages.insert(
            "node_modules/@scope/bar".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.save_to_file(&root.join("package-lock.json")).unwrap();
        lockfile.save_hidden(root).unwrap();

        let cache_dir = tmp.path().join("rnpm-cache");
        let make_query = || {
            let mut q = PreConfigNoopQuery::new(root);
            q.cache_dir = Some(&cache_dir);
            q
        };
        let make_opts = || {
            let mut opts = InstallOptions::default();
            opts.project_dir = root.to_path_buf();
            opts.cache_dir = Some(cache_dir.clone());
            opts.cli_flags_fingerprint = Some(cli_flags_fingerprint_from_options(&opts));
            let cfg = Config::load(Some(root)).unwrap_or_default();
            opts.config_override = Some(cfg.clone());
            crate::normalize_install_options_with_config(&mut opts, &cfg).unwrap();
            opts
        };

        let opts = make_opts();
        write_fast_path_stamp(root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();
        assert!(!root.join("node_modules/.rnpm-fast-noop.v1").exists());
        assert!(!root.join("node_modules/.rnpm-fastpath.stamp").exists());
        let stamp_path = resolve_fast_noop_stamp_path(root, Some(&cache_dir));
        let orig_stamp = std::fs::read(&stamp_path).unwrap();
        let decoded = FastPathStamp::decode_and_verify(&orig_stamp).expect("stamp decode");
        let hidden_path = root.join(LockfileV3::HIDDEN_LOCKFILE_PATH);
        let orig_hidden = std::fs::read(&hidden_path).unwrap();

        let restore_stamp = || {
            std::fs::write(&stamp_path, &orig_stamp).unwrap();
            std::fs::write(&hidden_path, &orig_hidden).unwrap();
            let hidden_mtime = std::fs::symlink_metadata(&hidden_path)
                .unwrap()
                .modified()
                .unwrap();
            if let Ok(nm_f) = std::fs::File::open(&nm) {
                let _ = nm_f.set_modified(hidden_mtime);
            }
        };

        // 1. Pre-config fast path hits cleanly.
        assert!(
            try_pre_installer_hot_noop_sync(&opts).unwrap().is_some(),
            "expected pre-installer fast path hit (stamp={:?})",
            decoded.bin_dir_stamp
        );
        let hit = try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .unwrap_or_else(|| {
                panic!(
                    "expected pre-config fast path hit: default_force={}, has_dev_engines={}, root_hooks={}, has_script_warnings={}, peer_deps={}, stamp_len={}",
                    decoded.default_force,
                    decoded.has_dev_engines,
                    decoded.root_has_install_hooks,
                    decoded.has_script_warnings,
                    decoded.has_unsatisfied_peer_deps,
                    orig_stamp.len()
                )
            });
        assert!(hit.inventory >= 4);

        // 2. CLI flag variations miss pre-config check.
        let omit_vec = vec!["dev".to_string()];
        let inc_vec = vec!["optional".to_string()];
        let mut q_omit = make_query();
        q_omit.omit = &omit_vec;
        assert!(try_pre_config_hot_noop_sync(&q_omit).unwrap().is_none());

        let mut q_inc = make_query();
        q_inc.include = &inc_vec;
        assert!(try_pre_config_hot_noop_sync(&q_inc).unwrap().is_none());

        let mut q_offline = make_query();
        q_offline.offline = true;
        assert!(try_pre_config_hot_noop_sync(&q_offline).unwrap().is_none());

        let mut q_ignore = make_query();
        q_ignore.ignore_scripts = true;
        assert!(try_pre_config_hot_noop_sync(&q_ignore).unwrap().is_none());

        let mut q_strat = make_query();
        q_strat.install_strategy = Some("nested");
        assert!(try_pre_config_hot_noop_sync(&q_strat).unwrap().is_none());

        // 3. Manifest same-length edit -> miss, restore -> hit.
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"precfg-test","version":"1.0.0","workspaces":["packages/*"],"dependencies":{"foo":"^1.0.1","@scope/bar":"^1.0.0"}}"#,
        )
        .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::write(root.join("package.json"), root_pkg_orig).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 4. package-lock.json deleted -> miss, restored & re-stamped -> hit.
        let lock_bytes = std::fs::read(root.join("package-lock.json")).unwrap();
        std::fs::remove_file(root.join("package-lock.json")).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::write(root.join("package-lock.json"), &lock_bytes).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 5. npm-shrinkwrap.json added -> miss, removed -> hit.
        std::fs::write(root.join("npm-shrinkwrap.json"), &lock_bytes).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::remove_file(root.join("npm-shrinkwrap.json")).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 6. .npmrc created -> miss; stamped with .npmrc -> hit; edited -> miss; deleted -> miss.
        std::fs::write(root.join(".npmrc"), "fund=false\n").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        let hit_npmrc = try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .expect("expected hit after re-stamping with .npmrc");
        assert!(!hit_npmrc.default_fund);
        std::fs::write(root.join(".npmrc"), "fund=true\n").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::remove_file(root.join(".npmrc")).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();

        // 7. Workspace manifest & .npmrc changes -> miss.
        let orig_ws_pkg = std::fs::read(ws_dir.join("package.json")).unwrap();
        std::fs::write(
            ws_dir.join("package.json"),
            r#"{"name":"@ws/a","version":"1.0.1"}"#,
        )
        .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::write(ws_dir.join("package.json"), &orig_ws_pkg).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        std::fs::write(ws_dir.join(".npmrc"), "ignore-scripts=true\n").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::remove_file(ws_dir.join(".npmrc")).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 8. Deleted bin shim -> miss.
        let removed_shim = shim_paths[0].clone();
        let shim_bytes = std::fs::read(&removed_shim).unwrap();
        std::fs::remove_file(&removed_shim).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::write(&removed_shim, &shim_bytes).unwrap();
        lockfile.save_hidden(root).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 9. Deleted scoped package, nested package, or leftover trash -> miss.
        std::fs::remove_dir_all(&scoped_dir).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::create_dir_all(&scoped_dir).unwrap();
        std::fs::write(
            scoped_dir.join("package.json"),
            r#"{"name":"@scope/bar","version":"1.0.0"}"#,
        )
        .unwrap();
        lockfile.save_hidden(root).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();

        std::fs::remove_dir_all(&nested_dir).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::create_dir_all(&nested_dir).unwrap();
        std::fs::write(
            nested_dir.join("package.json"),
            r#"{"name":"nested-dep","version":"1.0.0"}"#,
        )
        .unwrap();
        lockfile.save_hidden(root).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();

        let trash_dir = nm.join(".rnpm-trash-test");
        std::fs::create_dir_all(&trash_dir).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        std::fs::remove_dir_all(&trash_dir).unwrap();
        lockfile.save_hidden(root).unwrap();
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();

        // Corrupt / truncated stamp -> miss
        std::fs::write(&stamp_path, b"RNFNP003").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
            .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // node_modules replaced with junction/symlink -> miss
        #[cfg(windows)]
        {
            let real_nm = root.join("node_modules_real");
            std::fs::rename(&nm, &real_nm).unwrap();
            rnpm_fs::create_junction(&nm, &real_nm).unwrap();
            assert!(try_pre_config_hot_noop_sync(&make_query())
                .unwrap()
                .is_none());
            std::fs::remove_dir(&nm).unwrap();
            std::fs::rename(&real_nm, &nm).unwrap();
            lockfile.save_hidden(root).unwrap();
            write_fast_path_stamp(root, &make_opts(), None, None, Some(0), Some(false), Some(false))
                .unwrap();
            assert!(try_pre_config_hot_noop_sync(&make_query())
                .unwrap()
                .is_some());
        }

        // 10. Root postinstall/prepare lifecycle script -> refuses fast path!
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"precfg-test","version":"1.0.0","scripts":{"postinstall":"echo hi"},"workspaces":["packages/*"],"dependencies":{"foo":"^1.0.0","@scope/bar":"^1.0.0"}}"#,
        )
        .unwrap();
        let post_opts = make_opts();
        write_fast_path_stamp(root, &post_opts, None, None, Some(0), Some(false), Some(false))
            .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&post_opts).unwrap().is_none());

        // Restore cleanly to avoid leaving dangling reference warning on orig_stamp helper
        let _ = restore_stamp;
    }

    #[test]
    fn test_jio2_review_regression_invariants() {
        let tmp = tempdir().unwrap();
        let parent = tmp.path().join("repo");
        let root = parent.join("child");
        let nm = root.join("node_modules");
        let foo_dir = nm.join("foo");
        let trans_dir = nm.join("trans");
        let nested_unscoped = foo_dir.join("node_modules").join("nested-dep");
        let nested_scope_pkg = foo_dir.join("node_modules").join("@nscope").join("sub");
        let ws_glob_dir = root.join("pkgs");
        std::fs::create_dir_all(&trans_dir).unwrap();
        std::fs::create_dir_all(&nested_unscoped).unwrap();
        std::fs::create_dir_all(&nested_scope_pkg).unwrap();
        std::fs::create_dir_all(&ws_glob_dir).unwrap();
        std::fs::write(
            parent.join("package.json"),
            r#"{"name":"outer","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"child","version":"1.0.0","workspaces":["pkgs/*"],"dependencies":{"foo":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            foo_dir.join("package.json"),
            r#"{"name":"foo","version":"1.0.0","dependencies":{"trans":"^1.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            trans_dir.join("package.json"),
            r#"{"name":"trans","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nested_unscoped.join("package.json"),
            r#"{"name":"nested-dep","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            nested_scope_pkg.join("package.json"),
            r#"{"name":"@nscope/sub","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut lockfile = LockfileV3::new("child", Some("1.0.0".to_string()));
        lockfile.packages.insert(
            "".to_string(),
            LockfilePackage {
                dependencies: Some(BTreeMap::from([("foo".to_string(), "^1.0.0".to_string())])),
                ..Default::default()
            },
        );
        lockfile.packages.insert(
            "node_modules/foo".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.packages.insert(
            "node_modules/trans".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.packages.insert(
            "node_modules/foo/node_modules/nested-dep".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.packages.insert(
            "node_modules/foo/node_modules/@nscope/sub".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        lockfile.save_to_file(&root.join("package-lock.json")).unwrap();
        lockfile.save_hidden(&root).unwrap();

        let cache_dir = tmp.path().join("rnpm-cache");
        let make_query = || {
            let mut q = PreConfigNoopQuery::new(&root);
            q.cache_dir = Some(&cache_dir);
            q
        };
        let make_opts = || {
            let mut opts = InstallOptions::default();
            opts.project_dir = root.clone();
            opts.cache_dir = Some(cache_dir.clone());
            opts.cli_flags_fingerprint = Some(cli_flags_fingerprint_from_options(&opts));
            let cfg = Config::load(Some(&root)).unwrap_or_default();
            opts.config_override = Some(cfg.clone());
            crate::normalize_install_options_with_config(&mut opts, &cfg).unwrap();
            opts
        };

        // Ensure early bail in write_fast_path_stamp leaves NO stamp on disk (neither in node_modules nor cache).
        let early_trash = nm.join(".rnpm-trash-early");
        std::fs::create_dir_all(&early_trash).unwrap();
        write_fast_path_stamp(
            &root,
            &make_opts(),
            None,
            None,
            Some(0),
            Some(false),
            Some(false),
        )
        .unwrap();
        let stamp_path = resolve_fast_noop_stamp_path(&root, Some(&cache_dir));
        assert!(
            !stamp_path.exists(),
            "early bail in write_fast_path_stamp must not leave an out-of-tree sidecar"
        );
        assert!(!root.join("node_modules/.rnpm-fast-noop.v1").exists());
        std::fs::remove_dir_all(&early_trash).unwrap();

        let opts = make_opts();
        lockfile.save_hidden(&root).unwrap();
        write_fast_path_stamp(&root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();
        assert!(!root.join("node_modules/.rnpm-fast-noop.v1").exists());
        assert!(stamp_path.is_file());
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 1.1: `--omit` aliases & case-insensitive tokens must miss pre_config.
        for bad_omit in ["development", "prod", "production", "DEV", "Optional", "Peer"] {
            let omit_arr = vec![bad_omit.to_string()];
            let mut q = make_query();
            q.omit = &omit_arr;
            assert!(
                try_pre_config_hot_noop_sync(&q).unwrap().is_none(),
                "--omit={bad_omit} must invalidate pre_config fast path"
            );
        }
        // `--omit=development --include=production` matches default `(false,false,false)` on omit flags,
        // while still differing on `inc=["production"]` if original stamp had `inc=[]` (safe miss).
        let omit_alias = vec!["development".to_string()];
        let inc_alias = vec!["production".to_string()];
        assert_eq!(parse_omit_flags(&omit_alias, &inc_alias), (false, false, false));

        // 1.2: Corrupted/deleted transitive `node_modules/trans/package.json` must miss BOTH paths.
        let trans_pj = trans_dir.join("package.json");
        let trans_bytes = std::fs::read(&trans_pj).unwrap();
        std::fs::remove_file(&trans_pj).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
        std::fs::write(&trans_pj, &trans_bytes).unwrap();
        lockfile.save_hidden(&root).unwrap();
        write_fast_path_stamp(&root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 1.2: Truncating nested unscoped `nested-dep/package.json` to 0 bytes must miss BOTH paths.
        let nested_pj = nested_unscoped.join("package.json");
        let nested_bytes = std::fs::read(&nested_pj).unwrap();
        std::fs::write(&nested_pj, b"").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
        std::fs::write(&nested_pj, &nested_bytes).unwrap();
        lockfile.save_hidden(&root).unwrap();
        write_fast_path_stamp(&root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();

        // 1.3: Deleting nested scoped package leaving empty `@nscope` dir must miss BOTH paths.
        std::fs::remove_dir_all(&nested_scope_pkg).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
        std::fs::create_dir_all(&nested_scope_pkg).unwrap();
        std::fs::write(
            nested_scope_pkg.join("package.json"),
            r#"{"name":"@nscope/sub","version":"1.0.0"}"#,
        )
        .unwrap();
        lockfile.save_hidden(&root).unwrap();
        write_fast_path_stamp(&root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();

        // 1.4: Editing ancestor `package.json` in-place must invalidate BOTH paths.
        let orig_parent = std::fs::read(parent.join("package.json")).unwrap();
        std::fs::write(
            parent.join("package.json"),
            r#"{"name":"outer","version":"1.0.0","workspaces":["child"]}"#,
        )
        .unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
        std::fs::write(parent.join("package.json"), &orig_parent).unwrap();
        write_fast_path_stamp(&root, &opts, None, None, Some(0), Some(false), Some(false)).unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_some());

        // 1.6: Invalid workspace member JSON (with previously 0 members) must NOT swallow Err and hit!
        let broken_ws = ws_glob_dir.join("broken");
        std::fs::create_dir_all(&broken_ws).unwrap();
        std::fs::write(broken_ws.join("package.json"), b"{not valid json").unwrap();
        assert!(try_pre_config_hot_noop_sync(&make_query())
            .unwrap()
            .is_none());
        assert!(try_pre_installer_hot_noop_sync(&opts).unwrap().is_none());
    }

    #[test]
    fn test_parallel_stamp_write_and_verify_with_preloaded_full_lockfile_and_script_warnings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        let nm = root.join("node_modules");
        std::fs::create_dir_all(&nm).unwrap();

        let mut root_deps = std::collections::BTreeMap::new();
        let mut lockfile = LockfileV3::new("parallel-stamp-test", Some("1.0.0".to_string()));
        let mut root_entry = LockfilePackage::default();

        for i in 0..30 {
            let name = format!("pkg-{i:02}");
            let ver = "1.0.0";
            root_deps.insert(name.clone(), format!("^{ver}"));
            let pkg_dir = nm.join(&name);
            std::fs::create_dir_all(&pkg_dir).unwrap();
            let pj_body = if i == 5 {
                format!(r#"{{"name":"{name}","version":"{ver}","scripts":{{"postinstall":"echo hi"}}}}"#)
            } else {
                format!(r#"{{"name":"{name}","version":"{ver}"}}"#)
            };
            std::fs::write(pkg_dir.join("package.json"), pj_body).unwrap();

            let mut entry = LockfilePackage::default();
            entry.version = Some(ver.to_string());
            if i == 5 {
                entry.has_install_script = Some(true);
            }
            lockfile.packages.insert(format!("node_modules/{name}"), entry);
        }

        // Include one omitted dev entry and one extraneous entry that must be excluded from inventory.
        let mut omitted_dev = LockfilePackage::default();
        omitted_dev.version = Some("1.0.0".to_string());
        omitted_dev.dev = Some(true);
        lockfile
            .packages
            .insert("node_modules/omitted-dev-pkg".to_string(), omitted_dev);

        let mut extra_pkg = LockfilePackage::default();
        extra_pkg.version = Some("1.0.0".to_string());
        extra_pkg.extraneous = Some(true);
        lockfile
            .packages
            .insert("node_modules/extraneous-pkg".to_string(), extra_pkg);

        root_entry.dependencies = Some(root_deps.clone());
        lockfile.packages.insert(String::new(), root_entry);

        let pkg_json_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "name": "parallel-stamp-test",
            "version": "1.0.0",
            "dependencies": root_deps,
        }))
        .unwrap();
        let manifest = Manifest::from_slice_readonly(&pkg_json_bytes).unwrap();
        std::fs::write(root.join("package.json"), &pkg_json_bytes).unwrap();

        let lock_path = root.join("package-lock.json");
        lockfile.save_to_file(&lock_path).unwrap();
        let lock_bytes = std::fs::read(&lock_path).unwrap();

        // Save hidden lockfile excluding omitted dev and extraneous entries (matching install/ci).
        lockfile
            .save_hidden_with_filter(&root, true, |k, p| {
                k.is_empty() || (!p.is_dev() && !p.is_extraneous())
            })
            .unwrap();

        let cache_dir = tmp.path().join("rnpm-cache");
        let mut opts = InstallOptions::default();
        opts.project_dir = root.clone();
        opts.cache_dir = Some(cache_dir.clone());
        opts.omit_dev = true;
        opts.ignore_scripts = true;
        opts.silent = true;
        opts.cli_flags_fingerprint = Some(cli_flags_fingerprint_from_options(&opts));
        let cfg = Config::load(Some(&root)).unwrap_or_default();
        opts.config_override = Some(cfg.clone());
        crate::normalize_install_options_with_config(&mut opts, &cfg).unwrap();

        // Priming run had ignore_scripts+silent, but has_script_warnings=Some(true) preserves the warning flag.
        write_fast_path_stamp_with_inputs(
            &root,
            &opts,
            Some((&pkg_json_bytes, &manifest)),
            Some(&lockfile),
            true,
            Some((&lock_path, &lock_bytes)),
            Some(0),
            Some(true),
            Some(false),
        )
        .unwrap();

        let omit_arr = vec!["dev".to_string()];
        let mut q_ignore = PreConfigNoopQuery::new(&root);
        q_ignore.cache_dir = Some(&cache_dir);
        q_ignore.omit = &omit_arr;
        q_ignore.ignore_scripts = true;
        q_ignore.silent = true;

        let hit = try_pre_config_hot_noop_sync(&q_ignore)
            .unwrap()
            .expect("parallel >=24 pre_config check must hit when stamp is valid");
        // 30 live packages + 1 root (excluding omitted dev and extraneous) = 31.
        assert_eq!(hit.inventory, 31);

        // When a subsequent run does NOT ignore scripts and is NOT silent, has_script_warnings=true must miss.
        let mut q_noisy = PreConfigNoopQuery::new(&root);
        q_noisy.cache_dir = Some(&cache_dir);
        q_noisy.omit = &omit_arr;
        assert!(
            try_pre_config_hot_noop_sync(&q_noisy).unwrap().is_none(),
            "has_script_warnings=true must miss when ignore_scripts=false and silent=false"
        );

        // Tampering with package #27's package.json must invalidate the parallel verification branch.
        let pj27 = nm.join("pkg-27").join("package.json");
        std::fs::write(&pj27, b"").unwrap();
        assert!(
            try_pre_config_hot_noop_sync(&q_ignore).unwrap().is_none(),
            "parallel >=24 verification must detect empty package.json"
        );
    }

    #[test]
    fn test_preloaded_full_lockfile_omits_link_dev_target_on_omit_dev() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("proj");
        let nm = root.join("node_modules");
        let local_dev = root.join("packages").join("local-dev");
        std::fs::create_dir_all(&nm).unwrap();
        std::fs::create_dir_all(&local_dev).unwrap();
        std::fs::write(
            local_dev.join("package.json"),
            r#"{"name":"local-dev","version":"1.0.0","scripts":{"postinstall":"echo hi"}}"#,
        )
        .unwrap();

        let pkg_json_bytes = br#"{"name":"link-omit-test","version":"1.0.0","devDependencies":{"local-dev":"file:./packages/local-dev"}}"#;
        let manifest = Manifest::from_slice_readonly(pkg_json_bytes).unwrap();
        std::fs::write(root.join("package.json"), pkg_json_bytes).unwrap();

        let mut lockfile = LockfileV3::new("link-omit-test", Some("1.0.0".to_string()));
        let mut root_entry = LockfilePackage::default();
        root_entry.dev_dependencies = Some(std::collections::BTreeMap::from([(
            "local-dev".to_string(),
            "file:./packages/local-dev".to_string(),
        )]));
        lockfile.packages.insert(String::new(), root_entry);

        let mut target_entry = LockfilePackage::default();
        target_entry.version = Some("1.0.0".to_string());
        target_entry.dev = Some(true);
        target_entry.has_install_script = Some(true);
        lockfile
            .packages
            .insert("packages/local-dev".to_string(), target_entry);

        // Link entry carries `link: true` and `resolved` without duplicating `dev: true`.
        let mut link_entry = LockfilePackage::default();
        link_entry.link = Some(true);
        link_entry.resolved = Some("packages/local-dev".to_string());
        lockfile
            .packages
            .insert("node_modules/local-dev".to_string(), link_entry);

        let lock_path = root.join("package-lock.json");
        lockfile.save_to_file(&lock_path).unwrap();
        let lock_bytes = std::fs::read(&lock_path).unwrap();

        // Hidden lockfile omits `node_modules/local-dev` because its link target is dev-only.
        lockfile
            .save_hidden_with_filter(&root, true, |k, _| k != "node_modules/local-dev")
            .unwrap();

        let cache_dir = tmp.path().join("rnpm-cache");
        let mut opts = InstallOptions::default();
        opts.project_dir = root.clone();
        opts.cache_dir = Some(cache_dir.clone());
        opts.omit_dev = true;
        opts.ignore_scripts = true;
        opts.silent = true;
        opts.cli_flags_fingerprint = Some(cli_flags_fingerprint_from_options(&opts));
        let cfg = Config::load(Some(&root)).unwrap_or_default();
        opts.config_override = Some(cfg.clone());
        crate::normalize_install_options_with_config(&mut opts, &cfg).unwrap();

        write_fast_path_stamp_with_inputs(
            &root,
            &opts,
            Some((pkg_json_bytes, &manifest)),
            Some(&lockfile),
            true,
            Some((&lock_path, &lock_bytes)),
            Some(0),
            None,
            Some(false),
        )
        .unwrap();

        let omit_arr = vec!["dev".to_string()];
        let mut q = PreConfigNoopQuery::new(&root);
        q.cache_dir = Some(&cache_dir);
        q.omit = &omit_arr;
        q.ignore_scripts = true;
        q.silent = true;

        let hit = try_pre_config_hot_noop_sync(&q)
            .unwrap()
            .expect("omitted link target must still allow fast-path stamp hit");
        assert_eq!(hit.inventory, 2);
    }
}
