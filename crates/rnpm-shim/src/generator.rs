use crate::error::ShimError;
use crate::path::compute_relative_path;
use crate::shebang::{normalize_and_read_shebang_info, ShebangInfo};
use crate::{
    escape_cmd_path_cow, escape_posix_path_cow, escape_ps1_path_cow, push_escaped_cmd_batch_arg,
    push_escaped_cmd_prog, push_escaped_posix_arg, push_escaped_posix_prog_unquoted,
    push_escaped_ps1_arg, sanitize_shebang_program,
};
use rnpm_core::manifest::{Manifest, PackageBin};
use std::path::{Path, PathBuf};

/// The string contents of the executable shim trio (sh, cmd, ps1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimContent {
    pub sh: String,
    pub cmd: String,
    pub ps1: String,
}

/// Information about a generated executable shim trio on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimTrio {
    pub name: String,
    pub sh_path: PathBuf,
    pub cmd_path: PathBuf,
    pub ps1_path: PathBuf,
    pub target_rel_path: String,
    pub content: ShimContent,
}

#[cfg(unix)]
fn set_executable_mode(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable_mode(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

/// Generates the content of the executable shim trio for a target script.
///
/// - `rel_path`: Relative path from `node_modules/.bin/` to the target script with forward slashes (e.g. `../my-pkg/bin/cli.js`).
/// - `shebang`: Optional parsed shebang information. Defaults to `node` if `None`.
pub fn generate_shim_content(rel_path: &str, shebang: Option<&ShebangInfo>) -> ShimContent {
    let default_shebang = ShebangInfo::default();
    let info = shebang.unwrap_or(&default_shebang);
    let clean_prog = sanitize_shebang_program(&info.program);
    let prog = clean_prog.as_ref();

    // 1. Unix POSIX Shell Script (<name>)
    // Match npm's cmd-shim output exactly, including blank lines, indentation,
    // and the double-space argument separator when no shebang args exist.
    let sh_rel_path = escape_posix_path_cow(rel_path);
    let sh_prog = escape_posix_path_cow(prog);
    let mut sh = String::with_capacity(
        310 + sh_prog.len() * 2 + sh_rel_path.len() * 2 + info.args.len() * 8,
    );
    sh.push_str(
        "#!/bin/sh\n\
basedir=$(dirname \"$(echo \"$0\" | sed -e 's,\\\\,/,g')\")\n\
\n\
case `uname` in\n\
    *CYGWIN*|*MINGW*|*MSYS*)\n\
        if command -v cygpath > /dev/null 2>&1; then\n\
            basedir=`cygpath -w \"$basedir\"`\n\
        fi\n\
    ;;\n\
esac\n\
\n\
if [ -x \"$basedir/",
    );
    sh.push_str(&sh_prog);
    sh.push_str("\" ]; then\n  exec \"$basedir/");
    sh.push_str(&sh_prog);
    sh.push_str("\" ");
    if info.args.is_empty() {
        sh.push_str("  ");
    } else {
        for arg in &info.args {
            push_escaped_posix_arg(&mut sh, arg);
            sh.push(' ');
        }
    }
    sh.push_str("\"$basedir/");
    sh.push_str(&sh_rel_path);
    sh.push_str("\" \"$@\"\nelse \n  exec ");
    push_escaped_posix_prog_unquoted(&mut sh, prog);
    sh.push(' ');
    if info.args.is_empty() {
        sh.push_str("  ");
    } else {
        for arg in &info.args {
            push_escaped_posix_arg(&mut sh, arg);
            sh.push(' ');
        }
    }
    sh.push_str("\"$basedir/");
    sh.push_str(&sh_rel_path);
    sh.push_str("\" \"$@\"\nfi\n");

    // 2. Windows Batch Wrapper (<name>.cmd)
    let win_rel_path = escape_cmd_path_cow(rel_path);
    let mut cmd = String::with_capacity(
        320 + prog.len() * 3 + win_rel_path.len() + info.args.len() * 8,
    );
    cmd.push_str(
        "@ECHO off\r\n\
GOTO start\r\n\
:find_dp0\r\n\
SET dp0=%~dp0\r\n\
EXIT /b\r\n\
:start\r\n\
SETLOCAL\r\n\
CALL :find_dp0\r\n\
\r\n\
IF EXIST \"%dp0%\\",
    );
    push_escaped_cmd_prog(&mut cmd, prog, false);
    cmd.push_str(".exe\" (\r\n  SET \"_prog=%dp0%\\");
    push_escaped_cmd_prog(&mut cmd, prog, false);
    cmd.push_str(".exe\"\r\n) ELSE (\r\n  SET \"_prog=");
    push_escaped_cmd_prog(&mut cmd, prog, true);
    cmd.push_str(
        "\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\nendLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" ",
    );
    if info.args.is_empty() {
        cmd.push(' ');
    } else {
        for arg in &info.args {
            push_escaped_cmd_batch_arg(&mut cmd, arg);
            cmd.push(' ');
        }
    }
    cmd.push_str("\"%dp0%\\");
    cmd.push_str(&win_rel_path);
    if win_rel_path.ends_with('\\') {
        cmd.push('\\');
    }
    cmd.push_str("\" %*\r\n");

    // 3. Windows PowerShell Wrapper (<name>.ps1)
    let ps1_rel_path = escape_ps1_path_cow(rel_path);
    let ps1_prog = escape_ps1_path_cow(prog);
    let mut ps1 = String::with_capacity(
        620 + ps1_prog.len() * 3 + ps1_rel_path.len() * 4 + info.args.len() * 16,
    );
    ps1.push_str(
        "#!/usr/bin/env pwsh\r\n\
$basedir=Split-Path $MyInvocation.MyCommand.Definition -Parent\r\n\
\r\n\
$exe=\"\"\r\n\
if ($PSVersionTable.PSVersion -lt \"6.0\" -or $IsWindows) {\r\n\
# Fix case when both the Windows and Linux builds of Node\r\n\
# are installed in the same directory\r\n\
  $exe=\".exe\"\r\n\
}\r\n\
$ret=0\r\n\
if (Test-Path \"$basedir/",
    );
    ps1.push_str(&ps1_prog);
    ps1.push_str(
        "$exe\") {\r\n\
  # Support pipeline input\r\n\
  if ($MyInvocation.ExpectingInput) {\r\n\
    $input | & \"$basedir/",
    );
    ps1.push_str(&ps1_prog);
    ps1.push_str("$exe\" ");
    let mut ps1_args_buf = String::new();
    if info.args.is_empty() {
        ps1_args_buf.push_str("  ");
    } else {
        for arg in &info.args {
            push_escaped_ps1_arg(&mut ps1_args_buf, arg);
            ps1_args_buf.push(' ');
        }
    }
    ps1.push_str(&ps1_args_buf);
    ps1.push_str("\"$basedir/");
    ps1.push_str(&ps1_rel_path);
    ps1.push_str("\" $args\r\n  } else {\r\n    & \"$basedir/");
    ps1.push_str(&ps1_prog);
    ps1.push_str("$exe\" ");
    ps1.push_str(&ps1_args_buf);
    ps1.push_str("\"$basedir/");
    ps1.push_str(&ps1_rel_path);
    ps1.push_str(
        "\" $args\r\n  }\r\n\
  $ret=$LASTEXITCODE\r\n\
} else {\r\n\
  # Support pipeline input\r\n\
  if ($MyInvocation.ExpectingInput) {\r\n\
    $input | & \"",
    );
    ps1.push_str(&ps1_prog);
    ps1.push_str("$exe\" ");
    ps1.push_str(&ps1_args_buf);
    ps1.push_str("\"$basedir/");
    ps1.push_str(&ps1_rel_path);
    ps1.push_str("\" $args\r\n  } else {\r\n    & \"");
    ps1.push_str(&ps1_prog);
    ps1.push_str("$exe\" ");
    ps1.push_str(&ps1_args_buf);
    ps1.push_str("\"$basedir/");
    ps1.push_str(&ps1_rel_path);
    ps1.push_str(
        "\" $args\r\n  }\r\n\
  $ret=$LASTEXITCODE\r\n\
}\r\n\
exit $ret\r\n",
    );

    ShimContent { sh, cmd, ps1 }
}

fn prepare_shim_for_atomic_replace(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // Unix rename() atomically replaces symlinks without pre-unlinking; on Windows,
            // replacing a symlink can fail without removing the link entry first.
            #[cfg(windows)]
            {
                let _ = std::fs::remove_file(path).or_else(|_| std::fs::remove_dir(path));
            }
        } else if meta.permissions().readonly() {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
    }
}

fn write_trio_shim_file(path: &Path, data: &[u8], needs_prepare: bool) -> Result<(), ShimError> {
    if needs_prepare {
        prepare_shim_for_atomic_replace(path);
    }
    rnpm_core::atomic_write_file_with_options(
        path,
        data,
        rnpm_core::AtomicWriteOptions {
            unix_mode: Some(0o755),
            follow_symlinks: false,
        },
    )
    .map_err(|e| ShimError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

enum ShimBackup {
    Missing,
    File {
        bytes: Vec<u8>,
        permissions: std::fs::Permissions,
    },
    Symlink {
        target: PathBuf,
        #[cfg(windows)]
        was_dir: bool,
    },
}

fn snapshot_shim_target(path: &Path) -> Result<ShimBackup, ShimError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(path).map_err(|e| ShimError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            Ok(ShimBackup::Symlink {
                target,
                #[cfg(windows)]
                was_dir: meta.is_dir(),
            })
        }
        Ok(meta) if meta.file_type().is_file() => {
            let bytes = std::fs::read(path).map_err(|e| ShimError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
            Ok(ShimBackup::File {
                bytes,
                permissions: meta.permissions(),
            })
        }
        Ok(meta) => {
            let (kind, msg) = if meta.is_dir() {
                (
                    std::io::ErrorKind::IsADirectory,
                    format!(
                        "EEXIST: refusing to overwrite existing directory {} with bin link",
                        path.display()
                    ),
                )
            } else {
                (
                    std::io::ErrorKind::InvalidInput,
                    format!("Unsupported existing shim target at {}", path.display()),
                )
            };
            Err(ShimError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(kind, msg),
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ShimBackup::Missing),
        Err(err) => Err(ShimError::Io {
            path: path.to_path_buf(),
            source: err,
        }),
    }
}

fn restore_shim_target(path: &Path, backup: &ShimBackup) {
    match backup {
        ShimBackup::Missing => {
            let _ = std::fs::remove_file(path);
        }
        ShimBackup::File { bytes, permissions } => {
            prepare_shim_for_atomic_replace(path);
            let _ = rnpm_core::atomic_write_file_with_options(
                path,
                bytes,
                rnpm_core::AtomicWriteOptions {
                    unix_mode: None,
                    follow_symlinks: false,
                },
            );
            let _ = std::fs::set_permissions(path, permissions.clone());
        }
        ShimBackup::Symlink {
            target,
            #[cfg(windows)]
            was_dir,
        } => {
            let _ = std::fs::remove_file(path);
            #[cfg(unix)]
            {
                let _ = std::os::unix::fs::symlink(target, path);
            }
            #[cfg(windows)]
            {
                if *was_dir {
                    let _ = std::os::windows::fs::symlink_dir(target, path);
                } else {
                    let _ = std::os::windows::fs::symlink_file(target, path);
                }
            }
        }
    }
}

/// Atomically writes a shim trio (`sh`, `.cmd`, `.ps1`) with preflight backup snapshots and
/// full rollback (including the failing destination itself) if any companion fails.
pub(crate) fn write_shim_trio_atomically(targets: [(&Path, &[u8]); 3]) -> Result<(), ShimError> {
    let backups = [
        snapshot_shim_target(targets[0].0)?,
        snapshot_shim_target(targets[1].0)?,
        snapshot_shim_target(targets[2].0)?,
    ];

    for (idx, (path, data)) in targets.iter().enumerate() {
        let needs_prepare = match &backups[idx] {
            ShimBackup::Missing => false,
            ShimBackup::File { permissions, .. } => permissions.readonly(),
            ShimBackup::Symlink { .. } => cfg!(windows),
        };
        if let Err(err) = write_trio_shim_file(path, data, needs_prepare) {
            for prev_idx in (0..=idx).rev() {
                restore_shim_target(targets[prev_idx].0, &backups[prev_idx]);
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Generates the standard executable shim trio into `bin_dir` for a target script file.
pub fn create_shim_trio(
    target_script: &Path,
    bin_dir: &Path,
    bin_name: &str,
) -> Result<ShimTrio, ShimError> {
    create_shim_trio_with_precreated_dir(target_script, bin_dir, bin_name, false)
}

fn create_shim_trio_with_precreated_dir(
    target_script: &Path,
    bin_dir: &Path,
    bin_name: &str,
    bin_dir_precreated: bool,
) -> Result<ShimTrio, ShimError> {
    let (is_file, shebang) = normalize_and_read_shebang_info(target_script)?;
    if is_file {
        let _ = set_executable_mode(target_script);
    }
    write_precomputed_shim_trio(
        target_script,
        bin_dir,
        bin_name,
        bin_dir_precreated,
        shebang.as_ref(),
    )
}

fn write_precomputed_shim_trio(
    target_script: &Path,
    bin_dir: &Path,
    bin_name: &str,
    bin_dir_precreated: bool,
    shebang: Option<&ShebangInfo>,
) -> Result<ShimTrio, ShimError> {
    // 1. Compute relative path with forward slashes (e.g. "../my-pkg/bin/cli.js")
    let target_rel_path = compute_relative_path(bin_dir, target_script)?;

    // 2. Generate content
    let content = generate_shim_content(&target_rel_path, shebang);

    // 3. Ensure bin_dir exists
    if !bin_dir_precreated {
        std::fs::create_dir_all(bin_dir).map_err(|e| ShimError::Io {
            path: bin_dir.to_path_buf(),
            source: e,
        })?;
    }

    // 4. Write shims to disk atomically; roll back earlier files in the trio if any step fails.
    let sh_path = bin_dir.join(bin_name);
    let cmd_path = bin_dir.join(format!("{bin_name}.cmd"));
    let ps1_path = bin_dir.join(format!("{bin_name}.ps1"));

    let trio_targets = [
        (sh_path.as_path(), content.sh.as_bytes()),
        (cmd_path.as_path(), content.cmd.as_bytes()),
        (ps1_path.as_path(), content.ps1.as_bytes()),
    ];
    write_shim_trio_atomically(trio_targets)?;

    Ok(ShimTrio {
        name: bin_name.to_string(),
        sh_path,
        cmd_path,
        ps1_path,
        target_rel_path,
        content,
    })
}

pub(crate) const PARALLEL_SHIM_THRESHOLD: usize = 4;

#[inline]
pub(crate) fn normalize_bin_collision_key(bin_name: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(any(windows, target_os = "macos")) {
        if bin_name.is_ascii() {
            if bin_name.bytes().any(|b| b.is_ascii_uppercase()) {
                std::borrow::Cow::Owned(bin_name.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(bin_name)
            }
        } else {
            std::borrow::Cow::Owned(bin_name.to_lowercase())
        }
    } else {
        std::borrow::Cow::Borrowed(bin_name)
    }
}

/// Deduplicates bin entries while preserving sequential last-wins precedence
/// (case-insensitive on Windows/macOS so parallel workers never race on the same path).
pub(crate) fn deduplicate_bin_entries(entries: Vec<(String, String)>) -> Vec<(String, String)> {
    if entries.len() <= 1 {
        return entries;
    }
    let mut last_idx: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(entries.len());
    for (idx, (bin_name, _)) in entries.iter().enumerate() {
        last_idx.insert(normalize_bin_collision_key(bin_name).into_owned(), idx);
    }
    if last_idx.len() == entries.len() {
        return entries;
    }
    let mut unique = Vec::with_capacity(last_idx.len());
    for (idx, entry) in entries.into_iter().enumerate() {
        let key = normalize_bin_collision_key(&entry.0);
        if last_idx.get(key.as_ref()).copied() == Some(idx) {
            unique.push(entry);
        }
    }
    unique
}

pub(crate) fn run_parallel_shim_ops<T, R, E, F, P>(
    items: &[T],
    op: F,
    on_panic: P,
) -> std::result::Result<Vec<Option<R>>, E>
where
    T: Sync,
    R: Send,
    E: Send,
    F: Fn(&T) -> std::result::Result<R, E> + Sync,
    P: Fn() -> E + Sync,
{
    if items.len() < PARALLEL_SHIM_THRESHOLD {
        let mut results = Vec::with_capacity(items.len());
        for item in items {
            results.push(Some(op(item)?));
        }
        return Ok(results);
    }

    let num_threads = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .clamp(2, 8)
        .min(items.len().div_ceil(4));
    let chunk_size = items.len().div_ceil(num_threads);
    let cancelled = std::sync::atomic::AtomicBool::new(false);

    let op = &op;
    let cancelled_ref = &cancelled;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_threads);
        for chunk in items.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut out = Vec::with_capacity(chunk.len());
                for item in chunk {
                    if cancelled_ref.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    match op(item) {
                        Ok(val) => out.push(Some(val)),
                        Err(err) => {
                            cancelled_ref.store(true, std::sync::atomic::Ordering::Release);
                            return Err(err);
                        }
                    }
                }
                Ok::<Vec<Option<R>>, E>(out)
            }));
        }
        let mut results = Vec::with_capacity(items.len());
        for handle in handles {
            let part = handle.join().map_err(|_| on_panic())?;
            results.extend(part?);
        }
        Ok(results)
    })
}

fn create_shims_batch(
    pkg_dir: &Path,
    bin_dir: &Path,
    entries: Vec<(String, String)>,
) -> Result<Vec<ShimTrio>, ShimError> {
    let entries = deduplicate_bin_entries(entries);
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    std::fs::create_dir_all(bin_dir).map_err(|e| ShimError::Io {
        path: bin_dir.to_path_buf(),
        source: e,
    })?;

    if entries.len() < PARALLEL_SHIM_THRESHOLD {
        let mut shims = Vec::with_capacity(entries.len());
        for (bin_name, script_rel) in &entries {
            let target_script = pkg_dir.join(script_rel);
            shims.push(create_shim_trio_with_precreated_dir(
                &target_script,
                bin_dir,
                bin_name,
                true,
            )?);
        }
        return Ok(shims);
    }

    // Pre-normalize CRLF shebangs, chmod, and parse shebang info once per unique script
    // before spawning workers so shared target scripts are never mutated concurrently.
    let mut script_info: std::collections::HashMap<&str, Option<ShebangInfo>> =
        std::collections::HashMap::with_capacity(entries.len());
    for (_, script_rel) in &entries {
        if !script_info.contains_key(script_rel.as_str()) {
            let target_script = pkg_dir.join(script_rel);
            let (is_file, shebang) = normalize_and_read_shebang_info(&target_script)?;
            if is_file {
                let _ = set_executable_mode(&target_script);
            }
            script_info.insert(script_rel.as_str(), shebang);
        }
    }

    let script_info_ref = &script_info;
    let results = run_parallel_shim_ops(
        &entries,
        |(bin_name, script_rel)| {
            let target_script = pkg_dir.join(script_rel);
            let shebang = script_info_ref
                .get(script_rel.as_str())
                .and_then(|opt| opt.as_ref());
            write_precomputed_shim_trio(&target_script, bin_dir, bin_name, true, shebang)
        },
        || ShimError::Io {
            path: bin_dir.to_path_buf(),
            source: std::io::Error::other("Shim generator worker thread panicked"),
        },
    )?;

    Ok(results.into_iter().flatten().collect())
}

/// Generates executable shims for all binaries declared in a package `Manifest`.
/// Handles both single bin string (`"bin": "./cli.js"`) and map (`"bin": { "tool": "./tool.js" }`).
pub fn create_package_shims(
    pkg_dir: &Path,
    bin_dir: &Path,
    manifest: &Manifest,
) -> Result<Vec<ShimTrio>, ShimError> {
    create_shims_batch(pkg_dir, bin_dir, manifest.bin_entries())
}

/// Generates executable shims from a `PackageBin` enum directly.
pub fn create_shims_from_bin(
    pkg_dir: &Path,
    bin_dir: &Path,
    pkg_name: Option<&str>,
    bin: &PackageBin,
) -> Result<Vec<ShimTrio>, ShimError> {
    let mut entries = Vec::new();
    match bin {
        PackageBin::Single(script_path) => {
            let bin_name = pkg_name
                .map(|n| {
                    if let Some(slash_idx) = n.find('/') {
                        &n[slash_idx + 1..]
                    } else {
                        n
                    }
                })
                .unwrap_or("app")
                .to_string();
            entries.push((bin_name, script_path.clone()));
        }
        PackageBin::Map(map) => {
            for (k, v) in map {
                entries.push((k.clone(), v.clone()));
            }
        }
    }

    create_shims_batch(pkg_dir, bin_dir, entries)
}
