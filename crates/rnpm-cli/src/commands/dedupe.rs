use anyhow::Result;
use rnpm_install::{InstallOptions, Installer};
use std::path::PathBuf;

/// `npm dedupe`; `npm find-dupes` is the same reify in dry-run mode.
pub(crate) fn try_run_sync_with_config(
    packages: &[String],
    dry_run: bool,
    current_dir: &std::path::Path,
    config: &rnpm_config::Config,
) -> Option<Result<()>> {
    let start_time = std::time::Instant::now();
    let dry_run = dry_run || config.get_bool("dry-run").unwrap_or(false);
    let json = config.get_bool("json").unwrap_or(false);
    let audit_enabled = config.get_bool("audit").unwrap_or(true);
    let need_audit =
        audit_enabled && !dry_run && current_dir.join("package-lock.json").exists();
    if need_audit {
        return None;
    }
    let nm_dir = current_dir.join("node_modules");
    let needs_reify = if nm_dir.exists() {
        false
    } else {
        match has_declared_dependencies(current_dir) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        }
    };
    if needs_reify {
        return None;
    }
    let dedupe_options = rnpm_install::DedupeOptions {
        project_dir: current_dir.to_path_buf(),
        dry_run,
        packages: packages.to_vec(),
    };
    let dedupe_exec = match rnpm_install::dedupe::execute_dedupe_with_report(&dedupe_options) {
        Ok(res) => res,
        Err(e) => return Some(Err(e)),
    };
    crate::reify_output::try_finish_sync_with_config_and_lockfile(
        current_dir,
        &dedupe_exec.report,
        json,
        dry_run,
        false,
        start_time.elapsed(),
        Some(config),
        dedupe_exec.lockfile.as_ref(),
    )
}

pub(crate) async fn run_dedupe_with_config(
    packages: Vec<String>,
    dry_run: bool,
    current_dir: PathBuf,
    preloaded_config: Option<&rnpm_config::Config>,
) -> Result<()> {
    let owned_config;
    let config = match preloaded_config {
        Some(cfg) => cfg,
        None => {
            owned_config = rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default();
            &owned_config
        }
    };
    let dry_run = dry_run || config.get_bool("dry-run").unwrap_or(false);
    let json = config.get_bool("json").unwrap_or(false);
    let start_time = std::time::Instant::now();
    let nm_dir = current_dir.join("node_modules");
    let needs_reify = !nm_dir.exists() && has_declared_dependencies(&current_dir)?;

    let mut install_report: Option<rnpm_install::ReifyReport> = None;
    let mut install_lockfile: Option<rnpm_lockfile::LockfileV3> = None;
    if needs_reify {
        if !dry_run {
            rnpm_install::dedupe::preflight_lockfile_writable(&current_dir)?;
        }
        let mut installer = Installer::new(InstallOptions {
            project_dir: current_dir.clone(),
            dry_run,
            ..Default::default()
        })?;
        if let Some(r) = installer.run().await?.reify {
            install_report = Some(r);
        }
        install_lockfile = installer.last_lockfile().cloned();
    }

    let dedupe_options = rnpm_install::DedupeOptions {
        project_dir: current_dir.clone(),
        dry_run,
        packages,
    };
    let dedupe_exec = rnpm_install::dedupe::execute_dedupe_with_report(&dedupe_options)?;

    let report = match install_report {
        Some(mut base) => {
            if !dedupe_exec.report.changes.is_empty() {
                let mut removed_locs = std::collections::HashSet::new();
                let mut extra_changes = Vec::new();
                for change in dedupe_exec.report.changes {
                    match change {
                        rnpm_install::ReifyChange::Remove(entry) => {
                            removed_locs.insert(entry.location.clone());
                            extra_changes.push(rnpm_install::ReifyChange::Remove(entry));
                        }
                        other => extra_changes.push(other),
                    }
                }
                let mut cancelled_locs = std::collections::HashSet::new();
                base.changes.retain(|c| {
                    if let rnpm_install::ReifyChange::Add(a) = c {
                        if removed_locs.contains(&a.location) {
                            cancelled_locs.insert(a.location.clone());
                            return false;
                        }
                    }
                    true
                });
                for change in extra_changes {
                    if let rnpm_install::ReifyChange::Remove(ref entry) = change {
                        if cancelled_locs.contains(&entry.location) {
                            continue;
                        }
                    }
                    base.changes.push(change);
                }
                base.inventory = dedupe_exec.report.inventory;
            }
            base
        }
        None => dedupe_exec.report,
    };
    let lockfile = dedupe_exec.lockfile.or(install_lockfile);

    crate::reify_output::finish_with_config_and_lockfile(
        &current_dir,
        &report,
        json,
        dry_run,
        false,
        start_time.elapsed(),
        Some(config),
        lockfile.as_ref(),
    )
    .await
}

fn has_declared_dependencies(dir: &std::path::Path) -> Result<bool> {
    let m = rnpm_core::manifest::Manifest::from_file_readonly(dir.join("package.json"))?;
    Ok(!m.dependencies.is_empty()
        || !m.dev_dependencies.is_empty()
        || !m.optional_dependencies.is_empty()
        || !m.peer_dependencies.is_empty()
        || !m.workspace_patterns().is_empty())
}
