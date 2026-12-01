use anyhow::Result;
use rnpm_install::{InstallOptions, Installer};
use std::path::PathBuf;

/// `npm dedupe`; `npm find-dupes` is the same reify in dry-run mode.
pub(crate) async fn run_dedupe(
    packages: Vec<String>,
    dry_run: bool,
    current_dir: PathBuf,
) -> Result<()> {
    let config = rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default();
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
        Some(&config),
        lockfile.as_ref(),
    )
    .await
}

pub(crate) async fn run_find_dupes(packages: Vec<String>, current_dir: PathBuf) -> Result<()> {
    run_dedupe(packages, true, current_dir).await
}

fn has_declared_dependencies(dir: &std::path::Path) -> Result<bool> {
    let m = rnpm_core::manifest::Manifest::from_file(dir.join("package.json"))?;
    Ok(!m.dependencies.is_empty()
        || !m.dev_dependencies.is_empty()
        || !m.optional_dependencies.is_empty()
        || !m.peer_dependencies.is_empty()
        || !m.workspace_patterns().is_empty())
}
