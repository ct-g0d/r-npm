use anyhow::Result;
use rnpm_core::manifest::Manifest;
use rnpm_install::{InstallOptions, Installer};
use rnpm_lockfile::LockfileV3;
use std::collections::HashSet;
use std::path::PathBuf;

pub(crate) struct PruneCommandArgs {
    pub omit: Vec<String>,
    pub include: Vec<String>,
    pub production: bool,
    pub dry_run: bool,
    pub json: bool,
    pub silent: bool,
    pub workspace_root: bool,
    pub workspace: Vec<String>,
    pub workspaces: bool,
}

#[allow(dead_code)]
pub(crate) async fn run(args: PruneCommandArgs, current_dir: PathBuf) -> Result<()> {
    run_with_config(args, current_dir, None).await
}

fn root_has_install_hooks(manifest: &Manifest) -> bool {
    const ROOT_HOOKS: [&str; 7] = [
        "preinstall",
        "install",
        "postinstall",
        "prepublish",
        "preprepare",
        "prepare",
        "postprepare",
    ];
    ROOT_HOOKS
        .iter()
        .any(|h| manifest.scripts.get(*h).is_some_and(|cmd| !cmd.is_empty()))
}

fn manifest_has_unsupported_protocol(manifest: &Manifest, legacy_peer_deps: bool) -> bool {
    let mut effective: std::collections::BTreeMap<&String, &String> =
        std::collections::BTreeMap::new();
    let peers = (!legacy_peer_deps).then_some(&manifest.peer_dependencies);
    for deps in peers.into_iter().chain([
        &manifest.dependencies,
        &manifest.optional_dependencies,
        &manifest.dev_dependencies,
    ]) {
        effective.extend(deps.iter());
    }
    effective
        .into_values()
        .any(|spec| rnpm_core::spec::unsupported_protocol(spec).is_some())
}

fn can_attempt_single_pass(args: &PruneCommandArgs, config: &rnpm_config::Config) -> bool {
    if !args.workspace.is_empty() || args.workspaces || args.workspace_root {
        return false;
    }
    if config.get_bool("force").unwrap_or(false)
        || config.get_bool("global") == Some(true)
        || config.get_bool("package-lock") == Some(false)
        || config.get_bool("no-package-lock").unwrap_or(false)
        || config.get_bool("strict-allow-scripts").unwrap_or(false)
        || config.get_bool("engine-strict").unwrap_or(false)
        || config.get_bool("legacy-bundling").unwrap_or(false)
        || config.get_bool("legacy_bundling").unwrap_or(false)
        || config.get_bool("global-style").unwrap_or(false)
        || config.get_bool("global_style").unwrap_or(false)
        || config.get_bool("install-links").unwrap_or(false)
        || config.get_bool("install_links").unwrap_or(false)
        || config
            .get("lockfile-version")
            .is_some_and(|v| v.trim() != "3")
    {
        return false;
    }
    if config
        .get("install-strategy")
        .or_else(|| config.get("install_strategy"))
        .is_some_and(|s| !s.eq_ignore_ascii_case("hoisted"))
    {
        return false;
    }
    for key in [
        "os",
        "cpu",
        "libc",
        "allow-git",
        "allow-file",
        "allow-directory",
        "allow-remote",
        "allow-registry",
        "allow-scripts",
    ] {
        if config.get(key).is_some() {
            return false;
        }
    }
    true
}

fn push_removed_changes(
    report: &mut rnpm_install::ReifyReport,
    extraneous: &[rnpm_install::prune::ExtraneousPackage],
    filter: Option<&HashSet<&str>>,
    dedup_existing: bool,
) {
    let existing_locations: HashSet<String> = if dedup_existing {
        report
            .changes
            .iter()
            .filter_map(|c| match c {
                rnpm_install::ReifyChange::Remove(e) => Some(e.location.clone()),
                _ => None,
            })
            .collect()
    } else {
        HashSet::new()
    };

    for pkg in extraneous {
        if let Some(allowed) = filter {
            if !allowed.contains(pkg.path.as_str()) {
                continue;
            }
        }
        if dedup_existing && existing_locations.contains(&pkg.path) {
            continue;
        }
        report.changes.push(rnpm_install::ReifyChange::Remove(
            rnpm_install::ReifyEntry {
                name: pkg
                    .path
                    .rsplit("node_modules/")
                    .next()
                    .unwrap_or(&pkg.name)
                    .to_string(),
                version: pkg.version.clone().unwrap_or_default(),
                location: pkg.path.clone(),
            },
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_single_pass_prune(
    current_dir: &std::path::Path,
    nm_dir: &std::path::Path,
    had_nm: bool,
    args: &PruneCommandArgs,
    config: &rnpm_config::Config,
    manifest: &Manifest,
    lockfile: Option<&LockfileV3>,
    analysis: &rnpm_install::prune::PruneAnalysis,
    start_time: std::time::Instant,
) -> Result<()> {
    let mut report = rnpm_install::ReifyReport::default();
    let mut final_lockfile = None;
    let dry_run = args.dry_run || config.get_bool("dry-run").unwrap_or(false);
    if dry_run {
        push_removed_changes(&mut report, &analysis.extraneous_packages, None, false);
        report.inventory = if let Some(lf) = lockfile {
            lf.packages.len() + usize::from(!lf.packages.contains_key(""))
        } else {
            analysis
                .discovered_packages
                .len()
                .saturating_sub(analysis.extraneous_packages.len())
                + 1
        };
    } else {
        rnpm_lockfile::set_format_package_lock(
            config.get_bool("format-package-lock").unwrap_or(true),
        );
        let (summary, updated_lock) = rnpm_install::prune::execute_prune_with_inputs(
            current_dir,
            &analysis.extraneous_packages,
            Some(manifest),
            lockfile,
            true,
        )?;
        if !had_nm && summary.removed_packages.is_empty() && nm_dir.exists() {
            let _ = std::fs::remove_dir_all(nm_dir);
        }
        let removed_set: HashSet<&str> = summary
            .removed_packages
            .iter()
            .map(String::as_str)
            .collect();
        push_removed_changes(
            &mut report,
            &analysis.extraneous_packages,
            Some(&removed_set),
            false,
        );
        report.inventory = analysis
            .discovered_packages
            .len()
            .saturating_sub(summary.removed_packages.len())
            + 1;
        final_lockfile = updated_lock;
    }

    crate::reify_output::finish_with_config_and_lockfile(
        current_dir,
        &report,
        args.json,
        dry_run,
        args.silent,
        start_time.elapsed(),
        Some(config),
        final_lockfile.as_ref().or(lockfile),
    )
    .await
}

pub(crate) async fn run_with_config(
    args: PruneCommandArgs,
    current_dir: PathBuf,
    preloaded_config: Option<&rnpm_config::Config>,
) -> Result<()> {
    let start_time = std::time::Instant::now();
    let (mut omit_dev, omit_optional, omit_peer) =
        crate::parse_omit_and_include_options(&args.omit, &args.include);
    if args.production {
        let has_dev_included = args.include.iter().any(|val| {
            val.split(',').any(|part| {
                let t = part.trim().to_ascii_lowercase();
                t == "dev" || t == "development"
            })
        });
        if !has_dev_included {
            omit_dev = true;
        }
    }

    let owned_config;
    let config = match preloaded_config {
        Some(cfg) => cfg,
        None => {
            owned_config = rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default();
            &owned_config
        }
    };

    let dry_run = args.dry_run || config.get_bool("dry-run").unwrap_or(false);
    let nm_dir = current_dir.join("node_modules");
    let had_nm = nm_dir.exists();
    if !dry_run {
        rnpm_install::prune::check_lockfile_writable(&current_dir)?;
    }

    let prune_options = rnpm_install::prune::PruneOptions {
        project_dir: current_dir.clone(),
        omit_dev,
        omit_optional,
        omit_peer,
    };

    let mut preloaded_manifest: Option<Manifest> = None;

    if can_attempt_single_pass(&args, config) {
        let manifest_path = current_dir.join("package.json");
        if let Ok(manifest) = Manifest::from_file_readonly(&manifest_path) {
            let legacy_peer_deps = config.get_bool("legacy-peer-deps").unwrap_or(false);
            let ignore_scripts = config.get_bool("ignore-scripts").unwrap_or(false);
            let hook_blocks = !dry_run && !ignore_scripts && root_has_install_hooks(&manifest);
            let eligible_manifest = manifest.workspaces.is_none()
                && !manifest.extra.contains_key("overrides")
                && !manifest.extra.contains_key("allowScripts")
                && !manifest_has_unsupported_protocol(&manifest, legacy_peer_deps)
                && !hook_blocks;

            if eligible_manifest {
                let (lock_path, _) = rnpm_install::resolve_lockfile_path(&current_dir);
                if lock_path.is_file() {
                    if let Ok(lockfile) = LockfileV3::load_from_file_readonly(&lock_path) {
                        let has_peer_deps = !legacy_peer_deps
                            && lockfile.packages.values().any(|p| {
                                p.peer_dependencies
                                    .as_ref()
                                    .is_some_and(|peers| !peers.is_empty())
                            });
                        if !has_peer_deps {
                            if let Some(analysis) =
                                rnpm_install::prune::try_single_pass_prune_analysis(
                                    &current_dir,
                                    &prune_options,
                                    &manifest,
                                    &lockfile,
                                )?
                            {
                                return finish_single_pass_prune(
                                    &current_dir,
                                    &nm_dir,
                                    had_nm,
                                    &args,
                                    config,
                                    &manifest,
                                    Some(&lockfile),
                                    &analysis,
                                    start_time,
                                )
                                .await;
                            }
                        }
                    }
                } else {
                    let effective_omit_dev = prune_options.should_omit_dev();
                    let has_active_deps = !manifest.dependencies.is_empty()
                        || (!effective_omit_dev && !manifest.dev_dependencies.is_empty())
                        || (!omit_optional && !manifest.optional_dependencies.is_empty())
                        || (!omit_peer && !manifest.peer_dependencies.is_empty());
                    if !has_active_deps {
                        let analysis =
                            rnpm_install::prune::discover_extraneous_packages_with_inputs(
                                &current_dir,
                                &prune_options,
                                Some(&manifest),
                                None,
                            )?;
                        return finish_single_pass_prune(
                            &current_dir,
                            &nm_dir,
                            had_nm,
                            &args,
                            config,
                            &manifest,
                            None,
                            &analysis,
                            start_time,
                        )
                        .await;
                    }
                }
            }
            preloaded_manifest = Some(manifest);
        }
    }

    let package_lock_enabled = config.get_bool("package-lock") != Some(false)
        && !config.get_bool("no-package-lock").unwrap_or(false);
    let install_options = InstallOptions {
        project_dir: current_dir.clone(),
        omit_dev,
        omit_optional,
        omit_peer,
        package_lock: package_lock_enabled,
        no_package_lock: !package_lock_enabled,
        dry_run,
        workspace_root: args.workspace_root,
        workspace: args.workspace,
        workspaces: args.workspaces,
        config_override: Some(config.clone()),
        ..Default::default()
    };

    let mut installer = Installer::new(install_options)?;
    let install_summary = installer.run().await?;

    let analysis = rnpm_install::prune::discover_extraneous_packages_with_inputs(
        &current_dir,
        &prune_options,
        preloaded_manifest.as_ref(),
        installer.last_lockfile(),
    )?;
    let mut report = install_summary.reify.unwrap_or_default();
    let mut updated_lockfile = None;
    if dry_run {
        push_removed_changes(&mut report, &analysis.extraneous_packages, None, true);
    } else {
        let project_lock_exists =
            package_lock_enabled && rnpm_install::resolve_lockfile_path(&current_dir).0.is_file();
        let (summary, updated_lock) = rnpm_install::prune::execute_prune_with_inputs(
            &current_dir,
            &analysis.extraneous_packages,
            preloaded_manifest.as_ref(),
            project_lock_exists
                .then(|| installer.last_lockfile())
                .flatten(),
            true,
        )?;
        if !had_nm && install_summary.packages_installed == 0 && nm_dir.exists() {
            let _ = std::fs::remove_dir_all(&nm_dir);
        }
        let removed_set: HashSet<&str> = summary
            .removed_packages
            .iter()
            .map(String::as_str)
            .collect();
        push_removed_changes(
            &mut report,
            &analysis.extraneous_packages,
            Some(&removed_set),
            false,
        );
        report.inventory = analysis
            .discovered_packages
            .len()
            .saturating_sub(summary.removed_packages.len())
            + 1;
        updated_lockfile = updated_lock;
    }

    crate::reify_output::finish_with_config_and_lockfile(
        &current_dir,
        &report,
        args.json,
        dry_run,
        args.silent,
        start_time.elapsed(),
        Some(config),
        updated_lockfile
            .as_ref()
            .or_else(|| installer.last_lockfile()),
    )
    .await
}
