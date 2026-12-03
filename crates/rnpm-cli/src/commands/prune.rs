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

fn is_package_lock_only(config: &rnpm_config::Config) -> bool {
    config.get_bool("package-lock-only").unwrap_or(false)
        || config.get_bool("package_lock_only").unwrap_or(false)
}

fn is_package_lock_enabled(config: &rnpm_config::Config) -> bool {
    config.get_bool("package-lock") != Some(false)
        && !config.get_bool("no-package-lock").unwrap_or(false)
}

fn resolve_prune_omit_options(
    args: &PruneCommandArgs,
    config: &rnpm_config::Config,
) -> (bool, bool, bool) {
    let mut effective_omit = args.omit.clone();
    if effective_omit.is_empty() {
        if let Some(config_omit) = config.get("omit") {
            effective_omit.push(config_omit.to_string());
        }
    }
    let mut effective_include = args.include.clone();
    if effective_include.is_empty() {
        if let Some(config_include) = config.get("include") {
            effective_include.push(config_include.to_string());
        }
    }
    let (mut omit_dev, omit_optional, omit_peer) =
        crate::parse_omit_and_include_options(&effective_omit, &effective_include);
    let has_dev_included = effective_include.iter().any(|val| {
        val.split(',').any(|part| {
            matches!(
                part.trim().to_ascii_lowercase().as_str(),
                "dev" | "development" | "prod" | "production"
            )
        })
    });
    if (args.production || config.get_bool("production").unwrap_or(false)) && !has_dev_included {
        omit_dev = true;
    }
    (omit_dev, omit_optional, omit_peer)
}

fn can_attempt_single_pass(args: &PruneCommandArgs, config: &rnpm_config::Config) -> bool {
    if !args.workspace.is_empty() || args.workspaces || args.workspace_root {
        return false;
    }
    if is_package_lock_only(config)
        || !is_package_lock_enabled(config)
        || config.get_bool("force").unwrap_or(false)
        || config.get_bool("global") == Some(true)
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
    let mut existing_locations: HashSet<String> = if dedup_existing {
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
        if dedup_existing && !existing_locations.insert(pkg.path.clone()) {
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
fn build_single_pass_prune_report(
    current_dir: &std::path::Path,
    nm_dir: &std::path::Path,
    had_nm: bool,
    args: &PruneCommandArgs,
    config: &rnpm_config::Config,
    prune_options: &rnpm_install::prune::PruneOptions,
    manifest: &Manifest,
    lockfile: Option<&LockfileV3>,
    analysis: &rnpm_install::prune::PruneAnalysis,
) -> Result<(rnpm_install::ReifyReport, Option<LockfileV3>, bool)> {
    let mut report = rnpm_install::ReifyReport::default();
    let mut final_lockfile = None;
    let dry_run = args.dry_run || config.get_bool("dry-run").unwrap_or(false);
    if dry_run {
        push_removed_changes(&mut report, &analysis.extraneous_packages, None, true);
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
        let package_lock_enabled = is_package_lock_enabled(config);
        rnpm_lockfile::set_format_package_lock(
            config.get_bool("format-package-lock").unwrap_or(true),
        );
        let (summary, updated_lock) = rnpm_install::prune::execute_prune_with_inputs(
            current_dir,
            &analysis.extraneous_packages,
            Some(manifest),
            lockfile,
            Some(prune_options),
            package_lock_enabled,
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
            true,
        );
        report.inventory = analysis
            .discovered_packages
            .len()
            .saturating_sub(summary.removed_packages.len())
            + 1;
        final_lockfile = updated_lock;
    }
    Ok((report, final_lockfile, dry_run))
}

#[allow(clippy::too_many_arguments)]
async fn finish_single_pass_prune(
    current_dir: &std::path::Path,
    nm_dir: &std::path::Path,
    had_nm: bool,
    args: &PruneCommandArgs,
    config: &rnpm_config::Config,
    prune_options: &rnpm_install::prune::PruneOptions,
    manifest: &Manifest,
    lockfile: Option<&LockfileV3>,
    analysis: &rnpm_install::prune::PruneAnalysis,
    start_time: std::time::Instant,
) -> Result<()> {
    let (report, final_lockfile, dry_run) = build_single_pass_prune_report(
        current_dir,
        nm_dir,
        had_nm,
        args,
        config,
        prune_options,
        manifest,
        lockfile,
        analysis,
    )?;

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

struct PreparedSinglePassPrune {
    dry_run: bool,
    nm_dir: PathBuf,
    had_nm: bool,
    prune_options: rnpm_install::prune::PruneOptions,
    preloaded_manifest: Option<Manifest>,
    single_pass: Option<(Manifest, Option<LockfileV3>, rnpm_install::prune::PruneAnalysis)>,
}

fn prepare_single_pass_prune(
    args: &PruneCommandArgs,
    current_dir: &std::path::Path,
    config: &rnpm_config::Config,
) -> Result<PreparedSinglePassPrune> {
    let (omit_dev, omit_optional, omit_peer) = resolve_prune_omit_options(args, config);

    let dry_run = args.dry_run || config.get_bool("dry-run").unwrap_or(false);
    let package_lock_enabled = is_package_lock_enabled(config);
    let nm_dir = current_dir.join("node_modules");
    let had_nm = nm_dir.exists();
    if !dry_run {
        rnpm_install::prune::check_lockfile_writable_with_policy(
            current_dir,
            package_lock_enabled,
        )?;
    }

    let prune_options = rnpm_install::prune::PruneOptions {
        project_dir: current_dir.to_path_buf(),
        omit_dev,
        include_dev: !omit_dev,
        omit_optional,
        omit_peer,
    };

    let mut preloaded_manifest: Option<Manifest> = None;

    if can_attempt_single_pass(args, config) {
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
                let (lock_path, _) = rnpm_install::resolve_lockfile_path(current_dir);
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
                                    current_dir,
                                    &prune_options,
                                    &manifest,
                                    &lockfile,
                                )?
                            {
                                return Ok(PreparedSinglePassPrune {
                                    dry_run,
                                    nm_dir,
                                    had_nm,
                                    prune_options,
                                    preloaded_manifest: None,
                                    single_pass: Some((manifest, Some(lockfile), analysis)),
                                });
                            }
                        }
                    }
                } else {
                    let all_deps_empty = manifest.dependencies.is_empty()
                        && manifest.dev_dependencies.is_empty()
                        && manifest.optional_dependencies.is_empty()
                        && manifest.peer_dependencies.is_empty();
                    if all_deps_empty {
                        let analysis =
                            rnpm_install::prune::discover_extraneous_packages_with_inputs(
                                current_dir,
                                &prune_options,
                                Some(&manifest),
                                None,
                            )?;
                        return Ok(PreparedSinglePassPrune {
                            dry_run,
                            nm_dir,
                            had_nm,
                            prune_options,
                            preloaded_manifest: None,
                            single_pass: Some((manifest, None, analysis)),
                        });
                    }
                }
            }
            preloaded_manifest = Some(manifest);
        }
    }

    Ok(PreparedSinglePassPrune {
        dry_run,
        nm_dir,
        had_nm,
        prune_options,
        preloaded_manifest,
        single_pass: None,
    })
}

pub(crate) fn try_run_sync_with_config(
    args: &PruneCommandArgs,
    current_dir: &std::path::Path,
    config: &rnpm_config::Config,
) -> Option<Result<()>> {
    let start_time = std::time::Instant::now();
    let prepared = match prepare_single_pass_prune(args, current_dir, config) {
        Ok(p) => p,
        Err(e) => return Some(Err(e)),
    };
    let (manifest, lockfile, analysis) = prepared.single_pass?;
    let audit_enabled = config.get_bool("audit").unwrap_or(true);
    let need_audit = audit_enabled
        && !prepared.dry_run
        && current_dir.join("package-lock.json").exists();
    if need_audit {
        return None;
    }
    let (report, final_lockfile, dry_run) = match build_single_pass_prune_report(
        current_dir,
        &prepared.nm_dir,
        prepared.had_nm,
        args,
        config,
        &prepared.prune_options,
        &manifest,
        lockfile.as_ref(),
        &analysis,
    ) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
    };
    crate::reify_output::try_finish_sync_with_config_and_lockfile(
        current_dir,
        &report,
        args.json,
        dry_run,
        args.silent,
        start_time.elapsed(),
        Some(config),
        final_lockfile.as_ref().or(lockfile.as_ref()),
    )
}

pub(crate) async fn run_with_config(
    args: PruneCommandArgs,
    current_dir: PathBuf,
    preloaded_config: Option<&rnpm_config::Config>,
) -> Result<()> {
    let start_time = std::time::Instant::now();
    let owned_config;
    let config = match preloaded_config {
        Some(cfg) => cfg,
        None => {
            owned_config = rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default();
            &owned_config
        }
    };

    let prepared = prepare_single_pass_prune(&args, &current_dir, config)?;
    if let Some((manifest, lockfile, analysis)) = prepared.single_pass {
        return finish_single_pass_prune(
            &current_dir,
            &prepared.nm_dir,
            prepared.had_nm,
            &args,
            config,
            &prepared.prune_options,
            &manifest,
            lockfile.as_ref(),
            &analysis,
            start_time,
        )
        .await;
    }
    let dry_run = prepared.dry_run;
    let nm_dir = prepared.nm_dir;
    let had_nm = prepared.had_nm;
    let prune_options = prepared.prune_options;
    let omit_dev = prune_options.omit_dev;
    let omit_optional = prune_options.omit_optional;
    let omit_peer = prune_options.omit_peer;
    let preloaded_manifest = prepared.preloaded_manifest;

    let package_lock_enabled = is_package_lock_enabled(config);
    let package_lock_only = is_package_lock_only(config);
    let install_options = InstallOptions {
        project_dir: current_dir.clone(),
        omit_dev,
        omit_optional,
        omit_peer,
        package_lock: package_lock_enabled,
        no_package_lock: !package_lock_enabled,
        package_lock_only,
        dry_run,
        workspace_root: args.workspace_root,
        workspace: args.workspace,
        workspaces: args.workspaces,
        config_override: Some(config.clone()),
        ..Default::default()
    };

    let mut installer = Installer::new(install_options)?;
    let install_summary = installer.run().await?;

    if package_lock_only {
        let mut updated_lockfile = None;
        if !dry_run && package_lock_enabled {
            rnpm_lockfile::set_format_package_lock(
                config.get_bool("format-package-lock").unwrap_or(true),
            );
            let (lock_path, _) = rnpm_install::resolve_lockfile_path(&current_dir);
            let existing_lock = installer.last_lockfile().cloned().or_else(|| {
                lock_path
                    .is_file()
                    .then(|| LockfileV3::load_from_file_readonly(&lock_path).ok())
                    .flatten()
            });
            if let Some(mut lockfile) = existing_lock {
                let owned_manifest;
                let manifest_opt = match preloaded_manifest.as_ref() {
                    Some(m) => Some(m),
                    None => {
                        owned_manifest =
                            Manifest::from_file_readonly(current_dir.join("package.json")).ok();
                        owned_manifest.as_ref()
                    }
                };
                if let Some(manifest) = manifest_opt {
                    let pruned_keys = rnpm_install::prune_lockfile(&mut lockfile, manifest);
                    if !pruned_keys.is_empty() {
                        lockfile.save_to_file(&lock_path)?;
                    }
                    updated_lockfile = Some(lockfile);
                }
            }
        }
        let mut report = install_summary.reify.unwrap_or_default();
        if report.inventory == 0 {
            report.inventory = updated_lockfile
                .as_ref()
                .or_else(|| installer.last_lockfile())
                .map(|lf| lf.packages.len())
                .unwrap_or(1);
        }
        return crate::reify_output::finish_with_config_and_lockfile(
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
        .await;
    }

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
        rnpm_lockfile::set_format_package_lock(
            config.get_bool("format-package-lock").unwrap_or(true),
        );
        let project_lock_exists =
            package_lock_enabled && rnpm_install::resolve_lockfile_path(&current_dir).0.is_file();
        let (summary, updated_lock) = rnpm_install::prune::execute_prune_with_inputs(
            &current_dir,
            &analysis.extraneous_packages,
            preloaded_manifest.as_ref(),
            project_lock_exists
                .then(|| installer.last_lockfile())
                .flatten(),
            Some(&prune_options),
            package_lock_enabled,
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
            true,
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
