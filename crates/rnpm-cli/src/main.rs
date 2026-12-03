#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::too_many_arguments)]

use sha2::Digest;

mod audit;
mod audit_dry_run;
mod audit_signatures;
pub mod commands;
pub mod diagnostics;
pub mod diff;
pub mod doctor;
mod explain;
pub(crate) mod http_errors;
pub mod init;
pub mod inspect_tree;
pub mod json_errors;
pub mod list;
mod node_info;
pub(crate) mod npx;
pub mod outdated;
pub mod query;
mod reify_output;
pub mod sbom;
pub mod version;
pub mod view;

use clap::{CommandFactory, Parser, Subcommand};
use reqwest::Url;
use rnpm_core::manifest::Manifest;
use rnpm_install::{InstallOptions, Installer, UninstallOptions};
use rnpm_lifecycle::{execute_lifecycle_script, LifecycleContext};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser, Debug)]
#[command(
    name = "rnpm",
    version,
    about = "High performance Rust implementation of npm workflows",
    disable_help_subcommand = true
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    /// Install project dependencies or packages
    #[command(
        alias = "i",
        alias = "add",
        alias = "isntall",
        alias = "in",
        alias = "ins",
        alias = "inst",
        alias = "insta",
        alias = "instal",
        alias = "isnt",
        alias = "isnta",
        alias = "isntal"
    )]
    Install {
        /// Packages to install
        packages: Vec<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Offline mode (only use cache)
        #[arg(long)]
        offline: bool,

        /// Force installation even if dependencies appear up to date
        #[arg(short = 'f', long = "force")]
        force: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Bypass peer dependency installation conflicts
        #[arg(long = "legacy-peer-deps")]
        legacy_peer_deps: bool,

        /// Fail installation if any peer dependencies are missing or invalid
        #[arg(long = "strict-peer-deps")]
        strict_peer_deps: bool,

        /// Resolve and write package-lock.json without extracting or modifying node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Dependency types to omit (dev, optional, peer)
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,

        /// Dependency types to include (dev, prod, optional, peer)
        #[arg(long, value_delimiter = ',')]
        include: Vec<String>,

        /// Do not read or write package-lock.json
        #[arg(long = "no-package-lock")]
        no_package_lock: bool,

        /// Format package-lock.json as human readable file
        #[arg(long = "no-format-package-lock")]
        no_format_package_lock: bool,

        /// Format package-lock.json as human readable file
        #[arg(long = "format-package-lock", num_args = 0..=1, default_missing_value = "true")]
        format_package_lock: Option<bool>,

        /// Write package-lock.json using npm's legacy format (1, 2, or 3)
        #[arg(long = "lockfile-version", value_parser = clap::value_parser!(u32).range(1..=3))]
        lockfile_version: Option<u32>,

        /// Ignore or enable package-lock.json
        #[arg(long = "package-lock", num_args = 0..=1, default_missing_value = "true")]
        package_lock: Option<bool>,

        /// Simulate installation without modifying filesystem
        #[arg(long = "dry-run")]
        dry_run: bool,

        /// Override target OS for platform evaluation
        #[arg(long = "os")]
        os: Option<String>,

        /// Override target CPU architecture for platform evaluation
        #[arg(long = "cpu")]
        cpu: Option<String>,

        /// Override target libc for platform evaluation
        #[arg(long = "libc")]
        libc: Option<String>,

        /// Suppress post-install vulnerability checks
        #[arg(long = "no-audit")]
        no_audit: bool,

        /// Submit or suppress audit reports
        #[arg(long = "audit", num_args = 0..=1, default_missing_value = "true")]
        audit: Option<bool>,

        /// Suppress funding notices after install
        #[arg(long = "no-fund")]
        no_fund: bool,

        /// Display or suppress funding notices
        #[arg(long = "fund", num_args = 0..=1, default_missing_value = "true")]
        fund: Option<bool>,

        /// Run against workspace root in addition to specified workspaces
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,

        /// Specific workspace(s) to target
        #[arg(long = "workspace", short = 'w')]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,

        /// Save added dependencies to devDependencies
        #[arg(short = 'D', long = "save-dev")]
        save_dev: bool,

        /// Save exact version string (no ^ or ~)
        #[arg(short = 'E', long = "save-exact")]
        save_exact: bool,

        /// Prefix to use before version in package.json (e.g. '^', '~', or '')
        #[arg(long = "save-prefix")]
        save_prefix: Option<String>,

        /// Save to dependencies
        #[arg(short = 'P', short_alias = 'S', long = "save-prod", alias = "save")]
        save_prod: bool,

        /// Save to optionalDependencies
        #[arg(short = 'O', long = "save-optional")]
        save_optional: bool,

        /// Save to peerDependencies
        #[arg(long = "save-peer")]
        save_peer: bool,

        /// Do not write or mutate package.json
        #[arg(long = "no-save")]
        no_save: bool,

        /// Install into global prefix
        #[arg(short = 'g', long = "global")]
        global: bool,

        /// Custom installation prefix directory
        #[arg(long = "prefix")]
        prefix: Option<PathBuf>,

        /// Print high-resolution per-phase timing table and metrics
        #[arg(long = "timing")]
        timing: bool,

        /// Installation layout strategy: hoisted (default npm layout), linked (NTFS junctions to global store), nested, or shallow
        #[arg(long = "install-strategy", value_parser = ["hoisted", "linked", "nested", "shallow"])]
        install_strategy: Option<String>,

        /// Wait for background trash deletions to finish before exiting (default: false)
        #[arg(long = "wait-for-trash", alias = "wait-trash")]
        wait_for_trash: bool,

        /// Detached background trash deletion without blocking exit (default: true)
        #[arg(long = "detached-trash", default_value = "true", action = clap::ArgAction::Set)]
        detached_trash: bool,

        /// Output JSON summary instead of text
        #[arg(long)]
        json: bool,

        /// Suppress binary shim creation in node_modules/.bin
        #[arg(long = "no-bin-links")]
        no_bin_links: bool,

        /// Toggle binary shim creation in node_modules/.bin
        #[arg(long = "bin-links", num_args = 0..=1, default_missing_value = "true")]
        bin_links: Option<bool>,
    },

    /// Install dependencies directly from package-lock.json (clean slate)
    #[command(
        alias = "clean-install",
        alias = "ic",
        alias = "install-clean",
        alias = "isntall-clean"
    )]
    Ci {
        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Offline mode (only use cache)
        #[arg(long)]
        offline: bool,

        /// Force installation
        #[arg(short = 'f', long = "force")]
        force: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Bypass peer dependency installation conflicts
        #[arg(long = "legacy-peer-deps")]
        legacy_peer_deps: bool,

        /// Fail installation if any peer dependencies are missing or invalid
        #[arg(long = "strict-peer-deps")]
        strict_peer_deps: bool,

        /// Resolve and write package-lock.json without extracting or modifying node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Dependency types to omit (dev, optional, peer)
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,

        /// Dependency types to include (dev, prod, optional, peer)
        #[arg(long, value_delimiter = ',')]
        include: Vec<String>,

        /// Do not read or write package-lock.json
        #[arg(long = "no-package-lock")]
        no_package_lock: bool,

        /// Format package-lock.json as human readable file
        #[arg(long = "no-format-package-lock")]
        no_format_package_lock: bool,

        /// Format package-lock.json as human readable file
        #[arg(long = "format-package-lock", num_args = 0..=1, default_missing_value = "true")]
        format_package_lock: Option<bool>,

        /// Select package-lock.json serialization format (1, 2, or 3)
        #[arg(long = "lockfile-version", value_parser = clap::value_parser!(u32).range(1..=3))]
        lockfile_version: Option<u32>,

        /// Ignore or enable package-lock.json
        #[arg(long = "package-lock", num_args = 0..=1, default_missing_value = "true")]
        package_lock: Option<bool>,

        /// Simulate installation without modifying filesystem
        #[arg(long = "dry-run")]
        dry_run: bool,

        /// Override target OS for platform evaluation
        #[arg(long = "os")]
        os: Option<String>,

        /// Override target CPU architecture for platform evaluation
        #[arg(long = "cpu")]
        cpu: Option<String>,

        /// Override target libc for platform evaluation
        #[arg(long = "libc")]
        libc: Option<String>,

        /// Suppress post-install vulnerability checks
        #[arg(long = "no-audit")]
        no_audit: bool,

        /// Submit or suppress audit reports
        #[arg(long = "audit", num_args = 0..=1, default_missing_value = "true")]
        audit: Option<bool>,

        /// Suppress funding notices after install
        #[arg(long = "no-fund")]
        no_fund: bool,

        /// Display or suppress funding notices
        #[arg(long = "fund", num_args = 0..=1, default_missing_value = "true")]
        fund: Option<bool>,

        /// Run against workspace root in addition to specified workspaces
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,

        /// Specific workspace(s) to target
        #[arg(long = "workspace", short = 'w')]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,

        /// Print high-resolution per-phase timing table and metrics
        #[arg(long = "timing")]
        timing: bool,

        /// Installation layout strategy: hoisted (default npm layout), linked (NTFS junctions to global store), nested, or shallow
        #[arg(long = "install-strategy", value_parser = ["hoisted", "linked", "nested", "shallow"])]
        install_strategy: Option<String>,

        /// Wait for background trash deletions to finish before exiting (default: false)
        #[arg(long = "wait-for-trash", alias = "wait-trash")]
        wait_for_trash: bool,

        /// Detached background trash deletion without blocking exit (default: true)
        #[arg(long = "detached-trash", default_value = "true", action = clap::ArgAction::Set)]
        detached_trash: bool,

        /// Output JSON summary instead of text
        #[arg(long)]
        json: bool,

        /// Suppress binary shim creation in node_modules/.bin
        #[arg(long = "no-bin-links")]
        no_bin_links: bool,

        /// Toggle binary shim creation in node_modules/.bin
        #[arg(long = "bin-links", num_args = 0..=1, default_missing_value = "true")]
        bin_links: Option<bool>,
    },

    /// Run package test script
    #[command(alias = "t", alias = "tst")]
    Test {
        /// Additional arguments passed to the script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Run script across all workspace packages in topological order
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Run script in specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// If true, do not fail if a package does not declare the script
        #[arg(long)]
        if_present: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Run package start script
    Start {
        /// Additional arguments passed to the script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Run script across all workspace packages in topological order
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Run script in specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// If true, do not fail if a package does not declare the script
        #[arg(long)]
        if_present: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Run package restart script
    Restart {
        /// Additional arguments passed to the script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Run script across all workspace packages in topological order
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Run script in specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// If true, do not fail if a package does not declare the script
        #[arg(long)]
        if_present: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Run package stop script
    Stop {
        /// Additional arguments passed to the script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Run script across all workspace packages in topological order
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Run script in specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// If true, do not fail if a package does not declare the script
        #[arg(long)]
        if_present: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Run arbitrary package scripts
    #[command(alias = "run-script", alias = "rum", alias = "urn")]
    Run {
        /// Script name declared in package.json
        script: Option<String>,

        /// Additional arguments passed to the script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Run script across all workspace packages in topological order
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Run script in specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Filter workspace packages by name, scope (@scope, @scope/*), glob (ui-*), or path
        #[arg(long = "filter")]
        filter: Vec<String>,

        /// Filter workspace packages by scope or name (alias of filter)
        #[arg(long = "scope")]
        scope: Vec<String>,

        /// If true, do not fail if a package does not declare the script
        #[arg(long)]
        if_present: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Run arbitrary package binaries dynamically (npx equivalent)
    #[command(alias = "npx", alias = "x")]
    Exec {
        /// Run string inside shell
        #[arg(short = 'c', long = "call")]
        call: Option<String>,

        /// Package name or binary to execute
        #[arg(default_value = "")]
        package: String,

        /// Additional arguments passed to the binary
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Automatically say yes to installation prompts
        #[arg(short = 'y', long = "yes")]
        yes: bool,

        /// Automatically say no to installation prompts
        #[arg(long = "no-yes")]
        no_yes: bool,

        /// Package to install for the command
        #[arg(short = 'p', long = "package")]
        packages: Vec<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Offline mode (only use cache)
        #[arg(long)]
        offline: bool,

        /// Target specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Target all workspace packages
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Pack project into a tarball archive
    Pack {
        /// Target package directory or spec (defaults to current directory)
        #[arg(default_value = ".")]
        target: PathBuf,

        /// Dry-run mode: do not write the tarball archive to disk
        #[arg(long)]
        dry_run: bool,

        /// Output JSON summary instead of standard text notices
        #[arg(long)]
        json: bool,

        /// Directory where the tarball should be created
        #[arg(long)]
        pack_destination: Option<PathBuf>,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,
    },

    /// Remove a package from project dependencies
    #[command(alias = "remove", alias = "rm", alias = "r", alias = "un")]
    Uninstall {
        /// Package names to uninstall
        packages: Vec<String>,

        /// Remove only from devDependencies
        #[arg(short = 'D', long = "save-dev")]
        save_dev: bool,

        /// Remove only from optionalDependencies
        #[arg(short = 'O', long = "save-optional")]
        save_optional: bool,

        /// Remove only from regular dependencies
        #[arg(short = 'P', long = "save-prod", alias = "save")]
        save_prod: bool,

        /// Remove only from peerDependencies
        #[arg(long = "save-peer")]
        save_peer: bool,

        /// Specific workspace(s) to target
        #[arg(long = "workspace", short = 'w')]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,

        /// Include workspace root
        #[arg(long = "include-workspace-root")]
        workspace_root: bool,

        /// Remove from global prefix
        #[arg(short = 'g', long = "global")]
        global: bool,

        /// Custom installation prefix directory
        #[arg(long = "prefix")]
        prefix: Option<PathBuf>,

        /// Output JSON summary instead of text
        #[arg(long)]
        json: bool,

        /// Disable audit check
        #[arg(long = "no-audit")]
        no_audit: bool,

        /// Disable funding messages
        #[arg(long = "no-fund")]
        no_fund: bool,
    },

    /// Update packages
    #[command(alias = "up", alias = "u", alias = "upgrade", alias = "udpate")]
    Update {
        /// Specific package names to update
        packages: Vec<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Offline mode (only use cache)
        #[arg(long)]
        offline: bool,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,

        /// Bypass peer dependency installation conflicts
        #[arg(long = "legacy-peer-deps")]
        legacy_peer_deps: bool,

        /// Fail installation if any peer dependencies are missing or invalid
        #[arg(long = "strict-peer-deps")]
        strict_peer_deps: bool,

        /// Output JSON summary instead of text
        #[arg(long)]
        json: bool,

        /// Disable audit check
        #[arg(long = "no-audit")]
        no_audit: bool,

        /// Disable funding messages
        #[arg(long = "no-fund")]
        no_fund: bool,

        /// Suppress binary shim creation in node_modules/.bin
        #[arg(long = "no-bin-links")]
        no_bin_links: bool,

        /// Toggle binary shim creation in node_modules/.bin
        #[arg(long = "bin-links", num_args = 0..=1, default_missing_value = "true")]
        bin_links: Option<bool>,

        /// Run against workspace root in addition to specified workspaces
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,

        /// Specific workspace(s) to target
        #[arg(long = "workspace", short = 'w')]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,
    },

    /// Perform a security audit of dependency vulnerabilities
    Audit {
        /// Subcommand or action, e.g. "fix"
        #[arg(value_name = "ACTION")]
        action: Option<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Output audit results as structured JSON
        #[arg(long)]
        json: bool,

        /// Minimum vulnerability level to exit with an error (info, low, moderate, high, critical)
        #[arg(long = "audit-level", default_value = "low")]
        audit_level: String,

        /// Dry-run mode
        #[arg(long)]
        dry_run: bool,

        /// Force audit fix with potential breaking changes
        #[arg(long)]
        force: bool,

        /// Resolve and write package-lock.json without extracting or modifying node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Dependency types to omit (dev, optional, peer)
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,

        /// Dependency types to include (dev, prod, optional, peer)
        #[arg(long, value_delimiter = ',')]
        include: Vec<String>,

        /// Bypass peer dependency installation conflicts
        #[arg(long = "legacy-peer-deps")]
        legacy_peer_deps: bool,

        /// Fail installation if any peer dependencies are missing or invalid
        #[arg(long = "strict-peer-deps")]
        strict_peer_deps: bool,

        /// Installation layout strategy: hoisted, nested, shallow, linked
        #[arg(long = "install-strategy")]
        install_strategy: Option<String>,
    },

    /// Remove extraneous packages from node_modules
    Prune {
        /// Dependency types to omit: dev, optional, peer
        #[arg(long, value_name = "TYPE", value_delimiter = ',', num_args = 1..)]
        omit: Vec<String>,

        /// Dependency types to include: dev, prod, optional, peer
        #[arg(long, value_name = "TYPE", value_delimiter = ',', num_args = 1..)]
        include: Vec<String>,

        /// Remove devDependencies (alias for --omit=dev)
        #[arg(long, short = 'p')]
        production: bool,

        /// Report what would be removed without modifying disk
        #[arg(long)]
        dry_run: bool,

        /// Output report in JSON format
        #[arg(long)]
        json: bool,

        /// Run against workspace root in addition to specified workspaces
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,

        /// Specific workspace(s) to target
        #[arg(long = "workspace", short = 'w')]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,
    },

    /// Reduce duplication in node_modules and package-lock.json
    #[command(alias = "deduplicate", alias = "ddp")]
    Dedupe {
        /// Specific package names to deduplicate
        packages: Vec<String>,

        /// Report deduplication actions without modifying files or lockfile
        #[arg(long)]
        dry_run: bool,

        /// Disable audit check
        #[arg(long = "no-audit")]
        no_audit: bool,

        /// Disable funding messages
        #[arg(long = "no-fund")]
        no_fund: bool,
    },

    /// Find duplicate packages across nesting levels (equivalent to dedupe --dry-run)
    FindDupes {
        /// Specific package names to inspect
        packages: Vec<String>,
    },

    /// Re-run compilation and lifecycle build scripts for installed packages
    #[command(alias = "rb")]
    Rebuild {
        /// Specific packages to rebuild
        packages: Vec<String>,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Run scripts with direct stdio inheritance
        #[arg(long = "foreground-scripts")]
        foreground_scripts: bool,

        /// Enforce strict sandbox policy
        #[arg(long = "strict-sandbox")]
        strict_sandbox: bool,
    },

    /// Manage package.json properties
    Pkg {
        #[command(subcommand)]
        action: PkgAction,
        /// Directory containing package.json (defaults to current dir)
        #[arg(long, default_value = ".", global = true)]
        prefix: PathBuf,
        /// Force JSON output format
        #[arg(long, global = true)]
        json: bool,
        /// Target specific workspace package(s)
        #[arg(short = 'w', long = "workspace", global = true)]
        workspace: Vec<String>,
        /// Target all workspace packages
        #[arg(long = "workspaces", alias = "ws", global = true)]
        workspaces: bool,
        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root", global = true)]
        include_workspace_root: bool,
    },

    /// Create a package.json file or run an initializer
    #[command(alias = "create", alias = "innit")]
    Init {
        /// Initializer package or template (e.g. react-app, @scope/pkg, vite)
        initializer: Option<String>,

        /// Arguments forwarded to initializer binary
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Generate package.json with defaults without prompting
        #[arg(short = 'y', long = "yes", short_alias = 'f', alias = "force")]
        yes: bool,

        /// Scope to prefix package name with (e.g. @myorg or myorg)
        #[arg(long)]
        scope: Option<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Offline mode (only use cache)
        #[arg(long)]
        offline: bool,

        /// Specific workspace(s) to target
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,

        /// Run against workspace root in addition to specified workspaces
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Manage the package cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Compare package versions, tarballs, or directories
    Diff {
        /// Specs to compare (positional arguments, 0 to 2)
        specs: Vec<String>,

        /// Arguments passed via --diff=<spec>
        #[arg(long = "diff", action = clap::ArgAction::Append)]
        diff_specs: Vec<String>,

        /// Output list of changed file names only
        #[arg(long = "diff-name-only")]
        diff_name_only: bool,

        /// Context lines in unified diff (default 3)
        #[arg(long = "diff-unified", default_value = "3")]
        diff_unified: usize,

        /// Ignore whitespace
        #[arg(long = "diff-ignore-all-space")]
        diff_ignore_all_space: bool,

        /// Don't include a/ and b/ prefixes
        #[arg(long = "diff-no-prefix")]
        diff_no_prefix: bool,

        /// Custom source prefix (default a/)
        #[arg(long = "diff-src-prefix")]
        diff_src_prefix: Option<String>,

        /// Custom destination prefix (default b/)
        #[arg(long = "diff-dst-prefix")]
        diff_dst_prefix: Option<String>,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Generate Software Bill of Materials (SBOM)
    Sbom {
        /// SBOM specification format (spdx, cyclonedx)
        #[arg(long = "sbom-format", default_value = "")]
        sbom_format: String,

        /// CycloneDX component type (library, application, framework)
        #[arg(long = "sbom-type", default_value = "library")]
        sbom_type: String,

        /// Inspect only package-lock.json without requiring node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Dependency types to omit (dev, optional, peer)
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,
    },

    /// Bump a package version or view version details
    #[command(alias = "verison")]
    Version {
        newversion: Option<String>,

        #[arg(long)]
        preid: Option<String>,

        #[arg(short = 'm', long = "message")]
        message: Option<String>,

        #[arg(long = "allow-same-version")]
        allow_same_version: bool,

        #[arg(long = "no-git-tag-version")]
        no_git_tag_version: bool,

        #[arg(long = "no-commit-hooks")]
        no_commit_hooks: bool,

        #[arg(short = 's', long = "sign-git-tag")]
        sign_git_tag: bool,

        #[arg(short = 'f', long = "force")]
        force: bool,

        #[arg(long = "ignore-scripts")]
        ignore_scripts: bool,

        #[arg(long = "json")]
        json: bool,

        /// Target specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Target all workspace packages
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        include_workspace_root: bool,
    },

    /// List installed packages
    #[command(alias = "ls", alias = "la", alias = "ll")]
    List {
        /// Specific package name(s) or specs to filter the tree
        packages: Vec<String>,

        /// Maximum depth to recurse (default 0 for direct dependencies; accepts `Infinity`)
        #[arg(long, value_parser = parse_list_depth)]
        depth: Option<usize>,

        /// Show all dependencies regardless of depth
        #[arg(short = 'a', long = "all")]
        all: bool,

        /// Output tree as structured JSON
        #[arg(long)]
        json: bool,

        /// Show extended information (description, license, path)
        #[arg(short = 'l', long = "long")]
        long: bool,

        /// Output parseable list of paths
        #[arg(short = 'p', long = "parseable")]
        parseable: bool,

        /// Inspect only package-lock.json without node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Dependency types to omit (dev, optional, peer)
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,

        /// List packages in the global install prefix
        #[arg(short = 'g', long = "global")]
        global: bool,

        /// Custom prefix directory
        #[arg(long = "prefix")]
        prefix: Option<PathBuf>,

        /// Target specific workspace package(s)
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Target all workspace packages
        #[arg(long = "workspaces", alias = "ws")]
        workspaces: bool,

        /// Include workspace root when workspaces are enabled
        #[arg(long = "workspace-root", alias = "include-workspace-root")]
        workspace_root: bool,
    },

    /// Check for outdated packages
    Outdated {
        /// Specific package name(s) to check
        packages: Vec<String>,

        /// Show all dependencies
        #[arg(short = 'a', long = "all")]
        all: bool,

        /// Output outdated report as structured JSON
        #[arg(long)]
        json: bool,

        /// Show extended information (package type, homepage)
        #[arg(short = 'l', long = "long")]
        long: bool,

        /// Output parseable list of outdated specs
        #[arg(short = 'p', long = "parseable")]
        parseable: bool,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,
        #[arg(short = 'g', long)]
        global: bool,
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,
        #[arg(long)]
        workspaces: bool,
        #[arg(long = "include-workspace-root")]
        include_workspace_root: bool,
    },

    /// View package information from registry
    #[command(alias = "info", alias = "v", alias = "show")]
    View {
        /// Package spec and optional field paths
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,

        /// Output as structured JSON
        #[arg(long)]
        json: bool,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,
    },

    /// Execute CSS-like selector queries on the dependency tree
    Query {
        /// CSS-like selector query string (e.g. :root, [name=react], :outdated)
        selector: Option<String>,

        /// Query only package-lock.json without inspecting node_modules
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Tells npm whether or not to expect results from the command
        #[arg(
            long = "expect-results",
            num_args = 0..=1,
            default_missing_value = "true",
            conflicts_with = "expect_result_count"
        )]
        expect_results: Option<bool>,

        /// Tells npm how many results to expect from the command
        #[arg(long = "expect-result-count")]
        expect_result_count: Option<usize>,
    },

    /// Publish a package to the registry
    Publish {
        /// Target package directory or spec (defaults to current directory)
        #[arg(default_value = ".")]
        target: PathBuf,

        /// Tag to publish to (defaults to 'latest')
        #[arg(long, default_value = "latest")]
        tag: String,

        /// Package access: public or restricted
        #[arg(long)]
        access: Option<String>,

        /// Perform all pack and verification steps without uploading to registry
        #[arg(long)]
        dry_run: bool,

        /// One-time password for two-factor authentication
        #[arg(long)]
        otp: Option<String>,

        /// Generate and include provenance attestations
        #[arg(long, action = clap::ArgAction::Set, num_args = 0..=1, default_missing_value = "true", default_value = "false")]
        provenance: bool,

        /// Custom npm registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Skip lifecycle scripts
        #[arg(long)]
        ignore_scripts: bool,

        /// Output JSON summary
        #[arg(long)]
        json: bool,
    },

    /// Display npm username for the active registry
    Whoami {
        /// Custom registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Output in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Ping the registry and report response time
    Ping {
        /// Custom registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Output in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Log in to a registry
    Login {
        /// Custom registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Auth type
        #[arg(long)]
        auth_type: Option<String>,

        /// Scope whose registry should receive the credentials
        #[arg(long)]
        scope: Option<String>,

        /// One-time password for legacy/basic authentication
        #[arg(long)]
        otp: Option<String>,
    },

    /// Add a registry user account
    #[command(alias = "add-user")]
    Adduser {
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        auth_type: Option<String>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        otp: Option<String>,
    },

    /// Log out of a registry
    Logout {
        /// Custom registry URL
        #[arg(long)]
        registry: Option<String>,

        /// Scope to log out from
        #[arg(long)]
        scope: Option<String>,
    },

    /// Manage registry authentication tokens
    Token {
        #[command(subcommand)]
        action: Option<TokenAction>,

        /// Custom registry URL
        #[arg(long, global = true)]
        registry: Option<String>,

        /// Output in JSON format
        #[arg(long, global = true)]
        json: bool,
    },

    /// Manage lifecycle script approval policy.
    ApproveScripts {
        packages: Vec<String>,
        #[arg(short = 'a', long)]
        all: bool,
        #[arg(long = "allow-scripts-pending")]
        allow_scripts_pending: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove lifecycle script approval entries.
    DenyScripts {
        packages: Vec<String>,
        #[arg(short = 'a', long)]
        all: bool,
        #[arg(long = "allow-scripts-pending")]
        allow_scripts_pending: bool,
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion scripts.
    #[command(trailing_var_arg = true)]
    Completion {
        #[arg(allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage package distribution tags.
    #[command(alias = "dist-tags")]
    DistTag {
        /// `add <spec> [<tag>]`, `rm <spec> <tag>` or `ls [<spec>]`.
        args: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    /// Manage package owners/collaborators.
    #[command(alias = "author")]
    Owner {
        #[command(subcommand)]
        action: OwnerAction,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        otp: Option<String>,
    },
    /// Remove a package or package version from a registry.
    Unpublish {
        package: Option<String>,
        version: Option<String>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        otp: Option<String>,
    },
    /// Mark package versions as deprecated.
    Deprecate {
        package: String,
        message: String,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Remove a package deprecation notice.
    Undeprecate {
        package: String,
        version: Option<String>,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Manage package access control.
    Access {
        args: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        otp: Option<String>,
    },
    /// Manage npm profile information.
    Profile {
        action: Option<String>,
        args: Vec<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'p', long)]
        parseable: bool,
    },
    /// Manage npm organizations.
    #[command(alias = "ogr")]
    Org {
        action: Option<String>,
        args: Vec<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'p', long)]
        parseable: bool,
    },
    /// Manage npm teams.
    Team {
        action: Option<String>,
        args: Vec<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'p', long)]
        parseable: bool,
    },
    /// Check the local npm/rnpm installation and machine performance diagnostics.
    Doctor {
        /// Optional diagnostic category (e.g. "perf" for performance diagnostics)
        action: Option<String>,
        /// Additional arguments
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show packages seeking funding.
    Fund {
        package: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Explain why a package is installed.
    #[command(alias = "why")]
    Explain {
        package: String,
        #[arg(long)]
        json: bool,
    },
    /// Search the registry.
    #[command(alias = "find", alias = "s", alias = "se")]
    Search {
        terms: Vec<String>,
        #[arg(long = "searchlimit", alias = "search-limit", default_value_t = 20)]
        search_limit: usize,
        #[arg(long)]
        json: bool,
        #[arg(short = 'p', long)]
        parseable: bool,
        #[arg(long = "no-description")]
        no_description: bool,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show packages starred by the current user.
    Stars {
        user: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Star a package.
    Star {
        packages: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long = "no-unicode")]
        no_unicode: bool,
    },
    /// Unstar a package.
    Unstar {
        packages: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long = "no-unicode")]
        no_unicode: bool,
    },
    /// Repair installed dependencies.
    Fix {
        #[arg(long)]
        force: bool,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "package-lock-only")]
        package_lock_only: bool,
        #[arg(long, value_delimiter = ',')]
        omit: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        include: Vec<String>,
        #[arg(long = "legacy-peer-deps")]
        legacy_peer_deps: bool,
        #[arg(long = "strict-peer-deps")]
        strict_peer_deps: bool,
        #[arg(long = "install-strategy")]
        install_strategy: Option<String>,
    },
    /// Show package bug tracker URL.
    #[command(alias = "issues")]
    Bugs {
        packages: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Open or print package documentation URL.
    #[command(alias = "home")]
    Docs {
        packages: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Show the source repository URL for a package.
    Repo {
        packages: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
    },
    /// Edit a package in the configured editor.
    Edit {
        package: Option<String>,
        #[arg(long)]
        editor: Option<String>,
    },
    /// Explore a package in a shell.
    Explore {
        package: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long)]
        shell: Option<String>,
    },
    /// Search npm help topics.
    HelpSearch {
        terms: Vec<String>,
        #[arg(short = 'l', long)]
        long: bool,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Manage staged package versions.
    Stage {
        action: Option<String>,
        args: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Install dependencies and run the CI test script.
    #[command(alias = "cit", alias = "clean-install-test", alias = "sit")]
    InstallCiTest {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Install dependencies and run install scripts.
    InstallScripts {
        action: Option<String>,
        packages: Vec<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Install dependencies and run the test script.
    #[command(alias = "it")]
    InstallTest {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Manage registry webhooks
    Hook {
        action: Option<String>,
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        otp: Option<String>,
    },
    /// Create npm-shrinkwrap.json from package-lock.json.
    Shrinkwrap,
    /// Record package trust metadata.
    Trust {
        action: Option<String>,
        args: Vec<String>,
        #[arg(long)]
        registry: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        otp: Option<String>,
        #[arg(long = "file")]
        workflow_file: Option<String>,
        #[arg(long = "repo", alias = "repository")]
        repository: Option<String>,
        #[arg(long = "env", alias = "environment")]
        environment: Option<String>,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        org_id: Option<String>,
        #[arg(long)]
        project_id: Option<String>,
        #[arg(long)]
        pipeline_definition_id: Option<String>,
        #[arg(long)]
        vcs_origin: Option<String>,
        #[arg(long = "context-id")]
        context_id: Vec<String>,
        #[arg(long = "allow-publish")]
        allow_publish: bool,
        #[arg(long = "allow-stage-publish", alias = "allow-staged-publish")]
        allow_stage_publish: bool,
        #[arg(long)]
        json: bool,
        #[arg(short = 'y', long = "yes")]
        yes: bool,
        #[arg(long = "dry-run")]
        dry_run: bool,
    },

    /// Retrieve a configuration value (npm get alias)
    Get {
        /// Configuration key to retrieve
        key: Option<String>,
        /// Further keys (`key=value` lines are printed for several keys)
        extra_keys: Vec<String>,
    },

    /// Set a configuration value (npm set alias)
    Set {
        /// Configuration key=value pairs or keys and values
        #[arg(required = true)]
        args: Vec<String>,
        /// Set in global configuration
        #[arg(short = 'g', long = "global")]
        global: bool,
        /// Configuration location (global, user, project)
        #[arg(long)]
        location: Option<String>,
    },

    /// Manage npm configuration
    #[command(alias = "c")]
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Link a package folder locally or globally
    #[command(alias = "ln")]
    Link {
        /// Package name to link from global prefix into local node_modules
        package: Option<String>,

        /// Specific workspace(s) to target
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,

        /// Save link to dependencies in package.json
        #[arg(long = "save")]
        save: bool,

        /// Save link to devDependencies
        #[arg(short = 'D', long = "save-dev")]
        save_dev: bool,

        /// Save link to optionalDependencies
        #[arg(short = 'O', long = "save-optional")]
        save_optional: bool,

        /// Save link to peerDependencies
        #[arg(long = "save-peer")]
        save_peer: bool,

        /// Save link to prodDependencies
        #[arg(short = 'P', long = "save-prod")]
        save_prod: bool,

        /// Do not save link to dependencies
        #[arg(long = "no-save")]
        no_save: bool,
    },

    /// Unlink a package locally or globally
    Unlink {
        /// Package name to unlink from local node_modules
        package: Option<String>,

        /// Specific workspace(s) to target
        #[arg(short = 'w', long = "workspace")]
        workspace: Vec<String>,

        /// Run across all workspaces
        #[arg(long = "workspaces")]
        workspaces: bool,
    },

    /// Display npm prefix
    Prefix {
        /// Display global prefix
        #[arg(short = 'g', long = "global")]
        global: bool,
    },

    /// Display npm root (node_modules directory)
    Root {
        /// Display global node_modules
        #[arg(short = 'g', long = "global")]
        global: bool,
    },

    /// Display npm bin directory
    Bin {
        /// Display global bin directory
        #[arg(short = 'g', long = "global")]
        global: bool,
    },

    /// View help for npm/rnpm commands and concepts
    #[command(alias = "hlep")]
    Help {
        /// Help topic or command name (e.g. install-strategy)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        topic: Vec<String>,
    },
}

impl Commands {
    pub(crate) fn command_name(&self) -> &'static str {
        match self {
            Commands::Install { .. } => "install",
            Commands::Ci { .. } => "ci",
            Commands::Test { .. } => "test",
            Commands::Start { .. } => "start",
            Commands::Restart { .. } => "restart",
            Commands::Stop { .. } => "stop",
            Commands::Run { .. } => "run",
            Commands::Exec { .. } => "exec",
            Commands::Pack { .. } => "pack",
            Commands::Uninstall { .. } => "uninstall",
            Commands::Update { .. } => "update",
            Commands::Audit { .. } => "audit",
            Commands::Prune { .. } => "prune",
            Commands::Dedupe { .. } => "dedupe",
            Commands::FindDupes { .. } => "find-dupes",
            Commands::Rebuild { .. } => "rebuild",
            Commands::Pkg { .. } => "pkg",
            Commands::Init { .. } => "init",
            Commands::Cache { .. } => "cache",
            Commands::Diff { .. } => "diff",
            Commands::Sbom { .. } => "sbom",
            Commands::Version { .. } => "version",
            Commands::List { .. } => "list",
            Commands::Outdated { .. } => "outdated",
            Commands::View { .. } => "view",
            Commands::Query { .. } => "query",
            Commands::Publish { .. } => "publish",
            Commands::Whoami { .. } => "whoami",
            Commands::Ping { .. } => "ping",
            Commands::Login { .. } => "login",
            Commands::Adduser { .. } => "adduser",
            Commands::Logout { .. } => "logout",
            Commands::Token { .. } => "token",
            Commands::ApproveScripts { .. } => "approve-scripts",
            Commands::DenyScripts { .. } => "deny-scripts",
            Commands::Completion { .. } => "completion",
            Commands::DistTag { .. } => "dist-tag",
            Commands::Owner { .. } => "owner",
            Commands::Unpublish { .. } => "unpublish",
            Commands::Deprecate { .. } => "deprecate",
            Commands::Undeprecate { .. } => "undeprecate",
            Commands::Access { .. } => "access",
            Commands::Profile { .. } => "profile",
            Commands::Org { .. } => "org",
            Commands::Team { .. } => "team",
            Commands::Doctor { .. } => "doctor",
            Commands::Fund { .. } => "fund",
            Commands::Explain { .. } => "explain",
            Commands::Search { .. } => "search",
            Commands::Stars { .. } => "stars",
            Commands::Star { .. } => "star",
            Commands::Unstar { .. } => "unstar",
            Commands::Fix { .. } => "fix",
            Commands::Bugs { .. } => "bugs",
            Commands::Docs { .. } => "docs",
            Commands::Repo { .. } => "repo",
            Commands::Edit { .. } => "edit",
            Commands::Explore { .. } => "explore",
            Commands::HelpSearch { .. } => "help-search",
            Commands::Stage { .. } => "stage",
            Commands::InstallCiTest { .. } => "install-ci-test",
            Commands::InstallScripts { .. } => "install-scripts",
            Commands::InstallTest { .. } => "install-test",
            Commands::Hook { .. } => "hook",
            Commands::Shrinkwrap => "shrinkwrap",
            Commands::Trust { .. } => "trust",
            Commands::Get { .. } => "get",
            Commands::Set { .. } => "set",
            Commands::Config { .. } => "config",
            Commands::Link { .. } => "link",
            Commands::Unlink { .. } => "unlink",
            Commands::Prefix { .. } => "prefix",
            Commands::Root { .. } => "root",
            Commands::Bin { .. } => "bin",
            Commands::Help { .. } => "help",
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum TokenAction {
    /// List active authentication tokens
    List,
    /// Revoke an authentication token
    #[command(alias = "delete")]
    Revoke { token_id: String },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum OwnerAction {
    /// List package owners.
    #[command(alias = "list")]
    Ls { package: Option<String> },
    /// Add an owner.
    Add {
        user: String,
        package: Option<String>,
    },
    /// Remove an owner.
    #[command(alias = "remove")]
    Rm {
        user: String,
        package: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ConfigAction {
    /// Set a configuration key to a value
    Set {
        /// Configuration key=value pairs or keys and values
        #[arg(required = true)]
        args: Vec<String>,
        /// Set in global configuration
        #[arg(short = 'g', long = "global")]
        global: bool,
        /// Configuration location (global, user, project)
        #[arg(long)]
        location: Option<String>,
    },
    /// Retrieve a configuration key value (or list all settings if no key is provided)
    Get {
        /// Configuration key to retrieve
        key: Option<String>,
        /// Further keys (`key=value` lines are printed for several keys)
        extra_keys: Vec<String>,
    },
    /// Delete a configuration key
    #[command(alias = "rm", alias = "del")]
    Delete {
        /// Configuration key to delete
        key: String,
        /// Further keys to delete
        extra_keys: Vec<String>,
        /// Delete from global configuration
        #[arg(short = 'g', long = "global")]
        global: bool,
        /// Configuration location (global, user, project)
        #[arg(long)]
        location: Option<String>,
    },
    /// List configuration settings
    #[command(alias = "ls")]
    List {
        /// Output configuration in JSON format
        #[arg(long)]
        json: bool,
        #[arg(short = 'l', long)]
        long: bool,
    },
    /// Open the config file in an editor
    Edit {
        /// The editor to use
        #[arg(long)]
        editor: Option<String>,
        /// Open global configuration file
        #[arg(short = 'g', long = "global")]
        global: bool,
        /// Configuration location (global, user, project)
        #[arg(long)]
        location: Option<String>,
    },
    /// Repair or normalize configuration
    Fix {
        /// Fix global configuration
        #[arg(short = 'g', long = "global")]
        global: bool,
        /// Configuration location (global, user, project)
        #[arg(long)]
        location: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum PkgAction {
    /// Retrieve values from package.json
    Get {
        /// Fields to retrieve
        fields: Vec<String>,
    },
    /// Set values in package.json
    Set {
        /// Key=value assignments
        #[arg(required = true)]
        assignments: Vec<String>,
    },
    /// Delete values from package.json
    Delete {
        /// Fields to delete
        #[arg(required = true)]
        fields: Vec<String>,
    },
    /// Normalize and fix package.json
    Fix,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum CacheAction {
    /// Add the specified package or tarball to the local cache
    Add {
        /// Package spec or tarball path to cache
        package: String,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// List contents of the cache folder
    Ls {
        /// Subpath or key filter to list
        path: Option<String>,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Delete all data out of the cache folder
    Clean {
        /// Force clean without warning
        #[arg(long, short = 'f')]
        force: bool,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Verify the contents of the cache folder, garbage collect unneeded data, and validate integrity
    Verify {
        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Manipulate npx cache
    Npx {
        #[command(subcommand)]
        action: CacheNpxAction,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Force operation without warning
        #[arg(long, short = 'f')]
        force: bool,

        /// Simulate operation without modifying filesystem
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum CacheNpxAction {
    /// List entries in the npx cache
    Ls {
        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },

    /// Remove entries from the npx cache
    Rm {
        /// Entry keys to remove
        keys: Vec<String>,

        /// Force removal of entire npx cache if no keys specified
        #[arg(long, short = 'f')]
        force: bool,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,

        /// Simulate removal without modifying filesystem
        #[arg(long)]
        dry_run: bool,
    },

    /// Show details of npx cache entries
    Info {
        /// Entry keys to inspect
        keys: Vec<String>,

        /// Custom cache directory path
        #[arg(long)]
        cache: Option<PathBuf>,
    },
}

pub(crate) fn check_unsupported_cli_invocation<I, T>(raw_args: I) -> Option<(String, String)>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<String> = raw_args
        .into_iter()
        .map(|a| a.into().to_string_lossy().to_string())
        .collect();

    if args.len() < 2 {
        return None;
    }

    let first = &args[1];

    // Determine the slice of arguments to check for unsupported flags.
    // 1. Any arguments after "--" are forwarded payloads and never scanned.
    let pre_dash_dash = if let Some(dash_dash_idx) = args.iter().position(|a| a == "--") {
        &args[1..dash_dash_idx]
    } else {
        &args[1..]
    };

    // 2. For `run` / `run-script` and `exec` / `x` / `npx`, stop scanning once the script/binary positional target is reached.
    let mut args_to_scan = Vec::new();
    if first == "run" || first == "run-script" {
        let mut idx = 1;
        while idx < pre_dash_dash.len() {
            let arg = &pre_dash_dash[idx];
            if arg.starts_with('-') {
                args_to_scan.push(arg.clone());
                if (arg == "--workspace" || arg == "--filter" || arg == "--scope")
                    && idx + 1 < pre_dash_dash.len()
                    && !pre_dash_dash[idx + 1].starts_with('-')
                {
                    idx += 1;
                }
            } else {
                break;
            }
            idx += 1;
        }
    } else if first == "exec" || first == "x" || first == "npx" {
        let mut idx = 1;
        while idx < pre_dash_dash.len() {
            let arg = &pre_dash_dash[idx];
            if arg.starts_with('-') {
                args_to_scan.push(arg.clone());
                if (arg == "--registry" || arg == "--cache")
                    && idx + 1 < pre_dash_dash.len()
                    && !pre_dash_dash[idx + 1].starts_with('-')
                {
                    idx += 1;
                }
            } else {
                break;
            }
            idx += 1;
        }
    } else if first == "test"
        || first == "t"
        || first == "tst"
        || first == "start"
        || first == "restart"
        || first == "stop"
        || first == "init"
        || first == "create"
        || first == "innit"
    {
        // Trailing arguments for script shortcuts and initializers are forwarded payloads to the script
    } else {
        args_to_scan.extend_from_slice(pre_dash_dash);
    }

    let is_global = args_to_scan.iter().any(|a| a == "-g" || a == "--global");
    for arg in &args_to_scan {
        if matches!(first.as_str(), "config" | "c") {
            if arg == "--workspaces"
                || arg == "--workspace"
                || arg == "--no-workspace"
                || arg.starts_with("--workspace=")
                || arg.starts_with("--no-workspace=")
            {
                return Some((
                    "ENOWORKSPACES".to_string(),
                    "npm error code ENOWORKSPACES\nnpm error This command does not support workspaces.".to_string(),
                ));
            }
            continue;
        }
        if matches!(first.as_str(), "install" | "i" | "add" | "isntall")
            && !is_global
            && (arg == "--allow-scripts" || arg == "--no-allow-scripts")
        {
            return Some((
                "EALLOWSCRIPTS".to_string(),
                "npm error code EALLOWSCRIPTS\nnpm error --allow-scripts is not allowed in project-scoped installs. Add the entries to the \"allowScripts\" field in package.json, or to .npmrc, instead.".to_string(),
            ));
        }
    }

    None
}

pub(crate) fn parse_omit_and_include_options(
    omit: &[String],
    include: &[String],
) -> (bool, bool, bool) {
    let mut omit_dev = false;
    let mut omit_optional = false;
    let mut omit_peer = false;

    if let Ok(node_env) = std::env::var("NODE_ENV") {
        if node_env == "production" {
            omit_dev = true;
        }
    }

    for val in omit {
        for part in val.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "dev" | "development" | "prod" | "production" => omit_dev = true,
                "optional" => omit_optional = true,
                "peer" => omit_peer = true,
                _ => {}
            }
        }
    }

    // --include takes absolute precedence over --omit and NODE_ENV according to npm 11.x semantics
    for val in include {
        for part in val.split(',') {
            let trimmed = part.trim().to_ascii_lowercase();
            match trimmed.as_str() {
                "dev" | "development" | "prod" | "production" => omit_dev = false,
                "optional" => omit_optional = false,
                "peer" => omit_peer = false,
                _ => {}
            }
        }
    }

    (omit_dev, omit_optional, omit_peer)
}

#[allow(dead_code)]
pub(crate) fn parse_omit_options(omit: &[String]) -> (bool, bool, bool) {
    parse_omit_and_include_options(omit, &[])
}

/// Parse a scoped registry flag or argument, e.g. `--@scope:registry=https://...`,
/// `@scope:registry=https://...`, `--scope:registry=https://...`, or `scope:registry=https://...`.
pub(crate) fn parse_scoped_registry_arg(arg: &str) -> Option<(String, Url)> {
    let (key, val_str) = arg.split_once('=')?;
    let clean_key = key.strip_prefix("--").unwrap_or(key).trim();
    let raw_scope = clean_key
        .strip_suffix(":registry")
        .or_else(|| clean_key.strip_suffix("/registry"))?;
    let s = raw_scope.trim();
    if s.is_empty() {
        return None;
    }
    let scope = if !s.starts_with('@') {
        format!("@{s}")
    } else {
        s.to_string()
    };
    let mut parsed_url = Url::parse(val_str.trim()).ok()?;
    if !parsed_url.path().ends_with('/') {
        let new_path = format!("{}/", parsed_url.path());
        parsed_url.set_path(&new_path);
    }
    Some((scope.to_ascii_lowercase(), parsed_url))
}

/// Extract scoped registry flags/arguments from CLI arguments.
///
/// Returns a tuple of `(remaining_arguments, map_of_scope_to_url)`.
/// This strips `--@scope:registry=...` and `@scope:registry=...` from the command line
/// so that positional package lists and clap flag parsing are not polluted.
pub(crate) fn extract_scoped_registries<I, T>(
    raw_args: I,
) -> (Vec<String>, std::collections::BTreeMap<String, Url>)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args: Vec<String> = raw_args
        .into_iter()
        .map(|a| a.into().to_string_lossy().to_string())
        .collect();

    let mut remaining = Vec::with_capacity(args.len());
    let mut scoped = std::collections::BTreeMap::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];

        if arg == "--" {
            remaining.extend(args[i..].iter().cloned());
            break;
        }

        // 1. Check combined form: `--@scope:registry=https://...` or `@scope:registry=https://...`
        if let Some((scope, url)) = parse_scoped_registry_arg(arg) {
            scoped.insert(scope, url);
            i += 1;
            continue;
        }

        // 2. Check separated form: `--@scope:registry https://...` or `@scope:registry https://...`
        let clean = arg.strip_prefix("--").unwrap_or(arg).trim();
        if (clean.starts_with('@') || clean.contains(':'))
            && (clean.ends_with(":registry") || clean.ends_with("/registry"))
            && i + 1 < args.len()
        {
            let raw_scope = clean
                .strip_suffix(":registry")
                .or_else(|| clean.strip_suffix("/registry"))
                .unwrap();
            let s = raw_scope.trim();
            if !s.is_empty() {
                let scope = if !s.starts_with('@') {
                    format!("@{s}")
                } else {
                    s.to_string()
                };
                if let Ok(mut url) = Url::parse(args[i + 1].trim()) {
                    if !url.path().ends_with('/') {
                        let new_path = format!("{}/", url.path());
                        url.set_path(&new_path);
                    }
                    scoped.insert(scope.to_ascii_lowercase(), url);
                    i += 2;
                    continue;
                }
            }
        }

        remaining.push(arg.clone());
        i += 1;
    }

    (remaining, scoped)
}

pub(crate) fn merge_scoped_registries_into_overrides(
    scoped_registries: &std::collections::BTreeMap<String, Url>,
    overrides: &mut BTreeMap<String, String>,
) {
    for (scope, url) in scoped_registries {
        overrides.insert(format!("{scope}:registry"), url.to_string());
    }
}

/// Resolve the registry URL for a package using a default registry and scoped registries map.
#[allow(dead_code)]
pub(crate) fn resolve_registry_for_package<'a>(
    package_name: &str,
    default_registry: &'a Url,
    scoped_registries: &'a std::collections::BTreeMap<String, Url>,
) -> &'a Url {
    let pkg_trimmed = package_name.trim();
    if pkg_trimmed.starts_with('@') {
        let scope_part = if let Some(slash_idx) = pkg_trimmed.find('/') {
            &pkg_trimmed[..slash_idx]
        } else if let Some(enc_idx) = pkg_trimmed.to_ascii_lowercase().find("%2f") {
            &pkg_trimmed[..enc_idx]
        } else {
            pkg_trimmed
        };
        let scope_lower = scope_part.to_ascii_lowercase();
        if let Some(scoped_url) = scoped_registries.get(&scope_lower) {
            return scoped_url;
        }
    }
    default_registry
}

pub(crate) fn print_structured_error(err: &anyhow::Error) {
    let diag = diagnostics::classify_error(err);
    eprintln!("{}", diag.format_npm());
}

fn is_lifecycle_script(name: &str) -> bool {
    const LIFECYCLE_NAMES: &[&str] = &[
        "test",
        "start",
        "restart",
        "stop",
        "prepare",
        "prepublishOnly",
        "prepack",
        "postpack",
        "dependencies",
        "preinstall",
        "install",
        "postinstall",
        "prepublish",
        "publish",
        "postpublish",
        "prerestart",
        "postrestart",
        "prestart",
        "poststart",
        "prestop",
        "poststop",
        "pretest",
        "posttest",
        "preuninstall",
        "uninstall",
        "postuninstall",
        "preversion",
        "version",
        "postversion",
    ];
    LIFECYCLE_NAMES.contains(&name)
}

#[allow(clippy::too_many_arguments)]
#[allow(dead_code)]
pub(crate) async fn execute_run(
    current_dir: PathBuf,
    script: Option<String>,
    args: Vec<String>,
    workspaces: bool,
    workspace: Vec<String>,
    filter: Vec<String>,
    scope: Vec<String>,
    if_present: bool,
    ignore_scripts: bool,
    foreground_scripts: bool,
    strict_sandbox: bool,
    workspace_root: bool,
) -> anyhow::Result<()> {
    execute_run_with_config(
        current_dir,
        script,
        args,
        workspaces,
        workspace,
        filter,
        scope,
        if_present,
        ignore_scripts,
        foreground_scripts,
        strict_sandbox,
        workspace_root,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_run_with_config(
    current_dir: PathBuf,
    script: Option<String>,
    args: Vec<String>,
    workspaces: bool,
    workspace: Vec<String>,
    filter: Vec<String>,
    scope: Vec<String>,
    if_present: bool,
    ignore_scripts: bool,
    foreground_scripts: bool,
    strict_sandbox: bool,
    workspace_root: bool,
    preloaded_config: Option<&rnpm_config::Config>,
) -> anyhow::Result<()> {
    let loaded_config: Option<rnpm_config::Config>;
    let target_dir = if workspace_root
        && !workspaces
        && workspace.is_empty()
        && filter.is_empty()
        && scope.is_empty()
    {
        rnpm_config::find_workspace_root(&current_dir).unwrap_or(current_dir.clone())
    } else {
        current_dir.clone()
    };
    let config: &rnpm_config::Config = match preloaded_config {
        Some(cfg) if target_dir == current_dir => cfg,
        _ => {
            loaded_config = Some(rnpm_config::Config::load(Some(&target_dir)).unwrap_or_default());
            loaded_config.as_ref().expect("just assigned")
        }
    };
    let current_dir = target_dir;
    let has_filter = !workspace.is_empty() || !filter.is_empty() || !scope.is_empty();
    let script = match script {
        Some(s) if !workspaces && !has_filter => {
            return execute_run_sync_with_config(
                current_dir,
                s,
                args,
                if_present,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                config,
            );
        }
        Some(s) => s,
        None => {
            use std::io::Write;
            #[derive(serde::Deserialize, Default)]
            struct RunListManifest {
                #[serde(default)]
                name: Option<String>,
                #[serde(default)]
                version: Option<String>,
                #[serde(default)]
                scripts: BTreeMap<String, String>,
            }
            let manifest_path = current_dir.join("package.json");
            let raw_bytes = match std::fs::read(&manifest_path) {
                Ok(b) => b,
                Err(_) => {
                    return Err(anyhow::anyhow!(
                        "package.json not found in {}",
                        current_dir.display()
                    ));
                }
            };
            let clean = raw_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw_bytes);
            let (name, version, scripts) = match serde_json::from_slice::<RunListManifest>(clean) {
                Ok(m) => (m.name, m.version, m.scripts),
                Err(_) => {
                    let m = Manifest::from_slice(&raw_bytes)?;
                    (m.name, m.version, m.scripts)
                }
            };
            if scripts.is_empty() {
                return Ok(());
            }

            let mut lifecycle_scripts = Vec::new();
            let mut available_scripts = Vec::new();

            for (sname, cmd) in &scripts {
                if is_lifecycle_script(sname) {
                    lifecycle_scripts.push((sname, cmd));
                } else {
                    available_scripts.push((sname, cmd));
                }
            }

            let pkg_id = match (&name, &version) {
                (Some(n), Some(v)) => format!("{n}@{v}"),
                (Some(n), None) => n.clone(),
                (None, Some(v)) => format!("project@{v}"),
                (None, None) => "project".to_string(),
            };

            let mut out = String::with_capacity(256 + scripts.len() * 48);
            if !lifecycle_scripts.is_empty() {
                out.push_str("Lifecycle scripts included in ");
                out.push_str(&pkg_id);
                out.push_str(":\n");
                for (sname, cmd) in &lifecycle_scripts {
                    out.push_str("  ");
                    out.push_str(sname);
                    out.push('\n');
                    out.push_str("    ");
                    out.push_str(cmd);
                    out.push('\n');
                }
            }

            if !available_scripts.is_empty() {
                if lifecycle_scripts.is_empty() {
                    out.push_str("Scripts available in ");
                    out.push_str(&pkg_id);
                    out.push_str(" via `npm run`:\n");
                } else {
                    out.push_str("available via `npm run`:\n");
                }
                for (sname, cmd) in &available_scripts {
                    out.push_str("  ");
                    out.push_str(sname);
                    out.push('\n');
                    out.push_str("    ");
                    out.push_str(cmd);
                    out.push('\n');
                }
            }

            let mut stdout = std::io::stdout().lock();
            stdout.write_all(out.as_bytes())?;
            return Ok(());
        }
    };

    let manifest_path = current_dir.join("package.json");
    let raw_bytes = match std::fs::read(&manifest_path) {
        Ok(b) => b,
        Err(_) => {
            return Err(anyhow::anyhow!(
                "package.json not found in {}",
                current_dir.display()
            ));
        }
    };
    let _manifest = Manifest::from_slice(&raw_bytes)?;

    if workspaces || has_filter {
        // Fail before any member runs, not as one member's script failure.
        enforce_run_dev_engines_once_with_config(&current_dir, config)?;
        let mut filters = workspace;
        filters.extend(filter);
        filters.extend(scope);
        let members = select_workspace_members(&current_dir, &filters, workspace_root)?;
        let mut failed = false;
        for member in members {
            let member_config = rnpm_config::Config::load(Some(&member.path)).unwrap_or_else(|_| config.clone());
            let result = execute_run_sync_with_config(
                member.path.clone(),
                script.clone(),
                args.clone(),
                if_present,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                &member_config,
            );
            if let Err(err) = result {
                if failed {
                    eprintln!();
                }
                failed = true;
                eprintln!("npm error Lifecycle script \x60{script}\x60 failed with error:");
                if let Some(exit) = err.downcast_ref::<rnpm_lifecycle::ScriptExitError>() {
                    eprintln!("npm error code {}", exit.exit_code);
                }
                let id = member
                    .manifest
                    .version
                    .as_ref()
                    .map(|v| format!("{}@{v}", member.name))
                    .unwrap_or_else(|| member.name.clone());
                eprintln!("npm error workspace {id}");
                eprintln!("npm error location {}", member.path.display());
                let is_missing = !member.manifest.scripts.contains_key(&script)
                    && !(script == "start" && member.path.join("server.js").exists())
                    && script != "restart"
                    && script != "env";
                if is_missing {
                    eprintln!("npm error Missing script: \"{script}\"\nnpm error\nnpm error To see a list of scripts, run:\nnpm error   npm run --workspace={id}");
                } else {
                    eprintln!("npm error command failed");
                    if let Some(cmd) = member.manifest.scripts.get(&script) {
                        eprintln!("npm error command {cmd}");
                    }
                }
            }
        }
        if failed {
            return Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
                exit_code: 1,
                message: format!("Workspace script '{script}' failed"),
            }));
        }
        Ok(())
    } else {
        execute_run_sync_with_config(
            current_dir,
            script,
            args,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            config,
        )
    }
}

pub(crate) fn select_workspace_members(
    root: &Path,
    filters: &[String],
    include_root: bool,
) -> anyhow::Result<Vec<rnpm_core::workspace::WorkspaceMember>> {
    let mut members = rnpm_core::workspace::discover_workspaces(root)?;
    if members.is_empty() {
        anyhow::bail!("npm error code ENOWORKSPACES\nnpm error No workspaces found!");
    }
    for filter in filters {
        if !members
            .iter()
            .any(|m| rnpm_lifecycle::matches_filter(filter, &m.name, &m.path, root))
        {
            anyhow::bail!("npm error No workspaces found:\nnpm error   --workspace={filter}");
        }
    }
    // Preserve the existing topological extension for workspace: specs, which
    // npm does not accept. npm-compatible manifests use declaration order.
    let uses_workspace_protocol = members.iter().any(|m| {
        m.manifest
            .dependencies
            .values()
            .chain(m.manifest.dev_dependencies.values())
            .any(|spec| spec.starts_with("workspace:"))
    });
    if uses_workspace_protocol {
        if let Ok(graph) = rnpm_solver::WorkspaceDependencyGraph::construct(&members) {
            let order_map: std::collections::HashMap<&str, usize> = graph
                .topological_order
                .iter()
                .enumerate()
                .map(|(i, name)| (name.as_str(), i))
                .collect();
            members.sort_by_key(|m| {
                order_map
                    .get(m.name.as_str())
                    .copied()
                    .unwrap_or(usize::MAX)
            });
        }
    } else {
        let manifest = Manifest::from_file(root.join("package.json"))?;
        let mut ordered_paths = Vec::new();
        for pattern in manifest
            .workspace_patterns()
            .iter()
            .filter(|p| !p.starts_with('!'))
        {
            ordered_paths.extend(rnpm_core::workspace::match_glob_patterns(
                root,
                std::slice::from_ref(pattern),
            )?);
        }
        members.sort_by_key(|m| {
            ordered_paths
                .iter()
                .position(|p| p == &m.path)
                .unwrap_or(usize::MAX)
        });
    }
    members.retain(|m| {
        filters.is_empty()
            || filters
                .iter()
                .any(|f| rnpm_lifecycle::matches_filter(f, &m.name, &m.path, root))
    });
    if include_root {
        let manifest = Manifest::from_file(root.join("package.json"))?;
        members.insert(
            0,
            rnpm_core::workspace::WorkspaceMember {
                name: manifest.name.clone().unwrap_or_default(),
                version: manifest.version.clone(),
                path: root.to_path_buf(),
                relative_path: String::new(),
                manifest,
            },
        );
    }
    Ok(members)
}

pub(crate) fn normalize_cli_args<I, T>(raw_args: I) -> Vec<String>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let args: Vec<String> = raw_args
        .into_iter()
        .map(|a| a.into().to_string_lossy().to_string())
        .collect();

    let mut result = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if i == 1 && arg == "-v" {
            // npm accepts the lowercase short form as an alias for --version.
            // clap's generated version flag is -V, so normalize it before parsing.
            result.push("--version".to_string());
        } else if arg == "--production" && args.get(1).is_some_and(|c| c != "prune") {
            if !args
                .iter()
                .any(|a| a == "-s" || a == "--silent" || a == "--loglevel=silent")
            {
                eprintln!("npm warn config production Use `--omit=dev` instead.");
            }
            result.push("--omit=dev".to_string());
        } else if arg == "--legacy-bundling" || arg == "--global-style" {
            let strategy = if arg == "--legacy-bundling" { "nested" } else { "shallow" };
            if !args
                .iter()
                .any(|a| a == "-s" || a == "--silent" || a == "--loglevel=silent")
            {
                eprintln!(
                    "npm warn config {} This option has been deprecated in favor of `--install-strategy={strategy}`",
                    &arg[2..]
                );
            }
            result.push(format!("--install-strategy={strategy}"));
        } else if arg == "-ws" {
            result.push("--workspaces".to_string());
        } else if arg == "-wa" {
            // npm's nopt expands the short cluster to -w --all, consuming
            // --all as the workspace value rather than selecting workspace a.
            result.push("--workspace=--all".to_string());
        } else if let Some(rest) = arg.strip_prefix("-ws=") {
            result.push(format!("--workspaces={rest}"));
        } else if arg == "--git-tag-version=false" || arg == "--git-tag-version=0" {
            result.push("--no-git-tag-version".to_string());
        } else if arg == "--git-tag-version"
            && i + 1 < args.len()
            && (args[i + 1] == "false" || args[i + 1] == "0")
        {
            result.push("--no-git-tag-version".to_string());
            i += 1;
        } else if arg == "--git-tag-version"
            || arg == "--git-tag-version=true"
            || arg == "--git-tag-version=1"
        {
            // default is true, ignore flag
        } else if arg == "--git-tag-version"
            && i + 1 < args.len()
            && (args[i + 1] == "true" || args[i + 1] == "1")
        {
            i += 1;
        } else if arg == "--commit-hooks=false" || arg == "--commit-hooks=0" {
            result.push("--no-commit-hooks".to_string());
        } else if arg == "--commit-hooks"
            && i + 1 < args.len()
            && (args[i + 1] == "false" || args[i + 1] == "0")
        {
            result.push("--no-commit-hooks".to_string());
            i += 1;
        } else if arg == "--commit-hooks"
            || arg == "--commit-hooks=true"
            || arg == "--commit-hooks=1"
        {
            // default is true, ignore flag
        } else if arg == "--commit-hooks"
            && i + 1 < args.len()
            && (args[i + 1] == "true" || args[i + 1] == "1")
        {
            i += 1;
        } else {
            result.push(arg.clone());
        }
        i += 1;
    }
    result
}

fn is_clap_declared_arg(cmd: &clap::Command, token: &str) -> Option<bool> {
    if token == "--help" || token == "-h" {
        return Some(false);
    }
    let (name, is_long) = if let Some(stripped) = token.strip_prefix("--") {
        if let Some(eq) = stripped.find('=') {
            (&stripped[..eq], true)
        } else {
            (stripped, true)
        }
    } else {
        let stripped = token.strip_prefix('-')?;
        (stripped, false)
    };

    for arg in cmd.get_arguments() {
        if is_long {
            if let Some(long) = arg.get_long() {
                if long == name {
                    return Some(arg.get_action().takes_values());
                }
            }
            if let Some(aliases) = arg.get_all_aliases() {
                for alias in aliases {
                    if alias == name {
                        return Some(arg.get_action().takes_values());
                    }
                }
            }
        } else if name.len() == 1 {
            let ch = name.chars().next().unwrap();
            if let Some(short) = arg.get_short() {
                if short == ch {
                    return Some(arg.get_action().takes_values());
                }
            }
            if let Some(aliases) = arg.get_all_short_aliases() {
                for alias in aliases {
                    if alias == ch {
                        return Some(arg.get_action().takes_values());
                    }
                }
            }
        }
    }
    None
}

fn extract_config_flag(
    token: &str,
    next_token: Option<&str>,
    is_silent: bool,
    overrides: &mut BTreeMap<String, String>,
) -> Option<usize> {
    if token == "--"
        || token == "--help"
        || token == "-h"
        || token == "--version"
        || token == "-v"
        || token == "-V"
    {
        return None;
    }
    if token == "-s" || token == "--silent" {
        overrides.insert("loglevel".to_string(), "silent".to_string());
        return Some(1);
    }
    if let Some(path) = token.strip_prefix("--userconfig=") {
        rnpm_config::set_process_userconfig(PathBuf::from(path));
        return Some(1);
    }
    if token == "--userconfig" {
        if let Some(val) = next_token {
            rnpm_config::set_process_userconfig(PathBuf::from(val));
            return Some(2);
        } else {
            return Some(1);
        }
    }
    if let Some(path) = token.strip_prefix("--globalconfig=") {
        rnpm_config::set_process_globalconfig(PathBuf::from(path));
        return Some(1);
    }
    if token == "--globalconfig" {
        if let Some(val) = next_token {
            rnpm_config::set_process_globalconfig(PathBuf::from(val));
            return Some(2);
        } else {
            return Some(1);
        }
    }
    if let Some(raw_key) = token.strip_prefix("--no-") {
        let key = rnpm_config::normalize_config_key(raw_key);
        if !rnpm_config::is_known_npm_config_key(&key) && !is_silent {
            eprintln!(
                "npm warn Unknown cli config \"--{raw_key}\". This will stop working in the next major version of npm."
            );
        }
        if !(key == "ca" || key == "cafile" || key == "allow-registry") {
            overrides.insert(key, "false".to_string());
        }
        return Some(1);
    }
    if let Some(rest) = token.strip_prefix("--") {
        if let Some(eq) = rest.find('=') {
            let raw_key = &rest[..eq];
            let val = &rest[eq + 1..];
            let key = rnpm_config::normalize_config_key(raw_key);
            if !rnpm_config::is_known_npm_config_key(&key) && !is_silent {
                eprintln!(
                    "npm warn Unknown cli config \"--{raw_key}\". This will stop working in the next major version of npm."
                );
            }
            if !((key == "ca" || key == "cafile") && (val == "true" || val == "false")) {
                let clean_key = key.strip_suffix("[]").unwrap_or(&key);
                if clean_key == "min-release-age-exclude" {
                    if let Some(existing) = overrides.get_mut("min-release-age-exclude") {
                        if !existing.is_empty() {
                            existing.push(',');
                        }
                        existing.push_str(val);
                    } else {
                        overrides.insert("min-release-age-exclude".to_string(), val.to_string());
                    }
                } else if clean_key != "allow-registry" {
                    overrides.insert(key, val.to_string());
                }
            }
            return Some(1);
        } else {
            let raw_key = rest;
            let key = rnpm_config::normalize_config_key(raw_key);
            let is_bool = rnpm_config::is_boolean_npm_config_key(&key);
            let is_known = rnpm_config::is_known_npm_config_key(&key);
            if !is_known && !is_silent {
                if let Some(next) = next_token {
                    if !next.starts_with('-') {
                        eprintln!(
                            "npm warn \"{next}\" is being parsed as a normal command line argument."
                        );
                    }
                }
                eprintln!(
                    "npm warn Unknown cli config \"--{raw_key}\". This will stop working in the next major version of npm."
                );
            }
            if is_known && !is_bool {
                if let Some(next) = next_token {
                    if !next.starts_with('-') {
                        if !((key == "ca" || key == "cafile")
                            && (next == "true" || next == "false"))
                        {
                            let clean_key = key.strip_suffix("[]").unwrap_or(&key);
                            if clean_key == "min-release-age-exclude" {
                                if let Some(existing) = overrides.get_mut("min-release-age-exclude") {
                                    if !existing.is_empty() {
                                        existing.push(',');
                                    }
                                    existing.push_str(next);
                                } else {
                                    overrides.insert("min-release-age-exclude".to_string(), next.to_string());
                                }
                            } else {
                                overrides.insert(key, next.to_string());
                            }
                        }
                        return Some(2);
                    }
                }
            }
            if !(key == "ca" || key == "cafile" || key == "allow-registry") {
                overrides.insert(key, "true".to_string());
            }
            return Some(1);
        }
    }
    None
}

fn preprocess_exec_args(
    program: &str,
    _subcmd: &str,
    tokens: &[String],
    is_silent: bool,
    overrides: &mut BTreeMap<String, String>,
) -> Vec<String> {
    let dashdash_pos = tokens.iter().position(|t| t == "--");
    let (before_dashdash, after_dashdash) = match dashdash_pos {
        Some(pos) => (&tokens[..pos], &tokens[pos + 1..]),
        None => (tokens, &[][..]),
    };

    if before_dashdash.iter().any(|t| t == "--help" || t == "-h") {
        return vec![
            program.to_string(),
            _subcmd.to_string(),
            "--help".to_string(),
        ];
    }

    let mut clap_flags = Vec::new();
    let mut command_name = None;
    let mut script_positional_args = Vec::new();
    let mut i = 0;

    while i < before_dashdash.len() {
        let token = &before_dashdash[i];
        let next_token = before_dashdash.get(i + 1).map(|s| s.as_str());

        if token == "-s" || token == "--silent" {
            overrides.insert("loglevel".to_string(), "silent".to_string());
            i += 1;
            continue;
        }

        if token == "-y" || token == "--yes" {
            clap_flags.retain(|f| f != "--no-yes");
            clap_flags.push(token.clone());
            overrides.insert("yes".into(), "true".into());
            i += 1;
            continue;
        }
        if token == "--no" || token == "--no-yes" || token == "--no-install" || token == "--yes=false" {
            clap_flags.retain(|f| f != "--yes" && f != "-y");
            clap_flags.push("--no-yes".into());
            overrides.insert("yes".into(), "false".into());
            i += 1;
            continue;
        }
        if let Some(val) = token.strip_prefix("--yes=") {
            if val == "false" || val == "0" || val == "no" || val == "off" {
                clap_flags.retain(|f| f != "--yes" && f != "-y");
                clap_flags.push("--no-yes".into());
                overrides.insert("yes".into(), "false".into());
            } else if val == "true" || val == "1" || val == "yes" || val == "on" {
                clap_flags.retain(|f| f != "--no-yes");
                clap_flags.push("--yes".into());
                overrides.insert("yes".into(), "true".into());
            }
            i += 1;
            continue;
        }
        if let Some(val) = token.strip_prefix("-y=") {
            if val == "false" || val == "0" || val == "no" || val == "off" {
                clap_flags.retain(|f| f != "--yes" && f != "-y");
                clap_flags.push("--no-yes".into());
                overrides.insert("yes".into(), "false".into());
            } else if val == "true" || val == "1" || val == "yes" || val == "on" {
                clap_flags.retain(|f| f != "--no-yes");
                clap_flags.push("-y".into());
                overrides.insert("yes".into(), "true".into());
            }
            i += 1;
            continue;
        }
        if token == "-c" || token == "--call" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                clap_flags.push(next.to_string());
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if token.starts_with("--call=") || token.starts_with("-c=") {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--offline" {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "-p" || token == "--package" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                if !next.starts_with('-') {
                    clap_flags.push(next.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--package=") {
            clap_flags.push(format!("--package={rest}"));
            i += 1;
            continue;
        }
        if token == "--registry" || token == "--cache" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                if !next.starts_with('-') {
                    clap_flags.push(next.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if token.starts_with("--registry=") || token.starts_with("--cache=") {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "-w" || token == "--workspace" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                if !next.starts_with('-') {
                    clap_flags.push(next.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if token.starts_with("--workspace=") {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--workspaces" || token == "-ws" {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--include-workspace-root" || token == "--workspace-root" {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }

        if token.starts_with('-') {
            if let Some(consumed) = extract_config_flag(token, next_token, is_silent, overrides) {
                i += consumed;
                continue;
            }
        }

        if command_name.is_none() {
            command_name = Some(token.clone());
        } else {
            script_positional_args.push(token.clone());
        }
        i += 1;
    }

    let mut final_args = script_positional_args;
    let mut final_cmd = command_name;
    let mut after_idx = 0;
    if final_cmd.is_none() && !after_dashdash.is_empty() {
        final_cmd = Some(after_dashdash[0].clone());
        after_idx = 1;
    }
    final_args.extend(after_dashdash[after_idx..].iter().cloned());

    let mut result = vec![program.to_string(), "exec".to_string()];
    result.extend(clap_flags);
    if let Some(cmd) = final_cmd {
        result.push(cmd);
    }
    if !final_args.is_empty() {
        result.push("--".to_string());
        result.extend(final_args);
    }
    result
}

fn preprocess_init_args(
    program: &str,
    _subcmd: &str,
    tokens: &[String],
    is_silent: bool,
    overrides: &mut BTreeMap<String, String>,
) -> Vec<String> {
    if tokens.iter().any(|t| t == "--help" || t == "-h") {
        return vec![
            program.to_string(),
            _subcmd.to_string(),
            "--help".to_string(),
        ];
    }

    let mut clap_flags = Vec::new();
    let mut initializer = None;
    let mut forwarded_args = Vec::new();
    let mut i = 0;

    while i < tokens.len() {
        let token = &tokens[i];
        let next_token = tokens.get(i + 1).map(|s| s.as_str());

        if token == "--" {
            forwarded_args.extend_from_slice(&tokens[i + 1..]);
            break;
        }

        if token == "-y" || token == "--yes" || token == "-f" || token == "--force" {
            clap_flags.push(token.clone());
            overrides.insert("yes".into(), "true".into());
            i += 1;
            continue;
        }
        if token == "--scope" || token == "--registry" || token == "--cache" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                if !next.starts_with('-') {
                    clap_flags.push(next.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if token.starts_with("--scope=")
            || token.starts_with("--registry=")
            || token.starts_with("--cache=")
        {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "-w" || token == "--workspace" {
            clap_flags.push(token.clone());
            if let Some(next) = next_token {
                if !next.starts_with('-') {
                    clap_flags.push(next.to_string());
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }
        if token.starts_with("--workspace=") {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--workspaces" || token == "-ws" {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--include-workspace-root" || token == "--workspace-root" {
            clap_flags.push(token.clone());
            i += 1;
            continue;
        }

        if token.starts_with('-') {
            if let Some(consumed) = extract_config_flag(token, next_token, is_silent, overrides) {
                i += consumed;
                continue;
            }
        }

        if initializer.is_some() {
            forwarded_args.push(token.clone());
        } else {
            initializer = Some(token.clone());
        }
        i += 1;
    }

    let mut result = vec![program.to_string(), "init".to_string()];
    result.extend(clap_flags);
    if let Some(init) = initializer {
        result.push(init);
        if !forwarded_args.is_empty() {
            result.push("--".to_string());
            result.extend(forwarded_args);
        }
    }
    result
}

fn preprocess_run_args(
    program: &str,
    subcmd: &str,
    tokens: &[String],
    is_silent: bool,
    overrides: &mut BTreeMap<String, String>,
) -> Vec<String> {
    let dashdash_pos = tokens.iter().position(|t| t == "--");
    let (before_dashdash, after_dashdash) = match dashdash_pos {
        Some(pos) => (&tokens[..pos], &tokens[pos + 1..]),
        None => (tokens, &[][..]),
    };

    if before_dashdash.iter().any(|t| t == "--help" || t == "-h") {
        return vec![
            program.to_string(),
            subcmd.to_string(),
            "--help".to_string(),
        ];
    }

    let is_run = subcmd == "run" || subcmd == "run-script" || subcmd == "rum" || subcmd == "urn";
    let is_lifecycle = subcmd == "test"
        || subcmd == "t"
        || subcmd == "tst"
        || subcmd == "start"
        || subcmd == "restart"
        || subcmd == "stop";

    let mut clap_flags = Vec::new();
    let mut script_name: Option<String> = if !is_run {
        Some(subcmd.to_string())
    } else {
        None
    };
    let mut script_positional_args = Vec::new();
    let mut i = 0;

    while i < before_dashdash.len() {
        let token = &before_dashdash[i];
        let next_token = before_dashdash.get(i + 1).map(|s| s.as_str());

        if token == "-s" || token == "--silent" {
            overrides.insert("loglevel".to_string(), "silent".to_string());
            i += 1;
            continue;
        }

        if is_run || is_lifecycle {
            if token == "--if-present" {
                clap_flags.push("--if-present".to_string());
                i += 1;
                continue;
            }
            if token == "--ignore-scripts" {
                clap_flags.push("--ignore-scripts".to_string());
                i += 1;
                continue;
            }
            if token == "--foreground-scripts" {
                clap_flags.push("--foreground-scripts".to_string());
                i += 1;
                continue;
            }
            if token == "--strict-sandbox" {
                clap_flags.push("--strict-sandbox".to_string());
                i += 1;
                continue;
            }
            if token == "--workspaces" || token == "-ws" {
                clap_flags.push("--workspaces".to_string());
                i += 1;
                continue;
            }
            if token == "--no-workspaces" {
                overrides.insert("workspaces".to_string(), "false".to_string());
                i += 1;
                continue;
            }
            if token == "--workspace-root" || token == "--include-workspace-root" {
                clap_flags.push("--workspace-root".to_string());
                i += 1;
                continue;
            }
            if token == "--no-workspace" {
                clap_flags.push("--workspace".to_string());
                clap_flags.push("false".to_string());
                i += 1;
                continue;
            }
            if token == "-w" || token == "--workspace" {
                clap_flags.push("--workspace".to_string());
                if let Some(next) = next_token {
                    if !next.starts_with('-') {
                        clap_flags.push(next.to_string());
                        i += 2;
                        continue;
                    }
                }
                clap_flags.push("true".to_string());
                i += 1;
                continue;
            }
            if let Some(rest) = token.strip_prefix("--workspace=") {
                clap_flags.push(format!("--workspace={rest}"));
                i += 1;
                continue;
            }
            if is_run {
                if token == "--filter" || token == "--scope" {
                    clap_flags.push(token.clone());
                    if let Some(next) = next_token {
                        if !next.starts_with('-') {
                            clap_flags.push(next.to_string());
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                if token.starts_with("--filter=") || token.starts_with("--scope=") {
                    clap_flags.push(token.clone());
                    i += 1;
                    continue;
                }
            } else if is_lifecycle {
                if token == "--filter" || token == "--scope" {
                    script_positional_args.push(token.clone());
                    if let Some(next) = next_token {
                        if !next.starts_with('-') {
                            script_positional_args.push(next.to_string());
                            i += 2;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }
                if token.starts_with("--filter=") || token.starts_with("--scope=") {
                    script_positional_args.push(token.clone());
                    i += 1;
                    continue;
                }
            }
        }

        if token.starts_with('-') {
            if let Some(consumed) = extract_config_flag(token, next_token, is_silent, overrides) {
                i += consumed;
                continue;
            }
        }

        if is_run && script_name.is_none() {
            script_name = Some(token.clone());
        } else {
            script_positional_args.push(token.clone());
        }
        i += 1;
    }

    let mut result = vec![program.to_string(), subcmd.to_string()];
    result.extend(clap_flags);
    if is_run {
        if let Some(s) = script_name {
            result.push(s);
        }
    }
    let mut final_script_args = script_positional_args;
    final_script_args.extend(after_dashdash.iter().cloned());
    if !final_script_args.is_empty() {
        result.push("--".to_string());
        result.extend(final_script_args);
    }
    result
}

#[cfg(test)]
pub(crate) fn preprocess_cli_args<I, T>(raw_args: I) -> Vec<String>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    preprocess_cli_args_with_cmd(raw_args).0
}

pub(crate) fn preprocess_cli_args_with_cmd<I, T>(
    raw_args: I,
) -> (Vec<String>, Option<clap::Command>)
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let args: Vec<String> = raw_args
        .into_iter()
        .map(|a| a.into().to_string_lossy().to_string())
        .collect();

    if args.is_empty() {
        return (args, None);
    }

    let program = args[0].clone();
    let rest = &args[1..];

    // Detect if --silent / -s / --loglevel silent is anywhere
    let mut is_silent = false;
    for (idx, arg) in rest.iter().enumerate() {
        if arg == "-s" || arg == "--silent" || arg == "--loglevel=silent" {
            is_silent = true;
            break;
        }
        if (arg == "--loglevel" || arg == "-loglevel")
            && rest.get(idx + 1).map(|s| s.as_str()) == Some("silent")
        {
            is_silent = true;
            break;
        }
    }

    let mut cached_cmd: Option<clap::Command> = None;

    // Find subcommand index
    let mut subcmd_idx = None;
    if !rest.is_empty() && !rest[0].starts_with('-') {
        subcmd_idx = Some(0);
    } else if rest.iter().take_while(|t| *t != "--").any(|t| !t.starts_with('-')) {
        let root_cmd = cached_cmd.get_or_insert_with(Cli::command);
        let mut i = 0;
        while i < rest.len() {
            let token = &rest[i];
            let next_token = rest.get(i + 1).map(|s| s.as_str());

            if !token.starts_with('-') {
                if root_cmd.find_subcommand(token).is_some() {
                    subcmd_idx = Some(i);
                    break;
                }
            } else {
                if token == "--userconfig" || token == "--globalconfig" || token == "--prefix" {
                    if let Some(next) = next_token {
                        if !next.starts_with('-') {
                            i += 1;
                        }
                    }
                } else if let Some(takes_val) = is_clap_declared_arg(root_cmd, token) {
                    if takes_val && !token.contains('=') {
                        if let Some(next) = next_token {
                            if !next.starts_with('-') {
                                i += 1;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }

    let has_version_flag = rest
        .iter()
        .take_while(|t| *t != "--")
        .any(|t| t == "--version" || t == "-V" || t == "-v");
    if has_version_flag {
        let is_forwarded = if let Some(idx) = subcmd_idx {
            let sub = &rest[idx];
            if matches!(
                sub.as_str(),
                "run"
                    | "run-script"
                    | "rum"
                    | "urn"
                    | "exec"
                    | "x"
                    | "npx"
                    | "test"
                    | "t"
                    | "tst"
                    | "start"
                    | "restart"
                    | "stop"
                    | "init"
                    | "create"
            ) {
                let pos_after = rest[idx + 1..]
                    .iter()
                    .position(|t| t == "--version" || t == "-V" || t == "-v");
                let script_pos = rest[idx + 1..].iter().position(|t| !t.starts_with('-'));
                match (pos_after, script_pos) {
                    (Some(vp), Some(sp)) => vp > sp,
                    _ => false,
                }
            } else {
                false
            }
        } else {
            false
        };

        if !is_forwarded {
            // Tools parse `npm -v` as a bare semver of the npm release.
            println!("{}", crate::version::NPM_VERSION);
            std::process::exit(0);
        }
    }

    let mut overrides = BTreeMap::new();

    // Process any flags that appear BEFORE the subcommand
    let actual_subcmd_idx = subcmd_idx.unwrap_or(rest.len());
    let mut pre_flags_idx = 0;
    while pre_flags_idx < actual_subcmd_idx {
        let token = &rest[pre_flags_idx];
        let next_token = rest.get(pre_flags_idx + 1).map(|s| s.as_str());
        if let Some(consumed) = extract_config_flag(token, next_token, is_silent, &mut overrides) {
            pre_flags_idx += consumed;
        } else {
            pre_flags_idx += 1;
        }
    }

    let result = if let Some(idx) = subcmd_idx {
        let subcmd = &rest[idx];
        if subcmd == "run"
            || subcmd == "run-script"
            || subcmd == "rum"
            || subcmd == "urn"
            || subcmd == "test"
            || subcmd == "t"
            || subcmd == "tst"
            || subcmd == "start"
            || subcmd == "restart"
            || subcmd == "stop"
        {
            preprocess_run_args(
                &program,
                subcmd,
                &rest[idx + 1..],
                is_silent,
                &mut overrides,
            )
        } else if subcmd == "exec" || subcmd == "x" || subcmd == "npx" {
            preprocess_exec_args(
                &program,
                subcmd,
                &rest[idx + 1..],
                is_silent,
                &mut overrides,
            )
        } else if subcmd == "init" || subcmd == "create" {
            preprocess_init_args(
                &program,
                subcmd,
                &rest[idx + 1..],
                is_silent,
                &mut overrides,
            )
        } else if !rest[idx + 1..]
            .iter()
            .take_while(|t| t.as_str() != "--")
            .any(|t| t.starts_with('-'))
        {
            let mut new_tokens = Vec::with_capacity(rest.len() - idx + 1);
            new_tokens.push(program.clone());
            new_tokens.extend(rest[idx..].iter().cloned());
            new_tokens
        } else {
            // General subcommand
            let root_cmd = cached_cmd.get_or_insert_with(Cli::command);
            let mut cmd_stack = vec![root_cmd.clone()];
            if let Some(sub) = root_cmd.find_subcommand(subcmd) {
                cmd_stack.push(sub.clone());
            }
            let mut new_tokens = vec![program.clone(), subcmd.clone()];
            let mut j = idx + 1;
            while j < rest.len() {
                let token = &rest[j];
                let next_token = rest.get(j + 1).map(|s| s.as_str());

                if token == "--" {
                    new_tokens.push(token.clone());
                    new_tokens.extend(rest[j + 1..].iter().cloned());
                    break;
                }

                if !token.starts_with('-') {
                    if let Some(last_cmd) = cmd_stack.last() {
                        if let Some(sub) = last_cmd.find_subcommand(token) {
                            cmd_stack.push(sub.clone());
                        }
                    }
                    new_tokens.push(token.clone());
                    j += 1;
                    continue;
                }

                let declared_takes_val = cmd_stack
                    .iter()
                    .rev()
                    .find_map(|cmd| is_clap_declared_arg(cmd, token));

                if let Some(takes_val) = declared_takes_val {
                    if takes_val && !token.contains('=') {
                        if let Some(next) = next_token {
                            if !next.starts_with('-') {
                                new_tokens.push(token.clone());
                                new_tokens.push(next.to_string());
                                j += 2;
                                continue;
                            }
                        }
                        if let Some(consumed) =
                            extract_config_flag(token, next_token, is_silent, &mut overrides)
                        {
                            j += consumed;
                            continue;
                        }
                    } else {
                        if !takes_val && new_tokens.iter().any(|t| t == token) {
                            j += 1;
                            continue;
                        }
                        new_tokens.push(token.clone());
                        j += 1;
                        continue;
                    }
                }

                if let Some(consumed) =
                    extract_config_flag(token, next_token, is_silent, &mut overrides)
                {
                    j += consumed;
                    continue;
                }

                new_tokens.push(token.clone());
                j += 1;
            }
            new_tokens
        }
    } else if rest.is_empty() {
        vec![program.clone()]
    } else {
        // No subcommand (e.g. `rnpm --version`, `rnpm --help`, or `rnpm`)
        let root_cmd = cached_cmd.get_or_insert_with(Cli::command);
        let mut new_tokens = vec![program.clone()];
        let mut j = 0;
        while j < rest.len() {
            let token = &rest[j];
            let next_token = rest.get(j + 1).map(|s| s.as_str());

            if token == "--" {
                new_tokens.push(token.clone());
                new_tokens.extend(rest[j + 1..].iter().cloned());
                break;
            }

            if let Some(takes_val) = is_clap_declared_arg(root_cmd, token) {
                if takes_val && !token.contains('=') {
                    if let Some(next) = next_token {
                        if !next.starts_with('-') {
                            new_tokens.push(token.clone());
                            new_tokens.push(next.to_string());
                            j += 2;
                            continue;
                        }
                    }
                    if let Some(consumed) =
                        extract_config_flag(token, next_token, is_silent, &mut overrides)
                    {
                        j += consumed;
                        continue;
                    }
                } else {
                    new_tokens.push(token.clone());
                    j += 1;
                    continue;
                }
            }

            if let Some(consumed) =
                extract_config_flag(token, next_token, is_silent, &mut overrides)
            {
                j += consumed;
                continue;
            }

            new_tokens.push(token.clone());
            j += 1;
        }
        new_tokens
    };

    if !overrides.is_empty() {
        rnpm_config::set_process_cli_overrides(overrides);
    }

    (result, cached_cmd)
}

pub(crate) fn parse_package_spec(spec: &str) -> (String, String) {
    if let Some(stripped) = spec.strip_prefix('@') {
        if let Some(idx) = stripped.find('@') {
            (
                format!("@{}", &stripped[..idx]),
                stripped[idx + 1..].to_string(),
            )
        } else {
            (spec.to_string(), "*".to_string())
        }
    } else if let Some(idx) = spec.find('@') {
        (spec[..idx].to_string(), spec[idx + 1..].to_string())
    } else {
        (spec.to_string(), "*".to_string())
    }
}

pub(crate) fn resolve_npx_consent(
    project_dir: &Path,
    cli_yes: bool,
    cli_no_yes: bool,
) -> Option<bool> {
    if cli_no_yes {
        return Some(false);
    }
    if cli_yes {
        return Some(true);
    }
    let config = rnpm_config::Config::load(Some(project_dir)).unwrap_or_default();
    config.get_bool("yes")
}

fn is_ci_environment() -> bool {
    std::env::var_os("CI").is_some()
        || std::env::var_os("CONTINUOUS_INTEGRATION").is_some()
        || std::env::var_os("BUILD_NUMBER").is_some()
        || std::env::var_os("GITHUB_ACTIONS").is_some()
        || std::env::var_os("GITLAB_CI").is_some()
        || std::env::var_os("CIRCLECI").is_some()
        || std::env::var_os("TRAVIS").is_some()
}

pub(crate) fn prompt_npx_consent<R: std::io::BufRead, W: std::io::Write>(
    add_list: &[String],
    reader: &mut R,
    writer: &mut W,
) -> anyhow::Result<()> {
    write!(
        writer,
        "Need to install the following packages:\n{}\nOk to proceed? (y) ",
        add_list.join("\n")
    )?;
    writer.flush()?;
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        anyhow::bail!("npm error canceled");
    }
    let trimmed = line.trim();
    let accepted = if trimmed.is_empty() {
        true
    } else {
        trimmed.to_ascii_lowercase().starts_with('y')
    };
    if !accepted {
        anyhow::bail!("npm error canceled");
    }
    Ok(())
}

pub(crate) fn check_npx_consent(
    project_dir: &Path,
    specs: &[String],
    consent: Option<bool>,
) -> anyhow::Result<()> {
    if specs.is_empty() {
        return Ok(());
    }
    let add_list: Vec<String> = specs
        .iter()
        .map(|s| s.strip_suffix('@').unwrap_or(s).to_string())
        .collect();

    match consent {
        Some(true) => Ok(()),
        Some(false) => {
            let json_list = serde_json::to_string(&add_list)?;
            anyhow::bail!(
                "npm error npx canceled due to missing packages and no YES option: {json_list}"
            );
        }
        None => {
            use std::io::IsTerminal;
            let is_interactive = std::io::stdin().is_terminal() && !is_ci_environment();
            if is_interactive {
                let stdin = std::io::stdin();
                let mut stdin_lock = stdin.lock();
                let stdout = std::io::stdout();
                let mut stdout_lock = stdout.lock();
                prompt_npx_consent(&add_list, &mut stdin_lock, &mut stdout_lock)
            } else {
                let silent = is_loglevel_silent(project_dir);
                let config = rnpm_config::Config::load(Some(project_dir)).unwrap_or_default();
                let loglevel = config.get("loglevel").unwrap_or("notice");
                if !silent && loglevel != "error" {
                    if add_list.len() == 1 {
                        eprintln!(
                            "npm warn exec The following package was not found and will be installed: {}",
                            add_list[0]
                        );
                    } else {
                        eprintln!(
                            "npm warn exec The following packages were not found and will be installed: {}",
                            add_list.join(", ")
                        );
                    }
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn npx_cache_dir_name(specs: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut sorted = specs.to_vec();
    sorted.sort();
    let mut hasher = Sha256::new();
    for spec in &sorted {
        hasher.update(spec.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    data_encoding::HEXLOWER.encode(&digest[..8])
}

fn legacy_npx_safe_spec(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn resolve_npx_env_dir(cache_path: &Path, specs: &[String]) -> PathBuf {
    let npx_root = cache_path.join("_npx");
    let hashed = npx_root.join(npx_cache_dir_name(specs));
    if hashed.exists() {
        return hashed;
    }
    let mut sorted = specs.to_vec();
    sorted.sort();
    let legacy_name = if sorted.len() == 1 {
        legacy_npx_safe_spec(&sorted[0])
    } else {
        legacy_npx_safe_spec(&sorted.join("_"))
    };
    let legacy = npx_root.join(legacy_name);
    if legacy.exists() {
        return legacy;
    }
    hashed
}

/// Verify that a cached `_npx` environment completed installation before reusing it.
///
/// Managed `_npx` directories (containing `package.json`) require matching manifest contents
/// (when provided), a completed `node_modules/.package-lock.json`, and every requested package's
/// `package.json` on disk so a crashed/partial install is never mistaken for a usable environment.
/// Pre-seeded legacy `_npx` directories (without `package.json`) require either every requested
/// package or the target binary to be present under `node_modules`.
fn is_npx_env_complete(
    npx_env_dir: &Path,
    expected_manifest: Option<&str>,
    required_pkgs: &[&str],
    command_hint: Option<&str>,
) -> bool {
    let npx_nm_dir = npx_env_dir.join("node_modules");
    if !npx_nm_dir.is_dir() {
        return false;
    }
    let all_requested_present = !required_pkgs.is_empty()
        && required_pkgs
            .iter()
            .all(|pkg_name| npx_nm_dir.join(pkg_name).join("package.json").is_file());
    let npx_pkg_json = npx_env_dir.join("package.json");
    if npx_pkg_json.is_file() {
        let manifest_ok = match expected_manifest {
            Some(expected) => std::fs::read_to_string(&npx_pkg_json).is_ok_and(|t| t == expected),
            None => true,
        };
        manifest_ok
            && npx_nm_dir.join(".package-lock.json").is_file()
            && all_requested_present
    } else {
        all_requested_present
            || command_hint
                .is_some_and(|cmd| rnpm_lifecycle::find_local_binary(npx_env_dir, cmd).is_some())
    }
}

/// Install `specs` into a cached npx environment and return its directory.
pub(crate) async fn ensure_npx_environment(
    project_dir: &Path,
    specs: &[String],
    registry: Option<String>,
    cache: Option<PathBuf>,
    offline: bool,
    consent: Option<bool>,
) -> anyhow::Result<PathBuf> {
    let cfg = std::env::current_dir()
        .ok()
        .and_then(|dir| rnpm_config::Config::load(Some(&dir)).ok())
        .or_else(|| rnpm_config::Config::load(Some(project_dir)).ok());
    let cache_path = cache
        .or_else(|| cfg.as_ref().and_then(|c| c.get("cache")).map(PathBuf::from))
        .unwrap_or_else(|| {
            std::env::var_os("LOCALAPPDATA")
                .map(|d| PathBuf::from(d).join("rnpm").join("cache"))
                .unwrap_or_else(|| std::env::temp_dir().join(".rnpm-cache"))
        });
    let ignore_scripts = cfg
        .as_ref()
        .and_then(|c| c.get_bool("ignore-scripts"))
        .unwrap_or(false);
    let env_dir = resolve_npx_env_dir(&cache_path, specs);
    let mut deps = serde_json::Map::new();
    for spec in specs {
        let (name, req) = parse_package_spec(spec);
        deps.insert(name, serde_json::Value::String(req));
    }
    let manifest = serde_json::json!({
        "name": "rnpm-exec-env",
        "version": "1.0.0",
        "dependencies": deps,
        "_npx": {
            "packages": specs
        }
    });
    let manifest_text = serde_json::to_string_pretty(&manifest)?;
    let req_pkg_names: Vec<&str> = deps.keys().map(String::as_str).collect();
    let installed = is_npx_env_complete(&env_dir, Some(&manifest_text), &req_pkg_names, None);
    if !installed {
        check_npx_consent(project_dir, specs, consent)?;
        if offline {
            anyhow::bail!("npm error code ENOTCACHED\nnpm error request to install {} failed: cache mode is 'only-if-cached'", specs.join(" "));
        }
        std::fs::create_dir_all(&env_dir)?;
        std::fs::write(env_dir.join("package.json"), &manifest_text)?;
        let mut installer = Installer::new(InstallOptions {
            project_dir: env_dir.clone(),
            init_cwd: std::env::current_dir().ok(),
            registry_url: registry,
            cache_dir: Some(cache_path),
            ignore_scripts,
            silent: true,
            ..Default::default()
        })?;
        installer.run().await?;
    }
    Ok(env_dir)
}

fn package_binary(env_dir: &Path, name: &str) -> anyhow::Result<PathBuf> {
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        env_dir.join("node_modules").join(name).join("package.json"),
    )?)?;
    let unscoped = name.rsplit('/').next().unwrap_or(name);
    let selected = manifest["bin"]
        .as_object()
        .and_then(|bins| {
            if bins.contains_key(unscoped) {
                Some(unscoped.to_string())
            } else if bins
                .values()
                .next()
                .is_some_and(|first| bins.values().all(|v| v == first))
            {
                bins.keys().next().cloned()
            } else {
                None
            }
        })
        .or_else(|| manifest["bin"].as_str().map(|_| unscoped.to_string()));
    selected
        .and_then(|bin| rnpm_lifecycle::find_local_binary(env_dir, &bin))
        .ok_or_else(|| anyhow::anyhow!("npm error could not determine executable to run"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_exec(
    current_dir: &std::path::Path,
    command: &str,
    package_specs: &[String],
    args: &[String],
    registry: Option<String>,
    cache: Option<PathBuf>,
    offline: bool,
    banner: bool,
    consent: Option<bool>,
) -> anyhow::Result<()> {
    execute_exec_with_config(
        current_dir,
        command,
        package_specs,
        args,
        registry,
        cache,
        offline,
        banner,
        consent,
        None,
    )
    .await
}

fn find_system_binary(command: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for p in std::env::split_paths(&path_var) {
        let direct = p.join(command);
        if direct.is_file() {
            return Some(direct);
        }
        #[cfg(windows)]
        {
            for ext in &[".cmd", ".exe", ".bat", ".ps1"] {
                let with_ext = p.join(format!("{command}{ext}"));
                if with_ext.is_file() {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn resolve_exec_cache_path(
    current_dir: &std::path::Path,
    cache: Option<&PathBuf>,
    preloaded_config: Option<&rnpm_config::Config>,
) -> PathBuf {
    cache
        .cloned()
        .or_else(|| {
            preloaded_config
                .and_then(|c| c.get("cache"))
                .map(PathBuf::from)
        })
        .or_else(|| {
            if preloaded_config.is_none() {
                rnpm_config::Config::load(Some(current_dir))
                    .ok()?
                    .get("cache")
                    .map(PathBuf::from)
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
                PathBuf::from(appdata).join("rnpm").join("cache")
            } else {
                std::env::temp_dir().join(".rnpm-cache")
            }
        })
}

fn installed_pkg_version_in_nm(nm_dir: &Path, pkg_name: &str) -> Option<String> {
    let pkg_json = nm_dir.join(pkg_name).join("package.json");
    let content = std::fs::read_to_string(pkg_json).ok()?;
    let parsed: serde_json::Value = serde_json::from_str(&content).ok()?;
    parsed
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn bin_path_satisfies_spec(bin_path: &Path, pkg_name: &str, version_req: &str) -> bool {
    let trimmed_req = version_req.trim();
    if trimmed_req.eq_ignore_ascii_case("latest")
        || (rnpm_core::semver::Range::parse(trimmed_req).is_err()
            && rnpm_core::semver::Version::parse(trimmed_req).is_err())
    {
        return false;
    }
    let Some(bin_dir) = bin_path.parent() else {
        return false;
    };
    if bin_dir.file_name().and_then(|n| n.to_str()) != Some(".bin") {
        return false;
    }
    let Some(nm_dir) = bin_dir.parent() else {
        return false;
    };
    let Some(installed_ver) = installed_pkg_version_in_nm(nm_dir, pkg_name) else {
        return false;
    };
    rnpm_install::version_matches_range(&installed_ver, trimmed_req)
}

fn resolve_local_or_system_exec_bin(
    dir: &std::path::Path,
    cmd_pkg_name: &str,
    cmd_bin_name: &str,
    command: &str,
    explicit_version_req: Option<&str>,
    check_system: bool,
) -> Option<PathBuf> {
    let local_match = rnpm_lifecycle::find_local_binary(dir, cmd_pkg_name)
        .or_else(|| {
            (cmd_bin_name != cmd_pkg_name)
                .then(|| rnpm_lifecycle::find_local_binary(dir, cmd_bin_name))
                .flatten()
        })
        .or_else(|| {
            (command != cmd_pkg_name && command != cmd_bin_name)
                .then(|| rnpm_lifecycle::find_local_binary(dir, command))
                .flatten()
        })
        .filter(|bin| match explicit_version_req {
            Some(req) => bin_path_satisfies_spec(bin, cmd_pkg_name, req),
            None => true,
        });
    if local_match.is_some() {
        return local_match;
    }
    if check_system {
        if let Some(req) = explicit_version_req {
            let sys_bin = find_system_binary(cmd_bin_name)
                .or_else(|| (cmd_pkg_name != cmd_bin_name).then(|| find_system_binary(cmd_pkg_name)).flatten());
            return sys_bin.filter(|bin| bin_path_satisfies_spec(bin, cmd_pkg_name, req));
        }
        return find_system_binary(command);
    }
    None
}

fn try_execute_sync_exec_with_config(
    current_dir: &std::path::Path,
    call: Option<&str>,
    package: &str,
    args: &[String],
    packages: &[String],
    cache: Option<&PathBuf>,
    config: &rnpm_config::Config,
) -> Option<anyhow::Result<()>> {
    if !packages.is_empty() {
        return None;
    }
    if let Some(cmd_str) = call {
        let full_cmd = if args.is_empty() {
            cmd_str.to_string()
        } else {
            let formatted_args: Vec<String> = args
                .iter()
                .map(|a| {
                    if a.contains(' ') || a.contains('\t') || a.contains('"') {
                        format!("\"{}\"", a.replace('"', "\\\""))
                    } else {
                        a.clone()
                    }
                })
                .collect();
            format!("{cmd_str} {}", formatted_args.join(" "))
        };
        let manifest = Manifest::from_file(current_dir.join("package.json")).unwrap_or_default();
        let mut ctx = LifecycleContext::new_with_config(
            current_dir,
            current_dir,
            manifest.name.as_deref().unwrap_or(""),
            "npx",
            &full_cmd,
            config.clone(),
        );
        ctx.package_version = manifest.version;
        ctx.extra_env = lifecycle_config_env_from_config(current_dir, config);
        ctx.extra_env.insert("npm_command".into(), "exec".into());
        return Some(execute_lifecycle_script(&ctx).and_then(|status| {
            if !status.success() {
                let code = rnpm_lifecycle::extract_exit_status_code(&status);
                return Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
                    exit_code: code,
                    message: format!("Process exited with status code: {}", code),
                }));
            }
            Ok(())
        }));
    }

    let (target_command, target_args): (&str, &[String]) = if package.is_empty() {
        if let Some((first, rest)) = args.split_first() {
            (first.as_str(), rest)
        } else {
            ("", &[])
        }
    } else {
        (package, args)
    };
    if target_command.is_empty() {
        return Some(Ok(()));
    }

    let (cmd_pkg_name, version_req) = parse_package_spec(target_command);
    let explicit_req = (target_command != cmd_pkg_name && !version_req.is_empty() && version_req != "*")
        .then_some(version_req.as_str());
    let cmd_bin_name = cmd_pkg_name
        .find('/')
        .map_or(cmd_pkg_name.as_str(), |s| &cmd_pkg_name[s + 1..]);

    let binary_to_run = if let Some(bin) = resolve_local_or_system_exec_bin(
        current_dir,
        &cmd_pkg_name,
        cmd_bin_name,
        target_command,
        explicit_req,
        true,
    ) {
        bin
    } else {
        let cache_path = resolve_exec_cache_path(current_dir, cache, Some(config));
        let npx_env_dir = resolve_npx_env_dir(&cache_path, &[target_command.to_string()]);
        if !is_npx_env_complete(&npx_env_dir, None, &[cmd_pkg_name.as_str()], Some(cmd_bin_name)) {
            return None;
        }
        resolve_local_or_system_exec_bin(
            &npx_env_dir,
            &cmd_pkg_name,
            cmd_bin_name,
            target_command,
            None,
            false,
        )?
    };

    let mut path_entries = rnpm_lifecycle::collect_ancestor_bin_dirs(current_dir);
    if let Some(parent_bin) = binary_to_run.parent() {
        if !path_entries.contains(&parent_bin.to_path_buf()) {
            path_entries.insert(0, parent_bin.to_path_buf());
        }
    }

    let mut env = lifecycle_config_env_from_config(current_dir, config);
    env.insert("npm_lifecycle_event".into(), "npx".into());
    env.insert("npm_command".into(), "exec".into());
    let status = match rnpm_lifecycle::execute_binary(
        &binary_to_run,
        target_args,
        current_dir,
        &path_entries,
        &env,
    ) {
        Ok(s) => s,
        Err(e) => return Some(Err(e)),
    };
    if !status.success() {
        let code = rnpm_lifecycle::extract_exit_status_code(&status);
        return Some(Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
            exit_code: code,
            message: format!("Process exited with status code: {}", code),
        })));
    }
    Some(Ok(()))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_exec_with_config(
    current_dir: &std::path::Path,
    command: &str,
    package_specs: &[String],
    args: &[String],
    registry: Option<String>,
    cache: Option<PathBuf>,
    offline: bool,
    banner: bool,
    consent: Option<bool>,
    preloaded_config: Option<&rnpm_config::Config>,
) -> anyhow::Result<()> {
    if command.is_empty() && package_specs.is_empty() {
        return Ok(());
    }
    let (cmd_pkg_name, version_req) = parse_package_spec(command);
    let explicit_req = (command != cmd_pkg_name && !version_req.is_empty() && version_req != "*")
        .then_some(version_req.as_str());
    let cmd_bin_name = if let Some(slash) = cmd_pkg_name.find('/') {
        &cmd_pkg_name[slash + 1..]
    } else {
        &cmd_pkg_name
    };

    let owned_cfg;
    let config_ref = match preloaded_config {
        Some(cfg) => Some(cfg),
        None => {
            owned_cfg = rnpm_config::Config::load(Some(current_dir)).ok();
            owned_cfg.as_ref()
        }
    };
    let cache_path = resolve_exec_cache_path(current_dir, cache.as_ref(), config_ref);
    let ignore_scripts = config_ref
        .and_then(|c| c.get_bool("ignore-scripts"))
        .unwrap_or(false);

    let mut extra_npx_bin_dir: Option<PathBuf> = None;

    let binary_to_run = if package_specs.is_empty() {
        // When -p is NOT provided:
        // 1. Check local node_modules/.bin first (verifying semver if explicit spec given), or system PATH
        let local_bin = resolve_local_or_system_exec_bin(
            current_dir,
            &cmd_pkg_name,
            cmd_bin_name,
            command,
            explicit_req,
            true,
        );

        if let Some(bin_path) = local_bin {
            bin_path
        } else {
            // Not found locally: derive package and version from command, and install into ephemeral _npx cache
            let npx_env_dir = resolve_npx_env_dir(&cache_path, &[command.to_string()]);
            let bin_target = if is_npx_env_complete(
                &npx_env_dir,
                None,
                &[cmd_pkg_name.as_str()],
                Some(cmd_bin_name),
            ) {
                rnpm_lifecycle::find_local_binary(&npx_env_dir, &cmd_pkg_name)
                    .or_else(|| rnpm_lifecycle::find_local_binary(&npx_env_dir, cmd_bin_name))
                    .or_else(|| rnpm_lifecycle::find_local_binary(&npx_env_dir, command))
            } else {
                None
            };

            if let Some(target) = bin_target {
                target
            } else {
                check_npx_consent(current_dir, &[command.to_string()], consent)?;
                if offline {
                    return Err(anyhow::anyhow!(
                        "Package '{}' is not installed locally and offline mode prevents dynamic fetching",
                        command
                    ));
                }

                std::fs::create_dir_all(&npx_env_dir)?;

                let minimal_manifest = serde_json::json!({
                    "name": "rnpm-exec-env",
                    "version": "1.0.0",
                    "dependencies": {
                        cmd_pkg_name.clone(): version_req.clone()
                    },
                    "_npx": {
                        "packages": [format!("{cmd_pkg_name}@{version_req}")]
                    }
                });

                std::fs::write(
                    npx_env_dir.join("package.json"),
                    serde_json::to_string_pretty(&minimal_manifest)?,
                )?;

                let install_options = InstallOptions {
                    project_dir: npx_env_dir.clone(),
                    init_cwd: std::env::current_dir().ok(),
                    registry_url: registry,
                    cache_dir: Some(cache_path.clone()),
                    offline: false,
                    ignore_scripts,
                    silent: true,
                    ..Default::default()
                };

                let mut installer = Installer::new(install_options)?;
                installer.run().await?;

                // Now locate binary in npx_env_dir
                if let Some(target) = rnpm_lifecycle::find_local_binary(&npx_env_dir, &cmd_pkg_name)
                {
                    target
                } else if let Some(target) =
                    rnpm_lifecycle::find_local_binary(&npx_env_dir, cmd_bin_name)
                {
                    target
                } else if let Some(target) =
                    rnpm_lifecycle::find_local_binary(&npx_env_dir, command)
                {
                    target
                } else {
                    package_binary(&npx_env_dir, &cmd_pkg_name)?
                }
            }
        }
    } else {
        // When -p is provided:
        // Install packages provided via -p into ephemeral _npx cache if not already present,
        // then resolve `command` from npx_env_dir/.bin, local node_modules/.bin, or PATH
        // (matching npm's libnpmexec; never picking an arbitrary file from read_dir).
        let mut sorted_specs = package_specs.to_vec();
        sorted_specs.sort();
        let npx_env_dir = resolve_npx_env_dir(&cache_path, &sorted_specs);

        let mut deps = serde_json::Map::new();
        for spec in package_specs {
            let (pkg_name, pkg_ver_req) = parse_package_spec(spec);
            deps.insert(pkg_name, serde_json::Value::String(pkg_ver_req));
        }
        let minimal_manifest = serde_json::json!({
            "name": "rnpm-exec-env",
            "version": "1.0.0",
            "dependencies": deps,
            "_npx": {
                "packages": package_specs
            }
        });
        let manifest_text = serde_json::to_string_pretty(&minimal_manifest)?;
        let req_pkg_names: Vec<&str> = deps.keys().map(String::as_str).collect();
        let already_installed = is_npx_env_complete(
            &npx_env_dir,
            Some(&manifest_text),
            &req_pkg_names,
            Some(command),
        );

        if !already_installed {
            check_npx_consent(current_dir, package_specs, consent)?;
            if offline {
                return Err(anyhow::anyhow!(
                    "Package(s) '{}' not installed locally and offline mode prevents dynamic fetching",
                    package_specs.join(", ")
                ));
            }

            std::fs::create_dir_all(&npx_env_dir)?;
            std::fs::write(npx_env_dir.join("package.json"), &manifest_text)?;

            let install_options = InstallOptions {
                project_dir: npx_env_dir.clone(),
                init_cwd: std::env::current_dir().ok(),
                registry_url: registry,
                cache_dir: Some(cache_path.clone()),
                offline: false,
                ignore_scripts,
                silent: true,
                ..Default::default()
            };

            let mut installer = Installer::new(install_options)?;
            installer.run().await?;
        }

        let npx_bin_dir = npx_env_dir.join("node_modules").join(".bin");
        if npx_bin_dir.is_dir() {
            extra_npx_bin_dir = Some(npx_bin_dir);
        }

        if let Some(target) = rnpm_lifecycle::find_local_binary(&npx_env_dir, command)
            .or_else(|| rnpm_lifecycle::find_local_binary(&npx_env_dir, cmd_bin_name))
            .or_else(|| rnpm_lifecycle::find_local_binary(&npx_env_dir, &cmd_pkg_name))
        {
            target
        } else if package_specs.len() == 1 && command == package_specs[0] {
            package_binary(&npx_env_dir, &cmd_pkg_name)?
        } else if let Some(target) = resolve_local_or_system_exec_bin(
            current_dir,
            &cmd_pkg_name,
            cmd_bin_name,
            command,
            explicit_req,
            true,
        ) {
            target
        } else {
            return Err(anyhow::anyhow!(
                "Could not determine binary to run for command '{}'",
                command
            ));
        }
    };

    if banner && !config_ref.is_some_and(is_loglevel_silent_with_config) {
        let manifest = Manifest::from_file(current_dir.join("package.json")).unwrap_or_default();
        let id = manifest
            .name
            .map(|name| format!("{name}@{} ", manifest.version.unwrap_or_default()))
            .unwrap_or_default();
        let bin = binary_to_run
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy();
        let display_bin = if cfg!(windows) {
            bin.into_owned()
        } else {
            format!("'{}'", bin.replace('\'', "'\\''"))
        };
        let suffix = if args.is_empty() {
            String::new()
        } else {
            format!(" {}", args.join(" "))
        };
        println!("\n> {id}npx\n> {display_bin}{suffix}\n");
    }

    // Execute the resolved binary with ancestor bin directories (and _npx/.bin) prepended to PATH
    let mut path_entries = rnpm_lifecycle::collect_ancestor_bin_dirs(current_dir);
    if let Some(npx_bin) = extra_npx_bin_dir {
        if !path_entries.contains(&npx_bin) {
            path_entries.insert(0, npx_bin);
        }
    }
    if let Some(parent_bin) = binary_to_run.parent() {
        if !path_entries.contains(&parent_bin.to_path_buf()) {
            path_entries.insert(0, parent_bin.to_path_buf());
        }
    }

    let mut env = match config_ref {
        Some(cfg) => lifecycle_config_env_from_config(current_dir, cfg),
        None => lifecycle_config_env(current_dir),
    };
    env.insert("npm_lifecycle_event".into(), "npx".into());
    env.insert("npm_command".into(), "exec".into());
    let status = rnpm_lifecycle::execute_binary_async(
        &binary_to_run,
        args,
        current_dir,
        &path_entries,
        &env,
    )
    .await?;

    if !status.success() {
        let code = rnpm_lifecycle::extract_exit_status_code(&status);
        return Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
            exit_code: code,
            message: format!("Process exited with status code: {}", code),
        }));
    }

    Ok(())
}

/// Rewrites a relative local package spec (`./x`, `../x.tgz`, `file:x`, or an
/// existing relative path) to an absolute path anchored at `base`. Registry,
/// git, URL, and absolute specs are returned unchanged.
fn rebase_local_spec(spec: &str, base: &std::path::Path) -> String {
    let (prefix, path_part) = match spec.strip_prefix("file:") {
        Some(rest) => ("file:", rest),
        None => ("", spec),
    };
    let looks_relative = path_part.starts_with("./")
        || path_part.starts_with("../")
        || path_part.starts_with(".\\")
        || path_part.starts_with("..\\")
        || path_part == "."
        || path_part == "..";
    let is_local = !prefix.is_empty()
        || looks_relative
        || {
            let lower = path_part.to_ascii_lowercase();
            (lower.ends_with(".tgz") || lower.ends_with(".tar.gz") || lower.ends_with(".tar"))
                && !path_part.contains("://")
        }
        || (!path_part.contains(':')
            && !path_part.starts_with('@')
            && base.join(path_part).is_dir());
    let path = std::path::Path::new(path_part);
    if !is_local || path_part.is_empty() || path.is_absolute() || path_part.starts_with("//") {
        return spec.to_string();
    }
    format!("{prefix}{}", base.join(path).display())
}

/// Records `--json` in the process-wide CLI overrides so lifecycle output
/// emitted outside this crate can route banners to stderr, as npm does.
fn mark_json_mode() {
    let mut overrides = rnpm_config::get_process_cli_overrides().unwrap_or_default();
    overrides.insert("json".to_string(), "true".to_string());
    rnpm_config::set_process_cli_overrides(overrides);
}

pub(crate) fn run_lifecycle_hook(
    package_dir: &std::path::Path,
    manifest: &Manifest,
    hook_name: &str,
    ignore_scripts: bool,
    foreground_scripts: bool,
    is_silent: bool,
    json: bool,
) -> anyhow::Result<()> {
    if ignore_scripts {
        return Ok(());
    }

    if let Some(script_cmd) = manifest.scripts.get(hook_name) {
        if !is_silent && foreground_scripts {
            let id = match (&manifest.name, &manifest.version) {
                (Some(name), Some(version)) => format!("{name}@{version}"),
                (Some(name), None) => name.clone(),
                _ => String::new(),
            };
            let banner = format!(
                "\n> {}{hook_name}\n> {script_cmd}\n",
                if id.is_empty() { id } else { format!("{id} ") }
            );
            if json {
                eprintln!("{banner}");
            } else {
                println!("{banner}");
            }
        }
        let mut ctx = LifecycleContext::new(
            package_dir,
            package_dir,
            manifest.name.as_deref().unwrap_or(""),
            hook_name,
            script_cmd,
        );
        ctx.package_version = manifest.version.clone();
        ctx.foreground_scripts = foreground_scripts;
        ctx.capture_output = !foreground_scripts;
        ctx.extra_env = lifecycle_config_env(package_dir);
        let status = execute_lifecycle_script(&ctx)?;
        if !status.success() {
            return Err(anyhow::Error::from(
                rnpm_lifecycle::ScriptExitError::lifecycle_failure(&ctx, &status),
            ));
        }
    }

    Ok(())
}

/// Fields @npmcli/package-json's `prepare` and libnpmpublish's
/// `patchManifest` add to the published manifest: `readme` and
/// `readmeFilename`, `_nodeVersion` and `_npmVersion`. `readme_source`
/// lists candidate file names and reads one.
pub(crate) fn prepare_publish_manifest(
    manifest: &mut serde_json::Value,
    file_names: &[String],
    read: impl Fn(&str) -> Option<String>,
) {
    let Some(obj) = manifest.as_object_mut() else {
        return;
    };
    if obj
        .get("readme")
        .and_then(|v| v.as_str())
        .is_none_or(str::is_empty)
    {
        let mut names: Vec<&String> = file_names
            .iter()
            .filter(|f| !f.contains('/'))
            .filter(|f| {
                let lower = f.to_ascii_lowercase();
                lower == "readme" || lower.starts_with("readme.")
            })
            .collect();
        names.sort();
        // `/\.m?a?r?k?d?o?w?n?$/i` wins; a bare README is the fallback.
        let markdown = |f: &str| {
            f.rfind('.').is_some_and(|i| {
                let ext = f[i + 1..].to_ascii_lowercase();
                let mut want = "markdown".chars().peekable();
                ext.chars().all(|c| {
                    while let Some(&w) = want.peek() {
                        want.next();
                        if w == c {
                            return true;
                        }
                    }
                    false
                })
            })
        };
        let chosen = names
            .iter()
            .find(|f| markdown(f))
            .or_else(|| names.iter().find(|f| f.eq_ignore_ascii_case("readme")));
        let mut readme = None;
        if let Some(file) = chosen {
            if let Some(text) = read(file) {
                readme = Some(text);
                obj.insert(
                    "readmeFilename".into(),
                    serde_json::Value::String((*file).clone()),
                );
            }
        }
        obj.insert(
            "readme".into(),
            serde_json::Value::String(
                readme
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "ERROR: No README data found!".into()),
            ),
        );
    }
    let node_ver = crate::node_info::node_version();
    if node_ver != "unknown" {
        obj.insert(
            "_nodeVersion".into(),
            serde_json::Value::String(node_ver.trim_start_matches('v').to_string()),
        );
    }
    obj.insert(
        "_npmVersion".into(),
        serde_json::Value::String(crate::version::NPM_VERSION.into()),
    );
}

/// npm's ci-info name for the CI provider, or `null` outside a known one.
fn ci_provider_name() -> &'static str {
    let set = |k: &str| std::env::var_os(k).is_some();
    if set("GITHUB_ACTIONS") {
        "GitHub Actions"
    } else if set("GITLAB_CI") {
        "GitLab CI"
    } else if set("CIRCLECI") {
        "CircleCI"
    } else if set("TRAVIS") {
        "Travis CI"
    } else if set("BUILDKITE") {
        "Buildkite"
    } else if set("TF_BUILD") {
        "Azure Pipelines"
    } else if set("JENKINS_URL") && set("BUILD_ID") {
        "Jenkins"
    } else if set("BITBUCKET_COMMIT") {
        "Bitbucket Pipelines"
    } else {
        "null"
    }
}

/// libnpmpublish's provenance prerequisites.
fn ensure_provenance_generation() -> anyhow::Result<()> {
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        if std::env::var_os("ACTIONS_ID_TOKEN_REQUEST_URL").is_none() {
            anyhow::bail!("npm error code EUSAGE\nnpm error Provenance generation in GitHub Actions requires \"write\" access to the \"id-token\" permission");
        }
    } else if std::env::var_os("GITLAB_CI").is_some() {
        if std::env::var_os("SIGSTORE_ID_TOKEN").is_none() {
            anyhow::bail!("npm error code EUSAGE\nnpm error Provenance generation in GitLab CI requires \"SIGSTORE_ID_TOKEN\" with \"sigstore\" audience to be present in \"id_tokens\". For more info see:\nnpm error https://docs.gitlab.com/ee/ci/secrets/id_token_authentication.html");
        }
    } else if std::env::var_os("SIGSTORE_ID_TOKEN").is_some() {
        // Direct / mock token provided
    } else {
        anyhow::bail!(
            "npm error code EUSAGE\nnpm error Automatic provenance generation not supported for provider: {}",
            ci_provider_name()
        );
    }
    Ok(())
}

/// Obtains an OIDC identity token for Sigstore from CI or environment.
async fn get_sigstore_oidc_token() -> anyhow::Result<String> {
    if let Ok(token) = std::env::var("SIGSTORE_ID_TOKEN") {
        if !token.is_empty() {
            return Ok(token);
        }
    }
    if std::env::var_os("GITHUB_ACTIONS").is_some() {
        let request_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL")
            .map_err(|_| anyhow::anyhow!("Missing ACTIONS_ID_TOKEN_REQUEST_URL"))?;
        let request_token = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN").unwrap_or_default();
        let mut url = reqwest::Url::parse(&request_url)?;
        url.query_pairs_mut().append_pair("audience", "sigstore");
        let client = reqwest::Client::new();
        let mut req = client.get(url).header("accept", "application/json");
        if !request_token.is_empty() {
            req = req.bearer_auth(request_token);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            anyhow::bail!("Failed to obtain GitHub Actions OIDC token ({status}): {text}");
        }
        let body: serde_json::Value = resp.json().await?;
        if let Some(val) = body["value"].as_str() {
            return Ok(val.to_string());
        } else {
            anyhow::bail!("GitHub Actions OIDC response missing 'value' field: {body}");
        }
    }
    if let Ok(token) = std::env::var("SIGSTORE_ID_TOKEN") {
        return Ok(token);
    }
    anyhow::bail!("No OIDC token available for Sigstore provenance generation")
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_publish(
    current_dir: PathBuf,
    target: PathBuf,
    tag: String,
    access: Option<String>,
    dry_run: bool,
    otp: Option<String>,
    provenance: bool,
    registry: Option<String>,
    ignore_scripts: bool,
    json: bool,
    stage: bool,
) -> anyhow::Result<()> {
    if rnpm_core::semver::Range::parse(&tag).is_ok() {
        anyhow::bail!("npm error Tag name must not be a valid SemVer range: {tag}");
    }
    let raw_target = target.to_string_lossy().to_string();
    let target_path = if target.is_absolute() {
        target
    } else {
        current_dir.join(target)
    };
    // `npm publish <tarball>` publishes the archive as-is and runs no scripts.
    let tarball_spec = !target_path.is_dir();
    let package_dir = if tarball_spec {
        current_dir.clone()
    } else {
        target_path.clone()
    };

    let script_config = rnpm_config::Config::load(Some(&package_dir))?;
    let is_silent = script_config.get("loglevel") == Some("silent");
    let foreground = script_config.get_bool("foreground-scripts").unwrap_or(true);

    let (summary, tarball_bytes, manifest_json) = if tarball_spec {
        let bytes =
            commands::pack::fetch_archive(&current_dir, &raw_target, registry.clone()).await?;
        let (summary, manifest_json) = rnpm_fs::summarize_tarball(&bytes).map_err(|e| {
            anyhow::anyhow!(
                "npm error code ENOENT\nnpm error Could not read {}: {e}",
                target_path.display()
            )
        })?;
        (summary, bytes, manifest_json)
    } else {
        let manifest_path = package_dir.join("package.json");
        if !manifest_path.exists() {
            return Err(anyhow::anyhow!(
                "npm error code ENOENT\nnpm error package.json not found in {}",
                package_dir.display()
            ));
        }
        let manifest_content = std::fs::read_to_string(&manifest_path)?;
        let manifest_json: serde_json::Value =
            serde_json::from_str(&manifest_content).map_err(|e| {
                anyhow::anyhow!(
                    "npm error code EJSONPARSE\nnpm error Failed to parse package.json: {e}"
                )
            })?;
        let manifest = Manifest::from_file(&manifest_path)?;
        if manifest.version.is_none() {
            anyhow::bail!("npm error Cannot read properties of null (reading 'prerelease')");
        }
        if let Some(version) = &manifest.version {
            if rnpm_core::semver::Version::parse(version).is_err() {
                anyhow::bail!("npm error Invalid version: \"{version}\"");
            }
        }
        if manifest.name.is_none() && !is_silent {
            eprintln!("npm warn publish npm auto-corrected some errors in your package.json when publishing.  Please run \"npm pkg fix\" to address these errors.\nnpm warn publish errors corrected:\nnpm warn publish Missing \"name\" field was set to an empty string");
        }
        run_lifecycle_hook(
            &package_dir,
            &manifest,
            "prepublishOnly",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
        run_lifecycle_hook(
            &package_dir,
            &manifest,
            "prepack",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
        run_lifecycle_hook(
            &package_dir,
            &manifest,
            "prepare",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
        let (mut summary, bytes) = rnpm_fs::pack_directory(&package_dir, None)
            .map_err(|e| anyhow::anyhow!("npm error pack failed: {e}"))?;
        let updated = Manifest::from_file(&manifest_path).unwrap_or(manifest);
        if updated.name.is_none() {
            summary.name = String::new();
            summary.filename = format!("-{}.tgz", summary.version);
        }
        run_lifecycle_hook(
            &package_dir,
            &updated,
            "postpack",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
        // Re-read: hooks may have changed package.json (including publishConfig).
        let manifest_json = std::fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(manifest_json);
        (summary, bytes, manifest_json)
    };
    let pkg_name = summary.name.clone();
    let pkg_version = summary.version.clone();

    if let Some(ref acc) = access {
        if acc != "public" && acc != "restricted" {
            return Err(anyhow::anyhow!(
                "npm error code EUSAGE\nnpm error Invalid access type: '{}'. Valid options are 'public' or 'restricted'.",
                acc
            ));
        }
    }

    let mut stage_id: Option<String> = None;
    let pack_json = || {
        serde_json::json!({
            summary.name.clone(): {
                "id": format!("{}@{}", summary.name, summary.version),
                "name": summary.name,
                "version": summary.version,
                "size": summary.package_size,
                "unpackedSize": summary.unpacked_size,
                "shasum": summary.shasum,
                "integrity": summary.integrity,
                "filename": summary.filename,
                "files": summary.files.iter().map(|f| serde_json::json!({
                    "path": f.path,
                    "size": f.size,
                    "mode": f.mode,
                })).collect::<Vec<_>>(),
                "entryCount": summary.entry_count,
                "bundled": summary.bundled,
            }
        })
    };

    let force = script_config.get_bool("force").unwrap_or(false);
    let is_default_tag = !std::env::args().any(|a| a == "--tag" || a.starts_with("--tag="))
        && manifest_json
            .get("publishConfig")
            .and_then(|c| c.get("tag"))
            .is_none();
    let parsed_version = rnpm_core::semver::Version::parse(&pkg_version).ok();
    if !force
        && is_default_tag
        && parsed_version
            .as_ref()
            .is_some_and(|v| !v.prerelease.is_empty())
    {
        anyhow::bail!(
            "npm error You must specify a tag using --tag when publishing a prerelease version."
        );
    }

    // npm shows the contents before authenticating so they are visible while
    // an OTP is pending.
    if !json && !is_silent {
        print_pack_notices(&summary);
    }

    if pkg_name.is_empty() {
        anyhow::bail!("npm error code EINVALIDTAGNAME\nnpm error Invalid tag name \"@{tag}\" of package \"@{tag}\": Tags may not have any characters that encodeURIComponent encodes.");
    }

    let config = rnpm_config::Config::load(Some(&package_dir)).unwrap_or_default();
    let registry_url = if let Some(ref reg_str) = registry {
        Url::parse(reg_str).map_err(|e| {
            anyhow::anyhow!(
                "npm error code EINVALIDURL\nnpm error Invalid registry URL '{reg_str}': {e}"
            )
        })?
    } else if let Some(pub_reg) = manifest_json
        .get("publishConfig")
        .and_then(|c| c.get("registry"))
        .and_then(|r| r.as_str())
    {
        Url::parse(pub_reg).map_err(|e| {
            anyhow::anyhow!("npm error code EINVALIDURL\nnpm error Invalid publishConfig registry URL '{pub_reg}': {e}")
        })?
    } else {
        config.npmrc.registry_for_package(&pkg_name).clone()
    };

    let mut client_config = rnpm_registry::RegistryClientConfig {
        default_registry: registry_url.clone(),
        scoped_registries: config.npmrc.scoped_registries.clone(),
        auth_tokens: config.npmrc.auth_tokens.clone(),
        basic_auths: config.npmrc.basic_auths(),
        ..Default::default()
    };
    if let Some(token) = config.npmrc.get_auth_token(&registry_url) {
        client_config.auth_token = Some(token.to_string());
    }
    if let Some(token) = commands::oidc::exchange(&registry_url, &pkg_name).await {
        let key = commands::logout::auth_key_for_registry(&registry_url);
        // Exchange credentials are session-only; never write them to the user's npmrc.
        client_config.auth_tokens.insert(
            key.trim_end_matches(":_authToken").to_string(),
            token.clone(),
        );
        client_config.auth_token = Some(token);
    }
    let client = rnpm_registry::RegistryClient::with_config(client_config)?;
    let has_creds = client.auth_header_for_url(&registry_url).is_some();
    if !has_creds {
        let msg = format!("This command requires you to be logged in to {registry_url}");
        if dry_run {
            if !is_silent {
                eprintln!("npm warn publish {msg} (dry-run)");
            }
        } else {
            anyhow::bail!("npm error code ENEEDAUTH\nnpm error need auth {msg}\nnpm error need auth You need to authorize this machine using `npm adduser`");
        }
    }

    if !force {
        // npm refuses to overwrite a version or to move `latest` backwards.
        if let Ok(existing) = client.get_package_metadata(&pkg_name).await {
            if existing.versions.contains_key(&pkg_version) {
                anyhow::bail!(
                    "npm error You cannot publish over the previously published versions: {pkg_version}."
                );
            }
            let highest = existing
                .versions
                .keys()
                .filter_map(|v| rnpm_core::semver::Version::parse(v).ok())
                .max();
            if let (Some(highest), Some(current)) = (highest, parsed_version.as_ref()) {
                if is_default_tag && &highest >= current {
                    anyhow::bail!(
                        "npm error Cannot implicitly apply the \"latest\" tag because previously published version {highest} is higher than the new version {pkg_version}. You must specify a tag using --tag."
                    );
                }
            }
        }
    }

    let effective_access = access.as_deref().or_else(|| {
        manifest_json
            .get("publishConfig")
            .and_then(|c| c.get("access"))
            .and_then(|a| a.as_str())
    });
    if !is_silent {
        eprintln!(
            "npm notice {} to {registry_url} with tag {tag} and {} access{}",
            if stage { "Staging" } else { "Publishing" },
            effective_access.unwrap_or("default"),
            if dry_run { " (dry-run)" } else { "" }
        );
    }

    let provenance_requested = provenance || config.get_bool("provenance").unwrap_or(false);
    if provenance_requested {
        ensure_provenance_generation()?;
    }

    let mut published_tlog_url: Option<String> = None;

    if !dry_run {
        if manifest_json.get("private").is_some_and(|v| v == true) {
            anyhow::bail!("npm error code EPRIVATE\nnpm error This package has been marked as private\nnpm error Remove the 'private' field from the package.json to publish it.");
        }
        let mut provenance_bundle_val: Option<rnpm_registry::SigstoreBundle> = None;
        if provenance_requested {
            let oidc_token = get_sigstore_oidc_token().await?;
            let sha512_hex = data_encoding::HEXLOWER.encode(&sha2::Sha512::digest(&tarball_bytes));
            let custom_fulcio = std::env::var("SIGSTORE_FULCIO_URL").ok();
            let custom_rekor = std::env::var("SIGSTORE_REKOR_URL").ok();
            let (bundle, tlog_url) = rnpm_registry::generate_sigstore_provenance(
                &pkg_name,
                &pkg_version,
                &sha512_hex,
                &oidc_token,
                custom_fulcio.as_deref(),
                custom_rekor.as_deref(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("npm error code EPROVENANCE\nnpm error Failed to generate provenance: {e}"))?;

            published_tlog_url = Some(tlog_url);
            provenance_bundle_val = Some(bundle);
        }
        let mut publish_manifest = manifest_json.clone();
        if tarball_spec {
            let names: Vec<String> = summary.files.iter().map(|f| f.path.clone()).collect();
            prepare_publish_manifest(&mut publish_manifest, &names, |f| {
                rnpm_fs::read_tarball_text(&tarball_bytes, f)
            });
        } else {
            let names: Vec<String> = std::fs::read_dir(&package_dir)
                .map(|it| {
                    it.flatten()
                        .filter(|e| e.path().is_file())
                        .map(|e| e.file_name().to_string_lossy().to_string())
                        .collect()
                })
                .unwrap_or_default();
            prepare_publish_manifest(&mut publish_manifest, &names, |f| {
                std::fs::read_to_string(package_dir.join(f)).ok()
            });
        }
        let tarball_data = rnpm_registry::PublishTarballData {
            filename: &summary.filename,
            bytes: &tarball_bytes,
            shasum: &summary.shasum,
            integrity: &summary.integrity,
        };
        if tarball_spec && !target_path.is_file() {
            publish_manifest["_from"] = raw_target.clone().into();
            publish_manifest["_integrity"] = summary.integrity.clone().into();
            if raw_target.starts_with("http://") || raw_target.starts_with("https://") {
                publish_manifest["_resolved"] = raw_target.clone().into();
            } else {
                let (_, fetch_client) = make_registry_client(&current_dir, registry.clone())?;
                let url = fetch_client
                    .registry_for_package(&pkg_name)
                    .join(&rnpm_config::encode_package_name(&pkg_name))?;
                let (response, _permit) = fetch_client
                    .execute_with_permit(reqwest::Method::GET, url, Some("application/json"), None)
                    .await?;
                let metadata: serde_json::Value = response.error_for_status()?.json().await?;
                if let Some(source) = metadata["versions"].get(&pkg_version) {
                    let node_version = publish_manifest["_nodeVersion"].clone();
                    publish_manifest = source.clone();
                    publish_manifest["_nodeVersion"] = node_version;
                    publish_manifest["_npmVersion"] = version::NPM_VERSION.into();
                    publish_manifest["_from"] = raw_target.clone().into();
                    publish_manifest["_integrity"] = summary.integrity.clone().into();
                    publish_manifest["_resolved"] = source["dist"]["tarball"].clone();
                }
            }
        }
        let payload_opts = rnpm_registry::PublishPayloadOptions {
            name: &pkg_name,
            version: &pkg_version,
            description: manifest_json.get("description").and_then(|d| d.as_str()),
            tag: if std::env::args().any(|a| a == "--tag" || a.starts_with("--tag=")) {
                &tag
            } else {
                manifest_json
                    .get("publishConfig")
                    .and_then(|c| c.get("tag"))
                    .and_then(|t| t.as_str())
                    .unwrap_or(&tag)
            },
            access: effective_access,
            manifest: &publish_manifest,
            tarball: tarball_data,
            registry_url: &registry_url,
            provenance_attestation: None,
            provenance_bundle: provenance_bundle_val.as_ref(),
        };
        let payload = rnpm_registry::create_publish_payload(&payload_opts);
        let put_url = registry_url
            .join(&if stage {
                format!(
                    "-/stage/package/{}",
                    rnpm_config::encode_package_name(&pkg_name)
                )
            } else {
                rnpm_config::encode_package_name(&pkg_name)
            })
            .unwrap_or_else(|_| registry_url.clone());
        if stage {
            let command_client = commands::client_helper::CommandClient::new(
                &current_dir,
                Some(registry_url.as_str()),
            )?;
            let response = command_client
                .request(reqwest::Method::POST, put_url.clone(), None)
                .json(&payload)
                .send()
                .await?;
            let status = response.status();
            let text = response.text().await?;
            if !status.is_success() {
                return Err(commands::client_helper::format_http_error(
                    "POST", &put_url, status, &text,
                ));
            }
            let value: serde_json::Value = serde_json::from_str(&text)?;
            stage_id = value["stageId"].as_str().map(str::to_string);
        } else {
            commands::client_helper::with_registry_otp(&current_dir, "PUT", otp, async |code| {
                client
                    .publish_to(&registry_url, &pkg_name, &payload, code.as_deref())
                    .await
            })
            .await?;
        }
    }

    // JSON is only printed once the publish has completed.
    if json {
        let mut details = pack_json();
        if let Some(id) = &stage_id {
            details[&pkg_name]["stageId"] = id.clone().into();
        }
        println!("{}", serde_json::to_string_pretty(&details)?);
    }

    // `publish` and `postpublish` run only after a successful upload, and
    // only for directory specs.
    if !tarball_spec {
        let manifest = Manifest::from_file(package_dir.join("package.json"))?;
        run_lifecycle_hook(
            &package_dir,
            &manifest,
            "publish",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
        run_lifecycle_hook(
            &package_dir,
            &manifest,
            "postpublish",
            ignore_scripts,
            foreground,
            is_silent,
            json,
        )?;
    }

    if !json && !is_silent {
        if let Some(tlog_url) = published_tlog_url {
            eprintln!("npm notice publish Provenance statement published to {tlog_url}");
        }
        if stage {
            let suffix = stage_id
                .map(|id| format!(" with id {id}"))
                .unwrap_or_default();
            println!("+ {pkg_name}@{pkg_version} (staged{suffix})");
            eprintln!(
                "npm notice stage package {pkg_name}@{pkg_version} has been staged with tag {tag}"
            );
        } else {
            println!("+ {pkg_name}@{pkg_version}");
        }
    }
    Ok(())
}

pub(crate) fn make_registry_client(
    current_dir: &Path,
    registry: Option<String>,
) -> anyhow::Result<(Url, rnpm_registry::RegistryClient)> {
    let config = rnpm_config::Config::load(Some(current_dir)).unwrap_or_default();
    let registry_url = match registry {
        Some(value) => Url::parse(&value).map_err(|e| {
            anyhow::anyhow!(
                "npm error code EINVALIDURL\nnpm error Invalid registry URL '{value}': {e}"
            )
        })?,
        None => config.npmrc.registry.clone(),
    };
    let mut client_config = rnpm_registry::RegistryClientConfig {
        default_registry: registry_url.clone(),
        scoped_registries: config.npmrc.scoped_registries.clone(),
        auth_tokens: config.npmrc.auth_tokens.clone(),
        basic_auths: config.npmrc.basic_auths(),
        ..Default::default()
    };
    if let Some(token) = config.npmrc.get_auth_token(&registry_url) {
        client_config.auth_token = Some(token.to_string());
    }
    Ok((
        registry_url,
        rnpm_registry::RegistryClient::with_config(client_config)?,
    ))
}

pub(crate) fn split_package_version(spec: &str) -> anyhow::Result<(&str, &str)> {
    let at = if let Some(stripped) = spec.strip_prefix('@') {
        stripped.rfind('@').map(|i| i + 1)
    } else {
        spec.rfind('@')
    };
    let at = at.ok_or_else(|| anyhow::anyhow!("npm error code EUSAGE\nnpm error package must include a version (for example pkg@1.2.3)"))?;
    let (name, version) = spec.split_at(at);
    let version = version.strip_prefix('@').unwrap_or(version);
    if name.is_empty() || version.is_empty() {
        return Err(anyhow::anyhow!(
            "npm error code EUSAGE\nnpm error invalid package version specifier"
        ));
    }
    Ok((name, version))
}

pub(crate) fn package_name_from_manifest(current_dir: &Path) -> anyhow::Result<String> {
    let path = current_dir.join("package.json");
    let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    value
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "npm error code ENEEDPACKAGE\nnpm error package.json must contain a name"
            )
        })
}

fn resolve_local_package_dir(current_dir: &Path, package: &str) -> anyhow::Result<PathBuf> {
    let path = if package == "." || package.is_empty() {
        current_dir.to_path_buf()
    } else {
        current_dir.join("node_modules").join(package)
    };
    if path.join("package.json").is_file() {
        Ok(path)
    } else {
        Err(anyhow::anyhow!(
            "npm error code ENOENT\nnpm error package '{}' is not installed",
            package
        ))
    }
}

fn package_manifest_value(path: &Path) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::from_str(&std::fs::read_to_string(
        path.join("package.json"),
    )?)?)
}

/// Safely updates dependency versions in package.json preserving formatting, indentation,
/// line endings (CRLF vs LF), and restricting edits exclusively to valid dependency sections.
pub(crate) fn update_manifest_dependencies(content: &str, updates: &[(String, String)]) -> String {
    if updates.is_empty() {
        return content.to_string();
    }
    let has_crlf = content.contains("\r\n");
    let lines: Vec<&str> = if has_crlf {
        content.split("\r\n").collect()
    } else {
        content.split('\n').collect()
    };

    let mut in_dep_section = false;
    let mut brace_depth = 0;
    let mut updated_lines: Vec<String> = Vec::with_capacity(lines.len());

    let dep_keys = [
        "\"dependencies\"",
        "\"devDependencies\"",
        "\"optionalDependencies\"",
        "\"peerDependencies\"",
    ];

    for line in lines {
        let trimmed = line.trim();

        if !in_dep_section {
            if dep_keys.iter().any(|k| trimmed.starts_with(k)) {
                in_dep_section = true;
                let opens = line.chars().filter(|&c| c == '{').count();
                let closes = line.chars().filter(|&c| c == '}').count();
                brace_depth = opens.saturating_sub(closes);
                if brace_depth == 0 && opens > 0 {
                    in_dep_section = false;
                }
                updated_lines.push(line.to_string());
                continue;
            }
            updated_lines.push(line.to_string());
        } else {
            let opens = line.chars().filter(|&c| c == '{').count();
            let closes = line.chars().filter(|&c| c == '}').count();
            brace_depth += opens;
            brace_depth = brace_depth.saturating_sub(closes);

            let mut modified_line = line.to_string();
            for (pkg_name, new_range) in updates {
                let key_str = format!("\"{pkg_name}\"");
                if let Some(pos) = modified_line.find(&key_str) {
                    if let Some(colon_pos) = modified_line[pos..].find(':') {
                        let actual_colon = pos + colon_pos;
                        if let Some(first_quote) = modified_line[actual_colon..].find('"') {
                            let val_start = actual_colon + first_quote + 1;
                            if let Some(second_quote) = modified_line[val_start..].find('"') {
                                let val_end = val_start + second_quote;
                                let mut new_l = modified_line[..val_start].to_string();
                                new_l.push_str(new_range);
                                new_l.push_str(&modified_line[val_end..]);
                                modified_line = new_l;
                                break;
                            }
                        }
                    }
                }
            }

            if brace_depth == 0 {
                in_dep_section = false;
            }
            updated_lines.push(modified_line);
        }
    }

    let joiner = if has_crlf { "\r\n" } else { "\n" };
    updated_lines.join(joiner)
}

/// The package name an `audit fix` target names (`a@1`, `node_modules/x/node_modules/a@1`).
fn audit_fix_target_name(target: &str) -> String {
    let spec = target.rsplit("node_modules/").next().unwrap_or(target);
    match spec.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => spec[..at + 1].to_string(),
        None => spec.to_string(),
    }
}

async fn run_audit_fix(
    project_dir: &Path,
    registry: Option<String>,
    dry_run: bool,
    force: bool,
    json: bool,
    audit_level: &str,
    package_lock_only: bool,
    omit: &[String],
    include: &[String],
    legacy_peer_deps: bool,
    strict_peer_deps: bool,
    install_strategy: Option<&str>,
) -> anyhow::Result<()> {
    let manifest_path = project_dir.join("package.json");
    if !manifest_path.exists() {
        return Err(anyhow::anyhow!(
            "npm error code ENOENT\nnpm error package.json not found"
        ));
    }
    let (lock_path, _is_shrinkwrap) = rnpm_install::resolve_lockfile_path(project_dir);
    if !lock_path.exists() {
        return Err(anyhow::anyhow!(
            "npm error code ENOLOCK\n\
             npm error This command requires an existing lockfile.\n\
             npm error Try creating one with `rnpm install`."
        ));
    }

    // Run initial audit scan to retrieve list of vulnerability advisories
    let (initial_report, _, advisories) =
        audit::build_audit_report_with_advisories(project_dir, registry.clone()).await?;
    let initial_vulns = initial_report.metadata.vulnerabilities.total;
    if force {
        // arborist's fixVulnerabilities, for each fix outside the declared range.
        let mut warned = std::collections::BTreeSet::new();
        for vuln in initial_report.vulnerabilities.values() {
            let fix = &vuln.fix_available;
            if let (Some(name), Some(version)) = (fix["name"].as_str(), fix["version"].as_str()) {
                if warned.insert(name.to_string()) {
                    let breaking = if fix["isSemVerMajor"] == serde_json::Value::Bool(true) {
                        "a SemVer major change"
                    } else {
                        "outside your stated dependency range"
                    };
                    eprintln!("npm warn audit Updating {name} to {version}, which is {breaking}.");
                }
            }
        }
    }

    let started = std::time::Instant::now();
    let config = rnpm_config::Config::load(Some(project_dir)).unwrap_or_default();
    if initial_vulns == 0 {
        let parsed_lock = rnpm_lockfile::load_and_migrate(&lock_path).ok();
        let (post_report, _) = audit::build_audit_report_with_config_and_lockfile(
            project_dir,
            registry.clone(),
            Some(&config),
            parsed_lock.as_ref(),
        )
        .await?;
        let inventory = if let Some(ref lockfile) = parsed_lock {
            lockfile.packages.keys().filter(|k| !k.is_empty()).count() + 1
        } else {
            let tree = reify_output::snapshot(project_dir);
            tree.keys().filter(|k| !k.is_empty()).count() + 1
        };
        let report = rnpm_install::ReifyReport {
            changes: Vec::new(),
            inventory,
            peer_warnings: Vec::new(),
        };
        let fund = config.get_bool("fund").unwrap_or(true);
        let mut opts =
            reify_output::ReifyOutputOptions::from_config_loaded(&config, json, dry_run, fund);
        opts.audit_command = true;
        let funding = if fund && !dry_run {
            audit::count_funding_packages_with_lockfile(project_dir, parsed_lock.as_ref())
        } else {
            0
        };
        if !opts.silent {
            reify_output::print(
                project_dir,
                &report,
                Some(&post_report),
                funding,
                &opts,
                started.elapsed(),
            )?;
        }
        return audit::check_report_threshold(&post_report, audit_level);
    }

    // Parse package.json to identify declared dependency ranges
    let manifest_content = std::fs::read_to_string(&manifest_path)?;
    let manifest_val: serde_json::Value = serde_json::from_str(&manifest_content)?;

    let mut declared_direct: BTreeMap<String, String> = BTreeMap::new();
    for sec_name in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(sec) = manifest_val.get(sec_name).and_then(|s| s.as_object()) {
            for (k, v) in sec {
                if let Some(s) = v.as_str() {
                    declared_direct.insert(k.clone(), s.to_string());
                }
            }
        }
    }

    // Group advisories by package name
    let mut advs_by_pkg: BTreeMap<String, Vec<&audit::AuditAdvisory>> = BTreeMap::new();
    for adv in &advisories {
        advs_by_pkg.entry(adv.name.clone()).or_default().push(adv);
    }

    let lockfile_raw = std::fs::read_to_string(&lock_path)?;
    let existing_lockfile = rnpm_lockfile::parse_and_migrate(&lockfile_raw)?;

    let mut targets_to_update: Vec<String> = Vec::new();
    let mut packages_to_upgrade: BTreeMap<String, (rnpm_core::semver::Version, String)> =
        BTreeMap::new();
    let mut packages_needing_force = 0usize;
    let mut manifest_updates: Vec<(String, String)> = Vec::new();

    for (pkg_name, pkg_advs) in &advs_by_pkg {
        let mut old_ver_str = String::new();
        for adv in pkg_advs {
            if old_ver_str.is_empty() {
                old_ver_str = adv.installed_version.clone();
            }
        }
        let _installed_ver = rnpm_core::semver::Version::parse(&old_ver_str)
            .unwrap_or_else(|_| rnpm_core::semver::Version::new(0, 0, 0));

        let mut in_range_candidates: Vec<rnpm_core::semver::Version> = Vec::new();
        let mut out_of_range_candidates: Vec<rnpm_core::semver::Version> = Vec::new();

        // 1. Direct dependency in package.json
        if let Some(declared_range_str) = declared_direct.get(pkg_name) {
            let declared_range_opt = rnpm_core::semver::Range::parse(declared_range_str).ok();
            for adv in pkg_advs {
                if let Some(target) = audit::resolve_target_patched_version(
                    adv.patched_versions.as_deref(),
                    &adv.vulnerable_versions,
                ) {
                    if let Some(ref r) = declared_range_opt {
                        if r.satisfies(&target) {
                            in_range_candidates.push(target);
                        } else {
                            out_of_range_candidates.push(target);
                        }
                    } else {
                        out_of_range_candidates.push(target);
                    }
                }
            }

            if let Some(best_in_range) = in_range_candidates.into_iter().max() {
                packages_to_upgrade.insert(pkg_name.clone(), (best_in_range, old_ver_str.clone()));
                targets_to_update.push(pkg_name.clone());
            } else if force {
                if let Some(best_out_of_range) = out_of_range_candidates.into_iter().max() {
                    let target_ver = best_out_of_range;
                    packages_to_upgrade
                        .insert(pkg_name.clone(), (target_ver.clone(), old_ver_str.clone()));
                    let new_range = format!("^{target_ver}");
                    manifest_updates.push((pkg_name.clone(), new_range));
                    targets_to_update.push(format!("{pkg_name}@^{target_ver}"));
                } else {
                    packages_needing_force += 1;
                }
            } else {
                packages_needing_force += 1;
            }
        } else {
            // 2. Transitive dependency: evaluate each vulnerable node_path against its enclosing parent package
            let mut any_fixed = false;
            for adv in pkg_advs {
                let parent_loc = if let Some(idx) = adv.node_path.rfind("/node_modules/") {
                    &adv.node_path[..idx]
                } else {
                    ""
                };

                let parent_range_opt = if parent_loc.is_empty() {
                    declared_direct
                        .get(pkg_name)
                        .and_then(|r| rnpm_core::semver::Range::parse(r).ok())
                } else {
                    existing_lockfile.packages.get(parent_loc).and_then(|p| {
                        let empty = BTreeMap::new();
                        let deps = p.dependencies.as_ref().unwrap_or(&empty);
                        deps.get(pkg_name)
                            .or_else(|| {
                                p.optional_dependencies
                                    .as_ref()
                                    .unwrap_or(&empty)
                                    .get(pkg_name)
                            })
                            .and_then(|r| rnpm_core::semver::Range::parse(r).ok())
                    })
                };

                let cur_ver = rnpm_core::semver::Version::parse(&adv.installed_version)
                    .unwrap_or_else(|_| rnpm_core::semver::Version::new(0, 0, 0));

                if let Some(target) = audit::resolve_target_patched_version(
                    adv.patched_versions.as_deref(),
                    &adv.vulnerable_versions,
                ) {
                    let parent_allows = parent_range_opt
                        .as_ref()
                        .map(|r| r.satisfies(&target))
                        .unwrap_or(false);

                    if parent_allows && target > cur_ver {
                        packages_to_upgrade.insert(
                            pkg_name.clone(),
                            (target.clone(), adv.installed_version.clone()),
                        );
                        targets_to_update.push(format!("{}@{}", adv.node_path, target));
                        any_fixed = true;
                    }
                }
            }

            if !any_fixed {
                packages_needing_force += 1;
            }
        }
    }

    // Under --force, bump top-level dependents as Arborist's fixVulnerabilities does.
    if force {
        let mut top_force_fixes: BTreeMap<String, rnpm_core::semver::Version> = BTreeMap::new();
        for vuln in initial_report.vulnerabilities.values() {
            let fix = &vuln.fix_available;
            if let (Some(fix_name), Some(fix_version)) =
                (fix["name"].as_str(), fix["version"].as_str())
            {
                if let Ok(ver) = rnpm_core::semver::Version::parse(fix_version) {
                    top_force_fixes
                        .entry(fix_name.to_string())
                        .and_modify(|existing| {
                            if ver > *existing {
                                *existing = ver.clone();
                            }
                        })
                        .or_insert(ver);
                }
            }
        }
        for (fix_name, fix_ver) in top_force_fixes {
            let new_range = format!("^{fix_ver}");
            if !manifest_updates.iter().any(|(n, _)| n == &fix_name) {
                manifest_updates.push((fix_name.clone(), new_range.clone()));
            }
            let target_spec = format!("{fix_name}@{new_range}");
            if !targets_to_update.contains(&target_spec) {
                targets_to_update.push(target_spec);
            }
        }
    }

    // 2. Perform real package resolution, tarball extraction, and lockfile updates via Installer!
    let effective_package_lock_only =
        package_lock_only || config.get_bool("package-lock-only").unwrap_or(false);
    let effective_legacy_peer_deps =
        legacy_peer_deps || config.get_bool("legacy-peer-deps").unwrap_or(false);
    let effective_strict_peer_deps =
        strict_peer_deps || config.get_bool("strict-peer-deps").unwrap_or(false);
    let strategy_str = install_strategy
        .or_else(|| config.get("install-strategy"))
        .or_else(|| config.get("install_strategy"))
        .unwrap_or("hoisted");
    let effective_strategy = strategy_str
        .parse::<rnpm_install::InstallStrategy>()
        .unwrap_or_else(|_| {
            eprintln!(
                "npm warn invalid config install-strategy={} set in command line options",
                strategy_str
            );
            eprintln!(
                "npm warn invalid config Must be one of: hoisted, nested, shallow, linked"
            );
            rnpm_install::InstallStrategy::Hoisted
        });
    let mut effective_omit = omit.to_vec();
    if effective_omit.is_empty() {
        if let Some(config_omit) = config.get("omit") {
            effective_omit.push(config_omit.to_string());
        }
    }
    let mut effective_include = include.to_vec();
    if effective_include.is_empty() {
        if let Some(config_include) = config.get("include") {
            effective_include.push(config_include.to_string());
        }
    }
    let (omit_dev, omit_optional, omit_peer) =
        parse_omit_and_include_options(&effective_omit, &effective_include);

    let options = InstallOptions {
        project_dir: project_dir.to_path_buf(),
        init_cwd: std::env::current_dir().ok(),
        registry_url: registry.clone(),
        ignore_scripts: config.get_bool("ignore-scripts").unwrap_or(false),
        foreground_scripts: config.get_bool("foreground-scripts").unwrap_or(false),
        strict_sandbox: config.get_bool("strict-sandbox").unwrap_or(false),
        package_lock_only: effective_package_lock_only,
        omit_dev,
        omit_optional,
        omit_peer,
        legacy_peer_deps: effective_legacy_peer_deps,
        strict_peer_deps: effective_strict_peer_deps,
        install_strategy: effective_strategy,
        dry_run,
        ..Default::default()
    };

    let mut vulnerability_constraints: std::collections::HashMap<
        String,
        Vec<rnpm_core::semver::Range>,
    > = std::collections::HashMap::new();
    for (pkg_name, pkg_advs) in &advs_by_pkg {
        for adv in pkg_advs {
            if let Ok(r) = rnpm_core::semver::Range::parse(&adv.vulnerable_versions) {
                vulnerability_constraints
                    .entry(pkg_name.clone())
                    .or_default()
                    .push(r);
            }
        }
    }

    let mut options = options;
    if !manifest_updates.is_empty() {
        options.packages = manifest_updates
            .iter()
            .map(|(n, r)| format!("{n}@{r}"))
            .collect();
        options.skip_manifest_save = true;
    }
    options.unlocked_packages = targets_to_update
        .iter()
        .map(|t| audit_fix_target_name(t))
        .chain(vulnerability_constraints.keys().cloned())
        // arborist re-resolves every vulnerable node, including the
        // dependents that are vulnerable only through a dependency.
        .chain(initial_report.vulnerabilities.keys().cloned())
        .collect();
    options.vulnerability_constraints = vulnerability_constraints;
    let mut installer = Installer::new(options)?;
    let summary = installer.install().await?;
    let _ = packages_needing_force;

    // Safely update package.json only after a successful install!
    if !manifest_updates.is_empty() && !dry_run {
        let content = std::fs::read_to_string(&manifest_path)?;
        let new_content = update_manifest_dependencies(&content, &manifest_updates);
        std::fs::write(&manifest_path, new_content)?;
    }

    // npm reifies, then prints the detailed audit report of the new tree.
    let mut report = summary.reify.unwrap_or_default();
    let parsed_lock = if !dry_run && (report.inventory == 0 || config.get_bool("fund").unwrap_or(true))
    {
        rnpm_lockfile::load_and_migrate(&lock_path).ok()
    } else {
        None
    };
    if report.inventory == 0 {
        if let Some(ref lockfile) = parsed_lock {
            report.inventory = lockfile.packages.keys().filter(|k| !k.is_empty()).count() + 1;
        }
    }
    let post_report = if dry_run {
        // A dry run prints the old tree's report as building the ideal tree
        // left it.
        let mut post = initial_report;
        if let Some(ideal) = installer.dry_run_ideal() {
            audit_dry_run::apply(&mut post, &existing_lockfile, ideal);
        }
        post
    } else {
        audit::build_audit_report_with_config_and_lockfile(
            project_dir,
            registry,
            Some(&config),
            parsed_lock.as_ref(),
        )
        .await
        .map(|(r, _)| r)
        .unwrap_or(initial_report)
    };
    let fund = config.get_bool("fund").unwrap_or(true);
    let mut opts = reify_output::ReifyOutputOptions::from_config_loaded(&config, json, dry_run, fund);
    opts.audit_command = true;
    let funding = if fund && !dry_run {
        audit::count_funding_packages_with_lockfile(project_dir, parsed_lock.as_ref())
    } else {
        0
    };
    if !opts.silent {
        reify_output::print(
            project_dir,
            &report,
            Some(&post_report),
            funding,
            &opts,
            started.elapsed(),
        )?;
    }
    audit::check_report_threshold(&post_report, audit_level)
}

fn should_cleanup_trash(cmd: &Commands) -> bool {
    match cmd {
        Commands::Prune { dry_run, .. } if *dry_run => false,
        Commands::Dedupe { dry_run, .. } if *dry_run => false,
        Commands::Fix { dry_run, .. } if *dry_run => false,
        Commands::Update { .. }
        | Commands::Uninstall { .. }
        | Commands::Prune { .. }
        | Commands::Dedupe { .. }
        | Commands::InstallCiTest { .. }
        | Commands::InstallTest { .. }
        | Commands::InstallScripts { .. }
        | Commands::Fix { .. } => true,
        Commands::Cache {
            action:
                CacheAction::Clean { .. }
                | CacheAction::Npx {
                    action: CacheNpxAction::Rm { .. },
                    ..
                },
            ..
        } => true,
        _ => false,
    }
}

/// The devEngines gate for `run`, applied once per process.
fn enforce_run_dev_engines_once_with_config(
    project_dir: &std::path::Path,
    config: &rnpm_config::Config,
) -> anyhow::Result<()> {
    static CHECKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if CHECKED.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return Ok(());
    }
    enforce_dev_engines_with_config(project_dir, config)
}

#[allow(dead_code)]
fn enforce_run_dev_engines_once(project_dir: &std::path::Path) -> anyhow::Result<()> {
    let config = rnpm_config::Config::load(Some(project_dir))?;
    enforce_run_dev_engines_once_with_config(project_dir, &config)
}

/// npm's devEngines gate for the current (non-global) project.
fn enforce_dev_engines_with_config(
    current_dir: &std::path::Path,
    config: &rnpm_config::Config,
) -> anyhow::Result<()> {
    // Arguments after `--` belong to the script, not to npm.
    let argv: Vec<String> = std::env::args().take_while(|a| a != "--").collect();
    let has = |flags: &[&str]| argv.iter().any(|a| flags.contains(&a.as_str()));
    let global =
        has(&["-g", "--global", "--location=global"]) || config.get_bool("global").unwrap_or(false);
    if global {
        return Ok(());
    }
    let force = has(&["-f", "--force"]) || config.get_bool("force").unwrap_or(false);
    let local_prefix = current_dir
        .ancestors()
        .find(|d| d.join("package.json").is_file() || d.join("node_modules").is_dir())
        .unwrap_or(current_dir);
    rnpm_install::policy::check_dev_engines(local_prefix, force)
}

#[allow(dead_code)]
fn enforce_dev_engines(current_dir: &std::path::Path) -> anyhow::Result<()> {
    let config = rnpm_config::Config::load(Some(current_dir))?;
    enforce_dev_engines_with_config(current_dir, &config)
}

/// npm's ArboristCmd subclasses, which set `checkDevEngines` (`run` checks in
/// execute_run_sync).
fn checks_dev_engines(cmd: &Commands) -> bool {
    matches!(
        cmd,
        Commands::Install { .. }
            | Commands::Ci { .. }
            | Commands::InstallTest { .. }
            | Commands::InstallCiTest { .. }
            | Commands::Uninstall { .. }
            | Commands::Update { .. }
            | Commands::Audit { .. }
            | Commands::Prune { .. }
            | Commands::Dedupe { .. }
            | Commands::FindDupes { .. }
            | Commands::Rebuild { .. }
            | Commands::List { .. }
            | Commands::Outdated { .. }
            | Commands::Explain { .. }
            | Commands::Fund { .. }
            | Commands::Link { .. }
            | Commands::Test { .. }
            | Commands::Start { .. }
            | Commands::Stop { .. }
            | Commands::Restart { .. }
    )
}

/// npm's elapsed format: the `ms` package's short form (rounded units).
pub(crate) fn format_duration(d: std::time::Duration) -> String {
    let ms = d.as_millis() as f64;
    let units = [
        (86_400_000.0, "d"),
        (3_600_000.0, "h"),
        (60_000.0, "m"),
        (1_000.0, "s"),
    ];
    for (size, suffix) in units {
        if ms >= size {
            return format!("{}{suffix}", (ms / size).round());
        }
    }
    format!("{ms}ms")
}

fn resolve_command_dir(
    cmd: &Commands,
    inv_cwd: &Path,
    cli_overrides: Option<&std::collections::BTreeMap<String, String>>,
) -> PathBuf {
    match cmd {
        Commands::Install { prefix: Some(_), .. }
        | Commands::Uninstall { prefix: Some(_), .. }
        | Commands::List { prefix: Some(_), .. } => inv_cwd.to_path_buf(),
        Commands::Pkg { prefix, .. } => {
            if prefix == Path::new(".") {
                apply_cli_prefix(inv_cwd.to_path_buf(), cli_overrides)
            } else {
                inv_cwd.to_path_buf()
            }
        }
        _ => apply_cli_prefix(inv_cwd.to_path_buf(), cli_overrides),
    }
}

fn command_prefix_dir(cmd: &Commands, current_dir: &Path) -> PathBuf {
    match cmd {
        Commands::Install { prefix: Some(p), .. }
        | Commands::Uninstall { prefix: Some(p), .. }
        | Commands::List { prefix: Some(p), .. } => {
            if p.is_absolute() {
                p.clone()
            } else {
                current_dir.join(p)
            }
        }
        Commands::Pkg { prefix, .. } => {
            if prefix.is_absolute() {
                prefix.clone()
            } else {
                current_dir.join(prefix)
            }
        }
        _ => current_dir.to_path_buf(),
    }
}

fn prepare_command_execution(
    cmd: &Commands,
    current_dir: &Path,
    config: &rnpm_config::Config,
) -> anyhow::Result<()> {
    if should_cleanup_trash(cmd) {
        let trash_dir = command_prefix_dir(cmd, current_dir);
        rnpm_install::trash::cleanup_leftover_trash(&trash_dir)?;
    }
    if checks_dev_engines(cmd) {
        let dev_engines_dir = command_prefix_dir(cmd, current_dir);
        enforce_dev_engines_with_config(&dev_engines_dir, config)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn resolve_post_install_audit(
    report_dir: &Path,
    registry: Option<String>,
    config: &rnpm_config::Config,
    lockfile: Option<&rnpm_lockfile::LockfileV3>,
) -> Option<audit::AuditReport> {
    audit::build_audit_report_with_config_and_lockfile(
        report_dir,
        registry,
        Some(config),
        lockfile,
    )
    .await
    .ok()
    .map(|(r, _)| r)
}

#[allow(clippy::too_many_arguments)]
fn render_install_or_ci_summary(
    report_dir: &Path,
    summary: &rnpm_install::InstallSummary,
    config: &rnpm_config::Config,
    fund_val: bool,
    dry_run: bool,
    silent: bool,
    json: bool,
    timing_val: bool,
    elapsed: std::time::Duration,
    lock_ref: Option<&rnpm_lockfile::LockfileV3>,
    audit_report: Option<&audit::AuditReport>,
    funding_count: usize,
) -> anyhow::Result<()> {
    let elapsed_str = format_duration(elapsed);
    if let Some(report) = summary.reify.as_ref() {
        let mut out =
            reify_output::ReifyOutputOptions::from_config_loaded(config, json, dry_run, fund_val);
        out.silent |= silent;
        reify_output::print_with_lockfile(
            report_dir,
            report,
            audit_report,
            funding_count,
            &out,
            elapsed,
            lock_ref,
        )?;
    } else if json {
        let json_output = serde_json::json!({
            "add": [],
            "added": summary.packages_installed,
            "audited": 0,
            "change": [],
            "changed": 0,
            "funding": 0,
            "remove": [],
            "removed": 0
        });
        println!("{}", serde_json::to_string_pretty(&json_output)?);
    } else if !silent && dry_run {
        println!(
            "rnpm: dry-run: would install {} package(s)",
            summary.packages_installed
        );
    } else if !dry_run {
        if !silent {
            if summary.packages_installed > 0 {
                let pkg_str = if summary.packages_installed == 1 {
                    "package"
                } else {
                    "packages"
                };
                println!(
                    "\nadded {} {} in {}",
                    summary.packages_installed, pkg_str, elapsed_str
                );
            } else {
                println!("\nup to date in {}", elapsed_str);
            }

            if fund_val && funding_count > 0 {
                println!(
                    "\n{} packages are looking for funding\n  run `npm fund` for details",
                    funding_count
                );
            }
        }

        if let Some(report) = audit_report {
            if config.get("loglevel") != Some("silent") {
                audit::print_concise_audit_summary(report);
            }
        }
    }

    if let Some(ref timing_metrics) = summary.timing {
        if timing_val {
            print!("{}", timing_metrics.format_table());
            print!("{}", timing_metrics.format_counters());
        }
    }
    Ok(())
}

fn funding_hint_from_summary_or_lockfile(
    summary: &rnpm_install::InstallSummary,
    lock_ref: Option<&rnpm_lockfile::LockfileV3>,
) -> Option<usize> {
    summary.funding_count.or_else(|| {
        lock_ref.and_then(|lf| {
            let c = lf
                .packages
                .iter()
                .filter(|(k, p)| !k.is_empty() && p.extra.contains_key("funding"))
                .count();
            (c > 0).then_some(c)
        })
    })
}

fn resolve_funding_count_sync(
    report_dir: &Path,
    summary: &rnpm_install::InstallSummary,
    fund_val: bool,
    dry_run: bool,
    lock_ref: Option<&rnpm_lockfile::LockfileV3>,
) -> usize {
    if !fund_val || dry_run {
        return 0;
    }
    if let Some(c) = funding_hint_from_summary_or_lockfile(summary, lock_ref) {
        return c;
    }
    if lock_ref.is_some() {
        audit::count_funding_packages_in_node_modules(report_dir)
    } else {
        audit::count_funding_packages_with_lockfile(report_dir, None)
    }
}

#[allow(clippy::too_many_arguments)]
async fn finish_install_or_ci_output(
    report_dir: &Path,
    summary: &rnpm_install::InstallSummary,
    config: &rnpm_config::Config,
    registry: Option<String>,
    audit_val: bool,
    fund_val: bool,
    dry_run: bool,
    silent: bool,
    json: bool,
    timing_val: bool,
    elapsed: std::time::Duration,
    preloaded_lockfile: Option<&rnpm_lockfile::LockfileV3>,
    speculative_audit: Option<audit::SpeculativeAuditHandle>,
) -> anyhow::Result<()> {
    let (spec_lock_owned, spec_report) = match speculative_audit {
        Some(handle) => match handle.finish(config).await {
            Some((lf, rep)) => (Some(lf), Some(rep)),
            None => (None, None),
        },
        None => (None, None),
    };

    if summary.reify.is_some() {
        let owned_lock = if preloaded_lockfile.is_none()
            && spec_lock_owned.is_none()
            && !dry_run
            && (audit_val || (fund_val && summary.funding_count.is_none()))
        {
            let (lock_path, _) = rnpm_install::resolve_lockfile_path(report_dir);
            if lock_path.exists() {
                rnpm_lockfile::load_and_migrate_readonly(&lock_path).ok()
            } else {
                None
            }
        } else {
            None
        };
        let lock_ref = preloaded_lockfile
            .or(spec_lock_owned.as_ref())
            .or(owned_lock.as_ref());
        let fund_lock_owned = if fund_val && !dry_run {
            let from_mem = funding_hint_from_summary_or_lockfile(summary, lock_ref);
            Some((from_mem, lock_ref.is_some(), report_dir.to_path_buf()))
        } else {
            None
        };
        let (audit_report, funding) = tokio::join!(
            async {
                if let Some(rep) = spec_report {
                    Some(rep)
                } else if audit_val && !dry_run {
                    resolve_post_install_audit(report_dir, registry, config, lock_ref).await
                } else {
                    None
                }
            },
            async {
                match fund_lock_owned {
                    None => 0,
                    Some((Some(c), _, _)) => c,
                    Some((None, true, dir)) => tokio::task::spawn_blocking(move || {
                        audit::count_funding_packages_in_node_modules(&dir)
                    })
                    .await
                    .unwrap_or(0),
                    Some((None, false, dir)) => tokio::task::spawn_blocking(move || {
                        audit::count_funding_packages_with_lockfile(&dir, None)
                    })
                    .await
                    .unwrap_or(0),
                }
            }
        );
        render_install_or_ci_summary(
            report_dir,
            summary,
            config,
            fund_val,
            dry_run,
            silent,
            json,
            timing_val,
            elapsed,
            lock_ref,
            audit_report.as_ref(),
            funding,
        )
    } else if json || (!silent && dry_run) {
        render_install_or_ci_summary(
            report_dir,
            summary,
            config,
            fund_val,
            dry_run,
            silent,
            json,
            timing_val,
            elapsed,
            preloaded_lockfile.or(spec_lock_owned.as_ref()),
            None,
            0,
        )
    } else if !dry_run {
        let owned_lock = if preloaded_lockfile.is_none()
            && spec_lock_owned.is_none()
            && (audit_val || (!silent && fund_val && summary.funding_count.is_none()))
        {
            let (lock_path, _) = rnpm_install::resolve_lockfile_path(report_dir);
            if lock_path.exists() {
                rnpm_lockfile::load_and_migrate_readonly(&lock_path).ok()
            } else {
                None
            }
        } else {
            None
        };
        let lock_ref = preloaded_lockfile
            .or(spec_lock_owned.as_ref())
            .or(owned_lock.as_ref());
        let fund_lock_owned = if !silent && fund_val {
            let from_mem = funding_hint_from_summary_or_lockfile(summary, lock_ref);
            Some((from_mem, lock_ref.is_some(), report_dir.to_path_buf()))
        } else {
            None
        };
        let (audit_report, funding_count) = tokio::join!(
            async {
                if let Some(rep) = spec_report {
                    Some(rep)
                } else if audit_val {
                    resolve_post_install_audit(report_dir, registry, config, lock_ref).await
                } else {
                    None
                }
            },
            async {
                match fund_lock_owned {
                    None => 0,
                    Some((Some(c), _, _)) => c,
                    Some((None, true, dir)) => tokio::task::spawn_blocking(move || {
                        audit::count_funding_packages_in_node_modules(&dir)
                    })
                    .await
                    .unwrap_or(0),
                    Some((None, false, dir)) => tokio::task::spawn_blocking(move || {
                        audit::count_funding_packages_with_lockfile(&dir, None)
                    })
                    .await
                    .unwrap_or(0),
                }
            }
        );
        render_install_or_ci_summary(
            report_dir,
            summary,
            config,
            fund_val,
            dry_run,
            silent,
            json,
            timing_val,
            elapsed,
            lock_ref,
            audit_report.as_ref(),
            funding_count,
        )
    } else {
        render_install_or_ci_summary(
            report_dir,
            summary,
            config,
            fund_val,
            dry_run,
            silent,
            json,
            timing_val,
            elapsed,
            None,
            None,
            0,
        )
    }
}

struct PreparedInstallExecution {
    report_dir: PathBuf,
    effective_config: rnpm_config::Config,
    registry: Option<String>,
    audit_val: bool,
    fund_val: bool,
    dry_run: bool,
    effective_silent: bool,
    json: bool,
    timing_val: bool,
    start_time: std::time::Instant,
    installer: Installer,
    speculative_audit: Option<audit::SpeculativeAuditHandle>,
}

struct PreparedInstallOptions {
    report_dir: PathBuf,
    effective_config: rnpm_config::Config,
    registry: Option<String>,
    audit_val: bool,
    fund_val: bool,
    dry_run: bool,
    effective_silent: bool,
    json: bool,
    timing_val: bool,
    start_time: std::time::Instant,
    install_offline: bool,
    package_lock_val: bool,
    no_save: bool,
    omit_dev: bool,
    omit_optional: bool,
    omit_peer: bool,
    options: InstallOptions,
}

impl PreparedInstallOptions {
    fn spawn_speculative_audit(&self) -> Option<audit::SpeculativeAuditHandle> {
        if self.options.packages.is_empty()
            && !self.dry_run
            && self.audit_val
            && !self.options.is_global
            && !self.install_offline
            && self.package_lock_val
            && !self.no_save
            && !self.omit_dev
            && !self.omit_optional
            && !self.omit_peer
        {
            audit::spawn_speculative_post_install_audit(
                &self.report_dir,
                self.registry.as_deref(),
                &self.effective_config,
            )
        } else {
            None
        }
    }

    fn into_execution(
        self,
        speculative_audit: Option<audit::SpeculativeAuditHandle>,
    ) -> anyhow::Result<PreparedInstallExecution> {
        let installer = Installer::new(self.options)?;
        Ok(PreparedInstallExecution {
            report_dir: self.report_dir,
            effective_config: self.effective_config,
            registry: self.registry,
            audit_val: self.audit_val,
            fund_val: self.fund_val,
            dry_run: self.dry_run,
            effective_silent: self.effective_silent,
            json: self.json,
            timing_val: self.timing_val,
            start_time: self.start_time,
            installer,
            speculative_audit,
        })
    }
}

fn prepare_install_options(
    cmd: Commands,
    current_dir: &Path,
    config: &rnpm_config::Config,
) -> anyhow::Result<PreparedInstallOptions> {
    let Commands::Install {
        packages,
        registry,
        cache,
        offline,
        force,
        ignore_scripts,
        foreground_scripts,
        strict_sandbox,
        save_dev,
        save_exact,
        save_prefix,
        save_prod,
        save_optional,
        save_peer,
        no_save,
        package_lock_only,
        omit,
        legacy_peer_deps,
        strict_peer_deps,
        global,
        prefix,
        include,
        no_package_lock,
        no_format_package_lock,
        format_package_lock,
        package_lock,
        lockfile_version,
        dry_run,
        os,
        cpu,
        libc,
        no_audit,
        audit,
        no_fund,
        fund,
        workspace_root,
        workspace,
        workspaces,
        timing,
        install_strategy,
        wait_for_trash,
        detached_trash,
        json,
        no_bin_links,
        bin_links,
    } = cmd
    else {
        unreachable!("prepare_install_options requires Commands::Install");
    };

    if json {
        mark_json_mode();
    }
    let mut workspace = workspace;
    let target_dir = if let Some(p) = prefix {
        if p.is_absolute() {
            p
        } else {
            current_dir.join(p)
        }
    } else if global {
        rnpm_config::find_global_prefix()
    } else if let Some(root) = rnpm_config::find_workspace_root(current_dir) {
        if workspace.is_empty() && !workspaces {
            if let Some(member) = rnpm_core::workspace::discover_workspaces(&root)?
                .into_iter()
                .find(|m| m.path == current_dir)
            {
                workspace.push(member.name);
            }
        }
        root
    } else {
        current_dir.to_path_buf()
    };
    let target_config = if !global && target_dir != current_dir {
        Some(rnpm_config::Config::load(Some(&target_dir)).unwrap_or_default())
    } else {
        None
    };
    let effective_config = target_config.unwrap_or_else(|| config.clone());
    let effective_silent =
        config.get("loglevel") == Some("silent") || silent_from_config(&effective_config);

    let timing_val = timing
        || effective_config.get_bool("timing").unwrap_or(false)
        || std::env::var("RNPM_TIMING")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let effective_ignore =
        ignore_scripts || effective_config.get_bool("ignore-scripts").unwrap_or(false);
    let effective_foreground = foreground_scripts
        || effective_config
            .get_bool("foreground-scripts")
            .unwrap_or(false);
    let effective_strict =
        strict_sandbox || effective_config.get_bool("strict-sandbox").unwrap_or(false);

    let strategy_str = install_strategy
        .as_deref()
        .or_else(|| effective_config.get("install-strategy"))
        .or_else(|| effective_config.get("install_strategy"))
        .unwrap_or("hoisted");
    let effective_strategy = strategy_str
        .parse::<rnpm_install::InstallStrategy>()
        .unwrap_or_else(|_| {
            eprintln!(
                "npm warn invalid config install-strategy={} set in command line options",
                strategy_str
            );
            eprintln!(
                "npm warn invalid config Must be one of: hoisted, nested, shallow, linked"
            );
            rnpm_install::InstallStrategy::Hoisted
        });

    let (omit_dev, omit_optional, omit_peer) = parse_omit_and_include_options(&omit, &include);
    let raw_cli_flags_fp = rnpm_install::compute_cli_flags_fingerprint(
        omit_dev,
        omit_optional,
        omit_peer,
        &include,
        ignore_scripts,
        foreground_scripts,
        strict_sandbox,
        legacy_peer_deps,
        strict_peer_deps,
        offline,
        if no_bin_links { Some(false) } else { bin_links },
        install_strategy.as_deref(),
        os.as_deref(),
        cpu.as_deref(),
        libc.as_deref(),
        registry.as_deref(),
        cache.as_deref(),
        package_lock,
        no_package_lock,
        format_package_lock,
        no_format_package_lock,
        lockfile_version,
    );
    let package_lock_val = if no_package_lock || package_lock == Some(false) {
        false
    } else {
        package_lock.unwrap_or(true)
    };
    let format_package_lock_val = if no_format_package_lock || format_package_lock == Some(false) {
        Some(false)
    } else if format_package_lock == Some(true) {
        Some(true)
    } else {
        effective_config.get_bool("format-package-lock")
    };
    let audit_val = if no_audit || audit == Some(false) {
        false
    } else {
        audit.unwrap_or_else(|| effective_config.get_bool("audit").unwrap_or(true))
    };
    let fund_val = if no_fund || fund == Some(false) {
        false
    } else {
        fund.unwrap_or_else(|| effective_config.get_bool("fund").unwrap_or(true))
    };
    let bin_links_val = if no_bin_links || bin_links == Some(false) {
        false
    } else {
        bin_links.unwrap_or_else(|| effective_config.get_bool("bin-links").unwrap_or(true))
    };
    let packages: Vec<String> = if target_dir != current_dir {
        packages
            .into_iter()
            .map(|spec| rebase_local_spec(&spec, current_dir))
            .collect()
    } else {
        packages
    };

    let effective_save_prefix = save_prefix
        .or_else(|| effective_config.get("save-prefix").map(ToString::to_string))
        .or_else(|| effective_config.get("save_prefix").map(ToString::to_string));

    let cli_overrides = rnpm_config::get_process_cli_overrides();
    let ws_in_overrides = cli_overrides
        .as_ref()
        .map(|o| {
            o.get("workspaces")
                .map(|v| v != "false" && v != "0")
                .unwrap_or(false)
                || o.contains_key("workspace")
        })
        .unwrap_or(false);
    if workspaces || !workspace.is_empty() || ws_in_overrides {
        let has_ws =
            if let Ok(content) = std::fs::read_to_string(target_dir.join("package.json")) {
                content.contains("\"workspaces\"")
                    || (content.contains("\\u")
                        && serde_json::from_str::<serde_json::Value>(&content)
                            .ok()
                            .is_some_and(|v| v.get("workspaces").is_some()))
            } else {
                false
            };
        if !has_ws {
            eprintln!(
                "npm error code ENOWORKSPACES\nnpm error No workspaces found in {}",
                target_dir.display()
            );
            std::process::exit(1);
        }
    }

    let report_dir = if global {
        current_dir.to_path_buf()
    } else {
        target_dir.clone()
    };
    let install_config_override = (!global).then(|| effective_config.clone());

    let mut options = InstallOptions {
        project_dir: target_dir,
        init_cwd: std::env::current_dir().ok(),
        is_global: global,
        registry_url: registry.clone(),
        cache_dir: cache,
        offline,
        force,
        ignore_scripts: effective_ignore,
        foreground_scripts: effective_foreground,
        strict_sandbox: effective_strict,
        omit_dev,
        omit_optional,
        omit_peer,
        legacy_peer_deps,
        strict_peer_deps,
        save_dev,
        save_exact: save_exact || effective_config.get_bool("save-exact").unwrap_or(false),
        save_prefix: effective_save_prefix,
        save_prod,
        save_optional,
        save_peer,
        no_save,
        package_lock_only,
        packages,
        include,
        package_lock: package_lock_val,
        no_package_lock,
        format_package_lock: format_package_lock_val,
        dry_run,
        os,
        cpu,
        libc,
        audit: audit_val,
        fund: fund_val,
        workspace_root,
        workspace,
        workspaces,
        lockfile_version: lockfile_version.or_else(|| {
            effective_config
                .get("lockfile-version")
                .and_then(|v| v.parse().ok())
        }),
        timing: timing_val,
        install_strategy: effective_strategy,
        wait_for_trash,
        detached_trash,
        silent: effective_silent,
        bin_links: bin_links_val,
        config_override: install_config_override,
        cli_flags_fingerprint: Some(raw_cli_flags_fp),
        ..Default::default()
    };
    rnpm_install::normalize_install_options_with_config(&mut options, &effective_config)?;

    let start_time = std::time::Instant::now();
    let install_offline = offline || effective_config.get_bool("offline").unwrap_or(false);
    Ok(PreparedInstallOptions {
        report_dir,
        effective_config,
        registry,
        audit_val,
        fund_val,
        dry_run,
        effective_silent,
        json,
        timing_val,
        start_time,
        install_offline,
        package_lock_val,
        no_save,
        omit_dev,
        omit_optional,
        omit_peer,
        options,
    })
}

fn prepare_install_execution(
    cmd: Commands,
    current_dir: &Path,
    config: &rnpm_config::Config,
) -> anyhow::Result<PreparedInstallExecution> {
    let prep_opts = prepare_install_options(cmd, current_dir, config)?;
    let speculative_audit = prep_opts.spawn_speculative_audit();
    prep_opts.into_execution(speculative_audit)
}

fn silent_from_config(config: &rnpm_config::Config) -> bool {
    config.get("loglevel") == Some("silent")
}

async fn finish_prepared_install_with_summary(
    prep: PreparedInstallExecution,
    summary: rnpm_install::InstallSummary,
    speculative_override: Option<audit::SpeculativeAuditHandle>,
) -> anyhow::Result<()> {
    let valid_speculative = speculative_override
        .or(prep.speculative_audit)
        .filter(|h| h.is_lockfile_unchanged());
    finish_install_or_ci_output(
        &prep.report_dir,
        &summary,
        &prep.effective_config,
        prep.registry,
        prep.audit_val,
        prep.fund_val,
        prep.dry_run,
        prep.effective_silent,
        prep.json,
        prep.timing_val,
        prep.start_time.elapsed(),
        prep.installer.last_lockfile(),
        valid_speculative,
    )
    .await
}

async fn run_prepared_install(mut prep: PreparedInstallExecution) -> anyhow::Result<()> {
    let summary = prep.installer.run().await?;
    finish_prepared_install_with_summary(prep, summary, None).await
}

#[allow(dead_code)]
pub(crate) async fn run_cli(cli: Cli, dir: Option<PathBuf>) -> anyhow::Result<()> {
    run_cli_with_config(cli, dir, None).await
}

pub(crate) async fn run_cli_with_config(
    mut cli: Cli,
    dir: Option<PathBuf>,
    loaded_config: Option<rnpm_config::Config>,
) -> anyhow::Result<()> {
    let inv_cwd = match dir {
        Some(d) => d,
        None => std::env::current_dir()?,
    };
    let cli_overrides = rnpm_config::get_process_cli_overrides();
    let current_dir = resolve_command_dir(&cli.command, &inv_cwd, cli_overrides.as_ref());

    let config = match loaded_config {
        Some(c) if should_reuse_ambient_config(&current_dir, &inv_cwd, cli_overrides.as_ref()) => c,
        _ => rnpm_config::Config::load(Some(&current_dir))?,
    };
    let silent = config.get("loglevel") == Some("silent");

    prepare_command_execution(&cli.command, &current_dir, &config)?;
    if let Some(res) = execute_sync_command_inner(&mut cli, &current_dir, &config, false) {
        return res;
    }

    match cli.command {
        cmd @ Commands::Install { .. } => {
            let prep = prepare_install_execution(cmd, &current_dir, &config)?;
            run_prepared_install(prep).await?;
        }
        Commands::Ci {
            registry,
            cache,
            offline,
            force,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            omit,
            legacy_peer_deps,
            strict_peer_deps,
            package_lock_only,
            include,
            no_package_lock,
            no_format_package_lock,
            format_package_lock,
            package_lock,
            lockfile_version,
            dry_run,
            os,
            cpu,
            libc,
            no_audit,
            audit,
            no_fund,
            fund,
            workspace_root,
            workspace,
            workspaces,
            timing,
            install_strategy,
            wait_for_trash,
            detached_trash,
            json,
            no_bin_links,
            bin_links,
        } => {
            if json {
                mark_json_mode();
            }
            let timing_val = timing
                || config.get_bool("timing").unwrap_or(false)
                || std::env::var("RNPM_TIMING")
                    .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
            let effective_ignore =
                ignore_scripts || config.get_bool("ignore-scripts").unwrap_or(false);
            let effective_foreground =
                foreground_scripts || config.get_bool("foreground-scripts").unwrap_or(false);
            let effective_strict =
                strict_sandbox || config.get_bool("strict-sandbox").unwrap_or(false);

            let strategy_str = install_strategy
                .as_deref()
                .or_else(|| config.get("install-strategy"))
                .or_else(|| config.get("install_strategy"))
                .unwrap_or("hoisted");
            let effective_strategy = strategy_str
                .parse::<rnpm_install::InstallStrategy>()
                .unwrap_or_else(|_| {
                    eprintln!(
                        "npm warn invalid config install-strategy={} set in command line options",
                        strategy_str
                    );
                    eprintln!(
                        "npm warn invalid config Must be one of: hoisted, nested, shallow, linked"
                    );
                    rnpm_install::InstallStrategy::Hoisted
                });

            let (omit_dev, omit_optional, omit_peer) =
                parse_omit_and_include_options(&omit, &include);
            let raw_cli_flags_fp = rnpm_install::compute_cli_flags_fingerprint(
                omit_dev,
                omit_optional,
                omit_peer,
                &include,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                legacy_peer_deps,
                strict_peer_deps,
                offline,
                if no_bin_links { Some(false) } else { bin_links },
                install_strategy.as_deref(),
                os.as_deref(),
                cpu.as_deref(),
                libc.as_deref(),
                registry.as_deref(),
                cache.as_deref(),
                package_lock,
                no_package_lock,
                format_package_lock,
                no_format_package_lock,
                lockfile_version,
            );
            let package_lock_val = if no_package_lock || package_lock == Some(false) {
                false
            } else {
                package_lock.unwrap_or(true)
            };
            let format_package_lock_val =
                if no_format_package_lock || format_package_lock == Some(false) {
                    Some(false)
                } else if format_package_lock == Some(true) {
                    Some(true)
                } else {
                    config.get_bool("format-package-lock")
                };
            let audit_val = if no_audit || audit == Some(false) {
                false
            } else {
                audit.unwrap_or_else(|| config.get_bool("audit").unwrap_or(true))
            };
            let fund_val = if no_fund || fund == Some(false) {
                false
            } else {
                fund.unwrap_or_else(|| config.get_bool("fund").unwrap_or(true))
            };
            let bin_links_val = if no_bin_links || bin_links == Some(false) {
                false
            } else {
                bin_links.unwrap_or_else(|| config.get_bool("bin-links").unwrap_or(true))
            };
            let ci_config_override = Some(config.clone());
            let options = InstallOptions {
                project_dir: current_dir.clone(),
                init_cwd: std::env::current_dir().ok(),
                registry_url: registry.clone(),
                cache_dir: cache,
                offline,
                force,
                ignore_scripts: effective_ignore,
                foreground_scripts: effective_foreground,
                strict_sandbox: effective_strict,
                omit_dev,
                omit_optional,
                omit_peer,
                legacy_peer_deps,
                strict_peer_deps,
                package_lock_only,
                include,
                package_lock: package_lock_val,
                no_package_lock,
                format_package_lock: format_package_lock_val,
                dry_run,
                os,
                cpu,
                libc,
                audit: audit_val,
                fund: fund_val,
                workspace_root,
                workspace,
                workspaces,
                lockfile_version: lockfile_version.or_else(|| {
                    config
                        .get("lockfile-version")
                        .and_then(|v| v.parse().ok())
                }),
                timing: timing_val,
                install_strategy: effective_strategy,
                wait_for_trash,
                detached_trash,
                bin_links: bin_links_val,
                config_override: ci_config_override,
                cli_flags_fingerprint: Some(raw_cli_flags_fp),
                ..Default::default()
            };

            let start_time = std::time::Instant::now();
            let ci_offline = offline || config.get_bool("offline").unwrap_or(false);
            let speculative_audit = if !dry_run
                && audit_val
                && !ci_offline
                && !omit_dev
                && !omit_optional
                && !omit_peer
            {
                audit::spawn_speculative_post_install_audit(
                    &current_dir,
                    registry.as_deref(),
                    &config,
                )
            } else {
                None
            };
            let mut installer = Installer::new(options)?;
            let summary = installer.run_ci().await?;
            finish_install_or_ci_output(
                &current_dir,
                &summary,
                &config,
                registry,
                audit_val,
                fund_val,
                dry_run,
                silent,
                json,
                timing_val,
                start_time.elapsed(),
                installer.last_lockfile(),
                speculative_audit,
            )
            .await?;
        }
        Commands::Test { .. }
        | Commands::Start { .. }
        | Commands::Restart { .. }
        | Commands::Stop { .. }
        | Commands::Run { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::Exec {
            call,
            package,
            args,
            yes,
            no_yes,
            packages,
            registry,
            cache,
            offline,
            workspace,
            workspaces,
            workspace_root,
        } => {
            let has_ws = workspaces || !workspace.is_empty();
            let targets: Vec<PathBuf> = if has_ws {
                let members = select_workspace_members(&current_dir, &workspace, workspace_root)?;
                members.into_iter().map(|m| m.path).collect()
            } else {
                vec![current_dir.clone()]
            };

            for target_dir in targets {
                let consent = resolve_npx_consent(&target_dir, yes, no_yes);
                if let Some(cmd_str) = &call {
                    let full_cmd = if args.is_empty() {
                        cmd_str.clone()
                    } else {
                        let formatted_args: Vec<String> = args
                            .iter()
                            .map(|a| {
                                if a.contains(' ') || a.contains('\t') || a.contains('"') {
                                    format!("\"{}\"", a.replace('"', "\\\""))
                                } else {
                                    a.clone()
                                }
                            })
                            .collect();
                        format!("{cmd_str} {}", formatted_args.join(" "))
                    };
                    let manifest =
                        Manifest::from_file(target_dir.join("package.json")).unwrap_or_default();
                    let mut ctx = LifecycleContext::new(
                        &target_dir,
                        &target_dir,
                        manifest.name.as_deref().unwrap_or(""),
                        "npx",
                        &full_cmd,
                    );
                    ctx.package_version = manifest.version;
                    ctx.extra_env = lifecycle_config_env(&target_dir);
                    ctx.extra_env.insert("npm_command".into(), "exec".into());
                    // `exec --package=x -c cmd`: install the packages into an
                    // npx environment and put its bins first on PATH.
                    if !packages.is_empty() {
                        let env_dir = ensure_npx_environment(
                            &target_dir,
                            &packages,
                            registry.clone(),
                            cache.clone(),
                            offline,
                            consent,
                        )
                        .await?;
                        let bin = env_dir.join("node_modules").join(".bin");
                        let mut paths = vec![bin];
                        if let Some(existing) = std::env::var_os("PATH") {
                            paths.extend(std::env::split_paths(&existing));
                        }
                        if let Ok(joined) = std::env::join_paths(paths) {
                            std::env::set_var("PATH", joined);
                        }
                    }
                    let status = execute_lifecycle_script(&ctx)?;
                    if !status.success() {
                        let code = rnpm_lifecycle::extract_exit_status_code(&status);
                        return Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
                            exit_code: code,
                            message: format!("Process exited with status code: {}", code),
                        }));
                    }
                } else {
                    let (target_command, target_args) = if package.is_empty() {
                        if !args.is_empty() {
                            (args[0].clone(), args[1..].to_vec())
                        } else if packages.len() == 1 {
                            (packages[0].clone(), vec![])
                        } else {
                            (String::new(), vec![])
                        }
                    } else {
                        (package.clone(), args.clone())
                    };
                    execute_exec_with_config(
                        &target_dir,
                        &target_command,
                        &packages,
                        &target_args,
                        registry.clone(),
                        cache.clone(),
                        offline,
                        false,
                        consent,
                        Some(&config),
                    )
                    .await?;
                }
            }
        }
        Commands::Init {
            initializer,
            args,
            yes,
            scope,
            registry,
            cache,
            offline,
            workspace,
            workspaces,
            workspace_root,
        } => {
            let init_args = commands::init::InitCommandArgs {
                initializer,
                args,
                yes,
                scope,
                registry,
                cache,
                offline,
                workspace,
                workspaces,
                workspace_root,
            };
            commands::init::run(init_args, current_dir).await?;
        }
        Commands::Pack {
            target,
            dry_run,
            json,
            pack_destination,
            ignore_scripts,
            foreground_scripts,
        } => {
            let args = commands::pack::PackCommandArgs {
                target,
                dry_run,
                json,
                pack_destination,
                ignore_scripts,
                foreground_scripts,
            };
            commands::pack::run(args, current_dir).await?;
        }
        Commands::Uninstall {
            packages,
            save_dev,
            save_optional,
            save_prod,
            save_peer,
            global,
            prefix,
            workspace,
            workspaces,
            workspace_root,
            json,
            ..
        } => {
            if packages.is_empty() {
                return Err(anyhow::anyhow!(
                    "npm error code EUSAGE\nnpm error Must provide a package name to remove"
                ));
            }
            let is_global = global || prefix.is_some();
            let target_dir = if let Some(p) = prefix {
                if p.is_absolute() {
                    p
                } else {
                    current_dir.join(p)
                }
            } else if global {
                rnpm_config::find_global_prefix()
            } else {
                current_dir.clone()
            };
            let before = (!is_global).then(|| reify_output::snapshot(&target_dir));
            let report_dir = target_dir.clone();
            let options = InstallOptions {
                project_dir: target_dir,
                init_cwd: std::env::current_dir().ok(),
                is_global,
                config_override: (!is_global && report_dir == current_dir)
                    .then(|| config.clone()),
                ..Default::default()
            };
            let start_time = std::time::Instant::now();
            let installer = Installer::new(options)?;
            let uninstall_options = UninstallOptions {
                packages,
                save_dev,
                save_optional,
                save_prod,
                save_peer,
                is_global,
                workspace,
                workspaces,
                workspace_root,
            };
            let summary = installer.uninstall(&uninstall_options)?;
            let mut all_removed = std::collections::HashSet::new();
            for pkg in &summary.removed_packages {
                all_removed.insert(pkg.clone());
            }
            for pruned in &summary.pruned_dependencies {
                let name = pruned.rsplit("node_modules/").next().unwrap_or(pruned);
                all_removed.insert(name.to_string());
            }
            let total_removed = all_removed.len();
            let elapsed_str = format_duration(start_time.elapsed());

            if let Some(before) = before {
                let report =
                    reify_output::report_between(&before, &reify_output::snapshot(&report_dir));
                reify_output::finish_with_config(
                    &report_dir,
                    &report,
                    json,
                    false,
                    silent,
                    start_time.elapsed(),
                    if report_dir == current_dir {
                        Some(&config)
                    } else {
                        None
                    },
                )
                .await?;
            } else if json {
                let json_output = serde_json::json!({
                    "add": [],
                    "added": 0,
                    "audited": 0,
                    "change": [],
                    "changed": 0,
                    "funding": 0,
                    "remove": [],
                    "removed": total_removed
                });
                println!("{}", serde_json::to_string_pretty(&json_output)?);
            } else if !silent {
                if total_removed > 0 {
                    let pkg_str = if total_removed == 1 {
                        "package"
                    } else {
                        "packages"
                    };
                    println!("\nremoved {} {} in {}", total_removed, pkg_str, elapsed_str);
                } else {
                    println!("\nup to date in {}", elapsed_str);
                }
            }
        }
        Commands::Update {
            packages,
            registry,
            cache,
            offline,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            legacy_peer_deps,
            strict_peer_deps,
            workspace_root,
            workspace,
            workspaces,
            json,
            no_bin_links,
            bin_links,
            ..
        } => {
            let opts = commands::update::UpdateOptions {
                packages,
                registry,
                cache,
                offline,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                legacy_peer_deps,
                strict_peer_deps,
                silent,
                json,
                no_bin_links,
                bin_links,
                workspace_root,
                workspace,
                workspaces,
            };
            commands::update::run_with_config(opts, current_dir, Some(&config)).await?;
        }
        Commands::Prune {
            omit,
            include,
            production,
            dry_run,
            workspace_root,
            workspace,
            workspaces,
            json,
        } => {
            let args = commands::prune::PruneCommandArgs {
                omit,
                include,
                production,
                dry_run,
                json,
                silent,
                workspace_root,
                workspace,
                workspaces,
            };
            commands::prune::run_with_config(args, current_dir, Some(&config)).await?;
        }
        Commands::Dedupe {
            packages, dry_run, ..
        } => {
            commands::dedupe::run_dedupe_with_config(packages, dry_run, current_dir, Some(&config))
                .await?;
        }
        Commands::FindDupes { packages } => {
            commands::dedupe::run_dedupe_with_config(packages, true, current_dir, Some(&config))
                .await?;
        }
        Commands::Rebuild {
            packages,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
        } => {
            let opts = commands::rebuild::RebuildOptions {
                packages,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
            };
            commands::rebuild::run(opts, current_dir).await?;
        }
        Commands::Pkg { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::Audit {
            action,
            registry,
            json,
            audit_level,
            dry_run,
            force,
            package_lock_only,
            omit,
            include,
            legacy_peer_deps,
            strict_peer_deps,
            install_strategy,
        } => {
            if action.as_deref() == Some("fix") {
                run_audit_fix(
                    &current_dir,
                    registry,
                    dry_run,
                    force,
                    json,
                    &audit_level,
                    package_lock_only,
                    &omit,
                    &include,
                    legacy_peer_deps,
                    strict_peer_deps,
                    install_strategy.as_deref(),
                )
                .await?;
            } else if action.as_deref() == Some("signatures") {
                audit_signatures::run(&current_dir, json).await?;
            } else {
                audit::run_audit_with_config(
                    &current_dir,
                    registry,
                    json,
                    &audit_level,
                    Some(&config),
                )
                .await?;
            }
        }
        Commands::Cache { action, cache } => {
            commands::cache::run(action, cache, current_dir).await?;
        }
        Commands::Diff {
            specs,
            diff_specs,
            diff_name_only,
            diff_unified,
            diff_ignore_all_space,
            diff_no_prefix,
            diff_src_prefix,
            diff_dst_prefix,
            registry,
            cache: _,
        } => {
            let options = diff::DiffOptions {
                name_only: diff_name_only,
                unified: diff_unified,
                ignore_all_space: diff_ignore_all_space,
                no_prefix: diff_no_prefix,
                src_prefix: diff_src_prefix,
                dst_prefix: diff_dst_prefix,
            };
            diff::run_diff(&current_dir, specs, diff_specs, options, registry).await?;
        }
        Commands::Sbom {
            sbom_format,
            sbom_type,
            package_lock_only,
            omit,
        } => {
            commands::sbom::run(
                commands::sbom::SbomCommandArgs {
                    sbom_format,
                    sbom_type,
                    package_lock_only,
                    omit,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Version {
            newversion,
            preid,
            message,
            allow_same_version,
            no_git_tag_version,
            no_commit_hooks,
            sign_git_tag,
            force,
            ignore_scripts,
            json,
            workspace,
            workspaces,
            include_workspace_root,
        } => {
            let args = commands::version::VersionCommandArgs {
                newversion,
                preid,
                message,
                allow_same_version,
                no_git_tag_version,
                no_commit_hooks,
                sign_git_tag,
                force,
                ignore_scripts,
                json,
                workspace,
                workspaces,
                include_workspace_root,
            };
            commands::version::run(args, current_dir).await?;
        }
        Commands::List { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::Outdated {
            packages,
            all,
            json,
            long,
            parseable,
            registry,
            global,
            workspace,
            workspaces,
            include_workspace_root,
        } => {
            let target_dir = if global {
                let prefix = rnpm_config::find_global_prefix();
                if cfg!(windows) {
                    prefix
                } else {
                    prefix.join("lib")
                }
            } else {
                current_dir
            };
            let opts = outdated::OutdatedOptions {
                packages,
                all,
                json,
                long,
                parseable,
                registry,
                global,
                workspace,
                workspaces,
                include_workspace_root,
            };
            commands::outdated::run(opts, target_dir).await?;
        }
        Commands::View {
            args,
            json,
            registry,
        } => {
            commands::view::run(args, json, registry, current_dir).await?;
        }
        Commands::Query {
            selector,
            package_lock_only,
            registry,
            expect_results,
            expect_result_count,
        } => {
            commands::query::run(
                selector,
                package_lock_only,
                registry,
                expect_results,
                expect_result_count,
                current_dir,
            )
            .await?;
        }
        Commands::Publish {
            target,
            tag,
            access,
            dry_run,
            otp,
            provenance,
            registry,
            ignore_scripts,
            json,
        } => {
            commands::publish::run(
                commands::publish::PublishArgs {
                    target,
                    tag,
                    access,
                    dry_run,
                    otp,
                    provenance,
                    registry,
                    ignore_scripts,
                    json,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Whoami { registry, json } => {
            commands::whoami::run(registry, json, current_dir).await?;
        }
        Commands::Ping { registry, json } => {
            commands::ping::run(registry, json, current_dir).await?;
        }
        Commands::Login {
            registry,
            auth_type,
            scope,
            otp,
        } => {
            commands::login::run(&current_dir, registry, auth_type, scope, otp, false).await?;
        }
        Commands::Adduser {
            registry,
            auth_type,
            scope,
            otp,
        } => {
            commands::login::run(&current_dir, registry, auth_type, scope, otp, true).await?;
        }
        Commands::Logout { registry, scope } => {
            commands::logout::run(&current_dir, registry, scope).await?;
        }
        Commands::Token {
            action,
            registry,
            json,
        } => {
            commands::token::run(action, registry, json, current_dir).await?;
        }
        Commands::ApproveScripts { .. }
        | Commands::DenyScripts { .. }
        | Commands::Completion { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::DistTag {
            args,
            registry,
            json: _,
            otp,
            tag,
        } => commands::dist_tag::run(current_dir, args, registry, otp, tag).await?,
        Commands::Owner {
            action,
            registry,
            json,
            otp,
        } => commands::owner::run(current_dir, action, registry, json, otp).await?,
        Commands::Unpublish {
            package,
            version,
            force,
            dry_run,
            registry,
            otp,
        } => {
            commands::unpublish::run(
                commands::unpublish::UnpublishArgs {
                    package,
                    version,
                    force,
                    dry_run,
                    registry,
                    otp,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Deprecate {
            package,
            message,
            otp,
            registry,
        } => {
            commands::deprecate::run(
                commands::deprecate::DeprecateArgs {
                    package,
                    message,
                    otp,
                    registry,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Undeprecate {
            package,
            version,
            registry,
        } => {
            commands::undeprecate::run(
                commands::undeprecate::UndeprecateArgs {
                    package,
                    version,
                    registry,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Access {
            args,
            registry,
            json,
            otp,
        } => {
            commands::access::run(
                commands::access::AccessArgs {
                    args,
                    registry,
                    json,
                    otp,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Search {
            terms,
            search_limit,
            json,
            parseable,
            no_description,
            registry,
        } => {
            commands::search::run(
                commands::search::SearchArgs {
                    terms,
                    search_limit,
                    json,
                    parseable,
                    no_description,
                    registry,
                },
                current_dir,
            )
            .await?;
        }
        Commands::Stars {
            user,
            json,
            registry,
        } => {
            commands::star::run_stars(user, json, registry, current_dir).await?;
        }
        Commands::Star {
            packages,
            registry,
            otp,
            no_unicode: _,
        } => {
            commands::star::run_star(packages, registry, otp, current_dir).await?;
        }
        Commands::Unstar {
            packages,
            registry,
            otp,
            no_unicode: _,
        } => {
            commands::star::run_unstar(packages, registry, otp, current_dir).await?;
        }
        Commands::Profile {
            action,
            args,
            otp,
            registry,
            json,
            parseable,
        } => {
            commands::profile::run(
                commands::profile::ProfileArgs {
                    action,
                    args,
                    otp,
                    registry,
                    json,
                    parseable,
                },
                &current_dir,
            )
            .await?;
        }
        Commands::Org {
            action,
            args,
            otp,
            registry,
            json,
            parseable,
        } => {
            commands::org::run(
                commands::org::OrgArgs {
                    action,
                    args,
                    otp,
                    registry,
                    json,
                    parseable,
                },
                &current_dir,
            )
            .await?;
        }
        Commands::Team {
            action,
            args,
            otp,
            description,
            registry,
            json,
            parseable,
        } => {
            commands::team::run(
                commands::team::TeamArgs {
                    action,
                    args,
                    otp,
                    description,
                    registry,
                    json,
                    parseable,
                },
                &current_dir,
            )
            .await?;
        }
        Commands::Doctor { action, args, json } => {
            let is_perf = action.as_deref() == Some("perf") || args.iter().any(|a| a == "perf");
            if is_perf {
                doctor::run_doctor_perf(&current_dir, json).await?;
            } else {
                let groups: Vec<String> = action.into_iter().chain(args).collect();
                doctor::run_npm_doctor(&current_dir, &groups).await?;
            }
        }
        Commands::Fund { package, json } => {
            commands::fund::run(&current_dir, package, json).await?;
        }
        Commands::Explain { .. }
        | Commands::Bugs { .. }
        | Commands::Docs { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::Repo { packages, registry } => {
            if packages.is_empty() {
                unreachable!("handled by execute_sync_command_inner");
            }
            let (registry_url, client) = make_registry_client(&current_dir, registry)?;
            for package in packages {
                let local = current_dir
                    .join("node_modules")
                    .join(&package)
                    .join("package.json");
                if let Ok(value) = std::fs::read_to_string(&local)
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .ok_or(())
                {
                    if let Some(repo) = value
                        .get("repository")
                        .and_then(|v| v.get("url"))
                        .and_then(|v| v.as_str())
                        .or_else(|| value.get("repository").and_then(|v| v.as_str()))
                    {
                        print_package_url_with_config(
                            &current_dir,
                            &package,
                            "repo",
                            repo.trim_end_matches(".git"),
                            Some(&config),
                        );
                        continue;
                    }
                }
                let metadata = client.get_package_metadata_full(&package).await?;
                let latest = metadata
                    .dist_tags
                    .get("latest")
                    .and_then(|v| metadata.versions.get(v));
                let repo = latest
                    .and_then(|v| v.extra.get("repository"))
                    .and_then(|v| v.get("url"))
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        latest
                            .and_then(|v| v.extra.get("repository"))
                            .and_then(|v| v.as_str())
                    });
                print_package_url_with_config(
                    &current_dir,
                    &package,
                    "repo",
                    repo.unwrap_or("https://www.npmjs.com/package/")
                        .trim_end_matches(".git"),
                    Some(&config),
                );
                let _ = registry_url;
            }
        }
        Commands::Edit { package, editor } => {
            commands::edit::run(package, editor, current_dir).await?;
        }
        Commands::Explore { .. } | Commands::HelpSearch { .. } => {
            unreachable!("handled by execute_sync_command_inner")
        }
        Commands::Stage {
            action,
            args,
            registry,
            otp,
            json,
        } => {
            commands::stage::run_stage(
                action.as_deref(),
                &args,
                registry,
                otp.as_deref(),
                json,
                &current_dir,
            )
            .await?;
        }
        Commands::InstallCiTest { args } => {
            commands::install_test::run_install_ci_test(args, current_dir).await?;
        }
        Commands::InstallScripts { .. } => unreachable!("handled by execute_sync_command_inner"),
        Commands::InstallTest { args } => {
            commands::install_test::run_install_test(args, current_dir).await?;
        }
        Commands::Shrinkwrap => unreachable!("handled by execute_sync_command_inner"),
        Commands::Fix {
            force,
            registry,
            dry_run,
            package_lock_only,
            omit,
            include,
            legacy_peer_deps,
            strict_peer_deps,
            install_strategy,
        } => {
            run_audit_fix(
                &current_dir,
                registry,
                dry_run,
                force,
                false,
                "low",
                package_lock_only,
                &omit,
                &include,
                legacy_peer_deps,
                strict_peer_deps,
                install_strategy.as_deref(),
            )
            .await?;
        }
        Commands::Trust {
            action,
            args,
            yes,
            registry,
            id,
            otp,
            workflow_file,
            repository,
            environment,
            project,
            org_id,
            project_id,
            pipeline_definition_id,
            vcs_origin,
            context_id,
            allow_publish,
            allow_stage_publish,
            json,
            dry_run,
        } => {
            let Some(action) = action else {
                return Err(commands::stage::usage_error(
                    None,
                    commands::stage::TRUST_USAGE,
                ));
            };
            if action == "list" {
                return commands::stage::run_trust_list(&args, registry, json, &current_dir).await;
            }
            if action == "revoke" {
                return commands::stage::run_trust_revoke(
                    &args,
                    id,
                    registry,
                    otp.as_deref(),
                    dry_run,
                    json,
                    &current_dir,
                )
                .await;
            }
            commands::trust::run(
                commands::trust::CreateArgs {
                    provider: action,
                    package: args.first().cloned(),
                    registry,
                    otp,
                    file: workflow_file,
                    repository,
                    environment,
                    project,
                    org_id,
                    project_id,
                    pipeline_definition_id,
                    vcs_origin,
                    context_ids: context_id,
                    allow_publish,
                    allow_stage_publish,
                    yes,
                    json,
                    dry_run,
                },
                &current_dir,
            )
            .await?;
        }
        Commands::Hook { registry, .. } => {
            let registry_url = if let Some(ref reg_str) = registry {
                Url::parse(reg_str).map_err(|e| {
                    anyhow::anyhow!(
                        "npm error code EINVALIDURL\nnpm error Invalid registry URL '{reg_str}': {e}"
                    )
                })?
            } else {
                config.npmrc.registry.clone()
            };
            let token = config.npmrc.get_auth_token(&registry_url);
            if token.is_none() {
                return Err(anyhow::anyhow!(
                    "npm error code ENEEDAUTH\nnpm error This command requires you to be logged in to {registry_url}\nnpm error You need to authorize this machine using `npm adduser` or `npm login`"
                ));
            }
            return Err(anyhow::anyhow!(
                "npm error code ENOTSUP\nnpm error hook is not supported by the active registry"
            ));
        }
        Commands::Get { .. }
        | Commands::Set { .. }
        | Commands::Config { .. }
        | Commands::Link { .. }
        | Commands::Unlink { .. }
        | Commands::Prefix { .. }
        | Commands::Root { .. }
        | Commands::Bin { .. }
        | Commands::Help { .. } => unreachable!("handled by execute_sync_command_inner"),
    }

    Ok(())
}

fn execute_sync_help_with_config(
    topic: &[String],
    config: Option<&rnpm_config::Config>,
) -> anyhow::Result<()> {
    let topic_str = topic.join("-").to_ascii_lowercase();
    if topic_str == "install-strategy" || topic_str == "install_strategy" {
        print_help_install_strategy();
    } else if topic.is_empty() {
        print!("{}", npm_usage_with_config(config));
    } else {
        let cmd = Cli::command();
        if let Some(sub) = cmd.find_subcommand(&topic[0]) {
            let mut sub = sub.clone();
            sub.print_help()?;
            println!();
        } else {
            let mut cmd = cmd;
            cmd.print_help()?;
            println!();
        }
    }
    Ok(())
}

/// Command list printed by `npm help` (npm's lib/utils/cmd-list.js).
const NPM_COMMANDS: &[&str] = &[
    "access",
    "adduser",
    "approve-scripts",
    "audit",
    "bugs",
    "cache",
    "ci",
    "completion",
    "config",
    "dedupe",
    "deny-scripts",
    "deprecate",
    "diff",
    "dist-tag",
    "docs",
    "doctor",
    "edit",
    "exec",
    "explain",
    "explore",
    "find-dupes",
    "fund",
    "get",
    "help",
    "help-search",
    "init",
    "install",
    "install-ci-test",
    "install-scripts",
    "install-test",
    "link",
    "ll",
    "login",
    "logout",
    "ls",
    "org",
    "outdated",
    "owner",
    "pack",
    "ping",
    "pkg",
    "prefix",
    "profile",
    "prune",
    "publish",
    "query",
    "rebuild",
    "repo",
    "restart",
    "root",
    "run",
    "sbom",
    "search",
    "set",
    "shrinkwrap",
    "stage",
    "star",
    "stars",
    "start",
    "stop",
    "team",
    "test",
    "token",
    "trust",
    "undeprecate",
    "uninstall",
    "unpublish",
    "unstar",
    "update",
    "version",
    "view",
    "whoami",
];

/// Wraps the command list like npm's utils/npm-usage.js for a non-TTY stdout.
fn npm_command_names() -> String {
    const LINE: usize = 60;
    let mut out = vec![String::new()];
    for c in NPM_COMMANDS {
        let last = out.last_mut().expect("non-empty");
        if last.len() + c.len() + 2 < LINE {
            last.push_str(", ");
            last.push_str(c);
        } else {
            last.push(',');
            out.push((*c).to_string());
        }
    }
    let joined = out.join("\n    ");
    format!("\n    {}", &joined[2..])
}

#[allow(dead_code)]
fn npm_usage() -> String {
    npm_usage_with_config(None)
}

fn npm_usage_with_config(config: Option<&rnpm_config::Config>) -> String {
    let userconfig = rnpm_config::find_user_npmrc()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let root = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.display().to_string()))
        .unwrap_or_default();
    let viewer = match config {
        Some(cfg) => cfg.get("viewer").map(str::to_owned),
        None => std::env::current_dir()
            .ok()
            .and_then(|d| rnpm_config::Config::load(Some(&d)).ok())
            .and_then(|c| c.get("viewer").map(str::to_owned)),
    }
    .unwrap_or_else(|| if cfg!(windows) { "browser" } else { "man" }.to_string());
    let browser = if viewer == "browser" {
        " (in a browser)"
    } else {
        ""
    };
    format!(
        "npm <command>

Usage:

npm install        install all the dependencies in your project
npm install <foo>  add the <foo> dependency to your project
npm test           run this project's tests
npm run <foo>      run the script named <foo>
npm <command> -h   quick help on <command>
npm -l             display usage info for all commands
npm help <term>    search for help on <term>{browser}
npm help npm       more involved overview{browser}

All commands:
{}

Specify configs in the ini-formatted file:
    {userconfig}
or on the command line via: npm <command> --key=value

More configuration info: npm help config
Configuration fields: npm help 7 config

npm@{} {root}
",
        npm_command_names(),
        crate::version::NPM_VERSION,
    )
}

fn print_help_install_strategy() {
    println!(
        r#"NAME
    install-strategy - Installation strategy for node_modules layout

SYNOPSIS
    rnpm install --install-strategy=<hoisted|linked|nested>
    rnpm ci --install-strategy=<hoisted|linked|nested>

DESCRIPTION
    Controls the layout strategy used when materializing dependencies in node_modules:

    hoisted (default)
        Standard npm layout where dependencies are hoisted toward the project root
        node_modules directory to deduplicate packages across the dependency tree.

    linked
        High-performance isolated layout utilizing NTFS junctions pointing into a
        global content store (%LOCALAPPDATA%\rnpm\store-v1\linked).

        Each package and dependency set exists once globally:
          %LOCALAPPDATA%\rnpm\store-v1\linked\<name>@<version>-<deps-hash>\node_modules\<name>
        with its own dependencies wired as NTFS directory junctions inside its store entry.

        Project node_modules entries are NTFS junctions (FSCTL_SET_REPARSE_POINT)
        pointing directly into the global store:
          - Zero file writes for linked packages (metadata-only operations)
          - Eliminates Windows Defender scanning overhead on the critical path
          - Seamlessly works cross-volume (e.g., project on D: HDD, store on C: NVMe)
          - Requires no Administrator privileges and no Windows Developer Mode

    nested
        Nested layout where each package places its dependencies directly in its
        own node_modules without hoisting.

TRADE-OFFS (linked strategy)
    Per fifty-mark.md Section 4.6:
    1. Phantom dependencies:
       Packages that rely on undeclared dependencies will fail to resolve. Because
       each package only has access to dependencies explicitly declared in its
       package.json, undeclared transitive dependencies are not visible.
    2. Shared global store mutations:
       Editing files inside node_modules directly will modify the global store copy.
       Workflows that require local code mutations (e.g. patching) should copy
       the package into the project first.
    3. Lifecycle and native addons:
       Native addons (e.g. packages with binding.gyp or install/postinstall scripts
       that compile or mutate the package directory) automatically fall back to
       a per-project copy to prevent modifying the global store.

CONFIGURATION
    Set in .npmrc or project configuration:
        install-strategy=linked"#
    );
}

fn print_package_url_with_config(
    dir: &Path,
    name: &str,
    command: &str,
    url: &str,
    config: Option<&rnpm_config::Config>,
) {
    let browser_disabled = match config {
        Some(cfg) => cfg.get("browser") == Some("false"),
        None => rnpm_config::Config::load(Some(dir))
            .ok()
            .is_some_and(|cfg| cfg.get("browser") == Some("false")),
    };
    if browser_disabled {
        println!("{name} {command} available at the following URL:\n{url}");
    } else {
        println!("{url}");
    }
}

pub(crate) fn use_unicode_with_config(
    dir: &Path,
    config: Option<&rnpm_config::Config>,
) -> bool {
    let configured = match config {
        Some(cfg) => cfg.get_bool("unicode"),
        None => rnpm_config::Config::load(Some(dir))
            .ok()
            .and_then(|cfg| cfg.get_bool("unicode")),
    };
    configured.unwrap_or_else(|| {
        let locale = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .find_map(|key| std::env::var(key).ok().filter(|value| !value.is_empty()))
            .unwrap_or_default()
            .to_ascii_uppercase();
        locale.ends_with("UTF8") || locale.ends_with("UTF-8")
    })
}

pub(crate) fn use_unicode(dir: &Path) -> bool {
    use_unicode_with_config(dir, None)
}

/// True when npm's loglevel resolves to `silent` for this directory.
pub(crate) fn is_loglevel_silent(dir: &Path) -> bool {
    let overrides = rnpm_config::get_process_cli_overrides();
    overrides
        .as_ref()
        .and_then(|o| o.get("loglevel"))
        .map(|s| s == "silent")
        .unwrap_or(false)
        || rnpm_config::Config::load(Some(dir))
            .ok()
            .is_some_and(|c| c.get("loglevel") == Some("silent"))
}

pub(crate) fn is_loglevel_silent_with_config(config: &rnpm_config::Config) -> bool {
    let overrides = rnpm_config::get_process_cli_overrides();
    overrides
        .as_ref()
        .and_then(|o| o.get("loglevel"))
        .map(|s| s == "silent")
        .unwrap_or_else(|| config.get("loglevel") == Some("silent"))
}

pub(crate) fn print_pack_notices(summary: &rnpm_fs::PackSummary) {
    eprintln!("npm notice");
    let unicode = use_unicode(&std::env::current_dir().unwrap_or_default());
    eprintln!(
        "npm notice {} {}@{}",
        if unicode { "\u{1f4e6} " } else { "package:" },
        summary.name,
        summary.version
    );
    eprintln!("npm notice Tarball Contents");
    for file in &summary.files {
        if file.path.starts_with("node_modules/") {
            continue;
        }
        eprintln!(
            "npm notice {} {}",
            format_bytes(file.size, false),
            file.path
        );
    }
    if !summary.bundled.is_empty() {
        eprintln!("npm notice Bundled Dependencies");
        for b in &summary.bundled {
            eprintln!("npm notice {b}");
        }
    }
    eprintln!("npm notice Tarball Details");
    eprintln!("npm notice name: {}", summary.name);
    eprintln!("npm notice version: {}", summary.version);
    eprintln!("npm notice filename: {}", summary.filename);
    eprintln!(
        "npm notice package size: {}",
        format_bytes(summary.package_size, true)
    );
    eprintln!(
        "npm notice unpacked size: {}",
        format_bytes(summary.unpacked_size, true)
    );
    eprintln!("npm notice shasum: {}", summary.shasum);
    let integrity_short = if summary.integrity.len() >= 80 {
        format!(
            "{}[...]{}",
            &summary.integrity[..20],
            &summary.integrity[80..]
        )
    } else {
        summary.integrity.clone()
    };
    eprintln!("npm notice integrity: {}", integrity_short);
    if !summary.bundled.is_empty() {
        eprintln!("npm notice bundled deps: {}", summary.bundled.len());
        eprintln!(
            "npm notice bundled files: {}",
            summary.entry_count.saturating_sub(summary.files.len())
        );
        eprintln!("npm notice own files: {}", summary.files.len());
    }
    eprintln!("npm notice total files: {}", summary.entry_count);
    eprintln!("npm notice");
}

fn format_bytes(bytes: u64, space: bool) -> String {
    let spacer = if space { " " } else { "" };
    if bytes < 1000 {
        format!("{bytes}{spacer}B")
    } else if bytes < 999_950 {
        format!("{:.1}{spacer}kB", bytes as f64 / 1000.0)
    } else if bytes < 999_950_000 {
        format!("{:.1}{spacer}MB", bytes as f64 / 1_000_000.0)
    } else {
        format!("{:.1}{spacer}GB", bytes as f64 / 1_000_000_000.0)
    }
}

fn apply_cli_prefix(
    base: PathBuf,
    cli_overrides: Option<&std::collections::BTreeMap<String, String>>,
) -> PathBuf {
    if let Some(prefix) = cli_overrides
        .and_then(|o| o.get("prefix"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(prefix);
        if p.is_absolute() {
            p
        } else {
            base.join(p)
        }
    } else {
        base
    }
}

fn should_reuse_ambient_config(
    current_dir: &Path,
    inv_cwd: &Path,
    cli_overrides: Option<&std::collections::BTreeMap<String, String>>,
) -> bool {
    if current_dir != inv_cwd {
        return false;
    }
    if let Some(overrides) = cli_overrides {
        if overrides.contains_key("prefix")
            || overrides.contains_key("userconfig")
            || overrides.contains_key("globalconfig")
        {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn execute_run_sync_with_config(
    current_dir: PathBuf,
    script: String,
    args: Vec<String>,
    if_present: bool,
    ignore_scripts: bool,
    foreground_scripts: bool,
    strict_sandbox: bool,
    config: &rnpm_config::Config,
) -> anyhow::Result<()> {
    let manifest_path = current_dir.join("package.json");
    let raw_bytes = match std::fs::read(&manifest_path) {
        Ok(b) => b,
        Err(_) => {
            enforce_run_dev_engines_once_with_config(&current_dir, config)?;
            return Err(anyhow::anyhow!(
                "package.json not found in {}",
                current_dir.display()
            ));
        }
    };
    // `npm run` (and test/start/stop/restart, which run through it) checks
    // devEngines once, at the project prefix, before any script.
    if raw_bytes.windows(12).any(|w| w == b"\"devEngines\"")
        || raw_bytes.windows(2).any(|w| w == b"\\u")
    {
        enforce_run_dev_engines_once_with_config(&current_dir, config)?;
    }
    let mut manifest = Manifest::from_slice(&raw_bytes)?;
    let ignore_scripts = ignore_scripts || config.get_bool("ignore-scripts").unwrap_or(false);
    let foreground_scripts =
        foreground_scripts || config.get_bool("foreground-scripts").unwrap_or(false);
    let strict_sandbox = strict_sandbox || config.get_bool("strict-sandbox").unwrap_or(false);

    if !manifest.scripts.contains_key(&script) {
        if script == "start" && current_dir.join("server.js").exists() {
            manifest
                .scripts
                .insert("start".to_string(), "node server.js".to_string());
        } else if script == "restart" {
            // Execute npm's default implicit restart sequence in-process:
            // prerestart -> stop (--if-present) -> start -> postrestart,
            // without shelling out to an external `npm` on PATH.
            if !ignore_scripts && manifest.scripts.contains_key("prerestart") {
                execute_run_sync_with_config(
                    current_dir.clone(),
                    "prerestart".to_string(),
                    Vec::new(),
                    true,
                    true,
                    foreground_scripts,
                    strict_sandbox,
                    config,
                )?;
            }
            execute_run_sync_with_config(
                current_dir.clone(),
                "stop".to_string(),
                args.clone(),
                true,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                config,
            )?;
            execute_run_sync_with_config(
                current_dir.clone(),
                "start".to_string(),
                args,
                if_present,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                config,
            )?;
            if !ignore_scripts && manifest.scripts.contains_key("postrestart") {
                execute_run_sync_with_config(
                    current_dir,
                    "postrestart".to_string(),
                    Vec::new(),
                    true,
                    true,
                    foreground_scripts,
                    strict_sandbox,
                    config,
                )?;
            }
            return Ok(());
        } else if script == "env" {
            let env_cmd = if cfg!(windows) { "SET" } else { "env" };
            manifest
                .scripts
                .insert("env".to_string(), env_cmd.to_string());
        } else {
            if if_present {
                return Ok(());
            }
            anyhow::bail!("npm error Missing script: \"{script}\"\nnpm error\nnpm error To see a list of scripts, run:\nnpm error   npm run");
        }
    }
    let is_silent = config.get("loglevel") == Some("silent");
    let pre = format!("pre{script}");
    let post = format!("post{script}");

    let hooks_to_run: Vec<(&str, &String)> = [&pre, &script, &post]
        .into_iter()
        .filter_map(|hook| {
            if ignore_scripts && hook != &script {
                return None;
            }
            manifest
                .scripts
                .get(hook)
                .filter(|cmd| !cmd.is_empty())
                .map(|cmd| (hook.as_str(), cmd))
        })
        .collect();
    let total_hooks = hooks_to_run.len();
    if total_hooks == 0 {
        return Ok(());
    }

    let mut base_env: Option<std::collections::HashMap<String, String>> = None;
    for (idx, (hook, cmd)) in hooks_to_run.into_iter().enumerate() {
        let is_last_hook = idx + 1 == total_hooks;
        if config.get("script-shell") == Some("true") {
            eprintln!("npm error code ENOENT\nnpm error syscall spawn true");
            std::process::exit(1);
        }
        let full_cmd = if hook == script.as_str() && !args.is_empty() {
            let formatted: Vec<String> = args
                .iter()
                .map(|arg| {
                    if arg.contains([' ', '\t', '"']) {
                        format!("\"{}\"", arg.replace('"', "\\\""))
                    } else {
                        arg.clone()
                    }
                })
                .collect();
            format!("{cmd} {}", formatted.join(" "))
        } else {
            cmd.clone()
        };
        if !is_silent {
            let id = match (&manifest.name, &manifest.version) {
                (Some(name), Some(version)) => format!("{name}@{version}"),
                (Some(name), None) => name.clone(),
                _ => String::new(),
            };
            println!(
                "\n> {}{hook}\n> {full_cmd}\n",
                if id.is_empty() { id } else { format!("{id} ") }
            );
        }
        let mut ctx = LifecycleContext::new_with_config(
            &current_dir,
            &current_dir,
            manifest.name.as_deref().unwrap_or(""),
            hook,
            &full_cmd,
            config.clone(),
        );
        ctx.package_version = manifest.version.clone();
        ctx.foreground_scripts = foreground_scripts;

        if let Some(shell) = config.get("script-shell") {
            let trimmed = shell.trim().trim_matches('"');
            if !trimmed.is_empty() && trimmed != "null" && shell != "null" {
                ctx.script_shell = Some(shell.to_string());
            }
        }
        for a in &args {
            if a == "--omit=dev" || a == "--production" || a.starts_with("--omit=dev") {
                ctx.extra_env.insert("npm_config_omit".into(), "dev".into());
            }
            if let Some(node_opts) = a.strip_prefix("--node-options=") {
                if !node_opts.is_empty() && node_opts != "null" {
                    ctx.extra_env
                        .insert("npm_config_node_options".into(), node_opts.to_string());
                }
            }
            if let Some(shell) = a.strip_prefix("--script-shell=") {
                if shell == "true" {
                    eprintln!("npm error code ENOENT\nnpm error syscall spawn true");
                    std::process::exit(1);
                }
                if !shell.is_empty() && shell != "null" {
                    ctx.script_shell = Some(shell.to_string());
                }
            }
        }
        if ignore_scripts {
            ctx.extra_env
                .insert("npm_config_ignore_scripts".into(), "true".into());
        }
        if foreground_scripts {
            ctx.extra_env
                .insert("npm_config_foreground_scripts".into(), "true".into());
        }
        if strict_sandbox {
            ctx.sandbox_policy = rnpm_lifecycle::ScriptSandboxPolicy::restricted();
        }

        if !rnpm_lifecycle::is_in_process_echo(
            &full_cmd,
            ctx.script_shell.as_deref(),
            ctx.timeout,
            ctx.sandbox_policy.max_execution_time,
        ) {
            let mut hook_env = if is_last_hook {
                base_env.take().unwrap_or_else(|| {
                    let mut init_cwd_only = std::collections::HashMap::with_capacity(1);
                    if let Ok(cwd) = std::env::current_dir() {
                        init_cwd_only
                            .insert("INIT_CWD".into(), cwd.to_string_lossy().into_owned());
                    }
                    rnpm_lifecycle::precompute_lifecycle_env_with_manifest(
                        &current_dir,
                        &current_dir,
                        manifest.name.as_deref().unwrap_or(""),
                        manifest.version.as_deref(),
                        config,
                        Some(&init_cwd_only),
                        Some(&manifest),
                    )
                })
            } else {
                base_env
                    .get_or_insert_with(|| {
                        let mut init_cwd_only = std::collections::HashMap::with_capacity(1);
                        if let Ok(cwd) = std::env::current_dir() {
                            init_cwd_only
                                .insert("INIT_CWD".into(), cwd.to_string_lossy().into_owned());
                        }
                        rnpm_lifecycle::precompute_lifecycle_env_with_manifest(
                            &current_dir,
                            &current_dir,
                            manifest.name.as_deref().unwrap_or(""),
                            manifest.version.as_deref(),
                            config,
                            Some(&init_cwd_only),
                            Some(&manifest),
                        )
                    })
                    .clone()
            };
            hook_env.insert("npm_lifecycle_event".into(), hook.to_string());
            hook_env.insert("npm_lifecycle_script".into(), cmd.clone());
            ctx.precomputed_env = Some(hook_env);
        }
        ctx.extra_env
            .insert("npm_lifecycle_script".into(), cmd.clone());

        let status = execute_lifecycle_script(&ctx)?;
        if !status.success() {
            let code = rnpm_lifecycle::extract_exit_status_code(&status);
            return Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
                exit_code: code,
                message: format!("Lifecycle script '{hook}' failed with exit code: {code}"),
            }));
        }
    }
    Ok(())
}

#[allow(dead_code)]
fn execute_run_sync(
    current_dir: PathBuf,
    script: String,
    args: Vec<String>,
    if_present: bool,
    ignore_scripts: bool,
    foreground_scripts: bool,
    strict_sandbox: bool,
) -> anyhow::Result<()> {
    let config = rnpm_config::Config::load(Some(&current_dir))?;
    execute_run_sync_with_config(
        current_dir,
        script,
        args,
        if_present,
        ignore_scripts,
        foreground_scripts,
        strict_sandbox,
        &config,
    )
}

fn lifecycle_config_env_from_config(_dir: &Path, config: &rnpm_config::Config) -> std::collections::HashMap<String, String> {
    let mut env = std::collections::HashMap::new();
    if let Ok(cwd) = std::env::current_dir() {
        env.insert("INIT_CWD".into(), cwd.to_string_lossy().into_owned());
    }
    let mut winning: std::collections::BTreeMap<String, (&str, String)> =
        std::collections::BTreeMap::new();
    for layer in &config.layers {
        let source = if layer.name == "env" { "env" } else { "other" };
        for (key, value) in &layer.settings {
            winning.insert(key.clone(), (source, value.clone()));
        }
    }
    for (key, (source, value)) in winning {
        if source != "env" {
            env.insert(format!("npm_config_{}", key.replace('-', "_")), value);
        }
    }
    if !env.contains_key("npm_config_user_agent")
        && std::env::var_os("npm_config_user_agent").is_none()
    {
        env.insert(
            "npm_config_user_agent".into(),
            config
                .npmrc
                .settings
                .get("user-agent")
                .cloned()
                .unwrap_or_else(crate::node_info::npm_user_agent),
        );
    }
    env
}

fn lifecycle_config_env(dir: &Path) -> std::collections::HashMap<String, String> {
    let config = rnpm_config::Config::load(Some(dir)).unwrap_or_default();
    lifecycle_config_env_from_config(dir, &config)
}

fn json_error_requested_with_config(config: Option<&rnpm_config::Config>) -> bool {
    std::env::args()
        .skip(1)
        .any(|a| a == "--json" || a == "--json=true")
        || config
            .and_then(|c| c.get_bool("json"))
            .unwrap_or(false)
}

/// `--json` (or `json=true` config) is in effect for this invocation.
fn json_error_requested() -> bool {
    let ambient = std::env::current_dir()
        .ok()
        .and_then(|d| rnpm_config::Config::load(Some(&d)).ok());
    json_error_requested_with_config(ambient.as_ref())
}

/// npm's `jsonError`: `{ error: { code?, summary, detail } }` built from a
/// rendered `npm error` block. Summary is the message; detail starts at the
/// explanatory lines npm keeps separate.
fn npm_json_error(block: &str) -> String {
    let mut code = None;
    let mut lines: Vec<String> = Vec::new();
    for line in block.lines() {
        let Some(rest) = line
            .strip_prefix("npm error")
            .map(|r| r.strip_prefix(' ').unwrap_or(r))
        else {
            continue;
        };
        if let Some(c) = rest
            .strip_prefix("code ")
            .filter(|_| code.is_none() && lines.is_empty())
        {
            code = Some(c.trim().to_string());
            continue;
        }
        if rest.starts_with("A complete log of this run")
            || rest.starts_with("Log files were not written")
        {
            continue;
        }
        lines.push(rest.to_string());
    }
    while lines.first().is_some_and(|l| l.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    const DETAIL_STARTS: &[&str] = &[
        "403 In most cases",
        "Failed to parse JSON data.",
        "notarget In most cases",
        "need auth You need to authorize",
        "404 \u{0027}",
        "You can provide a one-time password",
        "Open this URL in your browser",
        "To correct this please try logging in again",
        "If you were trying to login",
    ];
    let lines: Vec<String> = lines
        .into_iter()
        .map(|l| {
            l.strip_prefix("JSON.parse ")
                .map(str::to_string)
                .unwrap_or(l)
        })
        .collect();
    let split = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| DETAIL_STARTS.iter().any(|p| l.starts_with(p)) || l.as_str() == "404")
        .map(|(i, _)| i)
        .unwrap_or(lines.len());
    let strip = |l: &String| {
        for prefix in [
            "403 ",
            "404 ",
            "notarget ",
            "need auth ",
            "notsup ",
            "engine ",
        ] {
            if let Some(rest) = l.strip_prefix(prefix) {
                return rest.to_string();
            }
        }
        if l == "404" {
            return String::new();
        }
        l.clone()
    };
    // npm's jsonError trims both joined strings.
    let summary = lines[..split]
        .iter()
        .map(strip)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string();
    let detail = lines[split..]
        .iter()
        .map(strip)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string();
    let mut error = serde_json::Map::new();
    if let Some(code) = code {
        error.insert("code".into(), serde_json::Value::String(code));
    }
    error.insert("summary".into(), serde_json::Value::String(summary));
    error.insert("detail".into(), serde_json::Value::String(detail));
    serde_json::to_string_pretty(&serde_json::json!({ "error": error })).unwrap_or_default()
}

/// Normalize a process failure exit code so POSIX modulo-256 truncation can never
/// turn an HTTP status code (e.g. `404`, `500`, `512`), `0`, or out-of-range error
/// into a `0` success exit code. Standard script exit codes in `1..=255` are preserved.
pub(crate) fn normalize_failure_exit_code(code: i32) -> i32 {
    if (1..=255).contains(&code) {
        code
    } else {
        1
    }
}

fn missing_manifest_exit_code() -> i32 {
    if cfg!(windows) {
        -4058
    } else {
        (-2i32 as u8) as i32
    }
}

fn finish_cli_error(err: &anyhow::Error) -> ! {
    let silent = is_loglevel_silent(&std::env::current_dir().unwrap_or_default());
    if err.is::<commands::login::InputClosed>() {
        std::process::exit(1);
    }
    if err.is::<outdated::OutdatedStatus>() || err.is::<audit_signatures::SignaturesFailed>() {
        std::process::exit(1);
    }
    if let Some(exit) = err.downcast_ref::<rnpm_lifecycle::ScriptExitError>() {
        if !silent && exit.message.starts_with("npm error ") {
            eprintln!("{}", exit.message);
        }
        write_error_log(err);
        std::process::exit(normalize_failure_exit_code(exit.exit_code));
    }
    let rendered = format!("{err:#}");
    if json_error_requested() {
        let block = if rendered.starts_with("npm error ") {
            rendered.clone()
        } else {
            diagnostics::classify_error(err).format_npm()
        };
        println!("{}", npm_json_error(&block));
    }
    if !silent && rendered.starts_with("npm error ") {
        // Already a complete npm error block: keep its code and blank lines.
        eprintln!("{}", rendered.trim_end());
    } else if !silent {
        let diagnostic = diagnostics::classify_error(err);
        if diagnostic.message.starts_with("npm error ") {
            eprintln!("{}", diagnostic.message);
        } else {
            print_structured_error(err);
        }
    }
    write_error_log(err);
    let missing_manifest = format!("{err:#}").contains("package.json not found");
    let status = diagnostics::classify_error(err)
        .code
        .parse::<i32>()
        .map(normalize_failure_exit_code)
        .unwrap_or_else(|_| {
            if missing_manifest {
                missing_manifest_exit_code()
            } else {
                1
            }
        });
    std::process::exit(status);
}

fn write_error_log(err: &anyhow::Error) {
    use std::io::Write;
    let cwd = std::env::current_dir().unwrap_or_default();
    let config = rnpm_config::Config::load(Some(&cwd)).unwrap_or_default();
    let silent = is_loglevel_silent_with_config(&config);
    if let Some(max) = config
        .get("logs-max")
        .filter(|v| v.parse::<i64>().is_ok_and(|n| n <= 0))
    {
        if !silent {
            eprintln!("npm error Log files were not written due to the config logs-max={max}");
        }
        return;
    }
    let cache = config.get("cache").map(PathBuf::from).unwrap_or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("npm-cache")
    });
    let log_dir = config
        .get("logs-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| cache.join("_logs"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let timestamp = format!(
        "{}_{:03}Z",
        sbom::current_rfc3339_time()
            .trim_end_matches('Z')
            .replace(':', "_"),
        now.subsec_millis()
    );
    let dir_created = std::fs::create_dir_all(&log_dir).is_ok();
    // npm never opens a log file for `completion` (utils/log-file.js), so it
    // reports that the logs directory could not be written.
    let is_completion = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .is_some_and(|c| c == "completion");
    if !dir_created || is_completion {
        if !silent {
            eprintln!(
            "npm error Log files were not written due to an error writing to the directory: {}\nnpm error You can rerun the command with `--loglevel=verbose` to see the logs in your terminal",
            log_dir.display()
        );
        }
        return;
    }
    for index in 0..10 {
        let log = log_dir.join(format!("{timestamp}-debug-{index}.log"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&log)
        {
            Ok(mut file) => {
                // npm.js #getError: extra report files sit beside the debug
                // log and are announced before it.
                if let Some(report) = diagnostics::eresolve_report(err) {
                    let path = log_dir.join(format!("{timestamp}-eresolve-report.txt"));
                    let body = format!("'Log files:\n{}\n\n{}\n", log.display(), report.trim());
                    if std::fs::write(&path, body).is_ok() && !silent {
                        eprintln!(
                            "npm error\nnpm error\nnpm error For a full report see:\nnpm error {}",
                            path.display()
                        );
                    }
                }
                if writeln!(file, "0 verbose cwd {}\n1 error {err:#}", cwd.display()).is_ok()
                    && !silent
                {
                    eprintln!(
                        "npm error A complete log of this run can be found in: {}",
                        log.display()
                    );
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => break,
        }
    }
}

fn execute_sync_command(
    cli: &mut Cli,
    current_dir: &Path,
    config: &rnpm_config::Config,
) -> Option<anyhow::Result<()>> {
    execute_sync_command_inner(cli, current_dir, config, true)
}

fn execute_sync_command_inner(
    cli: &mut Cli,
    current_dir: &Path,
    config: &rnpm_config::Config,
    run_prechecks: bool,
) -> Option<anyhow::Result<()>> {
    match &mut cli.command {
        Commands::Prefix { global } => {
            if *global {
                let p = rnpm_config::find_global_prefix();
                println!("{}", p.display());
            } else {
                let p = rnpm_config::find_local_prefix(current_dir);
                println!("{}", p.display());
            }
            Some(Ok(()))
        }
        Commands::Root { global } => {
            if *global {
                let p = rnpm_config::find_global_node_modules(&rnpm_config::find_global_prefix());
                println!("{}", p.display());
            } else {
                let p = rnpm_config::find_local_node_modules(current_dir);
                println!("{}", p.display());
            }
            Some(Ok(()))
        }
        Commands::Bin { global } => {
            if *global {
                let p = rnpm_config::find_global_bin_dir(&rnpm_config::find_global_prefix());
                println!("{}", p.display());
            } else {
                let p = rnpm_config::find_local_bin_dir(current_dir);
                println!("{}", p.display());
            }
            Some(Ok(()))
        }
        Commands::Help { topic } => Some(execute_sync_help_with_config(topic, Some(config))),
        Commands::Completion { args } => {
            Some(commands::completion::run(std::mem::take(args), current_dir))
        }
        Commands::Version {
            newversion,
            json,
            workspace,
            workspaces,
            ..
        } if newversion.is_none() && !*workspaces && workspace.is_empty() => Some(
            crate::version::execute_bare_version(current_dir, *json)
                .map_err(commands::version::wrap_version_error),
        ),
        Commands::List {
            packages,
            depth,
            all,
            json,
            long,
            parseable,
            package_lock_only,
            omit,
            global,
            prefix,
            workspace,
            workspaces,
            workspace_root,
        } => {
            let is_global = *global || prefix.is_some();
            let target_dir = if let Some(p) = prefix {
                if p.is_absolute() {
                    p.clone()
                } else {
                    current_dir.join(p)
                }
            } else if *global {
                let pfx = rnpm_config::find_global_prefix();
                if cfg!(windows) {
                    pfx
                } else {
                    pfx.join("lib")
                }
            } else {
                current_dir.to_path_buf()
            };

            if *package_lock_only && !target_dir.join("package-lock.json").is_file() {
                eprintln!("npm error code ENOLOCK\nnpm error ls This command requires an existing lockfile.\nnpm error ls Try creating one first with: npm i --package-lock-only");
                std::process::exit(1);
            }

            if run_prechecks {
                if let Err(e) = enforce_dev_engines_with_config(&target_dir, config) {
                    return Some(Err(e));
                }
            }

            let cli_overrides = rnpm_config::get_process_cli_overrides();
            let ws_in_overrides = *workspaces
                || !workspace.is_empty()
                || cli_overrides
                    .as_ref()
                    .map(|o| {
                        o.get("workspaces")
                            .map(|v| v != "false" && v != "0")
                            .unwrap_or(false)
                            || o.contains_key("workspace")
                    })
                    .unwrap_or(false);
            if ws_in_overrides {
                let ws_filters = if !workspace.is_empty() {
                    workspace.clone()
                } else if let Some(ref o) = cli_overrides {
                    o.get("workspace")
                        .map(|w| vec![w.clone()])
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let members = match select_workspace_members(&target_dir, &ws_filters, *workspace_root)
                {
                    Ok(m) => m,
                    Err(e) => return Some(Err(e)),
                };
                if packages.is_empty() {
                    packages.extend(members.into_iter().map(|m| m.name));
                }
            }

            let opts = list::ListOptions {
                packages: std::mem::take(packages),
                depth: *depth,
                all: *all,
                json: *json,
                long: *long,
                parseable: *parseable,
                package_lock_only: *package_lock_only,
                omit: std::mem::take(omit),
                is_global,
            };
            let code = if ws_in_overrides {
                list::run_workspace_list_with_config(&target_dir, &opts, config)
            } else {
                list::run_list_with_config(&target_dir, &opts, config)
            };
            match code {
                Ok(0) => Some(Ok(())),
                Ok(c) => Some(Err(anyhow::Error::from(rnpm_lifecycle::ScriptExitError {
                    exit_code: c,
                    message: "list finished with problems".to_string(),
                }))),
                Err(e) => Some(Err(e)),
            }
        }
        Commands::Config { action } => Some(commands::config::run_with_config(
            action.clone(),
            current_dir.to_path_buf(),
            Some(config),
        )),
        Commands::Prune {
            omit,
            include,
            production,
            dry_run,
            workspace_root,
            workspace,
            workspaces,
            json,
        } => {
            if run_prechecks {
                if !*dry_run {
                    if let Err(e) = rnpm_install::trash::cleanup_leftover_trash(current_dir) {
                        return Some(Err(e.into()));
                    }
                    init_cli_request_context("prune", config);
                }
                if let Err(e) = enforce_dev_engines_with_config(current_dir, config) {
                    return Some(Err(e));
                }
            }
            let silent = is_loglevel_silent_with_config(config);
            let args = commands::prune::PruneCommandArgs {
                omit: omit.clone(),
                include: include.clone(),
                production: *production,
                dry_run: *dry_run,
                json: *json,
                silent,
                workspace_root: *workspace_root,
                workspace: workspace.clone(),
                workspaces: *workspaces,
            };
            if let Some(res) = commands::prune::try_run_sync_with_config(&args, current_dir, config)
            {
                return Some(res);
            }
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return Some(Err(e.into())),
            };
            let res = rt.block_on(commands::prune::run_with_config(
                args,
                current_dir.to_path_buf(),
                Some(config),
            ));
            Some(res)
        }
        Commands::Dedupe {
            packages, dry_run, ..
        } => {
            if run_prechecks {
                if !*dry_run {
                    if let Err(e) = rnpm_install::trash::cleanup_leftover_trash(current_dir) {
                        return Some(Err(e.into()));
                    }
                    init_cli_request_context("dedupe", config);
                }
                if let Err(e) = enforce_dev_engines_with_config(current_dir, config) {
                    return Some(Err(e));
                }
            }
            if let Some(res) =
                commands::dedupe::try_run_sync_with_config(packages, *dry_run, current_dir, config)
            {
                return Some(res);
            }
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return Some(Err(e.into())),
            };
            let res = rt.block_on(commands::dedupe::run_dedupe_with_config(
                std::mem::take(packages),
                *dry_run,
                current_dir.to_path_buf(),
                Some(config),
            ));
            Some(res)
        }
        Commands::FindDupes { packages } => {
            if run_prechecks {
                if let Err(e) = enforce_dev_engines_with_config(current_dir, config) {
                    return Some(Err(e));
                }
            }
            if let Some(res) =
                commands::dedupe::try_run_sync_with_config(packages, true, current_dir, config)
            {
                return Some(res);
            }
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => return Some(Err(e.into())),
            };
            let res = rt.block_on(commands::dedupe::run_dedupe_with_config(
                std::mem::take(packages),
                true,
                current_dir.to_path_buf(),
                Some(config),
            ));
            Some(res)
        }
        Commands::Get { key, extra_keys } => Some(commands::config::run_get_keys_with_config(
            key.as_deref(),
            extra_keys,
            current_dir,
            Some(config),
        )),
        Commands::Set {
            args,
            global,
            location,
        } => Some(commands::config::run_set_args(
            args,
            *global,
            location.as_deref(),
            current_dir,
        )),
        Commands::Pkg {
            action,
            prefix,
            json,
            workspace,
            workspaces,
            include_workspace_root,
        } => Some(commands::pkg::run(
            action.clone(),
            prefix.clone(),
            *json,
            std::mem::take(workspace),
            *workspaces,
            *include_workspace_root,
            current_dir.to_path_buf(),
        )),
        Commands::Link {
            package,
            workspace,
            workspaces,
            save,
            save_dev,
            save_optional,
            save_peer,
            save_prod,
            no_save,
        } => {
            if run_prechecks {
                if let Err(e) = enforce_dev_engines_with_config(current_dir, config) {
                    return Some(Err(e));
                }
            }
            let link_args = commands::link::LinkCommandArgs {
                package: std::mem::take(package),
                workspace: std::mem::take(workspace),
                workspaces: *workspaces,
                save: *save,
                save_dev: *save_dev,
                save_optional: *save_optional,
                save_peer: *save_peer,
                save_prod: *save_prod,
                no_save: *no_save,
            };
            Some(commands::link::run_link(link_args, current_dir.to_path_buf()))
        }
        Commands::Unlink {
            package,
            workspace,
            workspaces,
        } => {
            let unlink_args = commands::link::UnlinkCommandArgs {
                package: std::mem::take(package),
                workspace: std::mem::take(workspace),
                workspaces: *workspaces,
            };
            Some(commands::link::run_unlink(unlink_args, current_dir.to_path_buf()))
        }
        Commands::Shrinkwrap => Some(commands::shrinkwrap::run(current_dir.to_path_buf())),
        Commands::Explain { package, json } => {
            if run_prechecks {
                if let Err(e) = enforce_dev_engines_with_config(current_dir, config) {
                    return Some(Err(e));
                }
            }
            Some(explain::run_explain(current_dir, package, *json))
        }
        Commands::ApproveScripts {
            packages,
            all,
            allow_scripts_pending,
            json,
        } => Some(commands::allow_scripts::run_approve_with_config(
            current_dir,
            packages,
            *all,
            *allow_scripts_pending,
            *json,
            Some(config),
        )),
        Commands::DenyScripts {
            packages,
            all,
            allow_scripts_pending,
            json,
        } => Some(commands::allow_scripts::run_deny_with_config(
            current_dir,
            packages,
            *all,
            *allow_scripts_pending,
            *json,
            Some(config),
        )),
        Commands::InstallScripts {
            action,
            packages,
            all,
            json,
            dry_run,
        } => {
            if run_prechecks {
                if let Err(e) = rnpm_install::trash::cleanup_leftover_trash(current_dir) {
                    return Some(Err(e.into()));
                }
            }
            Some(commands::allow_scripts::run_install_scripts_with_config(
                current_dir,
                action.as_deref(),
                packages,
                *all,
                *json,
                *dry_run,
                Some(config),
            ))
        }
        Commands::Bugs { packages, .. } => Some((|| -> anyhow::Result<()> {
            let pkgs = if packages.is_empty() {
                vec![".".to_string()]
            } else {
                packages.clone()
            };
            for package in pkgs {
                let dir = resolve_local_package_dir(current_dir, &package)?;
                let value = package_manifest_value(&dir)?;
                let url = value
                    .get("bugs")
                    .and_then(|v| v.get("url"))
                    .and_then(|v| v.as_str())
                    .or_else(|| value.get("bugs").and_then(|v| v.as_str()))
                    .unwrap_or("");
                let name = value
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&package);
                if url.is_empty() {
                    print_package_url_with_config(
                        current_dir,
                        name,
                        "bugs",
                        &format!("https://www.npmjs.com/package/{package}?activeTab=issues"),
                        Some(config),
                    );
                } else {
                    print_package_url_with_config(current_dir, name, "bugs", url, Some(config));
                }
            }
            Ok(())
        })()),
        Commands::Docs { packages, .. } => Some((|| -> anyhow::Result<()> {
            let pkgs = if packages.is_empty() {
                vec![".".to_string()]
            } else {
                packages.clone()
            };
            for package in pkgs {
                let dir = resolve_local_package_dir(current_dir, &package)?;
                let value = package_manifest_value(&dir)?;
                let url = value.get("homepage").and_then(|v| v.as_str()).unwrap_or("");
                let name = value
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&package);
                if url.is_empty() {
                    print_package_url_with_config(
                        current_dir,
                        name,
                        "docs",
                        &format!("https://www.npmjs.com/package/{package}?activeTab=readme"),
                        Some(config),
                    );
                } else {
                    print_package_url_with_config(current_dir, name, "docs", url, Some(config));
                }
            }
            Ok(())
        })()),
        Commands::Repo { packages, .. } if packages.is_empty() => {
            let pkg_json = current_dir.join("package.json");
            let value = std::fs::read_to_string(&pkg_json)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok());
            let repo = value
                .as_ref()
                .and_then(|v| v.get("repository"))
                .and_then(|v| v.get("url").or(Some(v)))
                .and_then(|v| v.as_str());
            Some(if let Some(r) = repo {
                let name = value
                    .as_ref()
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                print_package_url_with_config(
                    current_dir,
                    name,
                    "repo",
                    r.trim_end_matches(".git"),
                    Some(config),
                );
                Ok(())
            } else {
                Err(anyhow::anyhow!("npm error no repository"))
            })
        }
        Commands::Explore {
            package,
            args,
            shell,
        } => Some(commands::explore::run_sync(
            package.take(),
            std::mem::take(args),
            shell.take(),
            current_dir.to_path_buf(),
            Some(config),
        )),
        Commands::HelpSearch { terms, long, .. } => {
            Some(commands::help_search::run_sync(terms, *long, None))
        }
        Commands::Cache { action, cache } => {
            let needs_trash_cleanup = run_prechecks
                && matches!(
                    action,
                    CacheAction::Clean { .. }
                        | CacheAction::Npx {
                            action: CacheNpxAction::Rm { .. },
                            ..
                        }
                );
            if needs_trash_cleanup {
                if let Err(e) = rnpm_install::trash::cleanup_leftover_trash(current_dir) {
                    return Some(Err(e.into()));
                }
            }
            commands::cache::run_sync_with_config(action, cache.as_deref(), current_dir, config)
        }
        Commands::Test {
            args,
            workspaces,
            workspace,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            workspace_root,
        } => Some(execute_run_with_config(
            current_dir.to_path_buf(),
            Some("test".to_string()),
            std::mem::take(args),
            *workspaces,
            std::mem::take(workspace),
            Vec::new(),
            Vec::new(),
            *if_present,
            *ignore_scripts,
            *foreground_scripts,
            *strict_sandbox,
            *workspace_root,
            Some(config),
        )),
        Commands::Start {
            args,
            workspaces,
            workspace,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            workspace_root,
        } => Some(execute_run_with_config(
            current_dir.to_path_buf(),
            Some("start".to_string()),
            std::mem::take(args),
            *workspaces,
            std::mem::take(workspace),
            Vec::new(),
            Vec::new(),
            *if_present,
            *ignore_scripts,
            *foreground_scripts,
            *strict_sandbox,
            *workspace_root,
            Some(config),
        )),
        Commands::Restart {
            args,
            workspaces,
            workspace,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            workspace_root,
        } => Some(execute_run_with_config(
            current_dir.to_path_buf(),
            Some("restart".to_string()),
            std::mem::take(args),
            *workspaces,
            std::mem::take(workspace),
            Vec::new(),
            Vec::new(),
            *if_present,
            *ignore_scripts,
            *foreground_scripts,
            *strict_sandbox,
            *workspace_root,
            Some(config),
        )),
        Commands::Stop {
            args,
            workspaces,
            workspace,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            workspace_root,
        } => Some(execute_run_with_config(
            current_dir.to_path_buf(),
            Some("stop".to_string()),
            std::mem::take(args),
            *workspaces,
            std::mem::take(workspace),
            Vec::new(),
            Vec::new(),
            *if_present,
            *ignore_scripts,
            *foreground_scripts,
            *strict_sandbox,
            *workspace_root,
            Some(config),
        )),
        Commands::Run {
            script,
            args,
            workspaces,
            workspace,
            filter,
            scope,
            if_present,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            workspace_root,
        } => Some(execute_run_with_config(
            current_dir.to_path_buf(),
            script.take(),
            std::mem::take(args),
            *workspaces,
            std::mem::take(workspace),
            std::mem::take(filter),
            std::mem::take(scope),
            *if_present,
            *ignore_scripts,
            *foreground_scripts,
            *strict_sandbox,
            *workspace_root,
            Some(config),
        )),
        Commands::Exec {
            call,
            package,
            args,
            packages,
            cache,
            workspace,
            workspaces,
            ..
        } if !*workspaces && workspace.is_empty() => try_execute_sync_exec_with_config(
            current_dir,
            call.as_deref(),
            package,
            args,
            packages,
            cache.as_ref(),
            config,
        ),
        _ => None,
    }
}

fn parse_opt_bool_val(val: &str) -> Option<bool> {
    match val {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn try_parse_fast_command_with_overrides(
    args: &[String],
) -> Option<(Cli, BTreeMap<String, String>)> {
    if args.len() < 2 {
        return None;
    }
    if args
        .iter()
        .skip(1)
        .take_while(|a| a.as_str() != "--")
        .any(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-v" | "-V" | "-ws"))
    {
        return None;
    }
    let cmd_name = args[1].as_str();
    let rest = &args[2..];
    let mut overrides = BTreeMap::new();

    match cmd_name {
        "prefix" | "root" | "bin" => {
            let mut global = false;
            for tok in rest {
                match tok.as_str() {
                    "-g" | "--global" if !global => global = true,
                    "-s" | "--silent" => {
                        overrides.insert("loglevel".to_string(), "silent".to_string());
                    }
                    _ => return None,
                }
            }
            let command = match cmd_name {
                "prefix" => Commands::Prefix { global },
                "root" => Commands::Root { global },
                _ => Commands::Bin { global },
            };
            Some((Cli { command }, overrides))
        }
        "get" => {
            let mut keys = Vec::new();
            for tok in rest {
                if tok.starts_with('-') {
                    return None;
                }
                keys.push(tok.clone());
            }
            let mut iter = keys.into_iter();
            let key = iter.next();
            let extra_keys: Vec<String> = iter.collect();
            Some((
                Cli {
                    command: Commands::Get { key, extra_keys },
                },
                overrides,
            ))
        }
        "config" | "c" => {
            let sub = rest.first()?.as_str();
            let tail = &rest[1..];
            match sub {
                "get" => {
                    let mut keys = Vec::new();
                    for tok in tail {
                        if tok.starts_with('-') {
                            return None;
                        }
                        keys.push(tok.clone());
                    }
                    let mut iter = keys.into_iter();
                    let key = iter.next();
                    let extra_keys: Vec<String> = iter.collect();
                    Some((
                        Cli {
                            command: Commands::Config {
                                action: ConfigAction::Get { key, extra_keys },
                            },
                        },
                        overrides,
                    ))
                }
                "list" | "ls" => {
                    let mut json = false;
                    let mut long = false;
                    for tok in tail {
                        match tok.as_str() {
                            "--json" if !json => json = true,
                            "-l" | "--long" if !long => long = true,
                            "-s" | "--silent" => {
                                overrides.insert("loglevel".to_string(), "silent".to_string());
                            }
                            _ => return None,
                        }
                    }
                    Some((
                        Cli {
                            command: Commands::Config {
                                action: ConfigAction::List { json, long },
                            },
                        },
                        overrides,
                    ))
                }
                _ => None,
            }
        }
        "explain" => {
            let mut package: Option<String> = None;
            let mut json = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                match tok {
                    "--json" if !json => json = true,
                    "-s" | "--silent" => {
                        overrides.insert("loglevel".to_string(), "silent".to_string());
                    }
                    t if !t.starts_with('-') && package.is_none() => {
                        package = Some(t.to_string());
                    }
                    _ => return None,
                }
                i += 1;
            }
            Some((
                Cli {
                    command: Commands::Explain {
                        package: package?,
                        json,
                    },
                },
                overrides,
            ))
        }
        "list" | "ls" | "la" | "ll" => {
            let mut packages = Vec::new();
            let mut depth = None;
            let mut all = false;
            let mut json = false;
            let mut long_flag = false;
            let mut parseable = false;
            let mut package_lock_only = false;
            let mut omit = Vec::new();
            let mut global = false;
            let mut prefix = None;
            let mut workspace = Vec::new();
            let mut workspaces = false;
            let mut workspace_root = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if let Some(d_str) = tok.strip_prefix("--depth=") {
                    if depth.is_some() {
                        return None;
                    }
                    depth = Some(parse_list_depth(d_str).ok()?);
                } else if tok == "--depth" {
                    if depth.is_some() {
                        return None;
                    }
                    i += 1;
                    depth = Some(parse_list_depth(rest.get(i)?).ok()?);
                } else if let Some(val) = tok.strip_prefix("--omit=") {
                    if val.is_empty() {
                        return None;
                    }
                    omit.extend(val.split(',').map(str::to_string));
                } else if tok == "--omit" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    omit.extend(val.split(',').map(str::to_string));
                } else if let Some(val) = tok.strip_prefix("--prefix=") {
                    if prefix.is_some() || val.is_empty() {
                        return None;
                    }
                    prefix = Some(PathBuf::from(val));
                } else if tok == "--prefix" {
                    if prefix.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    prefix = Some(PathBuf::from(val));
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else {
                    match tok {
                        "-a" | "--all" if !all => all = true,
                        "--json" if !json => json = true,
                        "-l" | "--long" if !long_flag => long_flag = true,
                        "-p" | "--parseable" if !parseable => parseable = true,
                        "--package-lock-only" if !package_lock_only => package_lock_only = true,
                        "-g" | "--global" if !global => global = true,
                        "--workspaces" => workspaces = true,
                        "--workspace-root" | "--include-workspace-root" => workspace_root = true,
                        "-s" | "--silent" => {
                            overrides.insert("loglevel".to_string(), "silent".to_string());
                        }
                        t if !t.starts_with('-') => packages.push(t.to_string()),
                        _ => return None,
                    }
                }
                i += 1;
            }
            Some((
                Cli {
                    command: Commands::List {
                        packages,
                        depth,
                        all,
                        json,
                        long: long_flag || cmd_name == "la" || cmd_name == "ll",
                        parseable,
                        package_lock_only,
                        omit,
                        global,
                        prefix,
                        workspace,
                        workspaces,
                        workspace_root,
                    },
                },
                overrides,
            ))
        }
        "prune" => {
            let mut omit = Vec::new();
            let mut include = Vec::new();
            let mut production = false;
            let mut dry_run = false;
            let mut json = false;
            let mut workspace_root = false;
            let mut workspace = Vec::new();
            let mut workspaces = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if let Some(val) = tok.strip_prefix("--omit=") {
                    omit.extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                } else if tok == "--omit" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    omit.extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                } else if let Some(val) = tok.strip_prefix("--include=") {
                    include.extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                } else if tok == "--include" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    include.extend(val.split(',').filter(|s| !s.is_empty()).map(str::to_string));
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else {
                    match tok {
                        "-p" | "--production" => production = true,
                        "--dry-run" => dry_run = true,
                        "--json" => json = true,
                        "--workspace-root" | "--include-workspace-root" => workspace_root = true,
                        "--workspaces" => workspaces = true,
                        "-s" | "--silent" => {
                            overrides.insert("loglevel".to_string(), "silent".to_string());
                        }
                        _ => return None,
                    }
                }
                i += 1;
            }
            Some((
                Cli {
                    command: Commands::Prune {
                        omit,
                        include,
                        production,
                        dry_run,
                        json,
                        workspace_root,
                        workspace,
                        workspaces,
                    },
                },
                overrides,
            ))
        }
        "install" | "i" | "add" | "in" | "ins" | "inst" | "insta" | "instal" | "isnt"
        | "isnta" | "isntal" | "isntall" | "ci" | "clean-install" | "ic" | "install-clean"
        | "isntall-clean" => {
            let is_ci = matches!(
                cmd_name,
                "ci" | "clean-install" | "ic" | "install-clean" | "isntall-clean"
            );
            let mut packages = Vec::new();
            let mut registry = None;
            let mut cache = None;
            let mut offline = false;
            let mut force = false;
            let mut ignore_scripts = false;
            let mut foreground_scripts = false;
            let mut strict_sandbox = false;
            let mut legacy_peer_deps = false;
            let mut strict_peer_deps = false;
            let mut package_lock_only = false;
            let mut omit = Vec::new();
            let mut include = Vec::new();
            let mut no_package_lock = false;
            let mut no_format_package_lock = false;
            let mut format_package_lock = None;
            let mut lockfile_version = None;
            let mut package_lock = None;
            let mut dry_run = false;
            let mut os = None;
            let mut cpu = None;
            let mut libc = None;
            let mut no_audit = false;
            let mut audit = None;
            let mut no_fund = false;
            let mut fund = None;
            let mut workspace_root = false;
            let mut workspace = Vec::new();
            let mut workspaces = false;
            let mut save_dev = false;
            let mut save_exact = false;
            let mut save_prefix = None;
            let mut save_prod = false;
            let mut save_optional = false;
            let mut save_peer = false;
            let mut no_save = false;
            let mut global = false;
            let mut prefix = None;
            let mut timing = false;
            let mut install_strategy = None;
            let mut wait_for_trash = false;
            let mut detached_trash = true;
            let mut seen_detached_trash = false;
            let mut seen_prefix = false;
            let mut seen_loglevel = false;
            let mut json = false;
            let mut no_bin_links = false;
            let mut bin_links = None;
            let mut pending_userconfig: Option<PathBuf> = None;
            let mut pending_globalconfig: Option<PathBuf> = None;

            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if let Some(val) = tok.strip_prefix("--userconfig=") {
                    if pending_userconfig.is_some() {
                        return None;
                    }
                    pending_userconfig = Some(PathBuf::from(val));
                } else if tok == "--userconfig" {
                    if pending_userconfig.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    pending_userconfig = Some(PathBuf::from(val));
                } else if let Some(val) = tok.strip_prefix("--globalconfig=") {
                    if pending_globalconfig.is_some() {
                        return None;
                    }
                    pending_globalconfig = Some(PathBuf::from(val));
                } else if tok == "--globalconfig" {
                    if pending_globalconfig.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    pending_globalconfig = Some(PathBuf::from(val));
                } else if let Some(val) = tok.strip_prefix("--registry=") {
                    if registry.is_some() {
                        return None;
                    }
                    registry = Some(val.to_string());
                } else if tok == "--registry" {
                    if registry.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    registry = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--cache=") {
                    if cache.is_some() || val.is_empty() {
                        return None;
                    }
                    cache = Some(PathBuf::from(val));
                } else if tok == "--cache" {
                    if cache.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    cache = Some(PathBuf::from(val));
                } else if let Some(val) = tok.strip_prefix("--prefix=") {
                    if seen_prefix || val.is_empty() {
                        return None;
                    }
                    seen_prefix = true;
                    if is_ci {
                        overrides.insert("prefix".to_string(), val.to_string());
                    } else {
                        prefix = Some(PathBuf::from(val));
                    }
                } else if tok == "--prefix" {
                    if seen_prefix {
                        return None;
                    }
                    seen_prefix = true;
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    if is_ci {
                        overrides.insert("prefix".to_string(), val.clone());
                    } else {
                        prefix = Some(PathBuf::from(val));
                    }
                } else if let Some(val) = tok.strip_prefix("--omit=") {
                    if val.is_empty() {
                        return None;
                    }
                    omit.extend(val.split(',').map(str::to_string));
                } else if tok == "--omit" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    omit.extend(val.split(',').map(str::to_string));
                } else if let Some(val) = tok.strip_prefix("--include=") {
                    if val.is_empty() {
                        return None;
                    }
                    include.extend(val.split(',').map(str::to_string));
                } else if tok == "--include" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    include.extend(val.split(',').map(str::to_string));
                } else if let Some(val) = tok.strip_prefix("--install-strategy=") {
                    if install_strategy.is_some()
                        || !matches!(val, "hoisted" | "linked" | "nested" | "shallow")
                    {
                        return None;
                    }
                    install_strategy = Some(val.to_string());
                } else if tok == "--install-strategy" {
                    if install_strategy.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if !matches!(val.as_str(), "hoisted" | "linked" | "nested" | "shallow") {
                        return None;
                    }
                    install_strategy = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--lockfile-version=") {
                    if lockfile_version.is_some() {
                        return None;
                    }
                    let v = val.parse::<u32>().ok()?;
                    if !(1..=3).contains(&v) {
                        return None;
                    }
                    lockfile_version = Some(v);
                } else if tok == "--lockfile-version" {
                    if lockfile_version.is_some() {
                        return None;
                    }
                    i += 1;
                    let v = rest.get(i)?.parse::<u32>().ok()?;
                    if !(1..=3).contains(&v) {
                        return None;
                    }
                    lockfile_version = Some(v);
                } else if let Some(val) = tok.strip_prefix("--os=") {
                    if os.is_some() {
                        return None;
                    }
                    os = Some(val.to_string());
                } else if tok == "--os" {
                    if os.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    os = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--cpu=") {
                    if cpu.is_some() {
                        return None;
                    }
                    cpu = Some(val.to_string());
                } else if tok == "--cpu" {
                    if cpu.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    cpu = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--libc=") {
                    if libc.is_some() {
                        return None;
                    }
                    libc = Some(val.to_string());
                } else if tok == "--libc" {
                    if libc.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    libc = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else if let Some(val) = tok.strip_prefix("--save-prefix=") {
                    if is_ci || save_prefix.is_some() {
                        return None;
                    }
                    save_prefix = Some(val.to_string());
                } else if tok == "--save-prefix" {
                    if is_ci || save_prefix.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    save_prefix = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--loglevel=") {
                    if seen_loglevel {
                        return None;
                    }
                    seen_loglevel = true;
                    overrides.insert("loglevel".to_string(), val.to_string());
                } else if tok == "--loglevel" {
                    if seen_loglevel {
                        return None;
                    }
                    seen_loglevel = true;
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    overrides.insert("loglevel".to_string(), val.clone());
                } else if let Some(val) = tok.strip_prefix("--audit=") {
                    if audit.is_some() || no_audit {
                        return None;
                    }
                    audit = Some(parse_opt_bool_val(val)?);
                } else if let Some(val) = tok.strip_prefix("--fund=") {
                    if fund.is_some() || no_fund {
                        return None;
                    }
                    fund = Some(parse_opt_bool_val(val)?);
                } else if let Some(val) = tok.strip_prefix("--package-lock=") {
                    if package_lock.is_some() || no_package_lock {
                        return None;
                    }
                    package_lock = Some(parse_opt_bool_val(val)?);
                } else if let Some(val) = tok.strip_prefix("--format-package-lock=") {
                    if format_package_lock.is_some() || no_format_package_lock {
                        return None;
                    }
                    format_package_lock = Some(parse_opt_bool_val(val)?);
                } else if let Some(val) = tok.strip_prefix("--bin-links=") {
                    if bin_links.is_some() || no_bin_links {
                        return None;
                    }
                    bin_links = Some(parse_opt_bool_val(val)?);
                } else if let Some(val) = tok.strip_prefix("--detached-trash=") {
                    if seen_detached_trash {
                        return None;
                    }
                    seen_detached_trash = true;
                    detached_trash = parse_opt_bool_val(val)?;
                } else if tok == "--detached-trash" {
                    if seen_detached_trash {
                        return None;
                    }
                    seen_detached_trash = true;
                    i += 1;
                    let val = rest.get(i)?;
                    detached_trash = parse_opt_bool_val(val)?;
                } else {
                    match tok {
                        "--offline" if !offline => offline = true,
                        "-f" | "--force" if !force => force = true,
                        "--ignore-scripts" if !ignore_scripts => ignore_scripts = true,
                        "--foreground-scripts" if !foreground_scripts => foreground_scripts = true,
                        "--strict-sandbox" if !strict_sandbox => strict_sandbox = true,
                        "--legacy-peer-deps" if !legacy_peer_deps => legacy_peer_deps = true,
                        "--strict-peer-deps" if !strict_peer_deps => strict_peer_deps = true,
                        "--package-lock-only" if !package_lock_only => package_lock_only = true,
                        "--no-package-lock" if !no_package_lock && package_lock.is_none() => {
                            no_package_lock = true;
                        }
                        "--package-lock" if package_lock.is_none() && !no_package_lock => {
                            if let Some(val) = rest.get(i + 1).and_then(|v| parse_opt_bool_val(v)) {
                                i += 1;
                                package_lock = Some(val);
                            } else {
                                package_lock = Some(true);
                            }
                        }
                        "--no-format-package-lock"
                            if !no_format_package_lock && format_package_lock.is_none() =>
                        {
                            no_format_package_lock = true;
                        }
                        "--format-package-lock"
                            if format_package_lock.is_none() && !no_format_package_lock =>
                        {
                            if let Some(val) = rest.get(i + 1).and_then(|v| parse_opt_bool_val(v)) {
                                i += 1;
                                format_package_lock = Some(val);
                            } else {
                                format_package_lock = Some(true);
                            }
                        }
                        "--dry-run" if !dry_run => dry_run = true,
                        "--no-audit" if !no_audit && audit.is_none() => no_audit = true,
                        "--audit" if audit.is_none() && !no_audit => {
                            if let Some(val) = rest.get(i + 1).and_then(|v| parse_opt_bool_val(v)) {
                                i += 1;
                                audit = Some(val);
                            } else {
                                audit = Some(true);
                            }
                        }
                        "--no-fund" if !no_fund && fund.is_none() => no_fund = true,
                        "--fund" if fund.is_none() && !no_fund => {
                            if let Some(val) = rest.get(i + 1).and_then(|v| parse_opt_bool_val(v)) {
                                i += 1;
                                fund = Some(val);
                            } else {
                                fund = Some(true);
                            }
                        }
                        "--no-bin-links" if !no_bin_links && bin_links.is_none() => {
                            no_bin_links = true;
                        }
                        "--bin-links" if bin_links.is_none() && !no_bin_links => {
                            if let Some(val) = rest.get(i + 1).and_then(|v| parse_opt_bool_val(v)) {
                                i += 1;
                                bin_links = Some(val);
                            } else {
                                bin_links = Some(true);
                            }
                        }
                        "--workspace-root" | "--include-workspace-root" if !workspace_root => {
                            workspace_root = true;
                        }
                        "--workspaces" if !workspaces => workspaces = true,
                        "--timing" if !timing => timing = true,
                        "--wait-for-trash" | "--wait-trash" if !wait_for_trash => {
                            wait_for_trash = true;
                        }
                        "--json" if !json => json = true,
                        "-s" | "--silent" => {
                            overrides.insert("loglevel".to_string(), "silent".to_string());
                        }
                        "--prefer-offline" => {
                            overrides.insert("prefer-offline".to_string(), "true".to_string());
                        }
                        "--prefer-online" => {
                            overrides.insert("prefer-online".to_string(), "true".to_string());
                        }
                        "--prefer-dedupe" => {
                            overrides.insert("prefer-dedupe".to_string(), "true".to_string());
                        }
                        "--install-links" => {
                            overrides.insert("install-links".to_string(), "true".to_string());
                        }
                        "-D" | "--save-dev" if !is_ci && !save_dev => save_dev = true,
                        "-E" | "--save-exact" if !is_ci && !save_exact => save_exact = true,
                        "-P" | "-S" | "--save-prod" | "--save" if !is_ci && !save_prod => {
                            save_prod = true;
                        }
                        "-O" | "--save-optional" if !is_ci && !save_optional => {
                            save_optional = true;
                        }
                        "--save-peer" if !is_ci && !save_peer => save_peer = true,
                        "--no-save" if !is_ci && !no_save => no_save = true,
                        "-g" | "--global" if !is_ci && !global => global = true,
                        t if !t.starts_with('-') && !is_ci => packages.push(t.to_string()),
                        _ => return None,
                    }
                }
                i += 1;
            }
            let command = if is_ci {
                Commands::Ci {
                    registry,
                    cache,
                    offline,
                    force,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    omit,
                    legacy_peer_deps,
                    strict_peer_deps,
                    package_lock_only,
                    include,
                    no_package_lock,
                    no_format_package_lock,
                    format_package_lock,
                    package_lock,
                    lockfile_version,
                    dry_run,
                    os,
                    cpu,
                    libc,
                    no_audit,
                    audit,
                    no_fund,
                    fund,
                    workspace_root,
                    workspace,
                    workspaces,
                    timing,
                    install_strategy,
                    wait_for_trash,
                    detached_trash,
                    json,
                    no_bin_links,
                    bin_links,
                }
            } else {
                Commands::Install {
                    packages,
                    registry,
                    cache,
                    offline,
                    force,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    legacy_peer_deps,
                    strict_peer_deps,
                    package_lock_only,
                    omit,
                    include,
                    no_package_lock,
                    no_format_package_lock,
                    format_package_lock,
                    lockfile_version,
                    package_lock,
                    dry_run,
                    os,
                    cpu,
                    libc,
                    no_audit,
                    audit,
                    no_fund,
                    fund,
                    workspace_root,
                    workspace,
                    workspaces,
                    save_dev,
                    save_exact,
                    save_prefix,
                    save_prod,
                    save_optional,
                    save_peer,
                    no_save,
                    global,
                    prefix,
                    timing,
                    install_strategy,
                    wait_for_trash,
                    detached_trash,
                    json,
                    no_bin_links,
                    bin_links,
                }
            };
            if let Some(uc) = pending_userconfig {
                rnpm_config::set_process_userconfig(uc);
            }
            if let Some(gc) = pending_globalconfig {
                rnpm_config::set_process_globalconfig(gc);
            }
            Some((Cli { command }, overrides))
        }
        "run" | "run-script" | "rum" | "urn" => {
            let mut script: Option<String> = None;
            let mut script_args = Vec::new();
            let mut workspaces = false;
            let mut workspace = Vec::new();
            let mut filter = Vec::new();
            let mut scope = Vec::new();
            let mut if_present = false;
            let mut ignore_scripts = false;
            let mut foreground_scripts = false;
            let mut strict_sandbox = false;
            let mut workspace_root = false;
            let mut in_dashdash = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if in_dashdash {
                    script_args.push(rest[i].clone());
                } else if tok == "--" {
                    script.as_ref()?;
                    in_dashdash = true;
                } else if tok == "--workspaces" {
                    workspaces = true;
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else if let Some(val) = tok.strip_prefix("--filter=") {
                    filter.push(val.to_string());
                } else if tok == "--filter" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    filter.push(val.clone());
                } else if let Some(val) = tok.strip_prefix("--scope=") {
                    scope.push(val.to_string());
                } else if tok == "--scope" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    scope.push(val.clone());
                } else if tok == "--if-present" {
                    if_present = true;
                } else if tok == "--ignore-scripts" {
                    ignore_scripts = true;
                } else if tok == "--foreground-scripts" {
                    foreground_scripts = true;
                } else if tok == "--strict-sandbox" {
                    strict_sandbox = true;
                } else if tok == "--workspace-root" || tok == "--include-workspace-root" {
                    workspace_root = true;
                } else if tok == "-s" || tok == "--silent" {
                    overrides.insert("loglevel".to_string(), "silent".to_string());
                } else if tok.starts_with('-') {
                    return None;
                } else if script.is_none() {
                    script = Some(rest[i].clone());
                } else {
                    script_args.push(rest[i].clone());
                }
                i += 1;
            }
            Some((
                Cli {
                    command: Commands::Run {
                        script,
                        args: script_args,
                        workspaces,
                        workspace,
                        filter,
                        scope,
                        if_present,
                        ignore_scripts,
                        foreground_scripts,
                        strict_sandbox,
                        workspace_root,
                    },
                },
                overrides,
            ))
        }
        "test" | "tst" | "t" | "start" | "stop" | "restart" => {
            let mut script_args = Vec::new();
            let mut workspaces = false;
            let mut workspace = Vec::new();
            let mut if_present = false;
            let mut ignore_scripts = false;
            let mut foreground_scripts = false;
            let mut strict_sandbox = false;
            let mut workspace_root = false;
            let mut in_dashdash = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if in_dashdash {
                    script_args.push(rest[i].clone());
                } else if tok == "--" {
                    in_dashdash = true;
                } else if tok == "--workspaces" {
                    workspaces = true;
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else if tok == "--if-present" {
                    if_present = true;
                } else if tok == "--ignore-scripts" {
                    ignore_scripts = true;
                } else if tok == "--foreground-scripts" {
                    foreground_scripts = true;
                } else if tok == "--strict-sandbox" {
                    strict_sandbox = true;
                } else if tok == "--workspace-root" || tok == "--include-workspace-root" {
                    workspace_root = true;
                } else if tok == "-s" || tok == "--silent" {
                    overrides.insert("loglevel".to_string(), "silent".to_string());
                } else if tok.starts_with('-') {
                    return None;
                } else {
                    script_args.push(rest[i].clone());
                }
                i += 1;
            }
            let command = match cmd_name {
                "start" => Commands::Start {
                    args: script_args,
                    workspaces,
                    workspace,
                    if_present,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    workspace_root,
                },
                "restart" => Commands::Restart {
                    args: script_args,
                    workspaces,
                    workspace,
                    if_present,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    workspace_root,
                },
                "stop" => Commands::Stop {
                    args: script_args,
                    workspaces,
                    workspace,
                    if_present,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    workspace_root,
                },
                _ => Commands::Test {
                    args: script_args,
                    workspaces,
                    workspace,
                    if_present,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    workspace_root,
                },
            };
            Some((Cli { command }, overrides))
        }
        "exec" | "x" => {
            let mut call = None;
            let mut package = String::new();
            let mut exec_args = Vec::new();
            let mut yes = false;
            let mut no_yes = false;
            let mut packages = Vec::new();
            let mut registry = None;
            let mut cache = None;
            let mut offline = false;
            let mut workspace = Vec::new();
            let mut workspaces = false;
            let mut workspace_root = false;
            let mut has_positional = false;
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if tok == "--" {
                    i += 1;
                    if has_positional || call.is_some() {
                        exec_args.extend(rest[i..].iter().cloned());
                    } else if i < rest.len() {
                        package = rest[i].clone();
                        exec_args.extend(rest[i + 1..].iter().cloned());
                    }
                    break;
                } else if has_positional {
                    if tok.starts_with('-') {
                        return None;
                    }
                    exec_args.push(rest[i].clone());
                } else if let Some(val) = tok.strip_prefix("--call=") {
                    if call.is_some() {
                        return None;
                    }
                    call = Some(val.to_string());
                } else if tok == "-c" || tok == "--call" {
                    if call.is_some() {
                        return None;
                    }
                    i += 1;
                    call = Some(rest.get(i)?.clone());
                } else if let Some(val) = tok.strip_prefix("--package=") {
                    packages.push(val.to_string());
                } else if tok == "-p" || tok == "--package" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    packages.push(val.clone());
                } else if let Some(val) = tok.strip_prefix("--registry=") {
                    if registry.is_some() {
                        return None;
                    }
                    registry = Some(val.to_string());
                } else if tok == "--registry" {
                    if registry.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    registry = Some(val.clone());
                } else if let Some(val) = tok.strip_prefix("--cache=") {
                    if cache.is_some() || val.is_empty() {
                        return None;
                    }
                    cache = Some(PathBuf::from(val));
                } else if tok == "--cache" {
                    if cache.is_some() {
                        return None;
                    }
                    i += 1;
                    let val = rest.get(i)?;
                    if val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    cache = Some(PathBuf::from(val));
                } else if let Some(val) = tok.strip_prefix("--workspace=") {
                    workspace.push(val.to_string());
                } else if tok == "-w" || tok == "--workspace" {
                    i += 1;
                    let val = rest.get(i)?;
                    if val.starts_with('-') {
                        return None;
                    }
                    workspace.push(val.clone());
                } else {
                    match tok {
                        "-y" | "--yes" => {
                            yes = true;
                            no_yes = false;
                            overrides.insert("yes".to_string(), "true".to_string());
                        }
                        "--no-yes" => {
                            no_yes = true;
                            yes = false;
                            overrides.insert("yes".to_string(), "false".to_string());
                        }
                        "--offline" => offline = true,
                        "--workspaces" => workspaces = true,
                        "--workspace-root" | "--include-workspace-root" => workspace_root = true,
                        "-s" | "--silent" => {
                            overrides.insert("loglevel".to_string(), "silent".to_string());
                        }
                        t if !t.starts_with('-') => {
                            if call.is_some() {
                                return None;
                            }
                            has_positional = true;
                            package = t.to_string();
                        }
                        _ => return None,
                    }
                }
                i += 1;
            }
            Some((
                Cli {
                    command: Commands::Exec {
                        call,
                        package,
                        args: exec_args,
                        yes,
                        no_yes,
                        packages,
                        registry,
                        cache,
                        offline,
                        workspace,
                        workspaces,
                        workspace_root,
                    },
                },
                overrides,
            ))
        }
        "dedupe" | "deduplicate" | "ddp" | "find-dupes" => {
            let is_find_dupes = cmd_name == "find-dupes";
            let mut packages = Vec::new();
            let mut dry_run = is_find_dupes;
            let mut no_audit = false;
            let mut no_fund = false;
            for tok in rest {
                match tok.as_str() {
                    "--dry-run" if !is_find_dupes => dry_run = true,
                    "--no-audit" if !is_find_dupes => {
                        no_audit = true;
                        overrides.insert("audit".to_string(), "false".to_string());
                    }
                    "--no-fund" if !is_find_dupes => {
                        no_fund = true;
                        overrides.insert("fund".to_string(), "false".to_string());
                    }
                    "--json" => {
                        overrides.insert("json".to_string(), "true".to_string());
                    }
                    "-s" | "--silent" => {
                        overrides.insert("loglevel".to_string(), "silent".to_string());
                    }
                    t if !t.starts_with('-') => packages.push(t.to_string()),
                    _ => return None,
                }
            }
            let command = if is_find_dupes {
                Commands::FindDupes { packages }
            } else {
                Commands::Dedupe {
                    packages,
                    dry_run,
                    no_audit,
                    no_fund,
                }
            };
            Some((Cli { command }, overrides))
        }
        "version" => {
            let mut json = false;
            for tok in rest {
                match tok.as_str() {
                    "--json" => json = true,
                    "-s" | "--silent" => {
                        overrides.insert("loglevel".to_string(), "silent".to_string());
                    }
                    _ => return None,
                }
            }
            Some((
                Cli {
                    command: Commands::Version {
                        newversion: None,
                        preid: None,
                        message: None,
                        allow_same_version: false,
                        no_git_tag_version: false,
                        no_commit_hooks: false,
                        sign_git_tag: false,
                        force: false,
                        ignore_scripts: false,
                        json,
                        workspace: Vec::new(),
                        workspaces: false,
                        include_workspace_root: false,
                    },
                },
                overrides,
            ))
        }
        _ => None,
    }
}

fn init_cli_request_context(command_name: &str, config: &rnpm_config::Config) {
    let explicit_ua = config.npmrc.settings.get("user-agent").cloned();
    let workspaces = config.get_bool("workspaces") == Some(true)
        || config.get("workspace").is_some_and(|v| !v.is_empty());
    rnpm_registry::client::set_cli_request_context_lazy(
        command_name.to_string(),
        explicit_ua,
        crate::node_info::npm_user_agent,
        workspaces,
    );
}

fn main() {
    // Fast path: internal detached trash worker and bare `--version` / `-v` / `-V`
    // before mutating process env vars, initializing tracing, or allocating CLI vectors.
    let mut raw_args_os = std::env::args_os();
    let arg0_os = raw_args_os.next();
    let arg1_os = raw_args_os.next();
    let arg2_os = raw_args_os.next();
    let is_npx = arg0_os
        .as_ref()
        .is_some_and(|a| npx::is_npx_argv0(&a.to_string_lossy()));

    if let Some(ref first) = arg1_os {
        if first == "__internal_clean_trash" {
            if let Some(p) = arg2_os {
                let _ = rnpm_fs::remove_dir_all_safe(&PathBuf::from(p));
            }
            for path_arg in raw_args_os {
                let _ = rnpm_fs::remove_dir_all_safe(&PathBuf::from(path_arg));
            }
            std::process::exit(0);
        }
        if !is_npx
            && arg2_os.is_none()
            && (first == "--version" || first == "-v" || first == "-V")
        {
            println!("{}", crate::version::NPM_VERSION);
            std::process::exit(0);
        }
    }

    // Suppress mimalloc warning output on stderr under high memory pressure
    if std::env::var_os("MIMALLOC_SHOW_ERRORS").is_none() {
        std::env::set_var("MIMALLOC_SHOW_ERRORS", "0");
    }
    if std::env::var_os("MIMALLOC_VERBOSE").is_none() {
        std::env::set_var("MIMALLOC_VERBOSE", "0");
    }

    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .try_init();
    }

    let mut raw_args_vec = Vec::with_capacity(4);
    if let Some(a0) = arg0_os {
        raw_args_vec.push(a0.to_string_lossy().into_owned());
    }
    if let Some(a1) = arg1_os {
        raw_args_vec.push(a1.to_string_lossy().into_owned());
    }
    if let Some(a2) = arg2_os {
        raw_args_vec.push(a2.to_string_lossy().into_owned());
    }
    for a in raw_args_os {
        raw_args_vec.push(a.to_string_lossy().into_owned());
    }

    let (cli_silent_flag, cli_forced_flag) = {
        let mut silent = false;
        let mut forced = false;
        for a in raw_args_vec.iter().skip(1).take_while(|a| a.as_str() != "--") {
            if a == "-s" || a == "--silent" || a == "--loglevel=silent" {
                silent = true;
            } else if a == "--force" || a == "-f" || a == "--force=true" {
                forced = true;
            }
        }
        (silent, forced)
    };

    let effective_args: Vec<String> = if is_npx {
        let mut new_args = vec![raw_args_vec[0].clone()];
        new_args.extend(npx::translate_npx_args(&raw_args_vec[1..]));
        new_args
    } else {
        raw_args_vec
    };

    let needs_scoped_registry_extract = effective_args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a.contains(":registry") || a.contains("/registry"));
    let (filtered_args, scoped_registries) = if needs_scoped_registry_extract {
        extract_scoped_registries(effective_args)
    } else {
        (effective_args, BTreeMap::new())
    };
    let warn_workspaces = filtered_args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "-ws");
    let needs_arg_normalization = filtered_args.iter().enumerate().any(|(idx, a)| {
        (idx == 1 && a == "-v")
            || a == "--production"
            || a == "--legacy-bundling"
            || a == "--global-style"
            || a == "-ws"
            || a == "-wa"
            || a.starts_with("-ws=")
            || a.starts_with("--git-tag-version")
            || a.starts_with("--commit-hooks")
    });
    let filtered_args = if needs_arg_normalization {
        normalize_cli_args(filtered_args)
    } else {
        filtered_args
    };

    if let Some((_, msg)) = check_unsupported_cli_invocation(&filtered_args) {
        eprintln!("{msg}");
        std::process::exit(1);
    }

    let inv_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let fast_parsed = try_parse_fast_command_with_overrides(&filtered_args);
    let (filtered_args, cached_cmd, fast_cli_opt) = if let Some((fast_cli, overrides)) = fast_parsed
    {
        if !overrides.is_empty() {
            rnpm_config::set_process_cli_overrides(overrides);
        }
        (filtered_args, None, Some(fast_cli))
    } else {
        let (preprocessed, cmd) = preprocess_cli_args_with_cmd(filtered_args);
        (preprocessed, cmd, None)
    };
    if !scoped_registries.is_empty() {
        let mut overrides = rnpm_config::get_process_cli_overrides().unwrap_or_default();
        merge_scoped_registries_into_overrides(&scoped_registries, &mut overrides);
        rnpm_config::set_process_cli_overrides(overrides);
    }
    let mut ambient_config: Option<rnpm_config::Config> = None;
    if warn_workspaces {
        let cfg = rnpm_config::Config::load(Some(&inv_cwd)).unwrap_or_default();
        if !matches!(cfg.get("loglevel"), Some("silent" | "error")) {
            eprintln!("npm warn -ws is not a valid single-hyphen cli flag and will be removed in the future");
        }
        ambient_config = Some(cfg);
    }

    // Ultra-fast fallback for `rnpm run <script>` with unrecognized forwarded flags (without `--`)
    if fast_cli_opt.is_none()
        && filtered_args.get(1).map(|s| s.as_str()) == Some("run")
        && !filtered_args
            .iter()
            .take_while(|a| a.as_str() != "--")
            .any(|a| {
                a == "--help"
                    || a == "-h"
                    || a == "--workspaces"
                    || a == "-ws"
                    || a.starts_with("--workspaces=")
                    || a == "-w"
                    || a.starts_with("-w=")
                    || a == "--workspace"
                    || a.starts_with("--workspace=")
                    || a == "--filter"
                    || a.starts_with("--filter=")
                    || a == "--scope"
                    || a.starts_with("--scope=")
                    || a == "--workspace-root"
                    || a.starts_with("--workspace-root=")
                    || a == "--include-workspace-root"
                    || a.starts_with("--include-workspace-root=")
            })
    {
        let mut script_name = None;
        let mut script_args = Vec::new();
        let mut if_present = false;
        let mut ignore_scripts = false;
        let mut foreground_scripts = false;
        let mut strict_sandbox = false;

        let mut in_dashdash = false;
        for arg in &filtered_args[2..] {
            if in_dashdash {
                script_args.push(arg.clone());
            } else if arg == "--" {
                in_dashdash = true;
            } else if arg == "--if-present" {
                if_present = true;
            } else if arg == "--ignore-scripts" {
                ignore_scripts = true;
            } else if arg == "--foreground-scripts" {
                foreground_scripts = true;
            } else if arg == "--strict-sandbox" {
                strict_sandbox = true;
            } else if arg == "--workspace-root"
                || arg == "--include-workspace-root"
                || arg == "--scope"
                || arg == "--filter"
                || arg.starts_with("--scope=")
                || arg.starts_with("--filter=")
            {
                // npm run CLI flags, not forwarded script arguments
            } else if !arg.starts_with('-') && script_name.is_none() {
                script_name = Some(arg.clone());
            } else {
                script_args.push(arg.clone());
            }
        }

        if let Some(script) = script_name {
            let cli_overrides = rnpm_config::get_process_cli_overrides();
            let current_dir = apply_cli_prefix(inv_cwd.clone(), cli_overrides.as_ref());
            let run_config = match ambient_config {
                Some(cfg)
                    if should_reuse_ambient_config(&current_dir, &inv_cwd, cli_overrides.as_ref()) =>
                {
                    cfg
                }
                _ => rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default(),
            };

            if let Err(err) = execute_run_sync_with_config(
                current_dir,
                script,
                script_args,
                if_present,
                ignore_scripts,
                foreground_scripts,
                strict_sandbox,
                &run_config,
            ) {
                finish_cli_error(&err);
            }
            std::process::exit(0);
        }
    }

    let parse_res = if let Some(fast_cli) = fast_cli_opt {
        Ok(fast_cli)
    } else {
        match cached_cmd {
            Some(mut cmd) => cmd
                .try_get_matches_from_mut(&filtered_args)
                .and_then(|mut matches| {
                    <Cli as clap::FromArgMatches>::from_arg_matches_mut(&mut matches)
                }),
            None => Cli::try_parse_from(&filtered_args),
        }
    };
    let mut cli = match parse_res {
        Ok(c) => c,
        Err(e) => {
            if !e.use_stderr() {
                print!("{e}");
                std::process::exit(0);
            }
            let rendered = e.render().to_string();
            if rendered.contains("unrecognized subcommand") {
                let first_arg = filtered_args.get(1).cloned().unwrap_or_default();
                println!("Unknown command: \"{first_arg}\"\n\nTo see a list of supported npm commands, run:\n  npm help");
                if json_error_requested() {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "error": { "code": "EUNKNOWNCOMMAND", "summary": "", "detail": "" }
                        }))
                        .unwrap_or_default()
                    );
                }
            } else {
                eprintln!("{rendered}");
            }
            std::process::exit(1);
        }
    };

    let cli_overrides = rnpm_config::get_process_cli_overrides();
    let current_dir = resolve_command_dir(&cli.command, &inv_cwd, cli_overrides.as_ref());

    // Pre-Config::load hot-noop sidecar fast path (stored out-of-tree under `<cache_dir>/.rnpm-fast-noop/`).
    // Skips Config::load, Installer::new, Cache, PackStore, ScriptPolicy, and Tokio on hit.
    let mut pre_config_hit: Option<(rnpm_config::Config, rnpm_install::PreConfigHotNoopHit)> = None;
    let reused_ambient = ambient_config
        .as_ref()
        .is_some_and(|_| should_reuse_ambient_config(&current_dir, &inv_cwd, cli_overrides.as_ref()));
    let cli_blocks_pre_config = cli_overrides.as_ref().is_some_and(|o| {
        o.contains_key("prefix")
            || o.contains_key("force")
            || o.contains_key("timing")
            || o.contains_key("json")
            || o.contains_key("long")
            || o.contains_key("global")
            || o.contains_key("dry-run")
            || o.contains_key("workspace")
            || o.contains_key("workspaces")
            || o.get("loglevel").is_some_and(|v| v == "error")
    });
    let env_timing_set = std::env::var("RNPM_TIMING")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !reused_ambient
        && scoped_registries.is_empty()
        && !cli_blocks_pre_config
        && !env_timing_set
    {
        if let Commands::Install {
            ref packages,
            ref registry,
            ref cache,
            offline,
            force,
            ignore_scripts,
            foreground_scripts,
            strict_sandbox,
            ref omit,
            legacy_peer_deps,
            strict_peer_deps,
            package_lock_only,
            ref include,
            no_package_lock,
            no_format_package_lock,
            format_package_lock,
            lockfile_version,
            package_lock,
            dry_run,
            ref os,
            ref cpu,
            ref libc,
            no_audit,
            audit,
            no_fund,
            fund,
            workspace_root,
            ref workspace,
            workspaces,
            save_dev,
            save_exact,
            ref save_prefix,
            save_prod,
            save_optional,
            save_peer,
            no_save,
            global,
            ref prefix,
            timing,
            ref install_strategy,
            json,
            no_bin_links,
            bin_links,
            ..
        } = cli.command
        {
            if packages.is_empty()
                && !force
                && !dry_run
                && !package_lock_only
                && !global
                && !workspaces
                && workspace.is_empty()
                && !workspace_root
                && prefix.is_none()
                && !json
                && !timing
                && audit != Some(true)
                && fund != Some(true)
                && !save_dev
                && !save_exact
                && save_prefix.is_none()
                && !save_prod
                && !save_optional
                && !save_peer
                && !no_save
                && rnpm_install::resolve_fast_noop_stamp_path(&current_dir, cache.as_deref())
                    .is_file()
                && rnpm_config::find_workspace_root(&current_dir).is_none()
            {
                let pre_install_start = std::time::Instant::now();
                let cli_silent = cli_overrides
                    .as_ref()
                    .and_then(|o| o.get("loglevel"))
                    .is_some_and(|v| v == "silent");
                let query = rnpm_install::PreConfigNoopQuery {
                    project_dir: &current_dir,
                    omit,
                    include,
                    ignore_scripts,
                    foreground_scripts,
                    strict_sandbox,
                    legacy_peer_deps,
                    strict_peer_deps,
                    offline,
                    bin_links_override: if no_bin_links { Some(false) } else { bin_links },
                    silent: cli_silent,
                    install_strategy: install_strategy.as_deref(),
                    os: os.as_deref(),
                    cpu: cpu.as_deref(),
                    libc: libc.as_deref(),
                    registry_url: registry.as_deref(),
                    cache_dir: cache.as_deref(),
                    package_lock_override: package_lock,
                    no_package_lock,
                    format_package_lock_override: format_package_lock,
                    no_format_package_lock,
                    lockfile_version,
                };
                if let Ok(Some(hit)) = rnpm_install::try_pre_config_hot_noop_sync(&query) {
                    let audit_val = if no_audit || audit == Some(false) {
                        false
                    } else {
                        hit.default_audit
                    };
                    let fund_val = if no_fund || fund == Some(false) {
                        false
                    } else {
                        hit.default_fund
                    };
                    let effective_silent = cli_silent || hit.default_silent;
                    let install_offline = offline || hit.default_offline;
                    if !audit_val || install_offline {
                        let funding = if !fund_val {
                            0
                        } else if let Some(c) = hit.funding_count {
                            c
                        } else {
                            audit::count_funding_packages_with_lockfile(&current_dir, None)
                        };
                        let report = rnpm_install::ReifyReport {
                            changes: Vec::new(),
                            inventory: hit.inventory,
                            peer_warnings: Vec::new(),
                        };
                        let out_opts = reify_output::ReifyOutputOptions {
                            json: false,
                            silent: effective_silent,
                            warnings: !effective_silent,
                            dry_run: false,
                            long: false,
                            fund: fund_val,
                            global: false,
                            audit_command: false,
                        };
                        if let Err(err) = reify_output::print_with_lockfile(
                            &current_dir,
                            &report,
                            None,
                            funding,
                            &out_opts,
                            pre_install_start.elapsed(),
                            None,
                        ) {
                            finish_cli_error(&err);
                        }
                        let _ = std::io::Write::flush(&mut std::io::stdout());
                        let _ = std::io::Write::flush(&mut std::io::stderr());
                        std::process::exit(0);
                    }
                    let cfg = rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default();
                    pre_config_hit = Some((cfg, hit));
                }
            }
        }
    }

    let pre_config_hit_summary = pre_config_hit.as_ref().map(|(_, hit)| hit.clone());
    let effective_config = if let Some((cfg, _)) = pre_config_hit {
        cfg
    } else {
        match ambient_config {
            Some(cfg) if should_reuse_ambient_config(&current_dir, &inv_cwd, cli_overrides.as_ref()) => {
                cfg
            }
            _ => rnpm_config::Config::load(Some(&current_dir)).unwrap_or_default(),
        }
    };

    // npm warns whenever force is in effect, whatever the command.
    if !cli_silent_flag && (cli_forced_flag || effective_config.get_bool("force").unwrap_or(false)) {
        eprintln!("npm warn using --force Recommended protections disabled.");
    }

    if filtered_args.get(1).is_some_and(|s| s == "la" || s == "ll") {
        if let Commands::List { ref mut long, .. } = cli.command {
            *long = true;
        }
    }

    // Fast path: synchronous commands executing directly on the main thread without spinning up Tokio
    if let Some(res) = execute_sync_command(&mut cli, &current_dir, &effective_config) {
        if let Err(err) = res {
            finish_cli_error(&err);
        }
        std::process::exit(0);
    }

    enum PrebuiltInstall {
        WithInstaller(
            Box<PreparedInstallExecution>,
            Option<(rnpm_install::InstallSummary, Option<audit::SpeculativeAuditHandle>)>,
        ),
        FastPathAsyncAudit {
            prep_opts: Box<PreparedInstallOptions>,
            summary: rnpm_install::InstallSummary,
            speculative_audit: Option<audit::SpeculativeAuditHandle>,
        },
    }

    // Fast path: eligible clean no-op `install` executes synchronously on the main thread
    // via sidecar stamp BEFORE constructing Installer/Cache/PackStore/RegistryClient or Tokio.
    let prebuilt_install = match &cli.command {
        Commands::Install {
            packages,
            force,
            dry_run,
            package_lock_only,
            global,
            workspace,
            workspaces,
            prefix,
            timing,
            json,
            audit,
            fund,
            ..
        } if packages.is_empty()
            && !*force
            && !*dry_run
            && !*package_lock_only
            && !*global
            && workspace.is_empty()
            && !*workspaces
            && prefix.is_none()
            && !*timing
            && !*json
            && *audit != Some(true)
            && *fund != Some(true)
            && !effective_config.get_bool("force").unwrap_or(false)
            && (pre_config_hit_summary.is_some()
                || current_dir.join("node_modules/.package-lock.json").is_file()) =>
        {
            let install_cmd = std::mem::replace(
                &mut cli.command,
                Commands::Prefix { global: false },
            );
            let prep_opts = match prepare_install_options(
                install_cmd,
                &current_dir,
                &effective_config,
            ) {
                Ok(p) => p,
                Err(err) => finish_cli_error(&err),
            };
            let mut speculative_audit = prep_opts.spawn_speculative_audit();

            let pre_installer_hit = if let Some(hit) = pre_config_hit_summary
                .filter(|_| !prep_opts.timing_val && prep_opts.report_dir == current_dir)
            {
                Some(rnpm_install::InstallSummary {
                    packages_installed: 0,
                    reify: Some(rnpm_install::ReifyReport {
                        changes: Vec::new(),
                        inventory: hit.inventory,
                        peer_warnings: Vec::new(),
                    }),
                    cache_hits: 0,
                    cache_misses: 0,
                    lockfile_path: hit.lockfile_path,
                    timing: None,
                    funding_count: hit.funding_count,
                })
            } else if !prep_opts.timing_val && prep_opts.report_dir == current_dir {
                match rnpm_install::try_pre_installer_hot_noop_sync(&prep_opts.options) {
                    Ok(hit) => hit,
                    Err(err) => finish_cli_error(&err),
                }
            } else {
                None
            };

            if let Some(summary) = pre_installer_hit {
                let sync_handle = speculative_audit
                    .take()
                    .filter(|h| h.is_lockfile_unchanged());
                let audit_resolution = match sync_handle {
                    Some(handle) => handle.try_finish_sync(),
                    None => audit::SyncAuditOutcome::Done(None),
                };
                match audit_resolution {
                    audit::SyncAuditOutcome::Done(spec_done)
                        if spec_done.is_some() || !prep_opts.audit_val =>
                    {
                        let (spec_lock, spec_report) = match spec_done {
                            Some((lf, rep)) => (Some(lf), Some(rep)),
                            None => (None, None),
                        };
                        let lock_ref = spec_lock.as_ref();
                        let funding = resolve_funding_count_sync(
                            &prep_opts.report_dir,
                            &summary,
                            prep_opts.fund_val,
                            prep_opts.dry_run,
                            lock_ref,
                        );
                        if let Err(err) = render_install_or_ci_summary(
                            &prep_opts.report_dir,
                            &summary,
                            &prep_opts.effective_config,
                            prep_opts.fund_val,
                            prep_opts.dry_run,
                            prep_opts.effective_silent,
                            prep_opts.json,
                            prep_opts.timing_val,
                            prep_opts.start_time.elapsed(),
                            lock_ref,
                            spec_report.as_ref(),
                            funding,
                        ) {
                            finish_cli_error(&err);
                        }
                        let _ = std::io::Write::flush(&mut std::io::stdout());
                        let _ = std::io::Write::flush(&mut std::io::stderr());
                        std::process::exit(0);
                    }
                    audit::SyncAuditOutcome::Done(_) => {
                        Some(PrebuiltInstall::FastPathAsyncAudit {
                            prep_opts: Box::new(prep_opts),
                            summary,
                            speculative_audit: None,
                        })
                    }
                    audit::SyncAuditOutcome::NeedsAsync(async_handle) => {
                        Some(PrebuiltInstall::FastPathAsyncAudit {
                            prep_opts: Box::new(prep_opts),
                            summary,
                            speculative_audit: Some(async_handle),
                        })
                    }
                }
            } else {
                if let Err(err) =
                    enforce_dev_engines_with_config(&prep_opts.report_dir, &prep_opts.effective_config)
                {
                    finish_cli_error(&err);
                }
                let mut prep = match prep_opts.into_execution(speculative_audit) {
                    Ok(p) => p,
                    Err(err) => finish_cli_error(&err),
                };
                match prep.installer.try_hot_noop_sync() {
                    Ok(Some(summary)) => {
                        let sync_handle = prep
                            .speculative_audit
                            .take()
                            .filter(|h| h.is_lockfile_unchanged());
                        let audit_resolution = match sync_handle {
                            Some(handle) => handle.try_finish_sync(),
                            None => audit::SyncAuditOutcome::Done(None),
                        };
                        match audit_resolution {
                            audit::SyncAuditOutcome::Done(spec_done)
                                if spec_done.is_some() || !prep.audit_val =>
                            {
                                let (spec_lock, spec_report) = match spec_done {
                                    Some((lf, rep)) => (Some(lf), Some(rep)),
                                    None => (None, None),
                                };
                                let lock_ref = prep
                                    .installer
                                    .last_lockfile()
                                    .or(spec_lock.as_ref());
                                let funding = resolve_funding_count_sync(
                                    &prep.report_dir,
                                    &summary,
                                    prep.fund_val,
                                    prep.dry_run,
                                    lock_ref,
                                );
                                if let Err(err) = render_install_or_ci_summary(
                                    &prep.report_dir,
                                    &summary,
                                    &prep.effective_config,
                                    prep.fund_val,
                                    prep.dry_run,
                                    prep.effective_silent,
                                    prep.json,
                                    prep.timing_val,
                                    prep.start_time.elapsed(),
                                    lock_ref,
                                    spec_report.as_ref(),
                                    funding,
                                ) {
                                    finish_cli_error(&err);
                                }
                                let _ = std::io::Write::flush(&mut std::io::stdout());
                                let _ = std::io::Write::flush(&mut std::io::stderr());
                                std::process::exit(0);
                            }
                            audit::SyncAuditOutcome::Done(_) => {
                                Some(PrebuiltInstall::WithInstaller(
                                    Box::new(prep),
                                    Some((summary, None)),
                                ))
                            }
                            audit::SyncAuditOutcome::NeedsAsync(async_handle) => Some(
                                PrebuiltInstall::WithInstaller(
                                    Box::new(prep),
                                    Some((summary, Some(async_handle))),
                                ),
                            ),
                        }
                    }
                    Ok(None) => Some(PrebuiltInstall::WithInstaller(Box::new(prep), None)),
                    Err(err) => finish_cli_error(&err),
                }
            }
        }
        _ => None,
    };

    init_cli_request_context(
        if prebuilt_install.is_some() {
            "install"
        } else {
            cli.command.command_name()
        },
        &effective_config,
    );

    let use_current_thread_rt = if prebuilt_install.is_some() {
        true
    } else {
        match &cli.command {
            Commands::Install {
                packages,
                offline,
                force,
                ..
            } => {
                packages.is_empty()
                    && (*offline
                        || (!*force
                            && (current_dir.join("node_modules/.package-lock.json").is_file()
                                || current_dir.join("package-lock.json").is_file()
                                || current_dir.join("npm-shrinkwrap.json").is_file())))
            }
            Commands::Ci { .. } => true,
            Commands::Ping { .. }
            | Commands::Whoami { .. }
            | Commands::View { .. }
            | Commands::Search { .. }
            | Commands::Audit { .. }
            | Commands::Outdated { .. }
            | Commands::Token { .. }
            | Commands::DistTag { .. }
            | Commands::Owner { .. }
            | Commands::Access { .. }
            | Commands::Org { .. }
            | Commands::Team { .. }
            | Commands::Profile { .. }
            | Commands::Star { .. }
            | Commands::Stars { .. }
            | Commands::Unstar { .. } => true,
            _ => false,
        }
    };

    let rt = if use_current_thread_rt {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize async runtime")
    } else {
        let worker_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 4))
            .unwrap_or(4);
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .enable_all()
            .build()
            .expect("Failed to initialize async runtime")
    };

    let run_res = match prebuilt_install {
        Some(PrebuiltInstall::WithInstaller(prep, Some((summary, spec_override)))) => {
            rt.block_on(finish_prepared_install_with_summary(
                *prep,
                summary,
                spec_override,
            ))
        }
        Some(PrebuiltInstall::WithInstaller(prep, None)) => {
            rt.block_on(run_prepared_install(*prep))
        }
        Some(PrebuiltInstall::FastPathAsyncAudit {
            prep_opts,
            summary,
            speculative_audit,
        }) => rt.block_on(finish_install_or_ci_output(
            &prep_opts.report_dir,
            &summary,
            &prep_opts.effective_config,
            prep_opts.registry,
            prep_opts.audit_val,
            prep_opts.fund_val,
            prep_opts.dry_run,
            prep_opts.effective_silent,
            prep_opts.json,
            prep_opts.timing_val,
            prep_opts.start_time.elapsed(),
            None,
            speculative_audit,
        )),
        None => rt.block_on(run_cli_with_config(cli, None, Some(effective_config))),
    };

    if let Err(err) = run_res {
        if err.is::<audit::AuditThresholdError>() {
            std::process::exit(1);
        }
        finish_cli_error(&err);
    }
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let _ = std::io::Write::flush(&mut std::io::stderr());
    std::mem::forget(rt);
    std::process::exit(0);
}

fn parse_list_depth(value: &str) -> Result<usize, String> {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("infinity") || trimmed.eq_ignore_ascii_case("inf") {
        return Ok(usize::MAX);
    }
    trimmed
        .parse::<usize>()
        .map_err(|e| format!("invalid value '{value}' for '--depth <DEPTH>': {e}"))
}

#[cfg(test)]
mod list_depth_tests {
    use super::parse_list_depth;

    #[test]
    fn parse_list_depth_accepts_infinity_and_numeric_values() {
        assert_eq!(parse_list_depth("Infinity"), Ok(usize::MAX));
        assert_eq!(parse_list_depth("infinity"), Ok(usize::MAX));
        assert_eq!(parse_list_depth("inf"), Ok(usize::MAX));
        assert_eq!(parse_list_depth("0"), Ok(0));
        assert_eq!(parse_list_depth("3"), Ok(3));
        assert!(parse_list_depth("not-a-number").is_err());
    }
}

#[cfg(test)]
mod run_fast_parse_tests {
    use super::{try_parse_fast_command_with_overrides, Commands};

    fn parse(args: &[&str]) -> Option<(Commands, std::collections::BTreeMap<String, String>)> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        try_parse_fast_command_with_overrides(&owned).map(|(cli, ov)| (cli.command, ov))
    }

    #[test]
    fn fast_parses_run_list_and_aliases() {
        for alias in ["run", "run-script", "rum", "urn"] {
            let (cmd, ov) = parse(&["rnpm", alias]).expect("bare run list must fast-parse");
            assert!(ov.is_empty());
            match cmd {
                Commands::Run {
                    script,
                    args,
                    workspaces,
                    workspace,
                    ..
                } => {
                    assert_eq!(script, None);
                    assert!(args.is_empty());
                    assert!(!workspaces);
                    assert!(workspace.is_empty());
                }
                other => panic!("unexpected command: {other:?}"),
            }
        }
    }

    #[test]
    fn fast_parses_run_script_flags_and_forwarded_args() {
        let (cmd, ov) = parse(&[
            "rnpm",
            "run",
            "--if-present",
            "-s",
            "build",
            "--",
            "--watch",
            "src",
        ])
        .expect("run with flags and -- must fast-parse");
        assert_eq!(ov.get("loglevel").map(String::as_str), Some("silent"));
        match cmd {
            Commands::Run {
                script,
                args,
                if_present,
                ..
            } => {
                assert_eq!(script.as_deref(), Some("build"));
                assert!(if_present);
                assert_eq!(args, vec!["--watch".to_string(), "src".to_string()]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn fast_parser_delegates_dashdash_without_script_and_help() {
        assert!(parse(&["rnpm", "run", "--", "build"]).is_none());
        assert!(parse(&["rnpm", "run", "--help"]).is_none());
        assert!(parse(&["rnpm", "run", "build", "--prefix", "/tmp"]).is_none());
    }
}

#[cfg(test)]
mod tests;
