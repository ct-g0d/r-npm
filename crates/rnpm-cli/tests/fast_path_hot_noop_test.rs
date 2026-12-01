use std::collections::BTreeMap;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn test_pre_config_hot_noop_cli_end_to_end_and_env_invalidations() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let iso = tmp.path().join("iso");
    let cache = iso.join("cache");
    let prefix = iso.join("prefix");
    let appdata = iso.join("appdata");
    let localappdata = iso.join("localappdata");
    let userconfig = iso.join("user.npmrc");
    let globalconfig = iso.join("global.npmrc");
    std::fs::create_dir_all(root.join("node_modules").join("dep-a")).unwrap();
    let logs_dir = iso.join("logs");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::create_dir_all(&appdata).unwrap();
    std::fs::create_dir_all(&localappdata).unwrap();
    std::fs::create_dir_all(&logs_dir).unwrap();
    std::fs::write(&userconfig, "").unwrap();
    std::fs::write(&globalconfig, "").unwrap();

    std::fs::write(
        root.join("package.json"),
        r#"{"name":"cli-fast-noop","version":"1.0.0","dependencies":{"dep-a":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("node_modules").join("dep-a").join("package.json"),
        r#"{"name":"dep-a","version":"1.0.0"}"#,
    )
    .unwrap();

    let mut lockfile = rnpm_lockfile::LockfileV3::new("cli-fast-noop", Some("1.0.0".to_string()));
    let root_pkg = rnpm_lockfile::LockfilePackage {
        dependencies: Some(BTreeMap::from([("dep-a".to_string(), "^1.0.0".to_string())])),
        ..Default::default()
    };
    lockfile.packages.insert("".to_string(), root_pkg);
    let dep_pkg = rnpm_lockfile::LockfilePackage {
        version: Some("1.0.0".to_string()),
        resolved: Some("https://registry.npmjs.org/dep-a/-/dep-a-1.0.0.tgz".to_string()),
        integrity: Some(
            "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                .to_string(),
        ),
        ..Default::default()
    };
    lockfile
        .packages
        .insert("node_modules/dep-a".to_string(), dep_pkg);
    lockfile
        .save_to_file(&root.join("package-lock.json"))
        .unwrap();
    lockfile.save_hidden(&root).unwrap();

    let run_rnpm = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rnpm"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.current_dir(&root)
            .args(args)
            .env("HOME", &iso)
            .env("USERPROFILE", &iso)
            .env("APPDATA", &appdata)
            .env("LOCALAPPDATA", &localappdata)
            .env("NPM_CONFIG_CACHE", &cache)
            .env("NPM_CONFIG_PREFIX", &prefix)
            .env("NPM_CONFIG_LOGS_DIR", &logs_dir)
            .env("NPM_CONFIG_USERCONFIG", &userconfig)
            .env("NPM_CONFIG_GLOBALCONFIG", &globalconfig)
            .env_remove("NODE_ENV")
            .env_remove("npm_config_loglevel")
            .env_remove("npm_config_omit")
            .env_remove("RNPM_TIMING");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // Pass 1: writes out-of-tree sidecar inside isolated cache and leaves node_modules/ clean
    let first = run_rnpm(&["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(
        first.status.success(),
        "first install failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        !root.join("node_modules/.rnpm-fast-noop.v1").exists(),
        "node_modules/.rnpm-fast-noop.v1 must NOT exist inside node_modules/"
    );
    assert!(
        !root.join("node_modules/.rnpm-fastpath.stamp").exists(),
        "no legacy sidecar must exist inside node_modules/"
    );
    let stamp_path = rnpm_install::resolve_fast_noop_stamp_path(&root, Some(&cache));
    assert!(
        stamp_path.is_file(),
        "out-of-tree sidecar stamp should be written inside cache_dir: {}",
        stamp_path.display()
    );
    let first_stdout = String::from_utf8_lossy(&first.stdout);
    assert!(
        first_stdout.contains("up to date in "),
        "stdout={first_stdout}"
    );

    // Pass 2: hits pre-Config::load hot-noop path and emits exact output parity
    let second = run_rnpm(&["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(second.status.success());
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        second_stdout.contains("up to date in "),
        "pre-config hit stdout={second_stdout}"
    );

    // Passing --json must emit JSON, never plain "up to date"
    let json_out = run_rnpm(
        &["install", "--offline", "--no-audit", "--no-fund", "--json"],
        &[],
    );
    assert!(json_out.status.success());
    let json_str = String::from_utf8_lossy(&json_out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(json_str.trim())
        .unwrap_or_else(|e| panic!("expected JSON output, got {json_str:?}: {e}"));
    assert_eq!(parsed["added"], 0);

    // Passing --dry-run must bypass pre-config fast path and still match npm output
    let dry_out = run_rnpm(
        &["install", "--offline", "--no-audit", "--no-fund", "--dry-run"],
        &[],
    );
    assert!(dry_out.status.success());
    let dry_str = String::from_utf8_lossy(&dry_out.stdout);
    assert!(
        dry_str.contains("up to date in "),
        "dry-run stdout={dry_str}"
    );

    // Passing npm_config_loglevel=silent must suppress stdout
    let silent_out = run_rnpm(
        &["install", "--offline", "--no-audit", "--no-fund"],
        &[("npm_config_loglevel", "silent")],
    );
    assert!(
        silent_out.status.success(),
        "silent failed: {}",
        String::from_utf8_lossy(&silent_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&silent_out.stdout).trim().is_empty(),
        "expected silent stdout"
    );

    // Passing --force must bypass fast path, emit the npm --force warning, and try re-fetching (fails offline without tarball)
    let force_out = run_rnpm(
        &["install", "--offline", "--no-audit", "--no-fund", "--force"],
        &[],
    );
    assert!(
        !force_out.status.success(),
        "--force must bypass fast path instead of returning cached up-to-date"
    );
    assert!(
        String::from_utf8_lossy(&force_out.stderr).contains("using --force"),
        "expected --force warning on stderr"
    );

    // Deleted package in node_modules must NOT hit pre-config fast path (fails offline!)
    let _ = std::fs::remove_dir_all(root.join("node_modules").join("dep-a"));
    let missing_out = run_rnpm(&["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(
        !missing_out.status.success(),
        "deleted package must invalidate fast path and fail offline"
    );

    // Restore dep-a and hidden lockfile and re-stamp
    std::fs::create_dir_all(root.join("node_modules").join("dep-a")).unwrap();
    std::fs::write(
        root.join("node_modules").join("dep-a").join("package.json"),
        r#"{"name":"dep-a","version":"1.0.0"}"#,
    )
    .unwrap();
    lockfile.save_hidden(&root).unwrap();
    let restamp = run_rnpm(&["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(
        restamp.status.success(),
        "restamp failed: {}",
        String::from_utf8_lossy(&restamp.stderr)
    );

    // Passing NODE_ENV=production bypasses stale stamp cleanly
    let prod_out = run_rnpm(
        &["install", "--offline", "--no-audit", "--no-fund"],
        &[("NODE_ENV", "production")],
    );
    assert!(prod_out.status.success());

    // Passing extra package arg must NOT print "up to date" via fast path — must try resolving/installing!
    let add_out = run_rnpm(
        &[
            "install",
            "--offline",
            "--no-audit",
            "--no-fund",
            "definitely-missing-pkg-xyz",
        ],
        &[],
    );
    assert!(
        !add_out.status.success(),
        "extra package arg must bypass fast path"
    );
}

#[test]
fn test_pre_config_hot_noop_omit_aliases_npmrc_env_and_workspace_subdir() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let pkg_a = repo.join("packages").join("a");
    let iso = tmp.path().join("iso");
    let cache = iso.join("cache");
    let prefix = iso.join("prefix");
    let appdata = iso.join("appdata");
    let localappdata = iso.join("localappdata");
    let logs_dir = iso.join("logs");
    let userconfig = iso.join("user.npmrc");
    let globalconfig = iso.join("global.npmrc");
    std::fs::create_dir_all(pkg_a.join("node_modules").join("prod-dep")).unwrap();
    std::fs::create_dir_all(pkg_a.join("node_modules").join("dev-dep")).unwrap();
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::create_dir_all(&prefix).unwrap();
    std::fs::create_dir_all(&appdata).unwrap();
    std::fs::create_dir_all(&localappdata).unwrap();
    std::fs::create_dir_all(&logs_dir).unwrap();
    std::fs::write(&userconfig, "").unwrap();
    std::fs::write(&globalconfig, "").unwrap();

    // Parent dir starts WITHOUT workspaces
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"outer","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("package.json"),
        r#"{"name":"pkg-a","version":"1.0.0","dependencies":{"prod-dep":"^1.0.0"},"devDependencies":{"dev-dep":"^1.0.0"}}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("node_modules").join("prod-dep").join("package.json"),
        r#"{"name":"prod-dep","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        pkg_a.join("node_modules").join("dev-dep").join("package.json"),
        r#"{"name":"dev-dep","version":"1.0.0"}"#,
    )
    .unwrap();

    let mut lockfile = rnpm_lockfile::LockfileV3::new("pkg-a", Some("1.0.0".to_string()));
    lockfile.packages.insert(
        "".to_string(),
        rnpm_lockfile::LockfilePackage {
            dependencies: Some(BTreeMap::from([("prod-dep".to_string(), "^1.0.0".to_string())])),
            dev_dependencies: Some(BTreeMap::from([("dev-dep".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lockfile.packages.insert(
        "node_modules/prod-dep".to_string(),
        rnpm_lockfile::LockfilePackage {
            version: Some("1.0.0".to_string()),
            resolved: Some("https://registry.npmjs.org/prod-dep/-/prod-dep-1.0.0.tgz".to_string()),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .to_string(),
            ),
            ..Default::default()
        },
    );
    lockfile.packages.insert(
        "node_modules/dev-dep".to_string(),
        rnpm_lockfile::LockfilePackage {
            version: Some("1.0.0".to_string()),
            dev: Some(true),
            resolved: Some("https://registry.npmjs.org/dev-dep/-/dev-dep-1.0.0.tgz".to_string()),
            integrity: Some(
                "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
                    .to_string(),
            ),
            ..Default::default()
        },
    );
    lockfile.save_to_file(&pkg_a.join("package-lock.json")).unwrap();
    lockfile.save_hidden(&pkg_a).unwrap();

    let run_in_dir = |dir: &std::path::Path, args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rnpm"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd.current_dir(dir)
            .args(args)
            .env("HOME", &iso)
            .env("USERPROFILE", &iso)
            .env("APPDATA", &appdata)
            .env("LOCALAPPDATA", &localappdata)
            .env("NPM_CONFIG_CACHE", &cache)
            .env("NPM_CONFIG_PREFIX", &prefix)
            .env("NPM_CONFIG_LOGS_DIR", &logs_dir)
            .env("NPM_CONFIG_USERCONFIG", &userconfig)
            .env("NPM_CONFIG_GLOBALCONFIG", &globalconfig)
            .env_remove("NODE_ENV")
            .env_remove("RNPM_TIMING");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // 1. Project .npmrc using custom env var interpolation `${CUSTOM_SILENT_VAL}`
    std::fs::write(pkg_a.join(".npmrc"), "loglevel=${CUSTOM_LOGLEVEL:-notice}\n").unwrap();
    let p1 = run_in_dir(
        &pkg_a,
        &["install", "--offline", "--no-audit", "--no-fund"],
        &[("CUSTOM_LOGLEVEL", "notice")],
    );
    assert!(p1.status.success(), "{}", String::from_utf8_lossy(&p1.stderr));
    assert!(String::from_utf8_lossy(&p1.stdout).contains("up to date in "));

    // Changing arbitrary custom env var referenced by `.npmrc` must invalidate pre_config
    let p2 = run_in_dir(
        &pkg_a,
        &["install", "--offline", "--no-audit", "--no-fund"],
        &[("CUSTOM_LOGLEVEL", "silent")],
    );
    assert!(p2.status.success());
    assert!(
        String::from_utf8_lossy(&p2.stdout).trim().is_empty(),
        "custom interpolated env var change must bypass stale pre_config stamp"
    );

    // Re-stamp cleanly without .npmrc override
    std::fs::remove_file(pkg_a.join(".npmrc")).unwrap();
    let p3 = run_in_dir(&pkg_a, &["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(p3.status.success());
    assert!(!pkg_a.join("node_modules/.rnpm-fast-noop.v1").exists());
    assert!(rnpm_install::resolve_fast_noop_stamp_path(&pkg_a, Some(&cache)).is_file());

    // `rnpm cache clean --force` cleans `.rnpm-fast-noop` without error
    let clean_out = run_in_dir(&pkg_a, &["cache", "clean", "--force"], &[]);
    assert!(
        clean_out.status.success(),
        "cache clean --force failed: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    assert!(!rnpm_install::resolve_fast_noop_stamp_path(&pkg_a, Some(&cache)).exists());

    // Re-stamp before `--omit=development` check
    let p3_restamp = run_in_dir(&pkg_a, &["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(p3_restamp.status.success());
    assert!(rnpm_install::resolve_fast_noop_stamp_path(&pkg_a, Some(&cache)).is_file());

    // 2. `--omit=development` must bypass pre_config stamp and prune `dev-dep`
    let omit_dev_out = run_in_dir(
        &pkg_a,
        &["install", "--offline", "--no-audit", "--no-fund", "--omit=development"],
        &[],
    );
    assert!(
        omit_dev_out.status.success(),
        "{}",
        String::from_utf8_lossy(&omit_dev_out.stderr)
    );
    assert!(
        !pkg_a.join("node_modules").join("dev-dep").exists(),
        "--omit=development must invalidate pre-config sidecar and prune dev-dep"
    );

    // 3. Re-add dev-dep to hidden/node_modules? Easier: clean stamp via normal install, then convert parent `repo`
    // into a workspace root -> running `rnpm install` inside `pkg_a` must redirect to `repo`, NOT hit local stamp!
    let p4 = run_in_dir(
        &pkg_a,
        &["install", "--offline", "--no-audit", "--no-fund", "--omit=dev"],
        &[],
    );
    assert!(p4.status.success());
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"outer","version":"1.0.0","workspaces":["packages/*"]}"#,
    )
    .unwrap();
    let ws_redirect = run_in_dir(
        &pkg_a,
        &["install", "--offline", "--no-audit", "--no-fund", "--omit=dev"],
        &[],
    );
    assert!(
        !ws_redirect.status.success(),
        "workspace member install after ancestor edit must redirect to repo root and fail offline rather than hitting local pkg_a stamp; stdout={}, stderr={}",
        String::from_utf8_lossy(&ws_redirect.stdout),
        String::from_utf8_lossy(&ws_redirect.stderr),
    );
    assert!(
        !String::from_utf8_lossy(&ws_redirect.stdout).contains("up to date"),
        "must not print up to date from stale member stamp after ancestor becomes workspace root"
    );
}
