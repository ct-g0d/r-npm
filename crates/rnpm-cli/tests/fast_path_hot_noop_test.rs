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

    // Pass 1: stamps `node_modules/.rnpm-fast-noop.v1`
    let first = run_rnpm(&["install", "--offline", "--no-audit", "--no-fund"], &[]);
    assert!(
        first.status.success(),
        "first install failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let stamp_path = root.join(rnpm_install::FAST_PATH_STAMP_REL_PATH);
    assert!(stamp_path.is_file(), "sidecar stamp should be written");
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
