use std::fs;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn test_prune_production_and_dry_run() {
    let tmp = tempdir().unwrap();
    let pkg_json = r#"{
  "name": "prune-coverage-pkg",
  "version": "1.0.0",
  "devDependencies": {
    "is-number": "7.0.0"
  }
}
"#;
    fs::write(tmp.path().join("package.json"), pkg_json).unwrap();
    let nm_dir = tmp.path().join("node_modules").join("is-number");
    fs::create_dir_all(&nm_dir).unwrap();
    fs::write(
        nm_dir.join("package.json"),
        r#"{"name":"is-number","version":"7.0.0"}"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    // 1. Dry run
    let dry_out = Command::new(rnpm_bin)
        .current_dir(tmp.path())
        .args(["prune", "--production", "--dry-run", "--json"])
        .output()
        .expect("prune dry-run failed");

    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    assert!(nm_dir.exists());

    // 2. Real prune
    let prune_out = Command::new(rnpm_bin)
        .current_dir(tmp.path())
        .args(["prune", "--production"])
        .output()
        .expect("prune failed");

    assert!(
        prune_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    assert!(!nm_dir.exists());
}

#[test]
fn test_prune_workspace_forwarding() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("package.json"),
        r#"{
  "name": "ws-prune-root",
  "version": "1.0.0",
  "workspaces": ["packages/*"]
}
"#,
    )
    .unwrap();
    let pkg_a = root.join("packages").join("pkg-a");
    fs::create_dir_all(&pkg_a).unwrap();
    fs::write(
        pkg_a.join("package.json"),
        r#"{
  "name": "pkg-a",
  "version": "1.0.0"
}
"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    // 1. Forwarding --workspace=pkg-a
    let out = Command::new(rnpm_bin)
        .current_dir(root)
        .args(["prune", "--workspace=pkg-a", "--dry-run"])
        .output()
        .expect("prune --workspace failed");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    // 2. Forwarding -w pkg-a
    let out_short = Command::new(rnpm_bin)
        .current_dir(root)
        .args(["prune", "-w", "pkg-a", "--dry-run"])
        .output()
        .expect("prune -w failed");
    assert!(out_short.status.success(), "stderr: {}", String::from_utf8_lossy(&out_short.stderr));

    // 3. Forwarding --workspaces and --include-workspace-root
    let out_ws = Command::new(rnpm_bin)
        .current_dir(root)
        .args(["prune", "--workspaces", "--include-workspace-root", "--dry-run"])
        .output()
        .expect("prune --workspaces failed");
    assert!(out_ws.status.success(), "stderr: {}", String::from_utf8_lossy(&out_ws.stderr));

    // 4. Invalid workspace fails with No workspaces found
    let out_err = Command::new(rnpm_bin)
        .current_dir(root)
        .args(["prune", "--workspace=nonexistent", "--dry-run"])
        .output()
        .expect("prune command run");
    assert!(!out_err.status.success());
    let stderr = String::from_utf8_lossy(&out_err.stderr);
    assert!(stderr.contains("No workspaces found"));
}

#[test]
fn test_single_pass_prune_with_lockfile_dry_run_real_and_readonly() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("package.json"),
        r#"{
  "name": "single-pass-prune",
  "version": "1.0.0",
  "dependencies": {
    "prod-pkg": "1.0.0"
  },
  "devDependencies": {
    "dev-pkg": "1.0.0"
  }
}"#,
    )
    .unwrap();
    fs::write(
        root.join("package-lock.json"),
        r#"{
  "name": "single-pass-prune",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "single-pass-prune",
      "version": "1.0.0",
      "dependencies": {
        "prod-pkg": "1.0.0"
      },
      "devDependencies": {
        "dev-pkg": "1.0.0"
      }
    },
    "node_modules/prod-pkg": {
      "version": "1.0.0"
    },
    "node_modules/dev-pkg": {
      "version": "1.0.0",
      "dev": true
    }
  }
}"#,
    )
    .unwrap();

    let nm = root.join("node_modules");
    for (name, ver) in [
        ("prod-pkg", "1.0.0"),
        ("dev-pkg", "1.0.0"),
        ("extra-pkg", "0.5.0"),
    ] {
        let dir = nm.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("package.json"),
            format!(r#"{{"name":"{name}","version":"{ver}"}}"#),
        )
        .unwrap();
    }

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    // 1. Dry-run --omit=dev --json reports both dev-pkg and extra-pkg once without deleting
    let dry_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--omit=dev", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["removed"], 2);
    assert!(nm.join("dev-pkg").is_dir());
    assert!(nm.join("extra-pkg").is_dir());

    // 2. Read-only lockfile stops real prune before removing extraneous packages
    let lock_path = root.join("package-lock.json");
    let orig_perms = fs::metadata(&lock_path).unwrap().permissions();
    let mut ro = orig_perms.clone();
    ro.set_readonly(true);
    fs::set_permissions(&lock_path, ro).unwrap();
    let ro_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--production"])
        .output()
        .unwrap();
    fs::set_permissions(&lock_path, orig_perms).unwrap();
    assert!(!ro_out.status.success());
    assert!(nm.join("extra-pkg").is_dir());
    assert!(nm.join("dev-pkg").is_dir());

    // 3. Real prune --production --json removes dev-pkg & extra-pkg while keeping prod-pkg
    let real_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--production", "--json"])
        .output()
        .unwrap();
    assert!(
        real_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&real_out.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real_out.stdout).unwrap();
    assert_eq!(real_json["removed"], 2);
    assert!(nm.join("prod-pkg").is_dir());
    assert!(!nm.join("dev-pkg").exists());
    assert!(!nm.join("extra-pkg").exists());

    // 4. Subsequent clean prune --dry-run --json reports 0 removed
    let clean_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--production", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(clean_out.status.success());
    let clean_json: serde_json::Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_json["removed"], 0);
}

#[test]
fn test_prune_respects_package_lock_false_format_package_lock_and_env_dry_run() {
    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    // 1. package-lock=false + hidden lockfile must not create package-lock.json
    let tmp1 = tempdir().unwrap();
    let r1 = tmp1.path();
    fs::create_dir_all(r1.join("local-p")).unwrap();
    fs::write(
        r1.join("local-p/package.json"),
        r#"{"name":"p","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        r1.join("package.json"),
        r#"{"name":"no-lock","version":"1.0.0","dependencies":{"p":"file:./local-p"}}"#,
    )
    .unwrap();
    fs::write(r1.join(".npmrc"), "package-lock=false\n").unwrap();
    fs::create_dir_all(r1.join("node_modules/extra")).unwrap();
    fs::write(
        r1.join("node_modules/extra/package.json"),
        r#"{"name":"extra","version":"1.0.0"}"#,
    )
    .unwrap();

    let out1 = Command::new(rnpm_bin)
        .current_dir(r1)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune"])
        .output()
        .unwrap();
    assert!(out1.status.success(), "stderr: {}", String::from_utf8_lossy(&out1.stderr));
    assert!(!r1.join("package-lock.json").exists());
    assert!(!r1.join("node_modules/extra").exists());

    // 2. format-package-lock=false + env dry-run=true
    let tmp2 = tempdir().unwrap();
    let r2 = tmp2.path();
    fs::write(
        r2.join("package.json"),
        r#"{"name":"fmt-lock","version":"1.0.0","dependencies":{"p":"1.0.0"}}"#,
    )
    .unwrap();
    fs::write(r2.join(".npmrc"), "format-package-lock=false\n").unwrap();
    fs::write(
        r2.join("package-lock.json"),
        r#"{"name":"fmt-lock","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fmt-lock","version":"1.0.0","dependencies":{"p":"1.0.0"}},"node_modules/p":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    fs::create_dir_all(r2.join("node_modules/p")).unwrap();
    fs::create_dir_all(r2.join("node_modules/extra")).unwrap();
    fs::write(
        r2.join("node_modules/p/package.json"),
        r#"{"name":"p","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        r2.join("node_modules/extra/package.json"),
        r#"{"name":"extra","version":"1.0.0"}"#,
    )
    .unwrap();

    // npm_config_dry_run=true must not delete extra
    let dry_out = Command::new(rnpm_bin)
        .current_dir(r2)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .env("npm_config_dry_run", "true")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    assert!(r2.join("node_modules/extra").is_dir());

    // Real single-pass prune must keep minified package-lock.json
    let real_out = Command::new(rnpm_bin)
        .current_dir(r2)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(real_out.status.success());
    assert!(!r2.join("node_modules/extra").exists());
    let lock_text = fs::read_to_string(r2.join("package-lock.json")).unwrap();
    assert!(!lock_text.trim_end().contains('\n'), "lockfile should stay minified: {lock_text}");
}

#[test]
fn test_prune_include_dev_npmrc_omit_hidden_lock_refresh_and_reformat() {
    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{
  "name": "include-dev-prune",
  "version": "1.0.0",
  "dependencies": {
    "prod-pkg": "1.0.0"
  },
  "devDependencies": {
    "dev-pkg": "1.0.0"
  }
}"#,
    )
    .unwrap();
    fs::write(
        root.join("package-lock.json"),
        r#"{
  "name": "include-dev-prune",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "include-dev-prune",
      "version": "1.0.0",
      "dependencies": {
        "prod-pkg": "1.0.0"
      },
      "devDependencies": {
        "dev-pkg": "1.0.0"
      }
    },
    "node_modules/prod-pkg": {
      "version": "1.0.0"
    },
    "node_modules/dev-pkg": {
      "version": "1.0.0",
      "dev": true
    }
  }
}"#,
    )
    .unwrap();

    let nm = root.join("node_modules");
    for name in ["prod-pkg", "dev-pkg"] {
        fs::create_dir_all(nm.join(name)).unwrap();
        fs::write(
            nm.join(name).join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.0.0"}}"#),
        )
        .unwrap();
    }
    // Seed a stale hidden lockfile (prod-pkg 0.1.0 instead of 1.0.0)
    fs::write(
        nm.join(".package-lock.json"),
        r#"{
  "name": "include-dev-prune",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/prod-pkg": { "version": "0.1.0" },
    "node_modules/dev-pkg": { "version": "1.0.0", "dev": true }
  }
}"#,
    )
    .unwrap();

    // 1. S5 + S7: NODE_ENV=production with --include=dev keeps dev-pkg AND refreshes stale hidden lockfile
    let keep_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("NODE_ENV", "production")
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--include=dev", "--json"])
        .output()
        .unwrap();
    assert!(
        keep_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&keep_out.stderr)
    );
    let keep_json: serde_json::Value = serde_json::from_slice(&keep_out.stdout).unwrap();
    assert_eq!(keep_json["removed"], 0);
    assert!(nm.join("dev-pkg").is_dir());
    let refreshed_hidden: serde_json::Value =
        serde_json::from_slice(&fs::read(nm.join(".package-lock.json")).unwrap()).unwrap();
    assert_eq!(
        refreshed_hidden["packages"]["node_modules/prod-pkg"]["version"],
        "1.0.0",
        "stale hidden lockfile version must be refreshed on clean prune"
    );

    // 2. S10: clean prune with format-package-lock=false must minify pretty-printed package-lock.json
    let reformat_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .env("npm_config_format_package_lock", "false")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(
        reformat_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reformat_out.stderr)
    );
    let lock_after_reformat = fs::read_to_string(root.join("package-lock.json")).unwrap();
    assert!(
        !lock_after_reformat.trim_end().contains('\n'),
        "clean prune with format-package-lock=false must rewrite lockfile as one line: {lock_after_reformat}"
    );

    // 3. S5 + S7: .npmrc omit=dev removes dev-pkg from disk AND strips it from node_modules/.package-lock.json
    fs::write(root.join(".npmrc"), "omit=dev\n").unwrap();
    let omit_out = Command::new(rnpm_bin)
        .current_dir(root)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(
        omit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&omit_out.stderr)
    );
    let omit_json: serde_json::Value = serde_json::from_slice(&omit_out.stdout).unwrap();
    assert_eq!(omit_json["removed"], 1);
    assert!(!nm.join("dev-pkg").exists());
    let hidden: serde_json::Value =
        serde_json::from_slice(&fs::read(nm.join(".package-lock.json")).unwrap()).unwrap();
    assert!(hidden["packages"].get("node_modules/prod-pkg").is_some());
    assert!(hidden["packages"].get("node_modules/dev-pkg").is_none());
}

#[test]
fn test_prune_package_lock_only_and_package_lock_false_and_no_lock_dev_only() {
    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    // 1. S4: package-lock-only=true updates lockfile and leaves extraneous packages intact on disk
    let tmp1 = tempdir().unwrap();
    let r1 = tmp1.path();
    fs::write(r1.join("package.json"), r#"{"name":"plo-app","version":"1.0.0"}"#).unwrap();
    fs::write(r1.join(".npmrc"), "package-lock-only=true\n").unwrap();
    fs::write(
        r1.join("package-lock.json"),
        r#"{
  "name": "plo-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": { "name": "plo-app", "version": "1.0.0" },
    "node_modules/extra": { "version": "1.0.0", "extraneous": true }
  }
}"#,
    )
    .unwrap();
    fs::create_dir_all(r1.join("node_modules/extra")).unwrap();
    fs::write(
        r1.join("node_modules/extra/package.json"),
        r#"{"name":"extra","version":"1.0.0"}"#,
    )
    .unwrap();

    let out1 = Command::new(rnpm_bin)
        .current_dir(r1)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        r1.join("node_modules/extra").is_dir(),
        "package-lock-only must leave node_modules intact"
    );
    let plo_lock: serde_json::Value =
        serde_json::from_slice(&fs::read(r1.join("package-lock.json")).unwrap()).unwrap();
    assert!(
        plo_lock["packages"].get("node_modules/extra").is_none(),
        "package-lock-only must prune extraneous entry from package-lock.json"
    );

    // 2. S6: package-lock=false on dep-free project does not rewrite existing lockfile and deduplicates JSON remove
    let tmp2 = tempdir().unwrap();
    let r2 = tmp2.path();
    fs::write(r2.join("package.json"), r#"{"name":"no-lock-dep-free","version":"1.0.0"}"#).unwrap();
    fs::write(r2.join(".npmrc"), "package-lock=false\n").unwrap();
    let sentinel_lock = r#"{"name":"no-lock-dep-free","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"no-lock-dep-free","version":"1.0.0"},"node_modules/extra":{"version":"1.0.0","extraneous":true}}}"#;
    fs::write(r2.join("package-lock.json"), sentinel_lock).unwrap();
    fs::create_dir_all(r2.join("node_modules/extra")).unwrap();
    fs::write(
        r2.join("node_modules/extra/package.json"),
        r#"{"name":"extra","version":"1.0.0"}"#,
    )
    .unwrap();

    let out2 = Command::new(rnpm_bin)
        .current_dir(r2)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--json"])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(json2["removed"], 1, "removed package must not be double-counted: {json2}");
    assert_eq!(json2["remove"].as_array().map(Vec::len), Some(1));
    assert!(!r2.join("node_modules/extra").exists());
    assert_eq!(
        fs::read_to_string(r2.join("package-lock.json")).unwrap(),
        sentinel_lock,
        "package-lock=false must not rewrite existing package-lock.json"
    );

    // 3. S8: no lockfile + only devDependency + --omit=dev writes a lockfile recording the dev dependency
    let tmp3 = tempdir().unwrap();
    let r3 = tmp3.path();
    fs::create_dir_all(r3.join("local-dev")).unwrap();
    fs::write(
        r3.join("local-dev/package.json"),
        r#"{"name":"local-dev","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        r3.join("package.json"),
        r#"{"name":"dev-only-app","version":"1.0.0","devDependencies":{"local-dev":"file:./local-dev"}}"#,
    )
    .unwrap();
    fs::create_dir_all(r3.join("node_modules/local-dev")).unwrap();
    fs::write(
        r3.join("node_modules/local-dev/package.json"),
        r#"{"name":"local-dev","version":"1.0.0"}"#,
    )
    .unwrap();

    let out3 = Command::new(rnpm_bin)
        .current_dir(r3)
        .env("npm_config_audit", "false")
        .env("npm_config_fund", "false")
        .args(["prune", "--omit=dev", "--json"])
        .output()
        .unwrap();
    assert!(
        out3.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert!(!r3.join("node_modules/local-dev").exists());
    assert!(
        r3.join("package-lock.json").is_file(),
        "prune --omit=dev with no lockfile and a devDependency must write package-lock.json"
    );
    let lock3: serde_json::Value =
        serde_json::from_slice(&fs::read(r3.join("package-lock.json")).unwrap()).unwrap();
    assert!(
        lock3["packages"].get("node_modules/local-dev").is_some(),
        "written package-lock.json must still record the dev dependency: {lock3}"
    );
}
