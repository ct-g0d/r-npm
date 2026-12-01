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
