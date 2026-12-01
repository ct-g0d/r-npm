#![allow(clippy::field_reassign_with_default)]

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;
use tempfile::tempdir;

use rnpm_core::manifest::Manifest;
use rnpm_lockfile::{LockfilePackage, LockfileV3};

#[test]
fn test_cli_dedupe_removes_nested_duplicate() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    // Setup package.json
    let mut manifest = Manifest::default();
    manifest.name = Some("dedupe-cli-app".to_string());
    manifest.version = Some("1.0.0".to_string());
    manifest
        .dependencies
        .insert("parent".to_string(), "^1.0.0".to_string());
    manifest
        .dependencies
        .insert("dep".to_string(), "^1.0.0".to_string());
    manifest
        .save_to_file(project_dir.join("package.json"))
        .unwrap();

    // Create root package-lock.json
    let mut lock = LockfileV3::new("dedupe-cli-app", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/parent",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("dep".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/dep",
        LockfilePackage {
            version: Some("1.5.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/parent/node_modules/dep",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&project_dir.join("package-lock.json"))
        .unwrap();

    // Create directories
    let root_dep = project_dir.join("node_modules").join("dep");
    fs::create_dir_all(&root_dep).unwrap();
    fs::write(
        root_dep.join("package.json"),
        r#"{"name": "dep", "version": "1.5.0"}"#,
    )
    .unwrap();

    let parent_dir = project_dir.join("node_modules").join("parent");
    let nested_dep = parent_dir.join("node_modules").join("dep");
    fs::create_dir_all(&nested_dep).unwrap();
    fs::write(
        parent_dir.join("package.json"),
        r#"{"name": "parent", "version": "1.0.0", "dependencies": {"dep": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_dep.join("package.json"),
        r#"{"name": "dep", "version": "1.0.0"}"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("dedupe")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute rnpm dedupe");

    assert!(
        output.status.success(),
        "dedupe failed: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("DEDUPE STDOUT:\n{stdout}");
    assert!(
        stdout.contains("dedupe: removed node_modules/parent/node_modules/dep")
            || stdout.contains("successfully deduplicated")
            || stdout.contains("removed 1 package")
    );

    // Check disk
    assert!(!nested_dep.exists(), "Nested duplicate must be deleted");
    assert!(root_dep.exists(), "Root dependency must remain");

    // Check lockfile
    let updated_lock = LockfileV3::load_from_file(&project_dir.join("package-lock.json")).unwrap();
    assert!(updated_lock
        .get_package("node_modules/parent/node_modules/dep")
        .is_none());
    assert!(updated_lock.get_package("node_modules/dep").is_some());
}

#[test]
fn test_cli_dedupe_dry_run() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "dry-run-cli", "version": "1.0.0", "dependencies": {"p": "^1.0.0", "d": "^1.0.0"}}"#,
    ).unwrap();

    let root_d = project_dir.join("node_modules").join("d");
    fs::create_dir_all(&root_d).unwrap();
    fs::write(
        root_d.join("package.json"),
        r#"{"name": "d", "version": "2.0.0"}"#,
    )
    .unwrap();

    let p = project_dir.join("node_modules").join("p");
    let nested_d = p.join("node_modules").join("d");
    fs::create_dir_all(&nested_d).unwrap();
    fs::write(
        p.join("package.json"),
        r#"{"name": "p", "version": "1.0.0", "dependencies": {"d": "^2.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_d.join("package.json"),
        r#"{"name": "d", "version": "2.0.0"}"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("dedupe")
        .arg("--dry-run")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute rnpm dedupe --dry-run");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("dedupe: would remove")
            || stdout.contains("dedupe dry-run")
            || stdout.contains("remove ")
            || stdout.contains("removed ")
    );

    // Files must NOT be deleted
    assert!(nested_d.exists(), "Dry-run MUST NOT delete files on disk");
}

#[test]
fn test_cli_find_dupes() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "find-dupes-cli", "version": "1.0.0", "dependencies": {"p": "^1.0.0", "d": "^1.0.0"}}"#,
    ).unwrap();

    let root_d = project_dir.join("node_modules").join("d");
    fs::create_dir_all(&root_d).unwrap();
    fs::write(
        root_d.join("package.json"),
        r#"{"name": "d", "version": "2.0.0"}"#,
    )
    .unwrap();

    let p = project_dir.join("node_modules").join("p");
    let nested_d = p.join("node_modules").join("d");
    fs::create_dir_all(&nested_d).unwrap();
    fs::write(
        p.join("package.json"),
        r#"{"name": "p", "version": "1.0.0", "dependencies": {"d": "^2.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_d.join("package.json"),
        r#"{"name": "d", "version": "2.0.0"}"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("find-dupes")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute rnpm find-dupes");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("find-dupes: duplicate found")
            || stdout.contains("duplicate package(s) detected")
            || stdout.contains("remove ")
            || stdout.contains("removed ")
    );
    assert!(nested_d.exists());
}

#[test]
fn test_cli_dedupe_json_and_dry_run_parity() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "json-dedupe-cli", "version": "1.0.0", "dependencies": {"pa": "^1.0.0", "pb": "^1.0.0", "dup": "^1.0.0"}}"#,
    )
    .unwrap();

    let root_dup = project_dir.join("node_modules").join("dup");
    let pa = project_dir.join("node_modules").join("pa");
    let pb = project_dir.join("node_modules").join("pb");
    let pa_dup = pa.join("node_modules").join("dup");
    let pa_hoist = pa.join("node_modules").join("hoistable");
    let pa_hoist_child = pa_hoist.join("node_modules").join("sub-dep");
    let pb_hoist = pb.join("node_modules").join("hoistable");
    for d in [&root_dup, &pa_dup, &pa_hoist_child, &pb_hoist] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        root_dup.join("package.json"),
        r#"{"name": "dup", "version": "1.2.0"}"#,
    )
    .unwrap();
    fs::write(
        pa.join("package.json"),
        r#"{"name": "pa", "version": "1.0.0", "dependencies": {"dup": "^1.0.0", "hoistable": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pb.join("package.json"),
        r#"{"name": "pb", "version": "1.0.0", "dependencies": {"hoistable": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa_dup.join("package.json"),
        r#"{"name": "dup", "version": "1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        pa_hoist.join("package.json"),
        r#"{"name": "hoistable", "version": "1.3.0", "dependencies": {"sub-dep": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa_hoist_child.join("package.json"),
        r#"{"name": "sub-dep", "version": "1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        pb_hoist.join("package.json"),
        r#"{"name": "hoistable", "version": "1.0.0"}"#,
    )
    .unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let find_out = Command::new(rnpm_bin)
        .args(["find-dupes", "--json"])
        .current_dir(project_dir)
        .output()
        .expect("Failed to run rnpm find-dupes --json");
    assert!(find_out.status.success());
    let find_json: serde_json::Value =
        serde_json::from_slice(&find_out.stdout).expect("valid JSON from find-dupes");
    assert_eq!(find_json["added"].as_u64(), Some(2));
    assert_eq!(find_json["removed"].as_u64(), Some(4));
    assert!(pa_dup.exists(), "find-dupes --json must not mutate disk");

    let dedupe_out = Command::new(rnpm_bin)
        .args(["dedupe", "--json"])
        .current_dir(project_dir)
        .output()
        .expect("Failed to run rnpm dedupe --json");
    assert!(dedupe_out.status.success());
    let dedupe_json: serde_json::Value =
        serde_json::from_slice(&dedupe_out.stdout).expect("valid JSON from dedupe");
    assert_eq!(
        find_json, dedupe_json,
        "find-dupes --json and dedupe --json must match identically"
    );
    assert!(project_dir.join("node_modules/hoistable/node_modules/sub-dep/package.json").exists());
    assert!(!pa_dup.exists());
    assert!(!pb_hoist.exists());
}

#[test]
fn test_cli_dedupe_fails_cleanly_on_readonly_lockfile() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    fs::write(
        project_dir.join("package.json"),
        r#"{"name": "ro-cli", "version": "1.0.0", "dependencies": {"p": "^1.0.0", "d": "^1.0.0"}}"#,
    )
    .unwrap();
    let root_d = project_dir.join("node_modules").join("d");
    let p = project_dir.join("node_modules").join("p");
    let nested_d = p.join("node_modules").join("d");
    fs::create_dir_all(&root_d).unwrap();
    fs::create_dir_all(&nested_d).unwrap();
    fs::write(root_d.join("package.json"), r#"{"name":"d","version":"1.2.0"}"#).unwrap();
    fs::write(
        p.join("package.json"),
        r#"{"name":"p","version":"1.0.0","dependencies":{"d":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(nested_d.join("package.json"), r#"{"name":"d","version":"1.0.0"}"#).unwrap();

    let mut lock = LockfileV3::new("ro-cli", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/p",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("d".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/d",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/p/node_modules/d",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    let lock_path = project_dir.join("package-lock.json");
    lock.save_to_file(&lock_path).unwrap();
    let orig_perms = fs::metadata(&lock_path).unwrap().permissions();
    let mut ro_perms = orig_perms.clone();
    ro_perms.set_readonly(true);
    fs::set_permissions(&lock_path, ro_perms).unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");
    let output = Command::new(rnpm_bin)
        .arg("dedupe")
        .current_dir(project_dir)
        .output()
        .expect("Failed to invoke rnpm dedupe");

    assert!(
        !output.status.success(),
        "rnpm dedupe must fail on read-only package-lock.json"
    );
    assert!(
        nested_d.join("package.json").exists(),
        "nested duplicate must remain intact when dedupe fails preflight"
    );

    fs::set_permissions(&lock_path, orig_perms).unwrap();
}

#[test]
fn test_cli_rebuild_runs_scripts() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    let marker_file = project_dir.join("cli_rebuild_marker.txt");
    let escaped_marker = marker_file.to_string_lossy().replace('\\', "/");

    let pkg_dir = project_dir.join("node_modules").join("built-pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("package.json"),
        format!(
            r#"{{"name": "built-pkg", "version": "1.0.0", "scripts": {{"install": "node -e \"require('fs').appendFileSync('{escaped_marker}', 'rebuilt\\n')\""}}}}"#
        ),
    ).unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("rebuild")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute rnpm rebuild");

    assert!(
        output.status.success(),
        "rebuild failed: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("rnpm: rebuilt built-pkg@1.0.0") || stdout.contains("successfully rebuilt")
    );
    assert!(marker_file.exists());
}

#[test]
fn test_cli_rebuild_selective() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    let marker_file = project_dir.join("selective_cli_marker.txt");
    let escaped_marker = marker_file.to_string_lossy().replace('\\', "/");

    let p1 = project_dir.join("node_modules").join("pkg-one");
    let p2 = project_dir.join("node_modules").join("pkg-two");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();

    fs::write(
        p1.join("package.json"),
        format!(
            r#"{{"name": "pkg-one", "version": "1.0.0", "scripts": {{"install": "node -e \"require('fs').appendFileSync('{escaped_marker}', 'one\\n')\""}}}}"#
        ),
    ).unwrap();
    fs::write(
        p2.join("package.json"),
        format!(
            r#"{{"name": "pkg-two", "version": "1.0.0", "scripts": {{"install": "node -e \"require('fs').appendFileSync('{escaped_marker}', 'two\\n')\""}}}}"#
        ),
    ).unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("rebuild")
        .arg("pkg-one")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute selective rebuild");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("pkg-one"));
    assert!(!stdout.contains("pkg-two"));

    let content = fs::read_to_string(&marker_file).unwrap();
    assert!(content.contains("one"));
    assert!(!content.contains("two"));
}

#[test]
fn test_cli_rebuild_ignore_scripts() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path();

    let marker_file = project_dir.join("ignore_cli_marker.txt");
    let escaped_marker = marker_file.to_string_lossy().replace('\\', "/");

    let p1 = project_dir.join("node_modules").join("pkg-ignored");
    fs::create_dir_all(&p1).unwrap();
    fs::write(
        p1.join("package.json"),
        format!(
            r#"{{"name": "pkg-ignored", "version": "1.0.0", "scripts": {{"install": "node -e \"require('fs').appendFileSync('{escaped_marker}', 'ran\\n')\""}}}}"#
        ),
    ).unwrap();

    let rnpm_bin = env!("CARGO_BIN_EXE_rnpm");

    let output = Command::new(rnpm_bin)
        .arg("rebuild")
        .arg("--ignore-scripts")
        .current_dir(project_dir)
        .output()
        .expect("Failed to execute rebuild with --ignore-scripts");

    assert!(output.status.success());
    assert!(!marker_file.exists());
}
