use std::collections::BTreeMap;
use std::fs;
use tempfile::tempdir;

use rnpm_core::manifest::Manifest;
use rnpm_install::dedupe::{
    execute_dedupe, execute_dedupe_with_report, version_matches_range, DedupeActionType,
    DedupeOptions,
};
use rnpm_install::ReifyChange;
use rnpm_lockfile::{LockfilePackage, LockfileV3, PackageBin};

#[test]
fn test_version_matches_range() {
    assert!(version_matches_range("1.2.3", "^1.0.0"));
    assert!(version_matches_range("1.2.3", "~1.2.0"));
    assert!(version_matches_range("2.0.0", ">=1.0.0"));
    assert!(version_matches_range("1.0.0", "*"));
    assert!(version_matches_range("1.0.0", ""));
    assert!(version_matches_range("1.2.0", "1.2.0"));

    assert!(!version_matches_range("2.0.0", "^1.0.0"));
    assert!(!version_matches_range("1.3.0", "~1.2.0"));
    assert!(!version_matches_range("0.9.0", ">=1.0.0"));
}

#[test]
fn test_dedupe_redundant_nested_duplicate_with_root_ancestor() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Setup root package.json: depends on "parent-a" and "shared-pkg"
    let root_pkg = serde_json::json!({
        "name": "test-project",
        "version": "1.0.0",
        "dependencies": {
            "parent-a": "^1.0.0",
            "shared-pkg": "^1.0.0"
        }
    });
    fs::write(
        root.join("package.json"),
        serde_json::to_string_pretty(&root_pkg).unwrap(),
    )
    .unwrap();

    // Create root node_modules/shared-pkg (v1.2.0)
    let root_shared = root.join("node_modules").join("shared-pkg");
    fs::create_dir_all(&root_shared).unwrap();
    fs::write(
        root_shared.join("package.json"),
        r#"{"name": "shared-pkg", "version": "1.2.0"}"#,
    )
    .unwrap();

    // Create node_modules/parent-a (v1.0.0), which declares dependency "shared-pkg": "^1.0.0"
    let parent_a = root.join("node_modules").join("parent-a");
    fs::create_dir_all(&parent_a).unwrap();
    fs::write(
        parent_a.join("package.json"),
        r#"{"name": "parent-a", "version": "1.0.0", "dependencies": {"shared-pkg": "^1.0.0"}}"#,
    )
    .unwrap();

    // Create redundant nested duplicate: node_modules/parent-a/node_modules/shared-pkg (v1.0.0)
    let nested_shared = parent_a.join("node_modules").join("shared-pkg");
    fs::create_dir_all(&nested_shared).unwrap();
    fs::write(
        nested_shared.join("package.json"),
        r#"{"name": "shared-pkg", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Create package-lock.json with both entries
    let mut lock = LockfileV3::new("test-project", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/parent-a",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([(
                "shared-pkg".to_string(),
                "^1.0.0".to_string(),
            )])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/shared-pkg",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/parent-a/node_modules/shared-pkg",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    // Execute dedupe
    let opts = DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    };
    let summary = execute_dedupe(&opts).expect("Dedupe should succeed");

    // Redundant nested copy must be deleted
    assert_eq!(summary.actions.len(), 1);
    assert_eq!(
        summary.actions[0].action_type,
        DedupeActionType::DeleteDuplicate
    );
    assert_eq!(
        summary.actions[0].original_path,
        "node_modules/parent-a/node_modules/shared-pkg"
    );
    assert_eq!(summary.actions[0].target_path, "node_modules/shared-pkg");

    // Filesystem check: nested copy must no longer exist on disk
    assert!(
        !nested_shared.exists(),
        "Nested duplicate must be deleted from disk"
    );
    // Root shared-pkg must remain intact
    assert!(
        root_shared.exists(),
        "Root shared package must be preserved"
    );

    // Lockfile check: nested package must be removed from package-lock.json
    let updated_lock = LockfileV3::load_from_file(&root.join("package-lock.json")).unwrap();
    assert!(updated_lock
        .get_package("node_modules/shared-pkg")
        .is_some());
    assert!(updated_lock
        .get_package("node_modules/parent-a/node_modules/shared-pkg")
        .is_none());
}

#[test]
fn test_dedupe_hoist_and_dedupe_when_root_vacant() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Root package depends on "lib-a" and "lib-b"
    fs::write(
        root.join("package.json"),
        r#"{"name": "vacant-root-test", "version": "1.0.0", "dependencies": {"lib-a": "^1.0.0", "lib-b": "^1.0.0"}}"#,
    ).unwrap();

    // lib-a has nested helper@1.2.0
    let lib_a = root.join("node_modules").join("lib-a");
    let lib_a_helper = lib_a.join("node_modules").join("helper");
    fs::create_dir_all(&lib_a_helper).unwrap();
    fs::write(
        lib_a.join("package.json"),
        r#"{"name": "lib-a", "version": "1.0.0", "dependencies": {"helper": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        lib_a_helper.join("package.json"),
        r#"{"name": "helper", "version": "1.2.0"}"#,
    )
    .unwrap();

    // lib-b has nested helper@1.0.0
    let lib_b = root.join("node_modules").join("lib-b");
    let lib_b_helper = lib_b.join("node_modules").join("helper");
    fs::create_dir_all(&lib_b_helper).unwrap();
    fs::write(
        lib_b.join("package.json"),
        r#"{"name": "lib-b", "version": "1.0.0", "dependencies": {"helper": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        lib_b_helper.join("package.json"),
        r#"{"name": "helper", "version": "1.0.0"}"#,
    )
    .unwrap();

    // Lockfile
    let mut lock = LockfileV3::new("vacant-root-test", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/lib-a",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([(
                "helper".to_string(),
                "^1.0.0".to_string(),
            )])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/lib-a/node_modules/helper",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/lib-b",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([(
                "helper".to_string(),
                "^1.0.0".to_string(),
            )])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/lib-b/node_modules/helper",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    // Execute dedupe
    let opts = DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    };
    let summary = execute_dedupe(&opts).expect("Dedupe should succeed");

    // Should hoist helper@1.2.0 to node_modules/helper and delete the redundant duplicate
    assert!(summary
        .actions
        .iter()
        .any(|a| a.action_type == DedupeActionType::HoistAndDedupe));
    assert!(summary
        .actions
        .iter()
        .any(|a| a.action_type == DedupeActionType::DeleteDuplicate));

    // Filesystem check: node_modules/helper must now exist with v1.2.0
    let root_helper = root.join("node_modules").join("helper");
    assert!(
        root_helper.exists(),
        "Helper must be hoisted to shallowest ancestor level (root node_modules)"
    );
    let hoisted_manifest: Manifest = Manifest::from_file(root_helper.join("package.json")).unwrap();
    assert_eq!(hoisted_manifest.version.as_deref(), Some("1.2.0"));

    // Nested directories must be deleted
    assert!(
        !lib_a_helper.exists(),
        "lib-a nested helper must be deleted"
    );
    assert!(
        !lib_b_helper.exists(),
        "lib-b nested helper must be deleted"
    );

    // Lockfile check
    let updated_lock = LockfileV3::load_from_file(&root.join("package-lock.json")).unwrap();
    assert!(updated_lock.get_package("node_modules/helper").is_some());
    assert!(updated_lock
        .get_package("node_modules/lib-a/node_modules/helper")
        .is_none());
    assert!(updated_lock
        .get_package("node_modules/lib-b/node_modules/helper")
        .is_none());
}

#[test]
fn test_dedupe_dry_run_preserves_files_and_lockfile() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{"name": "dry-run-test", "version": "1.0.0", "dependencies": {"mod-a": "^1.0.0", "common": "^1.0.0"}}"#,
    ).unwrap();

    let root_common = root.join("node_modules").join("common");
    fs::create_dir_all(&root_common).unwrap();
    fs::write(
        root_common.join("package.json"),
        r#"{"name": "common", "version": "1.5.0"}"#,
    )
    .unwrap();

    let mod_a = root.join("node_modules").join("mod-a");
    let nested_common = mod_a.join("node_modules").join("common");
    fs::create_dir_all(&nested_common).unwrap();
    fs::write(
        mod_a.join("package.json"),
        r#"{"name": "mod-a", "version": "1.0.0", "dependencies": {"common": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_common.join("package.json"),
        r#"{"name": "common", "version": "1.0.0"}"#,
    )
    .unwrap();

    let mut lock = LockfileV3::new("dry-run-test", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/common",
        LockfilePackage {
            version: Some("1.5.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/mod-a/node_modules/common",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    // Run with dry_run = true
    let opts = DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: true,
        packages: vec![],
    };
    let summary = execute_dedupe(&opts).expect("Dry run should succeed");

    // Must report deduplication action
    assert_eq!(summary.actions.len(), 1);
    assert_eq!(
        summary.actions[0].action_type,
        DedupeActionType::DeleteDuplicate
    );
    assert_eq!(
        summary.actions[0].original_path,
        "node_modules/mod-a/node_modules/common"
    );

    // Filesystem must NOT be changed in dry-run mode
    assert!(
        nested_common.exists(),
        "Dry-run mode MUST NOT delete nested duplicate files"
    );
    assert!(root_common.exists());

    // Lockfile must NOT be changed in dry-run mode
    let current_lock = LockfileV3::load_from_file(&root.join("package-lock.json")).unwrap();
    assert!(current_lock
        .get_package("node_modules/mod-a/node_modules/common")
        .is_some());
}

#[test]
fn test_dedupe_scoped_packages() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{"name": "scoped-dedupe-test", "version": "1.0.0", "dependencies": {"wrapper": "^1.0.0", "@scope/util": "^1.0.0"}}"#,
    ).unwrap();

    let root_scoped = root.join("node_modules").join("@scope").join("util");
    fs::create_dir_all(&root_scoped).unwrap();
    fs::write(
        root_scoped.join("package.json"),
        r#"{"name": "@scope/util", "version": "1.2.0"}"#,
    )
    .unwrap();

    let wrapper = root.join("node_modules").join("wrapper");
    let nested_scoped = wrapper.join("node_modules").join("@scope").join("util");
    fs::create_dir_all(&nested_scoped).unwrap();
    fs::write(
        wrapper.join("package.json"),
        r#"{"name": "wrapper", "version": "1.0.0", "dependencies": {"@scope/util": "^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_scoped.join("package.json"),
        r#"{"name": "@scope/util", "version": "1.0.0"}"#,
    )
    .unwrap();

    let mut lock = LockfileV3::new("scoped-dedupe-test", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/@scope/util",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/wrapper/node_modules/@scope/util",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    let opts = DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    };
    let summary = execute_dedupe(&opts).expect("Scoped dedupe should succeed");

    assert_eq!(summary.actions.len(), 1);
    assert_eq!(summary.actions[0].package_name, "@scope/util");
    assert_eq!(
        summary.actions[0].original_path,
        "node_modules/wrapper/node_modules/@scope/util"
    );

    assert!(!nested_scoped.exists());
    assert!(root_scoped.exists());
}

#[test]
fn test_dedupe_preserves_nested_children_and_updates_nested_lockfile_keys() {
    // Part A: DeleteDuplicate must NOT delete a nested copy that still hosts surviving nested children
    let tmp_a = tempdir().unwrap();
    let root_a = tmp_a.path();
    let root_shared = root_a.join("node_modules").join("shared");
    let parent_a = root_a.join("node_modules").join("parent-a");
    let nested_shared = parent_a.join("node_modules").join("shared");
    let surviving_child = nested_shared.join("node_modules").join("unique-child");
    fs::create_dir_all(&root_shared).unwrap();
    fs::create_dir_all(&surviving_child).unwrap();
    fs::write(
        root_a.join("package.json"),
        r#"{"name":"dedupe-child-keep","version":"1.0.0","dependencies":{"parent-a":"^1.0.0","shared":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root_shared.join("package.json"),
        r#"{"name":"shared","version":"1.1.0"}"#,
    )
    .unwrap();
    fs::write(
        parent_a.join("package.json"),
        r#"{"name":"parent-a","version":"1.0.0","dependencies":{"shared":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        nested_shared.join("package.json"),
        r#"{"name":"shared","version":"1.0.0","dependencies":{"unique-child":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        surviving_child.join("package.json"),
        r#"{"name":"unique-child","version":"1.0.0"}"#,
    )
    .unwrap();

    let mut lock_a = LockfileV3::new("dedupe-child-keep", Some("1.0.0".to_string()));
    lock_a.insert_package(
        "node_modules/parent-a",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("shared".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock_a.insert_package(
        "node_modules/shared",
        LockfilePackage {
            version: Some("1.1.0".to_string()),
            ..Default::default()
        },
    );
    lock_a.insert_package(
        "node_modules/parent-a/node_modules/shared",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([(
                "unique-child".to_string(),
                "^1.0.0".to_string(),
            )])),
            ..Default::default()
        },
    );
    lock_a.insert_package(
        "node_modules/parent-a/node_modules/shared/node_modules/unique-child",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock_a.save_to_file(&root_a.join("package-lock.json")).unwrap();

    let summary_a = execute_dedupe(&DedupeOptions {
        project_dir: root_a.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert!(
        summary_a.actions.is_empty(),
        "Nested package with surviving child must not be deleted"
    );
    assert!(
        surviving_child.join("package.json").exists(),
        "Surviving nested child must remain intact on disk"
    );

    // Part B: HoistAndDedupe must move all nested lockfile keys under the hoisted prefix
    let tmp_b = tempdir().unwrap();
    let root_b = tmp_b.path();
    let pa = root_b.join("node_modules").join("pa");
    let pb = root_b.join("node_modules").join("pb");
    let hoist_src = pa.join("node_modules").join("hoist-me");
    let hoist_child = hoist_src.join("node_modules").join("inner-dep");
    let other_src = pb.join("node_modules").join("hoist-me");
    fs::create_dir_all(&hoist_child).unwrap();
    fs::create_dir_all(&other_src).unwrap();
    fs::write(
        root_b.join("package.json"),
        r#"{"name":"dedupe-hoist-nested","version":"1.0.0","dependencies":{"pa":"^1.0.0","pb":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa.join("package.json"),
        r#"{"name":"pa","version":"1.0.0","dependencies":{"hoist-me":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pb.join("package.json"),
        r#"{"name":"pb","version":"1.0.0","dependencies":{"hoist-me":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        hoist_src.join("package.json"),
        r#"{"name":"hoist-me","version":"1.2.0","dependencies":{"inner-dep":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        hoist_child.join("package.json"),
        r#"{"name":"inner-dep","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        other_src.join("package.json"),
        r#"{"name":"hoist-me","version":"1.0.0"}"#,
    )
    .unwrap();

    let mut lock_b = LockfileV3::new("dedupe-hoist-nested", Some("1.0.0".to_string()));
    lock_b.insert_package(
        "node_modules/pa",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("hoist-me".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock_b.insert_package(
        "node_modules/pb",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("hoist-me".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock_b.insert_package(
        "node_modules/pa/node_modules/hoist-me",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            dependencies: Some(BTreeMap::from([(
                "inner-dep".to_string(),
                "^1.0.0".to_string(),
            )])),
            ..Default::default()
        },
    );
    lock_b.insert_package(
        "node_modules/pa/node_modules/hoist-me/node_modules/inner-dep",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock_b.insert_package(
        "node_modules/pb/node_modules/hoist-me",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock_b.save_to_file(&root_b.join("package-lock.json")).unwrap();

    let summary_b = execute_dedupe(&DedupeOptions {
        project_dir: root_b.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert!(summary_b
        .actions
        .iter()
        .any(|a| a.action_type == DedupeActionType::HoistAndDedupe));
    assert!(root_b
        .join("node_modules/hoist-me/node_modules/inner-dep/package.json")
        .exists());

    let updated_lock = LockfileV3::load_from_file(&root_b.join("package-lock.json")).unwrap();
    assert!(updated_lock.packages.contains_key("node_modules/hoist-me"));
    assert!(updated_lock
        .packages
        .contains_key("node_modules/hoist-me/node_modules/inner-dep"));
    assert!(!updated_lock
        .packages
        .contains_key("node_modules/pa/node_modules/hoist-me"));
    assert!(!updated_lock
        .packages
        .contains_key("node_modules/pa/node_modules/hoist-me/node_modules/inner-dep"));
}

#[test]
fn test_dedupe_deepest_first_hoisting_and_nested_delete_remap() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // `pa` and `pb` both need `outer-a@^1.0.0`; `outer-a` contains:
    // 1) `inner-hoist@^1.0.0` (also needed by `pb`, root vacant -> HoistAndDedupe)
    // 2) `inner-dup@^1.0.0` (root already has `inner-dup@1.1.0` -> DeleteDuplicate)
    let pa = root.join("node_modules").join("pa");
    let pb = root.join("node_modules").join("pb");
    let outer_a = pa.join("node_modules").join("outer-a");
    let inner_hoist_a = outer_a.join("node_modules").join("inner-hoist");
    let inner_dup_a = outer_a.join("node_modules").join("inner-dup");
    let outer_b = pb.join("node_modules").join("outer-a");
    let inner_hoist_b = pb.join("node_modules").join("inner-hoist");
    let root_inner_dup = root.join("node_modules").join("inner-dup");

    for dir in [
        &pa,
        &pb,
        &outer_a,
        &inner_hoist_a,
        &inner_dup_a,
        &outer_b,
        &inner_hoist_b,
        &root_inner_dup,
    ] {
        fs::create_dir_all(dir).unwrap();
    }

    fs::write(
        root.join("package.json"),
        r#"{"name":"deep-dedupe","version":"1.0.0","dependencies":{"pa":"^1.0.0","pb":"^1.0.0","inner-dup":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa.join("package.json"),
        r#"{"name":"pa","version":"1.0.0","dependencies":{"outer-a":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pb.join("package.json"),
        r#"{"name":"pb","version":"1.0.0","dependencies":{"outer-a":"^1.0.0","inner-hoist":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        outer_a.join("package.json"),
        r#"{"name":"outer-a","version":"1.2.0","dependencies":{"inner-hoist":"^1.0.0","inner-dup":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        outer_b.join("package.json"),
        r#"{"name":"outer-a","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        inner_hoist_a.join("package.json"),
        r#"{"name":"inner-hoist","version":"1.2.0"}"#,
    )
    .unwrap();
    fs::write(
        inner_hoist_b.join("package.json"),
        r#"{"name":"inner-hoist","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        inner_dup_a.join("package.json"),
        r#"{"name":"inner-dup","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        root_inner_dup.join("package.json"),
        r#"{"name":"inner-dup","version":"1.1.0"}"#,
    )
    .unwrap();

    let mut lock = LockfileV3::new("deep-dedupe", Some("1.0.0".to_string()));
    lock.insert_package(
        "node_modules/pa",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("outer-a".to_string(), "^1.0.0".to_string())])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pb",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([
                ("outer-a".to_string(), "^1.0.0".to_string()),
                ("inner-hoist".to_string(), "^1.0.0".to_string()),
            ])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pa/node_modules/outer-a",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            dependencies: Some(BTreeMap::from([
                ("inner-hoist".to_string(), "^1.0.0".to_string()),
                ("inner-dup".to_string(), "^1.0.0".to_string()),
            ])),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pa/node_modules/outer-a/node_modules/inner-hoist",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pa/node_modules/outer-a/node_modules/inner-dup",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pb/node_modules/outer-a",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pb/node_modules/inner-hoist",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/inner-dup",
        LockfilePackage {
            version: Some("1.1.0".to_string()),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();

    assert!(root.join("node_modules/outer-a/package.json").exists());
    assert!(root.join("node_modules/inner-hoist/package.json").exists());
    assert!(!root
        .join("node_modules/outer-a/node_modules/inner-hoist")
        .exists());
    assert!(!root
        .join("node_modules/outer-a/node_modules/inner-dup")
        .exists());
    assert!(!outer_a.exists());

    let updated_lock = LockfileV3::load_from_file(&root.join("package-lock.json")).unwrap();
    assert!(updated_lock.packages.contains_key("node_modules/outer-a"));
    assert!(updated_lock
        .packages
        .contains_key("node_modules/inner-hoist"));
    assert!(!updated_lock
        .packages
        .contains_key("node_modules/outer-a/node_modules/inner-hoist"));
    assert!(!updated_lock
        .packages
        .contains_key("node_modules/outer-a/node_modules/inner-dup"));
}

#[test]
fn test_dedupe_rejects_readonly_and_malformed_lockfile_without_partial_mutation() {
    fn create_dupe_fixture(root: &std::path::Path) -> std::path::PathBuf {
        fs::write(
            root.join("package.json"),
            r#"{"name":"ro-test","version":"1.0.0","dependencies":{"parent":"^1.0.0","dep":"^1.0.0"}}"#,
        )
        .unwrap();
        let root_dep = root.join("node_modules").join("dep");
        let nested_dep = root
            .join("node_modules")
            .join("parent")
            .join("node_modules")
            .join("dep");
        fs::create_dir_all(&root_dep).unwrap();
        fs::create_dir_all(&nested_dep).unwrap();
        fs::write(
            root_dep.join("package.json"),
            r#"{"name":"dep","version":"1.2.0"}"#,
        )
        .unwrap();
        fs::write(
            root.join("node_modules")
                .join("parent")
                .join("package.json"),
            r#"{"name":"parent","version":"1.0.0","dependencies":{"dep":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            nested_dep.join("package.json"),
            r#"{"name":"dep","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut lock = LockfileV3::new("ro-test", Some("1.0.0".to_string()));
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
                version: Some("1.2.0".to_string()),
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
        lock.save_to_file(&root.join("package-lock.json")).unwrap();
        lock.save_hidden(root).unwrap();
        nested_dep
    }

    // Part A: Read-only package-lock.json fails cleanly before mutating node_modules,
    // while dry-run succeeds.
    {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let nested_dep = create_dupe_fixture(root);
        let lock_path = root.join("package-lock.json");
        let orig_perms = fs::metadata(&lock_path).unwrap().permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_readonly(true);
        fs::set_permissions(&lock_path, ro_perms).unwrap();

        let dry_summary = execute_dedupe(&DedupeOptions {
            project_dir: root.to_path_buf(),
            dry_run: true,
            packages: vec![],
        })
        .expect("dry-run should succeed on read-only lockfile");
        assert_eq!(dry_summary.actions.len(), 1);
        assert!(nested_dep.exists());

        let err = execute_dedupe(&DedupeOptions {
            project_dir: root.to_path_buf(),
            dry_run: false,
            packages: vec![],
        })
        .expect_err("read-only package-lock.json must fail before mutation");
        assert!(
            err.to_string().to_lowercase().contains("read-only")
                || err.to_string().to_lowercase().contains("cannot write")
                || err.to_string().to_lowercase().contains("permission"),
            "unexpected error: {err:#}"
        );
        assert!(
            nested_dep.join("package.json").exists(),
            "nested package must NOT be deleted when lockfile is read-only"
        );

        fs::set_permissions(&lock_path, orig_perms).unwrap();
    }

    // Part B: Read-only hidden lockfile fails cleanly before mutating node_modules.
    {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let nested_dep = create_dupe_fixture(root);
        let hidden_path = root.join("node_modules").join(".package-lock.json");
        let orig_perms = fs::metadata(&hidden_path).unwrap().permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_readonly(true);
        fs::set_permissions(&hidden_path, ro_perms).unwrap();

        execute_dedupe(&DedupeOptions {
            project_dir: root.to_path_buf(),
            dry_run: false,
            packages: vec![],
        })
        .expect_err("read-only hidden lockfile must fail before mutation");
        assert!(
            nested_dep.join("package.json").exists(),
            "nested package must NOT be deleted when hidden lockfile is read-only"
        );

        fs::set_permissions(&hidden_path, orig_perms).unwrap();
    }

    // Part C: Malformed package-lock.json fails cleanly before mutating node_modules.
    {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let nested_dep = create_dupe_fixture(root);
        fs::write(root.join("package-lock.json"), "{ invalid json !!!").unwrap();

        execute_dedupe(&DedupeOptions {
            project_dir: root.to_path_buf(),
            dry_run: false,
            packages: vec![],
        })
        .expect_err("malformed lockfile must fail cleanly");
        assert!(
            nested_dep.join("package.json").exists(),
            "nested package must NOT be deleted when lockfile is malformed"
        );
    }
}

#[test]
fn test_dedupe_skips_links_and_handles_shadowing_with_surviving_descendant() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Workspace / linked package at root `node_modules/ws-link` plus two nested copies
    // of `shadowed` inside `pa`:
    // - `pa/node_modules/shadowed` has a surviving child `unique-leaf`, so `pa/.../shadowed` MUST survive.
    // - `pa/node_modules/mid/node_modules/shadowed` would otherwise be deleted against root `shadowed@1.2.0`,
    //   EXCEPT `pa/node_modules/shadowed` (v1.0.0) shadows root for `mid`! So `mid/.../shadowed` MUST also survive.
    let ws_target = root.join("packages").join("ws-link");
    let root_ws_link = root.join("node_modules").join("ws-link");
    let root_shadowed = root.join("node_modules").join("shadowed");
    let pa = root.join("node_modules").join("pa");
    let pa_shadowed = pa.join("node_modules").join("shadowed");
    let unique_leaf = pa_shadowed.join("node_modules").join("unique-leaf");
    let mid = pa.join("node_modules").join("mid");
    let mid_shadowed = mid.join("node_modules").join("shadowed");

    for d in [
        &ws_target,
        &root_shadowed,
        &unique_leaf,
        &mid_shadowed,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    fs::write(
        root.join("package.json"),
        r#"{"name":"shadow-cascade","version":"1.0.0","dependencies":{"pa":"^1.0.0","shadowed":"^1.0.0","ws-link":"*"}}"#,
    )
    .unwrap();
    fs::write(
        ws_target.join("package.json"),
        r#"{"name":"ws-link","version":"1.0.0"}"#,
    )
    .unwrap();
    rnpm_fs::junction::create_junction(&root_ws_link, &ws_target).unwrap();

    // Also add two nested copies of `ws-link` under `pa` and `mid`: because root `ws-link`
    // is occupied by a workspace junction, dedupe must NOT hoist over or delete the junction.
    let pa_ws = pa.join("node_modules").join("ws-link");
    let mid_ws = mid.join("node_modules").join("ws-link");
    fs::create_dir_all(&pa_ws).unwrap();
    fs::create_dir_all(&mid_ws).unwrap();
    fs::write(
        pa_ws.join("package.json"),
        r#"{"name":"ws-link","version":"1.2.0"}"#,
    )
    .unwrap();
    fs::write(
        mid_ws.join("package.json"),
        r#"{"name":"ws-link","version":"1.0.0"}"#,
    )
    .unwrap();

    fs::write(
        root_shadowed.join("package.json"),
        r#"{"name":"shadowed","version":"1.2.0"}"#,
    )
    .unwrap();
    fs::write(
        pa.join("package.json"),
        r#"{"name":"pa","version":"1.0.0","dependencies":{"shadowed":"^1.0.0","mid":"^1.0.0","ws-link":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa_shadowed.join("package.json"),
        r#"{"name":"shadowed","version":"1.0.0","dependencies":{"unique-leaf":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        unique_leaf.join("package.json"),
        r#"{"name":"unique-leaf","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        mid.join("package.json"),
        r#"{"name":"mid","version":"1.0.0","dependencies":{"shadowed":"^1.0.0","ws-link":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        mid_shadowed.join("package.json"),
        r#"{"name":"shadowed","version":"1.0.0"}"#,
    )
    .unwrap();

    let summary = execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();

    assert!(
        summary.actions.is_empty(),
        "Both pa/shadowed (surviving child) and mid/shadowed (shadowed by surviving pa/shadowed) must survive: {:?}",
        summary.actions
    );
    assert!(root_ws_link.exists());
    assert!(unique_leaf.join("package.json").exists());
    assert!(mid_shadowed.join("package.json").exists());
}

#[test]
fn test_dedupe_single_scan_report_and_null_dependencies() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{"name":"null-deps-app","version":"1.0.0","dependencies":{"pa":"^1.0.0","pb":"^1.0.0","dup":"^1.0.0"}}"#,
    )
    .unwrap();
    let root_dup = root.join("node_modules").join("dup");
    let pa = root.join("node_modules").join("pa");
    let pb = root.join("node_modules").join("pb");
    let pa_dup = pa.join("node_modules").join("dup");
    let pa_hoist = pa.join("node_modules").join("hoistable");
    let pb_hoist = pb.join("node_modules").join("hoistable");
    for d in [&root_dup, &pa_dup, &pa_hoist, &pb_hoist] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        root_dup.join("package.json"),
        r#"{"name":"dup","version":"1.2.0","dependencies":null}"#,
    )
    .unwrap();
    fs::write(
        pa.join("package.json"),
        r#"{"name":"pa","version":"1.0.0","dependencies":{"dup":"^1.0.0","hoistable":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pb.join("package.json"),
        r#"{"name":"pb","version":"1.0.0","dependencies":{"hoistable":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa_dup.join("package.json"),
        r#"{"name":"dup","version":"1.0.0","dependencies":null}"#,
    )
    .unwrap();
    fs::write(
        pa_hoist.join("package.json"),
        r#"{"name":"hoistable","version":"1.3.0","optionalDependencies":null}"#,
    )
    .unwrap();
    fs::write(
        pb_hoist.join("package.json"),
        r#"{"name":"hoistable","version":"1.0.0","peerDependencies":null}"#,
    )
    .unwrap();

    let dry_exec = execute_dedupe_with_report(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: true,
        packages: vec![],
    })
    .unwrap();
    assert_eq!(dry_exec.summary.actions.len(), 3);
    assert_eq!(dry_exec.report.inventory, 5);
    let dry_adds = dry_exec
        .report
        .changes
        .iter()
        .filter(|c| matches!(c, ReifyChange::Add(_)))
        .count();
    let dry_removes = dry_exec
        .report
        .changes
        .iter()
        .filter(|c| matches!(c, ReifyChange::Remove(_)))
        .count();
    assert_eq!(dry_adds, 1);
    assert_eq!(dry_removes, 3);

    let real_exec = execute_dedupe_with_report(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert_eq!(real_exec.summary.hoisted_packages.len(), 1);
    assert_eq!(real_exec.summary.removed_packages.len(), 2);
    assert_eq!(real_exec.report.inventory, 5);
    assert!(root.join("node_modules/hoistable/package.json").exists());
    assert!(!pa_dup.exists());
    assert!(!pb_hoist.exists());
}

#[test]
fn test_dedupe_large_scale_tree_linear_performance() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let nm = root.join("node_modules");
    fs::create_dir_all(&nm).unwrap();

    // Build 450 parent groups -> 1532 packages total (including root shared + surviving children)
    let groups = 450usize;
    let mut root_deps = serde_json::Map::new();
    root_deps.insert("shared-root".into(), serde_json::json!("^1.0.0"));
    root_deps.insert("shared-with-child".into(), serde_json::json!("^1.0.0"));

    let mut lock = LockfileV3::new("scale-test", Some("1.0.0".to_string()));
    for name in ["shared-root", "shared-with-child"] {
        let d = nm.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("package.json"),
            format!(r#"{{"name":"{name}","version":"1.2.0"}}"#),
        )
        .unwrap();
        lock.insert_package(
            &format!("node_modules/{name}"),
            LockfilePackage {
                version: Some("1.2.0".to_string()),
                ..Default::default()
            },
        );
    }

    for i in 0..groups {
        let p_name = format!("parent-{i}");
        root_deps.insert(p_name.clone(), serde_json::json!("^1.0.0"));
        let p_dir = nm.join(&p_name);
        let p_nm = p_dir.join("node_modules");
        fs::create_dir_all(&p_nm).unwrap();

        let mut p_deps = BTreeMap::from([
            ("shared-root".to_string(), "^1.0.0".to_string()),
            ("hoist-target".to_string(), "^1.0.0".to_string()),
        ]);
        if i % 5 == 0 {
            p_deps.insert("shared-with-child".to_string(), "^1.0.0".to_string());
        }
        fs::write(
            p_dir.join("package.json"),
            serde_json::to_string(&serde_json::json!({
                "name": p_name,
                "version": "1.0.0",
                "dependencies": p_deps,
            }))
            .unwrap(),
        )
        .unwrap();
        lock.insert_package(
            &format!("node_modules/{p_name}"),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                dependencies: Some(p_deps),
                ..Default::default()
            },
        );

        let sr = p_nm.join("shared-root");
        fs::create_dir_all(&sr).unwrap();
        fs::write(
            sr.join("package.json"),
            r#"{"name":"shared-root","version":"1.0.0"}"#,
        )
        .unwrap();
        lock.insert_package(
            &format!("node_modules/{p_name}/node_modules/shared-root"),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );

        let ht_ver = if i == 0 { "1.2.0" } else { "1.0.0" };
        let ht = p_nm.join("hoist-target");
        fs::create_dir_all(&ht).unwrap();
        fs::write(
            ht.join("package.json"),
            format!(r#"{{"name":"hoist-target","version":"{ht_ver}"}}"#),
        )
        .unwrap();
        lock.insert_package(
            &format!("node_modules/{p_name}/node_modules/hoist-target"),
            LockfilePackage {
                version: Some(ht_ver.to_string()),
                ..Default::default()
            },
        );

        if i % 5 == 0 {
            let sc = p_nm.join("shared-with-child");
            let uc_name = format!("unique-child-{i}");
            let uc = sc.join("node_modules").join(&uc_name);
            fs::create_dir_all(&uc).unwrap();
            fs::write(
                sc.join("package.json"),
                format!(
                    r#"{{"name":"shared-with-child","version":"1.0.0","dependencies":{{"{uc_name}":"^1.0.0"}}}}"#
                ),
            )
            .unwrap();
            fs::write(
                uc.join("package.json"),
                format!(r#"{{"name":"{uc_name}","version":"1.0.0"}}"#),
            )
            .unwrap();
            lock.insert_package(
                &format!("node_modules/{p_name}/node_modules/shared-with-child"),
                LockfilePackage {
                    version: Some("1.0.0".to_string()),
                    dependencies: Some(BTreeMap::from([(uc_name.clone(), "^1.0.0".to_string())])),
                    ..Default::default()
                },
            );
            lock.insert_package(
                &format!(
                    "node_modules/{p_name}/node_modules/shared-with-child/node_modules/{uc_name}"
                ),
                LockfilePackage {
                    version: Some("1.0.0".to_string()),
                    ..Default::default()
                },
            );
        }
    }

    fs::write(
        root.join("package.json"),
        serde_json::to_string(&serde_json::json!({
            "name": "scale-test",
            "version": "1.0.0",
            "dependencies": root_deps,
        }))
        .unwrap(),
    )
    .unwrap();
    lock.save_to_file(&root.join("package-lock.json")).unwrap();

    let start_dry = std::time::Instant::now();
    let dry_exec = execute_dedupe_with_report(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: true,
        packages: vec![],
    })
    .unwrap();
    let dry_elapsed = start_dry.elapsed();
    assert_eq!(dry_exec.summary.hoisted_packages.len(), 1);
    assert_eq!(
        dry_exec.summary.removed_packages.len(),
        groups + (groups - 1)
    );
    assert!(
        dry_elapsed.as_secs_f64() < 5.0,
        "Large-scale dry-run dedupe took too long: {:?}",
        dry_elapsed
    );

    let real_exec = execute_dedupe_with_report(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert_eq!(real_exec.summary.hoisted_packages.len(), 1);
    assert_eq!(
        real_exec.summary.removed_packages.len(),
        groups + (groups - 1)
    );
    assert!(nm.join("hoist-target/package.json").exists());
    // Surviving children must remain intact
    assert!(nm
        .join("parent-0/node_modules/shared-with-child/node_modules/unique-child-0/package.json")
        .exists());
    let updated = LockfileV3::load_from_file(&root.join("package-lock.json")).unwrap();
    assert!(updated.packages.contains_key("node_modules/hoist-target"));
    assert!(!updated
        .packages
        .contains_key("node_modules/parent-1/node_modules/shared-root"));
}

#[test]
fn test_dedupe_reconciles_bin_shims_and_preserves_hidden_lockfile_validity() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{"name":"bin-dedupe","version":"1.0.0","dependencies":{"pa":"^1.0.0","pb":"^1.0.0"}}"#,
    )
    .unwrap();

    let pa = root.join("node_modules/pa");
    let pb = root.join("node_modules/pb");
    let pa_cli = pa.join("node_modules/cli-tool");
    let pb_cli = pb.join("node_modules/cli-tool");
    for d in [&pa_cli.join("bin"), &pb_cli.join("bin")] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        pa.join("package.json"),
        r#"{"name":"pa","version":"1.0.0","dependencies":{"cli-tool":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pb.join("package.json"),
        r#"{"name":"pb","version":"1.0.0","dependencies":{"cli-tool":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        pa_cli.join("package.json"),
        r#"{"name":"cli-tool","version":"1.2.0","bin":{"my-cli":"bin/cli.js"}}"#,
    )
    .unwrap();
    fs::write(pa_cli.join("bin/cli.js"), "#!/usr/bin/env node\nconsole.log('1.2');\n").unwrap();
    fs::write(
        pb_cli.join("package.json"),
        r#"{"name":"cli-tool","version":"1.0.0","bin":{"my-cli":"bin/cli.js"}}"#,
    )
    .unwrap();
    fs::write(pb_cli.join("bin/cli.js"), "#!/usr/bin/env node\nconsole.log('1.0');\n").unwrap();

    // Pre-create nested .bin shims as a prior install would have
    let pa_bin = pa.join("node_modules/.bin");
    let pb_bin = pb.join("node_modules/.bin");
    rnpm_shim::create_shims(&pa_bin, "my-cli", "cli-tool/bin/cli.js").unwrap();
    rnpm_shim::create_shims(&pb_bin, "my-cli", "cli-tool/bin/cli.js").unwrap();

    let mut lock = LockfileV3::new("bin-dedupe", Some("1.0.0".to_string()));
    lock.insert_package(
        "",
        LockfilePackage {
            name: Some("bin-dedupe".to_string()),
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([
                ("pa".to_string(), "^1.0.0".to_string()),
                ("pb".to_string(), "^1.0.0".to_string()),
            ])),
            ..Default::default()
        },
    );
    for (loc, deps) in [
        ("node_modules/pa", Some(BTreeMap::from([("cli-tool".into(), "^1.0.0".into())]))),
        ("node_modules/pb", Some(BTreeMap::from([("cli-tool".into(), "^1.0.0".into())]))),
    ] {
        lock.insert_package(
            loc,
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                dependencies: deps,
                ..Default::default()
            },
        );
    }
    lock.insert_package(
        "node_modules/pa/node_modules/cli-tool",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            bin: Some(PackageBin::Map(BTreeMap::from([(
                "my-cli".into(),
                "bin/cli.js".into(),
            )]))),
            ..Default::default()
        },
    );
    lock.insert_package(
        "node_modules/pb/node_modules/cli-tool",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            bin: Some(PackageBin::Map(BTreeMap::from([(
                "my-cli".into(),
                "bin/cli.js".into(),
            )]))),
            ..Default::default()
        },
    );
    lock.save_to_file(&root.join("package-lock.json")).unwrap();
    lock.save_hidden(root).unwrap();

    let summary = execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert_eq!(summary.hoisted_packages.len(), 1);
    assert_eq!(summary.removed_packages.len(), 1);

    // Root .bin shim must be created, stale nested .bin & empty node_modules removed
    let root_bin = root.join("node_modules/.bin");
    assert!(root_bin.join("my-cli").exists());
    #[cfg(windows)]
    assert!(root_bin.join("my-cli.cmd").exists());
    assert!(!pa_bin.exists(), "stale pa nested .bin must be removed");
    assert!(!pb_bin.exists(), "stale pb nested .bin must be removed");
    assert!(!pa.join("node_modules").exists());
    assert!(!pb.join("node_modules").exists());

    // Hidden lockfile must remain valid for fast-path installs
    assert!(
        rnpm_install::validate_hidden_lockfile(root, None),
        "validate_hidden_lockfile must pass after hoisting a bin-bearing package"
    );
}

#[test]
fn test_dedupe_updates_and_validates_hidden_lockfile_without_root_lockfile() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{"name":"hidden-only","version":"1.0.0","dependencies":{"p":"^1.0.0","d":"^1.0.0"}}"#,
    )
    .unwrap();
    let root_d = root.join("node_modules/d");
    let p = root.join("node_modules/p");
    let nested_d = p.join("node_modules/d");
    fs::create_dir_all(&root_d).unwrap();
    fs::create_dir_all(&nested_d).unwrap();
    fs::write(root_d.join("package.json"), r#"{"name":"d","version":"1.2.0"}"#).unwrap();
    fs::write(
        p.join("package.json"),
        r#"{"name":"p","version":"1.0.0","dependencies":{"d":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(nested_d.join("package.json"), r#"{"name":"d","version":"1.0.0"}"#).unwrap();

    // Only hidden lockfile exists (no package-lock.json)
    let mut hidden = LockfileV3::new("hidden-only", Some("1.0.0".to_string()));
    hidden.insert_package(
        "node_modules/p",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("d".into(), "^1.0.0".into())])),
            ..Default::default()
        },
    );
    hidden.insert_package(
        "node_modules/d",
        LockfilePackage {
            version: Some("1.2.0".to_string()),
            ..Default::default()
        },
    );
    hidden.insert_package(
        "node_modules/p/node_modules/d",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    hidden.save_hidden(root).unwrap();

    // Read-only hidden lockfile must abort before deleting nested_d
    let hidden_path = root.join("node_modules/.package-lock.json");
    let orig_perms = fs::metadata(&hidden_path).unwrap().permissions();
    let mut ro_perms = orig_perms.clone();
    ro_perms.set_readonly(true);
    fs::set_permissions(&hidden_path, ro_perms).unwrap();

    execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .expect_err("read-only hidden lockfile without root lockfile must fail preflight");
    assert!(nested_d.join("package.json").exists());

    fs::set_permissions(&hidden_path, orig_perms).unwrap();

    // Now writable: dedupe succeeds and updates hidden lockfile without creating package-lock.json
    let summary = execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert_eq!(summary.removed_packages.len(), 1);
    assert!(!root.join("package-lock.json").exists());
    let updated_hidden = LockfileV3::load_from_file(&hidden_path).unwrap();
    assert!(updated_hidden
        .get_package("node_modules/p/node_modules/d")
        .is_none());
    assert!(updated_hidden.get_package("node_modules/d").is_some());
}

#[test]
fn test_stale_hidden_lockfile_does_not_override_live_disk_requirement() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    let a_dir = root.join("node_modules/a");
    let root_foo = root.join("node_modules/foo");
    let nested_foo = a_dir.join("node_modules/foo");
    fs::create_dir_all(&root_foo).unwrap();
    fs::create_dir_all(&nested_foo).unwrap();

    fs::write(
        root.join("package.json"),
        r#"{"name":"stale-hidden","version":"1.0.0","dependencies":{"a":"^1.0.0","foo":"^1.0.0"}}"#,
    )
    .unwrap();
    // On disk, `a` requires foo@^2.0.0 and has nested foo@2.0.0
    fs::write(
        a_dir.join("package.json"),
        r#"{"name":"a","version":"1.0.0","dependencies":{"foo":"^2.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root_foo.join("package.json"),
        r#"{"name":"foo","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        nested_foo.join("package.json"),
        r#"{"name":"foo","version":"2.0.0"}"#,
    )
    .unwrap();

    // Stale hidden lockfile still claims `a` wants foo@^1.0.0
    let mut hidden = LockfileV3::new("stale-hidden", Some("1.0.0".to_string()));
    hidden.insert_package(
        "node_modules/a",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            dependencies: Some(BTreeMap::from([("foo".into(), "^1.0.0".into())])),
            ..Default::default()
        },
    );
    hidden.insert_package(
        "node_modules/foo",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    hidden.insert_package(
        "node_modules/a/node_modules/foo",
        LockfilePackage {
            version: Some("1.0.0".to_string()),
            ..Default::default()
        },
    );
    hidden.save_hidden(root).unwrap();

    let summary = execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();

    assert!(
        summary.removed_packages.is_empty(),
        "stale hidden lockfile must not cause deletion of nested foo@2.0.0 required by live disk range ^2.0.0"
    );
    assert!(nested_foo.join("package.json").exists());
}

#[test]
fn test_hoist_with_surviving_descendant_under_nested_duplicate_matches_dry_run_and_real() {
    let build_tree = |root: &std::path::Path| {
        let p1 = root.join("node_modules/p1");
        let p2 = root.join("node_modules/p2");
        let outer1 = p1.join("node_modules/outer");
        let outer2 = p2.join("node_modules/outer");
        let root_bar = root.join("node_modules/bar");
        let nested_bar = outer1.join("node_modules/bar");
        let nested_baz = nested_bar.join("node_modules/baz");
        for d in [&outer2, &root_bar, &nested_baz] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            root.join("package.json"),
            r#"{"name":"hoist-desc","version":"1.0.0","dependencies":{"p1":"^1.0.0","p2":"^1.0.0","bar":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            p1.join("package.json"),
            r#"{"name":"p1","version":"1.0.0","dependencies":{"outer":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            p2.join("package.json"),
            r#"{"name":"p2","version":"1.0.0","dependencies":{"outer":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            outer1.join("package.json"),
            r#"{"name":"outer","version":"1.0.0","dependencies":{"bar":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            outer2.join("package.json"),
            r#"{"name":"outer","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            root_bar.join("package.json"),
            r#"{"name":"bar","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            nested_bar.join("package.json"),
            r#"{"name":"bar","version":"1.0.0","dependencies":{"baz":"^1.0.0"}}"#,
        )
        .unwrap();
        fs::write(
            nested_baz.join("package.json"),
            r#"{"name":"baz","version":"1.0.0"}"#,
        )
        .unwrap();
    };

    let tmp_dry = tempdir().unwrap();
    build_tree(tmp_dry.path());
    let dry_exec = rnpm_install::dedupe::execute_dedupe_with_report(&DedupeOptions {
        project_dir: tmp_dry.path().to_path_buf(),
        dry_run: true,
        packages: vec![],
    })
    .unwrap();

    let tmp_real = tempdir().unwrap();
    build_tree(tmp_real.path());
    let real_exec = rnpm_install::dedupe::execute_dedupe_with_report(&DedupeOptions {
        project_dir: tmp_real.path().to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();

    // `outer1` hoists to `node_modules/outer`, carrying `bar` + surviving child `baz`!
    assert!(tmp_real.path().join("node_modules/outer/node_modules/bar/node_modules/baz/package.json").exists());
    assert_eq!(dry_exec.summary.actions.len(), real_exec.summary.actions.len());
    assert_eq!(dry_exec.report.inventory, real_exec.report.inventory);
    assert_eq!(dry_exec.report.changes.len(), real_exec.report.changes.len());
}

#[test]
fn test_dedupe_bin_shim_preserves_sibling_owner_and_existing_root_shim() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();

    // Case 1: Deleting nested duplicate `dup` must NOT remove shared shim owned by surviving sibling `@scope/dup`
    // (same basename and same script path `cli.js`).
    let p = root.join("node_modules/p");
    let p_owner = p.join("node_modules/@scope/dup");
    let p_dup = p.join("node_modules/dup");
    let root_dup = root.join("node_modules/dup");
    let p_bin = p.join("node_modules/.bin");
    for d in [&p_owner, &p_dup, &root_dup, &p_bin] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        root.join("package.json"),
        r#"{"name":"shim-own","version":"1.0.0","dependencies":{"p":"^1.0.0","dup":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        p.join("package.json"),
        r#"{"name":"p","version":"1.0.0","dependencies":{"@scope/dup":"^1.0.0","dup":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        p_owner.join("package.json"),
        r#"{"name":"@scope/dup","version":"1.0.0","bin":{"shared-cli":"./cli.js"}}"#,
    )
    .unwrap();
    fs::write(p_owner.join("cli.js"), "#!/usr/bin/env node\nconsole.log('scoped-owner');\n").unwrap();
    fs::write(
        p_dup.join("package.json"),
        r#"{"name":"dup","version":"1.0.0","bin":{"shared-cli":"./cli.js"}}"#,
    )
    .unwrap();
    fs::write(p_dup.join("cli.js"), "#!/usr/bin/env node\nconsole.log('dup');\n").unwrap();
    fs::write(
        root_dup.join("package.json"),
        r#"{"name":"dup","version":"1.0.0","bin":{"shared-cli":"./cli.js"}}"#,
    )
    .unwrap();
    fs::write(root_dup.join("cli.js"), "#!/usr/bin/env node\nconsole.log('root-dup');\n").unwrap();

    // Install `shared-cli` shim pointing to `@scope/dup/cli.js` (not unscoped `dup/cli.js`)
    rnpm_shim::create_shims_with_force(&p_bin, "shared-cli", "@scope/dup/cli.js", true).unwrap();

    // Case 2: Hoisting `hoistme` must NOT overwrite an already-existing root shim `root-cli`
    let h1 = root.join("node_modules/h1/node_modules/hoistme");
    let h2 = root.join("node_modules/h2/node_modules/hoistme");
    let existing_owner = root.join("node_modules/existing-owner");
    let root_bin = root.join("node_modules/.bin");
    for d in [&h1, &h2, &existing_owner, &root_bin] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        existing_owner.join("bin.js"),
        "#!/usr/bin/env node\nconsole.log('existing');\n",
    )
    .unwrap();
    fs::write(
        root.join("node_modules/h1/package.json"),
        r#"{"name":"h1","version":"1.0.0","dependencies":{"hoistme":"^1.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        root.join("node_modules/h2/package.json"),
        r#"{"name":"h2","version":"1.0.0","dependencies":{"hoistme":"^1.0.0"}}"#,
    )
    .unwrap();
    for h in [&h1, &h2] {
        fs::write(
            h.join("package.json"),
            r#"{"name":"hoistme","version":"1.0.0","bin":{"root-cli":"./h.js"}}"#,
        )
        .unwrap();
        fs::write(h.join("h.js"), "#!/usr/bin/env node\nconsole.log('hoistme');\n").unwrap();
    }
    rnpm_shim::create_shims_with_force(&root_bin, "root-cli", "existing-owner/bin.js", true)
        .unwrap();
    let orig_root_shim = fs::read_to_string(root_bin.join("root-cli")).unwrap();

    let summary = execute_dedupe(&DedupeOptions {
        project_dir: root.to_path_buf(),
        dry_run: false,
        packages: vec![],
    })
    .unwrap();
    assert!(!summary.removed_packages.is_empty());
    assert!(!summary.hoisted_packages.is_empty());

    // Surviving sibling's `shared-cli` shim must still exist
    assert!(
        p_bin.join("shared-cli").exists(),
        "deleting duplicate must preserve shared shim owned by surviving sibling"
    );
    // Existing root `root-cli` shim must NOT be overwritten
    assert_eq!(
        fs::read_to_string(root_bin.join("root-cli")).unwrap(),
        orig_root_shim,
        "hoisting must not overwrite an existing root shim when force=false"
    );
}
