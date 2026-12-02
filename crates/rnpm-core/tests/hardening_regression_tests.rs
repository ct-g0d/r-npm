use rnpm_core::integrity::{Algorithm, Integrity};
use rnpm_core::manifest::{Manifest, PackageBin, PackageWorkspaces};
use rnpm_core::ordered_json::{OrderedJsonMap, OrderedJsonValue};
use rnpm_core::overrides::Overrides;
use rnpm_core::pkg::{parse_path, set_value, PathSegment};
use rnpm_core::semver::{Range, Version};
use rnpm_core::spec::{is_scp_git_url, PackageSpec, PackageTarget};
use rnpm_core::workspace::{match_glob_patterns, path_matches_workspace_patterns};
use rnpm_core::{IntegrityError, ManifestError};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[test]
fn manifest_fast_scanner_escapes_surrogates_and_object_workspaces_parity() {
    let raw = r#"{
  "name": "escaped-pkg",
  "version": "1.2.3",
  "description": "Quote: \"hi\", slash: \\, nl:\n\t\u0041, rocket: \uD83D\uDE80",
  "bin": ["./bin/cli.js", "sub/tool-bin"],
  "scripts": {
    "build": "echo \"ok\" && dir\\sub",
    "test": "node -e \"console.log(1)\""
  },
  "workspaces": {
    "packages": ["packages/*", "!packages/excluded"]
  },
  "dependencies": {
    "dep-a": "^1.0.0"
  },
  "overrides": {
    "dep-a > dep-b": "2.0.0",
    "note": "escaped \"override\""
  }
}
"#;

    let full = Manifest::from_str(raw).unwrap();
    let ro = Manifest::from_str_readonly(raw).unwrap();

    assert_eq!(full.name.as_deref(), Some("escaped-pkg"));
    assert_eq!(
        full.description.as_deref(),
        Some("Quote: \"hi\", slash: \\, nl:\n\tA, rocket: 🚀")
    );
    assert_eq!(
        full.scripts.get("build").map(String::as_str),
        Some("echo \"ok\" && dir\\sub")
    );
    assert_eq!(
        full.workspaces,
        Some(PackageWorkspaces::Config {
            packages: vec!["packages/*".to_string(), "!packages/excluded".to_string()]
        })
    );
    let mut expected_bin = BTreeMap::new();
    expected_bin.insert("cli.js".to_string(), "./bin/cli.js".to_string());
    expected_bin.insert("tool-bin".to_string(), "sub/tool-bin".to_string());
    assert_eq!(full.bin, Some(PackageBin::Map(expected_bin)));

    assert_eq!(ro.description, full.description);
    assert_eq!(ro.scripts, full.scripts);
    assert_eq!(ro.workspaces, full.workspaces);
    assert_eq!(ro.bin, full.bin);
    assert!(full.raw_json.is_some());
    assert!(ro.raw_json.is_none());

    let serialized = full.to_json_string().unwrap();
    let reparsed = Manifest::from_str_readonly(&serialized).unwrap();
    assert_eq!(reparsed.description, full.description);
    assert_eq!(reparsed.workspaces, full.workspaces);

    // Invalid escape / lone surrogate / control byte must fall back to serde_json error with line/column.
    for bad in [
        "{\n  \"name\": \"\\x20\"\n}",
        "{\n  \"name\": \"\\uD800\"\n}",
        "{\n  \"name\": \"\\uDC00\"\n}",
        "{\n  \"name\": \"\\uD800\\u0041\"\n}",
        "{\n  \"name\": \"line\nbreak\"\n}",
    ] {
        let err_full = Manifest::from_str(bad).unwrap_err();
        let err_ro = Manifest::from_str_readonly(bad).unwrap_err();
        assert!(matches!(err_full, ManifestError::MalformedJson { line, .. } if line >= 1));
        assert!(matches!(err_ro, ManifestError::MalformedJson { line, .. } if line >= 1));
    }
}

#[test]
fn workspace_pathological_glob_no_exponential_backtracking() {
    let patterns = vec![
        "**/**/**/**/**/**/**/**/**/**/x".to_string(),
        "**/a/**/a/**/a/**/a/**/a/**/x".to_string(),
        "!**/a/**/a/**/a/**/a/**/y".to_string(),
    ];
    let path = "a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/a/y";
    let t0 = std::time::Instant::now();
    assert!(!path_matches_workspace_patterns(path, &patterns));
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "pathological glob took too long: {:?}",
        t0.elapsed()
    );

    // Hidden directory semantics parity: literal `.hidden` allowed, wildcard skips `.hidden`,
    // `node_modules` always blocked.
    assert!(path_matches_workspace_patterns(
        ".hidden/pkg",
        &[".hidden/*".to_string()]
    ));
    assert!(!path_matches_workspace_patterns(
        ".hidden/pkg",
        &["**/*".to_string()]
    ));
    assert!(!path_matches_workspace_patterns(
        ".hidden/pkg",
        &["*/*".to_string()]
    ));
    assert!(!path_matches_workspace_patterns(
        "node_modules/pkg",
        &["node_modules/pkg".to_string()]
    ));
}

#[test]
fn workspace_deep_directory_traversal_iterative_no_stack_overflow() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cur = tmp.path().to_path_buf();
    for i in 0..72 {
        cur = cur.join(format!("d{i}"));
    }
    std::fs::create_dir_all(&cur).unwrap();
    std::fs::write(cur.join("package.json"), r#"{"name":"deep-pkg"}"#).unwrap();

    // Must complete cleanly without stack overflow and still discover valid deep packages.
    let res = match_glob_patterns(tmp.path(), &["**".to_string()]).unwrap();
    assert_eq!(res, vec![cur]);
}

#[test]
fn overrides_deep_arrow_chain_and_combinatorial_ancestors() {
    let deep_key = vec!["a"; 2000].join(" > ");
    let mut map = serde_json::Map::new();
    map.insert(deep_key, serde_json::Value::String("1.0.0".to_string()));
    let json = serde_json::Value::Object(map);

    let overrides = Overrides::from_json_value(Some(&json), BTreeMap::new());
    assert!(overrides.resolve_override("a", "^1.0.0", &["a"]).unwrap().is_none());

    // Combined arrow key + deep nested object exceeding MAX_OVERRIDE_DEPTH (64) is bounded cleanly.
    let mut nested = serde_json::json!({ "leaf": "2.0.0" });
    for i in (0..62).rev() {
        let mut m = serde_json::Map::new();
        m.insert(format!("n{i}"), nested);
        nested = serde_json::Value::Object(m);
    }
    let mut combined_map = serde_json::Map::new();
    combined_map.insert("a > b > c".to_string(), nested);
    let combined_json = serde_json::Value::Object(combined_map);
    let combined_ov = Overrides::from_json_value(Some(&combined_json), BTreeMap::new());
    assert!(!combined_ov.mentions("leaf"));

    // 15-hop rule against 40 repeated ancestors must finish fast without combinatorial blowup
    let mut chain = vec!["a"; 15];
    chain.push("target");
    let combo_key = chain.join(" > ");
    let combo_json = serde_json::json!({
        combo_key: "9.9.9",
        "a > target": "1.1.1"
    });
    let combo_ov = Overrides::from_json_value(Some(&combo_json), BTreeMap::new());
    let ancestors = vec!["a"; 40];
    let t0 = std::time::Instant::now();
    let resolved = combo_ov
        .resolve_override("target", "^1.0.0", &ancestors)
        .unwrap();
    assert_eq!(resolved.as_deref(), Some("9.9.9"));
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(50),
        "nested override lookup took too long: {:?}",
        t0.elapsed()
    );
}

#[test]
fn pkg_path_depth_limit_and_dangling_backslash() {
    let ok_path = vec!["k"; 128].join(".");
    let ok_segs = parse_path(&ok_path).unwrap();
    assert_eq!(ok_segs.len(), 128);

    let too_deep = vec!["k"; 129].join(".");
    assert!(parse_path(&too_deep).is_err());

    let too_deep_segs = vec![PathSegment::Key("k".to_string()); 129];
    let mut root = OrderedJsonValue::Object(OrderedJsonMap::new());
    assert!(set_value(&mut root, &too_deep_segs, OrderedJsonValue::Bool(true)).is_err());

    assert!(parse_path(r"foo\").is_err());
    assert!(parse_path(r"scripts[a\]").is_err());
}

#[test]
fn semver_length_limit_loose_build_and_empty_inc_identifier() {
    let huge = format!("1.2.3-{}", "a".repeat(70_000));
    assert!(Version::parse(&huge).is_err());
    assert!(Version::parse_loose(&huge).is_err());
    assert!(Range::parse(&huge).is_err());

    assert!(Version::parse_loose("1.2.3+").is_err());
    assert!(Version::parse_loose("1.2.3+a..b").is_err());
    assert!(Version::parse_loose("1.2.3+!@#").is_err());
    assert!(Version::parse_loose("1.2.3-alpha+").is_err());
    let valid_loose_build = Version::parse_loose("1.2+build.01").unwrap();
    assert_eq!(valid_loose_build.build, vec!["build", "01"]);

    let v = Version::parse("1.2.3").unwrap();
    let bumped = v.inc("prerelease", Some("")).unwrap();
    assert_eq!(bumped.to_string(), "1.2.4-0");
}

#[test]
fn spec_windows_bare_paths_and_scp_edge_cases() {
    let win_rel = PackageSpec::parse(r".\local-pkg").unwrap();
    assert!(matches!(win_rel.target, PackageTarget::File(_)));

    let parent_dir = PackageSpec::parse("..").unwrap();
    assert_eq!(parent_dir.target, PackageTarget::File(PathBuf::from("..")));

    let unix_rel = PackageSpec::parse("./foo").unwrap();
    assert!(matches!(unix_rel.target, PackageTarget::File(_)));

    let r1 = PackageSpec::parse("pkg@1.x").unwrap();
    assert_eq!(r1.target, PackageTarget::Range(Range::parse("1.x").unwrap()));

    let r2 = PackageSpec::parse("pkg@2").unwrap();
    assert_eq!(r2.target, PackageTarget::Range(Range::parse("2").unwrap()));

    let r3 = PackageSpec::parse("pkg@1.0.0 - 2.0.0").unwrap();
    assert_eq!(
        r3.target,
        PackageTarget::Range(Range::parse("1.0.0 - 2.0.0").unwrap())
    );

    let eq_space = PackageSpec::parse("pkg@= 1.2.3").unwrap();
    assert_eq!(eq_space.target, PackageTarget::Version(Version::new(1, 2, 3)));
    assert_eq!(
        PackageTarget::parse("= 1.2.3").unwrap(),
        PackageTarget::Version(Version::new(1, 2, 3))
    );

    assert!(is_scp_git_url("git@github.com:org/repo.git"));
    assert!(!is_scp_git_url("git@github.com:org/re\u{00a0}po.git"));
    assert!(!is_scp_git_url("git@.com:org/repo.git"));
    assert!(!is_scp_git_url("git@host.:org/repo.git"));
}

#[test]
fn integrity_strict_base64_and_strongest_algorithm_str() {
    let sha1 = Integrity::from_bytes(b"hello", Algorithm::Sha1);
    let sha512 = Integrity::from_bytes(b"hello", Algorithm::Sha512);
    let multi = format!("  {sha1}   {sha512}  ");

    assert_eq!(
        Integrity::strongest_algorithm_str(&multi).unwrap(),
        Some(Algorithm::Sha512)
    );
    let parsed_multi = Integrity::parse(&multi).unwrap();
    assert_eq!(parsed_multi.strongest_algorithm(), Some(Algorithm::Sha512));

    // Non-canonical trailing padding bits must be rejected by both parse and strongest_algorithm_str.
    assert!(matches!(
        Integrity::parse("sha256-AB=="),
        Err(IntegrityError::InvalidBase64(_))
    ));
    assert!(matches!(
        Integrity::strongest_algorithm_str("sha256-AB=="),
        Err(IntegrityError::InvalidBase64(_))
    ));

    // Unpadded base64 must be rejected.
    assert!(matches!(
        Integrity::parse("sha256-AA"),
        Err(IntegrityError::InvalidBase64(_))
    ));
    assert!(matches!(
        Integrity::strongest_algorithm_str("sha256-AA"),
        Err(IntegrityError::InvalidBase64(_))
    ));

    // Empty / whitespace-only (including Unicode whitespace) returns Empty.
    assert_eq!(Integrity::parse(""), Err(IntegrityError::Empty));
    assert_eq!(Integrity::parse("\u{00a0}"), Err(IntegrityError::Empty));
    assert_eq!(
        Integrity::strongest_algorithm_str("   \t\n "),
        Err(IntegrityError::Empty)
    );
    assert_eq!(
        Integrity::strongest_algorithm_str("\u{00a0}"),
        Err(IntegrityError::Empty)
    );

    let nbsp_multi = format!("\u{00a0}{sha1}\u{00a0}{sha512}\u{00a0}");
    assert_eq!(
        Integrity::parse(&nbsp_multi).unwrap().strongest_algorithm(),
        Some(Algorithm::Sha512)
    );
    assert_eq!(
        Integrity::strongest_algorithm_str(&nbsp_multi).unwrap(),
        Some(Algorithm::Sha512)
    );

    // Case-insensitive algorithm prefix on single token.
    let upper = format!("SHA512-{}", sha512.entries[0].digest_base64);
    let parsed_upper = Integrity::parse(&upper).unwrap();
    assert_eq!(parsed_upper.entries[0].algorithm, Algorithm::Sha512);
}
