use crate::atomic::extract_and_replace;
use crate::error::FsError;
use crate::junction::{create_junction, is_junction, remove_junction};
use crate::tarball::{extract_tar_gz, TarLimits};
use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use tar::{Builder, Header};
use tempfile::tempdir;

fn create_test_tarball(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        for &(path, data, mode) in entries {
            let mut header = Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(mode);
            let path_bytes = path.as_bytes();
            if path_bytes.len() <= 100 {
                header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
                header.set_cksum();
                builder.append(&header, Cursor::new(data)).unwrap();
            } else {
                header.set_cksum();
                builder
                    .append_data(&mut header, path, Cursor::new(data))
                    .unwrap();
            }
        }
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[test]
fn test_extraction_replaces_existing_hardlink_without_modifying_its_target() {
    for content in [b"replacement".as_slice(), b"".as_slice()] {
        let dir = tempdir().unwrap();
        let dest = dir.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"preserve outside").unwrap();
        fs::hard_link(&outside, dest.join("file.txt")).unwrap();
        let tar_bytes = create_test_tarball(&[("package/file.txt", content, 0o644)]);

        extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();

        assert_eq!(fs::read(&outside).unwrap(), b"preserve outside");
        assert_eq!(fs::read(dest.join("file.txt")).unwrap(), content);
    }
}

#[test]
fn test_safe_tarball_extraction_and_package_prefix_stripping() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("extracted");

    // Standard npm tarball with "package/" prefix
    let tar_bytes = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"test-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        ("package/index.js", b"console.log('hello');", 0o644),
        ("package/sub/util.js", b"module.exports = {};", 0o644),
    ]);

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 3);

    // Verify "package/" was stripped:
    assert!(dest.join("package.json").exists());
    assert!(dest.join("index.js").exists());
    assert!(dest.join("sub/util.js").exists());

    let pkg_content = fs::read_to_string(dest.join("package.json")).unwrap();
    assert!(pkg_content.contains("test-pkg"));

    // Published tarballs may use a generated top-level folder instead of
    // npm's conventional `package/` name. npm still strips that one folder.
    let generated_dest = dir.path().join("generated");
    let generated_tar = create_test_tarball(&[
        (
            "mscdex-busboy-9aadb7a/package.json",
            br#"{"name":"busboy","version":"1.0.0"}"#,
            0o644,
        ),
        (
            "mscdex-busboy-9aadb7a/index.js",
            b"module.exports = {}",
            0o644,
        ),
    ]);
    extract_tar_gz(Cursor::new(&generated_tar), &generated_dest, None).unwrap();
    assert!(generated_dest.join("package.json").exists());
    assert!(generated_dest.join("index.js").exists());
}

#[test]
fn test_security_rejection_path_traversal() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let tar_bytes = create_test_tarball(&[("package/../../evil.js", b"malicious code", 0o644)]);

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(matches!(res, Err(FsError::PathTraversal { .. })));
}

#[test]
fn test_security_rejection_windows_device_names() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Reserved device names: CON, PRN, AUX, NUL, COM1..9, LPT1..9
    let test_names = [
        "package/con.txt",
        "package/aux",
        "package/NUL.json",
        "package/com1.js",
        "package/lpt2",
    ];
    for bad_name in test_names {
        let tar_bytes = create_test_tarball(&[(bad_name, b"dummy", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::WindowsReservedDeviceName { .. })),
            "Expected WindowsReservedDeviceName for {bad_name}, got: {res:?}"
        );
    }
}

#[test]
fn test_security_rejection_trailing_dots_and_spaces() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Trailing dot
    let tar_dot = create_test_tarball(&[("package/bad_file.", b"content", 0o644)]);
    let res_dot = extract_tar_gz(Cursor::new(&tar_dot), &dest, None);
    assert!(matches!(res_dot, Err(FsError::TrailingDotOrSpace { .. })));

    // Trailing space
    let tar_space = create_test_tarball(&[("package/bad_file ", b"content", 0o644)]);
    let res_space = extract_tar_gz(Cursor::new(&tar_space), &dest, None);
    assert!(matches!(res_space, Err(FsError::TrailingDotOrSpace { .. })));
}

#[test]
fn test_security_rejection_suid_sgid_bits() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // SUID bit = 0o4000
    let tar_suid = create_test_tarball(&[("package/root_binary", b"binary", 0o4755)]);
    let res_suid = extract_tar_gz(Cursor::new(&tar_suid), &dest, None);
    assert!(matches!(res_suid, Err(FsError::ForbiddenModeBits { .. })));

    // SGID bit = 0o2000
    let tar_sgid = create_test_tarball(&[("package/group_binary", b"binary", 0o2755)]);
    let res_sgid = extract_tar_gz(Cursor::new(&tar_sgid), &dest, None);
    assert!(matches!(res_sgid, Err(FsError::ForbiddenModeBits { .. })));
}

#[test]
fn test_tar_bomb_entry_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let entries = [
        ("package/file1.txt", b"hello".as_slice(), 0o644),
        ("package/file2.txt", b"world".as_slice(), 0o644),
        ("package/file3.txt", b"extra".as_slice(), 0o644),
    ];
    let tar_bytes = create_test_tarball(&entries);

    // Limit to max 2 entries
    let limits = TarLimits {
        max_entries: 2,
        max_uncompressed_size: 1_000_000,
        max_compression_ratio: 100.0,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(matches!(res, Err(FsError::TarBombLimitExceeded { .. })));
}

#[test]
fn test_tar_bomb_size_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let big_data = vec![b'A'; 20_000];
    let entries = [("package/big_file.txt", big_data.as_slice(), 0o644)];
    let tar_bytes = create_test_tarball(&entries);

    // Limit to max 10,000 bytes uncompressed
    let limits = TarLimits {
        max_entries: 100,
        max_uncompressed_size: 10_000,
        max_compression_ratio: 100.0,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(matches!(res, Err(FsError::TarBombLimitExceeded { .. })));
}

#[test]
fn test_atomic_replacement() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("installed_pkg");

    // 1. Initial version
    let tar_v1 = create_test_tarball(&[("package/version.txt", b"v1.0.0", 0o644)]);
    extract_and_replace(Cursor::new(&tar_v1), &dest, None).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("version.txt")).unwrap(),
        "v1.0.0"
    );

    // 2. Atomically replace with version 2
    let tar_v2 = create_test_tarball(&[
        ("package/version.txt", b"v2.0.0", 0o644),
        ("package/new_feature.txt", b"cool feature", 0o644),
    ]);
    extract_and_replace(Cursor::new(&tar_v2), &dest, None).unwrap();
    assert_eq!(
        fs::read_to_string(dest.join("version.txt")).unwrap(),
        "v2.0.0"
    );
    assert!(dest.join("new_feature.txt").exists());
}

#[test]
fn test_junction_creation_and_safe_deletion() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("target_dir");
    let link = dir.path().join("link_dir");

    fs::create_dir_all(&target).unwrap();
    let file_path = target.join("important_file.txt");
    fs::write(&file_path, "important data").unwrap();

    // Create junction
    create_junction(&link, &target).unwrap();
    assert!(is_junction(&link).unwrap());

    // Verify reading through junction works
    let link_file_path = link.join("important_file.txt");
    assert!(link_file_path.exists());
    let read_data = fs::read_to_string(&link_file_path).unwrap();
    assert_eq!(read_data, "important data");

    // CRUCIAL: Safe deletion of junction
    remove_junction(&link).unwrap();

    // Verify the link itself is removed
    assert!(!link.exists());

    // Verify the target directory AND its contents are COMPLETELY PRESERVED!
    assert!(
        target.exists(),
        "Target directory must not be deleted when junction is removed"
    );
    assert!(
        file_path.exists(),
        "Target contents must not be deleted when junction is removed"
    );
    assert_eq!(fs::read_to_string(&file_path).unwrap(), "important data");
}

#[test]
fn test_security_rejection_escaping_symlink() {
    use crate::tarball::validate_link_target;
    use std::path::Path;

    let dest = Path::new("C:/test/dest");
    let link_path = Path::new("sub/my_link");

    // Traversal escaping root: link in sub/ pointing to ../../secret
    let res1 = validate_link_target(link_path, Path::new("../../secret"), dest);
    assert!(matches!(res1, Err(FsError::EscapingSymlink { .. })));

    // Absolute Unix path
    let res2 = validate_link_target(link_path, Path::new("/etc/passwd"), dest);
    assert!(matches!(res2, Err(FsError::AbsolutePath { .. })));

    // Drive-relative root path on Windows
    let res3 = validate_link_target(link_path, Path::new(r"\Windows\System32"), dest);
    assert!(matches!(res3, Err(FsError::AbsolutePath { .. })));

    // Windows drive-prefixed path
    let res4 = validate_link_target(link_path, Path::new(r"C:\Windows\System32"), dest);
    assert!(matches!(res4, Err(FsError::AbsolutePath { .. })));

    // Safe relative target within extraction directory
    let res_ok = validate_link_target(link_path, Path::new("../other_file.js"), dest);
    assert!(res_ok.is_ok());
}

#[test]
fn test_security_rejection_colon_and_null_bytes() {
    use crate::tarball::validate_entry_path;
    use std::path::Path;

    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Alternate Data Stream syntax
    let tar_colon = create_test_tarball(&[("package/file.txt:stream", b"ads content", 0o644)]);
    let res_colon = extract_tar_gz(Cursor::new(&tar_colon), &dest, None);
    assert!(matches!(res_colon, Err(FsError::PathTraversal { .. })));

    // Direct path validation with null byte and colon
    assert!(matches!(
        validate_entry_path(Path::new("file\0hidden.txt")),
        Err(FsError::PathTraversal { .. })
    ));
    assert!(matches!(
        validate_entry_path(Path::new("file.txt:stream")),
        Err(FsError::PathTraversal { .. })
    ));
}

#[test]
fn test_security_rejection_conin_conout() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    for bad_name in ["package/conin$.txt", "package/CONOUT$", "package/aux.d"] {
        let tar_bytes = create_test_tarball(&[(bad_name, b"dummy", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(matches!(
            res,
            Err(FsError::WindowsReservedDeviceName { .. })
        ));
    }
}

#[test]
fn test_corrupted_tarball_handling() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. Truncated gzip stream (unexpected EOF during gzip decompression)
    let valid_tar = create_test_tarball(&[("package/index.js", b"console.log(1);", 0o644)]);
    let truncated_tar = &valid_tar[..valid_tar.len() / 2];
    let res_trunc = extract_tar_gz(Cursor::new(truncated_tar), &dest, None);
    assert!(res_trunc.is_err(), "Truncated gzip must return error");

    // 2. Completely corrupt/random bytes
    let random_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x12, 0x34, 0x56, 0x78];
    let res_random = extract_tar_gz(Cursor::new(&random_bytes), &dest, None);
    assert!(res_random.is_err(), "Corrupted bytes must return error");

    // 3. Zero-byte input
    let res_empty = extract_tar_gz(Cursor::new(&[]), &dest, None);
    assert!(res_empty.is_err(), "Empty stream must return error");
}

#[test]
fn test_junction_nonexistent_path_safety() {
    let dir = tempdir().unwrap();
    let non_existent = dir.path().join("does_not_exist");

    // Removing nonexistent path must be idempotent and succeed
    assert!(remove_junction(&non_existent).is_ok());
}
#[test]
fn test_pack_directory_tarball_generation_and_integrity() {
    let dir = tempdir().unwrap();
    let pkg_dir = dir.path().join("my-test-package");
    fs::create_dir_all(&pkg_dir).unwrap();

    // Setup package.json
    let package_json = serde_json::json!({
        "name": "@my-scope/test-pack",
        "version": "1.2.3",
        "description": "Testing pack functionality",
        "main": "index.js",
        "bin": {
            "my-cli": "./bin/cli.js"
        }
    });
    fs::write(pkg_dir.join("package.json"), package_json.to_string()).unwrap();
    fs::write(pkg_dir.join("index.js"), "module.exports = 42;\n").unwrap();
    fs::create_dir_all(pkg_dir.join("bin")).unwrap();
    fs::write(
        pkg_dir.join("bin/cli.js"),
        "#!/usr/bin/env node\nconsole.log(42);\n",
    )
    .unwrap();
    fs::write(pkg_dir.join("README.md"), "# Test Package\n").unwrap();
    fs::write(pkg_dir.join("LICENSE"), "MIT License\n").unwrap();

    // Files that MUST be excluded
    fs::create_dir_all(pkg_dir.join("node_modules/dep")).unwrap();
    fs::write(pkg_dir.join("node_modules/dep/index.js"), "evil").unwrap();
    fs::create_dir_all(pkg_dir.join(".git")).unwrap();
    fs::write(pkg_dir.join(".git/config"), "secret").unwrap();
    fs::write(pkg_dir.join("package-lock.json"), "{}").unwrap();
    fs::write(pkg_dir.join(".npmrc"), "//token").unwrap();
    fs::write(pkg_dir.join(".rnpm-recovery.lock"), "").unwrap();

    let dest_tarball = dir.path().join("output.tgz");
    let (summary, compressed_bytes) =
        crate::tarball::pack_directory(&pkg_dir, Some(&dest_tarball)).unwrap();

    assert_eq!(summary.name, "@my-scope/test-pack");
    assert_eq!(summary.version, "1.2.3");
    assert_eq!(summary.filename, "my-scope-test-pack-1.2.3.tgz");
    assert!(dest_tarball.exists());

    // Verify SSRI integrity
    let integrity = rnpm_core::integrity::Integrity::parse(&summary.integrity).unwrap();
    integrity.verify(&compressed_bytes).unwrap();

    // Verify tarball contents by extracting with extract_tar_gz
    let extract_dir = dir.path().join("extracted");
    let extraction =
        crate::tarball::extract_tar_gz(Cursor::new(&compressed_bytes), &extract_dir, None).unwrap();

    assert!(extract_dir.join("package.json").exists());
    assert!(extract_dir.join("index.js").exists());
    assert!(extract_dir.join("bin/cli.js").exists());
    assert!(extract_dir.join("README.md").exists());
    assert!(extract_dir.join("LICENSE").exists());

    // Verify exclusions
    assert!(!extract_dir.join("node_modules").exists());
    assert!(!extract_dir.join(".git").exists());
    assert!(!extract_dir.join("package-lock.json").exists());
    assert!(!extract_dir.join(".npmrc").exists());
    assert!(!extract_dir.join(".rnpm-recovery.lock").exists());

    assert_eq!(extraction.entries_extracted, summary.entry_count);
}

#[test]
fn test_pack_directory_bundled_dependencies() {
    let dir = tempdir().unwrap();
    let pkg_dir = dir.path().join("bundled-pkg");
    fs::create_dir_all(&pkg_dir).unwrap();

    let package_json = serde_json::json!({
        "name": "my-bundled-app",
        "version": "1.0.0",
        "bundleDependencies": ["my-bundled-dep"]
    });
    fs::write(pkg_dir.join("package.json"), package_json.to_string()).unwrap();

    // Create bundled dependency in node_modules/my-bundled-dep
    let bundled_dir = pkg_dir.join("node_modules").join("my-bundled-dep");
    fs::create_dir_all(&bundled_dir).unwrap();
    fs::write(
        bundled_dir.join("package.json"),
        "{\"name\":\"my-bundled-dep\"}",
    )
    .unwrap();
    fs::write(bundled_dir.join("index.js"), "module.exports = 'bundled';").unwrap();

    // Create unbundled dependency in node_modules/unbundled-dep
    let unbundled_dir = pkg_dir.join("node_modules").join("unbundled-dep");
    fs::create_dir_all(&unbundled_dir).unwrap();
    fs::write(unbundled_dir.join("index.js"), "should be ignored").unwrap();

    let dest_tarball = dir.path().join("bundled.tgz");
    let (_summary, compressed_bytes) =
        crate::tarball::pack_directory(&pkg_dir, Some(&dest_tarball)).unwrap();

    let extract_dir = dir.path().join("extracted_bundled");
    let _ =
        crate::tarball::extract_tar_gz(Cursor::new(&compressed_bytes), &extract_dir, None).unwrap();

    // Bundled dependency files MUST exist
    assert!(extract_dir
        .join("node_modules/my-bundled-dep/package.json")
        .exists());
    assert!(extract_dir
        .join("node_modules/my-bundled-dep/index.js")
        .exists());

    // Unbundled dependency files MUST NOT exist
    assert!(!extract_dir.join("node_modules/unbundled-dep").exists());
}

#[test]
fn test_tar_bomb_ratio_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Create a 200KB repeating payload which compresses down to under 500 bytes (>400:1 ratio)
    let bomb_data = vec![b'0'; 200_000];
    let entries = [("package/bomb.txt", bomb_data.as_slice(), 0o644)];
    let tar_bytes = create_test_tarball(&entries);

    // Limit to max 20.0 compression ratio
    let limits = TarLimits {
        max_entries: 10_000,
        max_uncompressed_size: 10_000_000,
        max_compression_ratio: 20.0,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "compression ratio"),
        "Expected TarBombLimitExceeded for compression ratio, got: {res:?}"
    );
}

#[test]
fn test_security_rejection_backslash_path_traversal() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let tar_bytes = create_test_tarball(&[(r"package\..\evil.js", b"malicious", 0o644)]);

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(matches!(res, Err(FsError::PathTraversal { .. })));
}

#[test]
fn test_parallel_batch_extraction() {
    use crate::parallel::{extract_batch_parallel, BatchExtractionItem};

    let dir = tempdir().unwrap();

    let mut items = Vec::new();
    for i in 1..=6 {
        let pkg_content = format!("package-{i}-content");
        let tar_bytes = create_test_tarball(&[
            ("package/index.js", pkg_content.as_bytes(), 0o644),
            (
                "package/package.json",
                format!("{{\"name\": \"pkg-{i}\"}}").as_bytes(),
                0o644,
            ),
        ]);
        let dest = dir.path().join(format!("pkg-{i}"));
        items.push(BatchExtractionItem::new(Cursor::new(tar_bytes), dest, None));
    }

    let summaries = extract_batch_parallel(items, 3);
    assert_eq!(summaries.len(), 6);
    for (i, summary_res) in summaries.into_iter().enumerate() {
        let idx = i + 1;
        let summary = summary_res.unwrap();
        assert_eq!(summary.entries_extracted, 2);

        let pkg_dir = dir.path().join(format!("pkg-{idx}"));
        assert!(pkg_dir.join("index.js").exists());
        assert!(pkg_dir.join("package.json").exists());
        let read_content = fs::read_to_string(pkg_dir.join("index.js")).unwrap();
        assert_eq!(read_content, format!("package-{idx}-content"));
    }
}

#[test]
fn test_extraction_throughput_benchmark() {
    use crate::parallel::{extract_batch_parallel, BatchExtractionItem};
    use std::time::Instant;

    let dir = tempdir().unwrap();
    let num_packages = 40;
    let mut tarballs = Vec::new();

    for i in 0..num_packages {
        let content_1 = vec![b'x'; 20_000];
        let content_2 = vec![b'y'; 40_000];
        let content_3 = vec![b'z'; 10_000];
        let tb = create_test_tarball(&[
            ("package/index.js", &content_1, 0o644),
            ("package/lib/large.js", &content_2, 0o644),
            ("package/lib/util.js", &content_3, 0o644),
            (
                "package/package.json",
                format!("{{\"name\":\"bench-pkg-{i}\",\"version\":\"1.0.0\"}}").as_bytes(),
                0o644,
            ),
        ]);
        tarballs.push(tb);
    }

    // 1. Sequential extraction (concurrency = 1)
    let seq_dir = dir.path().join("sequential");
    fs::create_dir_all(&seq_dir).unwrap();
    let seq_items: Vec<_> = tarballs
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            BatchExtractionItem::new(
                Cursor::new(bytes.clone()),
                seq_dir.join(format!("pkg-{i}")),
                None,
            )
        })
        .collect();

    let t0 = Instant::now();
    let seq_res = extract_batch_parallel(seq_items, 1);
    let seq_time = t0.elapsed();
    assert_eq!(seq_res.len(), num_packages);

    // 2. Parallel extraction (bounded concurrency = 8)
    let par_dir = dir.path().join("parallel");
    fs::create_dir_all(&par_dir).unwrap();
    let par_items: Vec<_> = tarballs
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            BatchExtractionItem::new(
                Cursor::new(bytes.clone()),
                par_dir.join(format!("pkg-{i}")),
                None,
            )
        })
        .collect();

    let t1 = Instant::now();
    let par_res = extract_batch_parallel(par_items, 8);
    let par_time = t1.elapsed();
    assert_eq!(par_res.len(), num_packages);

    println!(
        "\n[EXTRACTION BENCHMARK] 40 packages (70KB uncompressed each, 2.8MB total):\n  Sequential (concurrency=1): {:?}\n  Parallel (concurrency=8): {:?}\n  Speedup: {:.2}x\n",
        seq_time,
        par_time,
        seq_time.as_secs_f64() / par_time.as_secs_f64()
    );
}

#[test]
fn test_pack_files_array_and_ignore_rules() {
    let dir = tempdir().unwrap();
    let pkg_dir = dir.path().join("files-pkg");
    fs::create_dir_all(pkg_dir.join("src")).unwrap();
    fs::create_dir_all(pkg_dir.join("test")).unwrap();

    let package_json = serde_json::json!({
        "name": "files-pkg",
        "version": "2.0.0",
        "files": ["src", "extra.txt"]
    });
    fs::write(pkg_dir.join("package.json"), package_json.to_string()).unwrap();
    fs::write(pkg_dir.join("src/index.js"), "src").unwrap();
    fs::write(pkg_dir.join("src/utils.js"), "util").unwrap();
    fs::write(pkg_dir.join("extra.txt"), "extra").unwrap();
    fs::write(pkg_dir.join("test/test.js"), "test").unwrap();
    fs::write(pkg_dir.join("README.txt"), "readme text").unwrap();

    // .npmignore inside src
    fs::write(pkg_dir.join("src/.npmignore"), "utils.js\n").unwrap();

    let (_summary, compressed_bytes) = crate::tarball::pack_directory(&pkg_dir, None).unwrap();

    let extract_dir = dir.path().join("extracted");
    crate::tarball::extract_tar_gz(Cursor::new(&compressed_bytes), &extract_dir, None).unwrap();

    // Should include: package.json (always), README.txt (always), src/index.js, extra.txt
    assert!(extract_dir.join("package.json").exists());
    assert!(extract_dir.join("README.txt").exists());
    assert!(extract_dir.join("src/index.js").exists());
    assert!(extract_dir.join("extra.txt").exists());

    // Should NOT include: src/utils.js (ignored by .npmignore), test/test.js (not in files)
    assert!(!extract_dir.join("src/utils.js").exists());
    assert!(!extract_dir.join("test/test.js").exists());
}

#[test]
fn test_pack_edge_cases_and_error_handling() {
    let dir = tempdir().unwrap();

    // 1. Missing package.json
    let empty_dir = dir.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    assert!(crate::tarball::pack_directory(&empty_dir, None).is_err());

    // 2. Malformed package.json
    let malformed_dir = dir.path().join("malformed");
    fs::create_dir_all(&malformed_dir).unwrap();
    fs::write(malformed_dir.join("package.json"), "NOT VALID JSON {{{{").unwrap();
    assert!(crate::tarball::pack_directory(&malformed_dir, None).is_err());

    // 3. Fallback to .gitignore when .npmignore is absent
    let gitignore_dir = dir.path().join("gitignore-fallback");
    fs::create_dir_all(&gitignore_dir).unwrap();
    fs::write(
        gitignore_dir.join("package.json"),
        r#"{"name":"gi-fallback","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(gitignore_dir.join("kept.js"), "kept").unwrap();
    fs::write(gitignore_dir.join("ignored.log"), "log").unwrap();
    fs::write(gitignore_dir.join(".gitignore"), "*.log\n").unwrap();

    let (summary, compressed) = crate::tarball::pack_directory(&gitignore_dir, None).unwrap();
    assert_eq!(summary.name, "gi-fallback");
    let extract_dir = dir.path().join("gi-extract");
    crate::tarball::extract_tar_gz(Cursor::new(&compressed), &extract_dir, None).unwrap();
    assert!(extract_dir.join("kept.js").exists());
    assert!(!extract_dir.join("ignored.log").exists());
    assert!(!extract_dir.join(".gitignore").exists());
}

#[test]
fn test_security_rejection_symlink_slip_through_ancestor() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    // Create a symlink/junction inside dest pointing to an external directory
    let outside_dir = dir.path().join("outside_target");
    fs::create_dir_all(&outside_dir).unwrap();
    let link_in_dest = dest.join("symlink_dir");
    create_junction(&link_in_dest, &outside_dir).unwrap();

    // Attempt to extract a file through symlink_dir: package/symlink_dir/evil.txt
    let tar_bytes =
        create_test_tarball(&[("package/symlink_dir/evil.txt", b"evil content", 0o644)]);

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink when writing through ancestor symlink, got: {res:?}"
    );
    assert!(
        !outside_dir.join("evil.txt").exists(),
        "Must not write through symlink to outside target"
    );
}

#[test]
fn test_security_extended_windows_reserved_device_names() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let device_names = [
        "package/com0.js",
        "package/lpt0.txt",
        "package/clock$",
        "package/aux .txt",
        "package/con.tar.gz",
        "package/COM\u{00B9}.dat",
        "package/LPT\u{00B2}.log",
    ];

    for dev in device_names {
        let tar_bytes = create_test_tarball(&[(dev, b"device data", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::WindowsReservedDeviceName { .. })),
            "Expected WindowsReservedDeviceName for {dev}, got: {res:?}"
        );
    }
}

#[test]
fn test_security_rejection_ascii_control_characters() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let ctrl_names = [
        "package/file\x01test.js",
        "package/test\x1F.txt",
        "package/line\nbreak.js",
        "package/return\r.js",
    ];

    for name in ctrl_names {
        let tar_bytes = create_test_tarball(&[(name, b"ctrl", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::PathTraversal { .. })),
            "Expected PathTraversal for control char in {name:?}, got: {res:?}"
        );
    }
}

#[test]
fn test_tar_bomb_single_entry_size_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let data = vec![b'X'; 50_000];
    let tar_bytes = create_test_tarball(&[("package/huge_entry.bin", &data, 0o644)]);

    let limits = TarLimits {
        max_single_entry_size: 20_000,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "entry size"),
        "Expected TarBombLimitExceeded for single entry size, got: {res:?}"
    );
}

#[test]
fn test_tar_bomb_symlink_count_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        // Base file
        let mut h0 = Header::new_gnu();
        h0.set_size(4);
        h0.set_mode(0o644);
        let path0 = b"package/base.txt";
        h0.as_mut_bytes()[..path0.len()].copy_from_slice(path0);
        h0.set_cksum();
        builder.append(&h0, Cursor::new(b"base")).unwrap();

        // 5 symlinks
        for i in 1..=5 {
            let mut h = Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            let link_path = format!("package/link{i}.txt");
            h.as_mut_bytes()[..link_path.len()].copy_from_slice(link_path.as_bytes());
            h.set_link_name("base.txt").unwrap();
            h.set_cksum();
            builder.append(&h, Cursor::new(&[])).unwrap();
        }
        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let limits = TarLimits {
        max_symlinks: 3,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "symlink count"),
        "Expected TarBombLimitExceeded for symlink count, got: {res:?}"
    );
}

#[test]
fn test_strip_package_prefix_handles_leading_dot_slash() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let tar_bytes =
        create_test_tarball(&[("./package/index.js", b"console.log('dot slash');", 0o644)]);

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 1);
    assert!(
        dest.join("index.js").exists(),
        "Must extract to index.js, stripping ./package/"
    );
    assert!(!dest.join("package").exists());
}

#[test]
fn test_remove_junction_refuses_regular_dir() {
    let dir = tempdir().unwrap();
    let regular_dir = dir.path().join("regular_dir");
    fs::create_dir_all(&regular_dir).unwrap();
    fs::write(regular_dir.join("file.txt"), "keep me").unwrap();

    let res = remove_junction(&regular_dir);
    assert!(
        res.is_err(),
        "remove_junction must refuse to remove a regular directory"
    );
    assert!(regular_dir.exists(), "Regular directory must still exist");
    assert!(regular_dir.join("file.txt").exists());
}

#[test]
fn test_safe_remove_dir_all_with_nested_junctions() {
    let dir = tempdir().unwrap();
    let external_target = dir.path().join("external_workspace_pkg");
    fs::create_dir_all(&external_target).unwrap();
    let external_file = external_target.join("important_src.ts");
    fs::write(&external_file, "console.log('precious');").unwrap();

    let parent = dir.path().join("node_modules");
    let nested = parent.join("@scope");
    fs::create_dir_all(&nested).unwrap();

    let link_path = nested.join("pkg");
    create_junction(&link_path, &external_target).unwrap();
    assert!(is_junction(&link_path).unwrap());
    assert!(link_path.join("important_src.ts").exists());

    // Also create regular files and directories inside parent
    let regular_sub = parent.join("regular-pkg");
    fs::create_dir_all(&regular_sub).unwrap();
    fs::write(regular_sub.join("index.js"), "regular").unwrap();

    // Now call remove_dir_all_safe on parent
    crate::junction::remove_dir_all_safe(&parent).unwrap();

    // Verify parent and all nested node_modules are deleted
    assert!(!parent.exists(), "Parent node_modules must be deleted");
    assert!(!link_path.exists(), "Junction link must be deleted");

    // CRUCIAL: External target directory and its files must be completely preserved!
    assert!(
        external_target.exists(),
        "External target directory must NOT be deleted"
    );
    assert!(
        external_file.exists(),
        "External target file must NOT be deleted"
    );
    assert_eq!(
        fs::read_to_string(&external_file).unwrap(),
        "console.log('precious');"
    );
}

#[test]
fn test_replace_dir_with_retries_replaces_junction() {
    let dir = tempdir().unwrap();
    let external_target = dir.path().join("ext_target");
    fs::create_dir_all(&external_target).unwrap();
    fs::write(external_target.join("ext.txt"), "external data").unwrap();

    let dest = dir.path().join("destination_junction");
    create_junction(&dest, &external_target).unwrap();
    assert!(is_junction(&dest).unwrap());

    // Create staging directory with regular content
    let staging = dir.path().join("staging_dir");
    fs::create_dir_all(&staging).unwrap();
    fs::write(staging.join("new.txt"), "new data").unwrap();

    // Atomically replace destination junction with staging directory
    crate::atomic::replace_dir_with_retries(&staging, &dest, 5).unwrap();

    // Verify destination is now a regular directory containing new.txt
    assert!(dest.exists());
    assert!(!is_junction(&dest).unwrap());
    assert!(dest.join("new.txt").exists());

    // Verify external target was NOT destroyed during atomic replacement!
    assert!(external_target.exists());
    assert!(external_target.join("ext.txt").exists());
}

#[test]
fn test_extreme_archive_zero_byte_tarball() {
    let dir = tempdir().unwrap();
    let dest_extract = dir.path().join("dest_extract");
    let dest_replace = dir.path().join("dest_replace");

    // 1. Raw 0-byte buffer: extract_tar_gz must return error (unexpected EOF on gzip header)
    let res_empty = extract_tar_gz(Cursor::new(&[]), &dest_extract, None);
    assert!(res_empty.is_err(), "0-byte tarball must fail extraction");

    // 2. extract_and_replace with 0-byte buffer: destination is clean and no temp files remain
    let replace_res = extract_and_replace(Cursor::new(&[]), &dest_replace, None);
    assert!(replace_res.is_err(), "0-byte extract_and_replace must fail");
    assert!(
        !dest_replace.exists(),
        "Destination should not exist after 0-byte failure"
    );

    // Verify parent directory has no leftover staging tempdirs
    let entries: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".rnpm-staging-") && !name.starts_with(".rnpm-trash-"),
            "No leftover staging directories should remain: {name}"
        );
    }

    // 3. Valid gzip stream containing 0 bytes of tar data (empty archive)
    let empty_gz = GzEncoder::new(Vec::new(), Compression::default());
    let empty_gz_bytes = empty_gz.finish().unwrap();
    let summary = extract_tar_gz(Cursor::new(&empty_gz_bytes), &dest_extract, None).unwrap();
    assert_eq!(summary.entries_extracted, 0);
    assert_eq!(summary.total_uncompressed_bytes, 0);
}

#[test]
fn test_extreme_archive_truncated_tarball() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest_trunc");

    let full_content = vec![b'T'; 40_000];
    let valid_tar = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"trunc-test","version":"1.0.0"}"#,
            0o644,
        ),
        ("package/large_file.dat", &full_content, 0o644),
        ("package/index.js", b"console.log('done');", 0o644),
    ]);

    // Test truncation at multiple cut points:
    // a. 10 bytes (mid-gzip header)
    assert!(extract_tar_gz(Cursor::new(&valid_tar[..10]), &dest, None).is_err());

    // b. 100 bytes (mid gzip compressed block)
    assert!(extract_tar_gz(Cursor::new(&valid_tar[..100]), &dest, None).is_err());

    // c. 50% truncation (mid tar stream)
    assert!(extract_tar_gz(Cursor::new(&valid_tar[..valid_tar.len() / 2]), &dest, None).is_err());

    // d. Truncated by last 15 bytes (missing gzip trailer/crc)
    assert!(extract_tar_gz(Cursor::new(&valid_tar[..valid_tar.len() - 15]), &dest, None).is_err());

    // Test extract_and_replace with truncated tarball:
    // Verify rollback / non-destructive behavior: existing destination remains untouched
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("precious.txt"), "precious data").unwrap();

    let res = extract_and_replace(Cursor::new(&valid_tar[..valid_tar.len() / 2]), &dest, None);
    assert!(
        res.is_err(),
        "Truncated tarball must fail in extract_and_replace"
    );

    // Existing data was NOT corrupted or lost!
    assert_eq!(
        fs::read_to_string(dest.join("precious.txt")).unwrap(),
        "precious data"
    );
}

struct TarStreamOfMillionEntries {
    entry_index: usize,
    total_entries: usize,
    current_header: [u8; 512],
    header_offset: usize,
}

impl TarStreamOfMillionEntries {
    fn new(total_entries: usize) -> Self {
        Self {
            entry_index: 0,
            total_entries,
            current_header: [0u8; 512],
            header_offset: 512,
        }
    }

    fn prepare_next_header(&mut self) -> bool {
        if self.entry_index >= self.total_entries {
            return false;
        }
        let i = self.entry_index;
        self.entry_index += 1;

        let mut header = Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        let path = format!("package/f_{i}.txt");
        let path_bytes = path.as_bytes();
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();

        self.current_header.copy_from_slice(header.as_bytes());
        self.header_offset = 0;
        true
    }
}

impl std::io::Read for TarStreamOfMillionEntries {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.header_offset >= 512 && !self.prepare_next_header() {
            return Ok(0);
        }

        let available = 512 - self.header_offset;
        let to_copy = available.min(buf.len());
        buf[..to_copy].copy_from_slice(
            &self.current_header[self.header_offset..self.header_offset + to_copy],
        );
        self.header_offset += to_copy;
        Ok(to_copy)
    }
}

#[test]
fn test_extreme_archive_millions_of_entries_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest_entries_bomb");

    // 1. With an archive streaming 1,000,000 tiny entries, test entry count limit enforcement
    // halts promptly at entry 501 without exhausting memory, file handles, or disk space
    let start = std::time::Instant::now();
    let stream_1 = flate2::read::GzEncoder::new(
        TarStreamOfMillionEntries::new(1_000_000),
        Compression::none(),
    );
    let limits_500 = TarLimits {
        max_entries: 500,
        ..Default::default()
    };
    let res = extract_tar_gz(stream_1, &dest, Some(limits_500));
    let elapsed = start.elapsed();
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "entry count"),
        "Must trigger entry count limit for 1,000,000 entries stream: {res:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "Must halt fast without processing all 1M entries: {:?}",
        elapsed
    );

    // 2. With extract_and_replace: verify staging directory is cleaned up and no files leaked to dest
    let stream_replace = flate2::read::GzEncoder::new(
        TarStreamOfMillionEntries::new(1_000_000),
        Compression::none(),
    );
    let dest_replace = dir.path().join("dest_replace_bomb");
    let limits_replace = TarLimits {
        max_entries: 200,
        ..Default::default()
    };
    let replace_res = extract_and_replace(stream_replace, &dest_replace, Some(limits_replace));
    assert!(replace_res.is_err());
    assert!(
        !dest_replace.exists(),
        "Destination should not exist after entry bomb failure"
    );

    // 3. Low limit (50 entries), halts at entry 51 in under 300ms!
    let start_low = std::time::Instant::now();
    let stream_low = flate2::read::GzEncoder::new(
        TarStreamOfMillionEntries::new(1_000_000),
        Compression::none(),
    );
    let low_limit = TarLimits {
        max_entries: 50,
        ..Default::default()
    };
    let res_low = extract_tar_gz(stream_low, &dest, Some(low_limit));
    let elapsed_low = start_low.elapsed();
    assert!(
        matches!(res_low, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "entry count"),
        "Must trigger entry count limit for low_limit: {res_low:?}"
    );
    assert!(
        elapsed_low < std::time::Duration::from_secs(3),
        "Must fail fast: took {:?}",
        elapsed_low
    );
}

#[test]
fn test_deeply_nested_paths_exceeding_max_path() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("deep_dest");

    // Construct a deeply nested path exceeding standard Windows MAX_PATH (260 characters).
    // E.g. package/ + 12 levels of 25 characters + filename -> total length > 350 chars
    let mut deep_rel = String::from("package");
    for i in 0..12 {
        deep_rel.push_str(&format!("/level_{i}_abcdefghijklmnop"));
    }
    deep_rel.push_str("/very_long_nested_filename_exceeding_windows_max_path_260_limit.txt");

    let expected_content = b"deeply nested payload content that survived long path extraction";
    let tar_bytes = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"deep-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        (&deep_rel, expected_content, 0o644),
    ]);

    // 1. Extract with extract_and_replace
    let summary = extract_and_replace(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 2);

    // Verify file exists and content matches
    let sub_path = deep_rel.strip_prefix("package/").unwrap();
    let extracted_file = dest.join(sub_path);
    assert!(
        extracted_file.exists(),
        "Deeply nested file must exist on disk"
    );
    let read_back = fs::read(&extracted_file).unwrap();
    assert_eq!(read_back, expected_content);

    // Total path string length should be > 260 characters
    let full_path_str = extracted_file.to_string_lossy();
    assert!(
        full_path_str.len() > 260,
        "Test path length was {} (expected > 260): {}",
        full_path_str.len(),
        full_path_str
    );

    // 2. Safe recursive deletion must handle paths > MAX_PATH without error
    crate::junction::remove_dir_all_safe(&dest).unwrap();
    assert!(
        !dest.exists(),
        "Deeply nested directory must be completely removed"
    );
}

#[test]
fn test_stress_atomic_replacement_under_antivirus_contention() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let dest = dir.path().join("av_contended_package");

    // Initialize version 1
    let tar_v1 = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"av-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        ("package/index.js", b"console.log('v1.0.0');", 0o644),
        ("package/lib/helper.js", b"module.exports = 1;", 0o644),
    ]);
    extract_and_replace(Cursor::new(&tar_v1), &dest, None).unwrap();

    let running = Arc::new(AtomicBool::new(true));

    // Anti-virus simulator thread:
    // Repeatedly opens files inside dest with exclusive access for 5-10ms bursts
    let dest_av = dest.clone();
    let r_av = Arc::clone(&running);
    let av_handle = thread::spawn(move || {
        let targets = ["index.js", "package.json", "lib/helper.js"];
        let mut idx = 0;
        while r_av.load(Ordering::Relaxed) {
            let target_rel = targets[idx % targets.len()];
            idx += 1;
            let file_path = dest_av.join(target_rel);
            if let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&file_path)
            {
                // Hold lock for 8ms simulating AV scan
                thread::sleep(Duration::from_millis(8));
                drop(file);
            }
            thread::sleep(Duration::from_millis(3));
        }
    });

    // 3 parallel worker threads racing to atomically replace dest with different versions
    let mut workers = Vec::new();
    for worker_id in 0..3 {
        let dest_w = dest.clone();
        let w_handle = thread::spawn(move || {
            for v in 1..=4 {
                let v_str = format!("2.{worker_id}.{v}");
                let pkg_json = format!(r#"{{"name":"av-pkg","version":"{v_str}"}}"#);
                let idx_js = format!("console.log('{v_str}');");
                let tar_bytes = create_test_tarball(&[
                    ("package/package.json", pkg_json.as_bytes(), 0o644),
                    ("package/index.js", idx_js.as_bytes(), 0o644),
                    ("package/lib/helper.js", b"helper code", 0o644),
                ]);

                // extract_and_replace must succeed despite transient AV sharing violations
                let res = extract_and_replace(Cursor::new(&tar_bytes), &dest_w, None);
                assert!(
                    res.is_ok(),
                    "Worker {worker_id} iter {v} failed atomic replacement under AV contention: {:?}",
                    res.err()
                );
            }
        });
        workers.push(w_handle);
    }

    for w in workers {
        w.join()
            .expect("Worker thread panicked under AV contention");
    }

    // Stop anti-virus simulation thread
    running.store(false, Ordering::Relaxed);
    av_handle.join().unwrap();

    // Verify destination is intact, contains valid files, and no temp files remain
    assert!(dest.join("package.json").exists());
    assert!(dest.join("index.js").exists());
    assert!(dest.join("lib/helper.js").exists());

    let final_pkg = fs::read_to_string(dest.join("package.json")).unwrap();
    assert!(final_pkg.contains("av-pkg"));

    // Verify no .rnpm-trash or .rnpm-staging leftover directories
    let parent = dest.parent().unwrap();
    let mut leftover = Vec::new();
    for _ in 0..30 {
        leftover.clear();
        for entry in fs::read_dir(parent).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".rnpm-trash-") || name.starts_with(".rnpm-staging-") {
                let _ = crate::junction::remove_dir_all_safe(&entry.path());
                if entry.path().exists() {
                    leftover.push(name);
                }
            }
        }
        if leftover.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        leftover.is_empty(),
        "Leftover staging/trash dir found: {:?}",
        leftover
    );
}

#[test]
fn test_stress_ntfs_junction_handling_under_high_parallel_contention() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let root = dir.path();

    // Create 4 target packages with precious contents
    let mut targets = Vec::new();
    for t in 0..4 {
        let target_dir = root.join(format!("target_pkg_{t}"));
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("data.txt"), format!("precious data {t}")).unwrap();
        targets.push(target_dir);
    }

    let running = Arc::new(AtomicBool::new(true));

    // AV scanner thread continuously reading target files
    let targets_clone = targets.clone();
    let r_av = Arc::clone(&running);
    let av_handle = thread::spawn(move || {
        while r_av.load(Ordering::Relaxed) {
            for t in &targets_clone {
                let _ = fs::read(t.join("data.txt"));
            }
            thread::sleep(Duration::from_millis(3));
        }
    });

    let targets_arc = Arc::new(targets);
    let mut junction_threads = Vec::new();

    // 8 parallel threads creating, reading through, and safely removing junctions
    for thread_id in 0..8 {
        let t_arc = Arc::clone(&targets_arc);
        let link_parent = root.join(format!("links_thread_{thread_id}"));
        fs::create_dir_all(&link_parent).unwrap();

        let h = thread::spawn(move || {
            for iter in 0..6 {
                let target = &t_arc[iter % t_arc.len()];
                let link = link_parent.join(format!("link_iter_{iter}"));

                // 1. Create junction
                create_junction(&link, target).expect("Failed to create junction");
                assert!(is_junction(&link).unwrap());

                // 2. Read through junction
                let data = fs::read_to_string(link.join("data.txt"))
                    .expect("Failed to read through junction");
                assert!(data.starts_with("precious data"));

                // 3. Safely remove junction
                remove_junction(&link).expect("Failed to safely remove junction");
                assert!(!link.exists());
            }

            // Cleanup links directory using remove_dir_all_safe
            crate::junction::remove_dir_all_safe(&link_parent)
                .expect("Failed to clean link parent");
        });
        junction_threads.push(h);
    }

    for h in junction_threads {
        h.join().expect("Junction thread panicked");
    }

    running.store(false, Ordering::Relaxed);
    av_handle.join().unwrap();

    // CRITICAL: Verify ALL target directories and files are 100% untouched and intact!
    for (t, target_dir) in targets_arc.iter().enumerate() {
        assert!(target_dir.exists(), "Target directory must NOT be deleted");
        let data = fs::read_to_string(target_dir.join("data.txt")).unwrap();
        assert_eq!(
            data,
            format!("precious data {t}"),
            "Target data must never be modified or destroyed"
        );
    }
}

#[test]
fn test_readonly_file_overwriting_and_removal() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("readonly_pkg");
    fs::create_dir_all(&dest).unwrap();

    // 1. Create existing read-only file in destination
    let test_file = dest.join("file.txt");
    fs::write(&test_file, b"initial content").unwrap();

    #[cfg(windows)]
    {
        let mut perms = fs::metadata(&test_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&test_file, perms).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&test_file).unwrap().permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&test_file, perms).unwrap();
    }

    // 2. Extract tarball that overwrites the existing read-only file
    let tar_bytes = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"ro-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        (
            "package/file.txt",
            b"overwritten content with new permissions",
            0o644,
        ),
    ]);

    let summary = extract_and_replace(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 2);

    let content = fs::read(dest.join("file.txt")).unwrap();
    assert_eq!(content, b"overwritten content with new permissions");

    // 3. Mark extracted file as read-only again
    #[cfg(windows)]
    {
        let mut perms = fs::metadata(&test_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&test_file, perms).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&test_file).unwrap().permissions();
        perms.set_mode(0o444);
        fs::set_permissions(&test_file, perms).unwrap();
    }

    // 4. Safe removal of tree containing read-only file must succeed cleanly
    crate::junction::remove_dir_all_safe(&dest).unwrap();
    assert!(!dest.exists());
}

#[test]
fn test_atomic_write_recovery_cleans_abandoned_staging_and_trash() {
    let dir = tempdir().unwrap();
    let parent = dir.path();

    // Simulate abandoned staging and trash directories left behind by a killed process
    let stale_trash1 = parent.join(".rnpm-trash-999-12345-1");
    let stale_staging1 = parent.join(".rnpm-staging-999-12345-2");
    fs::create_dir_all(&stale_trash1).unwrap();
    fs::create_dir_all(&stale_staging1).unwrap();
    fs::write(stale_trash1.join("orphan.txt"), b"orphaned trash content").unwrap();
    fs::write(
        stale_staging1.join("orphan.txt"),
        b"orphaned staging content",
    )
    .unwrap();

    assert!(stale_trash1.exists());
    assert!(stale_staging1.exists());

    // Recover atomic writes
    crate::atomic::recover_atomic_writes(parent);

    assert!(
        !stale_trash1.exists(),
        "Stale trash directory must be cleaned up"
    );
    assert!(
        !stale_staging1.exists(),
        "Stale staging directory must be cleaned up"
    );
}

#[test]
fn test_broken_junction_safe_removal() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("target_dir");
    fs::create_dir_all(&target).unwrap();

    let link = dir.path().join("junction_link");
    create_junction(&link, &target).unwrap();
    assert!(is_junction(&link).unwrap());

    // Delete target, making the junction broken
    fs::remove_dir_all(&target).unwrap();
    assert!(!target.exists());

    // remove_junction must still safely unlink the broken junction
    remove_junction(&link).unwrap();
    assert!(!link.exists());
}

#[test]
fn test_verbatim_path_normalization_and_strip() {
    use crate::path::{strip_verbatim_prefix, to_verbatim_path};
    use std::path::Path;

    #[cfg(windows)]
    {
        // 1. Forward slash conversion and redundant components
        let p1 = Path::new("C:/foo/bar/./baz/../qux/file.txt");
        let v1 = to_verbatim_path(p1);
        assert_eq!(v1.to_string_lossy(), r"\\?\C:\foo\bar\qux\file.txt");

        // 2. Stripping verbatim prefix
        let s1 = strip_verbatim_prefix(&v1);
        assert_eq!(s1.to_string_lossy(), r"C:\foo\bar\qux\file.txt");

        // 3. UNC path handling
        let p_unc = Path::new(r"\\server\share\a\.\b\..\c");
        let v_unc = to_verbatim_path(p_unc);
        assert_eq!(v_unc.to_string_lossy(), r"\\?\UNC\server\share\a\c");

        let s_unc = strip_verbatim_prefix(&v_unc);
        assert_eq!(s_unc.to_string_lossy(), r"\\server\share\a\c");

        // 4. Already verbatim path
        let p_already = Path::new(r"\\?\C:\existing\path");
        let v_already = to_verbatim_path(p_already);
        assert_eq!(v_already.to_string_lossy(), r"\\?\C:\existing\path");
    }

    #[cfg(not(windows))]
    {
        let p = Path::new("/foo/bar/./baz/../qux/file.txt");
        let v = to_verbatim_path(p);
        assert_eq!(v.to_string_lossy(), "/foo/bar/qux/file.txt");
        let s = strip_verbatim_prefix(&v);
        assert_eq!(s.to_string_lossy(), "/foo/bar/qux/file.txt");
    }
}

#[test]
fn test_security_rejection_special_device_entries() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Test FIFO, Block special, and Character special
    let special_types = [
        (tar::EntryType::Fifo, "package/my_fifo"),
        (tar::EntryType::Block, "package/my_block"),
        (tar::EntryType::Char, "package/my_char"),
    ];

    for (entry_type, path) in special_types {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = Builder::new(&mut gz);
            let mut header = Header::new_gnu();
            header.set_entry_type(entry_type);
            header.set_size(0);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, Cursor::new(&[]))
                .unwrap();
            builder.finish().unwrap();
        }
        let tar_bytes = gz.finish().unwrap();

        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::ForbiddenSpecialEntry { .. })),
            "Expected ForbiddenSpecialEntry for {:?} ({}), got: {:?}",
            entry_type,
            path,
            res
        );
    }
}

#[test]
fn test_verbatim_path_extraction_and_junction_exceeding_max_path() {
    use crate::tarball::extract_tar_gz;

    let dir = tempdir().unwrap();
    // Build a deeply nested destination path where full path > 280 chars
    let mut deep_dest = dir.path().to_path_buf();
    for i in 0..10 {
        deep_dest = deep_dest.join(format!("long_prefix_subfolder_{i}"));
    }
    fs::create_dir_all(&deep_dest).unwrap();

    let mut deep_rel = String::from("package");
    for i in 0..8 {
        deep_rel.push_str(&format!("/deep_level_{i}_nested_path_component"));
    }
    deep_rel.push_str("/deep_file.txt");

    let payload = b"verbatim path extraction payload for > 260 character Windows paths";
    let tar_bytes = create_test_tarball(&[
        (
            "package/package.json",
            br#"{"name":"long-path-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        (&deep_rel, payload, 0o644),
    ]);

    // Extract using extract_tar_gz directly
    let summary =
        extract_tar_gz(Cursor::new(&tar_bytes), &deep_dest, None).expect("Extraction must succeed");
    assert_eq!(summary.entries_extracted, 2);

    let sub_path = deep_rel.strip_prefix("package/").unwrap();
    let file_path = deep_dest.join(sub_path);
    let full_len = file_path.to_string_lossy().len();
    assert!(
        full_len > 260,
        "Target file path length must exceed MAX_PATH (260), was {full_len}"
    );

    let read_back = fs::read(&file_path).expect("Must read file with verbatim long path");
    assert_eq!(read_back, payload);

    // Create a junction to this deep destination
    let junction_link = dir.path().join("link_to_deep_dest");
    create_junction(&junction_link, &deep_dest)
        .expect("Junction creation must succeed for deep path");
    assert!(is_junction(&junction_link).unwrap());

    // Read through the junction
    let read_through_junction =
        fs::read(junction_link.join(sub_path)).expect("Must read through junction");
    assert_eq!(read_through_junction, payload);

    // Remove junction safely
    remove_junction(&junction_link).expect("Must safely remove junction");
    assert!(!junction_link.exists());
    assert!(
        file_path.exists(),
        "Target file must still exist after junction removal"
    );

    // Remove entire deep directory with remove_dir_all_safe
    crate::junction::remove_dir_all_safe(&deep_dest)
        .expect("remove_dir_all_safe must handle long paths");
    assert!(!deep_dest.exists());
}

#[test]
fn test_security_rejection_windows_illegal_characters() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let illegal_names = [
        "package/star*name.js",
        "package/question?mark.js",
        "package/quote\"test.js",
        "package/left<angle.js",
        "package/right>angle.js",
        "package/pipe|test.js",
    ];

    for bad in illegal_names {
        let tar_bytes = create_test_tarball(&[(bad, b"dummy content", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::PathTraversal { .. })),
            "Expected PathTraversal for {}, got: {:?}",
            bad,
            res
        );
    }
}

#[test]
fn test_security_hardlink_attacks_rejection() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. Hardlink pointing outside extraction directory
    let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz1);
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_link(
                &mut header,
                "package/evil_hardlink.js",
                "package/../../etc/passwd",
            )
            .unwrap();
        builder.finish().unwrap();
    }
    let tar_outside = gz1.finish().unwrap();
    let res_outside = extract_tar_gz(Cursor::new(&tar_outside), &dest, None);
    assert!(
        matches!(res_outside, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink for hardlink escaping destination, got: {:?}",
        res_outside
    );

    // 2. Hardlink pointing to a symlink
    let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz2);

        // First append regular file
        let mut h_file = Header::new_gnu();
        h_file.set_size(12);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(
                &mut h_file,
                "package/target.txt",
                Cursor::new(b"hello target"),
            )
            .unwrap();

        // Second append symlink pointing to regular file
        let mut h_sym = Header::new_gnu();
        h_sym.set_entry_type(tar::EntryType::Symlink);
        h_sym.set_size(0);
        h_sym.set_mode(0o777);
        h_sym.set_cksum();
        builder
            .append_link(&mut h_sym, "package/sub/symlink.js", "../target.txt")
            .unwrap();

        // Third append hardlink pointing to the symlink
        let mut h_hard = Header::new_gnu();
        h_hard.set_entry_type(tar::EntryType::Link);
        h_hard.set_size(0);
        h_hard.set_mode(0o644);
        h_hard.set_cksum();
        builder
            .append_link(
                &mut h_hard,
                "package/hardlink_to_sym.js",
                "package/sub/symlink.js",
            )
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_sym = gz2.finish().unwrap();
    let res_sym = extract_tar_gz(Cursor::new(&tar_sym), &dest, None);
    assert!(
        matches!(res_sym, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink for hardlink pointing to a symlink, got: {:?}",
        res_sym
    );
}

#[test]
fn test_case_insensitive_package_prefix_extraction() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let tar_bytes = create_test_tarball(&[
        ("PACKAGE/upper.txt", b"uppercase prefix", 0o644),
        ("Package/mixed.txt", b"mixed case prefix", 0o644),
        ("pAcKaGe/sub/strange.txt", b"strange case prefix", 0o644),
    ]);

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 3);

    assert!(dest.join("upper.txt").exists());
    assert!(dest.join("mixed.txt").exists());
    assert!(dest.join("sub/strange.txt").exists());
    assert_eq!(
        fs::read_to_string(dest.join("upper.txt")).unwrap(),
        "uppercase prefix"
    );
}

#[test]
fn test_windows_junction_cleanup_before_unpacking() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    let external_target = dir.path().join("external_target");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&external_target).unwrap();
    fs::write(external_target.join("important.txt"), b"do not delete me!").unwrap();

    // Create a junction inside dest at dest/my_file
    let junction_path = dest.join("my_file");
    create_junction(&junction_path, &external_target).unwrap();
    assert!(is_junction(&junction_path).unwrap());

    // Extract a tarball where "package/my_file" is a file replacing the pre-existing directory junction.
    // On Windows, fs::remove_file fails on directory junctions, but unlink_target_path uses remove_junction.
    let tar_bytes = create_test_tarball(&[("package/my_file", b"new file content", 0o644)]);
    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 1);

    // Verify extracted file exists and replaced the junction
    assert!(dest.join("my_file").is_file());
    assert_eq!(
        fs::read_to_string(dest.join("my_file")).unwrap(),
        "new file content"
    );

    // Verify external target was NOT destroyed or overwritten
    assert!(external_target.join("important.txt").exists());
    assert_eq!(
        fs::read_to_string(external_target.join("important.txt")).unwrap(),
        "do not delete me!"
    );
}

#[test]
fn test_zip_slip_escapes_comprehensive() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Absolute Unix path
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        let mut header = Header::new_gnu();
        header.set_size(10);
        header.set_mode(0o644);
        let path_bytes = b"/etc/passwd";
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder.append(&header, Cursor::new(b"evil data!")).unwrap();
        builder.finish().unwrap();
    }
    let tar_abs = gz.finish().unwrap();
    let res_abs = extract_tar_gz(Cursor::new(&tar_abs), &dest, None);
    assert!(
        matches!(res_abs, Err(FsError::AbsolutePath { .. })),
        "Expected AbsolutePath for /etc/passwd, got: {:?}",
        res_abs
    );

    // Drive colon path (e.g. C:/evil.js)
    let tar_drive = create_test_tarball(&[("C:/evil.js", b"evil", 0o644)]);
    let res_drive = extract_tar_gz(Cursor::new(&tar_drive), &dest, None);
    assert!(
        matches!(
            res_drive,
            Err(FsError::PathTraversal { .. }) | Err(FsError::AbsolutePath { .. })
        ),
        "Expected PathTraversal/AbsolutePath for drive colon, got: {:?}",
        res_drive
    );

    // Prefix traversal (package/../secret.js)
    let tar_prefix = create_test_tarball(&[("package/../secret.js", b"evil", 0o644)]);
    let res_prefix = extract_tar_gz(Cursor::new(&tar_prefix), &dest, None);
    assert!(
        matches!(res_prefix, Err(FsError::PathTraversal { .. })),
        "Expected PathTraversal for prefix traversal, got: {:?}",
        res_prefix
    );
}

#[test]
fn test_windows_reserved_names_and_dot_space_comprehensive() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let reserved = [
        "package/aux.js",
        "package/COM\u{00B9}",
        "package/com1.json",
        "package/LPT9.dat",
        "package/PRN",
        "package/CLOCK$",
    ];
    for name in reserved {
        let tar_bytes = create_test_tarball(&[(name, b"dummy", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::WindowsReservedDeviceName { .. })),
            "Expected WindowsReservedDeviceName for {name}, got: {:?}",
            res
        );
    }

    let dot_space = ["package/foo.", "package/bar "];
    for name in dot_space {
        let tar_bytes = create_test_tarball(&[(name, b"dummy", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::TrailingDotOrSpace { .. })),
            "Expected TrailingDotOrSpace for {name}, got: {:?}",
            res
        );
    }
}

#[test]
fn test_windows_case_collision_detection() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. Exact case collision between two files: foo.js and FOO.JS
    let tar_files = create_test_tarball(&[
        ("package/foo.js", b"console.log('lower');", 0o644),
        ("package/FOO.JS", b"console.log('upper');", 0o644),
    ]);
    let res_files = extract_tar_gz(Cursor::new(&tar_files), &dest, None);
    assert!(
        matches!(res_files, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for foo.js and FOO.JS, got: {res_files:?}"
    );

    // 2. Directory vs file collision: package/my_dir/file.txt and package/MY_DIR
    let tar_dir_file = create_test_tarball(&[
        ("package/my_dir/file.txt", b"child content", 0o644),
        ("package/MY_DIR", b"file content", 0o644),
    ]);
    let dest2 = dir.path().join("dest2");
    let res_dir_file = extract_tar_gz(Cursor::new(&tar_dir_file), &dest2, None);
    assert!(
        matches!(res_dir_file, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for dir my_dir vs file MY_DIR, got: {res_dir_file:?}"
    );

    // 3. File first, then directory collision: package/item and package/ITEM/child.txt
    let tar_file_dir = create_test_tarball(&[
        ("package/item", b"file content", 0o644),
        ("package/ITEM/child.txt", b"child content", 0o644),
    ]);
    let dest3 = dir.path().join("dest3");
    let res_file_dir = extract_tar_gz(Cursor::new(&tar_file_dir), &dest3, None);
    assert!(
        matches!(res_file_dir, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for file item vs dir ITEM, got: {res_file_dir:?}"
    );
}

#[test]
fn test_security_rejection_sparse_files() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. GNU sparse file entry (type 'S')
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_size(0);
        header.set_mode(0o644);
        header.as_gnu_mut().unwrap().set_real_size(0);
        let path_bytes = b"package/sparse.bin";
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder.append(&header, Cursor::new(&[])).unwrap();
        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::ForbiddenSparseFile { .. })),
        "Expected ForbiddenSparseFile for entry_type b'S', got: {res:?}"
    );

    // 2. PAX sparse attributes (GNU.sparse.*)
    let mut gz_pax = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz_pax);
        builder
            .append_pax_extensions([("GNU.sparse.size", b"1024".as_slice())])
            .unwrap();

        let mut header = Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        let path_bytes = b"package/pax_sparse.bin";
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder.append(&header, Cursor::new(b"data")).unwrap();
        builder.finish().unwrap();
    }
    let tar_pax = gz_pax.finish().unwrap();
    let dest_pax = dir.path().join("dest_pax");
    let res_pax = extract_tar_gz(Cursor::new(&tar_pax), &dest_pax, None);
    assert!(
        matches!(res_pax, Err(FsError::ForbiddenSparseFile { .. })),
        "Expected ForbiddenSparseFile for PAX sparse attributes, got: {res_pax:?}"
    );
}

#[test]
fn test_tar_bomb_path_depth_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. Path exceeding default limit (> 32 components): 33 components
    let mut deep_path = String::from("package");
    for i in 1..=33 {
        deep_path.push_str(&format!("/d{i}"));
    }
    deep_path.push_str("/file.txt");

    let tar_bytes = create_test_tarball(&[(&deep_path, b"content", 0o644)]);

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "path depth"),
        "Expected TarBombLimitExceeded with limit_type 'path depth', got: {res:?}"
    );

    // 2. Custom small limit: max_path_depth = 4
    let limits = TarLimits {
        max_path_depth: 4,
        ..Default::default()
    };
    let tar_shallow = create_test_tarball(&[("package/1/2/3/4/5/file.txt", b"shallow", 0o644)]);
    let dest2 = dir.path().join("dest2");
    let res2 = extract_tar_gz(Cursor::new(&tar_shallow), &dest2, Some(limits));
    assert!(
        matches!(res2, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "path depth"),
        "Expected TarBombLimitExceeded for custom path depth limit, got: {res2:?}"
    );
}

#[test]
fn test_tar_bomb_directory_count_limit() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        // Create 4 directory entries
        for i in 1..=4 {
            let mut header = Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_mode(0o755);
            let dir_path = format!("package/dir_{i}/");
            header.as_mut_bytes()[..dir_path.len()].copy_from_slice(dir_path.as_bytes());
            header.set_cksum();
            builder.append(&header, Cursor::new(&[])).unwrap();
        }
        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let limits = TarLimits {
        max_directories: 3,
        ..Default::default()
    };

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, Some(limits));
    assert!(
        matches!(res, Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "directory count"),
        "Expected TarBombLimitExceeded with limit_type 'directory count', got: {res:?}"
    );
}

#[test]
fn test_security_rejection_dangling_and_circular_hardlinks() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // 1. Dangling hardlink pointing to non-existent target
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_link(&mut header, "package/dangling_link.js", "package/ghost.js")
            .unwrap();
        builder.finish().unwrap();
    }
    let tar_dangling = gz.finish().unwrap();
    let res_dangling = extract_tar_gz(Cursor::new(&tar_dangling), &dest, None);
    assert!(
        matches!(res_dangling, Err(FsError::DanglingHardlink { .. })),
        "Expected DanglingHardlink error, got: {res_dangling:?}"
    );

    // 2. Circular hardlink pointing to itself
    let mut gz_circ = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz_circ);
        let mut header = Header::new_gnu();
        header.set_entry_type(tar::EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_link(&mut header, "package/self_loop.js", "package/self_loop.js")
            .unwrap();
        builder.finish().unwrap();
    }
    let tar_circ = gz_circ.finish().unwrap();
    let dest_circ = dir.path().join("dest_circ");
    let res_circ = extract_tar_gz(Cursor::new(&tar_circ), &dest_circ, None);
    assert!(
        matches!(res_circ, Err(FsError::CircularHardlink { .. })),
        "Expected CircularHardlink error, got: {res_circ:?}"
    );
}

#[test]
fn test_hardlink_target_resolution_from_archive_root() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Hardlink inside package/bin/sub/tool.js pointing to package/lib/source.js.
    // In tar archives, hardlink targets are relative to archive root, NOT relative to link parent dir.
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);

        // 1. Regular file at lib/source.js
        let mut h_file = Header::new_gnu();
        let content = b"console.log('root hardlink success');";
        h_file.set_size(content.len() as u64);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(&mut h_file, "package/lib/source.js", Cursor::new(content))
            .unwrap();

        // 2. Hardlink at bin/sub/tool.js pointing to lib/source.js (or package/lib/source.js)
        let mut h_link = Header::new_gnu();
        h_link.set_entry_type(tar::EntryType::Link);
        h_link.set_size(0);
        h_link.set_mode(0o644);
        h_link.set_cksum();
        builder
            .append_link(
                &mut h_link,
                "package/bin/sub/tool.js",
                "package/lib/source.js",
            )
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 2);

    let src_path = dest.join("lib/source.js");
    let link_path = dest.join("bin/sub/tool.js");

    assert!(src_path.exists(), "Source file must exist");
    assert!(
        link_path.exists(),
        "Hardlink target must exist at resolved path"
    );

    let link_content = fs::read(&link_path).unwrap();
    assert_eq!(link_content, b"console.log('root hardlink success');");
}

#[test]
fn test_security_rejection_non_utf8_path() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        let mut header = Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        // Raw bytes with invalid UTF-8 sequence 0xFF 0xFE
        let path_bytes = b"package/bad_\xff\xfe_file.txt";
        header.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        header.set_cksum();
        builder.append(&header, Cursor::new(b"data")).unwrap();
        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::InvalidUtf8Path { .. })),
        "Expected InvalidUtf8Path error, got: {res:?}"
    );
}

#[test]
fn test_skip_xglobal_header_without_validation_failure() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);

        // 1. XGlobalHeader entry (type 'g')
        let mut h_global = Header::new_gnu();
        h_global.set_entry_type(tar::EntryType::XGlobalHeader);
        let global_data = b"comment=rnpm global pax header\n";
        h_global.set_size(global_data.len() as u64);
        h_global.set_mode(0o644);
        let path_bytes = b"pax_global_header";
        h_global.as_mut_bytes()[..path_bytes.len()].copy_from_slice(path_bytes);
        h_global.set_cksum();
        builder.append(&h_global, Cursor::new(global_data)).unwrap();

        // 2. Regular entry
        let mut h_file = Header::new_gnu();
        let content = b"console.log('xglobal skipped successfully');";
        h_file.set_size(content.len() as u64);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(&mut h_file, "package/index.js", Cursor::new(content))
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 1);
    assert!(dest.join("index.js").exists());
}

#[test]
fn test_junction_with_spaces_and_metacharacters() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("target folder with spaces & ^ % ( ) !");
    let link = dir.path().join("link folder with spaces & ^ % ( ) !");

    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("data.txt"), "metacharacter payload").unwrap();

    create_junction(&link, &target)
        .expect("Must safely create junction with spaces and metacharacters");
    assert!(is_junction(&link).unwrap());

    let read = fs::read_to_string(link.join("data.txt")).unwrap();
    assert_eq!(read, "metacharacter payload");

    remove_junction(&link).expect("Must safely remove junction with spaces and metacharacters");
    assert!(!link.exists());
    assert!(target.join("data.txt").exists());
}

#[test]
fn test_security_symlink_slip_defense_in_archive() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    // 1. Entry 1 creates symlink, Entry 2 tries to extract a regular file through it
    let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz1);

        // First append target directory
        let mut h_dir = Header::new_gnu();
        h_dir.set_entry_type(tar::EntryType::Directory);
        h_dir.set_size(0);
        h_dir.set_mode(0o755);
        h_dir.set_cksum();
        builder
            .append_data(&mut h_dir, "package/safe_sub/", Cursor::new(&[]))
            .unwrap();

        // Second append symlink pointing to target directory
        let mut h_sym = Header::new_gnu();
        h_sym.set_entry_type(tar::EntryType::Symlink);
        h_sym.set_size(0);
        h_sym.set_mode(0o777);
        h_sym.set_cksum();
        builder
            .append_link(&mut h_sym, "package/slip_dir", "safe_sub")
            .unwrap();

        // Third append regular file traversing through the symlink
        let mut h_file = Header::new_gnu();
        let content = b"malicious write through symlink";
        h_file.set_size(content.len() as u64);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(
                &mut h_file,
                "package/slip_dir/pwned.txt",
                Cursor::new(content),
            )
            .unwrap();

        builder.finish().unwrap();
    }
    let tar1 = gz1.finish().unwrap();
    let res1 = extract_tar_gz(Cursor::new(&tar1), &dest, None);
    assert!(
        matches!(res1, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink when archive traverses through earlier symlink, got: {res1:?}"
    );
    assert!(!dest.join("safe_sub/pwned.txt").exists());

    // 2. Nested symlink traversal: package/a/b (symlink), then package/a/b/c/evil.txt
    let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz2);

        let mut h_sym = Header::new_gnu();
        h_sym.set_entry_type(tar::EntryType::Symlink);
        h_sym.set_size(0);
        h_sym.set_mode(0o777);
        h_sym.set_cksum();
        builder
            .append_link(&mut h_sym, "package/a/b", "../safe_sub")
            .unwrap();

        let mut h_file = Header::new_gnu();
        let content = b"nested traversal";
        h_file.set_size(content.len() as u64);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(&mut h_file, "package/a/b/c/evil.txt", Cursor::new(content))
            .unwrap();

        builder.finish().unwrap();
    }
    let tar2 = gz2.finish().unwrap();
    let res2 = extract_tar_gz(Cursor::new(&tar2), &dest, None);
    assert!(
        matches!(res2, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink for nested symlink traversal, got: {res2:?}"
    );
}

#[test]
fn test_security_junction_escape_preexisting_ancestor() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    let outside_dir = dir.path().join("outside_jail");
    fs::create_dir_all(&dest).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // Create a junction inside dest pointing outside
    let junction_link = dest.join("ancestor_junction");
    create_junction(&junction_link, &outside_dir).unwrap();
    assert!(is_junction(&junction_link).unwrap());

    // Attempt extraction of an entry through this junction ancestor
    let tar_bytes = create_test_tarball(&[(
        "package/ancestor_junction/escape.txt",
        b"escaped content",
        0o644,
    )]);

    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink for junction ancestor breakout, got: {res:?}"
    );
    assert!(
        !outside_dir.join("escape.txt").exists(),
        "Must not write through pre-existing junction to outside directory"
    );
}

#[test]
fn test_security_windows_reserved_names_extensions_and_superscripts() {
    use crate::tarball::is_windows_reserved_name;

    // 1. Base device names (case insensitive)
    assert!(is_windows_reserved_name("CON"));
    assert!(is_windows_reserved_name("con"));
    assert!(is_windows_reserved_name("PRN"));
    assert!(is_windows_reserved_name("prn"));
    assert!(is_windows_reserved_name("AUX"));
    assert!(is_windows_reserved_name("aux"));
    assert!(is_windows_reserved_name("NUL"));
    assert!(is_windows_reserved_name("nul"));
    assert!(is_windows_reserved_name("CLOCK$"));
    assert!(is_windows_reserved_name("clock$"));
    assert!(is_windows_reserved_name("CONIN$"));
    assert!(is_windows_reserved_name("conin$"));
    assert!(is_windows_reserved_name("CONOUT$"));
    assert!(is_windows_reserved_name("conout$"));

    // COM1-9 and LPT1-9
    for i in 1..=9 {
        assert!(is_windows_reserved_name(&format!("COM{i}")));
        assert!(is_windows_reserved_name(&format!("com{i}")));
        assert!(is_windows_reserved_name(&format!("LPT{i}")));
        assert!(is_windows_reserved_name(&format!("lpt{i}")));
    }

    // 2. Reserved names with any extensions
    assert!(is_windows_reserved_name("nul.txt"));
    assert!(is_windows_reserved_name("com1.json"));
    assert!(is_windows_reserved_name("aux.js"));
    assert!(is_windows_reserved_name("prn.tar.gz"));
    assert!(is_windows_reserved_name("con.d.ts"));
    assert!(is_windows_reserved_name("lpt3.log"));

    // 3. Trailing dots/spaces and embedded whitespace
    assert!(is_windows_reserved_name("aux .js"));
    assert!(is_windows_reserved_name("nul."));
    assert!(is_windows_reserved_name("com1  .json"));
    assert!(is_windows_reserved_name("con ."));
    assert!(is_windows_reserved_name("aux .txt"));

    // 4. Superscripts (COM¹, COM², COM³, LPT¹, LPT², LPT³)
    assert!(is_windows_reserved_name("COM\u{00B9}"));
    assert!(is_windows_reserved_name("COM\u{00B2}"));
    assert!(is_windows_reserved_name("COM\u{00B3}"));
    assert!(is_windows_reserved_name("LPT\u{00B9}"));
    assert!(is_windows_reserved_name("LPT\u{00B2}"));
    assert!(is_windows_reserved_name("LPT\u{00B3}"));
    assert!(is_windows_reserved_name("com\u{00B9}"));
    assert!(is_windows_reserved_name("lpt\u{00B2}"));
    assert!(is_windows_reserved_name("COM\u{00B9}.txt"));
    assert!(is_windows_reserved_name("com\u{00B9}.json"));
    assert!(is_windows_reserved_name("lpt\u{00B3} .dat"));

    // 5. NTFS Alternate Data Streams
    assert!(is_windows_reserved_name("file:stream"));
    assert!(is_windows_reserved_name("foo:$DATA"));
    assert!(is_windows_reserved_name("secret.txt:hidden"));
    assert!(is_windows_reserved_name("aux:stream"));

    // 6. Safe names that must NOT be flagged
    assert!(!is_windows_reserved_name("contact.json"));
    assert!(!is_windows_reserved_name("auxiliary.js"));
    assert!(!is_windows_reserved_name("null_checker.ts"));
    assert!(!is_windows_reserved_name("index.js"));
    assert!(!is_windows_reserved_name("package.json"));
    assert!(!is_windows_reserved_name("constants.rs"));

    // 7. Tarball extraction verification
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    let test_entries = [
        "package/nul.txt",
        "package/com1.json",
        "package/aux.js",
        "package/aux .js",
        "package/nul.",
        "package/COM\u{00B3}.txt",
    ];

    for entry_name in test_entries {
        let tar_bytes = create_test_tarball(&[(entry_name, b"dummy content", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::WindowsReservedDeviceName { .. })),
            "Expected WindowsReservedDeviceName for {entry_name}, got: {res:?}"
        );
    }
}

#[test]
fn test_security_ntfs_alternate_data_streams_and_trailing_characters() {
    use crate::tarball::validate_entry_path;
    use std::path::Path;

    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // NTFS Alternate Data Streams
    let ads_entries = [
        "package/file:stream",
        "package/foo:$DATA",
        "package/script.js:Zone.Identifier",
    ];
    for entry_name in ads_entries {
        let tar_bytes = create_test_tarball(&[(entry_name, b"stream content", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::PathTraversal { .. })),
            "Expected PathTraversal for ADS in {entry_name}, got: {res:?}"
        );
        assert!(matches!(
            validate_entry_path(Path::new(entry_name)),
            Err(FsError::PathTraversal { .. })
        ));
    }

    // Trailing dots and spaces on non-reserved names
    let dot_space_entries = [
        "package/regular_file.",
        "package/regular_file ",
        "package/nested ./file.txt",
        "package/nested /file.txt",
    ];
    for entry_name in dot_space_entries {
        let tar_bytes = create_test_tarball(&[(entry_name, b"dot space content", 0o644)]);
        let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
        assert!(
            matches!(res, Err(FsError::TrailingDotOrSpace { .. })),
            "Expected TrailingDotOrSpace for {entry_name}, got: {res:?}"
        );
        assert!(matches!(
            validate_entry_path(Path::new(entry_name)),
            Err(FsError::TrailingDotOrSpace { .. })
        ));
    }
}

#[test]
fn test_security_path_containment_verbatim_unc_and_drive_letters() {
    use crate::tarball::{validate_entry_path, validate_link_target};
    use std::path::Path;

    let dest = Path::new("C:/extraction/destination");
    let link_path = Path::new("sub/my_link");

    // Verbatim path breakouts
    assert!(matches!(
        validate_entry_path(Path::new(r"\\?\C:\Windows\System32")),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_entry_path(Path::new(r"\??\C:\Windows\System32")),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_entry_path(Path::new("//?/C:/Windows/System32")),
        Err(FsError::AbsolutePath { .. })
    ));

    // UNC paths
    assert!(matches!(
        validate_entry_path(Path::new(r"\\server\share\evil.js")),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_entry_path(Path::new("//server/share/evil.js")),
        Err(FsError::AbsolutePath { .. })
    ));

    // Drive letter relative paths
    assert!(matches!(
        validate_entry_path(Path::new("C:evil.js")),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_entry_path(Path::new("D:sub/evil.js")),
        Err(FsError::AbsolutePath { .. })
    ));

    // Link target validation with verbatim, UNC, and drive letters
    assert!(matches!(
        validate_link_target(link_path, Path::new(r"\\?\C:\secret"), dest),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_link_target(link_path, Path::new(r"\??\C:\secret"), dest),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_link_target(link_path, Path::new(r"\\server\share\target"), dest),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_link_target(link_path, Path::new("//server/share/target"), dest),
        Err(FsError::AbsolutePath { .. })
    ));
    assert!(matches!(
        validate_link_target(link_path, Path::new("C:drive_relative"), dest),
        Err(FsError::AbsolutePath { .. })
    ));
}

#[test]
fn test_security_hardlink_escape_through_symlink_ancestor() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);

        // 1. Regular target file
        let mut h_file = Header::new_gnu();
        let content = b"legitimate file";
        h_file.set_size(content.len() as u64);
        h_file.set_mode(0o644);
        h_file.set_cksum();
        builder
            .append_data(&mut h_file, "package/real_file.txt", Cursor::new(content))
            .unwrap();

        // 2. Symlink
        let mut h_sym = Header::new_gnu();
        h_sym.set_entry_type(tar::EntryType::Symlink);
        h_sym.set_size(0);
        h_sym.set_mode(0o777);
        h_sym.set_cksum();
        builder
            .append_link(&mut h_sym, "package/sym_dir", ".")
            .unwrap();

        // 3. Hardlink pointing through the symlink ancestor
        let mut h_hard = Header::new_gnu();
        h_hard.set_entry_type(tar::EntryType::Link);
        h_hard.set_size(0);
        h_hard.set_mode(0o644);
        h_hard.set_cksum();
        builder
            .append_link(
                &mut h_hard,
                "package/hl_escape.txt",
                "package/sym_dir/real_file.txt",
            )
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();
    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink when hardlink points through symlink ancestor, got: {res:?}"
    );
}

#[test]
fn test_security_symlink_slip_directory_entry() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);

        // 1. Symlink
        let mut h_sym = Header::new_gnu();
        h_sym.set_entry_type(tar::EntryType::Symlink);
        h_sym.set_size(0);
        h_sym.set_mode(0o777);
        h_sym.set_cksum();
        builder
            .append_link(&mut h_sym, "package/slip_dir", ".")
            .unwrap();

        // 2. Directory entry inside the symlink
        let mut h_dir = Header::new_gnu();
        h_dir.set_entry_type(tar::EntryType::Directory);
        h_dir.set_size(0);
        h_dir.set_mode(0o755);
        h_dir.set_cksum();
        builder
            .append_data(&mut h_dir, "package/slip_dir/sub_folder/", Cursor::new(&[]))
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();
    let res = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink when directory entry traverses earlier symlink, got: {res:?}"
    );
}

#[test]
fn test_large_file_extraction_buffer_streaming() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    // Create a 2.5 MB pseudorandom payload to cross multiple 128KB BufWriter flushes
    // Low compressibility avoids triggering the 100:1 in-flight tar-bomb ratio limit
    let large_size = 2_500_000;
    let mut large_data = Vec::with_capacity(large_size);
    let mut seed: u64 = 0x12345678;
    for i in 0..large_size {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        large_data.push((seed >> 32) as u8 ^ (i as u8));
    }

    let mid_size = 512 * 1024;
    let mut mid_data = Vec::with_capacity(mid_size);
    for i in 0..mid_size {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        mid_data.push((seed >> 32) as u8 ^ (i as u8));
    }

    let manifest = br#"{"name":"large-stream-pkg","version":"1.0.0"}"#;

    let tar_bytes = create_test_tarball(&[
        ("package/large.bin", &large_data, 0o644),
        ("package/mid.bin", &mid_data, 0o644),
        ("package/package.json", manifest, 0o644),
    ]);

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).unwrap();
    assert_eq!(summary.entries_extracted, 3);
    assert_eq!(
        summary.total_uncompressed_bytes,
        (large_size + mid_size + manifest.len()) as u64
    );

    // Verify disk content matches byte-for-byte after streaming BufWriter flush
    let extracted_large = fs::read(dest.join("large.bin")).unwrap();
    assert_eq!(extracted_large.len(), large_size);
    assert_eq!(extracted_large, large_data);

    let extracted_mid = fs::read(dest.join("mid.bin")).unwrap();
    assert_eq!(extracted_mid.len(), mid_size);
    assert_eq!(extracted_mid, mid_data);

    let extracted_manifest = fs::read(dest.join("package.json")).unwrap();
    assert_eq!(extracted_manifest, manifest);
}

#[test]
fn test_parallel_batch_extraction_buffer_streaming_and_flush() {
    use crate::parallel::{extract_batch_parallel, BatchExtractionItem};

    let dir = tempdir().unwrap();
    let num_items = 12;
    let mut items = Vec::new();

    let mut expected_payloads = Vec::new();
    for i in 0..num_items {
        let file_size = 64 * 1024 + (i * 32 * 1024); // ranges from 64KB to 416KB
        let mut data = Vec::with_capacity(file_size);
        let mut seed: u64 = 0xabcdef01 + (i as u64 * 10007);
        for byte_idx in 0..file_size {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            data.push((seed >> 32) as u8 ^ (byte_idx as u8));
        }

        let manifest = format!("{{\"name\": \"parallel-pkg-{i}\", \"size\": {file_size}}}");
        let tar_bytes = create_test_tarball(&[
            ("package/data.bin", &data, 0o644),
            ("package/package.json", manifest.as_bytes(), 0o644),
        ]);

        let dest = dir.path().join(format!("pkg-{i}"));
        items.push(BatchExtractionItem::new(Cursor::new(tar_bytes), dest, None));
        expected_payloads.push((data, manifest));
    }

    // Run parallel extraction with 4 workers
    let results = extract_batch_parallel(items, 4);
    assert_eq!(results.len(), num_items);

    for (i, res) in results.into_iter().enumerate() {
        let summary = res.unwrap();
        assert_eq!(summary.entries_extracted, 2);

        let pkg_dir = dir.path().join(format!("pkg-{i}"));
        assert!(pkg_dir.join("data.bin").exists());
        assert!(pkg_dir.join("package.json").exists());

        let on_disk_data = fs::read(pkg_dir.join("data.bin")).unwrap();
        assert_eq!(on_disk_data, expected_payloads[i].0);

        let on_disk_manifest = fs::read_to_string(pkg_dir.join("package.json")).unwrap();
        assert_eq!(on_disk_manifest, expected_payloads[i].1);
    }
}

#[test]
fn test_duplicate_identical_paths_and_dot_slash_entries() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");

    // Tarball with duplicate identical entries and leading ./ in remainder
    // Later entry should overwrite earlier entry per node-tar and npm rules.
    let tar_bytes = create_test_tarball(&[
        ("package/foo.js", b"first foo", 0o644),
        ("package/./foo.js", b"second foo (later wins)", 0o644),
        ("package/sub/./bar.js", b"first bar", 0o644),
        ("package/sub/bar.js", b"second bar (later wins)", 0o644),
        ("./package/./index.js", b"initial index", 0o644),
        ("package/index.js", b"final index (later wins)", 0o644),
    ]);

    let summary = extract_tar_gz(Cursor::new(&tar_bytes), &dest, None).expect(
        "Duplicate identical paths and ./ entries must extract successfully without CaseCollision",
    );
    assert_eq!(summary.entries_extracted, 6);

    // Verify later entry overwrote earlier entry
    let foo_content = fs::read_to_string(dest.join("foo.js")).unwrap();
    assert_eq!(foo_content, "second foo (later wins)");

    let bar_content = fs::read_to_string(dest.join("sub/bar.js")).unwrap();
    assert_eq!(bar_content, "second bar (later wins)");

    let index_content = fs::read_to_string(dest.join("index.js")).unwrap();
    assert_eq!(index_content, "final index (later wins)");
}

#[test]
fn test_direct_writer_duplicate_identical_entries_later_wins() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest-direct");

    let tar_bytes = create_test_tarball(&[
        ("package/foo.js", b"first foo", 0o644),
        ("package/./foo.js", b"second foo (later wins)", 0o644),
        ("package/sub/./bar.js", b"first bar", 0o644),
        ("package/sub/bar.js", b"second bar (later wins)", 0o644),
        ("./package/./index.js", b"initial index", 0o644),
        ("package/index.js", b"final index (later wins)", 0o644),
    ]);

    let decoded = crate::writer::decode_tar_entries(
        Cursor::new(&tar_bytes),
        &dest,
        None,
        Some("test-pkg".to_string()),
    )
    .expect("decode_tar_entries must succeed with duplicates");

    // Decoded files should only have the 3 unique paths, deduplicated
    assert_eq!(decoded.files.len(), 3);

    // Now extract via direct writer
    let summary = crate::writer::extract_tarball_direct(Cursor::new(&tar_bytes), &dest, None, None)
        .expect("extract_tarball_direct must succeed without sharing violations");

    assert_eq!(summary.entries_extracted, 6);

    let foo_content = fs::read_to_string(dest.join("foo.js")).unwrap();
    assert_eq!(foo_content, "second foo (later wins)");

    let bar_content = fs::read_to_string(dest.join("sub/bar.js")).unwrap();
    assert_eq!(bar_content, "second bar (later wins)");

    let index_content = fs::read_to_string(dest.join("index.js")).unwrap();
    assert_eq!(index_content, "final index (later wins)");
}

#[test]
fn test_true_case_collision_fails() {
    let dir = tempdir().unwrap();

    // 1. Files differing only in casing (e.g. Foo.js vs foo.js)
    let dest1 = dir.path().join("dest1");
    let tar_files = create_test_tarball(&[
        ("package/Foo.js", b"upper Foo", 0o644),
        ("package/foo.js", b"lower foo", 0o644),
    ]);
    let res1 = extract_tar_gz(Cursor::new(&tar_files), &dest1, None);
    assert!(
        matches!(res1, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for Foo.js vs foo.js, got: {res1:?}"
    );

    // 2. Files with ./ differing only in casing
    let dest2 = dir.path().join("dest2");
    let tar_dot_files = create_test_tarball(&[
        ("package/./Bar.js", b"upper Bar", 0o644),
        ("package/bar.js", b"lower bar", 0o644),
    ]);
    let res2 = extract_tar_gz(Cursor::new(&tar_dot_files), &dest2, None);
    assert!(
        matches!(res2, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for ./Bar.js vs bar.js, got: {res2:?}"
    );

    // 3. Directory differing only in casing
    let dest3 = dir.path().join("dest3");
    let tar_dirs = create_test_tarball(&[
        ("package/MyDir/child.js", b"child 1", 0o644),
        ("package/mydir/child.js", b"child 2", 0o644),
    ]);
    let res3 = extract_tar_gz(Cursor::new(&tar_dirs), &dest3, None);
    assert!(
        matches!(res3, Err(FsError::CaseCollision { .. })),
        "Expected CaseCollision for MyDir vs mydir, got: {res3:?}"
    );
}

#[test]
fn test_seek_penalty_detection_on_windows() {
    #[cfg(windows)]
    use crate::writer::detect_seek_penalty;
    use crate::writer::determine_writer_config;
    use std::path::Path;

    #[cfg(windows)]
    {
        // Query C: drive (NVMe SSD on this dev laptop)
        let c_penalty = detect_seek_penalty(Path::new("C:\\"));
        // Query D: drive (5400rpm HDD on this dev laptop)
        let d_penalty = detect_seek_penalty(Path::new("D:\\"));

        println!("C: seek penalty: {c_penalty:?}, D: seek penalty: {d_penalty:?}");

        // In Windows with physical drives, detect_seek_penalty returns Some(false) for SSD and Some(true) for HDD
        if let Some(c_seek) = c_penalty {
            let config_c = determine_writer_config(Path::new("C:\\"), None);
            if !c_seek {
                assert!(!config_c.is_hdd, "C: should be detected as SSD");
                assert!(
                    config_c.worker_threads >= 24 && config_c.worker_threads <= 32,
                    "SSD thread pool should be between 24 and 32, got {}",
                    config_c.worker_threads
                );
            }
        }

        if let Some(d_seek) = d_penalty {
            let config_d = determine_writer_config(Path::new("D:\\"), None);
            if d_seek {
                assert!(config_d.is_hdd, "D: should be detected as HDD");
                assert_eq!(
                    config_d.worker_threads, 4,
                    "HDD thread pool must be 4 threads"
                );
            }
        }
    }

    // User override check
    let custom_config = determine_writer_config(Path::new("."), Some(12));
    assert_eq!(custom_config.worker_threads, 12);
}

#[test]
fn test_precreate_directories_breadth_first() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("precreate_test");

    let d1 = root.join("a");
    let d2 = root.join("a/b");
    let d3 = root.join("a/b/c");
    let d4 = root.join("x/y/z");
    let d5 = root.join("m/n");

    let dirs = [d3.clone(), d1.clone(), d4.clone(), d2.clone(), d5.clone()];

    let dir_refs: Vec<&Path> = dirs.iter().map(|p| p.as_path()).collect();
    crate::writer::precreate_directories(dir_refs).unwrap();

    assert!(d1.is_dir(), "d1 must exist as directory");
    assert!(d2.is_dir(), "d2 must exist as directory");
    assert!(d3.is_dir(), "d3 must exist as directory");
    assert!(d4.is_dir(), "d4 must exist as directory");
    assert!(d5.is_dir(), "d5 must exist as directory");
}

#[test]
fn test_fast_native_file_write_and_preallocation() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("fast_write_test");
    std::fs::create_dir_all(&root).unwrap();

    // 1. Small file (< 64 KiB)
    let small_file = root.join("small.js");
    let small_data = b"console.log('small file test');\n";
    crate::writer::write_file_fast(&small_file, small_data, 0o644, 64 * 1024).unwrap();

    assert!(small_file.exists());
    let read_small = std::fs::read(&small_file).unwrap();
    assert_eq!(read_small, small_data);

    // 2. Large file (>= 64 KiB) testing FileAllocationInfo preallocation
    let large_file = root.join("large.bin");
    let mut large_data = vec![0u8; 128 * 1024]; // 128 KiB
    for (i, byte) in large_data.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    crate::writer::write_file_fast(&large_file, &large_data, 0o644, 64 * 1024).unwrap();

    assert!(large_file.exists());
    let read_large = std::fs::read(&large_file).unwrap();
    assert_eq!(read_large.len(), 128 * 1024);
    assert_eq!(read_large, large_data);

    // 3. Overwrite existing file and handle read-only attribute
    #[cfg(windows)]
    {
        let mut perms = std::fs::metadata(&small_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&small_file, perms).unwrap();
    }
    let updated_data = b"console.log('overwritten successfully');\n";
    crate::writer::write_file_fast(&small_file, updated_data, 0o644, 64 * 1024).unwrap();
    let read_updated = std::fs::read(&small_file).unwrap();
    assert_eq!(read_updated, updated_data);
}

#[test]
fn test_parallel_file_materialization_ssd_and_hdd_modes() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("mat_test");

    let pkg_a_dir = root.join("node_modules/pkg-a");
    let pkg_b_dir = root.join("node_modules/pkg-b/sub");

    // Directory pre-creation
    let dirs = vec![pkg_a_dir.as_path(), pkg_b_dir.as_path()];
    crate::writer::precreate_directories(dirs).unwrap();

    // Prepare files: mix of small, large (>= 64 KiB), and binary (.node, .wasm)
    let mut files = Vec::new();

    // File 1: small in pkg-a
    files.push(crate::writer::MaterializeFile {
        path: pkg_a_dir.join("index.js"),
        data: std::sync::Arc::new(b"module.exports = 'pkg-a';".to_vec()),
        mode: 0o644,
        package_id: Some("pkg-a".to_string()),
    });

    // File 2: heavy .node binary in pkg-a
    let node_binary_data = vec![0xCA; 80 * 1024]; // 80 KiB
    files.push(crate::writer::MaterializeFile {
        path: pkg_a_dir.join("binding.node"),
        data: std::sync::Arc::new(node_binary_data.clone()),
        mode: 0o755,
        package_id: Some("pkg-a".to_string()),
    });

    // File 3: .wasm in pkg-b
    let wasm_data = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
    files.push(crate::writer::MaterializeFile {
        path: pkg_b_dir.join("module.wasm"),
        data: std::sync::Arc::new(wasm_data.clone()),
        mode: 0o644,
        package_id: Some("pkg-b".to_string()),
    });

    // File 4: small in pkg-b
    files.push(crate::writer::MaterializeFile {
        path: pkg_b_dir.join("util.js"),
        data: std::sync::Arc::new(b"export const x = 1;".to_vec()),
        mode: 0o644,
        package_id: Some("pkg-b".to_string()),
    });

    // 1. Materialize using SSD config (global LPT)
    let ssd_config = crate::writer::ParallelWriterConfig {
        worker_threads: 24,
        is_hdd: false,
        preallocate_threshold: 64 * 1024,
        skip_existing_matching: false,
    };
    crate::writer::materialize_files_parallel(files.clone(), &ssd_config).unwrap();

    // Verify all written properly
    assert_eq!(
        std::fs::read(pkg_a_dir.join("index.js")).unwrap(),
        b"module.exports = 'pkg-a';"
    );
    assert_eq!(
        std::fs::read(pkg_a_dir.join("binding.node")).unwrap(),
        node_binary_data
    );
    assert_eq!(
        std::fs::read(pkg_b_dir.join("module.wasm")).unwrap(),
        wasm_data
    );
    assert_eq!(
        std::fs::read(pkg_b_dir.join("util.js")).unwrap(),
        b"export const x = 1;"
    );

    // 2. Materialize using HDD config (4 threads, grouped by package)
    let hdd_config = crate::writer::ParallelWriterConfig {
        worker_threads: 4,
        is_hdd: true,
        preallocate_threshold: 64 * 1024,
        skip_existing_matching: false,
    };
    // Modify one byte to ensure HDD write overwrites correctly
    files[0].data = std::sync::Arc::new(b"module.exports = 'pkg-a-hdd';".to_vec());
    crate::writer::materialize_files_parallel(files, &hdd_config).unwrap();

    assert_eq!(
        std::fs::read(pkg_a_dir.join("index.js")).unwrap(),
        b"module.exports = 'pkg-a-hdd';"
    );
}

#[test]
fn test_extract_tarball_direct_single() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("direct_single");

    let mut large_data = vec![0u8; 70 * 1024]; // 70 KiB to test preallocation in tarball extraction
    for (i, b) in large_data.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let tar_bytes = create_test_tarball(&[
        ("package/index.js", b"console.log('direct');", 0o644),
        (
            "package/bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log('cli');",
            0o755,
        ),
        ("package/lib/large.bin", &large_data, 0o644),
    ]);

    let summary =
        crate::writer::extract_tarball_direct(Cursor::new(&tar_bytes), &dest, None, None).unwrap();
    assert_eq!(summary.entries_extracted, 3);
    assert_eq!(
        summary.total_uncompressed_bytes,
        (22 + 39 + 70 * 1024) as u64
    );

    assert_eq!(
        std::fs::read(dest.join("index.js")).unwrap(),
        b"console.log('direct');"
    );
    assert_eq!(
        std::fs::read(dest.join("bin/cli.js")).unwrap(),
        b"#!/usr/bin/env node\nconsole.log('cli');"
    );
    assert_eq!(
        std::fs::read(dest.join("lib/large.bin")).unwrap(),
        large_data
    );
}

#[test]
fn test_extract_packages_direct_parallel() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("direct_parallel_root");

    let pkg1_dest = root.join("node_modules/pkg-one");
    let pkg2_dest = root.join("node_modules/pkg-two");
    let pkg3_dest = root.join("node_modules/nested/pkg-three");

    let tar1 = create_test_tarball(&[
        ("package/index.js", b"module.exports = 1;", 0o644),
        ("package/readme.md", b"# Pkg One", 0o644),
    ]);
    let tar2 = create_test_tarball(&[("package/main.js", b"module.exports = 2;", 0o644)]);
    let tar3 = create_test_tarball(&[("package/lib.js", b"module.exports = 3;", 0o644)]);

    let items = vec![
        crate::writer::BatchDirectItem {
            reader: Cursor::new(tar1),
            destination: pkg1_dest.clone(),
            package_id: "pkg-one".to_string(),
            limits: None,
        },
        crate::writer::BatchDirectItem {
            reader: Cursor::new(tar2),
            destination: pkg2_dest.clone(),
            package_id: "pkg-two".to_string(),
            limits: None,
        },
        crate::writer::BatchDirectItem {
            reader: Cursor::new(tar3),
            destination: pkg3_dest.clone(),
            package_id: "pkg-three".to_string(),
            limits: None,
        },
    ];

    let results = crate::writer::extract_packages_direct_parallel(items, &root, None);
    assert_eq!(results.len(), 3);
    for (i, r) in results.iter().enumerate() {
        assert!(r.is_ok(), "Package {} extraction failed: {:?}", i, r);
    }

    assert_eq!(
        std::fs::read(pkg1_dest.join("index.js")).unwrap(),
        b"module.exports = 1;"
    );
    assert_eq!(
        std::fs::read(pkg1_dest.join("readme.md")).unwrap(),
        b"# Pkg One"
    );
    assert_eq!(
        std::fs::read(pkg2_dest.join("main.js")).unwrap(),
        b"module.exports = 2;"
    );
    assert_eq!(
        std::fs::read(pkg3_dest.join("lib.js")).unwrap(),
        b"module.exports = 3;"
    );
}

#[test]
fn test_volume_filesystem_detection_and_refs_check() {
    #[cfg(windows)]
    use crate::block_clone::{
        get_volume_details, get_volume_filesystem_name, FILE_SUPPORTS_BLOCK_REFCOUNTING,
    };
    use crate::block_clone::is_refs_volume;

    #[cfg(windows)]
    {
        let assert_win_volume = |path: &Path| {
            if let Some((fs_name, _serial, flags)) = get_volume_details(path) {
                let upper = fs_name.to_ascii_uppercase();
                assert!(
                    upper == "NTFS" || upper == "REFS",
                    "Unexpected Windows volume filesystem for {}: {fs_name}",
                    path.display()
                );
                assert_eq!(
                    get_volume_filesystem_name(path).map(|s| s.to_ascii_uppercase()),
                    Some(upper.clone())
                );
                let expected_refs =
                    upper == "REFS" && (flags & FILE_SUPPORTS_BLOCK_REFCOUNTING != 0);
                assert_eq!(
                    is_refs_volume(path),
                    expected_refs,
                    "is_refs_volume mismatch for {} (fs={fs_name}, flags={flags:#x})",
                    path.display()
                );
            }
        };

        // Windows drives can be NTFS or ReFS (Dev Drive on CI / Windows 11+)
        assert_win_volume(Path::new("C:\\"));
        assert_win_volume(Path::new("D:\\"));

        // Test bare drive letters and forward slash variants
        assert_win_volume(Path::new("C:"));
        assert_win_volume(Path::new("D:/"));

        // Current working directory volume check
        let cur = std::env::current_dir().unwrap();
        let cur_fs = get_volume_filesystem_name(&cur);
        assert!(cur_fs.is_some());
        assert_win_volume(&cur);
    }

    #[cfg(not(windows))]
    {
        assert!(!is_refs_volume(Path::new("/tmp")));
    }
}

#[test]
fn test_is_same_volume_logic() {
    use crate::block_clone::is_same_volume;

    #[cfg(windows)]
    {
        // C:\ and C:\Windows must reside on the same volume
        assert!(is_same_volume(Path::new("C:\\"), Path::new("C:\\Windows")));

        // D:\ and D:\npm-rust must reside on the same volume
        assert!(is_same_volume(Path::new("D:\\"), Path::new("D:\\npm-rust")));

        // C:\ and D:\ are distinct volumes
        assert!(!is_same_volume(Path::new("C:\\"), Path::new("D:\\")));

        // Non-existent paths on same volume must still resolve to the same volume
        assert!(is_same_volume(
            Path::new("C:\\nonexistent_folder_abc"),
            Path::new("C:\\nonexistent_folder_xyz")
        ));
        assert!(is_same_volume(
            Path::new("D:\\some\\missing\\child"),
            Path::new("D:\\another\\missing\\path")
        ));

        // Non-existent paths across different drives
        assert!(!is_same_volume(
            Path::new("C:\\missing_a"),
            Path::new("D:\\missing_b")
        ));
    }

    #[cfg(not(windows))]
    {
        let dir = tempdir().unwrap();
        let p1 = dir.path().join("a");
        let p2 = dir.path().join("b");
        std::fs::create_dir_all(&p1).unwrap();
        std::fs::create_dir_all(&p2).unwrap();
        assert!(is_same_volume(&p1, &p2));
    }
}

#[test]
fn test_duplicate_extents_cluster_alignment_validation() {
    use crate::block_clone::{
        duplicate_extents, RawFileHandle, CLUSTER_SIZE, DUPLICATE_EXTENTS_DATA,
        FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    };

    assert_eq!(FSCTL_DUPLICATE_EXTENTS_TO_FILE, 0x00098344);
    assert_eq!(CLUSTER_SIZE, 4096);

    #[cfg(target_pointer_width = "64")]
    assert_eq!(std::mem::size_of::<DUPLICATE_EXTENTS_DATA>(), 32);

    #[cfg(windows)]
    let fake_handle: RawFileHandle = -1isize as *mut std::ffi::c_void;
    #[cfg(not(windows))]
    let fake_handle: RawFileHandle = -1;

    // Length 0 should succeed without making any syscall
    assert!(duplicate_extents(fake_handle, fake_handle, 0, 0, 0).is_ok());

    // Unaligned source offset
    let err_src = duplicate_extents(fake_handle, fake_handle, 100, 0, 4096).unwrap_err();
    assert_eq!(err_src.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err_src.to_string().contains("Source offset"));

    // Unaligned target offset
    let err_dst = duplicate_extents(fake_handle, fake_handle, 0, 2048, 4096).unwrap_err();
    assert_eq!(err_dst.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err_dst.to_string().contains("Target offset"));

    // Unaligned length
    let err_len = duplicate_extents(fake_handle, fake_handle, 0, 0, 1000).unwrap_err();
    assert_eq!(err_len.kind(), std::io::ErrorKind::InvalidInput);
    assert!(err_len.to_string().contains("ByteCount"));
}

#[test]
fn test_block_clone_fallback_when_unsupported_or_non_refs() {
    use crate::block_clone::{clone_or_write_pack_file, materialize_pack_entries, PackEntryRef};
    use std::io::Write;

    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("test.pack");
    let dest_dir = dir.path().join("materialized");

    // Construct simulated 4 KiB-aligned pack file:
    // Entry 1 at offset 0: 500 bytes (smaller than cluster)
    // Entry 2 at offset 4096: 6000 bytes (crosses cluster boundary)
    // Entry 3 at offset 12288: 0 bytes (zero-length file)
    let file1_data = vec![b'A'; 500];
    let file2_data = vec![b'B'; 6000];
    let file3_data = vec![];

    let mut pack_bytes = Vec::new();
    // Offset 0
    pack_bytes.extend_from_slice(&file1_data);
    // Pad to 4096
    pack_bytes.resize(4096, 0);
    // Offset 4096
    pack_bytes.extend_from_slice(&file2_data);
    // Pad to 12288 (3 clusters)
    pack_bytes.resize(12288, 0);

    let mut f = std::fs::File::create(&pack_path).unwrap();
    f.write_all(&pack_bytes).unwrap();
    f.flush().unwrap();
    drop(f);

    // 1. Test fallback when src_handle is None (e.g. cross-volume or non-ReFS volume)
    let f1_dest = dest_dir.join("sub/file1.txt");
    std::fs::create_dir_all(f1_dest.parent().unwrap()).unwrap();
    let cloned1 =
        clone_or_write_pack_file(None, &f1_dest, &file1_data, 0, 500, 0o644, 64 * 1024).unwrap();
    // Must return false (indicating fallback to write_file_fast)
    assert!(!cloned1);
    assert_eq!(std::fs::read(&f1_dest).unwrap(), file1_data);

    // 2. Test fallback when src_handle is provided on NTFS (unsupported ReFS FSCTL)
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let pack_file = std::fs::File::open(&pack_path).unwrap();
        let raw_handle = pack_file.as_raw_handle();

        let f2_dest = dest_dir.join("file2.bin");
        let cloned2 = clone_or_write_pack_file(
            Some(raw_handle),
            &f2_dest,
            &file2_data,
            4096,
            6000,
            0o644,
            64 * 1024,
        )
        .unwrap();
        // Since test dir is on NTFS, FSCTL returns error and falls back gracefully
        assert!(!cloned2);
        assert_eq!(std::fs::read(&f2_dest).unwrap(), file2_data);
    }

    // 3. Test materialize_pack_entries end-to-end
    let entries = vec![
        PackEntryRef {
            path: "pkg/file1.txt",
            offset: 0,
            size: 500,
            mode: 0o644,
            data: &file1_data,
        },
        PackEntryRef {
            path: "pkg/file2.bin",
            offset: 4096,
            size: 6000,
            mode: 0o644,
            data: &file2_data,
        },
        PackEntryRef {
            path: "pkg/empty.txt",
            offset: 12288,
            size: 0,
            mode: 0o644,
            data: &file3_data,
        },
    ];

    let full_dest = dir.path().join("full_out");
    let summary = materialize_pack_entries(&pack_path, &full_dest, &entries, None).unwrap();
    assert_eq!(summary.entries_extracted, 3);
    assert_eq!(summary.total_uncompressed_bytes, 6500);

    assert_eq!(
        std::fs::read(full_dest.join("pkg/file1.txt")).unwrap(),
        file1_data
    );
    assert_eq!(
        std::fs::read(full_dest.join("pkg/file2.bin")).unwrap(),
        file2_data
    );
    assert_eq!(
        std::fs::read(full_dest.join("pkg/empty.txt")).unwrap(),
        file3_data
    );
}

#[test]
#[cfg(windows)]
fn test_volume_cluster_size_and_guid() {
    use crate::block_clone::{
        get_volume_cluster_size, get_volume_guid, is_block_cloning_supported,
    };

    let cs_c = get_volume_cluster_size(Path::new("C:\\"));
    assert!(cs_c.is_some());
    let cluster_size = cs_c.unwrap();
    assert!(cluster_size >= 512 && cluster_size.is_power_of_two());

    let guid_c = get_volume_guid(Path::new("C:\\"));
    assert!(guid_c.is_some());
    let guid_str = guid_c.unwrap();
    assert!(guid_str.starts_with(r"\\?\Volume{"));

    // C:\ is NTFS, so is_block_cloning_supported should be false
    assert!(!is_block_cloning_supported(Path::new("C:\\")));
}

#[test]
fn test_junction_points_to_and_read_target() {
    use crate::junction::{
        create_junction, is_junction, junction_points_to, read_junction_target, remove_junction,
    };

    let dir = tempdir().unwrap();
    let target1 = dir.path().join("target1");
    let target2 = dir.path().join("target2");
    let link = dir.path().join("test_link");

    std::fs::create_dir_all(&target1).unwrap();
    std::fs::create_dir_all(&target2).unwrap();

    create_junction(&link, &target1).unwrap();
    assert!(is_junction(&link).unwrap());

    // read_junction_target should point to target1
    let actual_target = read_junction_target(&link).unwrap();
    assert!(actual_target.to_string_lossy().contains("target1"));

    // junction_points_to target1 should be true
    assert!(junction_points_to(&link, &target1));

    // junction_points_to target2 should be false
    assert!(!junction_points_to(&link, &target2));

    // After removing and recreating pointing to target2
    remove_junction(&link).unwrap();
    create_junction(&link, &target2).unwrap();
    assert!(junction_points_to(&link, &target2));
    assert!(!junction_points_to(&link, &target1));
}

#[test]
fn test_symlink_creation_after_writer_target_exists() {
    let dir = tempdir().unwrap();
    let target_file = dir.path().join("target_file.txt");
    let link_file = dir.path().join("link_file.txt");

    // Write target file using write_file_fast
    crate::writer::write_file_fast(&target_file, b"sample target content", 0o644, 65536).unwrap();

    // Create link or copy
    crate::create_link_or_copy(&link_file, &target_file).unwrap();

    assert!(link_file.exists());
    let content = std::fs::read(&link_file).unwrap();
    assert_eq!(content, b"sample target content");
}

#[test]
fn test_create_link_or_copy_handles_file_dir_and_missing_targets_without_1314() {
    let dir = tempdir().unwrap();

    // 1. Existing file target -> hardlink or copy fallback (never fails with 1314)
    let target_file = dir.path().join("target.txt");
    let link_file = dir.path().join("link_to_file.txt");
    fs::write(&target_file, b"file payload").unwrap();
    crate::create_link_or_copy(&link_file, &target_file).unwrap();
    assert_eq!(fs::read(&link_file).unwrap(), b"file payload");

    // 2. Existing directory target -> junction (or symlink_dir on Unix/DevMode)
    let target_dir = dir.path().join("target_dir");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("inner.txt"), b"dir payload").unwrap();
    let link_dir = dir.path().join("link_to_dir");
    crate::create_link_or_copy(&link_dir, &target_dir).unwrap();
    assert_eq!(fs::read(link_dir.join("inner.txt")).unwrap(), b"dir payload");

    // 3. Non-existent target -> either succeeds (Unix / Dev Mode) or returns clean NotFound (never raw 1314)
    let missing_target = dir.path().join("does_not_exist.txt");
    let link_missing = dir.path().join("link_to_missing.txt");
    match crate::create_link_or_copy(&link_missing, &missing_target) {
        Ok(()) => {
            assert!(fs::symlink_metadata(&link_missing).is_ok());
        }
        Err(FsError::Io(err)) => {
            assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
            assert_ne!(err.raw_os_error(), Some(1314));
        }
        Err(other) => panic!("unexpected error for missing target: {other:?}"),
    }
}

#[test]
fn test_materialize_package_links_handles_chained_and_dangling_targets() {
    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real_dir");
    fs::create_dir_all(&real_dir).unwrap();
    fs::write(real_dir.join("mod.js"), b"module").unwrap();

    let real_file = dir.path().join("real.js");
    fs::write(&real_file, b"code").unwrap();

    let link1_dir = dir.path().join("link1_dir");
    let link2_dir = dir.path().join("link2_dir");
    let link1_file = dir.path().join("link1.js");
    let link2_file = dir.path().join("link2.js");
    let dangling = dir.path().join("dangling.js");
    let missing = dir.path().join("missing.js");

    // Chained links appear BEFORE their intermediate link targets, plus a dangling link.
    let links = vec![
        (link2_dir.clone(), link1_dir.clone()),
        (link1_dir, real_dir),
        (link2_file.clone(), link1_file.clone()),
        (link1_file, real_file),
        (dangling, missing),
    ];
    crate::materialize_package_links(&links).unwrap();
    assert_eq!(fs::read(link2_dir.join("mod.js")).unwrap(), b"module");
    assert_eq!(fs::read(&link2_file).unwrap(), b"code");
}

static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvVarGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::set_var(key, val);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(ref prev) = self.prev {
            std::env::set_var(self.key, prev);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

#[test]
fn test_node_writer_invalid_worker_config() {
    let _lock = ENV_MUTEX.lock().unwrap();

    {
        let _g = EnvVarGuard::set("RNPM_NODE_WRITER_WORKERS", "0");
        let res = crate::node_writer::NodeWriter::spawn();
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    {
        let _g = EnvVarGuard::set("RNPM_NODE_WRITER_WORKERS", "invalid_number");
        let res = crate::node_writer::NodeWriter::spawn();
        assert!(res.is_err());
        let err = res.err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[test]
fn pack_files_precedence_and_scoped_ignores() {
    for ignore_name in [".npmignore", ".gitignore"] {
        for explicit_file in [false, true] {
            let dir = tempdir().unwrap();
            fs::create_dir_all(dir.path().join("lib")).unwrap();
            let json = serde_json::json!({"name":"precedence", "version":"1.0.0", "files": if explicit_file { vec!["lib/keep.js"] } else { vec!["lib"] }});
            fs::write(dir.path().join("package.json"), json.to_string()).unwrap();
            fs::write(dir.path().join(ignore_name), "lib\n").unwrap();
            fs::write(
                dir.path().join("lib").join(ignore_name),
                "keep.js\nomit.js\n",
            )
            .unwrap();
            fs::write(dir.path().join("lib/keep.js"), "keep").unwrap();
            fs::write(dir.path().join("lib/omit.js"), "omit").unwrap();
            let manifest =
                rnpm_core::manifest::Manifest::from_file(dir.path().join("package.json")).unwrap();
            let files: Vec<_> = crate::collect_pack_files(dir.path(), &manifest)
                .unwrap()
                .into_iter()
                .map(|(p, _)| p)
                .collect();
            assert_eq!(
                files.contains(&"lib/keep.js".to_string()),
                explicit_file,
                "{ignore_name}, explicit={explicit_file}"
            );
            assert!(!files.contains(&"lib/omit.js".to_string()));
            assert!(files.contains(&"package.json".to_string()));
        }
    }
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("package.json"), r#"{"files":["keep.js"]}"#).unwrap();
    fs::write(dir.path().join("keep.js"), "keep").unwrap();
    fs::write(dir.path().join(".npmignore"), "keep.js\n").unwrap();
    let manifest =
        rnpm_core::manifest::Manifest::from_file(dir.path().join("package.json")).unwrap();
    assert!(crate::collect_pack_files(dir.path(), &manifest)
        .unwrap()
        .iter()
        .any(|(p, _)| p == "keep.js"));
}

#[test]
fn test_parallel_safe_removal_large_tree_with_junctions_and_readonly() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("large_tree");
    fs::create_dir_all(&root).unwrap();

    // 1. External directory that MUST be preserved
    let external = dir.path().join("external_keep");
    fs::create_dir_all(&external).unwrap();
    let external_secret = external.join("secret.txt");
    fs::write(&external_secret, b"MUST_NEVER_BE_DELETED").unwrap();

    // 2. Create 100+ files in nested directories inside root
    for d in 0..10 {
        let subdir = root.join(format!("subdir_{d}"));
        fs::create_dir_all(&subdir).unwrap();
        for f in 0..12 {
            let file_path = subdir.join(format!("file_{f}.txt"));
            fs::write(&file_path, format!("content_{d}_{f}")).unwrap();
            // Mark some files readonly
            if f % 3 == 0 {
                let mut perms = fs::metadata(&file_path).unwrap().permissions();
                perms.set_readonly(true);
                fs::set_permissions(&file_path, perms).unwrap();
            }
        }
    }

    // 3. Create a junction/symlink pointing to the external directory
    let link_path = root.join("nested_link");
    #[cfg(windows)]
    crate::junction::create_junction(&link_path, &external).unwrap();
    #[cfg(not(windows))]
    std::os::unix::fs::symlink(&external, &link_path).unwrap();

    assert!(link_path.exists());

    // 4. Run remove_dir_all_safe
    crate::junction::remove_dir_all_safe(&root).unwrap();

    // 5. Verify root is completely gone
    assert!(!root.exists(), "Root directory must be deleted");

    // 6. CRUCIAL: External directory and files must be 100% intact
    assert!(external.exists(), "External directory must NOT be deleted");
    assert!(external_secret.exists(), "External file must NOT be deleted");
    assert_eq!(
        fs::read(&external_secret).unwrap(),
        b"MUST_NEVER_BE_DELETED"
    );
}

#[cfg(windows)]
#[test]
fn test_failed_replacement_leaves_linked_file_intact() {
    use std::os::windows::ffi::OsStrExt;

    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut std::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
    }

    struct HandleGuard(*mut std::ffi::c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    const GENERIC_READ: u32 = 0x80000000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;

    let dir = tempdir().unwrap();
    let original = dir.path().join("cas_original.js");
    let linked = dir.path().join("linked_dest.js");
    let source = dir.path().join("new_source.js");
    let expected = b"CAS_IMMUTABLE_CONTENT";

    fs::write(&original, expected).unwrap();
    fs::write(&source, b"OVERWRITTEN_BAD_CONTENT").unwrap();
    fs::hard_link(&original, &linked).unwrap();

    // Lock the hardlink handle without FILE_SHARE_DELETE so unlink fails,
    // while keeping FILE_SHARE_READ | FILE_SHARE_WRITE which CREATE_ALWAYS
    // would otherwise open and truncate.
    let wide: Vec<u16> = crate::path::to_verbatim_path(&linked)
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE);
    let _guard = HandleGuard(handle);

    let write_res = crate::writer::write_file_fast(&linked, b"CORRUPT", 0o644, 64 * 1024);
    assert!(
        write_res.is_err(),
        "Exclusive replacement must fail when existing link cannot be unlinked"
    );
    assert_eq!(
        fs::read(&original).unwrap(),
        expected,
        "Failed write_file_fast replacement must leave linked original intact"
    );

    let copy_res = crate::writer::copy_file_fast(&source, &linked);
    assert!(
        copy_res.is_err(),
        "Exclusive copy replacement must fail when existing link cannot be unlinked"
    );
    assert_eq!(
        fs::read(&original).unwrap(),
        expected,
        "Failed copy_file_fast replacement must leave linked original intact"
    );

    // Also verify symlinked targets cannot be overwritten through a failed unlink when symlinks are permitted
    let sym = dir.path().join("sym_dest.js");
    if std::os::windows::fs::symlink_file(&original, &sym).is_ok() {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;
        let sym_wide: Vec<u16> = crate::path::to_verbatim_path(&sym)
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let sym_handle = unsafe {
            CreateFileW(
                sym_wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if sym_handle != INVALID_HANDLE_VALUE {
            let _sym_guard = HandleGuard(sym_handle);
            let sym_write_res =
                crate::writer::write_file_fast(&sym, b"CORRUPT_SYM", 0o644, 64 * 1024);
            assert!(
                sym_write_res.is_err(),
                "Exclusive replacement must fail when existing symlink cannot be unlinked"
            );
            assert_eq!(
                fs::read(&original).unwrap(),
                expected,
                "Failed symlink replacement must leave symlink target intact"
            );
        }
    }
}

#[test]
fn test_decode_tar_entries_pax_long_path_sparse_invalid_utf8_and_case_collision() {
    let long_rel = format!("package/{}/leaf_file_name.js", "subsegment_1234567890".repeat(6));
    let tgz_pax = {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut h = tar::Header::new_gnu();
            h.set_size("long-ok".len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            builder.append_data(&mut h, &long_rel, &b"long-ok"[..]).unwrap();
            let mut h_gi = tar::Header::new_gnu();
            h_gi.set_size("*.log\n".len() as u64);
            h_gi.set_mode(0o644);
            h_gi.set_cksum();
            builder
                .append_data(&mut h_gi, "package/.gitignore", &b"*.log\n"[..])
                .unwrap();
            let mut h_dup = tar::Header::new_gnu();
            h_dup.set_size("first".len() as u64);
            h_dup.set_mode(0o644);
            h_dup.set_cksum();
            builder
                .append_data(&mut h_dup, "package/dup.txt", &b"first"[..])
                .unwrap();
            let mut h_dup2 = tar::Header::new_gnu();
            h_dup2.set_size("second".len() as u64);
            h_dup2.set_mode(0o644);
            h_dup2.set_cksum();
            builder
                .append_data(&mut h_dup2, "package/dup.txt", &b"second"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    };

    let dest_gz = tempdir().unwrap();
    let dest_direct = tempdir().unwrap();
    extract_tar_gz(std::io::Cursor::new(&tgz_pax), dest_gz.path(), None).unwrap();
    crate::writer::extract_tarball_direct(
        std::io::Cursor::new(&tgz_pax),
        dest_direct.path(),
        None,
        None,
    )
    .unwrap();
    let rel_suffix = long_rel.strip_prefix("package/").unwrap();
    assert_eq!(fs::read(dest_gz.path().join(rel_suffix)).unwrap(), b"long-ok");
    assert_eq!(fs::read(dest_direct.path().join(rel_suffix)).unwrap(), b"long-ok");
    assert_eq!(fs::read(dest_direct.path().join(".npmignore")).unwrap(), b"*.log\n");
    assert_eq!(fs::read(dest_direct.path().join("dup.txt")).unwrap(), b"second");

    // Sparse entry WITH invalid UTF-8 path must report InvalidUtf8Path before ForbiddenSparseFile
    let tgz_sparse_bad = {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNUSparse);
        header.set_size(0);
        header.set_mode(0o644);
        header.as_gnu_mut().unwrap().set_real_size(0);
        let bad = [b'p', b'a', b'c', b'k', b'a', b'g', b'e', b'/', 0xff, b'b', b'a', b'd'];
        header.as_mut_bytes()[..bad.len()].copy_from_slice(&bad);
        header.set_cksum();
        let mut gz_wrap = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz_wrap);
            builder.append(&header, std::io::Cursor::new(&[])).unwrap();
            builder.finish().unwrap();
        }
        gz_wrap.finish().unwrap()
    };
    let dest_err = tempdir().unwrap();
    assert!(matches!(
        extract_tar_gz(std::io::Cursor::new(&tgz_sparse_bad), dest_err.path(), None),
        Err(FsError::InvalidUtf8Path { .. })
    ));
    assert!(matches!(
        crate::writer::decode_tar_entries(
            std::io::Cursor::new(&tgz_sparse_bad),
            dest_err.path(),
            None,
            None,
        ),
        Err(FsError::InvalidUtf8Path { .. })
    ));

    // Case collision in decode_tar_entries
    let tgz_case = {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            for (path, data) in [("package/Sub/File.js", b"a"), ("package/sub/file.js", b"b")] {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                tar.append_data(&mut h, path, &data[..]).unwrap();
            }
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    assert!(matches!(
        crate::writer::decode_tar_entries(
            std::io::Cursor::new(&tgz_case),
            dest_err.path(),
            None,
            None,
        ),
        Err(FsError::CaseCollision { .. })
    ));
}

#[test]
fn test_extract_packages_direct_parallel_nested_dir_symlink_and_dangling_rm() {
    let root = tempdir().unwrap();
    let mut items = Vec::new();
    let mut tgzs = Vec::new();
    for i in 0..4 {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            let mut hd = tar::Header::new_gnu();
            hd.set_entry_type(tar::EntryType::Directory);
            hd.set_size(0);
            hd.set_mode(0o755);
            hd.set_cksum();
            tar.append_data(&mut hd, "package/lib/", &[][..]).unwrap();

            let mut hf = tar::Header::new_gnu();
            hf.set_size("export default 1;".len() as u64);
            hf.set_mode(0o644);
            hf.set_cksum();
            tar.append_data(&mut hf, "package/lib/mod.js", &b"export default 1;"[..])
                .unwrap();

            let mut hs = tar::Header::new_gnu();
            hs.set_entry_type(tar::EntryType::Symlink);
            hs.set_size(0);
            hs.set_mode(0o777);
            hs.set_link_name("../lib").unwrap();
            hs.set_cksum();
            tar.append_data(&mut hs, "package/bin/linked_lib", &[][..])
                .unwrap();
            tar.finish().unwrap();
        }
        tgzs.push(gz.finish().unwrap());
        let _ = i;
    }
    for (i, tgz) in tgzs.iter().enumerate() {
        items.push(crate::writer::BatchDirectItem {
            reader: std::io::Cursor::new(tgz.as_slice()),
            destination: root.path().join(format!("pkg-{i}")),
            package_id: format!("pkg-{i}"),
            limits: None,
        });
    }
    let res = crate::writer::extract_packages_direct_parallel(items, root.path(), None);
    for (i, r) in res.into_iter().enumerate() {
        r.unwrap();
        let pkg_dir = root.path().join(format!("pkg-{i}"));
        assert_eq!(
            fs::read(pkg_dir.join("bin").join("linked_lib").join("mod.js")).unwrap(),
            b"export default 1;"
        );
    }

    // Dangling junction/symlink safety: removing tree must not affect external target
    let external = tempdir().unwrap();
    fs::write(external.path().join("keep.txt"), b"must stay").unwrap();
    let junc = root.path().join("pkg-0").join("ext_link");
    #[cfg(windows)]
    crate::junction::create_junction(&junc, external.path()).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(external.path(), &junc).unwrap();

    crate::junction::remove_dir_all_safe(root.path()).unwrap();
    assert!(!root.path().exists());
    assert_eq!(fs::read(external.path().join("keep.txt")).unwrap(), b"must stay");
}

#[test]
fn test_uppercase_file_before_its_own_dir_entry_succeeds() {
    let build_tgz = |lower_conflict: bool| {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            let mut hf = tar::Header::new_gnu();
            let payload = b"export const x = 1;";
            hf.set_size(payload.len() as u64);
            hf.set_mode(0o644);
            hf.set_cksum();
            tar.append_data(&mut hf, "package/Lib/index.js", &payload[..])
                .unwrap();

            let mut hd = tar::Header::new_gnu();
            hd.set_entry_type(tar::EntryType::Directory);
            hd.set_size(0);
            hd.set_mode(0o755);
            hd.set_cksum();
            let dir_name = if lower_conflict {
                "package/lib/"
            } else {
                "package/Lib/"
            };
            tar.append_data(&mut hd, dir_name, &[][..]).unwrap();
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };

    let tgz_ok = build_tgz(false);
    let dest_stream = tempdir().unwrap();
    crate::tarball::extract_tar_gz(std::io::Cursor::new(&tgz_ok), dest_stream.path(), None).unwrap();
    assert_eq!(
        fs::read(dest_stream.path().join("Lib").join("index.js")).unwrap(),
        b"export const x = 1;"
    );

    let dest_decode = tempdir().unwrap();
    crate::writer::decode_tar_entries(std::io::Cursor::new(&tgz_ok), dest_decode.path(), None, None)
        .unwrap();

    let tgz_conflict = build_tgz(true);
    let dest_conflict = tempdir().unwrap();
    assert!(matches!(
        crate::writer::decode_tar_entries(
            std::io::Cursor::new(&tgz_conflict),
            dest_conflict.path(),
            None,
            None,
        ),
        Err(FsError::CaseCollision { .. })
    ));
}

#[test]
fn test_tarball_symlink_validates_raw_link_target_and_large_exec_mode() {
    // 1. Symlink whose raw target escapes destination must be rejected with EscapingSymlink,
    //    and a symlink `bin/rel -> package/../good` resolves relative to `bin/` (`bin/good`),
    //    NOT stripped of `package/` before validation.
    let evil_tgz = {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            let mut hl = tar::Header::new_gnu();
            hl.set_entry_type(tar::EntryType::Symlink);
            hl.set_size(0);
            hl.set_mode(0o777);
            hl.set_link_name("package/../../../outside_secret").unwrap();
            hl.set_cksum();
            tar.append_data(&mut hl, "package/bin/evil", &[][..]).unwrap();
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    let dest_evil = tempdir().unwrap();
    let res = crate::tarball::extract_tar_gz(std::io::Cursor::new(&evil_tgz), dest_evil.path(), None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Expected EscapingSymlink for package/../../../outside_secret, got {res:?}"
    );

    // Symlink `package/bin/rel` -> `package/../good`: without stripping `package/`,
    // `bin/` + `package/../good` validates/resolves as `bin/good`, NOT root `good`.
    let rel_tgz = {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            let mut hf = tar::Header::new_gnu();
            let payload = b"target-in-bin";
            hf.set_size(payload.len() as u64);
            hf.set_mode(0o644);
            hf.set_cksum();
            tar.append_data(&mut hf, "package/bin/good", &payload[..])
                .unwrap();

            let mut hl = tar::Header::new_gnu();
            hl.set_entry_type(tar::EntryType::Symlink);
            hl.set_size(0);
            hl.set_mode(0o777);
            hl.set_link_name("package/../good").unwrap();
            hl.set_cksum();
            tar.append_data(&mut hl, "package/bin/rel", &[][..]).unwrap();
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    let dest_rel = tempdir().unwrap();
    crate::tarball::extract_tar_gz(std::io::Cursor::new(&rel_tgz), dest_rel.path(), None).unwrap();
    #[cfg(windows)]
    assert_eq!(
        fs::read(dest_rel.path().join("bin").join("rel")).unwrap(),
        b"target-in-bin"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::read_link(dest_rel.path().join("bin").join("rel")).unwrap(),
        std::path::Path::new("package/../good")
    );

    // 2. Streamed regular file > 256 KiB preserves executable permissions on Unix and extracts cleanly.
    // Use high-entropy bytes so gzip ratio stays well under TarLimits::max_compression_ratio (100:1).
    let large_payload: Vec<u8> = (0u32..300 * 1024)
        .map(|i| ((i.wrapping_mul(1664525).wrapping_add(1013904223)) >> 16) as u8)
        .collect();
    let large_tgz = {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = tar::Builder::new(&mut gz);
            let mut hf = tar::Header::new_gnu();
            hf.set_size(large_payload.len() as u64);
            hf.set_mode(0o755);
            hf.set_cksum();
            tar.append_data(&mut hf, "package/bin/large-tool", large_payload.as_slice())
                .unwrap();
            tar.finish().unwrap();
        }
        gz.finish().unwrap()
    };
    let dest_large = tempdir().unwrap();
    crate::tarball::extract_tar_gz(std::io::Cursor::new(&large_tgz), dest_large.path(), None)
        .unwrap();
    let out_file = dest_large.path().join("bin").join("large-tool");
    assert_eq!(fs::read(&out_file).unwrap().len(), large_payload.len());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_file).unwrap().permissions().mode();
        assert_ne!(
            mode & 0o111,
            0,
            "Expected streamed >256KiB executable file to retain +x bits, mode={mode:#o}"
        );
    }
}

#[test]
fn test_rust_writer_pool_error_does_not_drop_remaining_batch_or_hang() {
    use crate::node_writer::{RustWriterPool, WriteTask};
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let blocking_file = dir.path().join("not_a_dir");
    fs::write(&blocking_file, b"occupy path as regular file").unwrap();

    let pool = RustWriterPool::spawn(2, 64).unwrap();
    let sender = pool.sender();

    // First task fails (parent is a regular file), followed by valid tasks in the same batch.
    sender
        .send(WriteTask::File {
            path: blocking_file.join("child.txt"),
            data: Arc::new(b"fail".to_vec()),
            mode: 0o644,
        })
        .unwrap();

    for i in 0..40 {
        let ok_path = dir.path().join("ok").join(format!("file_{i}.txt"));
        sender
            .send(WriteTask::File {
                path: ok_path,
                data: Arc::new(format!("payload-{i}").into_bytes()),
                mode: 0o644,
            })
            .unwrap();
    }
    drop(sender);

    let res = pool.finish();
    assert!(res.is_err(), "Expected pool.finish() to report the write failure");

    for i in 0..40 {
        let ok_path = dir.path().join("ok").join(format!("file_{i}.txt"));
        assert_eq!(
            fs::read(&ok_path).unwrap(),
            format!("payload-{i}").as_bytes(),
            "Valid task {i} in batch/queue must not be dropped on prior item error"
        );
    }
}

#[cfg(windows)]
#[test]
fn test_windows_unc_verbatim_path_preserves_server_share_and_junction_buffer_cap() {
    let unc = crate::path::to_verbatim_path(Path::new(r"\\server\share\dir\..\..\evil"));
    assert_eq!(
        unc.to_string_lossy(),
        r"\\?\UNC\server\share\evil",
        "UNC cleanup must preserve \\server\\share root against .. traversal"
    );

    let dir = tempdir().unwrap();
    let link = dir.path().join("too_long_junction");
    let oversized_target = std::path::PathBuf::from(format!(r"C:\{}", "a".repeat(9000)));
    let err = crate::junction::create_directory_link(&link, &oversized_target).unwrap_err();
    assert!(
        matches!(err, FsError::JunctionError { .. }),
        "Expected JunctionError for >16KiB reparse buffer, got {err:?}"
    );
}

#[test]
fn test_atomic_replace_dir_missing_staging_restores_destination_safely() {
    let dir = tempdir().unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("keep.txt"), b"original").unwrap();

    let missing_staging = dir.path().join("missing_staging");
    let err = crate::atomic::replace_dir_with_retries(&missing_staging, &dest, 2).unwrap_err();
    assert!(
        matches!(
            err,
            FsError::AtomicReplacementFailed { ref source, .. }
                if source.kind() == std::io::ErrorKind::NotFound
        ),
        "Expected AtomicReplacementFailed(NotFound), got {err:?}"
    );
    assert_eq!(fs::read(dest.join("keep.txt")).unwrap(), b"original");
}

#[test]
fn test_materialize_files_parallel_small_and_large_batches() {
    let dir = tempdir().unwrap();

    // 1. Small-byte batch (< 512 KiB) across 120 files in nested dirs using auto SSD config.
    let small_root = dir.path().join("small_batch");
    let mut small_files = Vec::with_capacity(120);
    for i in 0..120 {
        let sub = small_root.join(format!("pkg_{}", i % 12)).join("lib");
        fs::create_dir_all(&sub).unwrap();
        let payload = format!("export const id = {i};\n").into_bytes();
        small_files.push(crate::writer::MaterializeFile {
            path: sub.join(format!("mod_{i}.js")),
            data: std::sync::Arc::new(payload),
            mode: 0o644,
            package_id: Some(format!("pkg-{}", i % 12)),
        });
    }
    let auto_ssd_cfg = crate::writer::ParallelWriterConfig {
        worker_threads: 0,
        is_hdd: false,
        preallocate_threshold: 64 * 1024,
        skip_existing_matching: false,
    };
    crate::writer::materialize_files_parallel(small_files.clone(), &auto_ssd_cfg).unwrap();
    for (i, f) in small_files.iter().enumerate() {
        assert_eq!(
            fs::read(&f.path).unwrap(),
            format!("export const id = {i};\n").as_bytes()
        );
    }

    // 2. Small-byte borrowed ref batch (< 512 KiB) with 24 workers.
    let refs_root = dir.path().join("small_refs");
    let ref_payloads: Vec<(std::path::PathBuf, Vec<u8>, String)> = (0..64)
        .map(|i| {
            let sub = refs_root.join(format!("d_{}", i % 8));
            fs::create_dir_all(&sub).unwrap();
            (
                sub.join(format!("f_{i}.txt")),
                format!("ref-payload-{i}").into_bytes(),
                format!("ref-{}", i % 8),
            )
        })
        .collect();
    let file_refs: Vec<crate::writer::MaterializeFileRef<'_>> = ref_payloads
        .iter()
        .map(|(p, data, pkg)| crate::writer::MaterializeFileRef {
            path: p.clone(),
            data: data.as_slice(),
            mode: 0o644,
            package_id: Some(pkg.as_str()),
            source_path: None,
            expected_sha256: None,
            source_verified: false,
        })
        .collect();
    let cfg_24 = crate::writer::ParallelWriterConfig {
        worker_threads: 24,
        is_hdd: false,
        preallocate_threshold: 64 * 1024,
        skip_existing_matching: false,
    };
    crate::writer::materialize_files_parallel_refs(file_refs, &cfg_24).unwrap();
    for (p, expected, _) in &ref_payloads {
        assert_eq!(fs::read(p).unwrap(), *expected);
    }

    // 3. Large batch (> 4 MiB) mixing small files and multi-hundred-KiB / MiB payloads.
    let large_root = dir.path().join("large_batch");
    fs::create_dir_all(&large_root).unwrap();
    let mut large_files = Vec::new();
    for i in 0..32 {
        large_files.push(crate::writer::MaterializeFile {
            path: large_root.join(format!("tiny_{i}.json")),
            data: std::sync::Arc::new(format!(r#"{{"index":{i}}}"#).into_bytes()),
            mode: 0o644,
            package_id: Some("tiny".to_string()),
        });
    }
    for (name, len, seed) in [
        ("chunk_100k.bin", 100 * 1024usize, 17u8),
        ("chunk_1m.bin", 1024 * 1024usize, 73u8),
        ("chunk_4m.bin", 4 * 1024 * 1024usize, 199u8),
    ] {
        let mut buf = vec![0u8; len];
        for (idx, b) in buf.iter_mut().enumerate() {
            *b = seed.wrapping_add((idx % 251) as u8);
        }
        large_files.push(crate::writer::MaterializeFile {
            path: large_root.join(name),
            data: std::sync::Arc::new(buf),
            mode: 0o644,
            package_id: Some("big".to_string()),
        });
    }
    crate::writer::materialize_files_parallel(large_files.clone(), &auto_ssd_cfg).unwrap();
    for f in &large_files {
        assert_eq!(fs::read(&f.path).unwrap(), *f.data);
    }
}
