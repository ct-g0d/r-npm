use flate2::write::GzEncoder;
use flate2::Compression;
use rnpm_fs::atomic::{recover_atomic_writes, replace_dir_with_retries};
use rnpm_fs::error::FsError;
use rnpm_fs::junction::{create_junction, create_link_or_copy, remove_dir_all_safe};
use rnpm_fs::path::{strip_verbatim_prefix, to_verbatim_path};
use rnpm_fs::tarball::{extract_tar_gz, TarLimits};
use rnpm_fs::writer::{extract_tarball_direct, write_file_fast};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use tar::{Builder, Header};
use tempfile::tempdir;

fn build_tar_gz(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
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

fn build_raw_tar_gz_with_custom_header<F: FnOnce(&mut Header)>(f: F, payload: &[u8]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        let mut header = Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        f(&mut header);
        header.set_cksum();
        builder.append(&header, Cursor::new(payload)).unwrap();
        builder.finish().unwrap();
    }
    gz.finish().unwrap()
}

#[test]
fn test_partial_extraction_cleanup_on_tar_bomb_and_traversal() {
    let root = tempdir().unwrap();

    // Archive with a valid first file followed by a path traversal entry.
    let evil_tgz = build_tar_gz(&[
        ("package/good.js", b"console.log('ok');", 0o644),
        ("package/sub/nested.js", b"export const x = 1;", 0o644),
        ("package/../../escape.txt", b"boom", 0o644),
    ]);

    // 1. Fresh non-existent destination: both extract_tar_gz and extract_tarball_direct remove dest completely
    let fresh_stream = root.path().join("fresh_stream");
    let res1 = extract_tar_gz(Cursor::new(&evil_tgz), &fresh_stream, None);
    assert!(matches!(res1, Err(FsError::PathTraversal { .. })));
    assert!(
        !fresh_stream.exists(),
        "Fresh destination must be removed on failed extract_tar_gz"
    );

    let fresh_direct = root.path().join("fresh_direct");
    let res2 = extract_tarball_direct(Cursor::new(&evil_tgz), &fresh_direct, None, None);
    assert!(matches!(res2, Err(FsError::PathTraversal { .. })));
    assert!(
        !fresh_direct.exists(),
        "Fresh destination must be removed on failed extract_tarball_direct"
    );

    // 2. Pre-existing empty destination: directory remains, but partial files are cleaned up
    let empty_stream = root.path().join("empty_stream");
    fs::create_dir_all(&empty_stream).unwrap();
    let res3 = extract_tar_gz(Cursor::new(&evil_tgz), &empty_stream, None);
    assert!(matches!(res3, Err(FsError::PathTraversal { .. })));
    assert!(empty_stream.is_dir());
    assert_eq!(
        fs::read_dir(&empty_stream).unwrap().count(),
        0,
        "Empty destination must have no leftover partial files on error"
    );

    let empty_direct = root.path().join("empty_direct");
    fs::create_dir_all(&empty_direct).unwrap();
    let res4 = extract_tarball_direct(Cursor::new(&evil_tgz), &empty_direct, None, None);
    assert!(matches!(res4, Err(FsError::PathTraversal { .. })));
    assert!(empty_direct.is_dir());
    assert_eq!(
        fs::read_dir(&empty_direct).unwrap().count(),
        0,
        "Empty destination must have no leftover partial files on direct error"
    );

    // 3. Pre-existing non-empty destination: existing user files are preserved
    let non_empty = root.path().join("non_empty");
    fs::create_dir_all(&non_empty).unwrap();
    fs::write(non_empty.join("keep.txt"), b"preserve-me").unwrap();
    let res5 = extract_tar_gz(Cursor::new(&evil_tgz), &non_empty, None);
    assert!(matches!(res5, Err(FsError::PathTraversal { .. })));
    assert_eq!(
        fs::read(non_empty.join("keep.txt")).unwrap(),
        b"preserve-me"
    );
}

#[test]
fn test_hardlink_target_overwritten_by_symlink_rejected_direct() {
    let root = tempdir().unwrap();
    let dest = root.path().join("dest");

    // Archive:
    // 1. package/a.txt (regular file)
    // 2. package/b.txt (hardlink -> package/a.txt)
    // 3. package/a.txt (overwritten by symlink -> c.txt)
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);

        let mut h1 = Header::new_gnu();
        h1.set_size(5);
        h1.set_mode(0o644);
        h1.set_cksum();
        builder
            .append_data(&mut h1, "package/a.txt", Cursor::new(b"hello"))
            .unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_entry_type(tar::EntryType::Link);
        h2.set_size(0);
        h2.set_mode(0o644);
        h2.set_cksum();
        builder
            .append_link(&mut h2, "package/b.txt", "package/a.txt")
            .unwrap();

        let mut h3 = Header::new_gnu();
        h3.set_entry_type(tar::EntryType::Symlink);
        h3.set_size(0);
        h3.set_mode(0o777);
        h3.set_cksum();
        builder
            .append_link(&mut h3, "package/a.txt", "c.txt")
            .unwrap();

        builder.finish().unwrap();
    }
    let tar_bytes = gz.finish().unwrap();

    let res = extract_tarball_direct(Cursor::new(&tar_bytes), &dest, None, None);
    assert!(
        matches!(res, Err(FsError::EscapingSymlink { .. })),
        "Hardlink whose target is overwritten by a symlink must be rejected, got: {res:?}"
    );
    assert!(
        !dest.exists(),
        "Failed direct extraction must clean up freshly created destination"
    );
}

#[test]
fn test_hardlink_escaping_and_circular_in_direct_and_stream() {
    let root = tempdir().unwrap();

    // Escaping hardlink
    let mut gz_esc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz_esc);
        let mut h = Header::new_gnu();
        h.set_entry_type(tar::EntryType::Link);
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_link(&mut h, "package/hl.js", "../../outside.js")
            .unwrap();
        builder.finish().unwrap();
    }
    let esc_bytes = gz_esc.finish().unwrap();

    let res_s = extract_tar_gz(Cursor::new(&esc_bytes), &root.path().join("esc_s"), None);
    assert!(matches!(res_s, Err(FsError::EscapingSymlink { .. })));

    let res_d = extract_tarball_direct(
        Cursor::new(&esc_bytes),
        &root.path().join("esc_d"),
        None,
        None,
    );
    assert!(matches!(res_d, Err(FsError::EscapingSymlink { .. })));

    // Circular hardlink (self-referencing)
    let mut gz_circ = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz_circ);
        let mut h = Header::new_gnu();
        h.set_entry_type(tar::EntryType::Link);
        h.set_size(0);
        h.set_mode(0o644);
        h.set_cksum();
        builder
            .append_link(&mut h, "package/loop.js", "package/loop.js")
            .unwrap();
        builder.finish().unwrap();
    }
    let circ_bytes = gz_circ.finish().unwrap();

    let res_cs = extract_tar_gz(Cursor::new(&circ_bytes), &root.path().join("circ_s"), None);
    assert!(matches!(res_cs, Err(FsError::CircularHardlink { .. })));

    let res_cd = extract_tarball_direct(
        Cursor::new(&circ_bytes),
        &root.path().join("circ_d"),
        None,
        None,
    );
    assert!(matches!(res_cd, Err(FsError::CircularHardlink { .. })));
}

#[test]
fn test_malformed_headers_non_utf8_and_incremental_tar_bomb() {
    let root = tempdir().unwrap();

    // 1. Corrupt / truncated gzip stream -> clean Err, no panic
    let truncated = vec![0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad];
    assert!(extract_tar_gz(Cursor::new(&truncated), &root.path().join("trunc_s"), None).is_err());
    assert!(extract_tarball_direct(
        Cursor::new(&truncated),
        &root.path().join("trunc_d"),
        None,
        None
    )
    .is_err());

    // 2. Non-UTF-8 path bytes in raw tar header
    let bad_utf8_path = build_raw_tar_gz_with_custom_header(
        |h| {
            let raw = b"package/bad_\xff\xfe.txt";
            h.as_mut_bytes()[..raw.len()].copy_from_slice(raw);
        },
        b"hi",
    );
    let r_utf8_s = extract_tar_gz(
        Cursor::new(&bad_utf8_path),
        &root.path().join("utf8_s"),
        None,
    );
    assert!(
        matches!(r_utf8_s, Err(FsError::InvalidUtf8Path { .. })),
        "Expected InvalidUtf8Path from extract_tar_gz, got: {r_utf8_s:?}"
    );
    let r_utf8_d = extract_tarball_direct(
        Cursor::new(&bad_utf8_path),
        &root.path().join("utf8_d"),
        None,
        None,
    );
    assert!(
        matches!(r_utf8_d, Err(FsError::InvalidUtf8Path { .. })),
        "Expected InvalidUtf8Path from extract_tarball_direct, got: {r_utf8_d:?}"
    );

    // 3. Non-UTF-8 link_name bytes in raw tar header
    let bad_utf8_link = build_raw_tar_gz_with_custom_header(
        |h| {
            h.set_entry_type(tar::EntryType::Symlink);
            let name = b"package/sym";
            h.as_mut_bytes()[..name.len()].copy_from_slice(name);
            let link = b"bad_\xff\xfe_target";
            h.as_mut_bytes()[157..157 + link.len()].copy_from_slice(link);
        },
        b"",
    );
    let r_link_s = extract_tar_gz(
        Cursor::new(&bad_utf8_link),
        &root.path().join("link_utf8_s"),
        None,
    );
    assert!(
        matches!(r_link_s, Err(FsError::InvalidUtf8Path { .. })),
        "Expected InvalidUtf8Path for non-UTF-8 link_name in extract_tar_gz, got: {r_link_s:?}"
    );
    let r_link_d = extract_tarball_direct(
        Cursor::new(&bad_utf8_link),
        &root.path().join("link_utf8_d"),
        None,
        None,
    );
    assert!(
        matches!(r_link_d, Err(FsError::InvalidUtf8Path { .. })),
        "Expected InvalidUtf8Path for non-UTF-8 link_name in extract_tarball_direct, got: {r_link_d:?}"
    );

    // 4. Incremental tar-bomb compression ratio rejection (> 256 KiB zero payload) in extract_tarball_direct
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let bomb_tgz = build_tar_gz(&[("package/zeros.bin", &zeros, 0o644)]);
    let limits = TarLimits {
        max_compression_ratio: 50.0,
        ..TarLimits::default()
    };
    let bomb_dest = root.path().join("bomb_direct");
    let r_bomb = extract_tarball_direct(Cursor::new(&bomb_tgz), &bomb_dest, Some(limits), None);
    assert!(
        matches!(
            r_bomb,
            Err(FsError::TarBombLimitExceeded { ref limit_type, .. }) if limit_type == "compression ratio"
        ),
        "Expected incremental compression ratio rejection, got: {r_bomb:?}"
    );
    assert!(
        !bomb_dest.exists(),
        "Tar bomb rejection must clean up freshly created destination"
    );
}

#[test]
fn test_strip_verbatim_prefix_lossless_and_edge_cases() {
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\C:\Users\test")),
        PathBuf::from(r"C:\Users\test")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\file.txt")),
        PathBuf::from(r"\\server\share\file.txt")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\??\D:\root")),
        PathBuf::from(r"D:\root")
    );
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\??\UNC\srv\sh\sub")),
        PathBuf::from(r"\\srv\sh\sub")
    );

    // Lossless non-UTF-8 handling
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        // `\\?\C:\` followed by an unpaired UTF-16 surrogate 0xD800
        let mut wide: Vec<u16> = r"\\?\C:\dir\".encode_utf16().collect();
        wide.push(0xD800);
        let path = PathBuf::from(OsString::from_wide(&wide));
        let stripped = strip_verbatim_prefix(&path);
        let stripped_wide: Vec<u16> = stripped.as_os_str().encode_wide().collect();
        let mut expected: Vec<u16> = r"C:\dir\".encode_utf16().collect();
        expected.push(0xD800);
        assert_eq!(stripped_wide, expected);
    }

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let raw = b"\\\\?\\dir/\xff\xfe";
        let path = Path::new(OsStr::from_bytes(raw));
        let stripped = strip_verbatim_prefix(path);
        assert_eq!(stripped.as_os_str().as_bytes(), b"dir/\xff\xfe");
    }
}

#[test]
fn test_readonly_link_and_atomic_recovery_long_paths() {
    let root = tempdir().unwrap();

    // 1. write_file_fast overwrites a read-only file cleanly
    let ro_target = root.path().join("ro_overwrite.txt");
    write_file_fast(&ro_target, b"initial", 0o644, 1024).unwrap();
    let mut perms = fs::metadata(&ro_target).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_target, perms).unwrap();

    write_file_fast(&ro_target, b"updated", 0o644, 1024).unwrap();
    assert_eq!(fs::read(&ro_target).unwrap(), b"updated");

    // 2. create_link_or_copy replacing a read-only hardlink preserves source read-only on Windows
    let src_file = root.path().join("cas_source.txt");
    let link_file = root.path().join("linked_copy.txt");
    let new_target = root.path().join("new_target.txt");
    fs::write(&src_file, b"source-data").unwrap();
    fs::write(&new_target, b"new-data").unwrap();
    create_link_or_copy(&link_file, &src_file).unwrap();
    #[cfg(windows)]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut p = fs::metadata(&src_file).unwrap().permissions();
        p.set_readonly(true);
        fs::set_permissions(&src_file, p).unwrap();
        create_link_or_copy(&link_file, &new_target).unwrap();
        assert!(
            fs::metadata(&src_file).unwrap().permissions().readonly(),
            "Replacing a read-only hardlink must preserve shared source read-only attribute"
        );
        let mut p2 = fs::metadata(&src_file).unwrap().permissions();
        p2.set_readonly(false);
        fs::set_permissions(&src_file, p2).unwrap();
    }
    #[cfg(not(windows))]
    {
        create_link_or_copy(&link_file, &new_target).unwrap();
    }
    assert_eq!(fs::read(&link_file).unwrap(), b"new-data");

    // 3. recover_atomic_writes on a deep >260-char path
    let mut deep_parent = root.path().to_path_buf();
    for i in 0..10 {
        deep_parent.push(format!("deep_recovery_segment_level_{i}_padding"));
    }
    let deep_v = to_verbatim_path(&deep_parent);
    fs::create_dir_all(deep_v.join(".rnpm-staging-aborted")).unwrap();
    fs::write(deep_v.join(".rnpm-staging-aborted").join("tmp.js"), b"x").unwrap();
    fs::create_dir_all(deep_v.join(".rnpm-trash-aborted")).unwrap();

    // Also test replace_dir_with_retries with a read-only staging directory
    let staging = deep_parent.join("ro_staging");
    let dest = deep_parent.join("final_pkg");
    fs::create_dir_all(to_verbatim_path(&staging)).unwrap();
    write_file_fast(&staging.join("index.js"), b"ok", 0o644, 1024).unwrap();
    #[cfg(windows)]
    {
        let mut sp = fs::metadata(to_verbatim_path(&staging))
            .unwrap()
            .permissions();
        sp.set_readonly(true);
        fs::set_permissions(to_verbatim_path(&staging), sp).unwrap();
    }
    replace_dir_with_retries(&staging, &dest, 5).unwrap();
    assert_eq!(
        fs::read(to_verbatim_path(&dest.join("index.js"))).unwrap(),
        b"ok"
    );

    recover_atomic_writes(&deep_parent);
    assert!(!deep_v.join(".rnpm-staging-aborted").exists());
    assert!(!deep_v.join(".rnpm-trash-aborted").exists());

    // 4. Junction + read-only cleanup via remove_dir_all_safe
    let ext = root.path().join("external_keep");
    fs::create_dir_all(&ext).unwrap();
    fs::write(ext.join("safe.txt"), b"untouched").unwrap();
    let junc = deep_parent.join("ext_link");
    create_junction(&junc, &ext).unwrap();

    remove_dir_all_safe(&deep_parent).unwrap();
    assert!(!deep_v.exists());
    assert_eq!(fs::read(ext.join("safe.txt")).unwrap(), b"untouched");
}
