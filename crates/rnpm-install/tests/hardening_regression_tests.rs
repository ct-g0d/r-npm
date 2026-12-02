#![allow(clippy::field_reassign_with_default)]

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use data_encoding::BASE64;
use flate2::write::GzEncoder;
use flate2::Compression;
use rnpm_install::trash::{
    cleanup_leftover_store_staging, fast_trash_delete, fast_trash_wipe_dir,
    wait_all_trash_deletions,
};
use rnpm_install::{InstallOptions, InstallStrategy, Installer};
use rnpm_lockfile::LockfileV3;
use sha2::{Digest, Sha512};
use tar::{Builder, Header};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone)]
enum MockRoute {
    Json(Vec<u8>),
    Tarball(Vec<u8>),
    NotFound,
}

async fn start_mock_registry(
    routes: Arc<Mutex<HashMap<String, MockRoute>>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let raw_path = req
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let path = raw_path.split('?').next().unwrap_or(raw_path).to_string();

                let route = routes
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or(MockRoute::NotFound);

                let (status, content_type, body) = match route {
                    MockRoute::Json(b) => ("200 OK", "application/json", b),
                    MockRoute::Tarball(b) => ("200 OK", "application/octet-stream", b),
                    MockRoute::NotFound => ("404 Not Found", "text/plain", b"not found".to_vec()),
                };

                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(header.as_bytes()).await;
                let _ = socket.write_all(&body).await;
            });
        }
    });
    (base_url, handle)
}

fn build_tarball(files: &[(&str, &[u8], u32)]) -> (Vec<u8>, String) {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = Builder::new(&mut gz);
        for &(rel_path, content, mode) in files {
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/{rel_path}"), content)
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let bytes = gz.finish().unwrap();
    let digest = Sha512::digest(&bytes);
    let integrity = format!("sha512-{}", BASE64.encode(&digest));
    (bytes, integrity)
}

type MockVersionSpec<'a> = (&'a str, &'a str, Option<(&'a str, &'a str)>);

fn packument_bytes(
    name: &str,
    base_url: &str,
    versions: &[MockVersionSpec<'_>],
) -> Vec<u8> {
    let mut ver_map = serde_json::Map::new();
    let mut latest = "";
    for &(ver, integrity, bin_opt) in versions {
        latest = ver;
        let mut ver_obj = serde_json::json!({
            "name": name,
            "version": ver,
            "dist": {
                "tarball": format!("{base_url}/{name}/-/{name}-{ver}.tgz"),
                "integrity": integrity
            }
        });
        if let Some((bin_name, bin_rel)) = bin_opt {
            ver_obj
                .as_object_mut()
                .unwrap()
                .insert("bin".to_string(), serde_json::json!({ bin_name: bin_rel }));
        }
        ver_map.insert(ver.to_string(), ver_obj);
    }
    let doc = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": latest },
        "versions": ver_map
    });
    serde_json::to_vec(&doc).unwrap()
}

fn base_options(project_dir: &std::path::Path, cache_dir: &std::path::Path, reg: &str) -> InstallOptions {
    InstallOptions {
        project_dir: project_dir.to_path_buf(),
        cache_dir: Some(cache_dir.to_path_buf()),
        registry_url: Some(reg.to_string()),
        ignore_scripts: true,
        silent: true,
        audit: false,
        fund: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn test_deferred_removal_safety_on_failed_fetch_and_sri_in_install_internal() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&project_dir).unwrap();

    let routes = Arc::new(Mutex::new(HashMap::new()));
    let (base_url, server_handle) = start_mock_registry(Arc::clone(&routes)).await;

    let kept_v1_pkg = br#"{"name":"kept-dep","version":"1.0.0"}"#;
    let (kept_v1_tgz, kept_v1_sri) =
        build_tarball(&[("package.json", kept_v1_pkg, 0o644), ("old.txt", b"keep-v1", 0o644)]);
    let removed_v1_pkg = br#"{"name":"removed-dep","version":"1.0.0"}"#;
    let (removed_v1_tgz, removed_v1_sri) =
        build_tarball(&[("package.json", removed_v1_pkg, 0o644)]);

    let kept_v2_pkg = br#"{"name":"kept-dep","version":"2.0.0"}"#;
    let (kept_v2_tgz, kept_v2_sri) =
        build_tarball(&[("package.json", kept_v2_pkg, 0o644)]);

    {
        let mut map = routes.lock().unwrap();
        map.insert(
            "/kept-dep".to_string(),
            MockRoute::Json(packument_bytes(
                "kept-dep",
                &base_url,
                &[("1.0.0", &kept_v1_sri, None)],
            )),
        );
        map.insert(
            "/kept-dep/-/kept-dep-1.0.0.tgz".to_string(),
            MockRoute::Tarball(kept_v1_tgz),
        );
        map.insert(
            "/removed-dep".to_string(),
            MockRoute::Json(packument_bytes(
                "removed-dep",
                &base_url,
                &[("1.0.0", &removed_v1_sri, None)],
            )),
        );
        map.insert(
            "/removed-dep/-/removed-dep-1.0.0.tgz".to_string(),
            MockRoute::Tarball(removed_v1_tgz),
        );
    }

    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"kept-dep":"^1.0.0","removed-dep":"^1.0.0"}}"#,
    )
    .unwrap();

    let mut installer = Installer::new(base_options(&project_dir, &cache_dir, &base_url)).unwrap();
    installer.install().await.unwrap();
    wait_all_trash_deletions();

    assert!(project_dir.join("node_modules/kept-dep/old.txt").is_file());
    assert!(project_dir.join("node_modules/removed-dep/package.json").is_file());

    // 1) Update manifest removing `removed-dep` and bumping `kept-dep` to 2.0.0 whose tarball 404s.
    {
        let mut map = routes.lock().unwrap();
        map.insert(
            "/kept-dep".to_string(),
            MockRoute::Json(packument_bytes(
                "kept-dep",
                &base_url,
                &[("1.0.0", &kept_v1_sri, None), ("2.0.0", &kept_v2_sri, None)],
            )),
        );
        // Intentionally omit /kept-dep/-/kept-dep-2.0.0.tgz so fetch fails with 404.
    }
    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"app","version":"1.0.0","dependencies":{"kept-dep":"^2.0.0"}}"#,
    )
    .unwrap();

    let mut installer_404 =
        Installer::new(base_options(&project_dir, &cache_dir, &base_url)).unwrap();
    let res_404 = installer_404.install().await;
    assert!(res_404.is_err(), "install must fail on 404 tarball");
    assert!(
        project_dir.join("node_modules/removed-dep/package.json").is_file(),
        "removed-dep must remain intact on disk when replacement tarball fails with 404"
    );
    assert!(
        project_dir.join("node_modules/kept-dep/old.txt").is_file(),
        "kept-dep old.txt must remain intact when replacement tarball fails with 404"
    );

    // 2) Corrupt tarball bytes triggering SRI verification failure must also preserve live packages.
    {
        let mut map = routes.lock().unwrap();
        let mut bad_tgz = kept_v2_tgz.clone();
        bad_tgz[0] ^= 0xff;
        map.insert(
            "/kept-dep/-/kept-dep-2.0.0.tgz".to_string(),
            MockRoute::Tarball(bad_tgz),
        );
    }
    let mut installer_sri =
        Installer::new(base_options(&project_dir, &cache_dir, &base_url)).unwrap();
    let res_sri = installer_sri.install().await;
    assert!(res_sri.is_err(), "install must fail on SRI mismatch");
    assert!(
        project_dir.join("node_modules/removed-dep/package.json").is_file(),
        "removed-dep must remain intact on disk when replacement tarball fails SRI check"
    );
    assert!(
        project_dir.join("node_modules/kept-dep/old.txt").is_file(),
        "kept-dep old.txt must remain intact when replacement tarball fails SRI check"
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_deferred_removal_safety_in_reify_isolated() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&project_dir).unwrap();

    let routes = Arc::new(Mutex::new(HashMap::new()));
    let (base_url, server_handle) = start_mock_registry(Arc::clone(&routes)).await;

    let (old_tgz, old_sri) =
        build_tarball(&[(
            "package.json",
            br#"{"name":"keep-isolated","version":"1.0.0"}"#,
            0o644,
        )]);
    let (_, missing_sri) =
        build_tarball(&[(
            "package.json",
            br#"{"name":"missing-isolated","version":"1.0.0"}"#,
            0o644,
        )]);

    {
        let mut map = routes.lock().unwrap();
        map.insert(
            "/keep-isolated".to_string(),
            MockRoute::Json(packument_bytes(
                "keep-isolated",
                &base_url,
                &[("1.0.0", &old_sri, None)],
            )),
        );
        map.insert(
            "/keep-isolated/-/keep-isolated-1.0.0.tgz".to_string(),
            MockRoute::Tarball(old_tgz),
        );
        map.insert(
            "/missing-isolated".to_string(),
            MockRoute::Json(packument_bytes(
                "missing-isolated",
                &base_url,
                &[("1.0.0", &missing_sri, None)],
            )),
        );
    }

    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"iso-app","version":"1.0.0","dependencies":{"keep-isolated":"^1.0.0"}}"#,
    )
    .unwrap();

    let mut opts = base_options(&project_dir, &cache_dir, &base_url);
    opts.install_strategy = InstallStrategy::Linked;
    let mut installer = Installer::new(opts).unwrap();
    installer.install().await.unwrap();
    assert!(project_dir.join("node_modules/keep-isolated/package.json").is_file());

    // Switch to `missing-isolated` whose tarball 404s; `keep-isolated` must survive rollback.
    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"iso-app","version":"1.0.0","dependencies":{"missing-isolated":"^1.0.0"}}"#,
    )
    .unwrap();
    let mut opts2 = base_options(&project_dir, &cache_dir, &base_url);
    opts2.install_strategy = InstallStrategy::Linked;
    let mut installer2 = Installer::new(opts2).unwrap();
    let res = installer2.install().await;
    assert!(res.is_err(), "isolated install must fail when store fetch fails");
    assert!(
        project_dir.join("node_modules/keep-isolated/package.json").is_file(),
        "existing isolated node_modules entry must stay intact when replacement store fetch fails"
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_run_ci_propagates_hidden_lockfile_write_error() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    let pkg_src = tmp.path().join("local-pkg");
    fs::create_dir_all(&project_dir).unwrap();
    fs::create_dir_all(&pkg_src).unwrap();
    fs::write(
        pkg_src.join("package.json"),
        r#"{"name":"local-dep","version":"1.0.0"}"#,
    )
    .unwrap();
    let (tgz, _) = build_tarball(&[(
        "package.json",
        br#"{"name":"local-dep","version":"1.0.0"}"#,
        0o644,
    )]);
    let tgz_path = tmp.path().join("local-dep-1.0.0.tgz");
    fs::write(&tgz_path, tgz).unwrap();

    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"ci-hidden-err","version":"1.0.0","dependencies":{"local-dep":"file:../local-dep-1.0.0.tgz"}}"#,
    )
    .unwrap();

    let mut opts = base_options(&project_dir, &cache_dir, "https://registry.npmjs.org/");
    opts.offline = true;
    let mut installer = Installer::new(opts.clone()).unwrap();
    installer.install().await.unwrap();
    wait_all_trash_deletions();

    // Block `node_modules/.package-lock.json` with a directory so incremental lockfile fast path
    // attempts to update the hidden lockfile and fails instead of silently ignoring write errors.
    let hidden = project_dir.join("node_modules/.package-lock.json");
    fs::remove_file(&hidden).unwrap();
    fs::create_dir_all(hidden.join("blocker")).unwrap();

    let mut installer2 = Installer::new(opts).unwrap();
    let res = installer2.install().await;
    assert!(
        res.is_err(),
        "incremental ci/reify must propagate hidden lockfile write errors"
    );
}

#[test]
fn test_broken_junction_and_store_staging_cleanup() {
    let tmp = tempdir().unwrap();
    let root = tmp.path();
    let nm = root.join("node_modules");
    fs::create_dir_all(&nm).unwrap();

    // Dangling junction pointing to a deleted target.
    let vanished_target = root.join("vanished");
    fs::create_dir_all(&vanished_target).unwrap();
    let dangling_pkg = nm.join("dangling-pkg");
    rnpm_fs::create_junction(&dangling_pkg, &vanished_target).unwrap();
    fs::remove_dir(&vanished_target).unwrap();
    assert!(
        fs::symlink_metadata(&dangling_pkg).is_ok(),
        "dangling junction metadata must exist before cleanup"
    );

    fast_trash_delete(&dangling_pkg, &nm).unwrap();
    assert!(
        fs::symlink_metadata(&dangling_pkg).is_err(),
        "fast_trash_delete must unlink dangling junctions"
    );

    // Dangling junction as root of fast_trash_wipe_dir.
    let vanished_nm = root.join("vanished-nm");
    fs::create_dir_all(&vanished_nm).unwrap();
    rnpm_fs::create_junction(&dangling_pkg, &vanished_nm).unwrap();
    fs::remove_dir(&vanished_nm).unwrap();
    fast_trash_wipe_dir(&dangling_pkg).unwrap();
    assert!(
        fs::symlink_metadata(&dangling_pkg).is_err(),
        "fast_trash_wipe_dir must unlink dangling junctions"
    );

    // Store staging leftovers (.pkg.tmp-*) cleaned while preserving real store folders.
    let store = nm.join(".store");
    let tmp1 = store.join(".foo@1.0.0.tmp-123");
    let tmp2 = store.join("@scope/.bar@1.0.0.tmp-456");
    let valid = store.join("valid@1.0.0/node_modules/valid");
    fs::create_dir_all(&tmp1).unwrap();
    fs::create_dir_all(&tmp2).unwrap();
    fs::create_dir_all(&valid).unwrap();
    fs::write(tmp1.join("partial"), b"partial").unwrap();
    fs::write(tmp2.join("partial"), b"partial").unwrap();
    fs::write(valid.join("package.json"), b"{}").unwrap();

    cleanup_leftover_store_staging(&store);
    assert!(!tmp1.exists(), "top-level .store staging temp must be removed");
    assert!(!tmp2.exists(), "scoped .store staging temp must be removed");
    assert!(
        valid.join("package.json").is_file(),
        "valid store package must be preserved"
    );
}

#[tokio::test]
async fn test_partial_warm_pack_store_and_corrupt_pack_fallback_install() {
    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&project_dir).unwrap();

    let routes = Arc::new(Mutex::new(HashMap::new()));
    let (base_url, server_handle) = start_mock_registry(Arc::clone(&routes)).await;

    let (warm_tgz, warm_sri) = build_tarball(&[
        (
            "package.json",
            br#"{"name":"warm-bin","version":"1.0.0","bin":{"warm-cli":"bin/cli.js"}}"#,
            0o644,
        ),
        (
            "bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log('warm');\n",
            0o755,
        ),
    ]);
    let (miss_tgz, miss_sri) = build_tarball(&[(
        "package.json",
        br#"{"name":"missing-pack","version":"1.0.0"}"#,
        0o644,
    )]);
    let (corrupt_tgz, corrupt_sri) = build_tarball(&[(
        "package.json",
        br#"{"name":"corrupt-pack","version":"1.0.0"}"#,
        0o644,
    )]);

    {
        let mut map = routes.lock().unwrap();
        map.insert(
            "/warm-bin".to_string(),
            MockRoute::Json(packument_bytes(
                "warm-bin",
                &base_url,
                &[("1.0.0", &warm_sri, Some(("warm-cli", "bin/cli.js")))],
            )),
        );
        map.insert(
            "/warm-bin/-/warm-bin-1.0.0.tgz".to_string(),
            MockRoute::Tarball(warm_tgz),
        );
        map.insert(
            "/missing-pack".to_string(),
            MockRoute::Json(packument_bytes(
                "missing-pack",
                &base_url,
                &[("1.0.0", &miss_sri, None)],
            )),
        );
        map.insert(
            "/missing-pack/-/missing-pack-1.0.0.tgz".to_string(),
            MockRoute::Tarball(miss_tgz),
        );
        map.insert(
            "/corrupt-pack".to_string(),
            MockRoute::Json(packument_bytes(
                "corrupt-pack",
                &base_url,
                &[("1.0.0", &corrupt_sri, None)],
            )),
        );
        map.insert(
            "/corrupt-pack/-/corrupt-pack-1.0.0.tgz".to_string(),
            MockRoute::Tarball(corrupt_tgz),
        );
    }

    fs::write(
        project_dir.join("package.json"),
        r#"{"name":"partial-warm","version":"1.0.0","dependencies":{"warm-bin":"^1.0.0","missing-pack":"^1.0.0","corrupt-pack":"^1.0.0"}}"#,
    )
    .unwrap();

    let store_dir = tmp.path().join("store-v1");
    // 1. Cold install populates PackStore and cache.
    let mut opts = base_options(&project_dir, &cache_dir, &base_url);
    opts.store_dir = Some(store_dir.clone());
    let mut installer1 = Installer::new(opts.clone()).unwrap();
    installer1.install().await.unwrap();
    wait_all_trash_deletions();

    // Wait briefly or drop/flush any background pack tasks (install awaits pack_res before return).
    // 2. Purge `missing-pack` and corrupt `corrupt-pack` in PackStore, then remove lockfile & node_modules
    // so the next `install()` enters the solver + partial warm PackStore path.
    installer1.pack_store().purge(&miss_sri).unwrap();
    let mut corrupted_any = false;
    let mut stack = vec![store_dir];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file()
                    && fs::read(&p)
                        .is_ok_and(|b| b.windows(b"corrupt-pack".len()).any(|w| w == b"corrupt-pack"))
                {
                    fs::write(&p, b"corrupt-pack-payload").unwrap();
                    corrupted_any = true;
                }
            }
        }
    }
    assert!(
        corrupted_any,
        "must locate and corrupt corrupt-pack file in PackStore"
    );
    fs::remove_dir_all(project_dir.join("node_modules")).unwrap();
    let _ = fs::remove_file(project_dir.join("package-lock.json"));

    opts.force = false;
    let mut installer2 = Installer::new(opts).unwrap();
    let summary = installer2.install().await.unwrap();
    assert!(summary.packages_installed >= 3);
    assert!(project_dir.join("node_modules/warm-bin/bin/cli.js").is_file());
    assert!(project_dir.join("node_modules/missing-pack/package.json").is_file());
    assert!(project_dir.join("node_modules/corrupt-pack/package.json").is_file());

    #[cfg(windows)]
    assert!(
        project_dir.join("node_modules/.bin/warm-cli.cmd").is_file(),
        "warm-bin CLI shim must be linked via in-memory bin headers"
    );
    #[cfg(not(windows))]
    assert!(
        project_dir.join("node_modules/.bin/warm-cli").is_file(),
        "warm-bin CLI shim must be linked via in-memory bin headers"
    );

    let hidden = LockfileV3::load_hidden(&project_dir).unwrap();
    assert!(hidden.packages.contains_key("node_modules/warm-bin"));
    assert!(hidden.packages.contains_key("node_modules/missing-pack"));
    assert!(hidden.packages.contains_key("node_modules/corrupt-pack"));

    server_handle.abort();
}
