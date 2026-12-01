use rnpm_core::Manifest;
use rnpm_install::{InstallOptions, Installer, ReifyChange};
use rnpm_lockfile::LockfileV3;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockInstallServer {
    addr: SocketAddr,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MockInstallServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &str) -> (u16, Vec<(&'static str, String)>, Vec<u8>)
            + Send
            + Sync
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let handler = Arc::new(handler);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut socket, _)) = accept_res else { break; };
                        let handler = Arc::clone(&handler);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 8192];
                            let n = socket.read(&mut buf).await.unwrap_or(0);
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req.lines().next().unwrap_or("");
                            let mut parts = first_line.split_whitespace();
                            let method = parts.next().unwrap_or("GET");
                            let path = parts.next().unwrap_or("/");

                            // Extract accept header
                            let mut accept_hdr = "";
                            for line in req.lines() {
                                if let Some(stripped) = line.strip_prefix("accept: ") {
                                    accept_hdr = stripped.trim();
                                    break;
                                } else if let Some(stripped) = line.strip_prefix("Accept: ") {
                                    accept_hdr = stripped.trim();
                                    break;
                                }
                            }

                            let (status, headers, body) = handler(method, path, accept_hdr);
                            let status_text = match status {
                                200 => "OK",
                                304 => "Not Modified",
                                404 => "Not Found",
                                _ => "Custom",
                            };

                            let mut resp = format!(
                                "HTTP/1.1 {status} {status_text}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                body.len()
                            );
                            for (k, v) in headers {
                                resp.push_str(&format!("{k}: {v}\r\n"));
                            }
                            resp.push_str("\r\n");

                            let _ = socket.write_all(resp.as_bytes()).await;
                            let _ = socket.write_all(&body).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            _shutdown: tx,
        }
    }
}

#[test]
fn test_manifest_from_file_readonly_in_pipeline() {
    let tmp = tempdir().unwrap();
    let pkg_json = tmp.path().join("package.json");
    let content = r#"{
        "name": "perf-test-app",
        "version": "1.2.3",
        "dependencies": {
            "foo": "^1.0.0"
        },
        "scripts": {
            "test": "echo test"
        },
        "bin": {
            "perf-cli": "./bin/perf.js"
        }
    }"#;
    std::fs::write(&pkg_json, content).unwrap();

    let manifest = Manifest::from_file_readonly(&pkg_json).expect("failed to parse readonly");
    assert_eq!(manifest.name.as_deref(), Some("perf-test-app"));
    assert_eq!(manifest.version.as_deref(), Some("1.2.3"));
    assert!(manifest.dependencies.contains_key("foo"));
    assert!(manifest.scripts.contains_key("test"));
    assert_eq!(manifest.bin_entries().len(), 1);
    // Verified: readonly does not build raw_json DOM
    assert!(manifest.raw_json.is_none());
}

#[test]
fn test_lockfile_from_json_str_readonly_in_pipeline() {
    let lockfile_json = r#"{
        "name": "perf-test-app",
        "version": "1.2.3",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": {
                "name": "perf-test-app",
                "version": "1.2.3",
                "dependencies": {
                    "foo": "^1.0.0"
                }
            },
            "node_modules/foo": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz",
                "integrity": "sha512-testintegrity"
            }
        }
    }"#;

    let lockfile = LockfileV3::from_json_str_readonly(lockfile_json).expect("failed to parse readonly");
    assert_eq!(lockfile.lockfile_version, 3);
    assert_eq!(lockfile.packages.len(), 2);
    let foo = lockfile.packages.get("node_modules/foo").unwrap();
    assert_eq!(foo.version.as_deref(), Some("1.0.0"));
    assert_eq!(foo.resolved.as_deref(), Some("https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"));
}

#[tokio::test]
async fn test_full_metadata_accept_header_sent_on_ideal_tree_packument_fetch() {
    let saw_full_accept = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_full_accept);

    let server = MockInstallServer::start(move |_method, path, accept| {
        if path.contains("test-pkg") {
            if accept.contains("application/json")
                && !accept.contains("application/vnd.npm.install-v1+json")
            {
                saw_flag.store(true, Ordering::SeqCst);
            }
            let packument = r#"{
                "name": "test-pkg",
                "dist-tags": { "latest": "1.0.0" },
                "time": { "1.0.0": "2024-01-01T00:00:00.000Z" },
                "versions": {
                    "1.0.0": {
                        "name": "test-pkg",
                        "version": "1.0.0",
                        "license": "MIT",
                        "dist": {
                            "tarball": "http://127.0.0.1/test-pkg-1.0.0.tgz",
                            "shasum": "0000000000000000000000000000000000000000"
                        }
                    }
                }
            }"#;
            (
                200,
                vec![("Content-Type", "application/json".to_string())],
                packument.as_bytes().to_vec(),
            )
        } else {
            (404, vec![], b"not found".to_vec())
        }
    })
    .await;

    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().to_path_buf();
    std::fs::write(
        project_dir.join("package.json"),
        r#"{"name":"test","dependencies":{"test-pkg":"^1.0.0"}}"#,
    )
    .unwrap();

    let opts = InstallOptions {
        project_dir,
        registry_url: Some(format!("http://127.0.0.1:{}", server.addr.port())),
        dry_run: true,
        ..Default::default()
    };

    let mut installer = Installer::new(opts).unwrap();
    let _ = installer.run().await;

    assert!(
        saw_full_accept.load(Ordering::SeqCst),
        "Expected full application/json Accept header (matching npm 11.20.0 buildIdealTree fullMetadata: true) so license/libc/workspaces/time metadata is preserved"
    );
}

fn build_test_tgz(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Cursor;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        for &(rel_path, content, mode) in entries {
            let full_path = format!("package/{rel_path}");
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            builder
                .append_data(&mut header, full_path, Cursor::new(content))
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    gz.finish().expect("finish gzip")
}

fn ssri_sha512(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha512};
    let mut hasher = Sha512::new();
    hasher.update(bytes);
    format!(
        "sha512-{}",
        data_encoding::BASE64.encode(&hasher.finalize())
    )
}

#[tokio::test]
async fn test_warm_install_fresh_dir_symlink_and_populated_parity() {
    use std::sync::atomic::AtomicUsize;

    let bin_tool_tgz = build_test_tgz(&[
        (
            "package.json",
            br#"{"name":"bin-tool","version":"1.0.0","bin":{"bin-tool":"bin/cli.js"},"dependencies":{"leaf-dep":"^1.0.0"}}"#,
            0o644,
        ),
        (
            "bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log('bin-tool');\n",
            0o755,
        ),
        (
            "lib/sub/helper.js",
            b"module.exports = 'helper-ok';\n",
            0o644,
        ),
    ]);
    let leaf_dep_tgz = build_test_tgz(&[
        (
            "package.json",
            br#"{"name":"leaf-dep","version":"1.0.0"}"#,
            0o644,
        ),
        ("index.js", b"module.exports = 'leaf-ok';\n", 0o644),
    ]);
    let bin_tool_integrity = ssri_sha512(&bin_tool_tgz);
    let leaf_dep_integrity = ssri_sha512(&leaf_dep_tgz);

    let tarball_requests = Arc::new(AtomicUsize::new(0));
    let req_counter = Arc::clone(&tarball_requests);
    let bin_tool_clone = bin_tool_tgz.clone();
    let leaf_dep_clone = leaf_dep_tgz.clone();

    let server = MockInstallServer::start(move |_method, path, _accept| {
        if path.ends_with("/bin-tool-1.0.0.tgz") {
            req_counter.fetch_add(1, Ordering::SeqCst);
            (200, vec![], bin_tool_clone.clone())
        } else if path.ends_with("/leaf-dep-1.0.0.tgz") {
            req_counter.fetch_add(1, Ordering::SeqCst);
            (200, vec![], leaf_dep_clone.clone())
        } else {
            (404, vec![], b"not found".to_vec())
        }
    })
    .await;

    let base_url = format!("http://127.0.0.1:{}", server.addr.port());
    let lock_json = serde_json::json!({
        "name": "warm-parity-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": true,
        "packages": {
            "": {
                "name": "warm-parity-app",
                "version": "1.0.0",
                "dependencies": {
                    "bin-tool": "^1.0.0"
                }
            },
            "node_modules/bin-tool": {
                "version": "1.0.0",
                "resolved": format!("{base_url}/bin-tool/-/bin-tool-1.0.0.tgz"),
                "integrity": bin_tool_integrity,
                "bin": {
                    "bin-tool": "bin/cli.js"
                },
                "dependencies": {
                    "leaf-dep": "^1.0.0"
                }
            },
            "node_modules/leaf-dep": {
                "version": "1.0.0",
                "resolved": format!("{base_url}/leaf-dep/-/leaf-dep-1.0.0.tgz"),
                "integrity": leaf_dep_integrity
            }
        }
    });
    let pkg_json = serde_json::json!({
        "name": "warm-parity-app",
        "version": "1.0.0",
        "dependencies": {
            "bin-tool": "^1.0.0"
        }
    });

    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    let store_dir = tmp.path().join("store");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("package.json"),
        serde_json::to_string_pretty(&pkg_json).unwrap(),
    )
    .unwrap();
    let lock_text = serde_json::to_string_pretty(&lock_json).unwrap();
    std::fs::write(project_dir.join("package-lock.json"), &lock_text).unwrap();

    let make_opts = || InstallOptions {
        project_dir: project_dir.clone(),
        cache_dir: Some(cache_dir.clone()),
        store_dir: Some(store_dir.clone()),
        registry_url: Some(base_url.clone()),
        ignore_scripts: true,
        ..Default::default()
    };

    // 1. Seed pack store via `ci` and capture reference node_modules + .bin outputs.
    let mut ci_installer = Installer::new(make_opts()).unwrap();
    let ci_summary = ci_installer.run_ci().await.expect("initial ci must succeed");
    assert_eq!(ci_summary.packages_installed, 2);
    assert_eq!(tarball_requests.load(Ordering::SeqCst), 2);
    let expected_helper =
        std::fs::read(project_dir.join("node_modules/bin-tool/lib/sub/helper.js")).unwrap();
    let expected_leaf = std::fs::read(project_dir.join("node_modules/leaf-dep/index.js")).unwrap();
    let expected_shim = std::fs::read(project_dir.join("node_modules/.bin/bin-tool")).unwrap();

    // 2. Fresh-dir warm `install` must materialize from the pack store with zero HTTP tarball
    //    requests (via fused warm path or preloaded warm path) and produce identical outputs.
    std::fs::remove_dir_all(project_dir.join("node_modules")).unwrap();
    tarball_requests.store(0, Ordering::SeqCst);
    let mut warm_installer = Installer::new(make_opts()).unwrap();
    let warm_summary = warm_installer
        .run()
        .await
        .expect("fresh-dir warm install must succeed");
    assert_eq!(warm_summary.packages_installed, 2);
    assert_eq!(warm_summary.cache_hits, 2);
    assert_eq!(warm_summary.cache_misses, 0);
    assert_eq!(
        tarball_requests.load(Ordering::SeqCst),
        0,
        "fresh-dir warm install must materialize from pack store without fetching tarballs"
    );
    assert_eq!(
        std::fs::read(project_dir.join("node_modules/bin-tool/lib/sub/helper.js")).unwrap(),
        expected_helper
    );
    assert_eq!(
        std::fs::read(project_dir.join("node_modules/leaf-dep/index.js")).unwrap(),
        expected_leaf
    );
    assert_eq!(
        std::fs::read(project_dir.join("node_modules/.bin/bin-tool")).unwrap(),
        expected_shim
    );
    #[cfg(windows)]
    {
        assert!(project_dir.join("node_modules/.bin/bin-tool.cmd").is_file());
        assert!(project_dir.join("node_modules/.bin/bin-tool.ps1").is_file());
    }
    assert_eq!(
        std::fs::read_to_string(project_dir.join("package-lock.json")).unwrap(),
        lock_text
    );

    // 3. When `node_modules` is a symlink/junction pointing outside, warm `install` must unlink
    //    it without modifying the external target, then materialize a clean real `node_modules`.
    std::fs::remove_dir_all(project_dir.join("node_modules")).unwrap();
    let outside_target = tmp.path().join("outside_target");
    std::fs::create_dir_all(outside_target.join("ext-only")).unwrap();
    std::fs::write(outside_target.join("keep.txt"), b"must-stay").unwrap();
    std::fs::write(
        outside_target.join("ext-only/package.json"),
        r#"{"name":"ext-only","version":"9.9.9"}"#,
    )
    .unwrap();
    rnpm_fs::junction::create_junction(&project_dir.join("node_modules"), &outside_target)
        .unwrap();

    tarball_requests.store(0, Ordering::SeqCst);
    let mut symlink_installer = Installer::new(make_opts()).unwrap();
    let symlink_summary = symlink_installer
        .run()
        .await
        .expect("warm install replacing junction/symlink node_modules must succeed");
    assert_eq!(symlink_summary.cache_hits, 2);
    assert_eq!(tarball_requests.load(Ordering::SeqCst), 0);
    let reify = symlink_summary
        .reify
        .as_ref()
        .expect("reify report must be present");
    assert_eq!(
        reify
            .changes
            .iter()
            .filter(|c| matches!(c, ReifyChange::Add(_)))
            .count(),
        2,
        "reify report must count newly materialized packages instead of diffing external link target"
    );
    assert!(
        !reify
            .changes
            .iter()
            .any(|c| matches!(c, ReifyChange::Remove(_))),
        "reify report must not report packages from external symlink/junction target as removed: {:?}",
        reify.changes
    );
    assert!(
        !rnpm_fs::is_junction(&project_dir.join("node_modules")).unwrap_or(false),
        "node_modules must be a real directory after install"
    );
    assert_eq!(
        std::fs::read(outside_target.join("keep.txt")).unwrap(),
        b"must-stay"
    );
    assert!(outside_target.join("ext-only/package.json").is_file());
    assert_eq!(
        std::fs::read(project_dir.join("node_modules/bin-tool/lib/sub/helper.js")).unwrap(),
        expected_helper
    );

    // 4. When `node_modules` is already populated with an extraneous directory, warm `install`
    //    must remove the extraneous directory and leave the expected tree intact.
    let stale_dir = project_dir.join("node_modules/stale-pkg");
    std::fs::create_dir_all(&stale_dir).unwrap();
    std::fs::write(
        stale_dir.join("package.json"),
        r#"{"name":"stale-pkg","version":"0.0.1"}"#,
    )
    .unwrap();
    let mut populated_installer = Installer::new(make_opts()).unwrap();
    populated_installer
        .run()
        .await
        .expect("warm install on already-populated node_modules must succeed");
    assert!(
        !stale_dir.exists(),
        "extraneous package must be removed on populated warm install"
    );
    assert_eq!(
        std::fs::read(project_dir.join("node_modules/leaf-dep/index.js")).unwrap(),
        expected_leaf
    );
}

#[tokio::test]
async fn test_cold_lockfile_install_nested_dirs_optional_skip_and_required_error() {
    let nested_tgz = build_test_tgz(&[
        (
            "package.json",
            br#"{"name":"nested-pkg","version":"1.0.0"}"#,
            0o644,
        ),
        (
            "a/b/c/deep.js",
            b"module.exports = 'deep-nested-ok';\n",
            0o644,
        ),
    ]);
    let nested_integrity = ssri_sha512(&nested_tgz);
    let missing_integrity = ssri_sha512(b"not-present");

    let nested_clone = nested_tgz.clone();
    let server = MockInstallServer::start(move |_method, path, _accept| {
        if path.ends_with("/nested-pkg-1.0.0.tgz") {
            (200, vec![], nested_clone.clone())
        } else {
            (404, vec![], b"not found".to_vec())
        }
    })
    .await;
    let base_url = format!("http://127.0.0.1:{}", server.addr.port());

    // 1. Cold lockfile install with deeply nested dirs and a failing optional dependency.
    let tmp = tempdir().unwrap();
    let opt_proj = tmp.path().join("opt_proj");
    std::fs::create_dir_all(&opt_proj).unwrap();
    std::fs::write(
        opt_proj.join("package.json"),
        serde_json::json!({
            "name": "cold-opt-app",
            "version": "1.0.0",
            "dependencies": { "nested-pkg": "1.0.0" },
            "optionalDependencies": { "bad-opt": "1.0.0" }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        opt_proj.join("package-lock.json"),
        serde_json::json!({
            "name": "cold-opt-app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "cold-opt-app",
                    "version": "1.0.0",
                    "dependencies": { "nested-pkg": "1.0.0" },
                    "optionalDependencies": { "bad-opt": "1.0.0" }
                },
                "node_modules/nested-pkg": {
                    "version": "1.0.0",
                    "resolved": format!("{base_url}/nested-pkg/-/nested-pkg-1.0.0.tgz"),
                    "integrity": nested_integrity
                },
                "node_modules/bad-opt": {
                    "version": "1.0.0",
                    "resolved": format!("{base_url}/bad-opt/-/bad-opt-1.0.0.tgz"),
                    "integrity": missing_integrity,
                    "optional": true
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut opt_installer = Installer::new(InstallOptions {
        project_dir: opt_proj.clone(),
        cache_dir: Some(tmp.path().join("cache1")),
        store_dir: Some(tmp.path().join("store1")),
        registry_url: Some(base_url.clone()),
        ignore_scripts: true,
        ..Default::default()
    })
    .unwrap();
    let summary = opt_installer
        .run()
        .await
        .expect("cold lockfile install must succeed when only optional dep fails");
    assert_eq!(summary.packages_installed, 1);
    assert_eq!(
        std::fs::read(opt_proj.join("node_modules/nested-pkg/a/b/c/deep.js")).unwrap(),
        b"module.exports = 'deep-nested-ok';\n"
    );
    assert!(!opt_proj.join("node_modules/bad-opt").exists());

    // 2. Cold lockfile install with a failing required dependency must error cleanly.
    let err_proj = tmp.path().join("err_proj");
    std::fs::create_dir_all(&err_proj).unwrap();
    std::fs::write(
        err_proj.join("package.json"),
        serde_json::json!({
            "name": "cold-err-app",
            "version": "1.0.0",
            "dependencies": {
                "nested-pkg": "1.0.0",
                "missing-req": "1.0.0"
            }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        err_proj.join("package-lock.json"),
        serde_json::json!({
            "name": "cold-err-app",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "cold-err-app",
                    "version": "1.0.0",
                    "dependencies": {
                        "nested-pkg": "1.0.0",
                        "missing-req": "1.0.0"
                    }
                },
                "node_modules/nested-pkg": {
                    "version": "1.0.0",
                    "resolved": format!("{base_url}/nested-pkg/-/nested-pkg-1.0.0.tgz"),
                    "integrity": nested_integrity
                },
                "node_modules/missing-req": {
                    "version": "1.0.0",
                    "resolved": format!("{base_url}/missing-req/-/missing-req-1.0.0.tgz"),
                    "integrity": missing_integrity
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut err_installer = Installer::new(InstallOptions {
        project_dir: err_proj,
        cache_dir: Some(tmp.path().join("cache2")),
        store_dir: Some(tmp.path().join("store2")),
        registry_url: Some(base_url),
        ignore_scripts: true,
        ..Default::default()
    })
    .unwrap();
    let err = err_installer
        .run()
        .await
        .expect_err("cold lockfile install must fail when required tarball returns 404");
    assert!(
        err.to_string().contains("404") || err.to_string().contains("Failed to download"),
        "unexpected error message: {err}"
    );
}

#[tokio::test]
async fn test_warm_install_workspace_cleans_stale_ws_bin_when_root_nm_absent() {
    let ws_cli_tgz = build_test_tgz(&[
        (
            "package.json",
            br#"{"name":"ws-cli","version":"1.0.0","bin":{"ws-cli":"bin/cli.js"}}"#,
            0o644,
        ),
        (
            "bin/cli.js",
            b"#!/usr/bin/env node\nconsole.log('ws-cli');\n",
            0o755,
        ),
    ]);
    let ws_cli_integrity = ssri_sha512(&ws_cli_tgz);
    let ws_cli_clone = ws_cli_tgz.clone();

    let server = MockInstallServer::start(move |_method, path, _accept| {
        if path.ends_with("/ws-cli-1.0.0.tgz") {
            (200, vec![], ws_cli_clone.clone())
        } else {
            (404, vec![], b"not found".to_vec())
        }
    })
    .await;
    let base_url = format!("http://127.0.0.1:{}", server.addr.port());

    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("ws_project");
    let ws_dir = project_dir.join("packages/ws");
    std::fs::create_dir_all(&ws_dir).unwrap();
    std::fs::write(
        project_dir.join("package.json"),
        serde_json::json!({
            "name": "ws-root",
            "version": "1.0.0",
            "workspaces": ["packages/*"]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        ws_dir.join("package.json"),
        serde_json::json!({
            "name": "ws-app",
            "version": "1.0.0",
            "dependencies": { "ws-cli": "1.0.0" }
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        project_dir.join("package-lock.json"),
        serde_json::json!({
            "name": "ws-root",
            "version": "1.0.0",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": {
                    "name": "ws-root",
                    "version": "1.0.0",
                    "workspaces": ["packages/*"]
                },
                "node_modules/ws-app": {
                    "resolved": "packages/ws",
                    "link": true
                },
                "packages/ws": {
                    "name": "ws-app",
                    "version": "1.0.0",
                    "dependencies": { "ws-cli": "1.0.0" }
                },
                "packages/ws/node_modules/ws-cli": {
                    "version": "1.0.0",
                    "resolved": format!("{base_url}/ws-cli/-/ws-cli-1.0.0.tgz"),
                    "integrity": ws_cli_integrity,
                    "bin": { "ws-cli": "bin/cli.js" }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Root node_modules is absent (nm_initially_absent == true), while the workspace
    // member already has a stale shim in packages/ws/node_modules/.bin.
    let ws_bin_dir = ws_dir.join("node_modules/.bin");
    std::fs::create_dir_all(&ws_bin_dir).unwrap();
    let stale_shim = ws_bin_dir.join("stale-ws-cli");
    std::fs::write(&stale_shim, b"stale").unwrap();

    let mut installer = Installer::new(InstallOptions {
        project_dir: project_dir.clone(),
        cache_dir: Some(tmp.path().join("cache")),
        store_dir: Some(tmp.path().join("store")),
        registry_url: Some(base_url),
        ignore_scripts: true,
        ..Default::default()
    })
    .unwrap();
    let summary = installer
        .run()
        .await
        .expect("workspace install must succeed");
    assert_eq!(summary.packages_installed, 2);
    assert!(
        !stale_shim.exists(),
        "stale shim in workspace node_modules/.bin must be cleaned even when root node_modules was absent"
    );
    assert!(ws_bin_dir.join("ws-cli").is_file());
}
