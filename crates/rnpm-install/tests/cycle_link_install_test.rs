use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha512};
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use rnpm_install::{InstallOptions, Installer};

fn create_test_tarball(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        for &(rel_path, content) in files {
            let full_path = format!("package/{}", rel_path);
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, full_path, content)
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    gz.finish().expect("finish gzip")
}

fn compute_ssri(bytes: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(bytes);
    format!("sha512-{}", data_encoding::BASE64.encode(&hasher.finalize()))
}

struct MockRegistry {
    addr: SocketAddr,
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

impl MockRegistry {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> Option<(u16, &'static str, Vec<u8>)> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept = listener.accept() => {
                        if let Ok((mut stream, _)) = accept {
                            let h = handler.clone();
                            let base_url = format!("http://{addr}");
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 4096];
                                let n = stream.read(&mut buf).await.unwrap_or(0);
                                if n > 0 {
                                    let req = String::from_utf8_lossy(&buf[..n]);
                                    let path = req
                                        .lines()
                                        .next()
                                        .and_then(|l| l.split_whitespace().nth(1))
                                        .unwrap_or("/");
                                    let (status, ct, body) = h(path, &base_url).unwrap_or((
                                        404,
                                        "text/plain",
                                        b"Not Found".to_vec(),
                                    ));
                                    let status_text = if status == 200 { "OK" } else { "Not Found" };
                                    let resp = format!(
                                        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                        body.len()
                                    );
                                    let _ = stream.write_all(resp.as_bytes()).await;
                                    let _ = stream.write_all(&body).await;
                                }
                            });
                        }
                    }
                }
            }
        });
        Self {
            addr,
            _shutdown: tx,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

#[tokio::test]
async fn conflicting_version_cycle_install_and_ci_materialize_working_link() {
    let a1_pkg = br#"{"name":"pkg-a","version":"1.0.0","bin":{"a-cli":"cli.js"},"dependencies":{"pkg-b":"1.0.0"}}"#;
    let a1_cli = b"#!/usr/bin/env node\nconsole.log('a@1');\n";
    let b1_pkg = br#"{"name":"pkg-b","version":"1.0.0","dependencies":{"pkg-a":"2.0.0"}}"#;
    let a2_pkg = br#"{"name":"pkg-a","version":"2.0.0","dependencies":{"pkg-b":"2.0.0"}}"#;
    let b2_pkg = br#"{"name":"pkg-b","version":"2.0.0","dependencies":{"pkg-a":"1.0.0"}}"#;

    let a1_tgz = Arc::new(create_test_tarball(&[
        ("package.json", a1_pkg),
        ("cli.js", a1_cli),
    ]));
    let b1_tgz = Arc::new(create_test_tarball(&[("package.json", b1_pkg)]));
    let a2_tgz = Arc::new(create_test_tarball(&[("package.json", a2_pkg)]));
    let b2_tgz = Arc::new(create_test_tarball(&[("package.json", b2_pkg)]));

    let a1_sri = compute_ssri(&a1_tgz);
    let b1_sri = compute_ssri(&b1_tgz);
    let a2_sri = compute_ssri(&a2_tgz);
    let b2_sri = compute_ssri(&b2_tgz);

    let (t_a1, t_b1, t_a2, t_b2) = (
        a1_tgz.clone(),
        b1_tgz.clone(),
        a2_tgz.clone(),
        b2_tgz.clone(),
    );
    let server = MockRegistry::start(move |path, base| match path {
        "/pkg-a" => {
            let body = serde_json::json!({
                "name": "pkg-a",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "pkg-a",
                        "version": "1.0.0",
                        "bin": { "a-cli": "cli.js" },
                        "dependencies": { "pkg-b": "1.0.0" },
                        "dist": {
                            "tarball": format!("{base}/pkg-a/-/pkg-a-1.0.0.tgz"),
                            "integrity": a1_sri
                        }
                    },
                    "2.0.0": {
                        "name": "pkg-a",
                        "version": "2.0.0",
                        "dependencies": { "pkg-b": "2.0.0" },
                        "dist": {
                            "tarball": format!("{base}/pkg-a/-/pkg-a-2.0.0.tgz"),
                            "integrity": a2_sri
                        }
                    }
                }
            });
            Some((200, "application/json", serde_json::to_vec(&body).unwrap()))
        }
        "/pkg-b" => {
            let body = serde_json::json!({
                "name": "pkg-b",
                "dist-tags": { "latest": "2.0.0" },
                "versions": {
                    "1.0.0": {
                        "name": "pkg-b",
                        "version": "1.0.0",
                        "dependencies": { "pkg-a": "2.0.0" },
                        "dist": {
                            "tarball": format!("{base}/pkg-b/-/pkg-b-1.0.0.tgz"),
                            "integrity": b1_sri
                        }
                    },
                    "2.0.0": {
                        "name": "pkg-b",
                        "version": "2.0.0",
                        "dependencies": { "pkg-a": "1.0.0" },
                        "dist": {
                            "tarball": format!("{base}/pkg-b/-/pkg-b-2.0.0.tgz"),
                            "integrity": b2_sri
                        }
                    }
                }
            });
            Some((200, "application/json", serde_json::to_vec(&body).unwrap()))
        }
        "/pkg-a/-/pkg-a-1.0.0.tgz" => Some((200, "application/gzip", (*t_a1).clone())),
        "/pkg-b/-/pkg-b-1.0.0.tgz" => Some((200, "application/gzip", (*t_b1).clone())),
        "/pkg-a/-/pkg-a-2.0.0.tgz" => Some((200, "application/gzip", (*t_a2).clone())),
        "/pkg-b/-/pkg-b-2.0.0.tgz" => Some((200, "application/gzip", (*t_b2).clone())),
        _ => None,
    })
    .await;

    let tmp = tempdir().unwrap();
    let project_dir = tmp.path().join("project");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("package.json"),
        r#"{"name":"cycle-app","version":"1.0.0","dependencies":{"pkg-a":"1.0.0"}}"#,
    )
    .unwrap();

    let opts = InstallOptions {
        project_dir: project_dir.clone(),
        cache_dir: Some(cache_dir.clone()),
        registry_url: Some(server.url()),
        ignore_scripts: true,
        ..Default::default()
    };

    // 1. Clean hoisted install must materialize all packages and the cycle-closing link.
    let mut installer = Installer::new(opts.clone()).expect("create installer");
    installer
        .install()
        .await
        .expect("clean hoisted install of conflicting-version cycle must succeed");

    let link_pkg_json = project_dir
        .join("node_modules/pkg-b/node_modules/pkg-b/node_modules/pkg-a/package.json");
    let linked_ver: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&link_pkg_json).expect("read linked pkg-a"))
            .unwrap();
    assert_eq!(linked_ver["version"], "1.0.0");
    let nested_bin_dir = project_dir.join("node_modules/pkg-b/node_modules/pkg-b/node_modules/.bin");
    #[cfg(windows)]
    assert!(nested_bin_dir.join("a-cli.cmd").is_file());
    #[cfg(not(windows))]
    assert!(nested_bin_dir.join("a-cli").exists());

    // 2. Clean `rnpm ci` from the generated lockfile must trust and recreate the cycle-closing link.
    let mut ci_installer = Installer::new(opts).expect("create ci installer");
    ci_installer
        .ci()
        .await
        .expect("rnpm ci on generated conflicting-version cycle lockfile must succeed");

    let ci_linked_ver: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&link_pkg_json).expect("read ci linked pkg-a"),
    )
    .unwrap();
    assert_eq!(ci_linked_ver["version"], "1.0.0");
    #[cfg(windows)]
    assert!(nested_bin_dir.join("a-cli.cmd").is_file());
    #[cfg(not(windows))]
    assert!(nested_bin_dir.join("a-cli").exists());
}
