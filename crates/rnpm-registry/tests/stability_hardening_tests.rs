use flate2::write::GzEncoder;
use flate2::Compression;
use rnpm_registry::{
    parse_full_packument, parse_install_packument, RegistryClient, RegistryClientConfig,
    RegistryError,
};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use url::Url;

async fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 16 * 1024 {
                    break;
                }
            }
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn minimal_packument_json(pkg_name: &str) -> String {
    format!(
        r#"{{"name":"{pkg_name}","dist-tags":{{"latest":"1.0.0"}},"versions":{{"1.0.0":{{"name":"{pkg_name}","version":"1.0.0","dist":{{"tarball":"https://registry.npmjs.org/{pkg_name}/-/{pkg_name}-1.0.0.tgz"}}}}}}}}"#
    )
}

// =========================================================================
// 1. Stale Keep-Alive Socket Batch EOF Recovery
// =========================================================================

#[tokio::test]
async fn test_stale_keepalive_batch_eof_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let drop_phase = Arc::new(AtomicBool::new(true));
    let drop_signal = Arc::new(Notify::new());
    let primed_count = Arc::new(AtomicUsize::new(0));
    let accept_count = Arc::new(AtomicUsize::new(0));

    let srv_drop_phase = Arc::clone(&drop_phase);
    let srv_drop_signal = Arc::clone(&drop_signal);
    let srv_primed = Arc::clone(&primed_count);
    let srv_accepts = Arc::clone(&accept_count);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            srv_accepts.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_nodelay(true);
            let dp = Arc::clone(&srv_drop_phase);
            let ds = Arc::clone(&srv_drop_signal);
            let pr = Arc::clone(&srv_primed);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/pkg");
                let pkg = path.trim_start_matches('/');
                let body = minimal_packument_json(pkg);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                    body.len(),
                    body
                );
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                let _ = stream.flush().await;

                if dp.load(Ordering::SeqCst) {
                    // Keep socket open until all 8 priming requests finish, then abruptly close
                    // the entire batch of idle keep-alive sockets simultaneously.
                    pr.fetch_add(1, Ordering::SeqCst);
                    ds.notified().await;
                    let _ = stream.shutdown().await;
                    drop(stream);
                } else {
                    // Phase 2: normal keep-alive loop
                    while let Some(req2) = read_http_request(&mut stream).await {
                        let path2 = req2
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/pkg");
                        let pkg2 = path2.trim_start_matches('/');
                        let body2 = minimal_packument_json(pkg2);
                        let resp2 = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                            body2.len(),
                            body2
                        );
                        if stream.write_all(resp2.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });

    let config = RegistryClientConfig {
        default_registry: Url::parse(&format!("http://{addr}/")).unwrap(),
        user_agent: "stability-stale-keepalive-test".into(),
        timeout: Duration::from_secs(5),
        max_retries: 1,
        max_concurrent_requests: 16,
        pool_max_idle_per_host: 16,
        pool_idle_timeout: Duration::from_secs(30),
        initial_retry_backoff: Duration::from_millis(5),
        max_retry_backoff: Duration::from_millis(50),
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    // Prime 8 distinct keep-alive sockets in parallel so all 8 sit idle in the pool.
    let prime_pkgs: Vec<String> = (0..8).map(|i| format!("prime-{i}")).collect();
    let prime_res = client.get_package_metadata_concurrent(&prime_pkgs).await;
    assert_eq!(prime_res.len(), 8);
    for (i, r) in prime_res.into_iter().enumerate() {
        assert_eq!(r.unwrap().name, format!("prime-{i}"));
    }

    // Close all 8 idle sockets on the server side and switch to Phase 2.
    drop_phase.store(false, Ordering::SeqCst);
    drop_signal.notify_waiters();
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Immediately fire a burst of 8 concurrent requests (still within HOT_CHECKOUT_PROBE_AGE).
    // Stale keep-alive eviction + automatic retry must recover every request cleanly.
    let burst_pkgs: Vec<String> = (0..8).map(|i| format!("burst-{i}")).collect();
    let burst_res = client.get_package_metadata_concurrent(&burst_pkgs).await;
    assert_eq!(burst_res.len(), 8);
    for (i, r) in burst_res.into_iter().enumerate() {
        assert_eq!(
            r.expect("stale keep-alive batch EOF must recover cleanly")
                .name,
            format!("burst-{i}")
        );
    }

    server.abort();
}

// =========================================================================
// 2. HTTP 429 Retry-After + Backoff Retry Recovery
// =========================================================================

#[tokio::test]
async fn test_429_retry_after_and_retry_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let srv_attempts = Arc::clone(&attempts);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let att_counter = Arc::clone(&srv_attempts);
            tokio::spawn(async move {
                if read_http_request(&mut stream).await.is_none() {
                    return;
                }
                let attempt = att_counter.fetch_add(1, Ordering::SeqCst);
                let resp = if attempt == 0 {
                    // First attempt: 429 with explicit Retry-After: 0
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else if attempt == 1 {
                    // Second attempt: 429 without Retry-After (exercises exponential/jittered backoff)
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    let body = minimal_packument_json("rate-limited-pkg");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let config = RegistryClientConfig {
        default_registry: Url::parse(&format!("http://{addr}/")).unwrap(),
        user_agent: "stability-429-test".into(),
        timeout: Duration::from_secs(5),
        max_retries: 3,
        initial_retry_backoff: Duration::from_millis(10),
        max_retry_backoff: Duration::from_millis(200),
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    let meta = client
        .get_package_metadata("rate-limited-pkg")
        .await
        .expect("should recover after 429 Retry-After + backoff retries");
    assert_eq!(meta.name, "rate-limited-pkg");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    server.abort();
}

// =========================================================================
// 3. HTTP 503 Transient Burst Recovery
// =========================================================================

#[tokio::test]
async fn test_503_transient_burst_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let per_pkg_attempts: Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>> =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let srv_map = Arc::clone(&per_pkg_attempts);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let map = Arc::clone(&srv_map);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/pkg");
                let pkg = path.trim_start_matches('/').to_string();
                let count = {
                    let mut guard = map.lock().unwrap();
                    let entry = guard.entry(pkg.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                let resp = if count <= 2 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\noverloaded!"
                        .to_string()
                } else {
                    let body = minimal_packument_json(&pkg);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let config = RegistryClientConfig {
        default_registry: Url::parse(&format!("http://{addr}/")).unwrap(),
        user_agent: "stability-503-burst-test".into(),
        timeout: Duration::from_secs(5),
        max_retries: 3,
        max_concurrent_requests: 12,
        initial_retry_backoff: Duration::from_millis(5),
        max_retry_backoff: Duration::from_millis(50),
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    let pkgs: Vec<String> = (0..12).map(|i| format!("svc503-pkg-{i:02}")).collect();
    let results = client.get_package_metadata_install_concurrent(&pkgs).await;
    assert_eq!(results.len(), 12);
    for (i, res) in results.into_iter().enumerate() {
        let meta = res.expect("503 transient burst must recover cleanly");
        assert_eq!(meta.name, format!("svc503-pkg-{i:02}"));
    }

    server.abort();
}

// =========================================================================
// 4. Truncated Body & Corrupt Gzip Recovery / Error Handling
// =========================================================================

#[tokio::test]
async fn test_truncated_body_and_corrupt_gzip_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let good_json = minimal_packument_json("gzip-recover-pkg");
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(good_json.as_bytes()).unwrap();
    let valid_gzip = Arc::new(enc.finish().unwrap());

    let trunc_json = Arc::new(minimal_packument_json("trunc-recover-pkg"));
    let gzip_attempts = Arc::new(AtomicUsize::new(0));
    let trunc_attempts = Arc::new(AtomicUsize::new(0));

    let srv_valid_gzip = Arc::clone(&valid_gzip);
    let srv_trunc_json = Arc::clone(&trunc_json);
    let srv_gzip_att = Arc::clone(&gzip_attempts);
    let srv_trunc_att = Arc::clone(&trunc_attempts);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let gz = Arc::clone(&srv_valid_gzip);
            let tj = Arc::clone(&srv_trunc_json);
            let ga = Arc::clone(&srv_gzip_att);
            let ta = Arc::clone(&srv_trunc_att);
            tokio::spawn(async move {
                let Some(req) = read_http_request(&mut stream).await else {
                    return;
                };
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                if path == "/gzip-recover-pkg" {
                    let att = ga.fetch_add(1, Ordering::SeqCst);
                    if att == 0 {
                        // Send corrupt gzip bytes with Content-Encoding: gzip
                        let garbage = b"\x1f\x8b\x08\x00corrupt-gzip-payload-bytes!!!";
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            garbage.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(garbage).await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            gz.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&gz).await;
                    }
                } else if path == "/gzip-always-corrupt" {
                    let garbage = b"\x1f\x8b\x08\x00permanently-corrupt-gzip!!!";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        garbage.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(garbage).await;
                } else if path == "/trunc-recover-pkg" {
                    let att = ta.fetch_add(1, Ordering::SeqCst);
                    if att == 0 {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            tj.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&tj.as_bytes()[..20]).await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            tj.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(tj.as_bytes()).await;
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    let config = RegistryClientConfig {
        default_registry: Url::parse(&format!("http://{addr}/")).unwrap(),
        user_agent: "stability-corrupt-gzip-test".into(),
        timeout: Duration::from_secs(5),
        max_retries: 2,
        initial_retry_backoff: Duration::from_millis(5),
        max_retry_backoff: Duration::from_millis(30),
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    // A. Transient corrupt gzip recovers on retry
    let recovered_gz = client
        .get_package_metadata_install("gzip-recover-pkg")
        .await
        .expect("transient corrupt gzip should recover on retry");
    assert_eq!(recovered_gz.name, "gzip-recover-pkg");
    assert_eq!(gzip_attempts.load(Ordering::SeqCst), 2);

    // B. Persistently corrupt gzip fails cleanly with decode error (no panic)
    let corrupt_err = client
        .get_package_metadata_install("gzip-always-corrupt")
        .await
        .expect_err("persistently corrupt gzip must fail");
    assert!(
        corrupt_err.is_decode(),
        "expected decode error for corrupt gzip, got: {corrupt_err:?}"
    );

    // C. Truncated Content-Length metadata body recovers on retry
    let recovered_trunc = client
        .get_package_metadata_install("trunc-recover-pkg")
        .await
        .expect("truncated metadata body should recover on retry");
    assert_eq!(recovered_trunc.name, "trunc-recover-pkg");
    assert_eq!(trunc_attempts.load(Ordering::SeqCst), 2);

    server.abort();
}

// =========================================================================
// 5. Malformed Packument JSON in Sequential & Parallel Paths
// =========================================================================

fn build_packument_with_versions(
    name: &str,
    version_count: usize,
    extra_version_entry: Option<&str>,
    suffix_field: Option<&str>,
) -> Vec<u8> {
    let mut s = String::with_capacity(version_count * 1600 + 2048);
    s.push('{');
    s.push_str(&format!("\"name\":\"{name}\","));
    s.push_str("\"dist-tags\":{\"latest\":\"1.0.0\"},");
    s.push_str("\"versions\":{");
    let desc_pad = "x".repeat(1200);
    for i in 0..version_count {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "\"1.0.{i}\":{{\"name\":\"{name}\",\"version\":\"1.0.{i}\",\"description\":\"{desc_pad}\",\"dist\":{{\"tarball\":\"https://registry.npmjs.org/{name}/-/{name}-1.0.{i}.tgz\"}}}}"
        ));
    }
    if let Some(extra) = extra_version_entry {
        if version_count > 0 {
            s.push(',');
        }
        s.push_str(extra);
    }
    s.push('}');
    if let Some(suf) = suffix_field {
        s.push(',');
        s.push_str(suf);
    }
    s.push('}');
    s.into_bytes()
}

#[test]
fn test_malformed_packument_json_sequential_and_parallel() {
    // Exercise both sequential (< 64 KiB, 5 versions) and parallel (>= 64 KiB, 60 versions) paths
    for version_count in [5usize, 60usize] {
        // 1. Valid packument with escaped unicode in ignored readme
        let valid = build_packument_with_versions(
            "valid-pkg",
            version_count,
            None,
            Some("\"readme\":\"Line 1\\n\\t\\\"quoted\\\" \\u0041 \\uD83D\\uDE00 café\""),
        );
        if version_count == 60 {
            assert!(valid.len() >= 64 * 1024);
        }
        let parsed_install = parse_install_packument(&valid).unwrap();
        let parsed_full = parse_full_packument(&valid).unwrap();
        assert_eq!(parsed_install.versions.len(), version_count);
        assert_eq!(parsed_full.versions.len(), version_count);

        // 2. Truncated JSON -> RegistryError::Json
        let truncated = &valid[..valid.len() - 10];
        assert!(matches!(
            parse_install_packument(truncated),
            Err(RegistryError::Json(_))
        ));

        // 3. Invalid escape & lone surrogate in ignored readme -> RegistryError::Json
        let bad_escape = build_packument_with_versions(
            "bad-esc-pkg",
            version_count,
            None,
            Some("\"readme\":\"bad \\q escape\""),
        );
        assert!(matches!(
            parse_install_packument(&bad_escape),
            Err(RegistryError::Json(_))
        ));

        let lone_surrogate = build_packument_with_versions(
            "lone-surrogate-\\uD800-pkg",
            version_count,
            None,
            None,
        );
        assert!(matches!(
            parse_install_packument(&lone_surrogate),
            Err(RegistryError::Json(_))
        ));

        // 4. Duplicate version key -> RegistryError::Json
        let dup_ver = build_packument_with_versions(
            "dup-pkg",
            version_count,
            Some("\"1.0.0\":{\"name\":\"dup-pkg\",\"version\":\"1.0.0\",\"dist\":{\"tarball\":\"https://registry.npmjs.org/dup-pkg/-/dup-pkg-1.0.0.tgz\"}}"),
            None,
        );
        assert!(matches!(
            parse_install_packument(&dup_ver),
            Err(RegistryError::Json(_))
        ));

        // 5. Mismatched version key vs inner version field -> RegistryError::MalformedMetadata
        let mismatch_ver = build_packument_with_versions(
            "mismatch-ver",
            version_count,
            Some("\"9.9.9\":{\"name\":\"mismatch-ver\",\"version\":\"9.9.8\",\"dist\":{\"tarball\":\"https://registry.npmjs.org/mismatch-ver/-/mismatch-ver-9.9.8.tgz\"}}"),
            None,
        );
        assert!(matches!(
            parse_install_packument(&mismatch_ver),
            Err(RegistryError::MalformedMetadata(_))
        ));

        // 6. Mismatched package name -> RegistryError::MalformedMetadata
        let mismatch_name = build_packument_with_versions(
            "legit-name",
            version_count,
            Some("\"9.9.9\":{\"name\":\"spoofed-name\",\"version\":\"9.9.9\",\"dist\":{\"tarball\":\"https://registry.npmjs.org/legit-name/-/legit-name-9.9.9.tgz\"}}"),
            None,
        );
        assert!(matches!(
            parse_install_packument(&mismatch_name),
            Err(RegistryError::MalformedMetadata(_))
        ));

        // 7. Forbidden tarball URL scheme -> RegistryError::MalformedMetadata
        let bad_scheme = build_packument_with_versions(
            "bad-scheme",
            version_count,
            Some("\"9.9.9\":{\"name\":\"bad-scheme\",\"version\":\"9.9.9\",\"dist\":{\"tarball\":\"file:///etc/passwd\"}}"),
            None,
        );
        assert!(matches!(
            parse_install_packument(&bad_scheme),
            Err(RegistryError::MalformedMetadata(_))
        ));

        // 8. CRLF injection in version key -> RegistryError::MalformedMetadata
        let crlf_ver = build_packument_with_versions(
            "crlf-pkg",
            version_count,
            Some("\"9.9.9\\r\\n\":{\"name\":\"crlf-pkg\",\"version\":\"9.9.9\\r\\n\",\"dist\":{\"tarball\":\"https://registry.npmjs.org/crlf-pkg/-/crlf-pkg-9.9.9.tgz\"}}"),
            None,
        );
        assert!(matches!(
            parse_install_packument(&crlf_ver),
            Err(RegistryError::MalformedMetadata(_))
        ));

        // 9. Parity with serde_json::de::IgnoredAny on valid 1e400 and invalid number syntax
        let overflow_exp = build_packument_with_versions(
            "overflow-exp-pkg",
            version_count,
            None,
            Some("\"extraOverflowNumber\":1e400"),
        );
        assert_eq!(
            parse_install_packument(&overflow_exp).unwrap().versions.len(),
            version_count
        );
        let bad_num = build_packument_with_versions(
            "bad-num-pkg",
            version_count,
            None,
            Some("\"extraBadNumber\":01"),
        );
        assert!(matches!(
            parse_install_packument(&bad_num),
            Err(RegistryError::Json(_))
        ));
    }
}

// =========================================================================
// 6. High-Concurrency Metadata & Tarball Coalescing
// =========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_high_concurrency_metadata_and_tarball_coalescing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let meta_hits = Arc::new(AtomicUsize::new(0));
    let tarball_hits = Arc::new(AtomicUsize::new(0));
    let tarball_bytes = Arc::new(vec![0xABu8; 64 * 1024]);

    let srv_meta_hits = Arc::clone(&meta_hits);
    let srv_tb_hits = Arc::clone(&tarball_hits);
    let srv_tb_bytes = Arc::clone(&tarball_bytes);

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            let mh = Arc::clone(&srv_meta_hits);
            let th = Arc::clone(&srv_tb_hits);
            let tb = Arc::clone(&srv_tb_bytes);
            tokio::spawn(async move {
                while let Some(req) = read_http_request(&mut stream).await {
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    // Small delay ensures concurrent callers overlap in-flight for coalescing
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    if path.contains("/-/") {
                        th.fetch_add(1, Ordering::SeqCst);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            tb.len()
                        );
                        if stream.write_all(hdr.as_bytes()).await.is_err()
                            || stream.write_all(&tb).await.is_err()
                        {
                            return;
                        }
                    } else {
                        mh.fetch_add(1, Ordering::SeqCst);
                        let pkg = path.trim_start_matches('/');
                        let body = minimal_packument_json(pkg);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                            body.len()
                        );
                        if stream.write_all(hdr.as_bytes()).await.is_err()
                            || stream.write_all(body.as_bytes()).await.is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });

    let base_url = Url::parse(&format!("http://{addr}/")).unwrap();
    let config = RegistryClientConfig {
        default_registry: base_url.clone(),
        user_agent: "stability-coalesce-test".into(),
        timeout: Duration::from_secs(5),
        max_concurrent_requests: 64,
        pool_max_idle_per_host: 64,
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    // 64 independent concurrent tasks fetching 4 distinct packages -> must coalesce via InFlightGroup
    let mut meta_tasks = tokio::task::JoinSet::new();
    for i in 0..64 {
        let cl = client.clone();
        let pkg = format!("coalesce-pkg-{}", i % 4);
        meta_tasks.spawn(async move {
            let meta = cl.get_package_metadata_install(&pkg).await.unwrap();
            assert_eq!(meta.name, pkg);
        });
    }
    while let Some(res) = meta_tasks.join_next().await {
        res.unwrap();
    }
    let total_meta_hits = meta_hits.load(Ordering::SeqCst);
    assert!(
        total_meta_hits <= 8,
        "expected 64 concurrent metadata requests for 4 packages to coalesce heavily (got {total_meta_hits} server hits)"
    );

    // 32 independent concurrent tasks downloading 2 distinct tarballs -> must coalesce via InFlightGroup
    let mut tb_tasks = tokio::task::JoinSet::new();
    for i in 0..32 {
        let cl = client.clone();
        let url = format!("{base_url}coalesce-pkg-{0}/-/coalesce-pkg-{0}-1.0.0.tgz", i % 2);
        let expected = Arc::clone(&tarball_bytes);
        tb_tasks.spawn(async move {
            let bytes = cl.download_tarball_bytes(&url).await.unwrap();
            assert_eq!(bytes, *expected);
        });
    }
    while let Some(res) = tb_tasks.join_next().await {
        res.unwrap();
    }
    let total_tb_hits = tarball_hits.load(Ordering::SeqCst);
    assert!(
        total_tb_hits <= 4,
        "expected 32 concurrent tarball requests for 2 URLs to coalesce heavily (got {total_tb_hits} server hits)"
    );

    server.abort();
}

// =========================================================================
// 7. Unsupported Content-Encoding Fails Fast Without Buffering Body
// =========================================================================

#[tokio::test]
async fn test_unsupported_content_encoding_fails_fast() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                if read_http_request(&mut stream).await.is_none() {
                    return;
                }
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: br\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(b"partial-br").await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let config = RegistryClientConfig {
        default_registry: Url::parse(&format!("http://{addr}/")).unwrap(),
        user_agent: "stability-unsupported-enc-test".into(),
        timeout: Duration::from_secs(5),
        max_retries: 0,
        ..Default::default()
    };
    let client = RegistryClient::with_config(config).unwrap();

    let err = client
        .get_package_metadata_install("br-encoded-pkg")
        .await
        .expect_err("unsupported Content-Encoding: br must fail fast");
    assert!(
        err.is_decode() && !err.is_transient(),
        "expected non-transient decode error for Content-Encoding: br, got: {err:?}"
    );

    server.abort();
}
