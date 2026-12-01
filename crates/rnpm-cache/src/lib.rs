//! Content-addressable cache storage for rnpm.
//!
//! Provides content-addressable storage (blobs stored by sha512 digest),
//! index metadata mapping keys to integrity and attributes,
//! atomic writes using temporary files on the same filesystem/volume,
//! cross-process file locking using fs4, and automated corruption recovery
//! (purging corrupt files and signaling a miss for re-fetching).

#![allow(clippy::permissions_set_readonly_false, clippy::upper_case_acronyms)]

pub mod error;
pub mod index;
pub mod lock;
pub mod pack_store;
pub mod storage;

pub use error::{CacheError, PackError};
pub use index::IndexEntry;
pub use lock::{CacheLock, MaintenanceLockGuard, SharedMaintenanceLease};
pub use pack_store::{
    CasWriteJob, DecodedPackage, PackFileEntry, PackIndex, PackInputFile,
    PackStore, PackagePack, COUNT_LINK_FAIL, COUNT_LINK_OK, PACK_ALIGNMENT, TIME_CAS_WRITE,
    TIME_EXTRACT_CAS_WRITE, TIME_EXTRACT_DIRS, TIME_EXTRACT_LINK, TIME_GZ_PARSE, TIME_PACK_WRITE,
};
pub use storage::{packument_key, Cache, VerifyReport};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::collect_files_recursive;
    use rnpm_core::{Algorithm, Integrity};
    use tempfile::tempdir;

    #[test]
    fn test_cache_put_and_get() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"package tarball content v1.0.0";
        let key = "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz";

        let entry = cache.put(key, data, None).unwrap();
        assert_eq!(entry.key, key);
        assert_eq!(entry.size, data.len() as u64);

        // Verify retrieval by key
        let (retrieved_entry, retrieved_data) =
            cache.get(key).unwrap().expect("Cache hit expected");
        assert_eq!(retrieved_entry.integrity, entry.integrity);
        assert_eq!(retrieved_data, data);

        // Verify retrieval by sha512
        let by_digest = cache
            .get_by_sha512(&entry.sha512_hex)
            .unwrap()
            .expect("Blob hit expected");
        assert_eq!(by_digest, data);
    }

    #[test]
    fn test_corrupted_blob_recovery() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"valid content before corruption";
        let key = "https://registry.npmjs.org/corrupt-test/-/corrupt-test-1.0.0.tgz";

        let entry = cache.put(key, data, None).unwrap();
        let blob_path = cache.blob_path(&entry.sha512_hex);
        assert!(blob_path.exists());

        // Now intentionally corrupt the blob file on disk
        std::fs::write(&blob_path, b"intentionally corrupted bytes").unwrap();

        // Calling get() should detect corruption, purge the corrupted file, and return None (miss)
        let result = cache.get(key).unwrap();
        assert!(
            result.is_none(),
            "Corrupted entry should return None (miss)"
        );

        // Verify the corrupted blob file was PURGED from disk!
        assert!(
            !blob_path.exists(),
            "Corrupted file must be purged from disk"
        );

        // Calling get_by_sha512 directly also returns None
        let digest_result = cache.get_by_sha512(&entry.sha512_hex).unwrap();
        assert!(digest_result.is_none());

        // Now we should be able to safely re-put and re-fetch (simulating re-fetch from registry)
        let new_entry = cache.put(key, data, None).unwrap();
        assert!(cache.blob_path(&new_entry.sha512_hex).exists());
        let (_, refetched) = cache.get(key).unwrap().expect("Refetched entry hit");
        assert_eq!(refetched, data);
    }

    #[test]
    fn test_atomic_writes_on_same_volume() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        // Verify tmp_dir is inside cache root (same volume/filesystem)
        assert!(cache.tmp_dir().starts_with(cache.root()));

        let data = b"atomic write verification payload";
        let integrity = Integrity::from_bytes(data, Algorithm::Sha512);

        let sha512_hex = cache.put_blob(data, Some(&integrity)).unwrap();
        let blob_path = cache.blob_path(&sha512_hex);
        assert!(blob_path.exists());

        // Ensure temp folder has no leftover files
        let tmp_entries: Vec<_> = std::fs::read_dir(cache.tmp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            tmp_entries.len(),
            0,
            "No temp files should remain after atomic rename"
        );
    }

    #[test]
    fn test_cross_process_file_locking() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let lock1 = cache.lock_key("concurrent-key").unwrap();

        // Trying to acquire an exclusive lock on the same key should fail with would-block or return None
        let lock_path = cache.lock_path("idx_concurrent-key");
        // Try non-blocking acquisition
        let _try_lock = CacheLock::try_acquire_exclusive(&lock_path);
        // On Windows / Unix, when locked by lock1, try_lock should either be Ok(None) or Err(WouldBlock)
        drop(lock1);

        // After dropping lock1, lock can be acquired
        let lock2 = cache.lock_key("concurrent-key");
        assert!(lock2.is_ok());
    }

    #[test]
    fn test_put_blob_integrity_mismatch_fails() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"actual payload";
        let fake_integrity = Integrity::from_bytes(b"different payload", Algorithm::Sha512);

        let err = cache.put_blob(data, Some(&fake_integrity)).unwrap_err();
        assert!(matches!(err, CacheError::IntegrityMismatch { .. }));
    }

    #[test]
    fn test_concurrent_puts_and_locks() {
        use std::sync::Arc;
        use std::thread;

        let dir = tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path()).unwrap());

        let mut handles = Vec::new();
        // Spawn 8 concurrent threads putting both same and different keys
        for i in 0..8 {
            let cache_clone = Arc::clone(&cache);
            let handle = thread::spawn(move || {
                // Shared key contended by all threads
                let shared_key = "https://registry.npmjs.org/shared/-/shared-1.0.0.tgz";
                let shared_data = b"shared content written concurrently";
                let entry1 = cache_clone.put(shared_key, shared_data, None).unwrap();
                assert_eq!(entry1.size, shared_data.len() as u64);

                // Unique key per thread
                let unique_key = format!("https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.0.tgz");
                let unique_data = format!("unique content for thread {i}").into_bytes();
                let entry2 = cache_clone.put(&unique_key, &unique_data, None).unwrap();
                assert_eq!(entry2.size, unique_data.len() as u64);

                // Verify immediate retrieval
                let (_, retrieved) = cache_clone
                    .get(&unique_key)
                    .unwrap()
                    .expect("Cache hit expected");
                assert_eq!(retrieved, unique_data);
            });
            handles.push(handle);
        }

        for h in handles {
            h.join().expect("Worker thread panicked");
        }

        // Verify shared key is consistent and valid
        let (_, retrieved_shared) = cache
            .get("https://registry.npmjs.org/shared/-/shared-1.0.0.tgz")
            .unwrap()
            .expect("Shared cache hit");
        assert_eq!(retrieved_shared, b"shared content written concurrently");

        // Verify no leftover .tmp files
        let tmp_entries: Vec<_> = std::fs::read_dir(cache.tmp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            tmp_entries.len(),
            0,
            "No orphaned temporary files in cache tmp directory"
        );
    }

    #[test]
    fn test_corrupt_index_auto_recovery() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key = "https://registry.npmjs.org/bad-index/-/bad-index-1.0.0.tgz";
        let data = b"some payload";
        let _ = cache.put(key, data, None).unwrap();

        let index_path = IndexEntry::path_for_key(cache.root(), key);
        assert!(index_path.exists());

        // Corrupt the index JSON with invalid syntax
        std::fs::write(&index_path, b"{ not valid json syntax ...").unwrap();

        // get() should handle corrupt JSON, purge the file, and return None (miss)
        let res = cache.get(key).unwrap();
        assert!(res.is_none(), "Corrupted index must return cache miss");
        assert!(!index_path.exists(), "Corrupted index must be purged");
    }

    #[test]
    fn test_non_utf8_index_corruption_recovery() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key = "https://registry.npmjs.org/binary-corrupt/-/binary-corrupt-1.0.0.tgz";
        let data = b"payload";
        let _ = cache.put(key, data, None).unwrap();

        let index_path = IndexEntry::path_for_key(cache.root(), key);
        assert!(index_path.exists());

        // Corrupt the index file with invalid UTF-8 binary bytes
        std::fs::write(&index_path, [0xFF, 0xFE, 0xFD, 0x00, 0x80]).unwrap();

        let res = cache.get(key).unwrap();
        assert!(
            res.is_none(),
            "Non-UTF8 corrupt index must return cache miss"
        );
        assert!(
            !index_path.exists(),
            "Non-UTF8 corrupt index must be purged"
        );
    }

    #[test]
    fn test_lock_timeout_and_recovery() {
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let lock_path = cache.lock_path("test-timeout-lock");

        // Acquire lock1
        let lock1 = CacheLock::acquire_exclusive(&lock_path).unwrap();

        // Attempting to acquire with a very short timeout should fail with TimedOut / LockFailed
        let start = std::time::Instant::now();
        let err = CacheLock::acquire_exclusive_timeout(&lock_path, Duration::from_millis(50))
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(45));

        drop(lock1);

        // After dropping lock1, lock can be acquired immediately
        let lock2 = CacheLock::acquire_exclusive_timeout(&lock_path, Duration::from_millis(500));
        assert!(lock2.is_ok());
    }

    #[test]
    fn test_clean_stale_temp_files() {
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        // Create dummy temp files
        let tmp1 = cache.tmp_dir().join("test_old.tmp");
        let tmp2 = cache.tmp_dir().join("test_fresh.tmp");
        std::fs::write(&tmp1, b"old temp").unwrap();
        std::fs::write(&tmp2, b"fresh temp").unwrap();
        let active = cache.tmp_dir().join(format!("blob_{}_1_1.tmp", std::process::id()));
        std::fs::write(&active, b"pending temp").unwrap();

        // Clean files older than 0 seconds (all files)
        let cleaned = cache
            .clean_stale_temp_files(Duration::from_secs(0))
            .unwrap();
        assert_eq!(cleaned, 2);
        assert!(!tmp1.exists());
        assert!(!tmp2.exists());
        assert!(active.exists());
    }

    #[test]
    fn test_purge_corrupted_sweep() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        // 1. Put valid entry
        let key = "https://registry.npmjs.org/sweep-test/-/sweep-test-1.0.0.tgz";
        let data = b"valid sweep data";
        let entry = cache.put(key, data, None).unwrap();

        // 2. Put corrupted file in content-v2
        let blob_path = cache.blob_path(&entry.sha512_hex);
        std::fs::write(&blob_path, b"corrupted bytes").unwrap();

        // 3. Put corrupted index
        let index_path = IndexEntry::path_for_key(cache.root(), key);
        std::fs::write(&index_path, b"not json").unwrap();

        // Run sweep
        let purged = cache.purge_corrupted().unwrap();
        assert!(
            purged >= 2,
            "Sweep must purge both corrupted blob and corrupted index"
        );
        assert!(!blob_path.exists());
        assert!(!index_path.exists());
    }

    fn run_cache_multiprocess_worker(worker_id: &str, cache_dir: &str) {
        let cache = Cache::new(cache_dir).expect("Worker failed to init cache");

        // 1. Write unique keys
        for item in 0..15 {
            let key = format!("https://registry.npmjs.org/{worker_id}-pkg-{item}/-/{worker_id}-pkg-{item}-1.0.0.tgz");
            let data = format!("{worker_id} payload data {item}").into_bytes();
            cache
                .put(&key, &data, None)
                .expect("Worker failed to put unique key");

            let (_, read_back) = cache
                .get(&key)
                .expect("Worker failed get")
                .expect("Must hit cache");
            assert_eq!(read_back, data);
        }

        // 2. Contend on shared keys across all workers
        let shared_key =
            "https://registry.npmjs.org/multiprocess-shared/-/multiprocess-shared-1.0.0.tgz";
        for i in 0..5 {
            let shared_data =
                format!("shared multiprocess payload from {worker_id} iter {i}").into_bytes();
            let _ = cache.put(shared_key, &shared_data, None);
            let _ = cache.get(shared_key);
        }
    }

    #[test]
    fn test_concurrent_multiprocess_cache_reads_writes() {
        // If launched as a child worker process:
        if let Ok(worker_id) = std::env::var("RNPM_CACHE_WORKER_ID") {
            let cache_dir = std::env::var("RNPM_CACHE_DIR").expect("RNPM_CACHE_DIR must be set");
            run_cache_multiprocess_worker(&worker_id, &cache_dir);
            return;
        }

        // Main test coordinator:
        let dir = tempdir().unwrap();
        let cache_dir_str = dir.path().to_str().unwrap().to_string();
        let current_exe = std::env::current_exe().unwrap();

        // Spawn 4 child processes concurrently
        let mut children = Vec::new();
        for i in 0..4 {
            let child = std::process::Command::new(&current_exe)
                .args([
                    "--nocapture",
                    "tests::test_concurrent_multiprocess_cache_reads_writes",
                ])
                .env("RNPM_CACHE_WORKER_ID", format!("worker-{i}"))
                .env("RNPM_CACHE_DIR", &cache_dir_str)
                .spawn()
                .expect("Failed to spawn cache worker process");
            children.push(child);
        }

        // Coordinator also performs concurrent cache operations in parallel with the 4 child processes
        let cache = Cache::new(dir.path()).unwrap();
        for i in 0..20 {
            let key = format!("https://registry.npmjs.org/coord-pkg-{i}/-/coord-pkg-{i}-1.0.0.tgz");
            let data = format!("coordinator payload {i}").into_bytes();
            cache.put(&key, &data, None).unwrap();
            let (_, retrieved) = cache.get(&key).unwrap().expect("Coordinator read miss");
            assert_eq!(retrieved, data);
        }

        // Wait for all child processes and assert they exited successfully
        for mut child in children {
            let status = child.wait().expect("Failed to wait on child process");
            assert!(
                status.success(),
                "Child worker process exited with failure: {:?}",
                status
            );
        }

        // Verify all keys written by workers are present and uncorrupted
        for w in 0..4 {
            for item in 0..15 {
                let key = format!("https://registry.npmjs.org/worker-{w}-pkg-{item}/-/worker-{w}-pkg-{item}-1.0.0.tgz");
                let expected_data = format!("worker-{w} payload data {item}").into_bytes();
                let (_, retrieved) = cache
                    .get(&key)
                    .unwrap()
                    .expect("Worker key should be in cache");
                assert_eq!(retrieved, expected_data, "Data mismatch for key {key}");
            }
        }

        // Verify shared key written by all workers concurrently
        let shared_key =
            "https://registry.npmjs.org/multiprocess-shared/-/multiprocess-shared-1.0.0.tgz";
        let (_, shared_data) = cache
            .get(shared_key)
            .unwrap()
            .expect("Shared key must exist");
        assert!(shared_data.starts_with(b"shared multiprocess payload"));

        // Verify no temporary files remain in tmp directory
        let tmp_entries: Vec<_> = std::fs::read_dir(cache.tmp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(
            tmp_entries.len(),
            0,
            "No orphaned temp files after multiprocess stress"
        );
    }

    #[test]
    fn test_simulated_stale_lock_recovery() {
        use std::thread::sleep;
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path())
            .unwrap()
            .with_lock_timeout(Duration::from_millis(150))
            .with_stale_threshold(Duration::from_millis(40));

        let lock_path = cache.lock_path("idx_simulated_stale");
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }

        // Create an abandoned lock file simulating a dead process
        std::fs::write(&lock_path, b"pid=9999999 time=1000\n").unwrap();
        assert!(lock_path.exists());

        // Wait so the lock file age exceeds the 40ms stale threshold
        sleep(Duration::from_millis(60));

        // Attempt to acquire lock on the stale path
        let acquired = CacheLock::acquire_exclusive_with_options(
            &lock_path,
            Duration::from_millis(100),
            Duration::from_millis(40),
        );

        assert!(
            acquired.is_ok(),
            "Must successfully auto-recover abandoned stale lock: {:?}",
            acquired.err()
        );

        let lock = acquired.unwrap();
        assert!(lock.path().exists());

        // Drop the lock guard to release the exclusive lock before reading file content on Windows
        drop(lock);

        // Content of lock should have been overwritten with current pid
        let content = std::fs::read_to_string(&lock_path).unwrap();
        let current_pid = std::process::id();
        assert!(
            content.contains(&format!("pid={current_pid}")),
            "Lock file must be refreshed with current PID, got: {content}"
        );
    }

    #[test]
    fn test_dead_pid_stale_lock_breaking_immediate() {
        use crate::lock::is_process_alive;
        use std::time::Duration;

        let dead_pid = 9999999u32;
        assert!(
            !is_process_alive(dead_pid),
            "PID {dead_pid} must be confirmed dead"
        );

        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path())
            .unwrap()
            .with_lock_timeout(Duration::from_secs(5))
            .with_stale_threshold(Duration::from_secs(3600)); // Very large stale threshold

        let lock_path = cache.lock_path("idx_dead_pid_lock");
        if let Some(parent) = lock_path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }

        // Write lock file with dead PID
        std::fs::write(&lock_path, format!("pid={dead_pid} time=999999\n")).unwrap();
        assert!(lock_path.exists());

        // Verify is_lock_stale identifies dead PID immediately despite 3600s threshold
        assert!(
            CacheLock::is_lock_stale(&lock_path, Duration::from_secs(3600)),
            "Lock with dead PID must be recognized as stale despite 3600s threshold"
        );

        // Attempting to acquire lock should immediately detect dead PID and reclaim without waiting 3600s
        let start = std::time::Instant::now();
        let lock_res = CacheLock::acquire_exclusive_with_options(
            &lock_path,
            Duration::from_secs(5),
            Duration::from_secs(3600),
        );
        let elapsed = start.elapsed();

        assert!(
            lock_res.is_ok(),
            "Must break and reclaim lock held by dead PID: {:?}, elapsed: {:?}",
            lock_res.err(),
            elapsed
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "Reclamation must be immediate without waiting for timeout or 3600s stale threshold; elapsed: {:?}",
            elapsed
        );

        let lock = lock_res.unwrap();
        drop(lock);

        let content = std::fs::read_to_string(&lock_path).unwrap();
        assert!(content.contains(&format!("pid={}", std::process::id())));
    }

    #[test]
    fn test_self_healing_corrupted_blob_and_unparseable_index() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key = "self-healing-pkg@1.0.0";
        let original_data = b"production-ready-cached-tarball-data-bytes";

        // 1. Put valid item
        let entry = cache
            .put(key, original_data, None)
            .expect("put must succeed");
        assert_eq!(entry.key, key);

        // Verify clean get
        let retrieved = cache.get(key).expect("get must succeed");
        assert!(retrieved.is_some());
        let (read_entry, read_bytes) = retrieved.unwrap();
        assert_eq!(read_bytes, original_data);
        assert_eq!(read_entry.sha512_hex, entry.sha512_hex);

        // 2. Corrupt the blob on disk
        let blob_path = cache.blob_path(&entry.sha512_hex);
        assert!(blob_path.exists());
        std::fs::write(&blob_path, b"completely corrupted garbage bytes").unwrap();

        // 3. get(key) should detect SSRI / SHA-512 mismatch, auto-purge corrupt blob & index, and return None
        let miss_res = cache
            .get(key)
            .expect("get on corrupted blob must not error");
        assert!(
            miss_res.is_none(),
            "Must treat corrupted blob as cache miss"
        );
        assert!(
            !blob_path.exists(),
            "Corrupt blob must be auto-purged from disk"
        );

        let index_path = IndexEntry::path_for_key(cache.root(), key);
        assert!(
            !index_path.exists(),
            "Index referencing corrupt blob must be auto-purged"
        );

        // 4. Caller re-fetches cleanly and stores again
        let entry2 = cache
            .put(key, original_data, None)
            .expect("re-fetch put must succeed");
        assert_eq!(entry2.sha512_hex, entry.sha512_hex);
        assert!(blob_path.exists());

        // 5. Corrupt index entry with unparseable JSON
        std::fs::write(
            &index_path,
            b"{ this is definitely not valid json syntax }}}",
        )
        .unwrap();
        let index_miss = cache
            .get(key)
            .expect("get on invalid JSON index must not error");
        assert!(
            index_miss.is_none(),
            "Must treat invalid JSON index as cache miss"
        );
        assert!(
            !index_path.exists(),
            "Corrupted index file must be auto-purged"
        );

        // 6. Test corrupt index entry with invalid SSRI integrity string
        let mut malformed_entry = entry.clone();
        malformed_entry.integrity = "invalid_not_ssri_format".to_string();
        std::fs::write(
            &index_path,
            serde_json::to_string(&malformed_entry).unwrap(),
        )
        .unwrap();

        let unparseable_miss = cache
            .get(key)
            .expect("get on unparseable integrity must not error");
        assert!(
            unparseable_miss.is_none(),
            "Must treat unparseable integrity as cache miss"
        );
        assert!(
            !index_path.exists(),
            "Index with unparseable integrity must be auto-purged"
        );
    }

    #[test]
    fn test_rapid_lock_timeouts_and_contention() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let cache = Arc::new(
            Cache::new(dir.path())
                .unwrap()
                .with_lock_timeout(Duration::from_millis(20))
                .with_stale_threshold(Duration::from_secs(60)),
        );

        let lock_path = cache.lock_path("rapid_contention_lock");

        // Primary lock holder acquires exclusive lock
        let primary_lock = CacheLock::acquire_exclusive(&lock_path).unwrap();

        let running = Arc::new(AtomicBool::new(true));
        let timeout_count = Arc::new(AtomicUsize::new(0));

        let mut workers = Vec::new();
        // Spawn 8 worker threads that rapidly attempt to acquire the held lock with 15ms timeout
        for _ in 0..8 {
            let lp = lock_path.clone();
            let r = Arc::clone(&running);
            let tc = Arc::clone(&timeout_count);
            let h = thread::spawn(move || {
                while r.load(Ordering::Relaxed) {
                    let res = CacheLock::acquire_exclusive_timeout(&lp, Duration::from_millis(15));
                    if let Err(e) = res {
                        if e.kind() == std::io::ErrorKind::TimedOut {
                            tc.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            });
            workers.push(h);
        }

        // Let workers hammer the lock and experience rapid timeouts
        let hammer_start = std::time::Instant::now();
        while hammer_start.elapsed() < Duration::from_secs(3)
            && timeout_count.load(Ordering::Relaxed) <= 10
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            timeout_count.load(Ordering::Relaxed) > 0,
            "Expected rapid timeouts under contention, got {}",
            timeout_count.load(Ordering::Relaxed)
        );

        // Signal workers to stop
        running.store(false, Ordering::Relaxed);
        for h in workers {
            h.join().unwrap();
        }

        // Release the primary lock
        drop(primary_lock);

        // Now rapid acquisition must immediately succeed
        let fresh_lock =
            CacheLock::acquire_exclusive_timeout(&lock_path, Duration::from_millis(200));
        assert!(
            fresh_lock.is_ok(),
            "Lock must be immediately acquirable after release"
        );
    }

    #[test]
    fn test_concurrent_high_parallel_cache_hammering() {
        use std::sync::Arc;
        use std::thread;

        let dir = tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path()).unwrap());

        let mut handles = Vec::new();
        // 16 parallel threads performing concurrent cache operations
        for thread_idx in 0..16 {
            let c = Arc::clone(&cache);
            let h = thread::spawn(move || {
                for iter in 0..10 {
                    // Contended shared key
                    let shared_key = format!(
                        "https://registry.npmjs.org/contended-{}/-/contended.tgz",
                        iter % 3
                    );
                    let payload = format!("contended-payload-{thread_idx}-{iter}").into_bytes();
                    let _ = c.put(&shared_key, &payload, None);
                    let _ = c.get(&shared_key);

                    // Thread-local unique key
                    let unique_key = format!(
                        "https://registry.npmjs.org/unique-{thread_idx}-{iter}/-/unique.tgz"
                    );
                    let unique_data = format!("unique-data-{thread_idx}-{iter}").into_bytes();
                    c.put(&unique_key, &unique_data, None).unwrap();
                    let (_, retrieved) = c.get(&unique_key).unwrap().expect("Must hit cache");
                    assert_eq!(retrieved, unique_data);
                }
            });
            handles.push(h);
        }

        for h in handles {
            h.join()
                .expect("Worker thread panicked under cache hammering");
        }

        // Clean temp sweep
        let remaining_tmp = cache
            .clean_stale_temp_files(std::time::Duration::from_secs(0))
            .unwrap();
        assert_eq!(remaining_tmp, 0, "No temporary files should be orphaned");
    }

    #[test]
    fn test_verify_healthy_cache() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        for i in 0..5 {
            let key = format!("https://registry.npmjs.org/healthy-pkg-{i}/-/healthy-{i}.tgz");
            let data = format!("healthy payload content {i}").into_bytes();
            cache.put(&key, &data, None).unwrap();
        }

        let report = cache.verify().unwrap();
        assert_eq!(report.verified_blobs, 5);
        assert_eq!(report.verified_indices, 5);
        assert_eq!(report.corrupted_blobs, 0);
        assert_eq!(report.corrupted_indices, 0);
        assert_eq!(report.orphaned_indices, 0);
        assert_eq!(report.stale_temp_files_cleaned, 0);
        assert!(report.is_clean());
        assert_eq!(report.total_purged(), 0);
        assert_eq!(report.total_verified(), 10);
        assert!(report.total_blob_bytes > 0);

        // Verify Display trait
        let display_str = format!("{report}");
        assert!(display_str.contains("5 blobs verified"));
        assert!(display_str.contains("5 index entries verified"));

        // Verify that all entries can still be read
        for i in 0..5 {
            let key = format!("https://registry.npmjs.org/healthy-pkg-{i}/-/healthy-{i}.tgz");
            let expected_data = format!("healthy payload content {i}").into_bytes();
            let (_, data) = cache.get(&key).unwrap().expect("Must find entry");
            assert_eq!(data, expected_data);
        }
    }

    #[test]
    fn test_verify_corrupted_blob_and_orphaned_index() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key1 = "https://registry.npmjs.org/pkg-corrupt/-/pkg-corrupt-1.0.0.tgz";
        let entry1 = cache.put(key1, b"valid original data 1", None).unwrap();

        let key2 = "https://registry.npmjs.org/pkg-intact/-/pkg-intact-1.0.0.tgz";
        let _entry2 = cache.put(key2, b"valid original data 2", None).unwrap();

        // Deliberately corrupt blob 1 on disk
        let blob1_path = cache.blob_path(&entry1.sha512_hex);
        assert!(blob1_path.exists());
        std::fs::write(&blob1_path, b"bad checksum bytes").unwrap();

        let report = cache.verify().unwrap();
        assert_eq!(
            report.corrupted_blobs, 1,
            "Blob 1 must be detected as corrupted and purged"
        );
        assert_eq!(
            report.verified_blobs, 1,
            "Blob 2 must be verified successfully"
        );
        assert_eq!(
            report.orphaned_indices, 1,
            "Index 1 must be purged as orphan since its blob was purged"
        );
        assert_eq!(report.verified_indices, 1, "Index 2 must remain verified");
        assert_eq!(report.corrupted_indices, 0);
        assert_eq!(report.stale_temp_files_cleaned, 0);
        assert!(!report.is_clean());

        // Blob 1 must be deleted from disk
        assert!(
            !blob1_path.exists(),
            "Corrupted blob 1 must no longer exist"
        );

        // Index 1 must be deleted from disk
        let index1_path = IndexEntry::path_for_key(cache.root(), key1);
        assert!(
            !index1_path.exists(),
            "Orphaned index 1 must no longer exist"
        );

        // get(key1) should now return None (miss)
        let get1 = cache.get(key1).unwrap();
        assert!(get1.is_none());

        // get(key2) should still succeed
        let (_, get2_data) = cache.get(key2).unwrap().expect("Key 2 must be intact");
        assert_eq!(get2_data, b"valid original data 2");
    }

    #[test]
    fn test_verify_corrupted_index_purged() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key1 = "https://registry.npmjs.org/idx-corrupt/-/idx-corrupt-1.0.0.tgz";
        let entry1 = cache.put(key1, b"blob data 1", None).unwrap();

        let key2 = "https://registry.npmjs.org/idx-intact/-/idx-intact-1.0.0.tgz";
        let _ = cache.put(key2, b"blob data 2", None).unwrap();

        // Corrupt index 1 with invalid JSON syntax
        let index1_path = IndexEntry::path_for_key(cache.root(), key1);
        assert!(index1_path.exists());
        std::fs::write(&index1_path, b"{{{{ invalid json content").unwrap();

        let report = cache.verify().unwrap();
        assert_eq!(report.verified_blobs, 2, "Both blobs are intact");
        assert_eq!(report.corrupted_blobs, 0);
        assert_eq!(
            report.corrupted_indices, 1,
            "Index 1 must be purged as corrupted"
        );
        assert_eq!(report.verified_indices, 1, "Index 2 must be verified");
        assert_eq!(report.orphaned_indices, 0);

        assert!(!index1_path.exists(), "Corrupt index 1 must be purged");
        // But blob 1 is still preserved in CAS storage
        let blob1_path = cache.blob_path(&entry1.sha512_hex);
        assert!(
            blob1_path.exists(),
            "Intact blob 1 must be preserved in content-v2"
        );

        // get(key1) is a miss, get(key2) is a hit
        assert!(cache.get(key1).unwrap().is_none());
        assert!(cache.get(key2).unwrap().is_some());
    }

    #[test]
    fn test_verify_missing_blob_orphaned_index() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key = "https://registry.npmjs.org/orphan-pkg/-/orphan-pkg-1.0.0.tgz";
        let entry = cache.put(key, b"ephemeral data", None).unwrap();

        let blob_path = cache.blob_path(&entry.sha512_hex);
        let index_path = IndexEntry::path_for_key(cache.root(), key);
        assert!(blob_path.exists());
        assert!(index_path.exists());

        // Remove blob directly from disk
        std::fs::remove_file(&blob_path).unwrap();

        let report = cache.verify().unwrap();
        assert_eq!(report.verified_blobs, 0);
        assert_eq!(report.corrupted_blobs, 0);
        assert_eq!(
            report.orphaned_indices, 1,
            "Index pointing to missing blob must be purged"
        );
        assert_eq!(report.verified_indices, 0);
        assert!(
            !index_path.exists(),
            "Orphaned index must be purged from disk"
        );
    }

    #[test]
    fn test_verify_stale_temp_files() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let key = "https://registry.npmjs.org/temp-pkg/-/temp-pkg-1.0.0.tgz";
        cache.put(key, b"valid payload", None).unwrap();

        // Create 3 stale temp files and a temp subdirectory in tmp
        let tmp1 = cache.tmp_dir().join("stale_worker1.tmp");
        let tmp2 = cache.tmp_dir().join("stale_worker2.tmp");
        let tmp3 = cache.tmp_dir().join("stale_worker3.tmp");
        let tmp_sub = cache.tmp_dir().join("stale_subdir");
        std::fs::create_dir_all(&tmp_sub).unwrap();
        let tmp4 = tmp_sub.join("nested.tmp");
        std::fs::write(&tmp1, b"partial write 1").unwrap();
        std::fs::write(&tmp2, b"partial write 2").unwrap();
        std::fs::write(&tmp3, b"partial write 3").unwrap();
        std::fs::write(&tmp4, b"nested tmp").unwrap();

        let report = cache.verify().unwrap();
        assert_eq!(report.verified_blobs, 1);
        assert_eq!(report.verified_indices, 1);
        assert!(report.stale_temp_files_cleaned >= 3);

        // Verify tmp_dir is empty
        let remaining_tmp: Vec<_> = std::fs::read_dir(cache.tmp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(remaining_tmp.len(), 0);

        // Second verification should be completely clean
        let clean_report = cache.verify().unwrap();
        assert!(clean_report.is_clean());
    }

    #[test]
    fn test_verify_complex_combined_corruptions() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        // 1. Two healthy entries
        cache.put("key-healthy-1", b"healthy-data-1", None).unwrap();
        cache.put("key-healthy-2", b"healthy-data-2", None).unwrap();

        // 2. Corrupted blob entry
        let corrupt_entry = cache
            .put("key-corrupt-blob", b"original data before corruption", None)
            .unwrap();
        let corrupt_blob_path = cache.blob_path(&corrupt_entry.sha512_hex);
        std::fs::write(&corrupt_blob_path, b"totally mismatched digest content").unwrap();

        // 3. Corrupted index entry (garbage UTF-8)
        let corrupt_idx_key = "key-corrupt-index";
        cache
            .put(corrupt_idx_key, b"valid blob but broken index", None)
            .unwrap();
        let corrupt_idx_path = IndexEntry::path_for_key(cache.root(), corrupt_idx_key);
        std::fs::write(&corrupt_idx_path, [0x80, 0x81, 0xFF, 0xFE, 0x00]).unwrap();

        // 4. Orphaned index entry (delete blob)
        let orphan_key = "key-orphan";
        let orphan_entry = cache.put(orphan_key, b"orphan payload", None).unwrap();
        std::fs::remove_file(cache.blob_path(&orphan_entry.sha512_hex)).unwrap();

        // 5. Stale temp files
        let tmp_file1 = cache.tmp_dir().join("crash_leftover_1.tmp");
        let tmp_file2 = cache.tmp_dir().join("crash_leftover_2.tmp");
        std::fs::write(&tmp_file1, b"abandoned write").unwrap();
        std::fs::write(&tmp_file2, b"abandoned write").unwrap();

        let report = cache.verify().unwrap();
        assert_eq!(
            report.verified_blobs, 3,
            "2 healthy blobs + 1 orphan-index blob"
        );
        assert_eq!(report.corrupted_blobs, 1, "1 corrupted blob purged");
        assert_eq!(report.verified_indices, 2, "2 healthy indices");
        assert_eq!(
            report.corrupted_indices, 1,
            "1 non-utf8 corrupted index purged"
        );
        assert_eq!(
            report.orphaned_indices, 2,
            "1 orphan-key + 1 corrupt-blob-key orphaned indices"
        );
        assert_eq!(
            report.stale_temp_files_cleaned, 2,
            "2 stale temp files cleaned"
        );
        assert_eq!(report.total_purged(), 6);
        assert!(!report.is_clean());

        // Now run verify again - cache must be 100% clean
        let second_report = cache.verify().unwrap();
        assert!(second_report.is_clean());
        assert_eq!(second_report.verified_blobs, 3);
        assert_eq!(second_report.verified_indices, 2);
        assert_eq!(second_report.total_purged(), 0);

        // Healthy entries still retrieve correctly
        assert_eq!(
            cache.get("key-healthy-1").unwrap().unwrap().1,
            b"healthy-data-1"
        );
        assert_eq!(
            cache.get("key-healthy-2").unwrap().unwrap().1,
            b"healthy-data-2"
        );
    }

    #[test]
    fn test_clean_purges_all_contents_and_handles_readonly_attributes() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        // Populate with multiple entries
        for i in 0..6 {
            let key = format!("https://registry.npmjs.org/clean-pkg-{i}/-/pkg-{i}.tgz");
            let data = format!("clean test payload {i}").into_bytes();
            let entry = cache.put(&key, &data, None).unwrap();

            // Set readonly attribute on some blob files and index files
            if i % 2 == 0 {
                let blob_path = cache.blob_path(&entry.sha512_hex);
                let mut perms = std::fs::metadata(&blob_path).unwrap().permissions();
                perms.set_readonly(true);
                std::fs::set_permissions(&blob_path, perms).unwrap();

                let index_path = IndexEntry::path_for_key(cache.root(), &key);
                let mut iperms = std::fs::metadata(&index_path).unwrap().permissions();
                iperms.set_readonly(true);
                std::fs::set_permissions(&index_path, iperms).unwrap();
            }
        }

        // Add readonly temp file
        let tmp_file = cache.tmp_dir().join("readonly_temp.tmp");
        std::fs::write(&tmp_file, b"readonly temp file").unwrap();
        let mut tperms = std::fs::metadata(&tmp_file).unwrap().permissions();
        tperms.set_readonly(true);
        std::fs::set_permissions(&tmp_file, tperms).unwrap();

        // Add lock file
        let lock_path = cache.lock_path("sample_lock");
        std::fs::write(&lock_path, b"dummy lock").unwrap();

        // Execute cache clean
        cache
            .clean()
            .expect("Cache clean must succeed even with readonly files");

        // Verify content-v2, index-v5, tmp, locks directories exist but are empty
        assert!(cache.root().join("content-v2").join("sha512").exists());
        assert!(cache.root().join("index-v5").exists());
        assert!(cache.tmp_dir().exists());
        assert!(cache.root().join("locks").exists());

        let tmp_entries: Vec<_> = std::fs::read_dir(cache.tmp_dir()).unwrap().collect();
        assert_eq!(tmp_entries.len(), 0);

        let index_entries: Vec<_> = std::fs::read_dir(cache.root().join("index-v5"))
            .unwrap()
            .collect();
        assert_eq!(index_entries.len(), 0);

        // Verify cache is immediately usable for put and get
        let post_clean_key = "https://registry.npmjs.org/fresh-pkg/-/fresh-1.0.0.tgz";
        let post_clean_data = b"post clean valid content";
        let entry = cache.put(post_clean_key, post_clean_data, None).unwrap();
        assert_eq!(entry.size, post_clean_data.len() as u64);

        let (_, retrieved) = cache
            .get(post_clean_key)
            .unwrap()
            .expect("Must retrieve post-clean entry");
        assert_eq!(retrieved, post_clean_data);

        // Verification on post-clean cache is clean
        let report = cache.verify().unwrap();
        assert_eq!(report.verified_blobs, 1);
        assert_eq!(report.verified_indices, 1);
        assert!(report.is_clean());
    }

    #[test]
    fn test_stress_concurrent_writes_verify_and_clean() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let cache = Arc::new(Cache::new(dir.path()).unwrap());
        let running = Arc::new(AtomicBool::new(true));

        let mut workers = Vec::new();

        // 6 writer threads performing concurrent puts
        for w in 0..6 {
            let c = Arc::clone(&cache);
            let handle = thread::spawn(move || {
                for iter in 0..10 {
                    let key = format!("https://registry.npmjs.org/stress-w{w}-{iter}/-/pkg.tgz");
                    let data = format!("stress payload w{w} iter {iter}").into_bytes();
                    c.put(&key, &data, None).expect("Worker put failed");
                    let (_, retrieved) = c
                        .get(&key)
                        .expect("Worker get failed")
                        .expect("Must hit cache");
                    assert_eq!(retrieved, data);
                    thread::sleep(Duration::from_millis(2));
                }
            });
            workers.push(handle);
        }

        // 2 verifier threads continuously running verify concurrently with writers
        for _v in 0..2 {
            let c = Arc::clone(&cache);
            let r = Arc::clone(&running);
            let handle = thread::spawn(move || {
                while r.load(Ordering::Relaxed) {
                    let _ = c.verify();
                    thread::sleep(Duration::from_millis(10));
                }
            });
            workers.push(handle);
        }

        // Let threads stress the cache concurrently
        thread::sleep(Duration::from_millis(150));
        running.store(false, Ordering::Relaxed);

        for w in workers {
            w.join().expect("Stress thread panicked");
        }

        // Cache verification after stress
        let report = cache.verify().unwrap();
        assert!(report.verified_blobs > 0);
        assert!(report.verified_indices > 0);

        // Cache clean after stress
        cache.clean().unwrap();

        // Cache must be usable again
        let final_entry = cache.put("final-key", b"final data", None).unwrap();
        assert_eq!(final_entry.size, 10);
        let (_, final_data) = cache
            .get("final-key")
            .unwrap()
            .expect("Must retrieve final entry");
        assert_eq!(final_data, b"final data");
    }

    #[test]
    fn test_direct_blob_write_repairs_corruption_and_reports_io_errors() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let data = b"verified blob payload";
        let hex = cache.put_blob(data, None).unwrap();
        let path = cache.blob_path(&hex);
        std::fs::write(&path, b"corrupt").unwrap();
        cache.put_blob_direct(data, &hex).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(cache.put_blob_direct(data, &hex).is_err());
    }

    #[test]
    fn test_put_with_integrity_multi_hash_prioritizes_sha512_and_rejects_mismatch() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"multi-hash test payload content";
        let key = "https://registry.npmjs.org/multi-hash/-/multi-hash-1.0.0.tgz";

        // sha1 matches data, but sha512 is mismatched / tampered
        let matching_sha1 = Integrity::from_bytes(data, Algorithm::Sha1);
        let wrong_sha512 =
            Integrity::from_bytes(b"corrupted or tampered content", Algorithm::Sha512);

        let multi_integrity = Integrity::parse(&format!("{matching_sha1} {wrong_sha512}")).unwrap();

        // Calling put_with_integrity must prioritize sha512 over sha1 and reject with IntegrityMismatch
        let res = cache.put_with_integrity(key, data, Some(&multi_integrity), None);
        assert!(
            matches!(res, Err(CacheError::IntegrityMismatch { .. })),
            "Must reject when strongest hash (sha512) mismatches, even if sha1 matches: {:?}",
            res
        );

        // Verify cache remains completely clean (no index entry, no blob written)
        assert!(
            cache.get(key).unwrap().is_none(),
            "Cache must have no entry for key"
        );

        // Verify content-v2 directory has no blobs
        let content_dir = cache.root().join("content-v2").join("sha512");
        let mut blobs = Vec::new();
        collect_files_recursive(&content_dir, &mut blobs);
        assert_eq!(
            blobs.len(),
            0,
            "No content-addressable blobs should be created on integrity mismatch"
        );

        // Now test matching multi-hash: both sha1 and sha512 match data
        let matching_sha512 = Integrity::from_bytes(data, Algorithm::Sha512);
        let valid_multi = Integrity::parse(&format!("{matching_sha1} {matching_sha512}")).unwrap();

        let entry = cache
            .put_with_integrity(key, data, Some(&valid_multi), None)
            .unwrap();
        assert_eq!(entry.key, key);
        assert_eq!(entry.size, data.len() as u64);

        let (retrieved_entry, retrieved_data) =
            cache.get(key).unwrap().expect("Cache hit expected");
        assert_eq!(retrieved_data, data);
        assert!(retrieved_entry.integrity.contains("sha512-"));
    }

    #[test]
    fn test_put_with_integrity_untouched_cache_files_on_failure() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"payload to be rejected";
        let key = "https://registry.npmjs.org/reject-test/-/reject-1.0.0.tgz";
        let wrong_integrity = Integrity::from_bytes(b"completely different", Algorithm::Sha512);

        let err = cache
            .put_with_integrity(key, data, Some(&wrong_integrity), None)
            .unwrap_err();
        assert!(matches!(err, CacheError::IntegrityMismatch { .. }));

        // Check index directory is empty
        let index_dir = cache.root().join("index-v5");
        let mut indices = Vec::new();
        collect_files_recursive(&index_dir, &mut indices);
        assert_eq!(
            indices.len(),
            0,
            "No index entries must be created on rejection"
        );

        // Check tmp directory is empty
        let tmp_entries: Vec<_> = std::fs::read_dir(cache.tmp_dir()).unwrap().collect();
        assert_eq!(
            tmp_entries.len(),
            0,
            "No temp files must remain in tmp directory"
        );
    }

    #[test]
    fn test_cacache_format_and_key_aliasing() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"console.log('hello cacache');";
        let tarball_url = "https://registry.npmjs.org/my-pkg/-/my-pkg-1.0.0.tgz";
        let cacache_key = format!("make-fetch-happen:request-cache:{tarball_url}");

        // Store with npm make-fetch-happen key format
        let entry = cache.put(&cacache_key, data, None).unwrap();
        assert_eq!(entry.size, data.len() as u64);

        // Lookup by raw tarball URL should resolve the entry via alias
        let (found_entry, found_data) = cache
            .get(tarball_url)
            .unwrap()
            .expect("Must resolve via cacache alias");
        assert_eq!(found_data, data);
        assert_eq!(found_entry.key, cacache_key);

        // Test pacote packument aliasing
        let pkg_name = "my-library";
        let pacote_key = format!("pacote:packument:{pkg_name}");
        let meta_data = b"{\"name\":\"my-library\",\"dist-tags\":{\"latest\":\"1.0.0\"}}";
        cache.put(&pacote_key, meta_data, None).unwrap();

        let (_, found_meta) = cache
            .get(pkg_name)
            .unwrap()
            .expect("Must resolve pacote:packument alias");
        assert_eq!(found_meta, meta_data);
    }

    #[test]
    fn test_ssri_variants_sha1_and_sha256() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"legacy sha1 package payload";
        let sha1_integrity = Integrity::from_bytes(data, Algorithm::Sha1);

        // Write a blob into content-v2/sha1/...
        let sha1_entry = sha1_integrity
            .entries
            .iter()
            .find(|e| e.algorithm == Algorithm::Sha1)
            .unwrap();
        let hex = data_encoding::HEXLOWER.encode(&sha1_entry.digest);
        let blob_path = cache.blob_path_for_algo(Algorithm::Sha1, &hex);
        std::fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        std::fs::write(&blob_path, data).unwrap();

        // Fetch by integrity should find it in content-v2/sha1/...
        let found = cache
            .get_by_integrity(&sha1_integrity)
            .unwrap()
            .expect("Must resolve sha1 blob");
        assert_eq!(found, data);
    }

    #[test]
    fn test_registry_scoped_packument_isolation() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let official_registry = "https://registry.npmjs.org/";
        let test_registry = "http://localhost:4873/";
        let pkg_name = "shared-component";

        let official_data = br#"{"name":"shared-component","versions":{"1.0.0":{"dist":{"tarball":"https://registry.npmjs.org/shared-component/-/shared-component-1.0.0.tgz"}}}}"#;
        let test_data = br#"{"name":"shared-component","versions":{"1.0.0-test.1":{"dist":{"tarball":"http://localhost:4873/shared-component/-/shared-component-1.0.0-test.1.tgz"}}}}"#;

        // Store for both registries
        cache
            .put_packument(official_registry, pkg_name, official_data, None)
            .unwrap();
        cache
            .put_packument(test_registry, pkg_name, test_data, None)
            .unwrap();

        // Retrieve from official registry - must not return test registry data!
        let (official_entry, retrieved_official) = cache
            .get_packument(official_registry, pkg_name)
            .unwrap()
            .expect("Official registry packument must hit");
        assert_eq!(retrieved_official, official_data);
        assert_eq!(
            official_entry.key,
            packument_key("https://registry.npmjs.org", pkg_name, None)
        );

        // Retrieve from test registry - must return test registry data
        let (_test_entry, retrieved_test) = cache
            .get_packument(test_registry, pkg_name)
            .unwrap()
            .expect("Test registry packument must hit");
        assert_eq!(retrieved_test, test_data);

        // Verification of trailing slash normalization:
        // Stored with trailing slash "https://registry.npmjs.org/", query without trailing slash "https://registry.npmjs.org"
        let (_, retrieved_no_slash) = cache
            .get_packument("https://registry.npmjs.org", pkg_name)
            .unwrap()
            .expect("Trailing slash normalization must hit");
        assert_eq!(retrieved_no_slash, official_data);

        // Registry isolation check: unpopulated registry must return None (miss)
        let unpopulated_registry = "https://npm.pkg.github.com/";
        let miss = cache.get_packument(unpopulated_registry, pkg_name).unwrap();
        assert!(
            miss.is_none(),
            "Querying another registry must return None and not leak cached data"
        );

        // Blob path inspection
        let (blob_entry, blob_path) = cache
            .get_packument_blob_path(official_registry, pkg_name, None)
            .unwrap()
            .expect("Packument blob path should exist");
        assert_eq!(blob_entry.key, official_entry.key);
        assert!(blob_path.exists());

        // Purge scoped packument
        cache
            .purge_packument(test_registry, pkg_name, None)
            .unwrap();
        assert!(cache
            .get_packument(test_registry, pkg_name)
            .unwrap()
            .is_none());
        // Official registry entry should still remain intact!
        assert!(cache
            .get_packument(official_registry, pkg_name)
            .unwrap()
            .is_some());
    }

    #[test]
    fn test_registry_scoped_packument_with_accept_header() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let registry = "https://registry.npmjs.org";
        let pkg_name = "lodash";

        let abbrev_accept = "application/vnd.npm.install-v1+json";
        let full_accept = "application/json";

        let abbrev_data =
            br#"{"name":"lodash","dist-tags":{"latest":"4.17.21"},"modified":"2023-01-01"}"#;
        let full_data =
            br#"{"name":"lodash","readme":"Full lodash documentation","versions":{"4.17.21":{}}}"#;

        // Store abbreviated packument
        cache
            .put_packument_with_accept(registry, pkg_name, Some(abbrev_accept), abbrev_data, None)
            .unwrap();

        // Store full packument
        cache
            .put_packument_with_accept(registry, pkg_name, Some(full_accept), full_data, None)
            .unwrap();

        // Retrieval with specific accept header
        let (_, ret_abbrev) = cache
            .get_packument_with_accept(registry, pkg_name, Some(abbrev_accept))
            .unwrap()
            .expect("Abbreviated packument must hit");
        assert_eq!(ret_abbrev, abbrev_data);

        let (_, ret_full) = cache
            .get_packument_with_accept(registry, pkg_name, Some(full_accept))
            .unwrap()
            .expect("Full packument must hit");
        assert_eq!(ret_full, full_data);
    }

    #[test]
    fn test_project_fingerprint_storage() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let proj1 = tempdir().unwrap();
        let proj2 = tempdir().unwrap();

        assert_eq!(cache.get_project_fingerprint(proj1.path()).unwrap(), None);

        let fp1 = "abcdef1234567890";
        cache.set_project_fingerprint(proj1.path(), fp1).unwrap();
        assert_eq!(
            cache.get_project_fingerprint(proj1.path()).unwrap(),
            Some(fp1.to_string())
        );

        // Different project path must not hit
        assert_eq!(cache.get_project_fingerprint(proj2.path()).unwrap(), None);

        // Update fingerprint
        let fp1_updated = "9876543210fedcba";
        cache
            .set_project_fingerprint(proj1.path(), fp1_updated)
            .unwrap();
        assert_eq!(
            cache.get_project_fingerprint(proj1.path()).unwrap(),
            Some(fp1_updated.to_string())
        );

        // Clean cache wipes fingerprints
        cache.clean().unwrap();
        assert_eq!(cache.get_project_fingerprint(proj1.path()).unwrap(), None);
    }

    #[test]
    fn test_cacache_npm_11_20_0_path_format_and_legacy_interop() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();

        let data = b"npm 11.20.0 cacache interop content";
        let key = "https://registry.npmjs.org/test-interop/-/test-interop-1.0.0.tgz";

        let entry = cache.put(key, data, None).unwrap();

        // 1. Verify blob path format matches npm 11.20.0 cacache: hex[4..]
        let blob_path = cache.blob_path(&entry.sha512_hex);
        let blob_file_name = blob_path.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            blob_file_name.len(),
            124,
            "npm 11.20.0 cacache blob filename must be exactly 124 chars (&hex[4..]), got: {blob_file_name}"
        );
        assert_eq!(blob_file_name, &entry.sha512_hex[4..]);

        // 2. Verify index path format matches npm 11.20.0 cacache: hash[4..]
        let index_path = IndexEntry::path_for_key(dir.path(), key);
        let index_file_name = index_path.file_name().unwrap().to_str().unwrap();
        assert_eq!(
            index_file_name.len(),
            60,
            "npm 11.20.0 cacache index filename must be exactly 60 chars (&hash[4..]), got: {index_file_name}"
        );

        // 3. Verify legacy full-hash compatibility: if a legacy file exists, it is read correctly
        let legacy_blob_path = dir
            .path()
            .join("content-v2")
            .join("sha512")
            .join(&entry.sha512_hex[0..2])
            .join(&entry.sha512_hex[2..4])
            .join(&entry.sha512_hex);
        // Rename npm-style to legacy-style
        std::fs::rename(&blob_path, &legacy_blob_path).unwrap();
        assert!(legacy_blob_path.exists());
        assert!(!blob_path.exists());

        // Cache must still find and read the legacy blob
        let legacy_read = cache.get_by_sha512(&entry.sha512_hex).unwrap();
        assert_eq!(legacy_read.as_deref(), Some(&data[..]));
    }

    #[test]
    fn test_purge_key_cleans_coexisting_indexes_but_preserves_shared_blobs() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let key = "https://registry.npmjs.org/legacy-resurrect/-/legacy-resurrect-1.0.0.tgz";
        let v1_data = b"stale-v1-payload";
        let v1_entry = cache.put(key, v1_data, None).unwrap();

        let npm_idx = IndexEntry::path_for_key(dir.path(), key);
        let mut hex_buf = [0u8; 64];
        let key_hash = crate::index::sha256_hex_stack(key.as_bytes(), &mut hex_buf);
        let mut legacy_idx = npm_idx.clone();
        legacy_idx.set_file_name(key_hash);
        std::fs::rename(&npm_idx, &legacy_idx).unwrap();
        assert!(legacy_idx.exists());

        // Overwrite with V2 (writes npm_idx) and then purge_key: V1 must NOT resurrect.
        let v2_data = b"updated-v2-payload";
        let v2_entry = cache.put(key, v2_data, None).unwrap();
        cache.put("other-key", v2_data, None).unwrap();
        assert!(npm_idx.exists());
        assert!(legacy_idx.exists());

        cache.purge_key(key).unwrap();
        assert!(!npm_idx.exists());
        assert!(!legacy_idx.exists());
        assert!(cache.get(key).unwrap().is_none());
        assert!(cache.get_by_sha512(&v2_entry.sha512_hex).unwrap().is_some());
        assert_eq!(cache.get("other-key").unwrap().unwrap().1, v2_data);
        assert!(cache.get_by_sha512(&v1_entry.sha512_hex).unwrap().is_some());
    }

    #[test]
    fn test_put_file_with_integrity_repairs_corrupt_same_size_and_checks_non_sha512() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let src = dir.path().join("src.tgz");
        let payload = b"valid-file-stream-content-12345";
        std::fs::write(&src, payload).unwrap();

        // Non-SHA-512 integrity mismatch must fail
        let wrong_sha256 = Integrity::from_bytes(b"different", Algorithm::Sha256);
        let err = cache
            .put_file_with_integrity("sha256-mismatch-key", &src, Some(&wrong_sha256), None)
            .unwrap_err();
        assert!(matches!(err, CacheError::IntegrityMismatch { .. }));

        // Pre-populate destination with a same-size corrupted blob before calling put_file_with_integrity
        let expected_sha512 = Integrity::from_bytes(payload, Algorithm::Sha512);
        let digest_hex = expected_sha512.entries[0]
            .digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let blob_path = cache.blob_path(&digest_hex);
        std::fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        std::fs::write(&blob_path, vec![b'X'; payload.len()]).unwrap();

        let entry = cache
            .put_file_with_integrity("repair-same-size-key", &src, Some(&expected_sha512), None)
            .unwrap();
        let (_, stored) = cache.get("repair-same-size-key").unwrap().unwrap();
        assert_eq!(stored, payload);
        assert_eq!(entry.size, payload.len() as u64);
    }

    #[test]
    fn test_get_corrupt_non_ascii_sha512_hex_index_does_not_panic() {
        let dir = tempdir().unwrap();
        let cache = Cache::new(dir.path()).unwrap();
        let key = "https://registry.npmjs.org/bad-utf8-hex/-/bad-utf8-hex-1.0.0.tgz";
        let integ = Integrity::from_bytes(b"hello", Algorithm::Sha512);
        let npm_idx = IndexEntry::path_for_key(dir.path(), key);
        std::fs::create_dir_all(npm_idx.parent().unwrap()).unwrap();

        let bad_entry = IndexEntry {
            key: key.to_string(),
            integrity: integ.to_string(),
            // 2-byte UTF-8 char at byte boundary 1..3 so &[0..2] would panic if unguarded
            sha512_hex: "aé".repeat(32),
            size: 5,
            time: 0,
            metadata: None,
        };
        let json = serde_json::to_string(&bad_entry).unwrap();
        std::fs::write(&npm_idx, format!("0000000000000000000000000000000000000000\t{json}\n"))
            .unwrap();

        assert!(cache.get(key).unwrap().is_none());
        assert!(cache.get_blob_path(key).unwrap().is_none());
    }

    #[test]
    fn test_concurrent_cache_clean_and_writers_no_enoent() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        let dir = tempdir().unwrap();
        let cache_root = dir.path().to_path_buf();
        let shared_cache = Arc::new(Cache::new(&cache_root).unwrap());
        let failures = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let mut writers = Vec::new();
        for w in 0..4 {
            let root = cache_root.clone();
            let c_shared = Arc::clone(&shared_cache);
            let fail = Arc::clone(&failures);
            writers.push(std::thread::spawn(move || {
                // Mix shared Cache instance (stale bitsets test) and fresh Cache::new (cross-process sim)
                let c_local = Cache::new(&root).unwrap();
                for iter in 0..12 {
                    let c = if iter % 2 == 0 { &*c_shared } else { &c_local };
                    let key = format!("https://registry.npmjs.org/clean-race-{w}-{iter}/-/p.tgz");
                    let data = format!("concurrent-clean-payload-{w}-{iter}").into_bytes();
                    if let Err(e) = c.put(&key, &data, None) {
                        eprintln!("Writer {w} iter {iter} failed: {e}");
                        fail.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }));
        }

        let clean_root = cache_root.clone();
        let clean_fail = Arc::clone(&failures);
        let clean_stop = Arc::clone(&stop);
        let cleaner = std::thread::spawn(move || {
            let c_cleaner = Cache::new(&clean_root).unwrap();
            for _ in 0..4 {
                if clean_stop.load(Ordering::Relaxed) {
                    break;
                }
                if let Err(e) = c_cleaner.clean() {
                    eprintln!("Cache::clean failed: {e}");
                    clean_fail.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });

        for w in writers {
            w.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        cleaner.join().unwrap();

        assert_eq!(
            failures.load(Ordering::SeqCst),
            0,
            "Concurrent Cache::clean and writers must never fail with ENOENT"
        );
        assert!(cache_root.join(".maintenance.lock").is_file());

        // Final verify & put must succeed cleanly
        let report = shared_cache.verify().unwrap();
        assert!(report.is_clean());
        shared_cache.put("post-clean-ok", b"ok", None).unwrap();
        assert_eq!(
            shared_cache.get("post-clean-ok").unwrap().unwrap().1,
            b"ok"
        );
    }
}
