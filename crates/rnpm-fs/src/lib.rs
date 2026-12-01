#![allow(
    clippy::permissions_set_readonly_false,
    clippy::manual_strip,
    clippy::match_like_matches_macro
)]

pub mod atomic;
pub mod block_clone;
pub mod error;
pub mod junction;
pub mod node_writer;
pub mod parallel;
pub mod path;
pub mod pool;
pub mod tarball;
pub mod writer;

#[doc(hidden)]
pub mod fast_hash {
    use std::collections::{HashMap, HashSet};
    use std::hash::{BuildHasher, Hasher};
    use std::sync::OnceLock;

    fn process_hash_seed() -> u64 {
        static SEED: OnceLock<u64> = OnceLock::new();
        *SEED.get_or_init(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e37_79b9_7f4a_7c15);
            let addr = (&SEED as *const OnceLock<u64>) as u64;
            nanos ^ addr.rotate_left(17) ^ 0x517c_c1b7_2722_0a95
        })
    }

    pub struct FxHasher {
        hash: u64,
    }

    impl Default for FxHasher {
        #[inline]
        fn default() -> Self {
            Self {
                hash: process_hash_seed(),
            }
        }
    }

    const K: u64 = 0x517c_c1b7_2722_0a95;

    impl FxHasher {
        #[inline]
        fn add(&mut self, val: u64) {
            self.hash = (self.hash.rotate_left(5) ^ val).wrapping_mul(K);
        }
    }

    impl Hasher for FxHasher {
        #[inline]
        fn finish(&self) -> u64 {
            self.hash
        }

        #[inline]
        fn write(&mut self, mut bytes: &[u8]) {
            while bytes.len() >= 8 {
                let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
                self.add(word);
                bytes = &bytes[8..];
            }
            if bytes.len() >= 4 {
                let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
                self.add(word);
                bytes = &bytes[4..];
            }
            if bytes.len() >= 2 {
                let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
                self.add(word);
                bytes = &bytes[2..];
            }
            if let Some(&b) = bytes.first() {
                self.add(b as u64);
            }
        }

        #[inline]
        fn write_u8(&mut self, i: u8) {
            self.add(i as u64);
        }
        #[inline]
        fn write_u16(&mut self, i: u16) {
            self.add(i as u64);
        }
        #[inline]
        fn write_u32(&mut self, i: u32) {
            self.add(i as u64);
        }
        #[inline]
        fn write_u64(&mut self, i: u64) {
            self.add(i);
        }
        #[inline]
        fn write_usize(&mut self, i: usize) {
            self.add(i as u64);
        }
    }

    #[derive(Clone, Default)]
    pub struct FxBuildHasher {
        seed: u64,
    }

    impl BuildHasher for FxBuildHasher {
        type Hasher = FxHasher;

        #[inline]
        fn build_hasher(&self) -> Self::Hasher {
            FxHasher { hash: self.seed }
        }
    }

    pub type FxHashMap<K, V> = HashMap<K, V, FxBuildHasher>;
    pub type FxHashSet<K> = HashSet<K, FxBuildHasher>;

    #[inline]
    pub fn fx_map<K, V>(cap: usize) -> FxHashMap<K, V> {
        HashMap::with_capacity_and_hasher(
            cap,
            FxBuildHasher {
                seed: process_hash_seed(),
            },
        )
    }

    #[inline]
    pub fn fx_set<K>(cap: usize) -> FxHashSet<K> {
        HashSet::with_capacity_and_hasher(
            cap,
            FxBuildHasher {
                seed: process_hash_seed(),
            },
        )
    }
}

pub use node_writer::{
    AsyncFileWriter, AsyncFileWriterSender, NodeWriter, NodeWriterMsg, NodeWriterSender,
    RustWriterPool, RustWriterSender, WriteTask,
};

pub use atomic::{
    atomic_write_file, atomic_write_file_with_options, extract_and_replace, recover_atomic_writes,
    recover_dir_replacement, replace_dir_with_retries, AtomicWriteOptions,
};
pub use block_clone::{
    block_clones_performed, clone_file_from_pack, clone_or_write_pack_file, duplicate_extents,
    get_volume_cluster_size, get_volume_details, get_volume_filesystem_name, get_volume_guid,
    get_volume_info, get_volume_serial_number, is_block_cloning_supported, is_refs_volume,
    is_same_volume, materialize_pack_entries, record_block_clone, reset_block_clones, PackEntryRef,
    RawFileHandle, CLUSTER_SIZE, DUPLICATE_EXTENTS_DATA, FILE_SUPPORTS_BLOCK_REFCOUNTING,
    FSCTL_DUPLICATE_EXTENTS_TO_FILE,
};
pub use error::FsError;
pub use junction::{
    create_junction, create_link_or_copy, is_dir_entry_reparse_or_symlink, is_junction,
    is_reparse_or_symlink_meta, junction_points_to, junctions_created, materialize_package_links,
    read_junction_target, record_junction_created, remove_dir_all_safe, remove_junction,
    reset_junctions_created,
};
pub use parallel::{extract_batch_parallel, BatchExtractionItem};
pub use path::{strip_verbatim_prefix, to_verbatim_path};
pub use pool::run_parallel;
pub use tarball::{
    bytes_written, collect_pack_files, compute_tarball_filename, extract_tar_gz, files_created,
    pack_directory, pure_rust_gzip, read_tarball_text, record_file_created,
    record_files_created_batch, reset_fs_counters, rust_gzip, strip_package_prefix,
    summarize_tarball, validate_entry_path, ExtractionSummary, PackSummary, PackedFileEntry,
    TarLimits, NPM_DEFAULT_FILE_MODE, NPM_EXECUTABLE_FILE_MODE, NPM_PACK_EPOCH_MTIME,
};
pub use writer::{
    copy_file_fast, decode_tar_entries, detect_seek_penalty, determine_writer_config,
    extract_packages_direct_parallel, extract_tarball_direct, materialize_files_parallel,
    materialize_files_parallel_refs, precreate_directories, repair_cas_file, write_file_fast,
    BatchDirectItem, DecodedTarball, DriveType, MaterializeFile, MaterializeFileRef,
    ParallelWriterConfig,
};

#[cfg(test)]
mod tests;
