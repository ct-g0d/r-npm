//! npm's linked install strategy (`--install-strategy=linked`), as arborist's
//! isolated-reifier.js builds it from the hoisted ideal tree (RFC 0042).
//!
//! Every registry package is unpacked once into
//! `node_modules/.store/<name>@<version>-<hash>/node_modules/<name>`, where the
//! hash covers its whole dependency subtree, and each dependency edge becomes
//! a link next to it. package-lock.json keeps the hoisted tree; the hidden
//! lockfile records the isolated one.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use anyhow::{anyhow, Result};
use rnpm_core::manifest::BundledDependencies;
use rnpm_fs::fast_hash::{fx_map, fx_set, FxHashMap, FxHashSet};
use rnpm_lockfile::{LockfilePackage, LockfileV3, PackageBin};
use rnpm_solver::Platform;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// SHAKE256 (FIPS 202), the XOF arborist keys store folders with.

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

#[inline(always)]
fn keccak_f(st: &mut [u64; 25]) {
    macro_rules! chi_row {
        ($base:expr) => {{
            let s0 = st[$base];
            let s1 = st[$base + 1];
            let s2 = st[$base + 2];
            let s3 = st[$base + 3];
            let s4 = st[$base + 4];
            st[$base] = s0 ^ (!s1 & s2);
            st[$base + 1] = s1 ^ (!s2 & s3);
            st[$base + 2] = s2 ^ (!s3 & s4);
            st[$base + 3] = s3 ^ (!s4 & s0);
            st[$base + 4] = s4 ^ (!s0 & s1);
        }};
    }
    macro_rules! rho_step {
        ($t:ident, $j:expr, $rot:expr) => {{
            let tmp = st[$j];
            st[$j] = $t.rotate_left($rot);
            $t = tmp;
        }};
    }

    for &rc in &KECCAK_RC {
        let bc0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        let bc1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        let bc2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        let bc3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        let bc4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];

        let d0 = bc4 ^ bc1.rotate_left(1);
        let d1 = bc0 ^ bc2.rotate_left(1);
        let d2 = bc1 ^ bc3.rotate_left(1);
        let d3 = bc2 ^ bc4.rotate_left(1);
        let d4 = bc3 ^ bc0.rotate_left(1);

        st[0] ^= d0; st[5] ^= d0; st[10] ^= d0; st[15] ^= d0; st[20] ^= d0;
        st[1] ^= d1; st[6] ^= d1; st[11] ^= d1; st[16] ^= d1; st[21] ^= d1;
        st[2] ^= d2; st[7] ^= d2; st[12] ^= d2; st[17] ^= d2; st[22] ^= d2;
        st[3] ^= d3; st[8] ^= d3; st[13] ^= d3; st[18] ^= d3; st[23] ^= d3;
        st[4] ^= d4; st[9] ^= d4; st[14] ^= d4; st[19] ^= d4; st[24] ^= d4;

        let mut t = st[1];
        rho_step!(t, 10, 1);
        rho_step!(t, 7, 3);
        rho_step!(t, 11, 6);
        rho_step!(t, 17, 10);
        rho_step!(t, 18, 15);
        rho_step!(t, 3, 21);
        rho_step!(t, 5, 28);
        rho_step!(t, 16, 36);
        rho_step!(t, 8, 45);
        rho_step!(t, 21, 55);
        rho_step!(t, 24, 2);
        rho_step!(t, 4, 14);
        rho_step!(t, 15, 27);
        rho_step!(t, 23, 41);
        rho_step!(t, 19, 56);
        rho_step!(t, 13, 8);
        rho_step!(t, 12, 25);
        rho_step!(t, 2, 43);
        rho_step!(t, 20, 62);
        rho_step!(t, 14, 18);
        rho_step!(t, 22, 39);
        rho_step!(t, 9, 61);
        rho_step!(t, 6, 20);
        st[1] = t.rotate_left(44);

        chi_row!(0);
        chi_row!(5);
        chi_row!(10);
        chi_row!(15);
        chi_row!(20);
        st[0] ^= rc;
    }
}

const RATE: usize = 136;

#[inline(always)]
fn absorb_block(st: &mut [u64; 25], block: &[u8]) {
    macro_rules! xor_lane {
        ($i:expr) => {{
            let off = $i * 8;
            st[$i] ^= u64::from_le_bytes([
                block[off],
                block[off + 1],
                block[off + 2],
                block[off + 3],
                block[off + 4],
                block[off + 5],
                block[off + 6],
                block[off + 7],
            ]);
        }};
    }
    xor_lane!(0);
    xor_lane!(1);
    xor_lane!(2);
    xor_lane!(3);
    xor_lane!(4);
    xor_lane!(5);
    xor_lane!(6);
    xor_lane!(7);
    xor_lane!(8);
    xor_lane!(9);
    xor_lane!(10);
    xor_lane!(11);
    xor_lane!(12);
    xor_lane!(13);
    xor_lane!(14);
    xor_lane!(15);
    xor_lane!(16);
    keccak_f(st);
}

/// Streaming SHAKE256 hasher to avoid allocating intermediate strings when hashing entry lists.
#[derive(Clone)]
pub struct Shake256Stream {
    st: [u64; 25],
    buf: [u8; RATE],
    len: usize,
}

impl Shake256Stream {
    pub fn new() -> Self {
        Self {
            st: [0u64; 25],
            buf: [0u8; RATE],
            len: 0,
        }
    }

    #[inline(always)]
    pub fn update_byte(&mut self, byte: u8) {
        self.buf[self.len] = byte;
        self.len += 1;
        if self.len == RATE {
            absorb_block(&mut self.st, &self.buf);
            self.len = 0;
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.len > 0 {
            let needed = RATE - self.len;
            if data.len() < needed {
                self.buf[self.len..self.len + data.len()].copy_from_slice(data);
                self.len += data.len();
                return;
            }
            self.buf[self.len..RATE].copy_from_slice(&data[..needed]);
            absorb_block(&mut self.st, &self.buf);
            self.len = 0;
            data = &data[needed..];
        }

        while data.len() >= RATE {
            absorb_block(&mut self.st, &data[..RATE]);
            data = &data[RATE..];
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.len = data.len();
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let mut last = [0u8; RATE];
        last[..self.len].copy_from_slice(&self.buf[..self.len]);
        last[self.len] ^= 0x1f;
        last[RATE - 1] ^= 0x80;
        absorb_block(&mut self.st, &last);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&self.st[0].to_le_bytes());
        out[8..].copy_from_slice(&self.st[1].to_le_bytes());
        out
    }
}

impl Default for Shake256Stream {
    fn default() -> Self {
        Self::new()
    }
}

/// SHAKE256 with a 16-byte output (`createHash('shake256', { outputLength: 16 })`).
pub fn shake256_16(data: &[u8]) -> [u8; 16] {
    let mut stream = Shake256Stream::new();
    stream.update(data);
    stream.finalize()
}

#[cfg(target_arch = "x86_64")]
struct ArenaStreamCursor<'a> {
    arena: &'a [u8],
    ranges: &'a [(usize, usize)],
    range_idx: usize,
    slice_off: usize,
    need_comma: bool,
    finished: bool,
}

#[cfg(target_arch = "x86_64")]
impl<'a> ArenaStreamCursor<'a> {
    #[inline]
    fn new(arena: &'a [u8], ranges: &'a [(usize, usize)]) -> Self {
        Self {
            arena,
            ranges,
            range_idx: 0,
            slice_off: 0,
            need_comma: false,
            finished: false,
        }
    }

    #[inline]
    fn fill_block(&mut self, out: &mut [u8; RATE]) {
        if self.finished {
            return;
        }
        let mut pos = 0usize;
        while pos < RATE && self.range_idx < self.ranges.len() {
            if self.need_comma {
                out[pos] = b',';
                pos += 1;
                self.need_comma = false;
                if pos == RATE {
                    break;
                }
            }
            let (start, end) = self.ranges[self.range_idx];
            let slice = &self.arena[start..end];
            let avail = slice.len() - self.slice_off;
            if avail == 0 {
                self.range_idx += 1;
                self.slice_off = 0;
                if self.range_idx < self.ranges.len() {
                    self.need_comma = true;
                }
                continue;
            }
            let take = avail.min(RATE - pos);
            out[pos..pos + take].copy_from_slice(&slice[self.slice_off..self.slice_off + take]);
            pos += take;
            self.slice_off += take;
            if self.slice_off == slice.len() {
                self.range_idx += 1;
                self.slice_off = 0;
                if self.range_idx < self.ranges.len() {
                    self.need_comma = true;
                }
            }
        }
        if pos < RATE {
            out[pos..RATE].fill(0);
            out[pos] ^= 0x1f;
            out[RATE - 1] ^= 0x80;
            self.finished = true;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn keccak_f_x4_avx2(st: &mut [std::arch::x86_64::__m256i; 25]) {
    use std::arch::x86_64::*;
    macro_rules! rol_x4 {
        ($v:expr, $rot:expr) => {
            _mm256_or_si256(
                _mm256_slli_epi64::<$rot>($v),
                _mm256_srli_epi64::<{ 64 - $rot }>($v),
            )
        };
    }
    macro_rules! rho_x4 {
        ($t:ident, $j:expr, $rot:expr) => {{
            let tmp = st[$j];
            st[$j] = rol_x4!($t, $rot);
            $t = tmp;
        }};
    }
    macro_rules! chi_x4 {
        ($base:expr) => {{
            let s0 = st[$base];
            let s1 = st[$base + 1];
            let s2 = st[$base + 2];
            let s3 = st[$base + 3];
            let s4 = st[$base + 4];
            st[$base] = _mm256_xor_si256(s0, _mm256_andnot_si256(s1, s2));
            st[$base + 1] = _mm256_xor_si256(s1, _mm256_andnot_si256(s2, s3));
            st[$base + 2] = _mm256_xor_si256(s2, _mm256_andnot_si256(s3, s4));
            st[$base + 3] = _mm256_xor_si256(s3, _mm256_andnot_si256(s4, s0));
            st[$base + 4] = _mm256_xor_si256(s4, _mm256_andnot_si256(s0, s1));
        }};
    }

    for &rc in &KECCAK_RC {
        let bc0 = _mm256_xor_si256(
            _mm256_xor_si256(st[0], st[5]),
            _mm256_xor_si256(st[10], _mm256_xor_si256(st[15], st[20])),
        );
        let bc1 = _mm256_xor_si256(
            _mm256_xor_si256(st[1], st[6]),
            _mm256_xor_si256(st[11], _mm256_xor_si256(st[16], st[21])),
        );
        let bc2 = _mm256_xor_si256(
            _mm256_xor_si256(st[2], st[7]),
            _mm256_xor_si256(st[12], _mm256_xor_si256(st[17], st[22])),
        );
        let bc3 = _mm256_xor_si256(
            _mm256_xor_si256(st[3], st[8]),
            _mm256_xor_si256(st[13], _mm256_xor_si256(st[18], st[23])),
        );
        let bc4 = _mm256_xor_si256(
            _mm256_xor_si256(st[4], st[9]),
            _mm256_xor_si256(st[14], _mm256_xor_si256(st[19], st[24])),
        );

        let d0 = _mm256_xor_si256(bc4, rol_x4!(bc1, 1));
        let d1 = _mm256_xor_si256(bc0, rol_x4!(bc2, 1));
        let d2 = _mm256_xor_si256(bc1, rol_x4!(bc3, 1));
        let d3 = _mm256_xor_si256(bc2, rol_x4!(bc4, 1));
        let d4 = _mm256_xor_si256(bc3, rol_x4!(bc0, 1));

        st[0] = _mm256_xor_si256(st[0], d0);
        st[5] = _mm256_xor_si256(st[5], d0);
        st[10] = _mm256_xor_si256(st[10], d0);
        st[15] = _mm256_xor_si256(st[15], d0);
        st[20] = _mm256_xor_si256(st[20], d0);
        st[1] = _mm256_xor_si256(st[1], d1);
        st[6] = _mm256_xor_si256(st[6], d1);
        st[11] = _mm256_xor_si256(st[11], d1);
        st[16] = _mm256_xor_si256(st[16], d1);
        st[21] = _mm256_xor_si256(st[21], d1);
        st[2] = _mm256_xor_si256(st[2], d2);
        st[7] = _mm256_xor_si256(st[7], d2);
        st[12] = _mm256_xor_si256(st[12], d2);
        st[17] = _mm256_xor_si256(st[17], d2);
        st[22] = _mm256_xor_si256(st[22], d2);
        st[3] = _mm256_xor_si256(st[3], d3);
        st[8] = _mm256_xor_si256(st[8], d3);
        st[13] = _mm256_xor_si256(st[13], d3);
        st[18] = _mm256_xor_si256(st[18], d3);
        st[23] = _mm256_xor_si256(st[23], d3);
        st[4] = _mm256_xor_si256(st[4], d4);
        st[9] = _mm256_xor_si256(st[9], d4);
        st[14] = _mm256_xor_si256(st[14], d4);
        st[19] = _mm256_xor_si256(st[19], d4);
        st[24] = _mm256_xor_si256(st[24], d4);

        let mut t = st[1];
        rho_x4!(t, 10, 1);
        rho_x4!(t, 7, 3);
        rho_x4!(t, 11, 6);
        rho_x4!(t, 17, 10);
        rho_x4!(t, 18, 15);
        rho_x4!(t, 3, 21);
        rho_x4!(t, 5, 28);
        rho_x4!(t, 16, 36);
        rho_x4!(t, 8, 45);
        rho_x4!(t, 21, 55);
        rho_x4!(t, 24, 2);
        rho_x4!(t, 4, 14);
        rho_x4!(t, 15, 27);
        rho_x4!(t, 23, 41);
        rho_x4!(t, 19, 56);
        rho_x4!(t, 13, 8);
        rho_x4!(t, 12, 25);
        rho_x4!(t, 2, 43);
        rho_x4!(t, 20, 62);
        rho_x4!(t, 14, 18);
        rho_x4!(t, 22, 39);
        rho_x4!(t, 9, 61);
        rho_x4!(t, 6, 20);
        st[1] = rol_x4!(t, 44);

        chi_x4!(0);
        chi_x4!(5);
        chi_x4!(10);
        chi_x4!(15);
        chi_x4!(20);
        st[0] = _mm256_xor_si256(st[0], _mm256_set1_epi64x(rc as i64));
    }
}

#[cfg(target_arch = "x86_64")]
type ArenaStream<'a> = (&'a [u8], &'a [(usize, usize)]);

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn hash_4_streams_avx2(streams: [ArenaStream<'_>; 4]) -> [[u8; 16]; 4] {
    use std::arch::x86_64::*;

    #[inline(always)]
    fn lane_u64(block: &[u8; RATE], lane: usize) -> i64 {
        let off = lane * 8;
        u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]) as i64
    }

    let mut cursors = [
        ArenaStreamCursor::new(streams[0].0, streams[0].1),
        ArenaStreamCursor::new(streams[1].0, streams[1].1),
        ArenaStreamCursor::new(streams[2].0, streams[2].1),
        ArenaStreamCursor::new(streams[3].0, streams[3].1),
    ];
    let mut st = [_mm256_setzero_si256(); 25];
    let mut blocks = [[0u8; RATE]; 4];
    let mut out = [[0u8; 16]; 4];

    while !cursors[0].finished
        || !cursors[1].finished
        || !cursors[2].finished
        || !cursors[3].finished
    {
        let active = [
            !cursors[0].finished,
            !cursors[1].finished,
            !cursors[2].finished,
            !cursors[3].finished,
        ];
        if active[0] {
            cursors[0].fill_block(&mut blocks[0]);
        }
        if active[1] {
            cursors[1].fill_block(&mut blocks[1]);
        }
        if active[2] {
            cursors[2].fill_block(&mut blocks[2]);
        }
        if active[3] {
            cursors[3].fill_block(&mut blocks[3]);
        }

        for (lane, st_lane) in st.iter_mut().enumerate().take(17) {
            let v = _mm256_set_epi64x(
                lane_u64(&blocks[3], lane),
                lane_u64(&blocks[2], lane),
                lane_u64(&blocks[1], lane),
                lane_u64(&blocks[0], lane),
            );
            *st_lane = _mm256_xor_si256(*st_lane, v);
        }

        keccak_f_x4_avx2(&mut st);

        let newly_done = (active[0] && cursors[0].finished)
            || (active[1] && cursors[1].finished)
            || (active[2] && cursors[2].finished)
            || (active[3] && cursors[3].finished);
        if newly_done {
            let mut w0 = [0u64; 4];
            let mut w1 = [0u64; 4];
            _mm256_storeu_si256(w0.as_mut_ptr().cast(), st[0]);
            _mm256_storeu_si256(w1.as_mut_ptr().cast(), st[1]);
            for k in 0..4 {
                if active[k] && cursors[k].finished {
                    out[k][..8].copy_from_slice(&w0[k].to_le_bytes());
                    out[k][8..].copy_from_slice(&w1[k].to_le_bytes());
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Bounded in-memory & persistent plan cache.

const ISOLATED_PLAN_CACHE_VERSION: &str = "rnpm:isolated-plan:v3";
const IN_MEMORY_PLAN_CACHE_MAX_ENTRIES: usize = 16;
const IN_MEMORY_PLAN_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const PERSISTENT_PLAN_CACHE_MIN_STORES: usize = 32;
const PERSISTENT_PLAN_CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;
const PARALLEL_KEY_THRESHOLD: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct PlanContext<'a> {
    pub platform: Option<&'a Platform>,
    pub bin_links: bool,
    pub layout_strategy: &'a str,
}

impl Default for PlanContext<'_> {
    fn default() -> Self {
        Self {
            platform: None,
            bin_links: true,
            layout_strategy: "linked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedIsolatedPlan {
    version: String,
    cache_key: String,
    plan: IsolatedPlan,
}

struct InMemoryCacheEntry {
    key: String,
    plan: IsolatedPlan,
    estimated_bytes: usize,
}

struct InMemoryPlanCache {
    entries: VecDeque<InMemoryCacheEntry>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl InMemoryPlanCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(max_entries.min(64)),
            total_bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn get(&mut self, key: &str) -> Option<IsolatedPlan> {
        let pos = self.entries.iter().position(|e| e.key == key)?;
        if pos + 1 < self.entries.len() {
            if let Some(entry) = self.entries.remove(pos) {
                let cloned = entry.plan.clone();
                self.entries.push_back(entry);
                return Some(cloned);
            }
        }
        self.entries.get(pos).map(|e| e.plan.clone())
    }

    fn insert(&mut self, key: String, plan: IsolatedPlan) {
        if self.max_entries == 0 || self.max_bytes == 0 {
            return;
        }
        let estimated_bytes = estimate_plan_bytes(&plan).saturating_add(key.len());
        if estimated_bytes > self.max_bytes {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.key == key) {
            if let Some(old) = self.entries.remove(pos) {
                self.total_bytes = self.total_bytes.saturating_sub(old.estimated_bytes);
            }
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(estimated_bytes) > self.max_bytes
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(evicted.estimated_bytes);
        }
        self.total_bytes = self.total_bytes.saturating_add(estimated_bytes);
        self.entries.push_back(InMemoryCacheEntry {
            key,
            plan,
            estimated_bytes,
        });
    }
}

static IN_MEMORY_PLAN_CACHE: OnceLock<Mutex<InMemoryPlanCache>> = OnceLock::new();

fn global_plan_cache() -> &'static Mutex<InMemoryPlanCache> {
    IN_MEMORY_PLAN_CACHE.get_or_init(|| {
        Mutex::new(InMemoryPlanCache::new(
            IN_MEMORY_PLAN_CACHE_MAX_ENTRIES,
            IN_MEMORY_PLAN_CACHE_MAX_BYTES,
        ))
    })
}

fn estimate_json_bytes(val: &Value) -> usize {
    match val {
        Value::Null | Value::Bool(_) => 8,
        Value::Number(_) => 16,
        Value::String(s) => 24 + s.len(),
        Value::Array(arr) => {
            24 + arr
                .iter()
                .fold(0usize, |acc, v| acc.saturating_add(estimate_json_bytes(v)))
        }
        Value::Object(map) => {
            48 + map.iter().fold(0usize, |acc, (k, v)| {
                acc.saturating_add(32 + k.len())
                    .saturating_add(estimate_json_bytes(v))
            })
        }
    }
}

fn estimate_plan_bytes(plan: &IsolatedPlan) -> usize {
    let mut bytes = std::mem::size_of::<IsolatedPlan>();
    for entry in &plan.store {
        bytes = bytes.saturating_add(
            std::mem::size_of::<StoreEntry>()
                + entry.location.len()
                + entry.store_dir.len()
                + entry.package_name.len()
                + entry.resolved.as_ref().map_or(0, String::len)
                + entry.integrity.as_ref().map_or(0, String::len)
                + entry.hoisted.len(),
        );
        for (k, v) in &entry.bin {
            bytes = bytes.saturating_add(48 + k.len() + v.len());
        }
    }
    for link in &plan.links {
        bytes = bytes.saturating_add(
            std::mem::size_of::<PlannedLink>() + link.location.len() + link.target.len(),
        );
    }
    for dir in &plan.local_dirs {
        bytes = bytes.saturating_add(24 + dir.len());
    }
    bytes.saturating_add(estimate_json_bytes(&plan.hidden_lock))
}

#[inline]
fn hash_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

#[inline]
fn hash_opt_str(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hasher.update([1]);
            hash_str(hasher, s);
        }
        None => hasher.update([0]),
    }
}

#[inline]
fn hash_opt_bool(hasher: &mut Sha256, opt: Option<bool>) {
    let tag = match opt {
        None => 0u8,
        Some(false) => 1u8,
        Some(true) => 2u8,
    };
    hasher.update([tag]);
}

fn hash_str_map(hasher: &mut Sha256, opt: Option<&BTreeMap<String, String>>) {
    match opt {
        Some(map) => {
            hasher.update([1]);
            hasher.update((map.len() as u64).to_le_bytes());
            for (k, v) in map {
                hash_str(hasher, k);
                hash_str(hasher, v);
            }
        }
        None => hasher.update([0]),
    }
}

fn hash_json_value_ordered(hasher: &mut Sha256, val: &Value) {
    match val {
        Value::Null => hasher.update([0]),
        Value::Bool(b) => hasher.update([1, u8::from(*b)]),
        Value::Number(n) => {
            hasher.update([2]);
            let s = n.to_string();
            hash_str(hasher, &s);
        }
        Value::String(s) => {
            hasher.update([3]);
            hash_str(hasher, s);
        }
        Value::Array(arr) => {
            hasher.update([4]);
            hasher.update((arr.len() as u64).to_le_bytes());
            for item in arr {
                hash_json_value_ordered(hasher, item);
            }
        }
        Value::Object(map) => {
            hasher.update([5]);
            hasher.update((map.len() as u64).to_le_bytes());
            for (k, v) in map {
                hash_str(hasher, k);
                hash_json_value_ordered(hasher, v);
            }
        }
    }
}

fn plan_cache_key(
    lock: &LockfileV3,
    omit: &Omit,
    manifests: &HashMap<String, Value>,
    ctx: &PlanContext<'_>,
) -> String {
    let mut hasher = Sha256::new();
    hash_str(&mut hasher, ISOLATED_PLAN_CACHE_VERSION);

    // Platform
    match ctx.platform {
        Some(p) => {
            hasher.update([1]);
            hash_str(&mut hasher, &p.os);
            hash_str(&mut hasher, &p.cpu);
            hash_opt_str(&mut hasher, p.libc.as_deref());
        }
        None => hasher.update([0]),
    }

    // Layout, omit options & host case-sensitivity collision policy
    hasher.update([
        u8::from(omit.dev),
        u8::from(omit.optional),
        u8::from(omit.peer),
        u8::from(ctx.bin_links),
        u8::from(cfg!(windows)),
    ]);
    hash_str(&mut hasher, ctx.layout_strategy);

    let mut skipped: Vec<&str> = omit.skipped.iter().map(String::as_str).collect();
    skipped.sort_unstable();
    hasher.update((skipped.len() as u64).to_le_bytes());
    for s in skipped {
        hash_str(&mut hasher, s);
    }

    // Ordered lockfile header + packages
    hash_str(&mut hasher, &lock.name);
    hash_opt_str(&mut hasher, lock.version.as_deref());
    hasher.update(lock.lockfile_version.to_le_bytes());
    hash_opt_bool(&mut hasher, lock.requires);
    hasher.update((lock.packages.len() as u64).to_le_bytes());
    for (loc, pkg) in &lock.packages {
        hash_str(&mut hasher, loc);
        hash_opt_str(&mut hasher, pkg.name.as_deref());
        hash_opt_str(&mut hasher, pkg.version.as_deref());
        hash_opt_str(&mut hasher, pkg.resolved.as_deref());
        hash_opt_str(&mut hasher, pkg.integrity.as_deref());
        hash_opt_str(&mut hasher, pkg.license.as_deref());
        hash_opt_bool(&mut hasher, pkg.link);
        hash_opt_bool(&mut hasher, pkg.dev);
        hash_opt_bool(&mut hasher, pkg.optional);
        hash_opt_bool(&mut hasher, pkg.dev_optional);
        hash_opt_bool(&mut hasher, pkg.peer);
        hash_opt_bool(&mut hasher, pkg.peer_optional);
        hash_opt_bool(&mut hasher, pkg.in_bundle);
        hash_opt_bool(&mut hasher, pkg.has_install_script);
        hash_opt_bool(&mut hasher, pkg.has_shrinkwrap);
        hash_opt_bool(&mut hasher, pkg.extraneous);

        match pkg.bin.as_ref() {
            None => hasher.update([0]),
            Some(PackageBin::Single(s)) => {
                hasher.update([1]);
                hash_str(&mut hasher, s);
            }
            Some(PackageBin::Map(map)) => {
                hasher.update([2]);
                hasher.update((map.len() as u64).to_le_bytes());
                for (k, v) in map {
                    hash_str(&mut hasher, k);
                    hash_str(&mut hasher, v);
                }
            }
        }

        match pkg.bundle_dependencies.as_ref() {
            None => hasher.update([0]),
            Some(BundledDependencies::Boolean(b)) => hasher.update([1, u8::from(*b)]),
            Some(BundledDependencies::List(list)) => {
                hasher.update([2]);
                hasher.update((list.len() as u64).to_le_bytes());
                for item in list {
                    hash_str(&mut hasher, item);
                }
            }
        }

        hash_str_map(&mut hasher, pkg.dependencies.as_ref());
        hash_str_map(&mut hasher, pkg.dev_dependencies.as_ref());
        hash_str_map(&mut hasher, pkg.optional_dependencies.as_ref());
        hash_str_map(&mut hasher, pkg.peer_dependencies.as_ref());

        match pkg.peer_dependencies_meta.as_ref() {
            None => hasher.update([0]),
            Some(meta) => {
                hasher.update([1]);
                hasher.update((meta.len() as u64).to_le_bytes());
                for (k, v) in meta {
                    hash_str(&mut hasher, k);
                    hash_json_value_ordered(&mut hasher, v);
                }
            }
        }

        match pkg.raw_value.as_ref() {
            None => {
                hasher.update([0]);
                // When raw_value is absent, hidden_lock serializes LockfilePackage directly;
                // hash metadata fields so in-memory edits invalidate deterministically.
                if let Ok(v) = serde_json::to_value(pkg.os.as_ref()) {
                    hash_json_value_ordered(&mut hasher, &v);
                }
                if let Ok(v) = serde_json::to_value(pkg.cpu.as_ref()) {
                    hash_json_value_ordered(&mut hasher, &v);
                }
                if let Ok(v) = serde_json::to_value(pkg.libc.as_ref()) {
                    hash_json_value_ordered(&mut hasher, &v);
                }
                if let Ok(v) = serde_json::to_value(pkg.engines.as_ref()) {
                    hash_json_value_ordered(&mut hasher, &v);
                }
                if let Some(ws) = &pkg.workspaces {
                    hasher.update((ws.len() as u64).to_le_bytes());
                    for w in ws {
                        hash_str(&mut hasher, w);
                    }
                }
            }
            Some(raw) => {
                hasher.update([1]);
                hash_json_value_ordered(&mut hasher, raw);
            }
        }

        hasher.update((pkg.extra.len() as u64).to_le_bytes());
        for (k, v) in &pkg.extra {
            hash_str(&mut hasher, k);
            hash_json_value_ordered(&mut hasher, v);
        }
    }

    // Manifest entries sorted by key, preserving exact JSON key order within each manifest
    let mut manifest_keys: Vec<&String> = manifests.keys().collect();
    manifest_keys.sort_unstable();
    hasher.update((manifest_keys.len() as u64).to_le_bytes());
    for key in manifest_keys {
        hash_str(&mut hasher, key);
        if let Some(val) = manifests.get(key) {
            hash_json_value_ordered(&mut hasher, val);
        }
    }

    format!("{ISOLATED_PLAN_CACHE_VERSION}:{:x}", hasher.finalize())
}

fn validate_cached_plan(cached: &CachedIsolatedPlan, expected_key: &str) -> bool {
    if cached.version != ISOLATED_PLAN_CACHE_VERSION || cached.cache_key != expected_key {
        return false;
    }
    let hidden = &cached.plan.hidden_lock;
    if hidden.get("lockfileVersion").and_then(Value::as_u64) != Some(3) {
        return false;
    }
    let Some(packages_obj) = hidden.get("packages").and_then(Value::as_object) else {
        return false;
    };
    for entry in &cached.plan.store {
        if entry.location.is_empty()
            || entry.store_dir.is_empty()
            || entry.package_name.is_empty()
            || entry.hoisted.is_empty()
            || !entry.store_dir.starts_with("node_modules/.store/")
            || !entry.location.starts_with(&entry.store_dir)
            || !packages_obj.contains_key(&entry.store_dir)
            || !packages_obj.contains_key(&entry.location)
        {
            return false;
        }
    }
    for link in &cached.plan.links {
        if link.location.is_empty() || link.target.is_empty() || link.location == link.target {
            return false;
        }
        let Some(link_obj) = packages_obj.get(&link.location).and_then(Value::as_object) else {
            return false;
        };
        if link_obj.get("link").and_then(Value::as_bool) != Some(true)
            || link_obj.get("resolved").and_then(Value::as_str) != Some(link.target.as_str())
        {
            return false;
        }
    }
    for dir in &cached.plan.local_dirs {
        if dir.is_empty() || !packages_obj.contains_key(dir) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// The isolated graph.

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Target {
    /// A registry (or tarball) package, by its hoisted lockfile location.
    External(String),
    /// A workspace or `file:` directory, by its project-relative location.
    Local(String),
}

#[derive(Debug, Clone)]
struct Dep {
    name: String,
    target: Target,
    optional: bool,
}

/// A planned link: `location` (project-relative) points at `target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedLink {
    pub location: String,
    pub target: String,
    #[serde(default)]
    pub optional: bool,
}

/// A package unpacked into the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreEntry {
    /// `node_modules/.store/<key>/node_modules/<name>`.
    pub location: String,
    /// `node_modules/.store/<key>`.
    pub store_dir: String,
    pub package_name: String,
    pub resolved: Option<String>,
    pub integrity: Option<String>,
    pub optional: bool,
    pub bin: Vec<(String, String)>,
    /// Location of the package in the hoisted lockfile.
    pub hoisted: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IsolatedPlan {
    pub store: Vec<StoreEntry>,
    pub links: Vec<PlannedLink>,
    /// Workspace (and local directory) folders: their `node_modules` hold links.
    pub local_dirs: Vec<String>,
    pub hidden_lock: Value,
}

pub struct Omit {
    pub dev: bool,
    pub optional: bool,
    pub peer: bool,
    /// Lockfile locations skipped for this platform (os/cpu/libc), with
    /// the subtrees only they need.
    pub skipped: HashSet<String>,
}

fn is_external_location(loc: &str) -> bool {
    loc.starts_with("node_modules/") || loc.contains("/node_modules/")
}

/// Normalizes local/link target paths (`\` -> `/`, strip leading `./`, `.` -> `""`).
fn normalize_local_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    if s == "." {
        s.clear();
    }
    if s.len() > 1 {
        while s.ends_with('/') {
            s.pop();
        }
    }
    s
}

#[inline]
fn fs_path_key(s: &str) -> String {
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string()
    }
}

fn package_name<'a>(loc: &'a str, pkg: &'a LockfilePackage) -> &'a str {
    if let Some(ref name) = pkg.name {
        name.as_str()
    } else if let Some((_, n)) = loc.rsplit_once("node_modules/") {
        n
    } else {
        loc.rsplit('/').next().unwrap_or(loc)
    }
}

fn fallback_package_name(loc: &str) -> &str {
    if let Some((_, n)) = loc.rsplit_once("node_modules/") {
        n
    } else {
        loc.rsplit('/').next().unwrap_or(loc)
    }
}

fn bin_entries(pkg: &LockfilePackage, name: &str) -> Vec<(String, String)> {
    match pkg.bin.as_ref() {
        Some(PackageBin::Single(path)) => {
            let bin_name = name.rsplit('/').next().unwrap_or(name).to_string();
            vec![(bin_name, path.clone())]
        }
        Some(PackageBin::Map(map)) => map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        None => Vec::new(),
    }
}

fn should_omit(pkg: &LockfilePackage, omit: &Omit) -> bool {
    let dev = pkg.dev == Some(true);
    let optional = pkg.optional == Some(true);
    let dev_optional = pkg.dev_optional == Some(true);
    (dev && omit.dev)
        || (optional && omit.optional)
        || (dev_optional && omit.dev && omit.optional)
        || (pkg.peer == Some(true) && omit.peer)
}

fn lookup_local_package_with_key<'a>(
    lock: &'a LockfileV3,
    loc: &str,
) -> Option<(&'a str, &'a LockfilePackage)> {
    lock.packages
        .get_key_value(loc)
        .map(|(k, p)| (k.as_str(), p))
        .or_else(|| {
            if loc.contains('/') {
                let win_loc = loc.replace('/', "\\");
                lock.packages
                    .get_key_value(&win_loc)
                    .map(|(k, p)| (k.as_str(), p))
            } else {
                None
            }
        })
        .or_else(|| {
            lock.packages
                .iter()
                .find(|(k, p)| {
                    !k.is_empty()
                        && !is_external_location(k)
                        && p.link != Some(true)
                        && normalize_local_path(k) == loc
                })
                .map(|(k, p)| (k.as_str(), p))
        })
}

fn lookup_local_package<'a>(lock: &'a LockfileV3, loc: &str) -> Option<&'a LockfilePackage> {
    lookup_local_package_with_key(lock, loc).map(|(_, p)| p)
}

struct Builder<'a> {
    lock: &'a LockfileV3,
    omit: Omit,
    deps: FxHashMap<Target, Vec<Dep>>,
    /// package.json documents by lockfile location: edge order follows their
    /// key order, which the lockfile (sorted) does not keep.
    manifests: &'a HashMap<String, Value>,
    resolve_buf: String,
}

impl<'a> Builder<'a> {
    /// Resolves `name` from `from` as node_modules lookup does, following a
    /// link entry to its target folder.
    fn resolve(&mut self, from: &str, name: &str) -> Option<Target> {
        let (key, pkg) = crate::linked::resolve_lockfile_dep_ref_with_buf(
            self.lock,
            from,
            name,
            &mut self.resolve_buf,
        )?;
        if pkg.link == Some(true) {
            let raw_target = pkg.resolved.as_deref()?;
            return Some(Target::Local(normalize_local_path(raw_target)));
        }
        if pkg.in_bundle == Some(true)
            || should_omit(pkg, &self.omit)
            || self.omit.skipped.contains(key)
        {
            return None;
        }
        Some(Target::External(key.to_string()))
    }

    /// arborist's edgesOut order: peer, peerOptional, prod, optional (and
    /// dev for a top); a later type replaces an earlier one by name.
    fn edges(&mut self, loc: &str, is_top: bool, is_root: bool) -> Vec<Dep> {
        let Some((raw_key, pkg)) = lookup_local_package_with_key(self.lock, loc) else {
            return Vec::new();
        };
        let mut order: Vec<Option<&'a str>> = Vec::new();
        let mut kinds: HashMap<&'a str, (bool, usize)> = HashMap::new();
        let manifest = self.manifests.get(raw_key).or_else(|| self.manifests.get(loc));
        let mut add = |section: &str,
                       deps: Option<&'a BTreeMap<String, String>>,
                       optional: bool,
                       keep: &dyn Fn(&str) -> bool| {
            let Some(deps_map) = deps else {
                return;
            };
            if deps_map.is_empty() {
                return;
            }
            let mut names: Vec<&'a str> = deps_map.keys().map(String::as_str).collect();
            if let Some(keys) = manifest
                .and_then(|m| m.get(section))
                .and_then(Value::as_object)
            {
                if keys.len() > 8 {
                    let pos_map: HashMap<&str, usize> = keys
                        .keys()
                        .enumerate()
                        .map(|(i, k)| (k.as_str(), i))
                        .collect();
                    names.sort_by_key(|&n| pos_map.get(n).copied().unwrap_or(usize::MAX));
                } else {
                    names.sort_by_key(|&n| {
                        keys.keys()
                            .position(|k| k.as_str() == n)
                            .unwrap_or(usize::MAX)
                    });
                }
            }
            for name in names {
                if !keep(name) {
                    continue;
                }
                let new_idx = order.len();
                if let Some((_, prev_idx)) = kinds.insert(name, (optional, new_idx)) {
                    order[prev_idx] = None;
                }
                order.push(Some(name));
            }
        };
        let meta_optional = |name: &str| {
            pkg.peer_dependencies_meta
                .as_ref()
                .and_then(|m| m.get(name))
                .and_then(|v| v.get("optional"))
                .and_then(Value::as_bool)
                == Some(true)
        };
        let top_omit = is_root || is_top;
        if !(top_omit && self.omit.peer) {
            add("peerDependencies", pkg.peer_dependencies.as_ref(), false, &|n| !meta_optional(n));
            add("peerDependencies", pkg.peer_dependencies.as_ref(), true, &|n| meta_optional(n));
        }
        add("dependencies", pkg.dependencies.as_ref(), false, &|_| true);
        if !(top_omit && self.omit.optional) {
            add("optionalDependencies", pkg.optional_dependencies.as_ref(), true, &|_| true);
        }
        if is_top && !(top_omit && self.omit.dev) {
            add("devDependencies", pkg.dev_dependencies.as_ref(), false, &|_| true);
        }

        // Read explicit bundled dependency list directly without converting through `serde_json::Value`.
        // Preserves base planner behavior: only array `bundleDependencies` / `bundledDependencies`
        // entries are excluded here; boolean `bundleDependencies: true` leaves ordinary lockfile
        // packages intact unless marked `inBundle: true`.
        let bundled_list: Option<&[String]> = match pkg.bundle_dependencies.as_ref() {
            Some(BundledDependencies::List(list)) if !list.is_empty() => Some(list.as_slice()),
            _ => None,
        };
        let bundled_set: Option<HashSet<&str>> = if let Some(list) = bundled_list {
            (list.len() > 8).then(|| list.iter().map(String::as_str).collect())
        } else if pkg.bundle_dependencies.is_none() {
            pkg.extra
                .get("bundleDependencies")
                .or_else(|| pkg.extra.get("bundledDependencies"))
                .or_else(|| {
                    pkg.raw_value.as_ref().and_then(|r| {
                        r.get("bundleDependencies")
                            .or_else(|| r.get("bundledDependencies"))
                    })
                })
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
        } else {
            None
        };
        let is_bundled = |name: &str| -> bool {
            if let Some(ref set) = bundled_set {
                return set.contains(name);
            }
            if let Some(list) = bundled_list {
                return list.iter().any(|s| s == name);
            }
            false
        };

        let mut out = Vec::with_capacity(kinds.len());
        for name in order.into_iter().flatten() {
            if is_bundled(name) {
                continue;
            }
            let Some(&(optional, _)) = kinds.get(name) else {
                continue;
            };
            let Some(target) = self
                .resolve(raw_key, name)
                .or_else(|| (raw_key != loc).then(|| self.resolve(loc, name)).flatten())
            else {
                continue;
            };
            out.push(Dep {
                name: name.to_string(),
                target,
                optional,
            });
        }
        out
    }

    fn walk(&mut self, start: Target) {
        if self.deps.contains_key(&start) {
            return;
        }
        let mut queued: FxHashSet<Target> = fx_set(64);
        queued.insert(start.clone());
        let mut queue = vec![start];
        while let Some(node) = queue.pop() {
            if self.deps.contains_key(&node) {
                continue;
            }
            let deps = match &node {
                Target::External(loc) => self.edges(loc, false, false),
                Target::Local(loc) => self.edges(loc, true, loc.is_empty()),
            };
            // Pre-partition into arborist's `dependencies` order:
            // 1. external non-optional
            // 2. local non-optional
            // 3. optional
            // preserving relative order within each category.
            let mut partitioned = Vec::with_capacity(deps.len());
            for d in &deps {
                if !d.optional && matches!(d.target, Target::External(_)) {
                    partitioned.push(d.clone());
                }
            }
            for d in &deps {
                if !d.optional && matches!(d.target, Target::Local(_)) {
                    partitioned.push(d.clone());
                }
            }
            for d in &deps {
                if d.optional {
                    partitioned.push(d.clone());
                }
            }
            for d in &partitioned {
                if !self.deps.contains_key(&d.target) && queued.insert(d.target.clone()) {
                    queue.push(d.target.clone());
                }
            }
            self.deps.insert(node, partitioned);
        }
    }

    /// arborist's `dependencies` order: external non-optional, local
    /// non-optional, then optional.
    #[inline]
    fn children(&self, node: &Target) -> &[Dep] {
        self.deps.get(node).map(Vec::as_slice).unwrap_or(&[])
    }

    fn identity<'b>(&'b self, node: &'b Target) -> (&'b str, &'b str, &'b str) {
        match node {
            Target::External(loc) => {
                if let Some(pkg) = self.lock.packages.get(loc) {
                    (
                        package_name(loc, pkg),
                        pkg.version.as_deref().unwrap_or("undefined"),
                        pkg.resolved.as_deref().unwrap_or("undefined"),
                    )
                } else {
                    (fallback_package_name(loc), "undefined", "undefined")
                }
            }
            Target::Local(loc) => {
                let pkg = lookup_local_package(self.lock, loc);
                let name = pkg
                    .and_then(|p| p.name.as_deref())
                    .unwrap_or_else(|| loc.rsplit('/').next().unwrap_or(loc));
                // A workspace proxy carries no version, and its node no resolved.
                (name, "undefined", "null")
            }
        }
    }

    /// arborist's getKey: a depth-first walk (each node visited once)
    /// recording `a@1->b@2::resolved`, sorted, hashed with SHAKE256.
    #[allow(dead_code)]
    pub fn key(&self, start: &Target) -> String {
        let mut nodes: Vec<Target> = self.deps.keys().cloned().collect();
        nodes.sort_unstable();
        let mut target_to_idx: FxHashMap<&Target, usize> = fx_map(nodes.len());
        for (i, t) in nodes.iter().enumerate() {
            target_to_idx.insert(t, i);
        }
        let graph = KeyGraph::new(self, &nodes, &target_to_idx);
        if let Some(&idx) = target_to_idx.get(start) {
            let mut worker = KeyWorker::new(nodes.len());
            let digest = worker.compute_digest(&graph, idx);
            graph.format_key(idx, &digest)
        } else {
            let (name, version, resolved) = self.identity(start);
            let entry = format!("{name}@{version}::{resolved}");
            let digest = shake256_16(entry.as_bytes());
            let hash = data_encoding::BASE64URL_NOPAD.encode(&digest);
            format!("{name}@{version}-{hash}")
        }
    }
}

struct NodeData<'a> {
    name: &'a str,
    version: &'a str,
    resolved: &'a str,
    pkg_id: String,
    children: Vec<usize>,
}

struct KeyGraph<'a> {
    node_data: Vec<NodeData<'a>>,
}

impl<'a> KeyGraph<'a> {
    fn new(
        builder: &'a Builder<'a>,
        nodes: &'a [Target],
        target_to_idx: &FxHashMap<&Target, usize>,
    ) -> Self {
        let mut node_data = Vec::with_capacity(nodes.len());
        for target in nodes {
            let (name, version, resolved) = builder.identity(target);
            let pkg_id = format!("{name}@{version}");
            let children: Vec<usize> = builder
                .children(target)
                .iter()
                .filter_map(|dep| target_to_idx.get(&dep.target).copied())
                .collect();
            node_data.push(NodeData {
                name,
                version,
                resolved,
                pkg_id,
                children,
            });
        }
        Self { node_data }
    }

    fn format_key(&self, start_idx: usize, digest: &[u8]) -> String {
        let node = &self.node_data[start_idx];
        let hash = data_encoding::BASE64URL_NOPAD.encode(digest);
        format!("{}@{}-{}", node.name, node.version, hash)
    }

    fn compute_external_digests(&self, external_indices: &[usize]) -> Vec<(usize, [u8; 16])> {
        let num_nodes = self.node_data.len();
        let mut out = Vec::with_capacity(external_indices.len());
        let mut non_leaf = Vec::new();
        for &idx in external_indices {
            let node = &self.node_data[idx];
            if node.children.is_empty() {
                let mut hasher = Shake256Stream::new();
                hasher.update(node.pkg_id.as_bytes());
                hasher.update(b"::");
                hasher.update(node.resolved.as_bytes());
                out.push((idx, hasher.finalize()));
            } else {
                non_leaf.push(idx);
            }
        }
        if non_leaf.is_empty() {
            return out;
        }

        #[cfg(target_arch = "x86_64")]
        let use_avx2 = std::arch::is_x86_feature_detected!("avx2")
            && non_leaf.len() >= 4
            && num_nodes <= 1024;
        #[cfg(not(target_arch = "x86_64"))]
        let use_avx2 = false;

        // Bound combined worker arena memory on very large deep graphs:
        // 4-stream AVX2 runs only for <= 1024 nodes (small arenas); larger
        // graphs fall back to fewer scalar workers and shrink transient spikes.
        let max_workers = if num_nodes > 2048 {
            2
        } else if num_nodes > 1024 {
            4
        } else if use_avx2 {
            8
        } else {
            12
        };
        let num_threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(max_workers)
            .min(if use_avx2 { (non_leaf.len() / 4).max(1) } else { non_leaf.len() });

        let compute_batch = |workers: &mut [KeyWorker; 4], batch: &[usize], dest: &mut Vec<(usize, [u8; 16])>| {
            #[cfg(target_arch = "x86_64")]
            if use_avx2 && batch.len() == 4 {
                workers[0].prepare_sorted_entries(self, batch[0]);
                workers[1].prepare_sorted_entries(self, batch[1]);
                workers[2].prepare_sorted_entries(self, batch[2]);
                workers[3].prepare_sorted_entries(self, batch[3]);
                // SAFETY: `use_avx2` verified `is_x86_feature_detected!("avx2")`.
                let digests = unsafe {
                    hash_4_streams_avx2([
                        (&workers[0].arena, &workers[0].ranges),
                        (&workers[1].arena, &workers[1].ranges),
                        (&workers[2].arena, &workers[2].ranges),
                        (&workers[3].arena, &workers[3].ranges),
                    ])
                };
                for i in 0..4 {
                    dest.push((batch[i], digests[i]));
                    workers[i].maybe_shrink_buffers();
                }
                return;
            }
            for &idx in batch {
                dest.push((idx, workers[0].compute_digest(self, idx)));
                workers[0].maybe_shrink_buffers();
            }
        };

        if num_nodes >= PARALLEL_KEY_THRESHOLD && non_leaf.len() >= 16 && num_threads > 1 {
            let chunk_step = if use_avx2 { 4 } else { 1 };
            let next_task = AtomicUsize::new(0);
            let per_thread: Vec<Vec<(usize, [u8; 16])>> = std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(num_threads);
                for _ in 0..num_threads {
                    handles.push(s.spawn(|| {
                        let mut workers = [
                            KeyWorker::new(num_nodes),
                            if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
                            if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
                            if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
                        ];
                        let mut local_out = Vec::with_capacity(non_leaf.len() / num_threads + 4);
                        loop {
                            let start = next_task.fetch_add(chunk_step, Ordering::Relaxed);
                            if start >= non_leaf.len() {
                                break;
                            }
                            let end = (start + chunk_step).min(non_leaf.len());
                            compute_batch(&mut workers, &non_leaf[start..end], &mut local_out);
                        }
                        local_out
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_default())
                    .collect()
            });
            for chunk in per_thread {
                out.extend(chunk);
            }
        } else {
            let mut workers = [
                KeyWorker::new(num_nodes),
                if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
                if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
                if use_avx2 { KeyWorker::new(num_nodes) } else { KeyWorker::new(0) },
            ];
            let step = if use_avx2 { 4 } else { 1 };
            for chunk in non_leaf.chunks(step) {
                compute_batch(&mut workers, chunk, &mut out);
            }
        }
        out
    }
}

/// Per-worker reusable buffers for zero-allocation DFS + LCP-aware 3-way radix sorting.
struct KeyWorker {
    seen_epoch: Vec<u32>,
    epoch: u32,
    branch_buf: Vec<u8>,
    arena: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    walk_stack: Vec<(usize, usize, usize)>,
    sort_stack: Vec<(usize, usize, usize)>,
}

impl KeyWorker {
    fn new(num_nodes: usize) -> Self {
        Self {
            seen_epoch: vec![0; num_nodes],
            epoch: 0,
            branch_buf: Vec::with_capacity(if num_nodes > 0 { 256 } else { 0 }),
            arena: Vec::with_capacity(num_nodes.saturating_mul(64).min(4 * 1024 * 1024)),
            ranges: Vec::with_capacity(num_nodes),
            walk_stack: Vec::with_capacity(num_nodes.min(256)),
            sort_stack: Vec::with_capacity(if num_nodes > 0 { 64 } else { 0 }),
        }
    }

    fn prepare_sorted_entries(&mut self, graph: &KeyGraph<'_>, start_idx: usize) {
        if self.epoch == u32::MAX {
            self.seen_epoch.fill(0);
            self.epoch = 0;
        }
        self.epoch += 1;
        let current_epoch = self.epoch;

        self.arena.clear();
        self.ranges.clear();
        self.branch_buf.clear();
        self.walk_stack.clear();

        self.seen_epoch[start_idx] = current_epoch;
        self.dfs(graph, start_idx, current_epoch);

        radix_sort_ranges(&self.arena, &mut self.ranges, &mut self.sort_stack);
    }

    fn maybe_shrink_buffers(&mut self) {
        const MAX_RETAINED_ARENA: usize = 4 * 1024 * 1024;
        const TARGET_RETAINED_ARENA: usize = 1024 * 1024;
        if self.arena.capacity() > MAX_RETAINED_ARENA {
            self.arena.clear();
            self.arena.shrink_to(TARGET_RETAINED_ARENA);
        }
        if self.ranges.capacity() > 65_536 {
            self.ranges.clear();
            self.ranges.shrink_to(8_192);
        }
    }

    fn compute_digest(&mut self, graph: &KeyGraph<'_>, start_idx: usize) -> [u8; 16] {
        let node = &graph.node_data[start_idx];
        if node.children.is_empty() {
            let mut hasher = Shake256Stream::new();
            hasher.update(node.pkg_id.as_bytes());
            hasher.update(b"::");
            hasher.update(node.resolved.as_bytes());
            return hasher.finalize();
        }

        self.prepare_sorted_entries(graph, start_idx);

        let mut hasher = Shake256Stream::new();
        for (i, &(start, end)) in self.ranges.iter().enumerate() {
            if i > 0 {
                hasher.update_byte(b',');
            }
            hasher.update(&self.arena[start..end]);
        }
        hasher.finalize()
    }

    fn dfs(&mut self, graph: &KeyGraph<'_>, node_idx: usize, current_epoch: u32) {
        self.enter_node(graph, node_idx);
        while let Some((node, next, branch_len)) = self.walk_stack.last_mut() {
            if let Some(&child) = graph.node_data[*node].children.get(*next) {
                *next += 1;
                if self.seen_epoch[child] != current_epoch {
                    self.seen_epoch[child] = current_epoch;
                    self.enter_node(graph, child);
                }
            } else {
                self.branch_buf.truncate(*branch_len);
                self.walk_stack.pop();
            }
        }
    }

    #[inline]
    fn enter_node(&mut self, graph: &KeyGraph<'_>, node_idx: usize) {
        let prev_len = self.branch_buf.len();
        let node = &graph.node_data[node_idx];
        if !self.branch_buf.is_empty() {
            self.branch_buf.extend_from_slice(b"->");
        }
        self.branch_buf.extend_from_slice(node.pkg_id.as_bytes());

        let start = self.arena.len();
        self.arena.extend_from_slice(&self.branch_buf);
        self.arena.extend_from_slice(b"::");
        self.arena.extend_from_slice(node.resolved.as_bytes());
        let end = self.arena.len();
        self.ranges.push((start, end));

        self.walk_stack.push((node_idx, 0, prev_len));
    }
}

#[inline(always)]
fn byte_at(arena: &[u8], range: (usize, usize), offset: usize) -> i16 {
    let idx = range.0 + offset;
    if idx < range.1 {
        arena[idx] as i16
    } else {
        -1
    }
}

#[inline(always)]
fn median3(a: i16, b: i16, c: i16) -> i16 {
    if a < b {
        if b < c {
            b
        } else if a < c {
            c
        } else {
            a
        }
    } else if a < c {
        a
    } else if b < c {
        c
    } else {
        b
    }
}

#[inline(always)]
fn read_u64_at(arena: &[u8], start: usize) -> u64 {
    u64::from_ne_bytes([
        arena[start],
        arena[start + 1],
        arena[start + 2],
        arena[start + 3],
        arena[start + 4],
        arena[start + 5],
        arena[start + 6],
        arena[start + 7],
    ])
}

/// Iterative LCP-aware 3-way radix quicksort (Bentley-Sedgewick MSD 3-way string quicksort)
/// on `(start, end)` byte ranges into `arena`.
///
/// Produces exact byte-lexicographical order while scanning shared prefixes once instead of
/// `O(V log V)` times. Strictly iterative so arbitrarily long shared prefixes never overflow
/// the call stack.
fn radix_sort_ranges(
    arena: &[u8],
    ranges: &mut [(usize, usize)],
    stack: &mut Vec<(usize, usize, usize)>,
) {
    if ranges.len() <= 1 {
        return;
    }
    stack.clear();
    stack.push((0, ranges.len(), 0));

    while let Some((mut lo, mut hi, mut d)) = stack.pop() {
        loop {
            let len = hi - lo;
            if len <= 1 {
                break;
            }
            if len <= 16 {
                for i in (lo + 1)..hi {
                    let key = ranges[i];
                    let key_slice = &arena[(key.0 + d).min(key.1)..key.1];
                    let mut j = i;
                    while j > lo {
                        let prev = ranges[j - 1];
                        let prev_slice = &arena[(prev.0 + d).min(prev.1)..prev.1];
                        if prev_slice <= key_slice {
                            break;
                        }
                        ranges[j] = prev;
                        j -= 1;
                    }
                    ranges[j] = key;
                }
                break;
            }

            // Fast-forward shared 8-byte and 1-byte prefixes before partitioning.
            let mid = lo + (len >> 1);
            loop {
                let first = ranges[lo];
                let first_off = first.0 + d;
                if first.1.saturating_sub(first_off) < 8 {
                    break;
                }
                let word = read_u64_at(arena, first_off);
                let mid_r = ranges[mid];
                let last_r = ranges[hi - 1];
                if mid_r.1.saturating_sub(mid_r.0 + d) < 8
                    || read_u64_at(arena, mid_r.0 + d) != word
                    || last_r.1.saturating_sub(last_r.0 + d) < 8
                    || read_u64_at(arena, last_r.0 + d) != word
                {
                    break;
                }
                let mut all_match = true;
                for &r in &ranges[lo + 1..hi - 1] {
                    let off = r.0 + d;
                    if r.1.saturating_sub(off) < 8 || read_u64_at(arena, off) != word {
                        all_match = false;
                        break;
                    }
                }
                if !all_match {
                    break;
                }
                d += 8;
            }
            loop {
                let b0 = byte_at(arena, ranges[lo], d);
                if b0 < 0 {
                    break;
                }
                if byte_at(arena, ranges[mid], d) != b0
                    || byte_at(arena, ranges[hi - 1], d) != b0
                {
                    break;
                }
                if ranges[lo + 1..hi - 1]
                    .iter()
                    .all(|&r| byte_at(arena, r, d) == b0)
                {
                    d += 1;
                } else {
                    break;
                }
            }

            let pivot = median3(
                byte_at(arena, ranges[lo], d),
                byte_at(arena, ranges[mid], d),
                byte_at(arena, ranges[hi - 1], d),
            );

            let mut lt = lo;
            let mut gt_excl = hi;
            let mut i = lo;
            while i < gt_excl {
                let b = byte_at(arena, ranges[i], d);
                if b < pivot {
                    ranges.swap(lt, i);
                    lt += 1;
                    i += 1;
                } else if b > pivot {
                    gt_excl -= 1;
                    ranges.swap(i, gt_excl);
                } else {
                    i += 1;
                }
            }

            // Fast-forward shared prefix byte without pushing onto stack.
            if lt == lo && gt_excl == hi {
                if pivot < 0 {
                    break;
                }
                d += 1;
                continue;
            }

            // Collect non-trivial partitions and process the smallest inline next (largest pushed first)
            // to keep stack depth bounded.
            let mut parts: [(usize, usize, usize); 3] = [(0, 0, 0); 3];
            let mut count = 0usize;
            if lt - lo > 1 {
                parts[count] = (lo, lt, d);
                count += 1;
            }
            if pivot >= 0 && gt_excl - lt > 1 {
                parts[count] = (lt, gt_excl, d + 1);
                count += 1;
            }
            if hi - gt_excl > 1 {
                parts[count] = (gt_excl, hi, d);
                count += 1;
            }

            if count == 0 {
                break;
            }
            // Sort the up-to-3 partitions descending by length so the smallest stays in the loop.
            for a in 0..count {
                for b in (a + 1)..count {
                    if (parts[b].1 - parts[b].0) > (parts[a].1 - parts[a].0) {
                        parts.swap(a, b);
                    }
                }
            }
            for part in &parts[..count - 1] {
                stack.push(*part);
            }
            let next = parts[count - 1];
            lo = next.0;
            hi = next.1;
            d = next.2;
        }
    }
}

/// Resolves case-insensitive link path collisions deterministically (used on Windows).
/// Non-colliding links are left untouched; colliding links keep the lexicographically smaller path.
fn deduplicate_case_insensitive_links(
    links: &mut BTreeMap<String, PlannedLink>,
    case_insensitive: bool,
) {
    if !case_insensitive || links.len() <= 1 {
        return;
    }
    let mut seen: HashMap<String, String> = HashMap::with_capacity(links.len());
    let mut to_remove: Vec<String> = Vec::new();
    for loc in links.keys() {
        let lower = loc.to_ascii_lowercase();
        if let Some(existing) = seen.get(&lower) {
            tracing::warn!(
                "Case-insensitive link collision on '{}': keeping '{}' and skipping '{}'",
                lower,
                existing,
                loc
            );
            to_remove.push(loc.clone());
        } else {
            seen.insert(lower, loc.clone());
        }
    }
    for loc in to_remove {
        links.remove(&loc);
    }
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.to_string()
    } else {
        format!("{folder}/{name}")
    }
}

/// Builds npm's isolated tree from the hoisted lockfile.
pub fn plan(lock: &LockfileV3, omit: Omit, manifests: &HashMap<String, Value>) -> IsolatedPlan {
    plan_with_options(lock, omit, manifests, None, &PlanContext::default())
}

pub(crate) fn plan_with_options(
    lock: &LockfileV3,
    omit: Omit,
    manifests: &HashMap<String, Value>,
    cache: Option<&rnpm_cache::Cache>,
    ctx: &PlanContext<'_>,
) -> IsolatedPlan {
    let cache_key = plan_cache_key(lock, &omit, manifests, ctx);

    // 1. Bounded in-memory plan cache lookup.
    if let Ok(mut guard) = global_plan_cache().lock() {
        if let Some(hit) = guard.get(&cache_key) {
            return hit;
        }
    }

    // 2. Persistent plan cache lookup with strict schema validation and corrupt-entry purge.
    if let Some(disk_cache) = cache {
        if let Ok(Some((_, bytes))) = disk_cache.get(&cache_key) {
            match serde_json::from_slice::<CachedIsolatedPlan>(&bytes) {
                Ok(cached) if validate_cached_plan(&cached, &cache_key) => {
                    if let Ok(mut guard) = global_plan_cache().lock() {
                        guard.insert(cache_key, cached.plan.clone());
                    }
                    return cached.plan;
                }
                _ => {
                    tracing::warn!(
                        "Corrupt or incompatible cached isolated plan for {}; purging and recomputing",
                        cache_key
                    );
                    let _ = disk_cache.purge_key(&cache_key);
                }
            }
        }
    }

    // 3. Fresh plan computation.
    let computed = compute_plan_fresh(lock, omit, manifests);

    // 4. Populate persistent cache best-effort (bounded by min-work threshold and max payload size).
    if let Some(disk_cache) = cache {
        if computed.store.len() >= PERSISTENT_PLAN_CACHE_MIN_STORES {
            let envelope = CachedIsolatedPlan {
                version: ISOLATED_PLAN_CACHE_VERSION.to_string(),
                cache_key: cache_key.clone(),
                plan: computed.clone(),
            };
            if let Ok(bytes) = serde_json::to_vec(&envelope) {
                if bytes.len() <= PERSISTENT_PLAN_CACHE_MAX_BYTES {
                    let _ = disk_cache.put(&cache_key, &bytes, None);
                }
            }
        }
    }

    // 5. Populate bounded in-memory cache.
    if let Ok(mut guard) = global_plan_cache().lock() {
        guard.insert(cache_key, computed.clone());
    }

    computed
}

fn compute_plan_fresh(
    lock: &LockfileV3,
    omit: Omit,
    manifests: &HashMap<String, Value>,
) -> IsolatedPlan {
    let mut builder = Builder {
        lock,
        omit,
        deps: fx_map(lock.packages.len()),
        manifests,
        resolve_buf: String::with_capacity(128),
    };
    builder.walk(Target::Local(String::new()));
    // Every workspace folder is part of the tree, declared by the root or not.
    let mut seen_local: FxHashSet<String> = fx_set(16);
    let mut local_dirs: Vec<String> = Vec::new();
    for (k, p) in &lock.packages {
        if !k.is_empty() && !is_external_location(k) && p.link != Some(true) {
            let norm = normalize_local_path(k);
            if !norm.is_empty() && seen_local.insert(norm.clone()) {
                local_dirs.push(norm);
            }
        }
    }
    for dir in &local_dirs {
        builder.walk(Target::Local(dir.clone()));
    }

    let mut nodes: Vec<Target> = builder.deps.keys().cloned().collect();
    // Zero-allocation comparator preserving exact Debug ordering
    nodes.sort_unstable();

    let mut target_to_idx: FxHashMap<&Target, usize> = fx_map(nodes.len());
    for (i, t) in nodes.iter().enumerate() {
        target_to_idx.insert(t, i);
    }
    let key_graph = KeyGraph::new(&builder, &nodes, &target_to_idx);

    let external_indices: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| matches!(n, Target::External(_)).then_some(i))
        .collect();
    let digests = key_graph.compute_external_digests(&external_indices);

    let mut keys: FxHashMap<Target, String> = fx_map(external_indices.len());
    for (idx, digest) in digests {
        if let Some(node) = nodes.get(idx) {
            let key = key_graph.format_key(idx, &digest);
            keys.insert(node.clone(), key);
        }
    }

    let mut store: BTreeMap<String, StoreEntry> = BTreeMap::new();
    for node in &nodes {
        let Target::External(loc) = node else { continue };
        let (Some(key), Some(pkg)) = (keys.get(node), lock.packages.get(loc)) else {
            continue;
        };
        let name = package_name(loc, pkg);
        let store_dir = format!("node_modules/.store/{key}");
        let location = format!("{store_dir}/node_modules/{name}");
        store.entry(location.clone()).or_insert_with(|| StoreEntry {
            location,
            store_dir,
            bin: bin_entries(pkg, name),
            package_name: name.to_string(),
            resolved: pkg.resolved.clone(),
            integrity: pkg.integrity.clone(),
            optional: pkg.optional == Some(true),
            hoisted: loc.clone(),
        });
    }

    let target_location = |t: &Target| -> Option<String> {
        match t {
            Target::External(loc) => {
                let key = keys.get(t)?;
                let pkg = lock.packages.get(loc)?;
                let name = package_name(loc, pkg);
                Some(format!("node_modules/.store/{key}/node_modules/{name}"))
            }
            Target::Local(loc) => Some(loc.clone()),
        }
    };

    // Links: from the root, each workspace, and each store package.
    let mut links: BTreeMap<String, PlannedLink> = BTreeMap::new();
    let mut add_links_from = |node: &Target, nm: &str| {
        for dep in builder.children(node) {
            let location = join(nm, &dep.name);
            let Some(target) = target_location(&dep.target) else {
                continue;
            };
            if location != target && fs_path_key(&location) != fs_path_key(&target) {
                let optional = dep.optional || store.get(&target).is_some_and(|e| e.optional);
                links.insert(
                    location.clone(),
                    PlannedLink {
                        location,
                        target,
                        optional,
                    },
                );
            }
        }
    };

    add_links_from(&Target::Local(String::new()), "node_modules");
    for dir in &local_dirs {
        add_links_from(&Target::Local(dir.clone()), &format!("{dir}/node_modules"));
    }
    for node in &nodes {
        if let Target::External(_) = node {
            if let Some(key) = keys.get(node) {
                add_links_from(node, &format!("node_modules/.store/{key}/node_modules"));
            }
        }
    }

    deduplicate_case_insensitive_links(&mut links, cfg!(windows));

    // The hidden lockfile describes the isolated tree.
    let mut packages = Map::new();
    for entry in store.values() {
        let Some(pkg) = lock.packages.get(&entry.hoisted) else {
            continue;
        };
        packages.insert(entry.store_dir.clone(), json!({}));
        let mut value = pkg
            .raw_value
            .clone()
            .unwrap_or_else(|| serde_json::to_value(pkg).unwrap_or(Value::Null));
        if let Some(obj) = value.as_object_mut() {
            for flag in ["name", "dev", "peer", "devOptional", "optional", "inBundle", "extraneous"] {
                obj.remove(flag);
            }
            // A store node's integrity comes from its fetched manifest
            // (`_integrity`); one loaded from the lockfile has none.
            if !manifests.contains_key(&entry.hoisted) {
                obj.remove("integrity");
            }
            if entry.optional {
                obj.insert("optional".into(), Value::Bool(true));
            }
        }
        packages.insert(entry.location.clone(), value);
    }
    for link in links.values() {
        packages.insert(
            link.location.clone(),
            json!({ "resolved": link.target, "link": true }),
        );
    }
    for dir in &local_dirs {
        let Some(pkg) = lookup_local_package(lock, dir) else {
            continue;
        };
        let value = pkg
            .raw_value
            .clone()
            .unwrap_or_else(|| serde_json::to_value(pkg).unwrap_or(Value::Null));
        packages.insert(dir.clone(), value);
    }
    let hidden_lock = json!({
        "lockfileVersion": 3,
        "requires": true,
        "packages": Value::Object(packages),
    });

    IsolatedPlan {
        store: store.into_values().collect(),
        links: links.into_values().collect(),
        local_dirs,
        hidden_lock,
    }
}

/// Makes `link` a directory link to `target`, replacing whatever is there.
pub fn ensure_link(link: &Path, target: &Path) -> Result<()> {
    let link_v = rnpm_fs::to_verbatim_path(link);
    let target_v = rnpm_fs::to_verbatim_path(target);
    if !target_v.exists() {
        anyhow::bail!(
            "Cannot link '{}' to nonexistent target '{}'",
            link.display(),
            target.display()
        );
    }
    if rnpm_fs::junction::junction_points_to(&link_v, &target_v) {
        return Ok(());
    }
    if let Some(parent) = link_v.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::linked::create_or_replace_junction(&link_v, &target_v)
}

/// Atomically unpacks a store package tarball into `dest`.
///
/// Extracts into a unique temporary sibling directory first, verifies that extraction
/// succeeded (producing a valid `package.json`), and then atomically renames the staging
/// directory into `dest`. On failure, the temporary directory is cleaned up immediately,
/// leaving zero partial or stray files inside `node_modules/.store/...`.
pub fn unpack_store_package(
    dest: &Path,
    tarball_bytes: &[u8],
    writer_cfg: Option<&rnpm_fs::ParallelWriterConfig>,
) -> Result<()> {
    let dest_v = rnpm_fs::to_verbatim_path(dest);
    let parent = dest_v
        .parent()
        .ok_or_else(|| anyhow!("Invalid destination path '{}'", dest.display()))?;
    std::fs::create_dir_all(parent)?;

    let pkg_name = dest_v
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pkg");
    let staging_temp = tempfile::Builder::new()
        .prefix(&format!(".{pkg_name}.tmp-p{}-", std::process::id()))
        .tempdir_in(parent)?;
    let staging_path = staging_temp.path();

    if let Err(e) = rnpm_fs::extract_tarball_direct(
        std::io::Cursor::new(tarball_bytes),
        staging_path,
        None,
        writer_cfg,
    ) {
        let _ = staging_temp.close();
        return Err(anyhow!("Failed to extract tarball: {e}"));
    }

    if !staging_path.join("package.json").is_file() {
        let _ = staging_temp.close();
        return Err(anyhow!(
            "Extraction produced incomplete package (missing package.json)"
        ));
    }

    if dest_v.join("package.json").is_file() {
        // Concurrently completed by another worker
        let _ = staging_temp.close();
        return Ok(());
    }

    if let Err(e) = rnpm_fs::replace_dir_with_retries(staging_path, &dest_v, 10) {
        if dest_v.join("package.json").is_file() {
            let _ = staging_temp.close();
            return Ok(());
        }
        let _ = staging_temp.close();
        return Err(anyhow!(
            "Failed to atomically place store package into '{}': {e}",
            dest.display()
        ));
    }

    let _ = staging_temp.keep();
    Ok(())
}

/// Tarball bytes for a store package: the cache first, then the registry.
async fn fetch_tarball_parts(
    cache: &rnpm_cache::Cache,
    registry_client: &rnpm_registry::client::RegistryClient,
    offline: bool,
    project_dir: &Path,
    location: &str,
    pkg: &LockfilePackage,
) -> Result<Vec<u8>> {
    let resolved = pkg
        .resolved
        .as_deref()
        .ok_or_else(|| anyhow!("Package {location} missing resolved URL in lockfile"))?;
    let expected: Option<rnpm_core::integrity::Integrity> =
        pkg.integrity.as_deref().and_then(|i| i.parse().ok());
    if let Some(rel) = resolved.strip_prefix("file:") {
        let file_path = rnpm_fs::to_verbatim_path(&project_dir.join(rel));
        return Ok(std::fs::read(&file_path)?);
    }
    if let Some(exp) = &expected {
        if let Ok(Some(data)) = cache.get_by_integrity(exp) {
            return Ok(data);
        }
    }
    if let Ok(Some((_, data))) = cache.get(resolved) {
        if expected.as_ref().is_none_or(|e| e.verify(&data).is_ok()) {
            return Ok(data);
        }
    }
    if offline {
        return Err(anyhow!(
            "npm error code ENOTCACHED\nnpm error request to {resolved} failed: cache mode is 'only-if-cached' but no cached response is available."
        ));
    }
    let data = registry_client
        .download_tarball_bytes(resolved)
        .await
        .map_err(|e| anyhow!("Failed to download tarball from {resolved}: {e}"))?;
    if let Some(exp) = &expected {
        exp.verify(&data)
            .map_err(|e| anyhow!("Integrity verification failed for {location}: {e}"))?;
    }
    let _ = cache.put_with_integrity(resolved, &data, expected.as_ref(), None);
    Ok(data)
}

impl crate::Installer {
    /// The root's own install scripts, after the tree is in place.
    pub(crate) async fn run_linked_root_hooks(
        &self,
        manifest: &rnpm_core::manifest::Manifest,
    ) -> Result<()> {
        if self.options.ignore_scripts {
            return Ok(());
        }
        let opts = self.lifecycle_options();
        rnpm_lifecycle::execute_root_hooks(manifest, &opts).await
    }

    /// Reifies npm's isolated tree for `lock` (the hoisted lockfile) and
    /// writes its hidden lockfile. Returns how many store packages were added.
    /// `previous` is the lockfile the tree was loaded from, if any.
    pub(crate) async fn reify_isolated(
        &mut self,
        lock: &LockfileV3,
        previous: Option<&LockfileV3>,
    ) -> Result<usize> {
        let project = self.options.project_dir.clone();
        let platform = self.options.platform();
        // Edge order decides each store key. arborist takes it from the
        // package.json of a node it resolved from the registry, but from the
        // (sorted) lockfile for a node it loaded from one. So read manifests
        // only for nodes the previous lockfile did not already hold.
        let skipped = crate::lockfile_platform_skipped_packages(lock, &platform);
        if !self.options.force {
            crate::policy::check_engines(
                lock,
                &project,
                self.engine_strict,
                self.options.silent,
                &platform,
            )?;
        }
        let mut manifests: HashMap<String, Value> = HashMap::new();
        let mut tarballs: HashMap<String, Vec<u8>> = HashMap::new();
        let mut to_fetch: Vec<(String, LockfilePackage)> = Vec::new();
        for (loc, pkg) in &lock.packages {
            if pkg.link == Some(true) {
                continue;
            }
            if !is_external_location(loc) {
                let norm_loc = normalize_local_path(loc);
                let manifest_path =
                    rnpm_fs::to_verbatim_path(&project.join(&norm_loc).join("package.json"));
                if let Ok(text) = std::fs::read_to_string(&manifest_path) {
                    if let Ok(value) = serde_json::from_str(&text) {
                        manifests.insert(norm_loc, value);
                    }
                }
                continue;
            }
            if pkg.in_bundle == Some(true) || skipped.contains(loc) {
                continue;
            }
            let loaded = previous
                .and_then(|p| p.packages.get(loc))
                .is_some_and(|old| old.version == pkg.version && old.resolved == pkg.resolved);
            if loaded {
                continue;
            }
            to_fetch.push((loc.clone(), pkg.clone()));
        }

        if !to_fetch.is_empty() {
            let sem = std::sync::Arc::clone(&self.io_semaphore);
            let cache = self.cache().clone();
            let registry_client = self.registry_client().clone();
            let offline = self.options.offline;
            let mut join_set = tokio::task::JoinSet::new();

            for (loc, pkg) in to_fetch {
                let sem = std::sync::Arc::clone(&sem);
                let cache = cache.clone();
                let registry_client = registry_client.clone();
                let proj = project.clone();
                join_set.spawn(async move {
                    let _permit = sem.acquire().await.map_err(|e| anyhow!("{e}"))?;
                    let bytes = match fetch_tarball_parts(
                        &cache,
                        &registry_client,
                        offline,
                        &proj,
                        &loc,
                        &pkg,
                    )
                    .await
                    {
                        Ok(bytes) => bytes,
                        Err(_) if pkg.optional == Some(true) => return Ok::<_, anyhow::Error>(None),
                        Err(e) => return Err(e),
                    };
                    let manifest_val = rnpm_fs::read_tarball_text(&bytes, "package.json")
                        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
                    Ok(Some((loc, bytes, manifest_val)))
                });
            }

            while let Some(res) = join_set.join_next().await {
                if let Some((loc, bytes, manifest_val)) =
                    res.map_err(|e| anyhow!("Isolated tarball fetch worker panicked: {e}"))??
                {
                    if let Some(value) = manifest_val {
                        manifests.insert(loc.clone(), value);
                    }
                    tarballs.insert(loc, bytes);
                }
            }
        }
        let layout_strategy = match self.options.install_strategy {
            crate::linked::InstallStrategy::Hoisted => "hoisted",
            crate::linked::InstallStrategy::Linked => "linked",
            crate::linked::InstallStrategy::Nested => "nested",
            crate::linked::InstallStrategy::Shallow => "shallow",
        };
        let plan_ctx = PlanContext {
            platform: Some(&platform),
            bin_links: self.options.bin_links,
            layout_strategy,
        };
        let plan = plan_with_options(
            lock,
            Omit {
                dev: self.options.omit_dev,
                optional: self.options.omit_optional,
                peer: self.options.omit_peer,
                skipped,
            },
            &manifests,
            Some(self.cache()),
            &plan_ctx,
        );
        let nm = project.join("node_modules");
        let nm_v = rnpm_fs::to_verbatim_path(&nm);
        if !self.options.is_global
            && (rnpm_fs::junction::is_junction(&nm_v).unwrap_or(false)
                || std::fs::symlink_metadata(&nm_v).is_ok_and(|m| m.file_type().is_symlink()))
        {
            rnpm_fs::junction::remove_junction(&nm_v)?;
        }
        std::fs::create_dir_all(&nm_v)?;
        let store_root_v = nm_v.join(".store");
        if store_root_v.is_dir() {
            crate::trash::cleanup_leftover_store_staging(&store_root_v);
        }

        let occupied_store_paths: HashMap<String, &str> = plan
            .store
            .iter()
            .map(|e| (fs_path_key(&e.location), e.location.as_str()))
            .collect();
        for link in &plan.links {
            let loc_key = fs_path_key(&link.location);
            if let Some(&store_loc) = occupied_store_paths.get(&loc_key) {
                if fs_path_key(&link.target) != loc_key {
                    anyhow::bail!(
                        "Link '{}' (target '{}') collides with occupied store package '{}'",
                        link.location,
                        link.target,
                        store_loc
                    );
                }
            }
        }

        // Unpack the store in parallel BEFORE deleting existing live/store entries so
        // any download or integrity failure preserves the previous tree.
        let writer_cfg = std::sync::Arc::new(rnpm_fs::determine_writer_config(&project, None));
        let mut added = 0usize;
        let mut lifecycle_nodes = Vec::new();
        let store_cleanup_targets =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<std::path::PathBuf>::new()));
        {
            let sem = std::sync::Arc::clone(&self.io_semaphore);
            let cache = self.cache().clone();
            let registry_client = self.registry_client().clone();
            let offline = self.options.offline;
            let mut join_set = tokio::task::JoinSet::new();

            for entry in &plan.store {
                let Some(pkg) = lock.packages.get(&entry.hoisted).cloned() else {
                    continue;
                };
                let preloaded_bytes = tarballs.remove(&entry.hoisted);
                let dest = project.join(&entry.location);
                let entry_hoisted = entry.hoisted.clone();
                let entry_optional = entry.optional;
                let sem = std::sync::Arc::clone(&sem);
                let cache = cache.clone();
                let registry_client = registry_client.clone();
                let writer_cfg = std::sync::Arc::clone(&writer_cfg);
                let proj = project.clone();
                let cleanup_targets = std::sync::Arc::clone(&store_cleanup_targets);

                join_set.spawn(async move {
                    let _permit = sem.acquire().await.map_err(|e| anyhow!("{e}"))?;
                    let mut was_added = false;
                    let dest_v = rnpm_fs::to_verbatim_path(&dest);
                    if !dest_v.join("package.json").is_file() {
                        let existed_before = std::fs::symlink_metadata(&dest_v).is_ok();
                        if !existed_before {
                            cleanup_targets
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(dest.clone());
                        }
                        let bytes = match preloaded_bytes {
                            Some(b) => b,
                            None => match fetch_tarball_parts(
                                &cache,
                                &registry_client,
                                offline,
                                &proj,
                                &entry_hoisted,
                                &pkg,
                            )
                            .await
                            {
                                Ok(b) => b,
                                Err(_) if entry_optional => return Ok::<_, anyhow::Error>(None),
                                Err(e) => return Err(e),
                            },
                        };
                        let dest_clone = dest.clone();
                        let cfg_clone = std::sync::Arc::clone(&writer_cfg);
                        let unpack_res = tokio::task::spawn_blocking(move || {
                            unpack_store_package(&dest_clone, &bytes, Some(&cfg_clone))
                        })
                        .await
                        .map_err(|e| anyhow!("Isolated store unpack panicked: {e}"))?;
                        match unpack_res {
                            Ok(()) => {
                                was_added = true;
                            }
                            Err(e) if entry_optional => {
                                tracing::warn!(
                                    "Failed to extract optional store package {}: {e}; skipping",
                                    entry_hoisted
                                );
                                if !existed_before {
                                    let _ = rnpm_fs::remove_dir_all_safe(&dest);
                                }
                                return Ok(None);
                            }
                            Err(e) => return Err(anyhow!("Failed to extract {}: {e}", entry_hoisted)),
                        }
                    }

                    let lifecycle_node = if pkg.has_install_script == Some(true) {
                        rnpm_core::manifest::Manifest::from_file_readonly(dest_v.join("package.json"))
                            .ok()
                            .map(|manifest| rnpm_lifecycle::LifecyclePackageNode {
                                // Use the original hoisted lockfile key so `policy::apply_script_policy`
                                // finds the lockfile entry (URL/Git/registry rules) while keeping
                                // `disk_path` pointed at the isolated `.store` directory for execution.
                                package_path: entry_hoisted.clone(),
                                disk_path: dest,
                                manifest,
                                source: rnpm_lifecycle::PackageSource::Registry,
                                dependencies: pkg
                                    .dependencies
                                    .as_ref()
                                    .map(|d| d.keys().cloned().collect())
                                    .unwrap_or_default(),
                                optional: entry_optional,
                            })
                    } else {
                        None
                    };

                    Ok(Some((was_added, lifecycle_node)))
                });
            }

            // Drain all spawned unpack workers before returning or cleaning up so no
            // background worker keeps writing into `.store` after an error.
            let mut first_err: Option<anyhow::Error> = None;
            while let Some(res) = join_set.join_next().await {
                match res {
                    Ok(Ok(Some((was_added, node_opt)))) => {
                        if was_added {
                            added += 1;
                        }
                        if let Some(node) = node_opt {
                            lifecycle_nodes.push(node);
                        }
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(anyhow!("Isolated store unpack task panicked: {e}"));
                        }
                    }
                }
            }
            if let Some(err) = first_err {
                let mut targets = store_cleanup_targets
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                targets.sort_by_key(|p| std::cmp::Reverse(p.as_os_str().len()));
                targets.dedup();
                for target in targets.drain(..) {
                    let _ = rnpm_fs::remove_dir_all_safe(&target);
                    if let Some(parent) = target.parent() {
                        let _ = std::fs::remove_dir(parent);
                    }
                }
                return Err(err);
            }
        }

        let remove = |path: &Path| {
            let path_v = rnpm_fs::to_verbatim_path(path);
            if rnpm_fs::junction::is_junction(&path_v).unwrap_or(false) {
                let _ = rnpm_fs::junction::remove_junction(&path_v);
            } else if path_v.is_dir() {
                let _ = rnpm_fs::remove_dir_all_safe(&path_v);
            } else {
                let _ = std::fs::remove_file(&path_v);
            }
        };

        // Validate required link targets BEFORE deleting obsolete node_modules/.store entries.
        for link in &plan.links {
            let loc_key = fs_path_key(&link.location);
            if occupied_store_paths.contains_key(&loc_key) && fs_path_key(&link.target) == loc_key {
                continue;
            }
            if !link.optional && !rnpm_fs::to_verbatim_path(&project.join(&link.target)).exists() {
                anyhow::bail!(
                    "Cannot link '{}' to nonexistent target '{}'",
                    link.location,
                    link.target
                );
            }
        }

        let mut created_parents: HashSet<String> = HashSet::new();
        let mut unrealized_optional_links: HashSet<&str> = HashSet::new();
        for link in &plan.links {
            let loc_key = fs_path_key(&link.location);
            if occupied_store_paths.contains_key(&loc_key) && fs_path_key(&link.target) == loc_key {
                // Equivalent self-link to the already-unpacked store package in the same slot.
                continue;
            }
            let target = rnpm_fs::to_verbatim_path(&project.join(&link.target));
            let link_path = rnpm_fs::to_verbatim_path(&project.join(&link.location));
            if !target.exists() {
                if link.optional {
                    remove(&project.join(&link.location));
                    unrealized_optional_links.insert(link.location.as_str());
                    continue;
                }
                anyhow::bail!(
                    "Cannot link '{}' to nonexistent target '{}'",
                    link.location,
                    link.target
                );
            }
            if rnpm_fs::junction::junction_points_to(&link_path, &target) {
                continue;
            }
            if let Some(parent) = link_path.parent() {
                let parent_key = fs_path_key(&parent.to_string_lossy());
                if created_parents.insert(parent_key) {
                    std::fs::create_dir_all(parent)?;
                }
            }
            crate::linked::create_or_replace_junction(&link_path, &target)?;
        }

        // Now that the new store packages and links are in place, remove obsolete top-level
        // node_modules entries and obsolete .store directories.
        let mut keep: HashSet<String> = [".store", ".package-lock.json"]
            .into_iter()
            .map(fs_path_key)
            .collect();
        if self.options.bin_links {
            keep.insert(fs_path_key(".bin"));
        }
        for link in &plan.links {
            if let Some(rest) = link.location.strip_prefix("node_modules/") {
                if !rest.starts_with(".store/") {
                    keep.insert(fs_path_key(rest.split('/').next().unwrap_or(rest)));
                }
            }
        }
        for entry in std::fs::read_dir(&nm_v)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !keep.contains(&fs_path_key(&name)) {
                remove(&entry.path());
            }
        }
        let store_dirs: HashSet<String> = plan
            .store
            .iter()
            .filter_map(|e| {
                e.store_dir
                    .strip_prefix("node_modules/.store/")
                    .map(fs_path_key)
            })
            .collect();
        if let Ok(entries) = std::fs::read_dir(&store_root_v) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let entry_path_v = rnpm_fs::to_verbatim_path(&entry.path());
                if name.starts_with('@') && entry_path_v.is_dir() {
                    for child in std::fs::read_dir(&entry_path_v)
                        .into_iter()
                        .flatten()
                        .flatten()
                    {
                        let child_name = child.file_name().to_string_lossy().to_string();
                        if crate::trash::is_live_store_staging_name(&child_name) {
                            continue;
                        }
                        let rel = format!("{name}/{child_name}");
                        if !store_dirs.contains(&fs_path_key(&rel)) {
                            remove(&child.path());
                        }
                    }
                    let _ = std::fs::remove_dir(&entry_path_v);
                } else if !crate::trash::is_live_store_staging_name(&name)
                    && !store_dirs.contains(&fs_path_key(&name))
                {
                    remove(&entry.path());
                }
            }
        }

        // Bins go in the `.bin` beside each package and each link.
        if self.options.bin_links {
            let local_bins: Vec<Vec<(String, String)>> = plan
                .local_dirs
                .iter()
                .map(|d| {
                    lookup_local_package(lock, d)
                        .map(|p| bin_entries(p, p.name.as_deref().unwrap_or(d)))
                        .unwrap_or_default()
                })
                .collect();
            let mut bins_of: HashMap<&str, &[(String, String)]> =
                HashMap::with_capacity(plan.store.len() + plan.local_dirs.len());
            for e in &plan.store {
                bins_of.insert(e.location.as_str(), &e.bin);
            }
            for (i, d) in plan.local_dirs.iter().enumerate() {
                bins_of.insert(d.as_str(), &local_bins[i]);
            }
            let placed = plan
                .store
                .iter()
                .map(|e| (e.location.as_str(), e.location.as_str()))
                .chain(
                    plan.links
                        .iter()
                        .filter(|l| !unrealized_optional_links.contains(l.location.as_str()))
                        .map(|l| (l.location.as_str(), l.target.as_str())),
                );
            for (location, target) in placed {
                let Some(bins) = bins_of.get(target).copied().filter(|b| !b.is_empty()) else {
                    continue;
                };
                let Some((folder, name)) = location.rsplit_once("/node_modules/").or_else(|| {
                    location.strip_prefix("node_modules/").map(|n| ("", n))
                }) else {
                    continue;
                };
                let bin_dir =
                    rnpm_fs::to_verbatim_path(&project.join(join(folder, "node_modules")).join(".bin"));
                for (bin_name, script) in bins {
                    let script = script.trim_start_matches("./");
                    let target_script = rnpm_fs::to_verbatim_path(&project.join(target).join(script));
                    let _ = rnpm_shim::normalize_shebang(&target_script);
                    rnpm_shim::create_shims_with_force(
                        &bin_dir,
                        bin_name,
                        &format!("{name}/{script}"),
                        self.options.force,
                    )?;
                }
            }
        } else {
            crate::link::remove_all_bin_dirs(&nm_v);
        }

        if !self.options.ignore_scripts && !lifecycle_nodes.is_empty() {
            let lifecycle_nodes = crate::policy::apply_script_policy(
                lifecycle_nodes,
                lock,
                &project,
                &self.script_policy,
            )?;
            let opts = self.lifecycle_options();
            rnpm_lifecycle::execute_dependency_hooks(&lifecycle_nodes, &opts).await?;
        }

        let mut realized_hidden_lock = plan.hidden_lock.clone();
        if !unrealized_optional_links.is_empty() {
            if let Some(pkgs) = realized_hidden_lock
                .get_mut("packages")
                .and_then(Value::as_object_mut)
            {
                for loc in &unrealized_optional_links {
                    pkgs.remove(*loc);
                }
            }
        }
        let mut text = serde_json::to_string_pretty(&realized_hidden_lock)?;
        text.push('\n');
        rnpm_core::atomic_write_file(nm_v.join(".package-lock.json"), text.as_bytes())?;
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_omit() -> Omit {
        Omit {
            dev: false,
            optional: false,
            peer: false,
            skipped: HashSet::new(),
        }
    }

    #[test]
    fn shake256_matches_node() {
        // node -p "require('crypto').createHash('shake256',{outputLength:16}).update('').digest('hex')"
        let hex = |b: [u8; 16]| data_encoding::HEXLOWER.encode(&b);
        assert_eq!(hex(shake256_16(b"")), "46b9dd2b0ba88d13233b3feb743eeb24");
        assert_eq!(hex(shake256_16(b"abc")), "483366601360a8771c6863080cc4114d");
        // Multi-block, exact-rate and rate-minus-one inputs.
        assert_eq!(hex(shake256_16(&[b'a'; 300])), "542e4338ca18e43776834307a2b6158f");
        assert_eq!(hex(shake256_16(&[b'a'; 136])), "8fcc5a08f0a1f6827c9cf64ee8d16e04");
        assert_eq!(hex(shake256_16(&[b'a'; 135])), "55b991ece1e567b6e7c2c714444dd201");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn shake256_x4_avx2_matches_scalar_across_lengths() {
        if !std::arch::is_x86_feature_detected!("avx2") {
            return;
        }
        let s0: Vec<Vec<u8>> = vec![];
        let s1: Vec<Vec<u8>> = vec![b"a@1.0.0::https://r/a.tgz".to_vec()];
        let s2: Vec<Vec<u8>> = vec![
            vec![b'x'; 135],
            vec![b'y'; 136],
            vec![b'z'; 137],
        ];
        let s3: Vec<Vec<u8>> = (0..25)
            .map(|i| format!("pkg_{i}@1.0.0->dep_{i}@2.0.0::https://r/pkg_{i}.tgz").into_bytes())
            .collect();

        let pack = |parts: &[Vec<u8>]| -> (Vec<u8>, Vec<(usize, usize)>, [u8; 16]) {
            let mut arena = Vec::new();
            let mut ranges = Vec::new();
            let mut scalar = Shake256Stream::new();
            for (idx, p) in parts.iter().enumerate() {
                if idx > 0 {
                    scalar.update_byte(b',');
                }
                scalar.update(p);
                let start = arena.len();
                arena.extend_from_slice(p);
                ranges.push((start, arena.len()));
            }
            (arena, ranges, scalar.finalize())
        };

        let (a0, r0, e0) = pack(&s0);
        let (a1, r1, e1) = pack(&s1);
        let (a2, r2, e2) = pack(&s2);
        let (a3, r3, e3) = pack(&s3);

        let got = unsafe { hash_4_streams_avx2([(&a0, &r0), (&a1, &r1), (&a2, &r2), (&a3, &r3)]) };
        assert_eq!(got, [e0, e1, e2, e3]);
    }

    #[test]
    fn radix_sort_ranges_matches_std_sort() {
        let samples: Vec<String> = vec![
            "pkg_0@1.0.0::https://r/pkg_0.tgz".into(),
            "pkg_0@1.0.0->pkg_1@1.0.0::https://r/pkg_1.tgz".into(),
            "pkg_0@1.0.0->pkg_1@1.0.0->pkg_2@1.0.0::https://r/pkg_2.tgz".into(),
            "pkg_0@1.0.0->pkg_1@1.0.0->pkg_2@1.0.0->pkg_3@1.0.0::https://r/pkg_3.tgz".into(),
            "pkg_0@1.0.0->pkg_1@1.0.0->pkg_2b@1.0.0::https://r/pkg_2b.tgz".into(),
            "pkg_0@1.0.0->pkg_10@1.0.0::https://r/pkg_10.tgz".into(),
            "".into(),
            "a".into(),
            "a".into(),
            "ab".into(),
            "a-b".into(),
            "a:b".into(),
        ];
        let mut all = Vec::new();
        for i in 0..40 {
            all.push(format!(
                "shared_prefix_0123456789->node_{:03}@1.0.0::https://r/{i}.tgz",
                (i * 17) % 40
            ));
        }
        all.extend(samples);

        let mut arena = Vec::new();
        let mut ranges = Vec::new();
        for s in &all {
            let start = arena.len();
            arena.extend_from_slice(s.as_bytes());
            ranges.push((start, arena.len()));
        }

        let mut expected = ranges.clone();
        expected.sort_unstable_by(|a, b| arena[a.0..a.1].cmp(&arena[b.0..b.1]));

        let mut stack = Vec::new();
        radix_sort_ranges(&arena, &mut ranges, &mut stack);

        let got_strs: Vec<&[u8]> = ranges.iter().map(|&(s, e)| &arena[s..e]).collect();
        let exp_strs: Vec<&[u8]> = expected.iter().map(|&(s, e)| &arena[s..e]).collect();
        assert_eq!(got_strs, exp_strs);
    }

    #[test]
    fn plan_links_each_edge_beside_its_store_package() {
        let lock = LockfileV3::from_json_str(
            r#"{"name":"r","lockfileVersion":3,"requires":true,"packages":{
              "":{"name":"r","dependencies":{"a":"1.0.0"}},
              "node_modules/a":{"version":"1.0.0","resolved":"https://r/a.tgz","dependencies":{"b":"^1.0.0"},"bin":{"a":"a.js"}},
              "node_modules/b":{"version":"1.0.0","resolved":"https://r/b.tgz"}}}"#,
        )
        .unwrap();
        let plan = plan(&lock, empty_omit(), &HashMap::new());
        // getKey of b: one entry, "b@1.0.0::https://r/b.tgz".
        let b_hash = data_encoding::BASE64URL_NOPAD.encode(&shake256_16(b"b@1.0.0::https://r/b.tgz"));
        let b = format!("node_modules/.store/b@1.0.0-{b_hash}/node_modules/b");
        assert!(plan.store.iter().any(|e| e.location == b));
        let a = plan.store.iter().find(|e| e.package_name == "a").unwrap();
        assert_eq!(a.bin, vec![("a".to_string(), "a.js".to_string())]);
        let link = |loc: &str| plan.links.iter().find(|l| l.location == loc).map(|l| l.target.clone());
        assert_eq!(link("node_modules/a"), Some(a.location.clone()));
        assert_eq!(link(&format!("{}/node_modules/b", a.store_dir)), Some(b.clone()));
        assert!(plan.hidden_lock["packages"].get("").is_none());

        // A platform-skipped package is neither stored nor linked.
        let skipped = plan_with_skipped(&lock, "node_modules/b");
        assert!(skipped.store.iter().all(|e| e.package_name != "b"));
        assert!(skipped.links.iter().all(|l| !l.location.ends_with("/b")));
    }

    #[test]
    fn test_golden_cycle_and_self_loop_store_keys() {
        let lock = LockfileV3::from_json_str(
            r#"{
                "name": "cycle-golden",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": { "name": "cycle-golden", "dependencies": { "a": "1.0.0", "self": "1.0.0" } },
                    "node_modules/a": {
                        "version": "1.0.0",
                        "resolved": "https://r/a.tgz",
                        "dependencies": { "b": "1.0.0" }
                    },
                    "node_modules/b": {
                        "version": "1.0.0",
                        "resolved": "https://r/b.tgz",
                        "dependencies": { "a": "1.0.0" }
                    },
                    "node_modules/self": {
                        "version": "1.0.0",
                        "resolved": "https://r/self.tgz",
                        "dependencies": { "self": "1.0.0" }
                    }
                }
            }"#,
        )
        .unwrap();

        let p = plan(&lock, empty_omit(), &HashMap::new());
        let expected_a_hash = data_encoding::BASE64URL_NOPAD.encode(&shake256_16(
            b"a@1.0.0->b@1.0.0::https://r/b.tgz,a@1.0.0::https://r/a.tgz",
        ));
        let expected_b_hash = data_encoding::BASE64URL_NOPAD.encode(&shake256_16(
            b"b@1.0.0->a@1.0.0::https://r/a.tgz,b@1.0.0::https://r/b.tgz",
        ));
        let expected_self_hash =
            data_encoding::BASE64URL_NOPAD.encode(&shake256_16(b"self@1.0.0::https://r/self.tgz"));

        let a = p.store.iter().find(|e| e.package_name == "a").unwrap();
        let b = p.store.iter().find(|e| e.package_name == "b").unwrap();
        let s = p.store.iter().find(|e| e.package_name == "self").unwrap();
        assert_eq!(a.store_dir, format!("node_modules/.store/a@1.0.0-{expected_a_hash}"));
        assert_eq!(b.store_dir, format!("node_modules/.store/b@1.0.0-{expected_b_hash}"));
        assert_eq!(s.store_dir, format!("node_modules/.store/self@1.0.0-{expected_self_hash}"));
        // Self-loop must not create a link whose location == target.
        assert!(p.links.iter().all(|l| l.location != l.target));
    }

    #[test]
    fn test_peers_with_peer_meta_and_dependency_collision() {
        let lock = LockfileV3::from_json_str(
            r#"{
                "name": "peer-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "peer-root",
                        "dependencies": { "host": "1.0.0", "p-req": "1.0.0", "p-opt": "1.0.0", "p-both": "1.0.0" }
                    },
                    "node_modules/host": {
                        "version": "1.0.0",
                        "resolved": "https://r/host.tgz",
                        "peerDependencies": {
                            "p-req": "^1.0.0",
                            "p-opt": "^1.0.0",
                            "p-both": "^1.0.0"
                        },
                        "peerDependenciesMeta": {
                            "p-opt": { "optional": true },
                            "p-both": { "optional": true }
                        },
                        "dependencies": {
                            "p-both": "^1.0.0"
                        }
                    },
                    "node_modules/p-req": { "version": "1.0.0", "resolved": "https://r/p-req.tgz" },
                    "node_modules/p-opt": { "version": "1.0.0", "resolved": "https://r/p-opt.tgz" },
                    "node_modules/p-both": { "version": "1.0.0", "resolved": "https://r/p-both.tgz" }
                }
            }"#,
        )
        .unwrap();

        let p = plan(&lock, empty_omit(), &HashMap::new());
        let host = p.store.iter().find(|e| e.package_name == "host").unwrap();
        let has_link = |dep: &str| {
            let loc = format!("{}/node_modules/{dep}", host.store_dir);
            p.links.iter().any(|l| l.location == loc)
        };
        assert!(has_link("p-req"));
        assert!(has_link("p-opt"));
        assert!(has_link("p-both"));

        // Verify golden store key for host (all 3 peers visited once).
        let expected_host_hash = data_encoding::BASE64URL_NOPAD.encode(&shake256_16(
            b"host@1.0.0->p-both@1.0.0::https://r/p-both.tgz,host@1.0.0->p-opt@1.0.0::https://r/p-opt.tgz,host@1.0.0->p-req@1.0.0::https://r/p-req.tgz,host@1.0.0::https://r/host.tgz",
        ));
        assert_eq!(
            host.store_dir,
            format!("node_modules/.store/host@1.0.0-{expected_host_hash}")
        );
    }

    #[test]
    fn test_workspaces_file_links_and_windows_backslash_paths() {
        let mut packages = BTreeMap::new();
        packages.insert(
            "".to_string(),
            LockfilePackage {
                name: Some("ws-root".to_string()),
                dependencies: Some(BTreeMap::from([("ws-a".to_string(), "1.0.0".to_string())])),
                ..Default::default()
            },
        );
        packages.insert(
            "node_modules/ws-a".to_string(),
            LockfilePackage {
                resolved: Some(".\\packages\\ws-a".to_string()),
                link: Some(true),
                ..Default::default()
            },
        );
        packages.insert(
            "packages/ws-a".to_string(),
            LockfilePackage {
                name: Some("ws-a".to_string()),
                version: Some("1.0.0".to_string()),
                dependencies: Some(BTreeMap::from([("dep".to_string(), "1.0.0".to_string())])),
                ..Default::default()
            },
        );
        packages.insert(
            "node_modules/dep".to_string(),
            LockfilePackage {
                version: Some("1.0.0".to_string()),
                resolved: Some("https://r/dep.tgz".to_string()),
                bin: Some(PackageBin::Single("cli.js".to_string())),
                ..Default::default()
            },
        );
        let lock = LockfileV3 {
            name: "ws-root".to_string(),
            version: Some("1.0.0".to_string()),
            lockfile_version: 3,
            requires: Some(true),
            packages,
        };

        let p = plan(&lock, empty_omit(), &HashMap::new());
        assert_eq!(p.local_dirs, vec!["packages/ws-a".to_string()]);
        let ws_link = p.links.iter().find(|l| l.location == "node_modules/ws-a").unwrap();
        assert_eq!(ws_link.target, "packages/ws-a");
        let dep_entry = p.store.iter().find(|e| e.package_name == "dep").unwrap();
        assert_eq!(dep_entry.bin, vec![("dep".to_string(), "cli.js".to_string())]);
        let ws_dep_link = p
            .links
            .iter()
            .find(|l| l.location == "packages/ws-a/node_modules/dep")
            .unwrap();
        assert_eq!(ws_dep_link.target, dep_entry.location);

        // Unnormalized synthetic local key (`./packages/ws-b`) must still populate hidden_lock
        // and pass cached plan validation.
        let mut unnorm_pkgs = lock.packages.clone();
        unnorm_pkgs.insert(
            "./packages/ws-b".to_string(),
            LockfilePackage {
                name: Some("ws-b".to_string()),
                version: Some("1.0.0".to_string()),
                ..Default::default()
            },
        );
        let unnorm_lock = LockfileV3 {
            packages: unnorm_pkgs,
            ..lock
        };
        let temp = tempfile::tempdir().unwrap();
        let disk_cache = rnpm_cache::Cache::new(temp.path()).unwrap();
        let ctx = PlanContext::default();
        let k = plan_cache_key(&unnorm_lock, &empty_omit(), &HashMap::new(), &ctx);
        let p_unnorm = plan_with_options(
            &unnorm_lock,
            empty_omit(),
            &HashMap::new(),
            Some(&disk_cache),
            &ctx,
        );
        assert!(p_unnorm.hidden_lock["packages"].get("packages/ws-b").is_some());
        // Small trees stay out of persistent disk cache, while CachedIsolatedPlan validation succeeds.
        assert!(disk_cache.get(&k).unwrap().is_none());
        let env = CachedIsolatedPlan {
            version: ISOLATED_PLAN_CACHE_VERSION.to_string(),
            cache_key: k.clone(),
            plan: p_unnorm,
        };
        assert!(validate_cached_plan(&env, &k));
    }

    #[test]
    fn test_bundled_dependencies_direct_skip() {
        let lock = LockfileV3::from_json_str(
            r#"{
                "name": "bundle-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": { "name": "bundle-root", "dependencies": { "owner": "1.0.0" } },
                    "node_modules/owner": {
                        "version": "1.0.0",
                        "resolved": "https://r/owner.tgz",
                        "dependencies": { "bundled-child": "1.0.0", "ext-child": "1.0.0" },
                        "bundleDependencies": ["bundled-child"]
                    },
                    "node_modules/bundled-child": {
                        "version": "1.0.0",
                        "resolved": "https://r/bundled-child.tgz"
                    },
                    "node_modules/ext-child": {
                        "version": "1.0.0",
                        "resolved": "https://r/ext-child.tgz"
                    }
                }
            }"#,
        )
        .unwrap();

        let p = plan(&lock, empty_omit(), &HashMap::new());
        assert!(p.store.iter().any(|e| e.package_name == "owner"));
        assert!(p.store.iter().any(|e| e.package_name == "ext-child"));
        assert!(p.store.iter().all(|e| e.package_name != "bundled-child"));
    }

    #[test]
    fn test_missing_targets_and_dangling_edges_never_panic() {
        let lock = LockfileV3::from_json_str(
            r#"{
                "name": "broken-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "broken-root",
                        "dependencies": { "exists": "1.0.0", "ghost": "1.0.0", "broken-link": "1.0.0" }
                    },
                    "node_modules/exists": {
                        "version": "1.0.0",
                        "resolved": "https://r/exists.tgz",
                        "dependencies": { "missing-child": "1.0.0" }
                    },
                    "node_modules/broken-link": {
                        "link": true
                    }
                }
            }"#,
        )
        .unwrap();

        let p = plan(&lock, empty_omit(), &HashMap::new());
        assert_eq!(p.store.len(), 1);
        assert_eq!(p.store[0].package_name, "exists");
        assert_eq!(p.links.len(), 1);
        assert_eq!(p.links[0].location, "node_modules/exists");
    }

    #[test]
    fn test_case_insensitive_link_collision_guard() {
        let mut links = BTreeMap::new();
        links.insert(
            "node_modules/Foo".to_string(),
            PlannedLink {
                location: "node_modules/Foo".to_string(),
                target: "node_modules/.store/Foo@1.0.0-abc/node_modules/Foo".to_string(),
                optional: false,
            },
        );
        links.insert(
            "node_modules/foo".to_string(),
            PlannedLink {
                location: "node_modules/foo".to_string(),
                target: "node_modules/.store/foo@1.0.0-def/node_modules/foo".to_string(),
                optional: false,
            },
        );
        links.insert(
            "node_modules/bar".to_string(),
            PlannedLink {
                location: "node_modules/bar".to_string(),
                target: "node_modules/.store/bar@1.0.0-ghi/node_modules/bar".to_string(),
                optional: false,
            },
        );

        let mut unchanged = links.clone();
        deduplicate_case_insensitive_links(&mut unchanged, false);
        assert_eq!(unchanged.len(), 3);

        deduplicate_case_insensitive_links(&mut links, true);
        assert_eq!(links.len(), 2);
        assert!(links.contains_key("node_modules/Foo"));
        assert!(!links.contains_key("node_modules/foo"));
        assert!(links.contains_key("node_modules/bar"));
    }

    #[test]
    fn test_deep_2000_node_chain_builds_fast_without_stack_overflow() {
        let n = 2000usize;
        let mut packages = serde_json::Map::new();
        packages.insert(
            "".to_string(),
            serde_json::json!({
                "name": "chain-2000-root",
                "dependencies": { "p0": "1" }
            }),
        );
        for i in 0..n {
            let name = format!("p{i}");
            let mut obj = serde_json::json!({
                "version": "1",
                "resolved": format!("u/{i}")
            });
            if i + 1 < n {
                obj.as_object_mut().unwrap().insert(
                    "dependencies".to_string(),
                    serde_json::json!({ format!("p{}", i + 1): "1" }),
                );
            }
            packages.insert(format!("node_modules/{name}"), obj);
        }
        let lock: LockfileV3 = serde_json::from_value(serde_json::json!({
            "name": "chain-2000-root",
            "lockfileVersion": 3,
            "requires": true,
            "packages": packages
        }))
        .unwrap();

        // Verify 2,000-deep walk + 2,000-deep DFS + radix sort on a tight 1 MiB stack (Windows safety).
        let lock_clone = lock.clone();
        let handle = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || {
                let manifests = HashMap::new();
                let mut builder = Builder {
                    lock: &lock_clone,
                    omit: empty_omit(),
                    deps: fx_map(lock_clone.packages.len()),
                    manifests: &manifests,
                    resolve_buf: String::with_capacity(64),
                };
                builder.walk(Target::Local(String::new()));
                assert_eq!(builder.deps.len(), n + 1);
                let root_dep_key = builder.key(&Target::External("node_modules/p0".to_string()));
                assert!(root_dep_key.starts_with("p0@1-"));
            })
            .unwrap();
        handle.join().unwrap();

        // In release builds, run full 2,000-node pure-chain `plan()` + cache hit;
        // in unoptimized debug builds, run full 2,000-node `plan()` with a 250-node chain + 1,750 branches
        // so `cargo test` finishes in seconds while still exercising 2,000 store entries and links.
        #[cfg(not(debug_assertions))]
        {
            let p = plan(&lock, empty_omit(), &HashMap::new());
            assert_eq!(p.store.len(), n);
            assert_eq!(p.links.len(), n);

            let cached_start = std::time::Instant::now();
            let p_cached = plan(&lock, empty_omit(), &HashMap::new());
            assert_eq!(p_cached.store.len(), n);
            assert!(cached_start.elapsed() < std::time::Duration::from_secs(1));
        }

        #[cfg(debug_assertions)]
        {
            let mut pkgs_mixed = serde_json::Map::new();
            let mut root_deps = serde_json::Map::new();
            root_deps.insert("c0".to_string(), serde_json::json!("1"));
            for i in 250..n {
                let name = format!("w{i}");
                root_deps.insert(name.clone(), serde_json::json!("1"));
                pkgs_mixed.insert(
                    format!("node_modules/{name}"),
                    serde_json::json!({ "version": "1", "resolved": format!("u/{i}") }),
                );
            }
            pkgs_mixed.insert(
                "".to_string(),
                serde_json::json!({ "name": "mixed-2000", "dependencies": root_deps }),
            );
            for i in 0..250 {
                let mut obj = serde_json::json!({ "version": "1", "resolved": format!("u/{i}") });
                if i + 1 < 250 {
                    obj.as_object_mut().unwrap().insert(
                        "dependencies".to_string(),
                        serde_json::json!({ format!("c{}", i + 1): "1" }),
                    );
                }
                pkgs_mixed.insert(format!("node_modules/c{i}"), obj);
            }
            let mixed_lock: LockfileV3 = serde_json::from_value(serde_json::json!({
                "name": "mixed-2000",
                "lockfileVersion": 3,
                "requires": true,
                "packages": pkgs_mixed
            }))
            .unwrap();
            let p = plan(&mixed_lock, empty_omit(), &HashMap::new());
            assert_eq!(p.store.len(), n);
            assert_eq!(p.links.len(), n);

            let cached_start = std::time::Instant::now();
            let p_cached = plan(&mixed_lock, empty_omit(), &HashMap::new());
            assert_eq!(p_cached.store.len(), n);
            assert!(cached_start.elapsed() < std::time::Duration::from_secs(1));
        }
    }

    #[test]
    fn test_long_path_unpack_and_ensure_link() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use tar::Builder;

        let temp = tempfile::tempdir().unwrap();
        let deep_base = temp
            .path()
            .join("very_long_segment_aaaaaaaaaa")
            .join("very_long_segment_bbbbbbbbbb")
            .join("very_long_segment_cccccccccc")
            .join("very_long_segment_dddddddddd")
            .join("very_long_segment_eeeeeeeeee")
            .join("very_long_segment_ffffffffff")
            .join("very_long_segment_gggggggggg");
        let dest = deep_base.join("node_modules/.store/long-pkg@1.0.0-hash/node_modules/long-pkg");
        assert!(
            dest.to_string_lossy().len() > 260,
            "test path must exceed Windows MAX_PATH (got {} chars)",
            dest.to_string_lossy().len()
        );

        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = Builder::new(enc);
        let pkg_json = br#"{"name":"long-pkg","version":"1.0.0"}"#;
        let mut header = tar::Header::new_gnu();
        header.set_size(pkg_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "package/package.json", &pkg_json[..])
            .unwrap();
        let tar_bytes = tar.into_inner().unwrap().finish().unwrap();

        unpack_store_package(&dest, &tar_bytes, None).unwrap();
        assert!(rnpm_fs::to_verbatim_path(&dest.join("package.json")).is_file());

        let link = deep_base.join("node_modules/long-pkg");
        ensure_link(&link, &dest).unwrap();
        assert!(rnpm_fs::to_verbatim_path(&link.join("package.json")).is_file());
    }

    #[test]
    fn test_golden_complex_graph_parity_with_baseline() {
        let lock = LockfileV3::from_json_str(
            r#"{
              "name": "golden-root",
              "lockfileVersion": 3,
              "requires": true,
              "packages": {
                "": {
                  "name": "golden-root",
                  "dependencies": { "app": "workspace:*", "alpha": "1.0.0" },
                  "devDependencies": { "dev-tool": "1.0.0" }
                },
                "packages/app": {
                  "name": "app",
                  "dependencies": { "alpha": "1.0.0", "shared": "1.0.0" }
                },
                "node_modules/app": {
                  "resolved": "packages/app",
                  "link": true
                },
                "node_modules/alpha": {
                  "version": "1.0.0",
                  "resolved": "https://r/alpha-1.0.0.tgz",
                  "dependencies": { "beta": "2.0.0", "bundled-x": "1.0.0" },
                  "peerDependencies": { "peer-req": "1.0.0", "peer-opt": "1.0.0", "beta": "1.0.0" },
                  "peerDependenciesMeta": { "peer-opt": { "optional": true } },
                  "optionalDependencies": { "opt-pkg": "1.0.0" },
                  "bundleDependencies": ["bundled-x"]
                },
                "node_modules/beta": {
                  "version": "2.0.0",
                  "resolved": "https://r/beta-2.0.0.tgz",
                  "dependencies": { "alpha": "1.0.0" }
                },
                "node_modules/peer-req": {
                  "version": "1.0.0",
                  "resolved": "https://r/peer-req-1.0.0.tgz"
                },
                "node_modules/peer-opt": {
                  "version": "1.0.0",
                  "resolved": "https://r/peer-opt-1.0.0.tgz"
                },
                "node_modules/opt-pkg": {
                  "version": "1.0.0",
                  "resolved": "https://r/opt-pkg-1.0.0.tgz",
                  "optional": true
                },
                "node_modules/bundled-x": {
                  "version": "1.0.0",
                  "resolved": "https://r/bundled-x-1.0.0.tgz",
                  "inBundle": true
                },
                "node_modules/shared": {
                  "version": "1.0.0",
                  "resolved": "https://r/shared-1.0.0.tgz",
                  "bin": { "sh1": "bin/s1.js", "sh2": "bin/s2.js" }
                },
                "node_modules/dev-tool": {
                  "version": "1.0.0",
                  "resolved": "https://r/dev-tool-1.0.0.tgz",
                  "dev": true,
                  "bin": "cli.js"
                }
              }
            }"#,
        )
        .unwrap();
        let mut manifests = HashMap::new();
        manifests.insert(
            "node_modules/alpha".to_string(),
            serde_json::json!({
                "name": "alpha",
                "version": "1.0.0",
                "peerDependencies": { "beta": "1.0.0", "peer-opt": "1.0.0", "peer-req": "1.0.0" },
                "dependencies": { "bundled-x": "1.0.0", "beta": "2.0.0" }
            }),
        );

        let p = plan(&lock, empty_omit(), &manifests);
        let mut hasher = Sha256::new();
        for s in &p.store {
            hasher.update(b"S:");
            hasher.update(s.location.as_bytes());
            hasher.update(b"|");
            hasher.update(s.store_dir.as_bytes());
            hasher.update(b"|");
            hasher.update(s.hoisted.as_bytes());
            hasher.update(b"\n");
        }
        for l in &p.links {
            hasher.update(b"L:");
            hasher.update(l.location.as_bytes());
            hasher.update(b"->");
            hasher.update(l.target.as_bytes());
            hasher.update(b"\n");
        }
        for d in &p.local_dirs {
            hasher.update(b"D:");
            hasher.update(d.as_bytes());
            hasher.update(b"\n");
        }
        let hl = serde_json::to_string(&p.hidden_lock).unwrap();
        hasher.update(b"H:");
        hasher.update(hl.as_bytes());
        assert_eq!(
            format!("{:x}", hasher.finalize()),
            "58566bcf7b5a3cf433e68ca391297ef3cadb8029c678bbfb9c388f733ac4270a",
            "Complex isolated plan (store keys, links, local_dirs, hidden_lock) must match pre-optimization golden digest byte-for-byte"
        );
    }

    #[test]
    fn test_plan_cache_hit_invalidation_and_corrupt_fallback() {
        let temp = tempfile::tempdir().unwrap();
        let disk_cache = rnpm_cache::Cache::new(temp.path()).unwrap();

        let lock1 = LockfileV3::from_json_str(
            r#"{
                "name": "cache-test",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": { "name": "cache-test", "dependencies": { "a": "1.0.0", "b": "1.0.0" } },
                    "node_modules/a": { "version": "1.0.0", "resolved": "https://r/a.tgz" },
                    "node_modules/b": { "version": "1.0.0", "resolved": "https://r/b.tgz", "dev": true }
                }
            }"#,
        )
        .unwrap();
        let lock2 = LockfileV3::from_json_str(
            r#"{
                "name": "cache-test",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": { "name": "cache-test", "dependencies": { "a": "2.0.0", "b": "1.0.0" } },
                    "node_modules/a": { "version": "2.0.0", "resolved": "https://r/a-2.tgz" },
                    "node_modules/b": { "version": "1.0.0", "resolved": "https://r/b.tgz", "dev": true }
                }
            }"#,
        )
        .unwrap();

        let win = Platform::new("win32", "x64");
        let linux = Platform::with_libc("linux", "x64", Some("glibc".to_string()));
        let ctx_win = PlanContext {
            platform: Some(&win),
            bin_links: true,
            layout_strategy: "linked",
        };
        let ctx_linux = PlanContext {
            platform: Some(&linux),
            bin_links: true,
            layout_strategy: "linked",
        };
        let ctx_no_bins = PlanContext {
            platform: Some(&win),
            bin_links: false,
            layout_strategy: "linked",
        };

        let manifests_empty = HashMap::new();
        let mut manifests_a = HashMap::new();
        manifests_a.insert(
            "".to_string(),
            serde_json::json!({ "dependencies": { "a": "1.0.0", "b": "1.0.0" } }),
        );

        let k_base = plan_cache_key(&lock1, &empty_omit(), &manifests_empty, &ctx_win);
        let k_graph_changed = plan_cache_key(&lock2, &empty_omit(), &manifests_empty, &ctx_win);
        let k_manifest_changed = plan_cache_key(&lock1, &empty_omit(), &manifests_a, &ctx_win);
        let k_omit_changed = plan_cache_key(
            &lock1,
            &Omit {
                dev: true,
                optional: false,
                peer: false,
                skipped: HashSet::new(),
            },
            &manifests_empty,
            &ctx_win,
        );
        let k_platform_changed = plan_cache_key(&lock1, &empty_omit(), &manifests_empty, &ctx_linux);
        let k_option_changed = plan_cache_key(&lock1, &empty_omit(), &manifests_empty, &ctx_no_bins);

        assert_ne!(k_base, k_graph_changed);
        assert_ne!(k_base, k_manifest_changed);
        assert_ne!(k_base, k_omit_changed);
        assert_ne!(k_base, k_platform_changed);
        assert_ne!(k_base, k_option_changed);

        // Tiny lockfile below PERSISTENT_PLAN_CACHE_MIN_STORES must NOT pollute disk cache
        let _p_small = plan_with_options(
            &lock1,
            empty_omit(),
            &manifests_empty,
            Some(&disk_cache),
            &ctx_win,
        );
        assert!(disk_cache.get(&k_base).unwrap().is_none());

        // Lockfile meeting PERSISTENT_PLAN_CACHE_MIN_STORES populates persistent cache
        let mut big_pkgs = serde_json::Map::new();
        let mut big_root_deps = serde_json::Map::new();
        for i in 0..PERSISTENT_PLAN_CACHE_MIN_STORES {
            let name = format!("pkg-{i}");
            big_root_deps.insert(name.clone(), serde_json::json!("1.0.0"));
            big_pkgs.insert(
                format!("node_modules/{name}"),
                serde_json::json!({
                    "version": "1.0.0",
                    "resolved": format!("https://r/{name}.tgz")
                }),
            );
        }
        big_pkgs.insert(
            "".to_string(),
            serde_json::json!({ "name": "cache-big", "dependencies": big_root_deps }),
        );
        let lock_big: LockfileV3 = serde_json::from_value(serde_json::json!({
            "name": "cache-big",
            "lockfileVersion": 3,
            "requires": true,
            "packages": big_pkgs
        }))
        .unwrap();
        let k_big = plan_cache_key(&lock_big, &empty_omit(), &manifests_empty, &ctx_win);
        let p1 = plan_with_options(
            &lock_big,
            empty_omit(),
            &manifests_empty,
            Some(&disk_cache),
            &ctx_win,
        );
        assert!(disk_cache.get(&k_big).unwrap().is_some());

        // Clear global in-memory cache entry by testing corrupt persistent payload fallback on a fresh key
        let mut ctx_corrupt = ctx_win.clone();
        ctx_corrupt.layout_strategy = "linked-corrupt-test";
        let k_corrupt = plan_cache_key(&lock_big, &empty_omit(), &manifests_empty, &ctx_corrupt);
        disk_cache.put(&k_corrupt, b"{not-valid-json", None).unwrap();

        let recovered = plan_with_options(
            &lock_big,
            empty_omit(),
            &manifests_empty,
            Some(&disk_cache),
            &ctx_corrupt,
        );
        assert_eq!(recovered.store, p1.store);
        assert_eq!(recovered.links, p1.links);
        // Replaced with a valid cached payload
        let (_, rewritten) = disk_cache.get(&k_corrupt).unwrap().unwrap();
        let parsed: CachedIsolatedPlan = serde_json::from_slice(&rewritten).unwrap();
        assert!(validate_cached_plan(&parsed, &k_corrupt));

        // Schema mismatch (wrong lockfileVersion) must also purge and recover cleanly
        let mut ctx_bad_schema = ctx_win.clone();
        ctx_bad_schema.layout_strategy = "linked-bad-schema-test";
        let k_bad_schema = plan_cache_key(&lock_big, &empty_omit(), &manifests_empty, &ctx_bad_schema);
        let mut bad_envelope = parsed;
        bad_envelope.cache_key = k_bad_schema.clone();
        bad_envelope.plan.hidden_lock = serde_json::json!({ "lockfileVersion": 2, "packages": {} });
        disk_cache
            .put(&k_bad_schema, &serde_json::to_vec(&bad_envelope).unwrap(), None)
            .unwrap();
        let recovered2 = plan_with_options(
            &lock_big,
            empty_omit(),
            &manifests_empty,
            Some(&disk_cache),
            &ctx_bad_schema,
        );
        assert_eq!(recovered2.store, p1.store);
        assert_eq!(recovered2.hidden_lock["lockfileVersion"], 3);
    }

    #[test]
    fn test_in_memory_plan_cache_bounded_eviction() {
        let mut cache = InMemoryPlanCache::new(2, 1024 * 1024);
        let make_plan = |tag: &str| IsolatedPlan {
            store: Vec::new(),
            links: Vec::new(),
            local_dirs: vec![tag.to_string()],
            hidden_lock: json!({ "lockfileVersion": 3, "packages": {} }),
        };

        cache.insert("k1".into(), make_plan("p1"));
        cache.insert("k2".into(), make_plan("p2"));
        // Touch k1 so k2 becomes LRU
        assert_eq!(cache.get("k1").unwrap().local_dirs, vec!["p1"]);
        // Inserting k3 must evict k2
        cache.insert("k3".into(), make_plan("p3"));
        assert!(cache.get("k2").is_none());
        assert!(cache.get("k1").is_some());
        assert!(cache.get("k3").is_some());

        // Byte budget eviction: tiny budget must evict old entries cleanly
        let mut tiny = InMemoryPlanCache::new(16, 256);
        tiny.insert("a".into(), make_plan("short"));
        assert!(tiny.total_bytes <= 256);
        tiny.insert("huge".into(), make_plan(&"x".repeat(512)));
        assert!(tiny.get("huge").is_none());
    }

    #[test]
    fn test_ensure_link_fails_hard_on_invalid_target() {
        let temp = tempfile::tempdir().unwrap();
        let link = temp.path().join("link_dir");
        let non_existent_target = temp.path().join("non_existent_target_dir");

        let res = ensure_link(&link, &non_existent_target);
        assert!(res.is_err(), "ensure_link must return Err when link creation fails");
        assert!(!link.exists(), "ensure_link must not silently copy or leave a directory");
    }

    #[test]
    fn test_unpack_store_package_atomic_staging_cleanup_on_error() {
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("node_modules/.store/test-pkg@1.0.0/node_modules/test-pkg");

        // Corrupted / truncated tarball bytes
        let corrupt_bytes = b"not a valid tarball";
        let res = unpack_store_package(&dest, corrupt_bytes, None);
        assert!(res.is_err(), "corrupt tarball unpack must fail");
        assert!(!dest.exists(), "dest must not exist on failed extraction");

        // Verify no stray temporary directories or files in parent
        if let Some(parent) = dest.parent() {
            if parent.exists() {
                let entries: Vec<_> = std::fs::read_dir(parent).unwrap().flatten().collect();
                assert!(entries.is_empty(), "parent must have zero stray files or tempdirs on error");
            }
        }
    }

    #[test]
    fn test_unpack_store_package_success_leaves_no_stray_files() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use tar::Builder;

        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("node_modules/.store/my-pkg@1.0.0/node_modules/my-pkg");

        // Create valid npm tarball with "package/package.json"
        let enc = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = Builder::new(enc);
        let pkg_json = br#"{"name":"my-pkg","version":"1.0.0"}"#;
        let mut header = tar::Header::new_gnu();
        header.set_size(pkg_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, "package/package.json", &pkg_json[..]).unwrap();
        let tar_bytes = tar.into_inner().unwrap().finish().unwrap();

        let res = unpack_store_package(&dest, &tar_bytes, None);
        assert!(res.is_ok(), "unpacking valid package must succeed: {:?}", res.err());
        assert!(dest.join("package.json").is_file(), "package.json must exist in dest");

        // Check parent directory contains ONLY dest and zero stray files or temp dirs
        let parent = dest.parent().unwrap();
        let entries: Vec<_> = std::fs::read_dir(parent)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["my-pkg".to_string()], "parent must contain ONLY dest with zero stray temp files");
    }

    fn plan_with_skipped(lock: &LockfileV3, loc: &str) -> IsolatedPlan {
        plan(
            lock,
            Omit {
                dev: false,
                optional: false,
                peer: false,
                skipped: [loc.to_string()].into_iter().collect(),
            },
            &HashMap::new(),
        )
    }

    #[test]
    fn test_target_sort_matches_format_debug() {
        let mut targets = vec![
            Target::Local("".to_string()),
            Target::External("node_modules/z".to_string()),
            Target::External("node_modules/a".to_string()),
            Target::External("node_modules/@scope/pkg".to_string()),
            Target::Local("packages/nested".to_string()),
            Target::Local("packages/app".to_string()),
            Target::External("node_modules/b".to_string()),
        ];
        let mut debug_sorted = targets.clone();
        debug_sorted.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));

        targets.sort_unstable();
        assert_eq!(
            targets, debug_sorted,
            "Derived Ord on Target must match format debug order 100%"
        );
    }

    #[test]
    fn test_diamond_graph_deterministic_store_keys_and_layout() {
        let lock_json = r#"{
            "name": "diamond-root",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "diamond-root", "dependencies": { "a": "1.0.0" } },
                "node_modules/a": {
                    "version": "1.0.0",
                    "resolved": "https://r/a.tgz",
                    "dependencies": { "b": "1.0.0", "c": "1.0.0" }
                },
                "node_modules/b": {
                    "version": "1.0.0",
                    "resolved": "https://r/b.tgz",
                    "dependencies": { "d": "1.0.0" }
                },
                "node_modules/c": {
                    "version": "1.0.0",
                    "resolved": "https://r/c.tgz",
                    "dependencies": { "d": "1.0.0" }
                },
                "node_modules/d": {
                    "version": "1.0.0",
                    "resolved": "https://r/d.tgz",
                    "dependencies": { "e": "1.0.0" }
                },
                "node_modules/e": {
                    "version": "1.0.0",
                    "resolved": "https://r/e.tgz"
                }
            }
        }"#;
        let lock = LockfileV3::from_json_str(lock_json).unwrap();
        let plan1 = plan(&lock, empty_omit(), &HashMap::new());
        let plan2 = plan(&lock, empty_omit(), &HashMap::new());

        // Verify determinism across multiple runs
        assert_eq!(plan1.store.len(), 5);
        for (s1, s2) in plan1.store.iter().zip(plan2.store.iter()) {
            assert_eq!(s1.location, s2.location);
            assert_eq!(s1.store_dir, s2.store_dir);
        }
        assert_eq!(plan1.links.len(), plan2.links.len());
        for (l1, l2) in plan1.links.iter().zip(plan2.links.iter()) {
            assert_eq!(l1.location, l2.location);
            assert_eq!(l1.target, l2.target);
        }

        // Verify diamond structure
        let a = plan1.store.iter().find(|e| e.package_name == "a").unwrap();
        let b = plan1.store.iter().find(|e| e.package_name == "b").unwrap();
        let c = plan1.store.iter().find(|e| e.package_name == "c").unwrap();
        let d = plan1.store.iter().find(|e| e.package_name == "d").unwrap();
        let e = plan1.store.iter().find(|e| e.package_name == "e").unwrap();

        let link = |loc: &str| {
            plan1
                .links
                .iter()
                .find(|l| l.location == loc)
                .map(|l| l.target.as_str())
        };
        assert_eq!(link("node_modules/a"), Some(a.location.as_str()));
        assert_eq!(
            link(&format!("{}/node_modules/b", a.store_dir)),
            Some(b.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/c", a.store_dir)),
            Some(c.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/d", b.store_dir)),
            Some(d.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/d", c.store_dir)),
            Some(d.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/e", d.store_dir)),
            Some(e.location.as_str())
        );
    }

    #[test]
    fn test_cyclic_graph_deterministic_store_keys_and_layout() {
        let lock_json = r#"{
            "name": "cyclic-root",
            "lockfileVersion": 3,
            "requires": true,
            "packages": {
                "": { "name": "cyclic-root", "dependencies": { "a": "1.0.0" } },
                "node_modules/a": {
                    "version": "1.0.0",
                    "resolved": "https://r/a.tgz",
                    "dependencies": { "b": "1.0.0" }
                },
                "node_modules/b": {
                    "version": "1.0.0",
                    "resolved": "https://r/b.tgz",
                    "dependencies": { "c": "1.0.0" }
                },
                "node_modules/c": {
                    "version": "1.0.0",
                    "resolved": "https://r/c.tgz",
                    "dependencies": { "a": "1.0.0" }
                }
            }
        }"#;
        let lock = LockfileV3::from_json_str(lock_json).unwrap();
        let plan1 = plan(&lock, empty_omit(), &HashMap::new());
        let plan2 = plan(&lock, empty_omit(), &HashMap::new());

        assert_eq!(plan1.store.len(), 3);
        assert_eq!(plan1.links.len(), 4); // root -> a, a -> b, b -> c, c -> a
        for (s1, s2) in plan1.store.iter().zip(plan2.store.iter()) {
            assert_eq!(s1.location, s2.location);
            assert_eq!(s1.store_dir, s2.store_dir);
        }
        for (l1, l2) in plan1.links.iter().zip(plan2.links.iter()) {
            assert_eq!(l1.location, l2.location);
            assert_eq!(l1.target, l2.target);
        }

        let a = plan1.store.iter().find(|e| e.package_name == "a").unwrap();
        let b = plan1.store.iter().find(|e| e.package_name == "b").unwrap();
        let c = plan1.store.iter().find(|e| e.package_name == "c").unwrap();

        let link = |loc: &str| {
            plan1
                .links
                .iter()
                .find(|l| l.location == loc)
                .map(|l| l.target.as_str())
        };
        assert_eq!(link("node_modules/a"), Some(a.location.as_str()));
        assert_eq!(
            link(&format!("{}/node_modules/b", a.store_dir)),
            Some(b.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/c", b.store_dir)),
            Some(c.location.as_str())
        );
        assert_eq!(
            link(&format!("{}/node_modules/a", c.store_dir)),
            Some(a.location.as_str())
        );
    }

    #[test]
    fn test_200_node_diamond_graph_builds_fast() {
        let mut packages = serde_json::Map::new();
        packages.insert(
            "".to_string(),
            serde_json::json!({
                "name": "diamond-root",
                "dependencies": {
                    "layer_0_a": "1.0.0",
                    "layer_0_b": "1.0.0"
                }
            }),
        );

        // 100 layers of 2 nodes = 200 nodes total, plus 2 leaf nodes at layer 100 = 202 nodes.
        // Unpruned paths from top to bottom = 2^100!
        for i in 0..100 {
            let next_a = format!("layer_{}_a", i + 1);
            let next_b = format!("layer_{}_b", i + 1);
            for suffix in ["a", "b"] {
                let name = format!("layer_{i}_{suffix}");
                packages.insert(
                    format!("node_modules/{name}"),
                    serde_json::json!({
                        "version": "1.0.0",
                        "resolved": format!("https://r/{name}.tgz"),
                        "dependencies": {
                            next_a.clone(): "1.0.0",
                            next_b.clone(): "1.0.0"
                        }
                    }),
                );
            }
        }
        for suffix in ["a", "b"] {
            let name = format!("layer_100_{suffix}");
            packages.insert(
                format!("node_modules/{name}"),
                serde_json::json!({
                    "version": "1.0.0",
                    "resolved": format!("https://r/{name}.tgz")
                }),
            );
        }

        let lock_val = serde_json::json!({
            "name": "diamond-root",
            "lockfileVersion": 3,
            "requires": true,
            "packages": packages
        });
        let lock: LockfileV3 = serde_json::from_value(lock_val).unwrap();

        let start = std::time::Instant::now();
        let plan = plan(&lock, empty_omit(), &HashMap::new());
        let elapsed = start.elapsed();

        assert_eq!(plan.store.len(), 202);
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "200-node diamond graph must build fast without exponential blowup, took {elapsed:?}"
        );
    }

    #[test]
    fn test_boolean_bundle_dependencies_does_not_skip_ordinary_prod_deps() {
        let lock: LockfileV3 = serde_json::from_str(
            r#"{
                "name": "bundle-bool-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "bundle-bool-root",
                        "bundleDependencies": true,
                        "dependencies": { "needed": "1.0.0" }
                    },
                    "node_modules/needed": {
                        "version": "1.0.0",
                        "resolved": "https://r/needed-1.0.0.tgz"
                    }
                }
            }"#,
        )
        .unwrap();
        let p = plan(&lock, empty_omit(), &HashMap::new());
        assert_eq!(p.store.len(), 1);
        assert_eq!(p.store[0].package_name, "needed");
        assert!(p.links.iter().any(|l| l.location == "node_modules/needed" && !l.optional));
    }

    #[test]
    fn test_unnormalized_workspace_key_resolves_nested_workspace_dep_before_root() {
        let lock: LockfileV3 = serde_json::from_str(
            r#"{
                "name": "ws-unnorm-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "ws-unnorm-root",
                        "dependencies": { "x": "1.0.0", "ws": "file:./packages/ws" }
                    },
                    "node_modules/x": {
                        "version": "1.0.0",
                        "resolved": "https://r/x-1.0.0.tgz"
                    },
                    "node_modules/ws": {
                        "resolved": "./packages/ws",
                        "link": true
                    },
                    "./packages/ws": {
                        "name": "ws",
                        "version": "1.0.0",
                        "dependencies": { "x": "2.0.0" }
                    },
                    "./packages/ws/node_modules/x": {
                        "version": "2.0.0",
                        "resolved": "https://r/x-2.0.0.tgz"
                    }
                }
            }"#,
        )
        .unwrap();
        let p = plan(&lock, empty_omit(), &HashMap::new());
        let ws_x_link = p
            .links
            .iter()
            .find(|l| l.location == "packages/ws/node_modules/x")
            .expect("workspace link for x must exist");
        let x2_store = p
            .store
            .iter()
            .find(|s| s.hoisted == "./packages/ws/node_modules/x")
            .expect("workspace nested x@2.0.0 must be in store");
        assert_eq!(ws_x_link.target, x2_store.location);
    }

    #[test]
    fn test_store_package_self_link_skipped_and_optional_flag_recorded() {
        let lock: LockfileV3 = serde_json::from_str(
            r#"{
                "name": "opt-and-collision-root",
                "lockfileVersion": 3,
                "requires": true,
                "packages": {
                    "": {
                        "name": "opt-and-collision-root",
                        "dependencies": { "Foo": "1.0.0" },
                        "optionalDependencies": { "maybe-missing": "file:./absent-dir" }
                    },
                    "node_modules/Foo": {
                        "version": "1.0.0",
                        "resolved": "https://r/Foo-1.0.0.tgz",
                        "dependencies": { "Foo": "1.0.0" }
                    },
                    "node_modules/maybe-missing": {
                        "resolved": "absent-dir",
                        "link": true,
                        "optional": true
                    }
                }
            }"#,
        )
        .unwrap();
        let p = plan(&lock, empty_omit(), &HashMap::new());
        let foo = p.store.iter().find(|s| s.package_name == "Foo").unwrap();
        // Self-link inside Foo's own store slot must never be planned
        assert!(!p.links.iter().any(|l| fs_path_key(&l.location) == fs_path_key(&foo.location)));
        let opt_link = p
            .links
            .iter()
            .find(|l| l.location == "node_modules/maybe-missing")
            .expect("optional link should be planned");
        assert!(opt_link.optional);
    }
}
