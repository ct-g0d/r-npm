use crate::error::{HttpTransportError, RegistryError};
use crate::network_errors::format_io_error;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use reqwest::header::HeaderMap;
use reqwest::{Method, StatusCode};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::{ErrorKind, Read, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use url::{Host, Url};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const STACK_HEAD_BUF: usize = 4096;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_REDIRECT_DRAIN_BYTES: usize = 16 * 1024;
const MAX_DECOMPRESS_PREALLOC: usize = 4 * 1024 * 1024;
const CHUNK_SCRATCH_CAP: usize = 64 * 1024;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const POOL_SHARDS: usize = 16;
const MAX_SHARD_IDLE_CONNS: usize = 64;
const HOT_CHECKOUT_PROBE_AGE: Duration = Duration::from_millis(50);

struct IdleConn {
    stream: TcpStream,
    last_used: Instant,
    seq: u64,
}

struct PoolShard {
    by_host: HashMap<String, VecDeque<IdleConn>>,
    fifo_order: VecDeque<(u64, String)>,
    total_idle: usize,
    next_seq: u64,
}

impl PoolShard {
    fn new() -> Self {
        Self {
            by_host: HashMap::new(),
            fifo_order: VecDeque::new(),
            total_idle: 0,
            next_seq: 0,
        }
    }

    fn compact_fifo_order(&mut self) {
        if self.total_idle == 0 {
            self.fifo_order.clear();
            return;
        }
        let mut live: Vec<(u64, String)> = Vec::with_capacity(self.total_idle);
        for (k, list) in &self.by_host {
            for c in list {
                live.push((c.seq, k.clone()));
            }
        }
        live.sort_unstable_by_key(|(seq, _)| *seq);
        self.fifo_order = live.into();
    }
}

struct DnsCacheEntry {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
}

enum DnsFlightOutcome {
    Resolved(Arc<[SocketAddr]>),
    Failed { message: String },
}

struct DnsFlight {
    notify: Notify,
    outcome: Mutex<Option<DnsFlightOutcome>>,
}

impl DnsFlight {
    fn new() -> Self {
        Self {
            notify: Notify::new(),
            outcome: Mutex::new(None),
        }
    }
}

struct DnsState {
    cache: HashMap<String, DnsCacheEntry>,
    inflight: HashMap<String, Arc<DnsFlight>>,
}

impl DnsState {
    fn new() -> Self {
        Self {
            cache: HashMap::new(),
            inflight: HashMap::new(),
        }
    }
}

enum DnsFlightStep {
    Cached(Arc<[SocketAddr]>),
    Leader(Arc<DnsFlight>),
    Wait(Arc<DnsFlight>),
}

struct DnsLeaderGuard<'a> {
    pool: &'a Http1Pool,
    key: String,
    flight: Arc<DnsFlight>,
    finished: bool,
}

impl Drop for DnsLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.pool.finish_dns_flight(&self.key, &self.flight, None);
        }
    }
}

pub(crate) struct Http1Pool {
    shards: [Mutex<PoolShard>; POOL_SHARDS],
    dns: Mutex<DnsState>,
}

impl Http1Pool {
    pub(crate) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(PoolShard::new())),
            dns: Mutex::new(DnsState::new()),
        }
    }

    #[inline]
    fn shard_for(&self, key: &str) -> &Mutex<PoolShard> {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in key.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        &self.shards[(h as usize) & (POOL_SHARDS - 1)]
    }

    fn checkout(&self, key: &str, idle_timeout: Duration) -> Option<TcpStream> {
        if idle_timeout.is_zero() {
            return None;
        }
        let shard = self.shard_for(key);
        let now = Instant::now();
        let mut to_drop: Vec<TcpStream> = Vec::new();
        let result = loop {
            let candidate = {
                let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
                let shard_ref = &mut *guard;
                let back_expired = shard_ref
                    .by_host
                    .get(key)
                    .and_then(|list| list.back())
                    .is_some_and(|back| now.saturating_duration_since(back.last_used) >= idle_timeout);
                let item = if back_expired {
                    // Because sockets are inserted in chronological order under the lock, if the
                    // newest socket (back) is expired then every socket for this host is expired;
                    // drain them in this same lock acquisition and drop outside the lock.
                    if let Some(mut list) = shard_ref.by_host.remove(key) {
                        shard_ref.total_idle -= list.len();
                        while let Some(c) = list.pop_front() {
                            to_drop.push(c.stream);
                        }
                    }
                    None
                } else if let Some(list) = shard_ref.by_host.get_mut(key) {
                    let popped = list.pop_back();
                    if popped.is_some() {
                        shard_ref.total_idle -= 1;
                        if list.is_empty() {
                            shard_ref.by_host.remove(key);
                        }
                    }
                    popped
                } else {
                    None
                };
                if shard_ref.total_idle == 0 {
                    shard_ref.fifo_order.clear();
                }
                item
            };
            let Some(candidate) = candidate else {
                break None;
            };
            let age = now.saturating_duration_since(candidate.last_used);
            if age < HOT_CHECKOUT_PROBE_AGE {
                break Some(candidate.stream);
            }
            let mut probe = [0u8; 1];
            match candidate.stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    break Some(candidate.stream);
                }
                _ => {
                    to_drop.push(candidate.stream);
                    continue;
                }
            }
        };
        drop(to_drop);
        result
    }

    /// Probes all idle keep-alive sockets for `key` after a reused connection fails with a stale
    /// IO error (EOF/reset/broken-pipe), evicting dead/expired sockets in one batch so subsequent
    /// requests do not trip one-by-one over a bank of server-closed idle connections.
    fn purge_stale_for_host(&self, key: &str, max_idle_per_host: usize, idle_timeout: Duration) {
        let shard = self.shard_for(key);
        let drained = {
            let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let shard_ref = &mut *guard;
            let removed = shard_ref.by_host.remove(key);
            if let Some(ref list) = removed {
                shard_ref.total_idle = shard_ref.total_idle.saturating_sub(list.len());
                if shard_ref.total_idle == 0 {
                    shard_ref.fifo_order.clear();
                }
            }
            removed
        };

        let Some(mut candidates) = drained else {
            return;
        };

        let now = Instant::now();
        let mut healthy: Vec<IdleConn> = Vec::new();
        let mut dead: Vec<TcpStream> = Vec::new();
        let mut probe = [0u8; 1];

        while let Some(conn) = candidates.pop_front() {
            if idle_timeout.is_zero()
                || max_idle_per_host == 0
                || now.saturating_duration_since(conn.last_used) >= idle_timeout
            {
                dead.push(conn.stream);
                continue;
            }
            match conn.stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    healthy.push(conn);
                }
                _ => {
                    dead.push(conn.stream);
                }
            }
        }
        drop(dead);

        let mut overflow_drop: Vec<TcpStream> = Vec::new();
        {
            let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let shard_ref = &mut *guard;
            if healthy.is_empty() || shard_ref.by_host.contains_key(key) {
                // Either all probed sockets were dead/expired, or another task already checked in
                // newer sockets while we probed; drop the older ones outside the lock so
                // `by_host[key]` stays strictly chronological.
                for conn in healthy {
                    overflow_drop.push(conn.stream);
                }
            } else {
                // `healthy` is ordered [oldest .. newest]; if the shard or per-host cap is
                // smaller than `healthy.len()`, retain the newest `avail` sockets and drop oldest.
                let avail = MAX_SHARD_IDLE_CONNS
                    .saturating_sub(shard_ref.total_idle)
                    .min(max_idle_per_host);
                let skip = healthy.len().saturating_sub(avail);
                let mut iter = healthy.into_iter();
                for conn in iter.by_ref().take(skip) {
                    overflow_drop.push(conn.stream);
                }
                for mut conn in iter {
                    let seq = shard_ref.next_seq;
                    shard_ref.next_seq = shard_ref.next_seq.wrapping_add(1);
                    conn.seq = seq;
                    if let Some(list) = shard_ref.by_host.get_mut(key) {
                        list.push_back(conn);
                    } else {
                        let mut list = VecDeque::with_capacity(max_idle_per_host.min(16));
                        list.push_back(conn);
                        shard_ref.by_host.insert(key.to_owned(), list);
                    }
                    shard_ref.fifo_order.push_back((seq, key.to_owned()));
                    shard_ref.total_idle += 1;
                }
            }
            if shard_ref.fifo_order.len() > MAX_SHARD_IDLE_CONNS * 4 {
                shard_ref.compact_fifo_order();
            }
        }
        drop(overflow_drop);
    }

    fn checkin(
        &self,
        key: &str,
        stream: TcpStream,
        max_idle_per_host: usize,
        idle_timeout: Duration,
    ) {
        if max_idle_per_host == 0 || idle_timeout.is_zero() {
            return;
        }
        let shard = self.shard_for(key);
        let mut to_drop: Vec<TcpStream> = Vec::new();

        {
            let mut guard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let shard_ref = &mut *guard;
            let now = Instant::now();

            // O(1) amortized expiration from the front of the shard-wide FIFO queue.
            while let Some((front_seq, front_key)) = shard_ref.fifo_order.front() {
                let front_seq = *front_seq;
                let action = if let Some(list) = shard_ref.by_host.get(front_key) {
                    match list.front() {
                        Some(conn) if conn.seq == front_seq => {
                            if now.saturating_duration_since(conn.last_used) >= idle_timeout {
                                1u8 // expired live head
                            } else {
                                2u8 // newest-enough live head; stop scanning
                            }
                        }
                        _ => 0u8, // tombstone (already checked out or evicted)
                    }
                } else {
                    0u8
                };

                match action {
                    0 => {
                        shard_ref.fifo_order.pop_front();
                    }
                    1 => {
                        if let Some((_, evict_key)) = shard_ref.fifo_order.pop_front() {
                            if let Some(list) = shard_ref.by_host.get_mut(&evict_key) {
                                if let Some(evicted) = list.pop_front() {
                                    shard_ref.total_idle -= 1;
                                    to_drop.push(evicted.stream);
                                }
                                if list.is_empty() {
                                    shard_ref.by_host.remove(&evict_key);
                                }
                            }
                        }
                    }
                    _ => break,
                }
            }

            // Enforce per-host idle cap in O(1) by evicting oldest sockets from the front.
            if let Some(list) = shard_ref.by_host.get_mut(key) {
                while list.len() >= max_idle_per_host {
                    if let Some(evicted) = list.pop_front() {
                        shard_ref.total_idle -= 1;
                        to_drop.push(evicted.stream);
                    }
                }
            }

            // Enforce hard shard-wide socket cap in O(1) amortized via FIFO order.
            while shard_ref.total_idle >= MAX_SHARD_IDLE_CONNS {
                let Some((front_seq, evict_key)) = shard_ref.fifo_order.pop_front() else {
                    break;
                };
                if let Some(list) = shard_ref.by_host.get_mut(&evict_key) {
                    if list.front().is_some_and(|c| c.seq == front_seq) {
                        if let Some(evicted) = list.pop_front() {
                            shard_ref.total_idle -= 1;
                            to_drop.push(evicted.stream);
                        }
                        if list.is_empty() {
                            shard_ref.by_host.remove(&evict_key);
                        }
                    }
                }
            }

            let seq = shard_ref.next_seq;
            shard_ref.next_seq = shard_ref.next_seq.wrapping_add(1);
            let entry = IdleConn {
                stream,
                last_used: now,
                seq,
            };
            if let Some(list) = shard_ref.by_host.get_mut(key) {
                list.push_back(entry);
            } else {
                let mut list = VecDeque::with_capacity(max_idle_per_host.min(16));
                list.push_back(entry);
                shard_ref.by_host.insert(key.to_owned(), list);
            }
            shard_ref.fifo_order.push_back((seq, key.to_owned()));
            shard_ref.total_idle += 1;

            if shard_ref.fifo_order.len() > MAX_SHARD_IDLE_CONNS * 4 {
                shard_ref.compact_fifo_order();
            }
        }

        drop(to_drop);
    }

    fn finish_dns_flight(
        &self,
        key: &str,
        flight: &Arc<DnsFlight>,
        outcome: Option<DnsFlightOutcome>,
    ) {
        {
            let mut guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(DnsFlightOutcome::Resolved(ref addrs)) = outcome {
                if !addrs.is_empty() {
                    if guard.cache.len() >= 256 && !guard.cache.contains_key(key) {
                        if let Some(first) = guard.cache.keys().next().cloned() {
                            guard.cache.remove(&first);
                        }
                    }
                    guard.cache.insert(
                        key.to_owned(),
                        DnsCacheEntry {
                            addrs: Arc::clone(addrs),
                            expires_at: Instant::now() + DNS_CACHE_TTL,
                        },
                    );
                }
            }
            if let Some(out) = outcome {
                let mut slot = flight.outcome.lock().unwrap_or_else(|e| e.into_inner());
                *slot = Some(out);
            }
            if guard
                .inflight
                .get(key)
                .is_some_and(|curr| Arc::ptr_eq(curr, flight))
            {
                guard.inflight.remove(key);
            }
        }
        flight.notify.notify_waiters();
    }

    async fn resolve_dns_with<F, Fut>(
        &self,
        key: &str,
        url: &Url,
        deadline: tokio::time::Instant,
        mut lookup: F,
    ) -> Result<Arc<[SocketAddr]>, RegistryError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(RegistryError::Transport(HttpTransportError {
                    message: format_io_error(
                        url,
                        &std::io::Error::new(ErrorKind::TimedOut, "DNS lookup timed out"),
                        true,
                        true,
                    ),
                    is_connect: true,
                    is_timeout: true,
                    is_decode: false,
                    is_transient: true,
                }));
            }

            let step = {
                let mut guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
                let cached = if let Some(entry) = guard.cache.get(key) {
                    if Instant::now() < entry.expires_at {
                        Some(Arc::clone(&entry.addrs))
                    } else {
                        guard.cache.remove(key);
                        None
                    }
                } else {
                    None
                };

                if let Some(addrs) = cached {
                    DnsFlightStep::Cached(addrs)
                } else if let Some(flight) = guard.inflight.get(key) {
                    DnsFlightStep::Wait(Arc::clone(flight))
                } else {
                    let flight = Arc::new(DnsFlight::new());
                    guard.inflight.insert(key.to_owned(), Arc::clone(&flight));
                    DnsFlightStep::Leader(flight)
                }
            };

            match step {
                DnsFlightStep::Cached(addrs) => return Ok(addrs),
                DnsFlightStep::Wait(flight) => {
                    let mut notified = std::pin::pin!(flight.notify.notified());
                    notified.as_mut().enable();

                    let still_inflight = {
                        let guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = guard.cache.get(key) {
                            if Instant::now() < entry.expires_at {
                                return Ok(Arc::clone(&entry.addrs));
                            }
                        }
                        guard
                            .inflight
                            .get(key)
                            .is_some_and(|curr| Arc::ptr_eq(curr, &flight))
                    };

                    if still_inflight
                        && tokio::time::timeout_at(deadline, notified).await.is_err()
                    {
                        return Err(RegistryError::Transport(HttpTransportError {
                            message: format_io_error(
                                url,
                                &std::io::Error::new(ErrorKind::TimedOut, "DNS lookup timed out"),
                                true,
                                true,
                            ),
                            is_connect: true,
                            is_timeout: true,
                            is_decode: false,
                            is_transient: true,
                        }));
                    }

                    // Share the leader's completed outcome (success or resolver error) with
                    // current waiters; if the leader was cancelled or timed out (outcome is None),
                    // loop to re-elect a replacement leader.
                    let outcome = flight.outcome.lock().unwrap_or_else(|e| e.into_inner());
                    match outcome.as_ref() {
                        Some(DnsFlightOutcome::Resolved(addrs)) => {
                            return Ok(Arc::clone(addrs));
                        }
                        Some(DnsFlightOutcome::Failed { message }) => {
                            return Err(RegistryError::Transport(HttpTransportError {
                                message: message.clone(),
                                is_connect: true,
                                is_timeout: false,
                                is_decode: false,
                                is_transient: true,
                            }));
                        }
                        None => {}
                    }
                }
                DnsFlightStep::Leader(flight) => {
                    let mut leader_guard = DnsLeaderGuard {
                        pool: self,
                        key: key.to_owned(),
                        flight: Arc::clone(&flight),
                        finished: false,
                    };

                    let lookup_res = match tokio::time::timeout_at(deadline, lookup()).await {
                        Ok(res) => res,
                        Err(_) => {
                            // Leader timed out: leave outcome = None so remaining waiters can
                            // elect a replacement leader if their own deadlines allow.
                            return Err(RegistryError::Transport(HttpTransportError {
                                message: format_io_error(
                                    url,
                                    &std::io::Error::new(
                                        ErrorKind::TimedOut,
                                        "DNS lookup timed out",
                                    ),
                                    true,
                                    true,
                                ),
                                is_connect: true,
                                is_timeout: true,
                                is_decode: false,
                                is_transient: true,
                            }));
                        }
                    };

                    let res = match lookup_res {
                        Ok(addrs) => addrs,
                        Err(err) => {
                            let message = format_io_error(url, &err, true, false);
                            leader_guard.finished = true;
                            self.finish_dns_flight(
                                key,
                                &flight,
                                Some(DnsFlightOutcome::Failed {
                                    message: message.clone(),
                                }),
                            );
                            return Err(RegistryError::Transport(HttpTransportError {
                                message,
                                is_connect: true,
                                is_timeout: false,
                                is_decode: false,
                                is_transient: true,
                            }));
                        }
                    };

                    let resolved: Arc<[SocketAddr]> = res.into();
                    if resolved.is_empty() {
                        let err = std::io::Error::new(
                            ErrorKind::AddrNotAvailable,
                            "failed to lookup address information",
                        );
                        let message = format_io_error(url, &err, true, false);
                        leader_guard.finished = true;
                        self.finish_dns_flight(
                            key,
                            &flight,
                            Some(DnsFlightOutcome::Failed {
                                message: message.clone(),
                            }),
                        );
                        return Err(RegistryError::Transport(HttpTransportError {
                            message,
                            is_connect: true,
                            is_timeout: false,
                            is_decode: false,
                            is_transient: true,
                        }));
                    }

                    leader_guard.finished = true;
                    self.finish_dns_flight(
                        key,
                        &flight,
                        Some(DnsFlightOutcome::Resolved(Arc::clone(&resolved))),
                    );
                    return Ok(resolved);
                }
            }
        }
    }

    fn invalidate_dns(&self, key: &str) {
        let mut guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
        guard.cache.remove(key);
    }
}

#[inline]
fn format_pool_key<'a>(buf: &'a mut [u8; 272], raw_host: &str, port: u16) -> Option<&'a str> {
    let host_bytes = raw_host.as_bytes();
    if host_bytes.len() + 7 > buf.len() {
        return None;
    }
    for (dst, &b) in buf[..host_bytes.len()].iter_mut().zip(host_bytes) {
        *dst = b.to_ascii_lowercase();
    }
    let mut cursor = std::io::Cursor::new(&mut buf[host_bytes.len()..]);
    write!(&mut cursor, ":{port}").ok()?;
    let len = host_bytes.len() + cursor.position() as usize;
    std::str::from_utf8(&buf[..len]).ok()
}

pub(crate) enum BodyTarget<'a> {
    Metadata {
        max_size: usize,
    },
    TarballBytes {
        max_size: usize,
        compute_sha512: bool,
    },
    TarballFile {
        max_size: usize,
        disk_threshold: usize,
        temp_path: &'a Path,
        dest_path: &'a Path,
    },
}

pub(crate) enum BodyPayload {
    Bytes {
        bytes: Vec<u8>,
        sha512: Option<String>,
        cache_metadata: serde_json::Value,
    },
    File {
        written: u64,
    },
}

pub(crate) enum HopOutcome {
    Success {
        etag: Option<String>,
        payload: BodyPayload,
    },
    NotModified {
        etag: Option<String>,
        cache_metadata: serde_json::Value,
    },
    Redirect {
        status: StatusCode,
        location: Option<Result<String, ()>>,
    },
    ErrorStatus {
        status: StatusCode,
        retry_after: Option<String>,
        www_authenticate: Option<String>,
        body: String,
    },
    FallbackToReqwest,
}

struct ParsedHeaders {
    status: StatusCode,
    keep_alive: bool,
    content_length: Option<u64>,
    is_chunked: bool,
    unsupported_te: bool,
    content_encoding: ContentEncoding,
    etag: Option<String>,
    location: Option<Result<String, ()>>,
    retry_after: Option<String>,
    www_authenticate: Option<String>,
    cache_metadata: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
    Unsupported,
}

pub(crate) fn merge_content_encoding(mut current: ContentEncoding, val: &str) -> ContentEncoding {
    for enc in val
        .split(',')
        .map(trim_ascii_ows_str)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("identity"))
    {
        if current != ContentEncoding::Identity {
            return ContentEncoding::Unsupported;
        }
        if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
            current = ContentEncoding::Gzip;
        } else if enc.eq_ignore_ascii_case("deflate") {
            current = ContentEncoding::Deflate;
        } else {
            return ContentEncoding::Unsupported;
        }
    }
    current
}

pub(crate) fn decode_body_with_encoding(
    raw_bytes: Vec<u8>,
    encoding: ContentEncoding,
    max_size: usize,
) -> Result<Vec<u8>, RegistryError> {
    match encoding {
        ContentEncoding::Identity => Ok(raw_bytes),
        ContentEncoding::Gzip => decompress_bounded(
            MultiGzDecoder::new(&raw_bytes[..]),
            raw_bytes.len(),
            max_size,
        ),
        ContentEncoding::Deflate => decompress_http_deflate(&raw_bytes, max_size),
        ContentEncoding::Unsupported => Err(RegistryError::Transport(HttpTransportError {
            message: "Unsupported HTTP Content-Encoding".into(),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        })),
    }
}

#[inline]
fn has_crlf_bytes(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b == b'\r' || b == b'\n')
}

#[inline]
fn has_control_bytes(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
}

#[inline]
fn is_valid_header_str(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
}

#[inline]
fn trim_trailing_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline]
fn trim_ascii_ows_str(s: &str) -> &str {
    let b = trim_ascii_ws(s.as_bytes());
    // SAFETY: stripping leading/trailing ASCII ' ' and '\t' preserves valid UTF-8 boundaries.
    std::str::from_utf8(b).unwrap_or(s)
}

#[inline]
fn trim_ascii_ws(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline]
fn contains_token_ascii_ci(val: &str, token: &str) -> bool {
    val.split(',')
        .any(|part| trim_ascii_ows_str(part).eq_ignore_ascii_case(token))
}

fn split_crlf_lines(raw: &[u8]) -> impl Iterator<Item = &[u8]> {
    struct CrlfLines<'a>(&'a [u8], bool);
    impl<'a> Iterator for CrlfLines<'a> {
        type Item = &'a [u8];
        fn next(&mut self) -> Option<Self::Item> {
            if self.1 {
                return None;
            }
            if let Some(pos) = self.0.windows(2).position(|w| w == b"\r\n") {
                let line = &self.0[..pos];
                self.0 = &self.0[pos + 2..];
                Some(line)
            } else {
                self.1 = true;
                Some(self.0)
            }
        }
    }
    CrlfLines(raw, false)
}

fn parse_headers(raw: &[u8], collect_cache_metadata: bool) -> Result<ParsedHeaders, RegistryError> {
    let mut lines = split_crlf_lines(raw);
    let status_line = lines.next().unwrap_or(b"");
    if has_crlf_bytes(status_line) {
        return Err(RegistryError::Transport(HttpTransportError {
            message: "HTTP status line contains bare CR/LF".into(),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        }));
    }
    let (is_http_11, status_rest) = if let Some(rest) = status_line.strip_prefix(b"HTTP/1.1 ") {
        (true, rest)
    } else if let Some(rest) = status_line.strip_prefix(b"HTTP/1.0 ") {
        (false, rest)
    } else {
        return Err(RegistryError::Transport(HttpTransportError {
            message: format!(
                "Invalid HTTP status line: {}",
                String::from_utf8_lossy(status_line)
            ),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        }));
    };

    if status_rest.len() < 3 || !status_rest[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err(RegistryError::Transport(HttpTransportError {
            message: format!(
                "Invalid HTTP status code in: {}",
                String::from_utf8_lossy(status_line)
            ),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        }));
    }
    let code: u16 = ((status_rest[0] - b'0') as u16) * 100
        + ((status_rest[1] - b'0') as u16) * 10
        + ((status_rest[2] - b'0') as u16);
    let status = StatusCode::from_u16(code).map_err(|_| {
        RegistryError::Transport(HttpTransportError {
            message: format!("Invalid HTTP status code: {code}"),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        })
    })?;

    let mut conn_close = false;
    let mut conn_keep_alive = false;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut unsupported_te = false;
    let mut content_encoding = ContentEncoding::Identity;
    let mut etag: Option<String> = None;
    let mut location: Option<Result<String, ()>> = None;
    let mut retry_after: Option<String> = None;
    let mut www_auth_parts: Vec<String> = Vec::new();
    let mut cache_map: Option<serde_json::Map<String, serde_json::Value>> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if has_crlf_bytes(line) {
            return Err(RegistryError::Transport(HttpTransportError {
                message: "HTTP header line contains bare CR/LF".into(),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            }));
        }
        let Some(colon_pos) = line.iter().position(|&b| b == b':') else {
            return Err(RegistryError::Transport(HttpTransportError {
                message: format!(
                    "Malformed HTTP header line: {}",
                    String::from_utf8_lossy(line)
                ),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            }));
        };
        let name = &line[..colon_pos];
        let val_bytes = trim_ascii_ws(&line[colon_pos + 1..]);
        if name.is_empty()
            || name
                .iter()
                .any(|&b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii())
        {
            return Err(RegistryError::Transport(HttpTransportError {
                message: format!(
                    "Invalid HTTP header name: {}",
                    String::from_utf8_lossy(name)
                ),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            }));
        }

        if name.eq_ignore_ascii_case(b"content-length") {
            let val = std::str::from_utf8(val_bytes).map_err(|_| {
                RegistryError::Transport(HttpTransportError {
                    message: "Invalid Content-Length header".into(),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: false,
                })
            })?;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(RegistryError::Transport(HttpTransportError {
                    message: format!("Invalid Content-Length header: {val}"),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: false,
                }));
            }
            let parsed = val.parse::<u64>().map_err(|_| {
                RegistryError::Transport(HttpTransportError {
                    message: format!("Invalid Content-Length header: {val}"),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: false,
                })
            })?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(RegistryError::Transport(HttpTransportError {
                        message: "Conflicting Content-Length headers".into(),
                        is_connect: false,
                        is_timeout: false,
                        is_decode: true,
                        is_transient: false,
                    }));
                }
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let val = std::str::from_utf8(val_bytes).map_err(|_| {
                RegistryError::Transport(HttpTransportError {
                    message: "Invalid Transfer-Encoding header".into(),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: false,
                })
            })?;
            for tok in val
                .split(',')
                .map(trim_ascii_ows_str)
                .filter(|s| !s.is_empty())
            {
                if tok.eq_ignore_ascii_case("chunked") {
                    is_chunked = true;
                } else if !tok.eq_ignore_ascii_case("identity") {
                    unsupported_te = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"connection") {
            if let Ok(val) = std::str::from_utf8(val_bytes) {
                if contains_token_ascii_ci(val, "close") {
                    conn_close = true;
                }
                if contains_token_ascii_ci(val, "keep-alive") {
                    conn_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case(b"content-encoding") {
            let Ok(val) = std::str::from_utf8(val_bytes) else {
                content_encoding = ContentEncoding::Unsupported;
                continue;
            };
            content_encoding = merge_content_encoding(content_encoding, val);
        } else if name.eq_ignore_ascii_case(b"etag") {
            if etag.is_none() {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    etag = Some(val.to_string());
                }
            }
        } else if name.eq_ignore_ascii_case(b"location") {
            if location.is_none() {
                if is_valid_header_str(val_bytes) {
                    if let Ok(val) = std::str::from_utf8(val_bytes) {
                        location = Some(Ok(val.to_string()));
                    } else {
                        location = Some(Err(()));
                    }
                } else {
                    location = Some(Err(()));
                }
            }
        } else if name.eq_ignore_ascii_case(b"retry-after") {
            if retry_after.is_none() {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    retry_after = Some(val.to_string());
                }
            }
        } else if name.eq_ignore_ascii_case(b"www-authenticate") {
            if !val_bytes.is_empty() {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    www_auth_parts.push(val.to_string());
                }
            }
        } else if collect_cache_metadata {
            let cache_key = if name.eq_ignore_ascii_case(b"cache-control") {
                Some("cache-control")
            } else if name.eq_ignore_ascii_case(b"date") {
                Some("date")
            } else if name.eq_ignore_ascii_case(b"age") {
                Some("age")
            } else if name.eq_ignore_ascii_case(b"content-type") {
                Some("content-type")
            } else if name.eq_ignore_ascii_case(b"vary") {
                Some("vary")
            } else {
                None
            };
            if let Some(k) = cache_key {
                if let Ok(val) = std::str::from_utf8(val_bytes) {
                    let m = cache_map.get_or_insert_with(|| serde_json::Map::with_capacity(4));
                    m.insert(k.into(), serde_json::Value::String(val.to_owned()));
                }
            }
        }
    }

    if (is_chunked || unsupported_te) && content_length.is_some() {
        return Err(RegistryError::Transport(HttpTransportError {
            message: "Conflicting Transfer-Encoding and Content-Length headers".into(),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: false,
        }));
    }

    let keep_alive = if conn_close {
        false
    } else if is_http_11 {
        true
    } else {
        conn_keep_alive
    };

    let www_authenticate = if www_auth_parts.is_empty() {
        None
    } else {
        Some(www_auth_parts.join(", "))
    };

    let cache_metadata = if collect_cache_metadata {
        let mut outer = serde_json::Map::with_capacity(1);
        let mut resp_map = serde_json::Map::with_capacity(1);
        resp_map.insert(
            "headers".into(),
            serde_json::Value::Object(cache_map.unwrap_or_default()),
        );
        outer.insert("response".into(), serde_json::Value::Object(resp_map));
        serde_json::Value::Object(outer)
    } else {
        serde_json::Value::Null
    };

    Ok(ParsedHeaders {
        status,
        keep_alive,
        content_length,
        is_chunked,
        unsupported_te,
        content_encoding,
        etag,
        location,
        retry_after,
        www_authenticate,
        cache_metadata,
    })
}

fn parse_headers_raw_location(raw: &[u8], parsed: &mut ParsedHeaders) {
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(pos) = line.iter().position(|&b| b == b':') {
            let name = trim_ascii_ws(&line[..pos]);
            if name.eq_ignore_ascii_case(b"location") {
                let val = trim_ascii_ws(&line[pos + 1..]);
                if !is_valid_header_str(val) {
                    parsed.location = Some(Err(()));
                }
                break;
            }
        }
    }
}

#[inline]
async fn write_all_fast(
    stream: &mut TcpStream,
    mut data: &[u8],
    url: &Url,
    total_deadline: tokio::time::Instant,
) -> Result<(), std::io::Error> {
    while !data.is_empty() {
        match stream.try_write(data) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write request bytes",
                ));
            }
            Ok(n) => {
                data = &data[n..];
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                let now = tokio::time::Instant::now();
                if now >= total_deadline {
                    return Err(std::io::Error::new(ErrorKind::TimedOut, "write timeout"));
                }
                match tokio::time::timeout_at(total_deadline, stream.write_all(data)).await {
                    Ok(res) => return res,
                    Err(_) => {
                        let _ = url;
                        return Err(std::io::Error::new(ErrorKind::TimedOut, "write timeout"));
                    }
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[inline]
async fn read_with_timeouts<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<usize, RegistryError> {
    let now = tokio::time::Instant::now();
    if now >= total_deadline {
        return Err(RegistryError::Transport(HttpTransportError {
            message: format_io_error(
                url,
                &std::io::Error::new(ErrorKind::TimedOut, "request timeout"),
                false,
                true,
            ),
            is_connect: false,
            is_timeout: true,
            is_decode: false,
            is_transient: true,
        }));
    }
    let remaining = total_deadline - now;
    let is_idle_bound = idle_timeout <= remaining;
    let wait_dur = if is_idle_bound { idle_timeout } else { remaining };

    let mut deadline_set = false;
    let mut fut = std::pin::pin!(reader.read(buf));
    std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
        Poll::Ready(Err(err)) => {
            let is_to = err.kind() == ErrorKind::TimedOut;
            let msg = format_io_error(url, &err, false, is_to);
            Poll::Ready(Err(RegistryError::Transport(HttpTransportError {
                message: msg,
                is_connect: false,
                is_timeout: is_to,
                is_decode: false,
                is_transient: is_transient_io(&err),
            })))
        }
        Poll::Pending => {
            let sleep = match idle_sleep {
                Some(s) => {
                    if !deadline_set {
                        s.as_mut().reset(tokio::time::Instant::now() + wait_dur);
                        deadline_set = true;
                    }
                    s
                }
                None => {
                    deadline_set = true;
                    idle_sleep.insert(Box::pin(tokio::time::sleep(wait_dur)))
                }
            };
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    if is_idle_bound {
                        Poll::Ready(Err(RegistryError::SlowlorisTimeout(idle_timeout)))
                    } else {
                        Poll::Ready(Err(RegistryError::Transport(HttpTransportError {
                            message: format_io_error(
                                url,
                                &std::io::Error::new(ErrorKind::TimedOut, "request timeout"),
                                false,
                                true,
                            ),
                            is_connect: false,
                            is_timeout: true,
                            is_decode: false,
                            is_transient: true,
                        })))
                    }
                }
                Poll::Pending => Poll::Pending,
            }
        }
    })
    .await
}

#[inline]
async fn read_buf_with_timeouts<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<usize, RegistryError> {
    let now = tokio::time::Instant::now();
    if now >= total_deadline {
        return Err(RegistryError::Transport(HttpTransportError {
            message: format_io_error(
                url,
                &std::io::Error::new(ErrorKind::TimedOut, "request timeout"),
                false,
                true,
            ),
            is_connect: false,
            is_timeout: true,
            is_decode: false,
            is_transient: true,
        }));
    }
    let remaining = total_deadline - now;
    let is_idle_bound = idle_timeout <= remaining;
    let wait_dur = if is_idle_bound { idle_timeout } else { remaining };

    let mut deadline_set = false;
    let mut fut = std::pin::pin!(reader.read_buf(buf));
    std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
        Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
        Poll::Ready(Err(err)) => {
            let is_to = err.kind() == ErrorKind::TimedOut;
            let msg = format_io_error(url, &err, false, is_to);
            Poll::Ready(Err(RegistryError::Transport(HttpTransportError {
                message: msg,
                is_connect: false,
                is_timeout: is_to,
                is_decode: false,
                is_transient: is_transient_io(&err),
            })))
        }
        Poll::Pending => {
            let sleep = match idle_sleep {
                Some(s) => {
                    if !deadline_set {
                        s.as_mut().reset(tokio::time::Instant::now() + wait_dur);
                        deadline_set = true;
                    }
                    s
                }
                None => {
                    deadline_set = true;
                    idle_sleep.insert(Box::pin(tokio::time::sleep(wait_dur)))
                }
            };
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    if is_idle_bound {
                        Poll::Ready(Err(RegistryError::SlowlorisTimeout(idle_timeout)))
                    } else {
                        Poll::Ready(Err(RegistryError::Transport(HttpTransportError {
                            message: format_io_error(
                                url,
                                &std::io::Error::new(ErrorKind::TimedOut, "request timeout"),
                                false,
                                true,
                            ),
                            is_connect: false,
                            is_timeout: true,
                            is_decode: false,
                            is_transient: true,
                        })))
                    }
                }
                Poll::Pending => Poll::Pending,
            }
        }
    })
    .await
}

#[inline]
fn is_transient_io(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::UnexpectedEof
            | ErrorKind::ConnectionRefused
            | ErrorKind::WouldBlock
    )
}

#[inline]
fn is_stale_reused_io(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
    )
}

async fn connect_addrs(
    addrs: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> std::io::Result<TcpStream> {
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::AddrNotAvailable,
            "no addresses",
        ));
    }
    if addrs.len() == 1 {
        return match tokio::time::timeout_at(deadline, TcpStream::connect(addrs[0])).await {
            Ok(res) => res,
            Err(_) => Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "connect timed out",
            )),
        };
    }
    let mut last_err = None;
    for (idx, &addr) in addrs.iter().enumerate() {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| {
                std::io::Error::new(ErrorKind::TimedOut, "connect timed out")
            }));
        }
        let remaining = deadline - now;
        let rem_count = (addrs.len() - idx) as u32;
        let per_addr = (remaining / rem_count)
            .max(Duration::from_millis(250))
            .min(remaining);
        match tokio::time::timeout(per_addr, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "connect timed out",
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::new(ErrorKind::AddrNotAvailable, "no addresses")))
}

struct BodySink<'a> {
    mem: Option<Vec<u8>>,
    file: Option<BufWriter<tokio::fs::File>>,
    disk_threshold: Option<usize>,
    temp_path: Option<&'a Path>,
    hasher: Option<ring::digest::Context>,
    written: u64,
    max_size: u64,
}

impl<'a> BodySink<'a> {
    fn new_memory(max_size: usize, expected_len: Option<u64>, compute_sha512: bool) -> Self {
        let cap = expected_len
            .map(|l| (l.min(max_size as u64).min(4 * 1024 * 1024)) as usize)
            .unwrap_or(0);
        Self {
            mem: Some(Vec::with_capacity(cap)),
            file: None,
            disk_threshold: None,
            temp_path: None,
            hasher: compute_sha512.then(|| ring::digest::Context::new(&ring::digest::SHA512)),
            written: 0,
            max_size: max_size as u64,
        }
    }

    fn new_discard(max_size: usize) -> Self {
        Self {
            mem: None,
            file: None,
            disk_threshold: None,
            temp_path: None,
            hasher: None,
            written: 0,
            max_size: max_size as u64,
        }
    }

    async fn new_file_or_mem(
        max_size: u64,
        disk_threshold: usize,
        temp_path: &'a Path,
        expected_len: Option<u64>,
    ) -> Result<Self, RegistryError> {
        if expected_len.is_some_and(|l| l > disk_threshold as u64) {
            let raw = tokio::fs::File::create(temp_path).await.map_err(|e| {
                RegistryError::Other(format!("Failed to create {}: {e}", temp_path.display()))
            })?;
            Ok(Self {
                mem: None,
                file: Some(BufWriter::with_capacity(256 * 1024, raw)),
                disk_threshold: Some(disk_threshold),
                temp_path: Some(temp_path),
                hasher: None,
                written: 0,
                max_size,
            })
        } else {
            let cap = expected_len
                .map(|l| l.min(4 * 1024 * 1024) as usize)
                .unwrap_or(0);
            Ok(Self {
                mem: Some(Vec::with_capacity(cap)),
                file: None,
                disk_threshold: Some(disk_threshold),
                temp_path: Some(temp_path),
                hasher: None,
                written: 0,
                max_size,
            })
        }
    }

    #[inline]
    fn check_limit(&self, add: u64) -> Result<(), RegistryError> {
        let next = self.written.saturating_add(add);
        if next > self.max_size {
            return Err(RegistryError::SizeLimitExceeded {
                limit: self.max_size,
                actual: next,
                message: "Payload exceeds maximum allowed size".into(),
            });
        }
        Ok(())
    }

    async fn push(&mut self, data: &[u8]) -> Result<(), RegistryError> {
        if data.is_empty() {
            return Ok(());
        }
        self.check_limit(data.len() as u64)?;
        if let Some(ref mut ctx) = self.hasher {
            ctx.update(data);
        }
        if let Some(ref mut mem) = self.mem {
            let spill = self
                .disk_threshold
                .is_some_and(|t| mem.len().saturating_add(data.len()) > t);
            if !spill {
                mem.extend_from_slice(data);
                self.written += data.len() as u64;
                return Ok(());
            }
            let tp = self.temp_path.ok_or_else(|| {
                RegistryError::Other("Missing temporary file path for disk spill".into())
            })?;
            let raw = tokio::fs::File::create(tp).await.map_err(|e| {
                RegistryError::Other(format!("Failed to create {}: {e}", tp.display()))
            })?;
            let mut bw = BufWriter::with_capacity(256 * 1024, raw);
            if !mem.is_empty() {
                bw.write_all(mem).await.map_err(|e| {
                    RegistryError::Other(format!("Failed to write {}: {e}", tp.display()))
                })?;
            }
            bw.write_all(data).await.map_err(|e| {
                RegistryError::Other(format!("Failed to write {}: {e}", tp.display()))
            })?;
            self.mem = None;
            self.file = Some(bw);
            self.written += data.len() as u64;
            return Ok(());
        }
        if let Some(ref mut bw) = self.file {
            let tp = self.temp_path.ok_or_else(|| {
                RegistryError::Other("Missing temporary file path for file sink".into())
            })?;
            bw.write_all(data).await.map_err(|e| {
                RegistryError::Other(format!("Failed to write {}: {e}", tp.display()))
            })?;
            self.written += data.len() as u64;
        } else {
            self.written += data.len() as u64;
        }
        Ok(())
    }

    async fn cleanup_on_err(&mut self) {
        if let Some(bw) = self.file.take() {
            drop(bw);
            if let Some(tp) = self.temp_path {
                let _ = tokio::fs::remove_file(tp).await;
            }
        }
    }
}

pub(crate) fn format_static_headers(default_headers: &HeaderMap) -> Box<[u8]> {
    let mut buf = Vec::with_capacity(192);
    for (name, value) in default_headers {
        let name_str = name.as_str();
        if name_str.eq_ignore_ascii_case("connection") || name_str.eq_ignore_ascii_case("host") {
            continue;
        }
        if let Ok(val_str) = value.to_str() {
            if !has_crlf_bytes(name_str.as_bytes()) && !has_crlf_bytes(val_str.as_bytes()) {
                buf.extend_from_slice(name_str.as_bytes());
                buf.extend_from_slice(b": ");
                buf.extend_from_slice(val_str.as_bytes());
                buf.extend_from_slice(b"\r\n");
            }
        }
    }
    buf.into_boxed_slice()
}

pub(crate) struct Http1RequestParams<'a> {
    pub method: &'a Method,
    pub url: &'a Url,
    pub static_headers: &'a [u8],
    pub accept: Option<&'a str>,
    pub accept_gzip: bool,
    pub if_none_match: Option<&'a str>,
    pub auth_header: Option<&'a str>,
    pub collect_cache_metadata: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub chunk_idle_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub max_idle_per_host: usize,
}

#[inline]
fn append_request_bytes(
    buf: &mut Vec<u8>,
    params: &Http1RequestParams<'_>,
    raw_host: &str,
    path_str: &str,
) {
    buf.extend_from_slice(params.method.as_str().as_bytes());
    buf.push(b' ');
    buf.extend_from_slice(path_str.as_bytes());
    if let Some(q) = params.url.query() {
        buf.push(b'?');
        buf.extend_from_slice(q.as_bytes());
    }
    buf.extend_from_slice(b" HTTP/1.1\r\nhost: ");
    buf.extend_from_slice(raw_host.as_bytes());
    if let Some(explicit_port) = params.url.port() {
        let _ = write!(buf, ":{explicit_port}");
    }
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(params.static_headers);
    if let Some(accept) = params.accept {
        buf.extend_from_slice(b"accept: ");
        buf.extend_from_slice(accept.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    if params.accept_gzip {
        buf.extend_from_slice(b"accept-encoding: gzip, deflate\r\n");
    }
    if let Some(inm) = params.if_none_match {
        buf.extend_from_slice(b"if-none-match: ");
        buf.extend_from_slice(inm.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    if let Some(auth) = params.auth_header {
        buf.extend_from_slice(b"authorization: ");
        buf.extend_from_slice(auth.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"connection: keep-alive\r\n\r\n");
}

struct StackWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> StackWriter<'a> {
    #[inline]
    fn push(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(bytes.len())?;
        let dst = self.buf.get_mut(self.pos..end)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Some(())
    }
}

#[inline]
fn format_request_to_stack<'a>(
    stack_buf: &'a mut [u8; 512],
    params: &Http1RequestParams<'_>,
    raw_host: &str,
    path_str: &str,
) -> Option<&'a [u8]> {
    let mut w = StackWriter {
        buf: stack_buf,
        pos: 0,
    };
    w.push(params.method.as_str().as_bytes())?;
    w.push(b" ")?;
    w.push(path_str.as_bytes())?;
    if let Some(q) = params.url.query() {
        w.push(b"?")?;
        w.push(q.as_bytes())?;
    }
    w.push(b" HTTP/1.1\r\nhost: ")?;
    w.push(raw_host.as_bytes())?;
    if let Some(explicit_port) = params.url.port() {
        let mut port_buf = [0u8; 8];
        let mut c = std::io::Cursor::new(&mut port_buf[..]);
        write!(&mut c, ":{explicit_port}").ok()?;
        let plen = c.position() as usize;
        w.push(&port_buf[..plen])?;
    }
    w.push(b"\r\n")?;
    w.push(params.static_headers)?;
    if let Some(accept) = params.accept {
        w.push(b"accept: ")?;
        w.push(accept.as_bytes())?;
        w.push(b"\r\n")?;
    }
    if params.accept_gzip {
        w.push(b"accept-encoding: gzip, deflate\r\n")?;
    }
    if let Some(inm) = params.if_none_match {
        w.push(b"if-none-match: ")?;
        w.push(inm.as_bytes())?;
        w.push(b"\r\n")?;
    }
    if let Some(auth) = params.auth_header {
        w.push(b"authorization: ")?;
        w.push(auth.as_bytes())?;
        w.push(b"\r\n")?;
    }
    w.push(b"connection: keep-alive\r\n\r\n")?;
    let len = w.pos;
    Some(&stack_buf[..len])
}

pub(crate) async fn execute_hop(
    pool: &Http1Pool,
    params: Http1RequestParams<'_>,
    target: BodyTarget<'_>,
) -> Result<HopOutcome, RegistryError> {
    let Some(raw_host) = params.url.host_str() else {
        return Err(RegistryError::Other("URL has no host".into()));
    };
    let port = params.url.port_or_known_default().unwrap_or(80);
    let mut pool_key_buf = [0u8; 272];
    let pool_key_owned: String;
    let pool_key: &str = match format_pool_key(&mut pool_key_buf, raw_host, port) {
        Some(k) => k,
        None => {
            pool_key_owned = format!("{}:{port}", raw_host.to_ascii_lowercase());
            &pool_key_owned
        }
    };

    let path = params.url.path();
    let path_str = if path.is_empty() { "/" } else { path };
    if has_control_bytes(path_str.as_bytes()) {
        return Err(RegistryError::SecurityViolation(
            "Request path contains forbidden control characters".into(),
        ));
    }
    if let Some(q) = params.url.query() {
        if has_control_bytes(q.as_bytes()) {
            return Err(RegistryError::SecurityViolation(
                "Request query contains forbidden control characters".into(),
            ));
        }
    }
    if let Some(a) = params.accept {
        if !is_valid_header_str(a.as_bytes()) {
            return Err(RegistryError::SecurityViolation(
                "Accept header contains forbidden control characters".into(),
            ));
        }
    }
    if let Some(inm) = params.if_none_match {
        if !is_valid_header_str(inm.as_bytes()) {
            return Err(RegistryError::SecurityViolation(
                "If-None-Match header contains forbidden control characters".into(),
            ));
        }
    }
    if let Some(auth) = params.auth_header {
        if !is_valid_header_str(auth.as_bytes()) {
            return Err(RegistryError::SecurityViolation(
                "Authorization header contains forbidden control characters".into(),
            ));
        }
    }

    let can_retry_stale = *params.method == Method::GET || *params.method == Method::HEAD;

    let mut stack_req = [0u8; 512];
    let mut heap_req: Vec<u8> = Vec::new();
    let req_bytes: &[u8] = if let Some(slice) =
        format_request_to_stack(&mut stack_req, &params, raw_host, path_str)
    {
        slice
    } else {
        heap_req.reserve(512);
        append_request_bytes(&mut heap_req, &params, raw_host, path_str);
        &heap_req
    };

    let mut allow_pooled = true;
    let mut idle_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;

    loop {
        let total_deadline = tokio::time::Instant::now() + params.request_timeout;

        let (mut stream, reused) = if allow_pooled {
            if let Some(s) = pool.checkout(pool_key, params.pool_idle_timeout) {
                (s, true)
            } else {
                (
                    open_fresh_connection(
                        pool,
                        pool_key,
                        params.url,
                        port,
                        params.connect_timeout,
                        total_deadline,
                    )
                    .await?,
                    false,
                )
            }
        } else {
            (
                open_fresh_connection(
                    pool,
                    pool_key,
                    params.url,
                    port,
                    params.connect_timeout,
                    total_deadline,
                )
                .await?,
                false,
            )
        };

        // Fast synchronous try_write first; only arms Tokio timer on WouldBlock.
        if let Err(err) = write_all_fast(&mut stream, req_bytes, params.url, total_deadline).await {
            if reused && can_retry_stale && is_stale_reused_io(&err) {
                drop(stream);
                pool.purge_stale_for_host(
                    pool_key,
                    params.max_idle_per_host,
                    params.pool_idle_timeout,
                );
                allow_pooled = false;
                continue;
            }
            let is_to = err.kind() == ErrorKind::TimedOut;
            return Err(RegistryError::Transport(HttpTransportError {
                message: format_io_error(params.url, &err, false, is_to),
                is_connect: false,
                is_timeout: is_to,
                is_decode: false,
                is_transient: is_transient_io(&err),
            }));
        }

        // Read response headers into a 4 KB stack buffer first (zero heap alloc for 99.9% of responses).
        let mut stack_head = [0u8; STACK_HEAD_BUF];
        let mut overflow_head: Option<Vec<u8>> = None;
        let mut filled = 0usize;
        let header_end = loop {
            let active_slice = match overflow_head {
                Some(ref v) => &v[..filled],
                None => &stack_head[..filled],
            };
            if let Some(pos) = active_slice.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = if let Some(ref mut v) = overflow_head {
                if filled == v.len() {
                    if v.len() >= MAX_HEADER_BYTES {
                        return Ok(HopOutcome::FallbackToReqwest);
                    }
                    v.resize((v.len() * 2).min(MAX_HEADER_BYTES), 0);
                }
                match read_with_timeouts(
                    &mut stream,
                    &mut v[filled..],
                    params.url,
                    params.chunk_idle_timeout,
                    total_deadline,
                    &mut idle_sleep,
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => return Err(e),
                }
            } else if filled == stack_head.len() {
                let mut v = Vec::with_capacity(STACK_HEAD_BUF * 2);
                v.extend_from_slice(&stack_head);
                v.resize(STACK_HEAD_BUF * 2, 0);
                let n = match read_with_timeouts(
                    &mut stream,
                    &mut v[filled..],
                    params.url,
                    params.chunk_idle_timeout,
                    total_deadline,
                    &mut idle_sleep,
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => return Err(e),
                };
                overflow_head = Some(v);
                n
            } else {
                match read_with_timeouts(
                    &mut stream,
                    &mut stack_head[filled..],
                    params.url,
                    params.chunk_idle_timeout,
                    total_deadline,
                    &mut idle_sleep,
                )
                .await
                {
                    Ok(n) => n,
                    Err(RegistryError::Transport(ref te))
                        if reused
                            && can_retry_stale
                            && filled == 0
                            && !te.is_timeout
                            && te.is_transient =>
                    {
                        pool.purge_stale_for_host(
                            pool_key,
                            params.max_idle_per_host,
                            params.pool_idle_timeout,
                        );
                        allow_pooled = false;
                        break 0;
                    }
                    Err(e) => return Err(e),
                }
            };

            if n == 0 {
                if reused && can_retry_stale && filled == 0 {
                    pool.purge_stale_for_host(
                        pool_key,
                        params.max_idle_per_host,
                        params.pool_idle_timeout,
                    );
                    allow_pooled = false;
                    break 0;
                }
                let eof_err = std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "connection closed before response headers",
                );
                return Err(RegistryError::Transport(HttpTransportError {
                    message: format_io_error(params.url, &eof_err, false, false),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: false,
                    is_transient: true,
                }));
            }
            filled += n;
        };

        if header_end == 0 {
            continue;
        }

        let head_all: &[u8] = match overflow_head {
            Some(ref v) => &v[..filled],
            None => &stack_head[..filled],
        };
        let raw_header_block = &head_all[..header_end - 4];
        let mut parsed = parse_headers(raw_header_block, params.collect_cache_metadata)?;
        if parsed.location.is_some() {
            parse_headers_raw_location(raw_header_block, &mut parsed);
        }

        if (100..200).contains(&parsed.status.as_u16()) || parsed.unsupported_te {
            return Ok(HopOutcome::FallbackToReqwest);
        }
        if matches!(parsed.content_encoding, ContentEncoding::Unsupported) {
            return Ok(HopOutcome::FallbackToReqwest);
        }
        if !params.accept_gzip && !matches!(parsed.content_encoding, ContentEncoding::Identity) {
            return Ok(HopOutcome::FallbackToReqwest);
        }

        let body_rem = &head_all[header_end..filled];

        // 304 Not Modified: zero-length body
        if parsed.status == StatusCode::NOT_MODIFIED {
            if parsed.keep_alive && body_rem.is_empty() {
                pool.checkin(
                    pool_key,
                    stream,
                    params.max_idle_per_host,
                    params.pool_idle_timeout,
                );
            }
            return Ok(HopOutcome::NotModified {
                etag: parsed.etag,
                cache_metadata: parsed.cache_metadata,
            });
        }

        // 3xx Redirect: drain small bodies (<= 16 KiB wire bytes) to reuse keep-alive sockets;
        // skip draining when pooling is disabled; drop oversized, EOF-delimited, or failing/stalled
        // drain sockets without failing the redirect.
        if parsed.status.is_redirection() {
            if parsed.keep_alive
                && params.max_idle_per_host > 0
                && !params.pool_idle_timeout.is_zero()
            {
                let drain_cap_timeout = Duration::from_millis(250);
                let drain_idle_timeout = params.chunk_idle_timeout.min(drain_cap_timeout);
                let drain_deadline =
                    total_deadline.min(tokio::time::Instant::now() + drain_cap_timeout);
                let can_reuse = if *params.method == Method::HEAD {
                    body_rem.is_empty()
                } else if parsed.is_chunked {
                    let mut drain = BodySink::new_discard(MAX_REDIRECT_DRAIN_BYTES);
                    matches!(
                        read_chunked_body(
                            &mut stream,
                            head_all,
                            header_end,
                            &mut drain,
                            Some(MAX_REDIRECT_DRAIN_BYTES),
                            params.url,
                            drain_idle_timeout,
                            drain_deadline,
                            &mut idle_sleep,
                        )
                        .await,
                        Ok(true)
                    )
                } else if let Some(cl) = parsed.content_length {
                    if cl <= MAX_REDIRECT_DRAIN_BYTES as u64 {
                        let mut drain = BodySink::new_discard(MAX_REDIRECT_DRAIN_BYTES);
                        matches!(
                            read_content_length_body(
                                &mut stream,
                                body_rem,
                                cl,
                                &mut drain,
                                params.url,
                                drain_idle_timeout,
                                drain_deadline,
                                &mut idle_sleep,
                            )
                            .await,
                            Ok(true)
                        )
                    } else {
                        false
                    }
                } else {
                    false
                };

                if can_reuse {
                    pool.checkin(
                        pool_key,
                        stream,
                        params.max_idle_per_host,
                        params.pool_idle_timeout,
                    );
                }
            }
            return Ok(HopOutcome::Redirect {
                status: parsed.status,
                location: parsed.location,
            });
        }

        // Non-success status (401, 403, 404, 429, 5xx, etc.)
        if !parsed.status.is_success() {
            let (body_text, clean_eof) = if parsed.status == StatusCode::TOO_MANY_REQUESTS {
                (String::new(), false)
            } else {
                let body_bytes = read_error_body(
                    &mut stream,
                    body_rem,
                    &parsed,
                    params.method,
                    params.url,
                    params.chunk_idle_timeout,
                    total_deadline,
                    &mut idle_sleep,
                )
                .await;
                match body_bytes {
                    Ok((bytes, clean)) => {
                        let decoded = match parsed.content_encoding {
                            ContentEncoding::Gzip => decompress_bounded(
                                MultiGzDecoder::new(&bytes[..]),
                                bytes.len(),
                                MAX_ERROR_BODY_BYTES,
                            )
                            .unwrap_or(bytes),
                            ContentEncoding::Deflate => {
                                decompress_http_deflate(&bytes, MAX_ERROR_BODY_BYTES)
                                    .unwrap_or(bytes)
                            }
                            ContentEncoding::Identity | ContentEncoding::Unsupported => bytes,
                        };
                        (String::from_utf8_lossy(&decoded).into_owned(), clean)
                    }
                    Err(_) => (String::new(), false),
                }
            };
            if clean_eof && parsed.keep_alive {
                pool.checkin(
                    pool_key,
                    stream,
                    params.max_idle_per_host,
                    params.pool_idle_timeout,
                );
            }
            return Ok(HopOutcome::ErrorStatus {
                status: parsed.status,
                retry_after: parsed.retry_after,
                www_authenticate: parsed.www_authenticate,
                body: body_text,
            });
        }

        // 2xx Success
        let max_size = match &target {
            BodyTarget::Metadata { max_size } => *max_size as u64,
            BodyTarget::TarballBytes { max_size, .. } => *max_size as u64,
            BodyTarget::TarballFile { max_size, .. } => *max_size as u64,
        };

        if let Some(cl) = parsed.content_length {
            if cl > max_size {
                return Err(RegistryError::SizeLimitExceeded {
                    limit: max_size,
                    actual: cl,
                    message: format!("Content-Length for '{}' exceeds maximum size", params.url),
                });
            }
        }

        let is_head_or_204 =
            *params.method == Method::HEAD || parsed.status == StatusCode::NO_CONTENT;
        let compute_sha512 = matches!(
            target,
            BodyTarget::TarballBytes {
                compute_sha512: true,
                ..
            }
        );

        let mut sink = match target {
            BodyTarget::Metadata { max_size } => {
                BodySink::new_memory(max_size, parsed.content_length, false)
            }
            BodyTarget::TarballBytes {
                max_size,
                compute_sha512,
            } => BodySink::new_memory(max_size, parsed.content_length, compute_sha512),
            BodyTarget::TarballFile {
                max_size,
                disk_threshold,
                temp_path,
                ..
            } => {
                BodySink::new_file_or_mem(
                    max_size as u64,
                    disk_threshold,
                    temp_path,
                    parsed.content_length,
                )
                .await?
            }
        };

        let read_res = if is_head_or_204 {
            Ok(body_rem.is_empty())
        } else if parsed.is_chunked {
            read_chunked_body(
                &mut stream,
                head_all,
                header_end,
                &mut sink,
                None,
                params.url,
                params.chunk_idle_timeout,
                total_deadline,
                &mut idle_sleep,
            )
            .await
        } else if let Some(cl) = parsed.content_length {
            read_content_length_body(
                &mut stream,
                body_rem,
                cl,
                &mut sink,
                params.url,
                params.chunk_idle_timeout,
                total_deadline,
                &mut idle_sleep,
            )
            .await
        } else {
            read_eof_body(
                &mut stream,
                body_rem,
                &mut sink,
                params.url,
                params.chunk_idle_timeout,
                total_deadline,
                &mut idle_sleep,
            )
            .await
            .map(|()| false)
        };

        let clean_for_pool = match read_res {
            Ok(clean) => clean,
            Err(err) => {
                sink.cleanup_on_err().await;
                return Err(err);
            }
        };

        if clean_for_pool && parsed.keep_alive {
            pool.checkin(
                pool_key,
                stream,
                params.max_idle_per_host,
                params.pool_idle_timeout,
            );
        }

        match target {
            BodyTarget::Metadata { max_size } => {
                let raw_bytes = sink.mem.take().unwrap_or_default();
                let final_bytes =
                    decode_body_with_encoding(raw_bytes, parsed.content_encoding, max_size)?;
                return Ok(HopOutcome::Success {
                    etag: parsed.etag,
                    payload: BodyPayload::Bytes {
                        bytes: final_bytes,
                        sha512: None,
                        cache_metadata: parsed.cache_metadata,
                    },
                });
            }
            BodyTarget::TarballBytes { .. } => {
                let bytes = sink.mem.take().unwrap_or_default();
                let sha512 = if compute_sha512 {
                    sink.hasher.take().map(|ctx| {
                        let digest = ctx.finish();
                        format!("sha512-{}", data_encoding::BASE64.encode(digest.as_ref()))
                    })
                } else {
                    None
                };
                return Ok(HopOutcome::Success {
                    etag: parsed.etag,
                    payload: BodyPayload::Bytes {
                        bytes,
                        sha512,
                        cache_metadata: serde_json::Value::Null,
                    },
                });
            }
            BodyTarget::TarballFile {
                temp_path,
                dest_path,
                ..
            } => {
                let written = sink.written;
                if let Some(buf) = sink.mem.take() {
                    let tp = temp_path.to_path_buf();
                    let dp = dest_path.to_path_buf();
                    let dest_buf_res = tokio::task::spawn_blocking(move || {
                        let mut f = std::fs::File::create(&tp).map_err(|e| {
                            RegistryError::Other(format!("Failed to create {}: {e}", tp.display()))
                        })?;
                        if let Err(e) = f.write_all(&buf) {
                            drop(f);
                            let _ = std::fs::remove_file(&tp);
                            return Err(RegistryError::Other(format!(
                                "Failed to write {}: {e}",
                                tp.display()
                            )));
                        }
                        drop(f);
                        if let Err(e) = std::fs::rename(&tp, &dp) {
                            let _ = std::fs::remove_file(&tp);
                            return Err(RegistryError::Other(format!(
                                "Failed to rename {} to {}: {e}",
                                tp.display(),
                                dp.display()
                            )));
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        RegistryError::Other(format!("Failed to join tarball write task: {e}"))
                    })?;
                    dest_buf_res?;
                } else if let Some(mut bw) = sink.file.take() {
                    if let Err(e) = bw.flush().await {
                        drop(bw);
                        let _ = tokio::fs::remove_file(temp_path).await;
                        return Err(RegistryError::Other(format!(
                            "Failed to flush {}: {e}",
                            temp_path.display()
                        )));
                    }
                    drop(bw);
                    if let Err(e) = tokio::fs::rename(temp_path, dest_path).await {
                        let _ = tokio::fs::remove_file(temp_path).await;
                        return Err(RegistryError::Other(format!(
                            "Failed to rename {} to {}: {e}",
                            temp_path.display(),
                            dest_path.display()
                        )));
                    }
                }
                return Ok(HopOutcome::Success {
                    etag: parsed.etag,
                    payload: BodyPayload::File { written },
                });
            }
        }
    }
}

async fn open_fresh_connection(
    pool: &Http1Pool,
    key: &str,
    url: &Url,
    port: u16,
    connect_timeout: Duration,
    total_deadline: tokio::time::Instant,
) -> Result<TcpStream, RegistryError> {
    let now = tokio::time::Instant::now();
    if now >= total_deadline {
        return Err(RegistryError::Transport(HttpTransportError {
            message: format_io_error(
                url,
                &std::io::Error::new(ErrorKind::TimedOut, "connect timeout"),
                true,
                true,
            ),
            is_connect: true,
            is_timeout: true,
            is_decode: false,
            is_transient: true,
        }));
    }
    let deadline = (now + connect_timeout).min(total_deadline);

    let single_addr = match url.host() {
        Some(Host::Ipv4(ip)) => Some(SocketAddr::new(IpAddr::V4(ip), port)),
        Some(Host::Ipv6(ip)) => Some(SocketAddr::new(IpAddr::V6(ip), port)),
        Some(Host::Domain(_)) => None,
        None => {
            return Err(RegistryError::Other("URL has no host".into()));
        }
    };

    let connect_result: std::io::Result<TcpStream> = if let Some(addr) = single_addr {
        match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
            Ok(res) => res,
            Err(_) => Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "connect timed out",
            )),
        }
    } else {
        let Some(Host::Domain(dom)) = url.host() else {
            unreachable!()
        };
        let addrs = pool
            .resolve_dns_with(key, url, deadline, || async move {
                let iter = tokio::net::lookup_host((dom, port)).await?;
                Ok(iter.collect::<Vec<_>>())
            })
            .await?;
        connect_addrs(&addrs, deadline).await
    };

    match connect_result {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Err(err) => {
            pool.invalidate_dns(key);
            let is_to = err.kind() == ErrorKind::TimedOut;
            Err(RegistryError::Transport(HttpTransportError {
                message: format_io_error(url, &err, true, is_to),
                is_connect: true,
                is_timeout: is_to,
                is_decode: false,
                is_transient: is_transient_io(&err),
            }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_content_length_body(
    stream: &mut TcpStream,
    initial_rem: &[u8],
    content_length: u64,
    sink: &mut BodySink<'_>,
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<bool, RegistryError> {
    let take_initial = (initial_rem.len() as u64).min(content_length) as usize;
    let trailing_extra = (initial_rem.len() as u64) > content_length;
    if take_initial > 0 {
        sink.push(&initial_rem[..take_initial]).await?;
    }

    if sink.disk_threshold.is_none() {
        if let Some(ref mut mem) = sink.mem {
            while sink.written < content_length {
                let remaining = content_length - sink.written;
                let old_len = mem.len();
                let mut limited = (&mut *stream).take(remaining);
                let n = read_buf_with_timeouts(
                    &mut limited,
                    mem,
                    url,
                    idle_timeout,
                    total_deadline,
                    idle_sleep,
                )
                .await?;
                if n == 0 {
                    return Err(RegistryError::ContentLengthMismatch {
                        expected: content_length,
                        actual: sink.written,
                    });
                }
                if let Some(ref mut ctx) = sink.hasher {
                    ctx.update(&mem[old_len..]);
                }
                sink.written += n as u64;
            }
            return Ok(!trailing_extra);
        }
    }

    if sink.written >= content_length {
        return Ok(!trailing_extra);
    }

    let scratch_len = (content_length - sink.written).min(64 * 1024) as usize;
    let mut scratch = vec![0u8; scratch_len];
    while sink.written < content_length {
        let remaining = (content_length - sink.written) as usize;
        let to_read = remaining.min(scratch.len());
        let n = read_with_timeouts(
            stream,
            &mut scratch[..to_read],
            url,
            idle_timeout,
            total_deadline,
            idle_sleep,
        )
        .await?;
        if n == 0 {
            return Err(RegistryError::ContentLengthMismatch {
                expected: content_length,
                actual: sink.written,
            });
        }
        sink.push(&scratch[..n]).await?;
    }
    Ok(!trailing_extra)
}

#[allow(clippy::too_many_arguments)]
async fn read_chunked_body(
    stream: &mut TcpStream,
    head_buf: &[u8],
    body_start: usize,
    sink: &mut BodySink<'_>,
    max_wire_bytes: Option<usize>,
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<bool, RegistryError> {
    let mut buf = Vec::with_capacity(STACK_HEAD_BUF);
    buf.extend_from_slice(&head_buf[body_start..]);
    let mut wire_bytes: usize = buf.len();
    let check_wire_budget = |seen: usize| -> Result<(), RegistryError> {
        if let Some(limit) = max_wire_bytes {
            if seen > limit {
                return Err(RegistryError::SizeLimitExceeded {
                    limit: limit as u64,
                    actual: seen as u64,
                    message: format!("Chunked wire body exceeded {limit} byte budget"),
                });
            }
        }
        Ok(())
    };
    check_wire_budget(wire_bytes)?;
    let mut pos = 0usize;
    let mut scratch: Vec<u8> = Vec::new();

    loop {
        let line_end = loop {
            if let Some(rel) = buf[pos..].windows(2).position(|w| w == b"\r\n") {
                break pos + rel;
            }
            if pos > 0 {
                buf.copy_within(pos.., 0);
                buf.truncate(buf.len() - pos);
                pos = 0;
            }
            if buf.len() > 4096 {
                return Err(RegistryError::Transport(HttpTransportError {
                    message: "Chunked size line exceeded 4096 bytes".into(),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: false,
                }));
            }
            let read_cap = match max_wire_bytes {
                Some(limit) => limit.saturating_sub(wire_bytes).saturating_add(1).min(4096) as u64,
                None => 4096,
            };
            buf.reserve(read_cap as usize);
            let mut limited = (&mut *stream).take(read_cap);
            let n = read_buf_with_timeouts(
                &mut limited,
                &mut buf,
                url,
                idle_timeout,
                total_deadline,
                idle_sleep,
            )
            .await?;
            wire_bytes = wire_bytes.saturating_add(n);
            check_wire_budget(wire_bytes)?;
            if n == 0 {
                return Err(RegistryError::Transport(HttpTransportError {
                    message: format_io_error(
                        url,
                        &std::io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "premature EOF in chunked stream",
                        ),
                        false,
                        false,
                    ),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: true,
                }));
            }
        };

        let line = &buf[pos..line_end];
        let size_bytes = match line.iter().position(|&b| b == b';') {
            Some(semi) => trim_trailing_ascii_ws(&line[..semi]),
            None => line,
        };
        let size_str = std::str::from_utf8(size_bytes).map_err(|_| {
            RegistryError::Transport(HttpTransportError {
                message: "Invalid UTF-8 in chunk size".into(),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            })
        })?;
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RegistryError::Transport(HttpTransportError {
                message: format!("Invalid hex chunk size '{size_str}'"),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            }));
        }
        let chunk_size = u64::from_str_radix(size_str, 16).map_err(|_| {
            RegistryError::Transport(HttpTransportError {
                message: format!("Chunk size overflow '{size_str}'"),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            })
        })?;
        pos = line_end + 2;

        if chunk_size == 0 {
            loop {
                if buf.len().saturating_sub(pos) >= 2 && &buf[pos..pos + 2] == b"\r\n" {
                    pos += 2;
                    return Ok(pos == buf.len());
                }
                if let Some(rel) = buf[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    pos += rel + 4;
                    return Ok(pos == buf.len());
                }
                if pos > 0 {
                    buf.copy_within(pos.., 0);
                    buf.truncate(buf.len() - pos);
                    pos = 0;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Err(RegistryError::Transport(HttpTransportError {
                        message: "Chunked response trailers exceed maximum header size".into(),
                        is_connect: false,
                        is_timeout: false,
                        is_decode: true,
                        is_transient: false,
                    }));
                }
                let read_cap = match max_wire_bytes {
                    Some(limit) => limit.saturating_sub(wire_bytes).saturating_add(1).min(4096) as u64,
                    None => 4096,
                };
                buf.reserve(read_cap as usize);
                let mut limited = (&mut *stream).take(read_cap);
                let n = read_buf_with_timeouts(
                    &mut limited,
                    &mut buf,
                    url,
                    idle_timeout,
                    total_deadline,
                    idle_sleep,
                )
                .await?;
                wire_bytes = wire_bytes.saturating_add(n);
                check_wire_budget(wire_bytes)?;
                if n == 0 {
                    return Err(RegistryError::Transport(HttpTransportError {
                        message: format_io_error(
                            url,
                            &std::io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "premature EOF in chunked trailers",
                            ),
                            false,
                            false,
                        ),
                        is_connect: false,
                        is_timeout: false,
                        is_decode: true,
                        is_transient: true,
                    }));
                }
            }
        }

        sink.check_limit(chunk_size)?;

        let mut remaining = usize::try_from(chunk_size).map_err(|_| {
            RegistryError::SizeLimitExceeded {
                limit: sink.max_size,
                actual: chunk_size,
                message: "Chunk exceeds addressable memory".into(),
            }
        })?;
        if pos < buf.len() {
            let take = remaining.min(buf.len() - pos);
            sink.push(&buf[pos..pos + take]).await?;
            pos += take;
            remaining -= take;
        }
        if remaining > 0 {
            buf.clear();
            pos = 0;
            scratch.clear();
            let target_cap = remaining.min(CHUNK_SCRATCH_CAP);
            if scratch.capacity() < target_cap {
                scratch.reserve_exact(target_cap);
            }
            while remaining > 0 {
                scratch.clear();
                let want = match max_wire_bytes {
                    Some(limit) => remaining
                        .min(CHUNK_SCRATCH_CAP)
                        .min(limit.saturating_sub(wire_bytes).saturating_add(1)) as u64,
                    None => remaining.min(CHUNK_SCRATCH_CAP) as u64,
                };
                let mut limited = (&mut *stream).take(want);
                let n = read_buf_with_timeouts(
                    &mut limited,
                    &mut scratch,
                    url,
                    idle_timeout,
                    total_deadline,
                    idle_sleep,
                )
                .await?;
                wire_bytes = wire_bytes.saturating_add(n);
                check_wire_budget(wire_bytes)?;
                if n == 0 {
                    return Err(RegistryError::Transport(HttpTransportError {
                        message: format_io_error(
                            url,
                            &std::io::Error::new(
                                ErrorKind::UnexpectedEof,
                                "premature EOF in chunk data",
                            ),
                            false,
                            false,
                        ),
                        is_connect: false,
                        is_timeout: false,
                        is_decode: true,
                        is_transient: true,
                    }));
                }
                sink.push(&scratch).await?;
                remaining -= n;
            }
        }

        while buf.len().saturating_sub(pos) < 2 {
            if pos > 0 {
                buf.copy_within(pos.., 0);
                buf.truncate(buf.len() - pos);
                pos = 0;
            }
            let read_cap = match max_wire_bytes {
                Some(limit) => limit.saturating_sub(wire_bytes).saturating_add(1).min(4096) as u64,
                None => 4096,
            };
            buf.reserve(read_cap as usize);
            let mut limited = (&mut *stream).take(read_cap);
            let n = read_buf_with_timeouts(
                &mut limited,
                &mut buf,
                url,
                idle_timeout,
                total_deadline,
                idle_sleep,
            )
            .await?;
            wire_bytes = wire_bytes.saturating_add(n);
            check_wire_budget(wire_bytes)?;
            if n == 0 {
                return Err(RegistryError::Transport(HttpTransportError {
                    message: format_io_error(
                        url,
                        &std::io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "premature EOF expecting chunk CRLF",
                        ),
                        false,
                        false,
                    ),
                    is_connect: false,
                    is_timeout: false,
                    is_decode: true,
                    is_transient: true,
                }));
            }
        }
        if &buf[pos..pos + 2] != b"\r\n" {
            return Err(RegistryError::Transport(HttpTransportError {
                message: "Malformed chunk terminator (expected CRLF)".into(),
                is_connect: false,
                is_timeout: false,
                is_decode: true,
                is_transient: false,
            }));
        }
        pos += 2;
    }
}

async fn read_eof_body(
    stream: &mut TcpStream,
    initial_rem: &[u8],
    sink: &mut BodySink<'_>,
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<(), RegistryError> {
    if !initial_rem.is_empty() {
        sink.push(initial_rem).await?;
    }
    let mut scratch = vec![0u8; 64 * 1024];
    loop {
        let n = read_with_timeouts(
            stream,
            &mut scratch,
            url,
            idle_timeout,
            total_deadline,
            idle_sleep,
        )
        .await?;
        if n == 0 {
            return Ok(());
        }
        sink.push(&scratch[..n]).await?;
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_error_body(
    stream: &mut TcpStream,
    initial_rem: &[u8],
    parsed: &ParsedHeaders,
    method: &Method,
    url: &Url,
    idle_timeout: Duration,
    total_deadline: tokio::time::Instant,
    idle_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>,
) -> Result<(Vec<u8>, bool), RegistryError> {
    if *method == Method::HEAD {
        return Ok((Vec::new(), initial_rem.is_empty()));
    }
    if parsed.is_chunked {
        let mut sink = BodySink::new_memory(MAX_ERROR_BODY_BYTES, None, false);
        let clean = read_chunked_body(
            stream,
            initial_rem,
            0,
            &mut sink,
            None,
            url,
            idle_timeout,
            total_deadline,
            idle_sleep,
        )
        .await?;
        return Ok((sink.mem.unwrap_or_default(), clean));
    }
    if let Some(cl) = parsed.content_length {
        if cl > MAX_ERROR_BODY_BYTES as u64 {
            return Ok((Vec::new(), false));
        }
        let mut sink = BodySink::new_memory(MAX_ERROR_BODY_BYTES, Some(cl), false);
        let clean = read_content_length_body(
            stream,
            initial_rem,
            cl,
            &mut sink,
            url,
            idle_timeout,
            total_deadline,
            idle_sleep,
        )
        .await?;
        return Ok((sink.mem.unwrap_or_default(), clean));
    }
    let mut out = initial_rem[..initial_rem.len().min(MAX_ERROR_BODY_BYTES)].to_vec();
    let mut scratch = [0u8; 4096];
    while out.len() < MAX_ERROR_BODY_BYTES {
        let want = (MAX_ERROR_BODY_BYTES - out.len()).min(scratch.len());
        let n = match read_with_timeouts(
            stream,
            &mut scratch[..want],
            url,
            idle_timeout,
            total_deadline,
            idle_sleep,
        )
        .await
        {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok((out, false))
}

fn decompress_http_deflate(raw: &[u8], max_size: usize) -> Result<Vec<u8>, RegistryError> {
    // RFC 9110 §8.4.2 specifies zlib-wrapped DEFLATE (RFC 1950) for HTTP `Content-Encoding: deflate`.
    // Fall back to raw DEFLATE (RFC 1951) only if zlib header/framing decoding fails, never on size-limit errors.
    match decompress_bounded(ZlibDecoder::new(raw), raw.len(), max_size) {
        Ok(bytes) => Ok(bytes),
        Err(err @ RegistryError::SizeLimitExceeded { .. }) => Err(err),
        Err(zlib_err) => {
            decompress_bounded(DeflateDecoder::new(raw), raw.len(), max_size).map_err(|_| zlib_err)
        }
    }
}

fn decompress_bounded<R: Read>(
    decoder: R,
    compressed_len_hint: usize,
    max_size: usize,
) -> Result<Vec<u8>, RegistryError> {
    // JSON packuments typically expand ~4x-6x; pre-size safely within max_size and a 4 MiB cap
    // to eliminate repeated Vec realloc+memcpy rounds while staying bounded against zip bombs.
    let initial_cap = compressed_len_hint
        .saturating_mul(4)
        .min(max_size)
        .min(MAX_DECOMPRESS_PREALLOC);
    let mut out = Vec::with_capacity(initial_cap);
    let mut limited = decoder.take((max_size as u64).saturating_add(1));
    limited.read_to_end(&mut out).map_err(|err| {
        RegistryError::Transport(HttpTransportError {
            message: format!("Failed to decompress HTTP response body: {err}"),
            is_connect: false,
            is_timeout: false,
            is_decode: true,
            is_transient: true,
        })
    })?;
    if out.len() > max_size {
        return Err(RegistryError::SizeLimitExceeded {
            limit: max_size as u64,
            actual: out.len() as u64,
            message: "Decompressed response payload exceeds maximum size".into(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn make_test_params(u: &Url, req_to: Duration) -> Http1RequestParams<'_> {
        Http1RequestParams {
            method: &Method::GET,
            url: u,
            static_headers: b"",
            accept: Some("application/json"),
            accept_gzip: true,
            if_none_match: None,
            auth_header: None,
            collect_cache_metadata: false,
            connect_timeout: Duration::from_secs(2),
            request_timeout: req_to,
            chunk_idle_timeout: Duration::from_secs(2),
            pool_idle_timeout: Duration::from_secs(5),
            max_idle_per_host: 8,
        }
    }

    #[test]
    fn test_format_request_to_stack_boundary_no_panic() {
        for path_len in 380..=490 {
            let path = format!("/{}", "a".repeat(path_len));
            let url = Url::parse(&format!("http://127.0.0.1:4873{path}")).unwrap();
            let params = Http1RequestParams {
                method: &Method::GET,
                url: &url,
                static_headers: b"user-agent: rnpm\r\n",
                accept: Some("application/json"),
                accept_gzip: true,
                if_none_match: Some("\"abc\""),
                auth_header: Some("Bearer tok"),
                collect_cache_metadata: false,
                connect_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
                chunk_idle_timeout: Duration::from_secs(5),
                pool_idle_timeout: Duration::from_secs(5),
                max_idle_per_host: 8,
            };
            let mut stack_req = [0u8; 512];
            let mut expected = Vec::new();
            append_request_bytes(&mut expected, &params, "127.0.0.1", url.path());
            if let Some(stack_slice) =
                format_request_to_stack(&mut stack_req, &params, "127.0.0.1", url.path())
            {
                assert_eq!(stack_slice, expected.as_slice());
            } else {
                assert!(expected.len() > 512);
            }
        }
    }

    #[test]
    fn test_body_sink_check_limit_saturates_without_wrap() {
        let mut sink = BodySink::new_memory(1024, None, false);
        sink.written = 10;
        let err = sink
            .check_limit(u64::MAX)
            .expect_err("u64::MAX must trigger SizeLimitExceeded");
        assert!(matches!(err, RegistryError::SizeLimitExceeded { .. }));
    }

    #[test]
    fn test_parse_headers_rfc9112_smuggling_and_encoding_checks() {
        assert!(parse_headers(b"HTTP/1.1 200 OK\nContent-Length: 0", false).is_err());
        assert!(parse_headers(b"HTTP/1.1 200 OK\r\nBad Name: 1", false).is_err());
        assert!(parse_headers(b"HTTP/1.1 200 OK\r\n: 1", false).is_err());
        assert!(parse_headers(b"HTTP/1.1 200 OK\r\nContent-Length: +10", false).is_err());
        assert!(parse_headers(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5",
            false
        )
        .is_err());

        let dual_ce = parse_headers(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Encoding: gzip\r\nContent-Length: 0",
            false,
        )
        .unwrap();
        assert_eq!(dual_ce.content_encoding, ContentEncoding::Unsupported);

        let double_gzip = parse_headers(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\nContent-Length: 0",
            false,
        )
        .unwrap();
        assert_eq!(double_gzip.content_encoding, ContentEncoding::Unsupported);
    }

    #[test]
    fn test_decompress_bounded_multi_member_gzip_and_limit() {
        let mut combined = Vec::new();
        for part in [b"hello ".as_slice(), b"world".as_slice()] {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(part).unwrap();
            combined.extend_from_slice(&enc.finish().unwrap());
        }
        let ok = decompress_bounded(MultiGzDecoder::new(&combined[..]), combined.len(), 64).unwrap();
        assert_eq!(ok, b"hello world");

        let bomb = decompress_bounded(MultiGzDecoder::new(&combined[..]), combined.len(), 5);
        assert!(matches!(bomb, Err(RegistryError::SizeLimitExceeded { .. })));
    }

    #[tokio::test]
    async fn test_execute_hop_chunked_trailers_leading_ws_and_control_chars() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Valid chunked with trailing OWS before extension
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5 ;ext=1\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            drop(s1);

            // 2. Invalid leading OWS before chunk size
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n 5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            drop(s2);

            // 3. Oversized trailers > 64 KiB must fail, not succeed
            let (mut s3, _) = listener.accept().await.unwrap();
            let _ = s3.read(&mut buf).await.unwrap();
            s3.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n")
                .await
                .unwrap();
            let big_trailer = vec![b'X'; MAX_HEADER_BYTES + 256];
            let _ = s3.write_all(&big_trailer).await;
            drop(s3);

            // 4. Slow response triggers request_timeout on pooled socket without silent reset retry
            let (mut s4, _) = listener.accept().await.unwrap();
            let _ = s4.read(&mut buf).await.unwrap();
            s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = s4.read(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
            drop(s4);

            // 5. Gzipped EOF-delimited 404 body is decompressed completely
            let (mut s5, _) = listener.accept().await.unwrap();
            let _ = s5.read(&mut buf).await.unwrap();
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(b"missing package detail").unwrap();
            let gz = enc.finish().unwrap();
            s5.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Encoding: gzip\r\n\r\n")
                .await
                .unwrap();
            s5.write_all(&gz).await.unwrap();
            drop(s5);
        });

        let pool = Http1Pool::new();
        let url = Url::parse(&format!("http://{addr}/pkg")).unwrap();

        // 1. Valid chunk ext
        let r1 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r1 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, b"hello"),
            _ => panic!("expected Success"),
        }

        // 2. Leading OWS rejected
        let r2 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await;
        assert!(r2.is_err());

        // 3. Oversized trailers rejected
        let r3 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await;
        assert!(r3.is_err());

        // 4. Prime pool then hit request_timeout on pooled socket -> must fail with timeout (no extra connect)
        let r4_prime = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        assert!(matches!(r4_prime, HopOutcome::Success { .. }));
        let r4_timeout = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_millis(80)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await;
        match r4_timeout {
            Err(e) => assert!(e.is_timeout(), "expected timeout error, got {e:?}"),
            Ok(_) => panic!("expected timeout"),
        }

        // 5. Gzipped EOF-delimited 404 body decoded cleanly
        let r5 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r5 {
            HopOutcome::ErrorStatus { status, body, .. } => {
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(body, "missing package detail");
            }
            _ => panic!("expected ErrorStatus"),
        }

        // 6. Control character in accept rejected
        let mut p6 = make_test_params(&url, Duration::from_secs(2));
        p6.accept = Some("application/json\0bad");
        let r6 = execute_hop(&pool, p6, BodyTarget::Metadata { max_size: 4096 }).await;
        assert!(matches!(r6, Err(RegistryError::SecurityViolation(_))));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_singleflight_dns_coalescing_burst_and_invalidation() {
        let pool = Arc::new(Http1Pool::new());
        let url = Url::parse("http://burst.example:4873/pkg").unwrap();
        let expected = SocketAddr::from(([127, 0, 0, 1], 4873));
        let lookup_count = Arc::new(AtomicUsize::new(0));
        let leader_started = Arc::new(Notify::new());
        let release_leader = Arc::new(Notify::new());

        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = Arc::clone(&pool);
            let u = url.clone();
            let count = Arc::clone(&lookup_count);
            let started = Arc::clone(&leader_started);
            let release = Arc::clone(&release_leader);
            handles.push(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                p.resolve_dns_with("burst.example:4873", &u, deadline, || {
                    let count = Arc::clone(&count);
                    let started = Arc::clone(&started);
                    let release = Arc::clone(&release);
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        release.notified().await;
                        Ok(vec![expected])
                    }
                })
                .await
            }));
        }

        leader_started.notified().await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        release_leader.notify_waiters();

        for h in handles {
            let addrs = h.await.unwrap().unwrap();
            assert_eq!(&*addrs, &[expected]);
        }
        assert_eq!(
            lookup_count.load(Ordering::SeqCst),
            1,
            "concurrent misses must coalesce into exactly 1 DNS lookup"
        );

        // Invalidate cache and verify next call performs a fresh lookup.
        pool.invalidate_dns("burst.example:4873");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let refreshed = pool
            .resolve_dns_with("burst.example:4873", &url, deadline, || {
                let count = Arc::clone(&lookup_count);
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![expected])
                }
            })
            .await
            .unwrap();
        assert_eq!(&*refreshed, &[expected]);
        assert_eq!(lookup_count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_singleflight_dns_leader_cancel_and_waiter_deadline_recovery() {
        let pool = Arc::new(Http1Pool::new());
        let url = Url::parse("http://cancel.example:8080/pkg").unwrap();
        let expected = SocketAddr::from(([127, 0, 0, 1], 8080));
        let lookup_count = Arc::new(AtomicUsize::new(0));
        let leader_started = Arc::new(Notify::new());

        // Spawn a leader that hangs indefinitely until aborted.
        let leader_handle = {
            let p = Arc::clone(&pool);
            let u = url.clone();
            let count = Arc::clone(&lookup_count);
            let started = Arc::clone(&leader_started);
            tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                p.resolve_dns_with("cancel.example:8080", &u, deadline, || {
                    let count = Arc::clone(&count);
                    let started = Arc::clone(&started);
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        started.notify_one();
                        std::future::pending::<std::io::Result<Vec<SocketAddr>>>().await
                    }
                })
                .await
            })
        };

        leader_started.notified().await;

        // A waiter with a short deadline must time out on its own without hanging.
        let short_waiter = pool
            .resolve_dns_with(
                "cancel.example:8080",
                &url,
                tokio::time::Instant::now() + Duration::from_millis(30),
                || async move { Ok(vec![expected]) },
            )
            .await;
        assert!(
            short_waiter.as_ref().is_err_and(|e| e.is_timeout()),
            "waiter must respect its own deadline"
        );

        // Spawn 4 waiters that will block on the hung leader, then abort the leader.
        let mut waiters = Vec::new();
        for _ in 0..4 {
            let p = Arc::clone(&pool);
            let u = url.clone();
            let count = Arc::clone(&lookup_count);
            waiters.push(tokio::spawn(async move {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                p.resolve_dns_with("cancel.example:8080", &u, deadline, || {
                    let count = Arc::clone(&count);
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(vec![expected])
                    }
                })
                .await
            }));
        }

        tokio::time::sleep(Duration::from_millis(25)).await;
        leader_handle.abort();
        let _ = leader_handle.await;

        for w in waiters {
            let addrs = w.await.unwrap().unwrap();
            assert_eq!(&*addrs, &[expected]);
        }
        assert_eq!(
            lookup_count.load(Ordering::SeqCst),
            2,
            "aborted leader must wake waiters to elect 1 new leader"
        );

        // Failing leader (transient DNS IO error) must clear inflight so subsequent lookup recovers.
        pool.invalidate_dns("cancel.example:8080");
        let err_res = pool
            .resolve_dns_with(
                "cancel.example:8080",
                &url,
                tokio::time::Instant::now() + Duration::from_secs(1),
                || async move { Err(std::io::Error::other("transient dns glitch")) },
            )
            .await;
        assert!(err_res.is_err());

        let recovered = pool
            .resolve_dns_with(
                "cancel.example:8080",
                &url,
                tokio::time::Instant::now() + Duration::from_secs(1),
                || async move { Ok(vec![expected]) },
            )
            .await
            .unwrap();
        assert_eq!(&*recovered, &[expected]);
    }

    #[tokio::test]
    async fn test_pool_vecdeque_lifo_fifo_eviction_and_stale_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<TcpStream>();
        let accept_task = tokio::spawn(async move {
            while let Ok((srv, _)) = listener.accept().await {
                if tx.send(srv).is_err() {
                    break;
                }
            }
        });

        let pool = Http1Pool::new();
        let key = "pooltest.local:80";

        // 1. LIFO hot reuse order (push_back / pop_back)
        let mut srv_keep = Vec::new();
        let c1 = TcpStream::connect(addr).await.unwrap();
        srv_keep.push(rx.recv().await.unwrap());
        let p1 = c1.local_addr().unwrap();

        let c2 = TcpStream::connect(addr).await.unwrap();
        srv_keep.push(rx.recv().await.unwrap());
        let p2 = c2.local_addr().unwrap();

        let c3 = TcpStream::connect(addr).await.unwrap();
        srv_keep.push(rx.recv().await.unwrap());
        let p3 = c3.local_addr().unwrap();

        pool.checkin(key, c1, 4, Duration::from_secs(30));
        pool.checkin(key, c2, 4, Duration::from_secs(30));
        pool.checkin(key, c3, 4, Duration::from_secs(30));

        let out3 = pool.checkout(key, Duration::from_secs(30)).unwrap();
        let out2 = pool.checkout(key, Duration::from_secs(30)).unwrap();
        let out1 = pool.checkout(key, Duration::from_secs(30)).unwrap();
        assert_eq!(out3.local_addr().unwrap(), p3);
        assert_eq!(out2.local_addr().unwrap(), p2);
        assert_eq!(out1.local_addr().unwrap(), p1);
        assert!(pool.checkout(key, Duration::from_secs(30)).is_none());

        // 2. FIFO oldest-idle eviction on per-host cap (max_idle_per_host = 2)
        pool.checkin(key, out1, 2, Duration::from_secs(30));
        pool.checkin(key, out2, 2, Duration::from_secs(30));
        pool.checkin(key, out3, 2, Duration::from_secs(30));

        let kept_a = pool.checkout(key, Duration::from_secs(30)).unwrap();
        let kept_b = pool.checkout(key, Duration::from_secs(30)).unwrap();
        assert_eq!(kept_a.local_addr().unwrap(), p3);
        assert_eq!(kept_b.local_addr().unwrap(), p2);
        assert!(pool.checkout(key, Duration::from_secs(30)).is_none());
        drop(kept_a);
        drop(kept_b);
        srv_keep.clear();

        // 3. Stale/closed idle socket eviction during checkout liveness probe
        let c_good = TcpStream::connect(addr).await.unwrap();
        let srv_good = rx.recv().await.unwrap();
        let p_good = c_good.local_addr().unwrap();

        let c_closed = TcpStream::connect(addr).await.unwrap();
        let srv_closed = rx.recv().await.unwrap();

        pool.checkin(key, c_good, 4, Duration::from_secs(30));
        pool.checkin(key, c_closed, 4, Duration::from_secs(30));
        drop(srv_closed);

        // Wait past HOT_CHECKOUT_PROBE_AGE so checkout probes the top socket and discards it.
        tokio::time::sleep(HOT_CHECKOUT_PROBE_AGE + Duration::from_millis(35)).await;
        let reused = pool.checkout(key, Duration::from_secs(30)).unwrap();
        assert_eq!(
            reused.local_addr().unwrap(),
            p_good,
            "closed LIFO socket must be evicted and healthy socket returned"
        );
        drop(reused);
        drop(srv_good);

        // 4. Shard-wide MAX_SHARD_IDLE_CONNS cap evicts oldest sockets in FIFO order
        let mut cap_srvs = Vec::new();
        let mut ports = Vec::new();
        for _ in 0..(MAX_SHARD_IDLE_CONNS + 4) {
            let c = TcpStream::connect(addr).await.unwrap();
            cap_srvs.push(rx.recv().await.unwrap());
            ports.push(c.local_addr().unwrap());
            pool.checkin(key, c, MAX_SHARD_IDLE_CONNS + 10, Duration::from_secs(30));
        }
        let mut drained_ports = Vec::new();
        while let Some(s) = pool.checkout(key, Duration::from_secs(30)) {
            drained_ports.push(s.local_addr().unwrap());
        }
        assert_eq!(drained_ports.len(), MAX_SHARD_IDLE_CONNS);
        // Oldest 4 ports must have been evicted; newest MAX_SHARD_IDLE_CONNS remain in LIFO order.
        let mut expected_ports = ports[4..].to_vec();
        expected_ports.reverse();
        assert_eq!(drained_ports, expected_ports);

        accept_task.abort();
    }

    #[tokio::test]
    async fn test_chunked_transfer_encoding_edge_cases() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let big_chunk_payload = vec![b'A'; 70 * 1024];
        let big_chunk_expected = [b"start-".as_slice(), &big_chunk_payload, b"-end"].concat();

        let server_payload = big_chunk_payload.clone();
        let server = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];

            // 1. Multi-chunk including >64 KiB chunk (exercises scratch buffer reuse) + keep-alive
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            s1.write_all(b"6\r\nstart-\r\n").await.unwrap();
            s1.write_all(format!("{:x}\r\n", server_payload.len()).as_bytes())
                .await
                .unwrap();
            s1.write_all(&server_payload).await.unwrap();
            s1.write_all(b"\r\n4\r\n-end\r\n0\r\n\r\n").await.unwrap();

            // 2. Tiny 1-byte chunks reused on the SAME keep-alive socket
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            for &b in b"tiny-chunk-stream" {
                s1.write_all(&[b'1', b'\r', b'\n', b, b'\r', b'\n'])
                    .await
                    .unwrap();
            }
            s1.write_all(b"0\r\n\r\n").await.unwrap();

            // 3. Chunk extensions + trailers on the SAME keep-alive socket
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5;foo=bar;baz=\"qux\"\r\nhello\r\n\
                  6 ;ext=2\r\n world\r\n\
                  0;final=1\r\nX-Trailer-A: alpha\r\nX-Trailer-B: beta\r\n\r\n",
            )
            .await
            .unwrap();

            // 4. Truncated chunk body (EOF mid-chunk) -> error
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n1234")
                .await
                .unwrap();
            drop(s1);

            // 5. Over-limit chunk rejected with SizeLimitExceeded
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = s2.read(&mut req_buf).await.unwrap();
            s2.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            drop(s2);
        });

        let pool = Http1Pool::new();
        let url = Url::parse(&format!("http://{addr}/chunked")).unwrap();

        // 1. Multi-chunk >64 KiB
        let r1 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata {
                max_size: 128 * 1024,
            },
        )
        .await
        .unwrap();
        match r1 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, big_chunk_expected),
            _ => panic!("expected Success for multi-chunk"),
        }

        // 2. Tiny 1-byte chunks
        let r2 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r2 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, b"tiny-chunk-stream"),
            _ => panic!("expected Success for 1-byte chunks"),
        }

        // 3. Extensions + trailers
        let r3 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r3 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, b"hello world"),
            _ => panic!("expected Success for extensions/trailers"),
        }

        // 4. Truncated body
        let r4 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await;
        assert!(r4.is_err(), "truncated chunked body must fail");

        // 5. Over-limit body rejection
        let r5 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 16 },
        )
        .await;
        assert!(
            matches!(r5, Err(RegistryError::SizeLimitExceeded { .. })),
            "over-limit chunked body must return SizeLimitExceeded"
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_redirect_3xx_small_body_drain_reuse_vs_oversized_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let srv_accepts = Arc::clone(&accept_count);

        let server = tokio::spawn(async move {
            let mut req_buf = [0u8; 1024];

            // Connection 1: serves 302 (small Content-Length) -> 301 (small chunked) -> 200 OK
            // all over ONE keep-alive connection.
            let (mut s1, _) = listener.accept().await.unwrap();
            srv_accepts.fetch_add(1, Ordering::SeqCst);

            // Req 1: 302 with 256-byte Content-Length body
            let _ = s1.read(&mut req_buf).await.unwrap();
            let small_body = vec![b'r'; 256];
            s1.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /step2\r\nContent-Length: 256\r\n\r\n",
            )
            .await
            .unwrap();
            s1.write_all(&small_body).await.unwrap();

            // Req 2: 301 with small chunked body
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 301 Moved Permanently\r\nLocation: /final\r\nTransfer-Encoding: chunked\r\n\r\n\
                  6\r\nmoved!\r\n5\r\n here\r\n0\r\n\r\n",
            )
            .await
            .unwrap();

            // Req 3: 200 OK on the same reused connection
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                .await
                .unwrap();

            // Req 4: 302 with oversized Content-Length (> 16 KiB) whose body is never sent;
            // client must return Redirect immediately and drop the socket without hanging.
            let _ = s1.read(&mut req_buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /after-big-cl\r\nContent-Length: 65536\r\n\r\n",
            )
            .await
            .unwrap();
            // Keep s1 alive briefly; client must NOT wait for 65536 bytes.

            // Connection 2: client must open a fresh connection after oversized CL redirect.
            let (mut s2, _) = listener.accept().await.unwrap();
            srv_accepts.fetch_add(1, Ordering::SeqCst);
            let _ = s2.read(&mut req_buf).await.unwrap();
            // Send 302 with oversized chunked body (> 16 KiB)
            s2.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /after-big-chunked\r\nTransfer-Encoding: chunked\r\n\r\n5000\r\n",
            )
            .await
            .unwrap();

            // Connection 3: 302 with small Content-Length: 128 whose body stalls (never sent);
            // client must bound drain wait (~250ms) instead of hanging for request_timeout (5s).
            let (mut s3, _) = listener.accept().await.unwrap();
            srv_accepts.fetch_add(1, Ordering::SeqCst);
            let _ = s3.read(&mut req_buf).await.unwrap();
            s3.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: /after-stalled-drain\r\nContent-Length: 128\r\n\r\n",
            )
            .await
            .unwrap();

            // Connection 4: client must open a fresh connection after stalled 3xx drain.
            let (mut s4, _) = listener.accept().await.unwrap();
            srv_accepts.fetch_add(1, Ordering::SeqCst);
            let _ = s4.read(&mut req_buf).await.unwrap();
            s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();

            drop(s1);
            drop(s2);
            drop(s3);
            drop(s4);
        });

        let pool = Http1Pool::new();
        let url = Url::parse(&format!("http://{addr}/start")).unwrap();

        // 1. Small Content-Length 302 -> drained & socket returned to pool
        let r1 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r1 {
            HopOutcome::Redirect { status, location } => {
                assert_eq!(status, StatusCode::FOUND);
                assert_eq!(location, Some(Ok("/step2".into())));
            }
            _ => panic!("expected Redirect for r1"),
        }

        // 2. Small chunked 301 -> reuses connection 1, drains body & returns socket to pool
        let r2 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r2 {
            HopOutcome::Redirect { status, location } => {
                assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
                assert_eq!(location, Some(Ok("/final".into())));
            }
            _ => panic!("expected Redirect for r2"),
        }

        // 3. Follow-up 200 OK -> still reuses connection 1 (accept_count == 1)
        let r3 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r3 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, b"done"),
            _ => panic!("expected Success for r3"),
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "small CL and chunked 3xx redirects must reuse the same TCP connection"
        );

        // 4. Oversized Content-Length 302 -> returns Redirect without hanging & drops socket
        let r4 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r4 {
            HopOutcome::Redirect { status, location } => {
                assert_eq!(status, StatusCode::FOUND);
                assert_eq!(location, Some(Ok("/after-big-cl".into())));
            }
            _ => panic!("expected Redirect for oversized CL"),
        }

        // 5. Oversized chunked 302 -> opens connection 2, returns Redirect without hanging & drops socket
        let r5 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r5 {
            HopOutcome::Redirect { status, location } => {
                assert_eq!(status, StatusCode::FOUND);
                assert_eq!(location, Some(Ok("/after-big-chunked".into())));
            }
            _ => panic!("expected Redirect for oversized chunked"),
        }

        // 6. Stalled small Content-Length 302 -> bounded drain timeout (~250ms), must NOT wait 5s!
        let t_stall = Instant::now();
        let r6 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(5)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        let stall_elapsed = t_stall.elapsed();
        match r6 {
            HopOutcome::Redirect { status, location } => {
                assert_eq!(status, StatusCode::FOUND);
                assert_eq!(location, Some(Ok("/after-stalled-drain".into())));
            }
            _ => panic!("expected Redirect for stalled small CL"),
        }
        assert!(
            stall_elapsed < Duration::from_secs(2),
            "stalled small 3xx drain must not block for request_timeout (took {stall_elapsed:?})"
        );

        // 7. Final 200 OK -> opens connection 4 and succeeds cleanly
        let r7 = execute_hop(
            &pool,
            make_test_params(&url, Duration::from_secs(2)),
            BodyTarget::Metadata { max_size: 4096 },
        )
        .await
        .unwrap();
        match r7 {
            HopOutcome::Success {
                payload: BodyPayload::Bytes { bytes, .. },
                ..
            } => assert_eq!(bytes, b"ok"),
            _ => panic!("expected Success for r7"),
        }
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            4,
            "oversized or stalled 3xx redirects must not return dirty sockets to the pool"
        );

        server.await.unwrap();
    }

    fn bench_pct_ms(sorted_us: &[u128], p: f64) -> f64 {
        if sorted_us.is_empty() {
            return 0.0;
        }
        let idx = ((sorted_us.len() - 1) as f64 * p).round() as usize;
        sorted_us[idx] as f64 / 1000.0
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore]
    async fn bench_http1_pool_stage6_direct() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut chunked_wire = Vec::with_capacity(140 * 1024);
        let chunk_block = vec![b'z'; 4096];
        for _ in 0..32 {
            write!(&mut chunked_wire, "{:x}\r\n", chunk_block.len()).unwrap();
            chunked_wire.extend_from_slice(&chunk_block);
            chunked_wire.extend_from_slice(b"\r\n");
        }
        chunked_wire.extend_from_slice(b"0\r\n\r\n");
        let chunked_wire = Arc::new(chunked_wire);

        let accept_count = Arc::new(AtomicUsize::new(0));
        let srv_accepts = Arc::clone(&accept_count);

        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                srv_accepts.fetch_add(1, Ordering::Relaxed);
                let _ = stream.set_nodelay(true);
                let cw = Arc::clone(&chunked_wire);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut filled = 0usize;
                    loop {
                        let header_end = loop {
                            if let Some(pos) =
                                buf[..filled].windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                break pos + 4;
                            }
                            if filled == buf.len() {
                                buf.resize(buf.len() * 2, 0);
                            }
                            match stream.read(&mut buf[filled..]).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => filled += n,
                            }
                        };
                        let (is_chunked, is_redir) = {
                            let req_line = std::str::from_utf8(&buf[..header_end])
                                .unwrap_or("")
                                .lines()
                                .next()
                                .unwrap_or("");
                            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                            (path.starts_with("/chunked"), path.starts_with("/redir"))
                        };
                        let rem = filled - header_end;
                        if rem > 0 {
                            buf.copy_within(header_end..filled, 0);
                        }
                        filled = rem;

                        if is_chunked {
                            let hdr = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
                            if stream.write_all(hdr).await.is_err()
                                || stream.write_all(&cw).await.is_err()
                            {
                                return;
                            }
                        } else if is_redir {
                            let hdr = b"HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 256\r\n\r\n";
                            let body = [b'r'; 256];
                            if stream.write_all(hdr).await.is_err()
                                || stream.write_all(&body).await.is_err()
                            {
                                return;
                            }
                        } else {
                            let hdr = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
                            if stream.write_all(hdr).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });

        // 1. Cold DNS + 120 concurrent requests via localhost (20 rounds)
        let localhost_url = Url::parse(&format!("http://localhost:{}/ok", addr.port())).unwrap();
        let mut dns_burst_us = Vec::with_capacity(20);
        let mut dns_req_us = Vec::with_capacity(20 * 120);
        for _ in 0..20 {
            let pool = Arc::new(Http1Pool::new());
            let t_b = Instant::now();
            let mut js = tokio::task::JoinSet::new();
            for _ in 0..120 {
                let p = Arc::clone(&pool);
                let u = localhost_url.clone();
                js.spawn(async move {
                    let t0 = Instant::now();
                    let mut params = make_test_params(&u, Duration::from_secs(5));
                    params.max_idle_per_host = 64;
                    let res = execute_hop(&p, params, BodyTarget::Metadata { max_size: 4096 })
                        .await
                        .unwrap();
                    assert!(matches!(res, HopOutcome::Success { .. }));
                    t0.elapsed().as_micros()
                });
            }
            while let Some(r) = js.join_next().await {
                dns_req_us.push(r.unwrap());
            }
            dns_burst_us.push(t_b.elapsed().as_micros());
        }
        dns_burst_us.sort_unstable();
        dns_req_us.sort_unstable();

        // 2. Chunked 128 KiB (32x4KiB chunks) x 200 concurrent requests (6 rounds, pooled)
        let pool = Arc::new(Http1Pool::new());
        let chunk_url = Url::parse(&format!("http://{addr}/chunked")).unwrap();
        let ok_url = Url::parse(&format!("http://{addr}/ok")).unwrap();
        // Warm 64 connections in pool
        {
            let mut js = tokio::task::JoinSet::new();
            for _ in 0..64 {
                let p = Arc::clone(&pool);
                let u = ok_url.clone();
                js.spawn(async move {
                    let mut params = make_test_params(&u, Duration::from_secs(5));
                    params.max_idle_per_host = 64;
                    let _ = execute_hop(&p, params, BodyTarget::Metadata { max_size: 4096 }).await;
                });
            }
            while js.join_next().await.is_some() {}
        }

        let mut chunk_burst_us = Vec::with_capacity(6);
        let mut chunk_req_us = Vec::with_capacity(6 * 200);
        for _ in 0..6 {
            let t_b = Instant::now();
            let mut js = tokio::task::JoinSet::new();
            for _ in 0..200 {
                let p = Arc::clone(&pool);
                let u = chunk_url.clone();
                js.spawn(async move {
                    let t0 = Instant::now();
                    let mut params = make_test_params(&u, Duration::from_secs(5));
                    params.max_idle_per_host = 64;
                    let res =
                        execute_hop(&p, params, BodyTarget::Metadata { max_size: 256 * 1024 })
                            .await
                            .unwrap();
                    match res {
                        HopOutcome::Success {
                            payload: BodyPayload::Bytes { bytes, .. },
                            ..
                        } => assert_eq!(bytes.len(), 128 * 1024),
                        _ => panic!("expected Success"),
                    }
                    t0.elapsed().as_micros()
                });
            }
            while let Some(r) = js.join_next().await {
                chunk_req_us.push(r.unwrap());
            }
            chunk_burst_us.push(t_b.elapsed().as_micros());
        }
        chunk_burst_us.sort_unstable();
        chunk_req_us.sort_unstable();

        // 3. 302 redirect (256-byte body) x 150 concurrent requests across 3 rounds
        let redir_url = Url::parse(&format!("http://{addr}/redir")).unwrap();
        let accepts_before_redir = accept_count.load(Ordering::Relaxed);
        let mut redir_burst_us = Vec::with_capacity(3);
        let mut redir_req_us = Vec::with_capacity(3 * 150);
        for _ in 0..3 {
            let t_b = Instant::now();
            let mut js = tokio::task::JoinSet::new();
            for _ in 0..150 {
                let p = Arc::clone(&pool);
                let u = redir_url.clone();
                js.spawn(async move {
                    let t0 = Instant::now();
                    let mut params = make_test_params(&u, Duration::from_secs(5));
                    params.max_idle_per_host = 64;
                    let res = execute_hop(&p, params, BodyTarget::Metadata { max_size: 4096 })
                        .await
                        .unwrap();
                    assert!(matches!(res, HopOutcome::Redirect { .. }));
                    t0.elapsed().as_micros()
                });
            }
            while let Some(r) = js.join_next().await {
                redir_req_us.push(r.unwrap());
            }
            redir_burst_us.push(t_b.elapsed().as_micros());
        }
        let accepts_after_redir = accept_count.load(Ordering::Relaxed);
        redir_burst_us.sort_unstable();
        redir_req_us.sort_unstable();

        // 4. Pure pool shard checkin/checkout churn under shard-wide cap (MAX_SHARD_IDLE_CONNS=64)
        let mut churn_sockets = Vec::with_capacity(320);
        for _ in 0..320 {
            churn_sockets.push(TcpStream::connect(addr).await.unwrap());
        }
        let mut shard_keys = Vec::with_capacity(320);
        let anchor_shard = pool.shard_for("shard-host-0:80");
        for i in 0..20_000 {
            let k = format!("shard-host-{i}:80");
            if std::ptr::eq(pool.shard_for(&k), anchor_shard) {
                shard_keys.push(k);
                if shard_keys.len() == 320 {
                    break;
                }
            }
        }
        let churn_pool = Http1Pool::new();
        for (idx, s) in churn_sockets.drain(..64).enumerate() {
            churn_pool.checkin(&shard_keys[idx], s, 4, Duration::from_secs(30));
        }
        let t_churn = Instant::now();
        for (offset, s) in churn_sockets.drain(..).enumerate() {
            let new_idx = 64 + offset;
            // Every checkin runs with total_idle == 64 and triggers shard-wide eviction.
            churn_pool.checkin(&shard_keys[new_idx], s, 4, Duration::from_secs(30));
        }
        let churn_elapsed = t_churn.elapsed();

        println!("\n[bench_http1_pool_stage6_direct]");
        println!(
            "cold_dns_120_burst (20x): burst p50={:.2} ms p99={:.2} ms | req p50={:.2} ms p99={:.2} ms",
            bench_pct_ms(&dns_burst_us, 0.50),
            bench_pct_ms(&dns_burst_us, 0.99),
            bench_pct_ms(&dns_req_us, 0.50),
            bench_pct_ms(&dns_req_us, 0.99),
        );
        println!(
            "chunked_128k_200_burst (6x): burst p50={:.2} ms p99={:.2} ms | req p50={:.2} ms p99={:.2} ms",
            bench_pct_ms(&chunk_burst_us, 0.50),
            bench_pct_ms(&chunk_burst_us, 0.99),
            bench_pct_ms(&chunk_req_us, 0.50),
            bench_pct_ms(&chunk_req_us, 0.99),
        );
        println!(
            "redirect_302_150_burst (3x): burst p50={:.2} ms p99={:.2} ms | req p50={:.2} ms p99={:.2} ms | new_accepts={}",
            bench_pct_ms(&redir_burst_us, 0.50),
            bench_pct_ms(&redir_burst_us, 0.99),
            bench_pct_ms(&redir_req_us, 0.50),
            bench_pct_ms(&redir_req_us, 0.99),
            accepts_after_redir - accepts_before_redir,
        );
        println!(
            "same_shard_checkin_checkout_churn (10x64): {:.2} ms",
            churn_elapsed.as_secs_f64() * 1000.0
        );

        server.abort();
    }
}
