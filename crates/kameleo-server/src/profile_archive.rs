//! Symmetric size limits for profile export (`GET /api/profiles/{id}/export`) and import
//! (`POST /api/profiles/import`): every archive the engine hands out as a successful export must
//! be accepted again by import, and import must not need redundant in-memory copies of the body.

use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use futures_util::StreamExt;

const MIB: u64 = 1024 * 1024;

/// Maximum `/api/profiles/import` request body, and maximum archive size `export` will return.
pub const PROFILE_ARCHIVE_MAX_BYTES: u64 = 1024 * MIB;

/// The limits enforced by `kameleo_core::store::ProfileStore::import_profile_zip_bytes` (single source of
/// truth in kameleo-core). Export refuses archives that import would reject.
pub const IMPORT_MAX_ENTRIES: usize = kameleo_core::store::IMPORT_MAX_ENTRIES;
pub const IMPORT_MAX_UNCOMPRESSED_BYTES: u64 = kameleo_core::store::IMPORT_MAX_TOTAL_UNCOMPRESSED;
pub const IMPORT_MAX_PROFILE_JSON_BYTES: u64 = kameleo_core::store::IMPORT_MAX_PROFILE_JSON_BYTES;

const SHRINK_HINT: &str = "Clear large site data in this profile (for example IndexedDB, Local Storage, File System or Service Worker storage of heavy web apps) and export again.";

fn mib(n: u64) -> String {
    format!("{:.1}", n as f64 / MIB as f64)
}

/// Verifies an exported archive against the import limits.
/// `Err((413, msg))` when it is too large to be re-imported, `Err((500, msg))` when unreadable.
pub fn check_export_reimportable(archive: &[u8]) -> Result<(), (StatusCode, String)> {
    let too_large = |msg: String| Err((StatusCode::PAYLOAD_TOO_LARGE, format!("{msg} {SHRINK_HINT}")));
    check_archive_len(archive.len() as u64)?;
    let mut za = zip::ZipArchive::new(std::io::Cursor::new(archive)).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Exported profile archive is unreadable: {e}"),
        )
    })?;
    if za.len() > IMPORT_MAX_ENTRIES {
        return too_large(format!(
            "Profile export contains {} files, which exceeds the import limit of {IMPORT_MAX_ENTRIES} files, so the backup could not be imported again.",
            za.len()
        ));
    }
    let mut total_uncompressed: u64 = 0;
    for i in 0..za.len() {
        let f = za.by_index_raw(i).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Exported profile archive is unreadable: {e}"),
            )
        })?;
        if f.is_dir() {
            continue;
        }
        if f.name() == "profile.json" {
            if f.size() > IMPORT_MAX_PROFILE_JSON_BYTES {
                return too_large(format!(
                    "profile.json is {} MiB, which exceeds the {} MiB import limit.",
                    mib(f.size()),
                    IMPORT_MAX_PROFILE_JSON_BYTES / MIB
                ));
            }
            continue;
        }
        total_uncompressed = total_uncompressed.saturating_add(f.size());
    }
    if total_uncompressed > IMPORT_MAX_UNCOMPRESSED_BYTES {
        return too_large(format!(
            "Profile data is {} MiB uncompressed, which exceeds the {} MiB import limit, so the backup could not be imported again.",
            mib(total_uncompressed),
            IMPORT_MAX_UNCOMPRESSED_BYTES / MIB
        ));
    }
    Ok(())
}

/// Pre-flight version of [`check_export_reimportable`] from the store's file-metadata estimate
/// (`entries` incl. profile.json, `total_uncompressed` excl. profile.json): refuses an export that
/// could never be re-imported BEFORE any file is read into memory.
pub fn check_export_estimate(entries: usize, total_uncompressed: u64) -> Result<(), (StatusCode, String)> {
    let too_large = |msg: String| Err((StatusCode::PAYLOAD_TOO_LARGE, format!("{msg} {SHRINK_HINT}")));
    if entries > IMPORT_MAX_ENTRIES {
        return too_large(format!(
            "Profile export contains {entries} files, which exceeds the import limit of {IMPORT_MAX_ENTRIES} files, so the backup could not be imported again."
        ));
    }
    if total_uncompressed > IMPORT_MAX_UNCOMPRESSED_BYTES {
        return too_large(format!(
            "Profile data is {} MiB uncompressed, which exceeds the {} MiB import limit, so the backup could not be imported again.",
            mib(total_uncompressed),
            IMPORT_MAX_UNCOMPRESSED_BYTES / MIB
        ));
    }
    Ok(())
}

#[cfg(test)]
mod export_estimate_tests {
    use super::*;

    #[test]
    fn estimate_limits_match_the_import_limits() {
        assert!(check_export_estimate(IMPORT_MAX_ENTRIES, IMPORT_MAX_UNCOMPRESSED_BYTES).is_ok());
        let (code, msg) = check_export_estimate(IMPORT_MAX_ENTRIES + 1, 0).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(msg.contains("20001 files"), "{msg}");
        let (code, msg) = check_export_estimate(10, IMPORT_MAX_UNCOMPRESSED_BYTES + 1).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(msg.contains("512 MiB import limit"), "{msg}");
    }
}

fn check_archive_len(len: u64) -> Result<(), (StatusCode, String)> {
    if len > PROFILE_ARCHIVE_MAX_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Profile export is {} MiB, which exceeds the {} MiB import limit, so the backup could not be imported again. {SHRINK_HINT}",
                mib(len),
                PROFILE_ARCHIVE_MAX_BYTES / MIB
            ),
        ));
    }
    Ok(())
}

fn too_large_body(limit: u64) -> Response {
    crate::json_err(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!(
            "Profile archive exceeds the {} MiB import limit",
            limit / MIB
        ),
    )
}

/// Reads a request body into ONE contiguous buffer, enforcing `limit` (413) both from
/// `Content-Length` (before reading anything) and while streaming, with the default idle / total
/// timeouts and no shared memory budget. See [`read_body_with`].
pub async fn read_body_capped(headers: &HeaderMap, body: Body, limit: u64) -> Result<Vec<u8>, Response> {
    let opts = BodyReadOptions {
        limit,
        idle: BODY_IDLE_TIMEOUT,
        total: BODY_TOTAL_TIMEOUT,
        budget: None,
        budget_wait: IMPORT_BUDGET_WAIT,
    };
    read_body_with(headers, body, &opts).await.map(|b| b.data)
}

/// Limits for [`read_body_with`].
pub struct BodyReadOptions {
    /// Maximum body size (413 beyond it).
    pub limit: u64,
    /// Max time without any data (408).
    pub idle: Duration,
    /// Max time for the whole body (408), so a trickling client cannot hold its buffer forever.
    pub total: Duration,
    /// Shared byte budget the buffer's capacity is charged against as it grows (503 + Retry-After
    /// when it stays exhausted for `budget_wait`).
    pub budget: Option<&'static tokio::sync::Semaphore>,
    /// Max wait for budget held by other uploads (normally [`IMPORT_BUDGET_WAIT`]).
    pub budget_wait: Duration,
}

/// Bytes charged against a [`BodyReadOptions::budget`]; returned to it when dropped.
pub struct BudgetCharge {
    budget: Option<&'static tokio::sync::Semaphore>,
    bytes: usize,
}

impl Drop for BudgetCharge {
    fn drop(&mut self) {
        if let (Some(b), true) = (self.budget, self.bytes > 0) {
            b.add_permits(self.bytes);
        }
    }
}

/// A fully received body plus the budget charge for its buffer (keep both alive while the data is used).
pub struct ReceivedBody {
    pub data: Vec<u8>,
    /// Held only for its `Drop` (returns the bytes to the budget).
    #[allow(dead_code)]
    pub charge: BudgetCharge,
}

/// Smallest capacity step while a body is buffered (nothing is reserved before data arrives).
pub const BODY_MIN_GROWTH: usize = 64 * 1024;
/// A body that sends nothing for this long is abandoned (408) and its buffer freed.
pub const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// A body that is not complete after this long is abandoned (408), however steadily it trickles.
pub const BODY_TOTAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Bytes of profile-archive upload buffers held at once across all imports (two full-size archives).
/// Charged as each buffer really grows, never for a merely declared `Content-Length`.
pub const IMPORT_BODY_BUFFER_BUDGET: usize = 2 * PROFILE_ARCHIVE_MAX_BYTES as usize;
/// How long an upload waits for buffer budget held by other uploads before it gets 503 + Retry-After.
pub const IMPORT_BUDGET_WAIT: Duration = Duration::from_secs(30);
/// Archives unpacked into profiles at the same time. Only this processing step holds a slot; the
/// upload itself never does, so slow or stalled uploads cannot block other imports.
pub const MAX_CONCURRENT_ARCHIVE_IMPORTS: usize = 2;
/// How long a fully received archive waits for a processing slot before 503 + Retry-After.
pub const IMPORT_SLOT_WAIT: Duration = Duration::from_secs(120);
/// `Retry-After` (seconds) sent with the 503 answers above.
pub const IMPORT_RETRY_AFTER_SECS: u64 = 5;

/// Process-wide processing gate for [`MAX_CONCURRENT_ARCHIVE_IMPORTS`].
pub fn archive_import_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_ARCHIVE_IMPORTS))
}

/// Process-wide [`IMPORT_BODY_BUFFER_BUDGET`] (permits are bytes).
pub fn import_body_budget() -> &'static tokio::sync::Semaphore {
    static BUDGET: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| tokio::sync::Semaphore::new(IMPORT_BODY_BUFFER_BUDGET))
}

/// 503 with `Retry-After` for a temporarily saturated import path.
pub fn import_busy(msg: &str) -> Response {
    let mut r = crate::json_err(StatusCode::SERVICE_UNAVAILABLE, msg);
    r.headers_mut().insert(header::RETRY_AFTER, header::HeaderValue::from(IMPORT_RETRY_AFTER_SECS));
    r
}

/// Read `POST /api/profiles/import`'s body: 1 GiB cap, idle + total timeouts, shared buffer budget.
pub async fn read_import_body(headers: &HeaderMap, body: Body) -> Result<ReceivedBody, Response> {
    let opts = BodyReadOptions {
        limit: PROFILE_ARCHIVE_MAX_BYTES,
        idle: BODY_IDLE_TIMEOUT,
        total: BODY_TOTAL_TIMEOUT,
        budget: Some(import_body_budget()),
        budget_wait: IMPORT_BUDGET_WAIT,
    };
    read_body_with(headers, body, &opts).await
}

/// Reads a request body into ONE contiguous buffer (peak memory ~1x the body, unlike the `Bytes`
/// extractor's collect-then-copy):
/// - `limit` is enforced from `Content-Length` before reading anything and while streaming (413);
/// - nothing is reserved for a declared length before data arrives: capacity grows with the data
///   (geometrically, never beyond the declared length), with fallible allocation (503 on OOM);
/// - every capacity increase is charged against `budget` first (bounded wait, then 503);
/// - no data for `idle`, or no complete body within `total`, abandons the upload (408) and frees it.
pub async fn read_body_with(headers: &HeaderMap, body: Body, opts: &BodyReadOptions) -> Result<ReceivedBody, Response> {
    let limit = opts.limit;
    let declared = match headers.get(header::CONTENT_LENGTH) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(|s| s.trim().parse::<u64>().ok()) {
            Some(n) => Some(n),
            None => {
                return Err(crate::json_err(StatusCode::BAD_REQUEST, "Invalid Content-Length header"));
            }
        },
    };
    if let Some(n) = declared {
        if n > limit {
            return Err(too_large_body(limit));
        }
    }
    let out_of_memory = || {
        crate::json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Not enough memory to buffer the profile archive; close other applications and retry",
        )
    };
    let started = tokio::time::Instant::now();
    let deadline = started + opts.total;
    let mut charge = BudgetCharge { budget: opts.budget, bytes: 0 };
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = body.into_data_stream();
    loop {
        let idle_deadline = (tokio::time::Instant::now() + opts.idle).min(deadline);
        let next = match tokio::time::timeout_at(idle_deadline, stream.next()).await {
            Ok(n) => n,
            Err(_) => {
                let msg = if tokio::time::Instant::now() >= deadline {
                    format!("Request body not completed within {} s", opts.total.as_secs())
                } else {
                    format!("Request body stalled: no data for {} s", opts.idle.as_secs())
                };
                return Err(crate::json_err(StatusCode::REQUEST_TIMEOUT, msg));
            }
        };
        let Some(chunk) = next else { break };
        let chunk = chunk.map_err(|e| {
            crate::json_err(StatusCode::BAD_REQUEST, format!("Failed to read request body: {e}"))
        })?;
        let need = buf.len() as u64 + chunk.len() as u64;
        if need > limit {
            return Err(too_large_body(limit));
        }
        let need = need as usize;
        if need > buf.capacity() {
            let mut target = need.max(buf.capacity().saturating_mul(2)).max(BODY_MIN_GROWTH);
            if let Some(n) = declared.filter(|n| need as u64 <= *n) {
                target = target.min(n as usize);
            }
            let target = target.min(limit as usize).max(need);
            let grow = target - buf.capacity();
            if let Some(budget) = opts.budget {
                let wait = tokio::time::Instant::now() + opts.budget_wait;
                let permits = u32::try_from(grow).map_err(|_| out_of_memory())?;
                match tokio::time::timeout_at(wait.min(deadline), budget.acquire_many(permits)).await {
                    Ok(Ok(p)) => {
                        p.forget();
                        charge.bytes += grow;
                    }
                    Ok(Err(_)) => return Err(out_of_memory()),
                    Err(_) => {
                        return Err(import_busy(
                            "Too many profile archives are being uploaded at the same time; retry in a moment",
                        ))
                    }
                }
            }
            buf.try_reserve_exact(target - buf.len()).map_err(|_| out_of_memory())?;
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(ReceivedBody { data: buf, charge })
}

#[cfg(test)]
mod body_reserve_tests {
    use super::*;

    fn headers_with_len(n: u64) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, n.to_string().parse().unwrap());
        h
    }

    /// A declared 1 GiB body that never sends data does not pin 1 GiB: the buffer is capped at the
    /// initial reservation and grows only with real data.
    #[tokio::test]
    async fn declared_length_is_not_reserved_up_front() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        let body = Body::from_stream(tokio_stream_from(rx));
        let h = headers_with_len(1 << 30);
        let reader = tokio::spawn(async move { read_body_capped(&h, body, 1 << 30).await });
        tx.send(Ok(axum::body::Bytes::from(vec![7u8; 1000]))).await.unwrap();
        drop(tx);
        let got = reader.await.unwrap().unwrap_or_else(|_| panic!("body must be read"));
        assert_eq!(got.len(), 1000);
        assert!(got.capacity() <= BODY_MIN_GROWTH, "capacity {}", got.capacity());
    }

    fn leaked_budget(bytes: usize) -> &'static tokio::sync::Semaphore {
        Box::leak(Box::new(tokio::sync::Semaphore::new(bytes)))
    }

    fn opts(idle_ms: u64, total_ms: u64, budget: Option<&'static tokio::sync::Semaphore>) -> BodyReadOptions {
        BodyReadOptions {
            limit: 1 << 30,
            idle: Duration::from_millis(idle_ms),
            total: Duration::from_millis(total_ms),
            budget,
            budget_wait: Duration::from_millis(300),
        }
    }

    /// O5: only data that really arrived is charged against the shared budget (never the declared
    /// 1 GiB), capacity never grows past the declared length, and the charge is returned on drop.
    #[tokio::test]
    async fn budget_is_charged_as_data_arrives_and_returned_on_drop() {
        let budget = leaked_budget(8 << 20);
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        let h = headers_with_len(1 << 30);
        let o = opts(5_000, 60_000, Some(budget));
        let reader = tokio::spawn(async move { read_body_with(&h, Body::from_stream(tokio_stream_from(rx)), &o).await });
        tx.send(Ok(axum::body::Bytes::from(vec![7u8; 1000]))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            budget.available_permits(),
            (8 << 20) - BODY_MIN_GROWTH,
            "a 1 GiB declaration that sent 1000 bytes holds one growth step, not 1 GiB"
        );
        drop(tx);
        let got = reader.await.unwrap().unwrap_or_else(|_| panic!("body must be read"));
        assert_eq!(got.data.len(), 1000);
        drop(got);
        assert_eq!(budget.available_permits(), 8 << 20, "the charge is returned with the buffer");

        // Growth stops at the declared length (no doubling overshoot).
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, "100000".parse().unwrap());
        let chunks: Vec<Result<axum::body::Bytes, std::io::Error>> =
            (0..100).map(|_| Ok(axum::body::Bytes::from(vec![1u8; 1000]))).collect();
        let got = read_body_with(&h, Body::from_stream(futures_util::stream::iter(chunks)), &opts(5_000, 60_000, Some(budget)))
            .await
            .unwrap_or_else(|_| panic!("body must be read"));
        assert_eq!(got.data.len(), 100_000);
        assert_eq!(got.data.capacity(), 100_000);
        assert_eq!(budget.available_permits(), (8 << 20) - 100_000);
    }

    /// O5: a trickling upload (1 byte per interval, never idle long enough) is cut off by the total
    /// deadline; a silent one by the idle timeout. Both 408.
    #[tokio::test]
    async fn trickling_and_stalled_uploads_are_bounded_in_time() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        let trickle = tokio::spawn(async move {
            loop {
                if tx.send(Ok(axum::body::Bytes::from_static(b"x"))).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        let t0 = std::time::Instant::now();
        let r = read_body_with(&headers_with_len(1 << 30), Body::from_stream(tokio_stream_from(rx)), &opts(300, 700, None)).await;
        let err = r.err().expect("must time out");
        assert_eq!(err.status(), StatusCode::REQUEST_TIMEOUT);
        let el = t0.elapsed();
        assert!(el >= Duration::from_millis(650) && el < Duration::from_secs(5), "{el:?}");
        let body = axum::body::to_bytes(err.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("not completed"), "{body:?}");
        trickle.abort();

        let (_tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        let t0 = std::time::Instant::now();
        let err = read_body_with(&headers_with_len(10), Body::from_stream(tokio_stream_from(rx)), &opts(200, 60_000, None))
            .await
            .err()
            .expect("must time out");
        assert_eq!(err.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(t0.elapsed() < Duration::from_secs(5));
        let body = axum::body::to_bytes(err.into_body(), 4096).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("stalled"), "{body:?}");
    }

    /// O5: an exhausted shared budget gives a bounded 503 with Retry-After (never an unbounded wait),
    /// and the partial buffer's charge is returned.
    #[tokio::test]
    async fn exhausted_budget_is_a_bounded_503_with_retry_after() {
        let budget = leaked_budget(BODY_MIN_GROWTH);
        let held = budget.acquire_many(BODY_MIN_GROWTH as u32).await.unwrap();
        let h = headers_with_len(10);
        let t0 = std::time::Instant::now();
        let r = read_body_with(&h, Body::from(vec![1u8; 10]), &opts(600_000, 3_600_000, Some(budget))).await;
        assert!(t0.elapsed() < Duration::from_secs(5), "bounded wait");
        let err = r.err().expect("budget exhausted");
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.headers().get(header::RETRY_AFTER).unwrap(), &IMPORT_RETRY_AFTER_SECS.to_string());
        drop(held);
        assert_eq!(budget.available_permits(), BODY_MIN_GROWTH);
        let ok = read_body_with(&h, Body::from(vec![1u8; 10]), &opts(600_000, 3_600_000, Some(budget))).await;
        assert!(ok.is_ok());
    }

    #[tokio::test]
    async fn oversized_declared_length_is_rejected_before_reading() {
        let h = headers_with_len(10_001);
        let r = read_body_capped(&h, Body::from(vec![0u8; 10]), 10_000).await;
        assert_eq!(r.err().map(|e| e.status()), Some(StatusCode::PAYLOAD_TOO_LARGE));
        let r = read_body_capped(&HeaderMap::new(), Body::from(vec![0u8; 10_001]), 10_000).await;
        assert_eq!(r.err().map(|e| e.status()), Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    fn tokio_stream_from(
        mut rx: tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::io::Error>>,
    ) -> impl futures_util::Stream<Item = Result<axum::body::Bytes, std::io::Error>> {
        futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
    }

    #[test]
    fn import_slots_are_bounded() {
        // Other tests may hold a slot concurrently: only the upper bound is deterministic.
        assert!(archive_import_slots().available_permits() <= MAX_CONCURRENT_ARCHIVE_IMPORTS);
        assert_eq!(MAX_CONCURRENT_ARCHIVE_IMPORTS, 2);
        assert!(import_body_budget().available_permits() <= IMPORT_BODY_BUFFER_BUDGET);
        assert!(IMPORT_BODY_BUFFER_BUDGET as u64 >= 2 * PROFILE_ARCHIVE_MAX_BYTES);
    }
}

#[cfg(test)]
mod profile_archive_tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn make_zip(files: &[(&str, usize)]) -> Vec<u8> {
        let mut cur = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, size) in files {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(&vec![b'x'; *size]).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    /// Hand-built archive whose central directory claims the given uncompressed sizes without
    /// carrying the data (the check only reads the central directory), so tests stay fast.
    fn fake_zip(entries: &[(String, u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, size) in entries {
            let offset = out.len() as u32;
            let n = name.as_bytes();
            // Local file header (deflate, compressed size 0).
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&8u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x21u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(n.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(n);
            // Central directory header.
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&8u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0x21u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(n.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(n);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn small_export_is_reimportable() {
        let z = make_zip(&[("profile.json", 100), ("browser/Default/Preferences", 4096)]);
        assert!(check_export_reimportable(&z).is_ok());
        // Just under the uncompressed cap is fine.
        let z = fake_zip(&[
            ("profile.json".into(), 10),
            ("browser/Default/IndexedDB/a.ldb".into(), (IMPORT_MAX_UNCOMPRESSED_BYTES - 10) as u32),
        ]);
        assert!(check_export_reimportable(&z).is_ok());
    }

    #[test]
    fn export_over_uncompressed_import_cap_is_413() {
        // Small archive, but > 512 MiB once extracted -> import would reject it.
        let z = fake_zip(&[
            ("profile.json".into(), 10),
            ("browser/Default/IndexedDB/a.ldb".into(), 300 * 1024 * 1024),
            ("browser/Default/IndexedDB/b.ldb".into(), 300 * 1024 * 1024),
        ]);
        let (code, msg) = check_export_reimportable(&z).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(msg.contains("uncompressed"), "{msg}");
    }

    #[test]
    fn export_with_too_many_entries_is_413() {
        let files: Vec<(String, u32)> = (0..=IMPORT_MAX_ENTRIES)
            .map(|i| (format!("browser/f{i}"), 0u32))
            .collect();
        let z = fake_zip(&files);
        let (code, msg) = check_export_reimportable(&z).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(msg.contains("files"), "{msg}");
        let ok: Vec<(String, u32)> = files.into_iter().take(IMPORT_MAX_ENTRIES).collect();
        assert!(check_export_reimportable(&fake_zip(&ok)).is_ok());
    }

    #[test]
    fn oversized_or_garbage_archive_is_rejected() {
        let (code, _) = check_export_reimportable(b"definitely not a zip").unwrap_err();
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
        let z = fake_zip(&[("profile.json".into(), (IMPORT_MAX_PROFILE_JSON_BYTES + 1) as u32)]);
        let (code, _) = check_export_reimportable(&z).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        // Compressed archive larger than the import body limit (checked before parsing).
        assert!(check_archive_len(PROFILE_ARCHIVE_MAX_BYTES).is_ok());
        let (code, msg) = check_archive_len(PROFILE_ARCHIVE_MAX_BYTES + 1).unwrap_err();
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(msg.contains("1024 MiB"), "{msg}");
    }

    #[tokio::test]
    async fn read_body_capped_enforces_limit() {
        let mut h = HeaderMap::new();
        let ok = read_body_capped(&h, Body::from(vec![7u8; 1000]), 1000).await.unwrap();
        assert_eq!(ok.len(), 1000);
        let err = read_body_capped(&h, Body::from(vec![7u8; 1001]), 1000).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Content-Length above the limit is refused before reading.
        h.insert(header::CONTENT_LENGTH, "5000".parse().unwrap());
        let err = read_body_capped(&h, Body::from(vec![1u8; 10]), 1000).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Lying Content-Length (small) still capped by streaming check.
        h.insert(header::CONTENT_LENGTH, "10".parse().unwrap());
        let err = read_body_capped(&h, Body::from(vec![1u8; 2000]), 1000).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);

        h.insert(header::CONTENT_LENGTH, "abc".parse().unwrap());
        let err = read_body_capped(&h, Body::from(vec![1u8; 2]), 1000).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn import_route_uses_symmetric_1gib_limit() {
        use crate::{build_router, AppState};
        use kameleo_core::config::EngineConfig;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = std::env::temp_dir().join(format!("km_srv_import_{}", uuid::Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = true;
        st_inner.api_token = "import-limit-token".into();
        let app = build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });

        // Declared body above 1 GiB -> 413 before any body byte is sent.
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "POST /api/profiles/import HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: import-limit-token\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            PROFILE_ARCHIVE_MAX_BYTES + 1
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut buf)).await;
        let resp = String::from_utf8_lossy(&buf);
        assert!(resp.starts_with("HTTP/1.1 413"), "expected 413: {resp}");
        assert!(resp.contains("1024 MiB"), "{resp}");

        // A body above the old global 128 MiB cap is no longer rejected as too large: it reaches the
        // importer (garbage -> 400 invalid archive, not 413).
        let c = reqwest::Client::builder().no_proxy().build().unwrap();
        let body = vec![0x5Au8; 129 * 1024 * 1024];
        let r = c
            .post(format!("http://127.0.0.1:{port}/api/profiles/import"))
            .header("X-Kameleo-Token", "import-limit-token")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{:?}", r.text().await);

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// O5 (live route): uploads that declare 1 GiB and then stall hold no import slot, so a later
    /// small import is answered at once instead of queueing behind them.
    #[tokio::test]
    async fn stalled_uploads_do_not_block_other_imports() {
        use crate::{build_router, AppState};
        use kameleo_core::config::EngineConfig;
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;

        let tmp = std::env::temp_dir().join(format!("km_srv_import_stall_{}", uuid::Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), Some("127.0.0.1".into()), Some(port));
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = true;
        st_inner.api_token = "import-stall-token".into();
        let app = build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });

        // More stalled uploads than there are import slots.
        let mut stalled = Vec::new();
        for _ in 0..(MAX_CONCURRENT_ARCHIVE_IMPORTS + 2) {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let req = format!(
                "POST /api/profiles/import HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: import-stall-token\r\nContent-Length: {}\r\n\r\nPK",
                PROFILE_ARCHIVE_MAX_BYTES
            );
            s.write_all(req.as_bytes()).await.unwrap();
            stalled.push(s);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        let c = reqwest::Client::builder().no_proxy().build().unwrap();
        let t0 = std::time::Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(20),
            c.post(format!("http://127.0.0.1:{port}/api/profiles/import"))
                .header("X-Kameleo-Token", "import-stall-token")
                .body(vec![0x5Au8; 10])
                .send(),
        )
        .await
        .expect("a small import must not wait behind stalled uploads")
        .unwrap();
        assert_eq!(r.status().as_u16(), 400, "garbage archive reaches the importer");
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());

        drop(stalled);
        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
