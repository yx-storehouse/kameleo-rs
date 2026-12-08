//! Encrypted UI vault: `GET /api/vault` and `PUT /api/vault`.
//!
//! The UI keeps its secrets (platform account passwords, 2FA seeds, proxy-pool credentials, ...)
//! here instead of plaintext `localStorage`. On disk the document
//! `{"version": u64, "epoch": "<lineage id>" (optional), "data": {..}}` lives in
//! `<data_dir>/vault.bin` as `VAULT_MAGIC || DPAPI blob`, where the blob is produced by
//! `CryptProtectData` (current-user scope, `CRYPTPROTECT_UI_FORBIDDEN`, app-specific optional
//! entropy).
//!
//! * Writes are atomic: temp file in the same directory, flushed + fsynced, then renamed over.
//! * Every read and read-modify-write is serialized by an in-process lock (one per data dir; the
//!   engine serves one) and, across engine processes sharing the data dir, by an exclusive lock on
//!   `<data_dir>/vault.lock` (see "Cross-process lock"). `PUT` uses optimistic concurrency
//!   (`baseVersion` must equal the stored version, otherwise 409).
//! * A vault that cannot be decrypted (e.g. copied from another Windows account or PC) or that
//!   is corrupt yields a 500 and is NEVER overwritten.
//! * Non-Windows builds answer 501 (no DPAPI).
//!
//! # Revision and lineage (v2.1.5, additive)
//!
//! The bare version counter cannot see a `vault.bin` that was deleted, replaced or restored by
//! hand while several UI pages are open: after a delete the counter restarts at 0 and another page
//! can write it back up to the number a stale page still holds ("catch-up"), a copy can carry the
//! same version with other contents ("same-number ABA"), and a page cannot tell an older copy of
//! the same vault from a brand-new vault. So the API also reports:
//!
//! * `rev`: lowercase hex of SHA-256 over the exact bytes of `vault.bin` (magic + blob), first 32
//!   hex chars; `null` when the file does not exist. It always names the bytes that are on disk
//!   when the answer is sent: the bytes of the single read that was decrypted (under the locks)
//!   or, when that read claimed the file, the bytes the claim wrote. DPAPI output is randomized,
//!   so every write yields a new rev even for identical data, and any hand-made change to the file
//!   changes it.
//! * `epoch`: lineage id stored INSIDE the encrypted payload (`{"version", "epoch", "data"}`), a
//!   uuid v4 in simple form (32 hex, 122 random bits from the OS CSPRNG); `null` when there is no
//!   file, and for an "unclaimed" file (see below). A payload whose `epoch` is not a non-empty
//!   string of at most 128 chars is corrupt.
//!
//! Invariant the UI relies on: **two reads with the same epoch => the later content was produced
//! from the earlier one by a chain of engine CAS writes.** A page that sees the same epoch may
//! three-way merge; a different epoch means "new vault" (fill only empty fields, local values win,
//! no prune before rewriting).
//!
//! ## Epoch = claimed lineage
//!
//! To keep that invariant the engine gives a new epoch to ("claims") every `vault.bin` it did not
//! write itself, not only a vault created from no file. What it wrote is known from:
//!
//! * the sidecar `<data_dir>/vault.rev`: only the rev of the `vault.bin` bytes the engine last
//!   wrote or claimed, written as exactly 32 lowercase hex chars (atomically, no newline). When
//!   read, surrounding ASCII whitespace is accepted; anything else (missing, unreadable, larger
//!   than 64 bytes, not exactly 32 lowercase hex chars once trimmed) counts as "no sidecar". Not
//!   secret (a hash of DPAPI ciphertext). It is the cross-process / cross-restart source of truth;
//!   it keeps a second engine process on the same data dir from causing ping-pong re-epochs only
//!   together with `vault.lock` (below), which keeps that process from reading the old `vault.bin`
//!   next to a new sidecar while a write is in flight;
//! * in-memory lineage marks per canonical data dir: for up to 64 lineages, `epoch -> (highest
//!   version seen or written, rev of the file at that version)`, updated on every successful read,
//!   claim and write; the least recently updated lineage is evicted first.
//!
//! On every read (`GET` and the read inside `PUT`), under the locks, an existing file that
//! decrypts and parses (decrypt / parse failures are unchanged: 500, never written) is FOREIGN when
//!
//! 1. the sidecar is missing, unreadable, malformed (see above), or names other bytes (file
//!    swapped, restored, edited, written by an older engine, first run after upgrading from
//!    v2.1.4 or older);
//! 2. the payload has no epoch (a legacy file); or
//! 3. the file's epoch is a lineage this process knows, and either its highest version is HIGHER
//!    than the file's, or it is the same version but the rev differs (`vault.bin` and `vault.rev`
//!    both restored from a backup while this engine was running, also after other lineages were
//!    seen in between).
//!
//! A foreign file is claimed by `GET` immediately, before answering: new epoch, the SAME version
//! and data, re-encrypted and written back; the read that first sees it already returns the new
//! epoch and the rev of the claimed bytes. A claim never changes `version`, so pre-v2.1.5 UIs that
//! only CAS on the version keep working.
//!
//! The read inside `PUT` does NOT claim a foreign file before the compare (the page may hold
//! exactly the bytes on disk, e.g. it was served them unclaimed, or never read them): `baseVersion`
//! / `baseRev` are checked against the on-disk `version` and `rev`. A match writes the new content
//! with a NEW epoch (that write is the claim, logged at info level like a `GET`'s claim, with the
//! reason; the file's old epoch is never continued); a mismatch claims the file if possible (else
//! it stays unclaimed) and the 409 describes the result. Own files and no file: compare, then write
//! (keeping the epoch; from no file a new one).
//!
//! ### Unclaimed files (`epoch: null` with a non-null `rev`)
//!
//! When a claim is needed but cannot be done, the file is served "unclaimed": `GET` answers 200
//! with the decrypted `version` and `data`, `rev` = the rev of the bytes actually on disk, and
//! `epoch: null` ("the file exists but this engine could not claim it: lineage unknown"). That
//! happens when `vault.bin` or `vault.rev` has the read-only attribute (detected before anything is
//! written: no sidecar write, no rename retries; logged at debug level only), in no-write mode
//! (below), or when the claim write fails. An epoch that is not on disk is never reported. A `PUT`
//! against an unclaimed file is a `PUT` against a foreign file (above): on a match it writes with a
//! NEW epoch (a failed write is a 500 `vault_io`), on a mismatch it is a 409 (`epoch: null` while
//! the file still cannot be claimed). The next `GET` that can write claims the file.
//!
//! Claim backoff: when a claim WRITE fails (logged as one warning), this engine remembers the
//! on-disk rev it failed on; for 30 s `GET`s of those same bytes serve them unclaimed at once (no
//! sidecar rewrite, no rename retries, no further warnings). Other bytes, or a `GET` after the 30 s,
//! try again (a new failure starts a new window with one new warning). `PUT` is not affected: a
//! matching `PUT` still writes, a mismatching one still tries the claim (a failure within the window
//! is logged at debug level only). A successful claim or write ends the backoff.
//!
//! Claims and `PUT` writes persist in this order: compute the new file bytes and their rev, write
//! the sidecar (atomic), then `vault.bin` (atomic). A failed sidecar write changes nothing; a
//! failed `vault.bin` write leaves a sidecar naming bytes that are not on disk, so the next read
//! claims again (a spurious new epoch is the safe direction). Success is reported only when both
//! are written. Without a file nothing is written and the sidecar is left as it is. A `PUT` while
//! `vault.bin` or `vault.rev` has the read-only attribute gets the normal check first (409 if
//! stale), and when it would write, a 500 `vault_io` before anything is written.
//!
//! ## Cross-process lock (`vault.lock`)
//!
//! The in-process lock cannot serialize a second engine process on the same data dir: that
//! process could read the old `vault.bin` and then the new sidecar of this process's in-flight
//! write (the sidecar is written first), judge the file foreign and claim the old bytes over a
//! write this process already acknowledged; and two processes could pass the same version check.
//! So every `GET` and `PUT` also takes an exclusive OS lock (`LockFileEx` on Windows, via
//! `File::try_lock`) on `<data_dir>/vault.lock`: an empty file, created on demand and never
//! deleted. It is taken after the in-process lock and held across the whole read -> detect ->
//! claim -> compare -> write sequence; it is unlocked explicitly, then the handle is closed. On
//! Windows the handle shares read and write but not delete, so while it is held `vault.lock`
//! cannot be deleted or renamed away. An existing `vault.lock` that cannot be opened for writing
//! (read-only attribute, or a dir that denies writes) is opened for reading only and locked through
//! that handle. With only the read-only attribute on `vault.lock`, claims and writes of
//! `vault.bin` still work. In a dir that denies creating or writing files they fail like any other
//! write, because the temp files of the atomic writes cannot be created there: a claim leaves the
//! file unclaimed (with the claim backoff), a `PUT` that would write gets 500 `vault_io`.
//!
//! Another program that has `vault.lock` open with access this handle does not share (delete
//! access, e.g. Explorer or a sync tool working on the folder) makes the open fail with a sharing
//! violation. That is contention, like a held lock: the open is retried within the request's
//! budget, and the request proceeds as soon as the other handle is closed.
//!
//! One lock budget per request: 10 s from the start of the request cover the wait for the
//! in-process lock (polled every 5 ms) AND for `vault.lock` (opened and locked, retried every
//! 25 ms), so requests queued behind one that waits for a stuck peer fail at their own deadline,
//! not one budget after another. Past it the request fails with 500 `vault_io` "vault is busy
//! (...)", which names what it waited for: "still queued behind earlier vault requests of this
//! engine" (the in-process lock), "another engine process holds vault.lock" (the OS lock), or
//! "another program has vault.lock open without sharing it" (the sharing violation above).
//!
//! No-write mode: when `vault.lock` cannot be opened for another reason than a sharing violation
//! (e.g. a read-only dir without the file, permissions), or the OS refuses to lock it for another
//! reason than another holder (no lock support on the file system; the SQLite database in the same
//! dir needs locks too), the request runs without it: `GET` serves without claiming (foreign files
//! unclaimed) and is NOT serialized with other engine processes; `PUT` fails with `vault_io` before
//! reading.
//!
//! Secrecy: the UI uses the epoch as an HMAC key, so it appears ONLY in `/api/vault` `GET` / `PUT`
//! / 409 bodies; never in `/api/health`, a log line, an error message, the sidecar or the lock file
//! (errors about a bad stored `epoch` do not echo its value). The `Debug` output of every type that
//! holds an epoch or vault data prints `<redacted>` / `<N keys>` instead.
//!
//! ## Known limits
//!
//! * `vault.bin` and `vault.rev` restored TOGETHER while the engine was STOPPED are not detected
//!   (no in-memory mark, matching sidecar); the version going back is then the only signal.
//! * A forward fork: the whole data dir copied to a second install, both copies advance the same
//!   epoch, then one copy is brought back. Same epoch, sidecar matching its own bytes, and this
//!   engine never saw the other copy's versions: not detected.
//! * Two v2.1.5 engines on one data dir where only one of them saw the higher version before both
//!   files were restored: the other one has no mark for it (the same mechanism as the first item).
//! * An engine of v2.1.4 or older running at the same time on the same data dir takes neither
//!   lock (and writes files without epoch, which the next v2.1.5 read claims).
//!
//! NTFS file ids are deliberately not used to detect restores: they are unstable on FAT/exFAT
//! sticks and SMB shares (where the portable build may live), and a false "foreign" would re-epoch
//! on every read.
//!
//! ## API
//!
//! `GET` answers `{"version", "data", "rev", "epoch"}`. `PUT` takes `{"baseVersion", "data",
//! "baseRev"?}`: `baseVersion` is always checked; `baseRev` absent -> only the version is checked
//! (pre-v2.1.5 UIs keep working unchanged), a string -> it must equal the current rev, `null` ->
//! the file must not exist. Success answers `{"version", "rev", "epoch"}` (rev of the bytes just
//! written; creating the vault from no file or writing a foreign / unclaimed file starts a fresh
//! epoch, later writes keep it); any mismatch is a 409 `{"error": "vault version conflict",
//! "version", "rev", "epoch"}` describing the current (possibly just claimed, or unclaimed) file,
//! `{version 0, rev null, epoch null}` when there is no file.
//! `/api/health` advertises `"vaultRev": true`.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::AppState;

/// File name of the encrypted vault inside the engine data directory.
pub const VAULT_FILE_NAME: &str = "vault.bin";
/// File name of the revision sidecar: the rev of the `vault.bin` bytes this engine last wrote or
/// claimed (32 lowercase hex chars, nothing else; not secret).
pub const VAULT_REV_FILE_NAME: &str = "vault.rev";
/// Route-specific request body limit for `PUT /api/vault`.
pub const VAULT_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Plain-text header in front of the DPAPI blob (format/version marker, not a secret).
const VAULT_MAGIC: &[u8; 8] = b"KMVAULT1";
/// App-specific DPAPI optional entropy: other software running as the same user cannot decrypt
/// the blob with a bare `CryptUnprotectData` call.
const VAULT_DPAPI_ENTROPY: &[u8] = b"kameleo-rs/ui-vault/v1/3f9d6c2a-81e4-4b7f-a0c5-d27e94b1f608";
/// Length of a vault revision: hex chars of the SHA-256 prefix (16 bytes).
const VAULT_REV_HEX_LEN: usize = 32;
/// Maximum length (chars) of a stored `epoch` and of a `baseRev` in a `PUT` body.
const VAULT_ID_MAX_CHARS: usize = 128;
/// A sidecar larger than this is not a rev (read at most this much of it).
const VAULT_REV_FILE_MAX_BYTES: usize = 64;
/// File name of the cross-process lock file (empty, created on demand, never deleted).
pub const VAULT_LOCK_FILE_NAME: &str = "vault.lock";
/// Budget of one request for getting both locks (the dir's in-process vault lock and
/// `vault.lock`), counted from the start of the request.
const VAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);
/// Retry interval while `vault.lock` is busy.
const VAULT_LOCK_RETRY: Duration = Duration::from_millis(25);
/// Retry interval while the in-process vault lock is held by another request of this engine.
const VAULT_MUTEX_RETRY: Duration = Duration::from_millis(5);
/// After a claim write failed, `GET`s of the same on-disk bytes serve them unclaimed without a new
/// attempt for this long.
const VAULT_CLAIM_BACKOFF: Duration = Duration::from_secs(30);
/// Lineages remembered per data dir (claim rule 3); the least recently updated is evicted.
const VAULT_MARK_LINEAGES: usize = 64;

/// `Debug` stand-in for a secret value (the epoch is the UI's HMAC key).
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `Debug` stand-in for vault data: only the number of top-level keys.
struct KeyCount(usize);

impl fmt::Debug for KeyCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} keys>", self.0)
    }
}

fn redact_opt(epoch: &Option<String>) -> Option<Redacted> {
    epoch.as_ref().map(|_| Redacted)
}

/// What this process saw of one lineage in one data dir: the highest version seen or written and
/// the rev of the file at that version (claim rule 3).
#[derive(Clone, PartialEq, Eq)]
struct Lineage {
    epoch: String,
    version: u64,
    rev: String,
}

impl fmt::Debug for Lineage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lineage")
            .field("epoch", &Redacted)
            .field("version", &self.version)
            .field("rev", &self.rev)
            .finish()
    }
}

/// A claim write that failed: until [`VAULT_CLAIM_BACKOFF`] has passed, `GET`s of the same on-disk
/// bytes serve them unclaimed without another attempt (no sidecar rewrite, no rename retries, no
/// warning per request).
#[derive(Debug)]
struct ClaimBackoff {
    /// Rev of the on-disk bytes whose claim failed (not secret).
    rev: String,
    since: Instant,
}

/// What this process keeps per data dir, guarded by the dir's in-process vault lock.
#[derive(Debug, Default)]
struct DirState {
    /// Lineage marks (claim rule 3): at most [`VAULT_MARK_LINEAGES`], least recently updated first.
    lineages: Vec<Lineage>,
    /// The last failed claim write, if any.
    backoff: Option<ClaimBackoff>,
}

/// The in-process vault lock of one data dir, with the state it guards.
type DirSlot = Arc<Mutex<DirState>>;

/// One in-process vault lock per canonical data dir (the engine serves one data dir; the unit tests
/// use many, which must not wait for each other). Each serializes every vault read, claim and
/// read-modify-write of its dir in this process and guards the dir's [`DirState`]; other engine
/// processes are kept out by `vault.lock` (taken after it). The map itself is only locked briefly
/// to look a dir up, never while a dir lock is waited for.
static VAULT_LOCK: LazyLock<Mutex<HashMap<PathBuf, DirSlot>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The in-process vault lock of `data_dir` (created on first use).
fn dir_slot(data_dir: &Path) -> DirSlot {
    let key = mark_key(data_dir);
    let mut dirs = VAULT_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(dirs.entry(key).or_default())
}

/// What a request was still waiting for when its lock budget ran out (named in the "vault is
/// busy" error, so support is not sent looking for a second engine that does not exist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Busy {
    /// The dir's in-process vault lock: earlier requests of this engine still held it.
    Queue,
    /// The OS lock on `vault.lock`: another engine process held it.
    Peer,
    /// Opening `vault.lock`: another program had it open with access this engine's handle does not
    /// share (a sharing violation, e.g. delete access).
    Program,
}

/// The 500 `vault_io` answer of a request that did not get the locks within its budget.
fn busy(why: Busy) -> VaultError {
    let waited_for = match why {
        Busy::Queue => "still queued behind earlier vault requests of this engine".to_owned(),
        Busy::Peer => format!("another engine process holds {VAULT_LOCK_FILE_NAME}"),
        Busy::Program => format!("another program has {VAULT_LOCK_FILE_NAME} open without sharing it"),
    };
    VaultError::Io(format!("vault is busy ({waited_for})"))
}

/// Waits `step` before the next attempt, but never past `deadline` (the request's one lock budget);
/// at the deadline -> "vault is busy" naming `why`.
fn wait_or_busy(deadline: Instant, step: Duration, why: Busy) -> Result<(), VaultError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(busy(why));
    }
    std::thread::sleep(step.min(left));
    Ok(())
}

/// Takes the in-process vault lock `slot`, polling every [`VAULT_MUTEX_RETRY`] until `deadline`
/// (the request's one lock budget: requests queued behind one that waits for a stuck peer's
/// `vault.lock` fail at their own deadline, not one budget after another). Past the deadline ->
/// "vault is busy (still queued behind earlier vault requests of this engine)".
fn vault_lock_until(slot: &Mutex<DirState>, deadline: Instant) -> Result<MutexGuard<'_, DirState>, VaultError> {
    loop {
        match slot.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        wait_or_busy(deadline, VAULT_MUTEX_RETRY, Busy::Queue)?;
    }
}

/// Decrypted vault document plus the revision of the file it was read from.
#[derive(Clone, PartialEq)]
pub struct VaultDoc {
    pub version: u64,
    pub data: Map<String, Value>,
    /// Lineage id from the encrypted payload, after a claim the new one. `None` when the file does
    /// not exist, or when it exists but could not be claimed ("unclaimed": lineage unknown).
    pub epoch: Option<String>,
    /// Revision of the file bytes now on disk: the bytes that were decrypted, or the bytes a claim
    /// by this read wrote (`None`: the file does not exist).
    pub rev: Option<String>,
}

impl fmt::Debug for VaultDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultDoc")
            .field("version", &self.version)
            .field("data", &KeyCount(self.data.len()))
            .field("epoch", &redact_opt(&self.epoch))
            .field("rev", &self.rev)
            .finish()
    }
}

impl VaultDoc {
    fn empty() -> Self {
        Self {
            version: 0,
            data: Map::new(),
            epoch: None,
            rev: None,
        }
    }
}

/// `baseRev` precondition of a write (optimistic concurrency on the file revision).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseRev {
    /// `baseRev` absent: only `baseVersion` is checked (pre-v2.1.5 clients).
    Any,
    /// `baseRev: null`: the vault file must not exist.
    NoFile,
    /// `baseRev: "<rev>"`: the current file revision must be exactly this.
    Is(String),
}

impl BaseRev {
    fn matches(&self, current: Option<&str>) -> bool {
        match self {
            BaseRev::Any => true,
            BaseRev::NoFile => current.is_none(),
            BaseRev::Is(want) => current == Some(want.as_str()),
        }
    }
}

/// Result of a successful write.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultWrite {
    pub version: u64,
    /// Revision of the bytes just written.
    pub rev: String,
    /// Lineage id now stored in the vault.
    pub epoch: String,
}

impl fmt::Debug for VaultWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWrite")
            .field("version", &self.version)
            .field("rev", &self.rev)
            .field("epoch", &Redacted)
            .finish()
    }
}

/// Why a decryptable `vault.bin` is treated as not written by this engine (claim rules 1-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Foreign {
    /// Rule 1: the sidecar is missing, unreadable, malformed or names other bytes.
    Sidecar,
    /// Rule 2: the payload has no epoch (written by v2.1.4 or older).
    NoEpoch,
    /// Rule 3: a known lineage, but behind (or another file at) the highest version seen in it
    /// (both files restored).
    BehindMark,
}

impl Foreign {
    fn as_str(self) -> &'static str {
        match self {
            Foreign::Sidecar => "revision sidecar missing or not matching the file",
            Foreign::NoEpoch => "file has no lineage id (written by v2.1.4 or older)",
            Foreign::BehindMark => {
                "file is older than, or differs from, a version of its lineage this engine already saw"
            }
        }
    }
}

pub enum VaultError {
    /// No DPAPI on this platform.
    Unsupported,
    /// `baseVersion` (or `baseRev`) does not match the stored vault; carries the current state.
    Conflict {
        current: u64,
        rev: Option<String>,
        epoch: Option<String>,
    },
    /// The stored blob could not be decrypted for the current Windows user.
    Decrypt(String),
    /// The stored file is not a vault this engine understands (bad header / bad JSON).
    Corrupt(String),
    /// Filesystem or DPAPI failure while reading/writing.
    Io(String),
}

impl fmt::Debug for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Unsupported => f.write_str("Unsupported"),
            VaultError::Conflict {
                current,
                rev,
                epoch,
            } => f
                .debug_struct("Conflict")
                .field("current", current)
                .field("rev", rev)
                .field("epoch", &redact_opt(epoch))
                .finish(),
            // The messages never carry an epoch or vault data (see the constructors).
            VaultError::Decrypt(m) => f.debug_tuple("Decrypt").field(m).finish(),
            VaultError::Corrupt(m) => f.debug_tuple("Corrupt").field(m).finish(),
            VaultError::Io(m) => f.debug_tuple("Io").field(m).finish(),
        }
    }
}

impl VaultError {
    /// Text for a log line (never an epoch or vault data).
    fn log_text(&self) -> &str {
        match self {
            VaultError::Unsupported => "no DPAPI on this platform",
            VaultError::Conflict { .. } => "vault version conflict",
            VaultError::Decrypt(m) | VaultError::Corrupt(m) | VaultError::Io(m) => m,
        }
    }

    fn into_http(self) -> Response {
        let resp = match self {
            VaultError::Unsupported => (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({
                    "error": "Encrypted vault is only available on Windows (DPAPI)",
                    "code": "vault_unsupported",
                })),
            )
                .into_response(),
            // `error` and `version` are read by pre-v2.1.5 UIs: keep them as they were.
            VaultError::Conflict {
                current,
                rev,
                epoch,
            } => (
                StatusCode::CONFLICT,
                Json(json!({
                    "error": "vault version conflict",
                    "version": current,
                    "rev": rev,
                    "epoch": epoch,
                })),
            )
                .into_response(),
            VaultError::Decrypt(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": format!(
                        "Vault decryption failed: {VAULT_FILE_NAME} was encrypted by a different Windows user account or on a different PC (DPAPI) and cannot be read here. The file was left untouched. ({detail})"
                    ),
                    "code": "vault_decrypt_failed",
                })),
            )
                .into_response(),
            VaultError::Corrupt(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": format!("Vault file {VAULT_FILE_NAME} is unreadable or corrupt: {detail}. The file was left untouched."),
                    "code": "vault_corrupt",
                })),
            )
                .into_response(),
            VaultError::Io(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Vault I/O error: {detail}"), "code": "vault_io" })),
            )
                .into_response(),
        };
        no_store(resp)
    }
}

/// Mark a response as never cacheable (`Cache-Control: no-store`). Shared with every route that returns
/// secrets or secret-derived data (`proxy_refresh`) and with `GET /api/profile-ids` (`trash_routes`).
pub(crate) fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn vault_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

/// Path of the revision sidecar (`vault.rev`) next to `vault.bin`.
pub fn vault_rev_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_REV_FILE_NAME)
}

/// Path of the cross-process lock file (`vault.lock`) next to `vault.bin`.
pub fn vault_lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_LOCK_FILE_NAME)
}

/// The exclusive OS lock on `vault.lock` held by one request; unlocked explicitly before the handle
/// is closed (drop).
struct HeldLock(fs::File);

impl Drop for HeldLock {
    fn drop(&mut self) {
        // Closing the handle releases the lock as well; the explicit unlock does not depend on when
        // the OS gets to the close.
        let _ = self.0.unlock();
    }
}

/// The cross-process lock of one request on `<data_dir>/vault.lock`.
enum DirLock {
    /// Held until this value is dropped.
    Held { _guard: HeldLock },
    /// `vault.lock` cannot be opened for another reason than a sharing violation, or the OS refused
    /// to lock it for another reason than another holder (no lock support): no-write mode (reads are
    /// served without claiming and are not serialized with other engine processes; writes fail).
    Unavailable { why: String },
}

/// Open options for `vault.lock`. On Windows the handle shares read and write but NOT delete, so
/// while a request holds it the lock file cannot be deleted or renamed away.
fn lock_file_options() -> fs::OpenOptions {
    #[allow(unused_mut)]
    let mut opts = fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        const FILE_SHARE_WRITE: u32 = 0x2;
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
    }
    opts
}

/// Whether `e` is a Windows sharing violation (`ERROR_SHARING_VIOLATION`, os error 32): another
/// handle on the file does not share the access this open needs (for `vault.lock`: a program that
/// has it open with delete access, which [`lock_file_options`] does not share). That is contention,
/// not "cannot be opened".
fn is_sharing_violation(e: &std::io::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    cfg!(windows) && e.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
}

/// Opens `vault.lock` (created on demand) for reading and writing or, when that is refused, for
/// reading only: an existing lock file with the read-only attribute or in a dir that denies writes
/// (or held by a handle that does not share writing) can still be locked through a read handle.
/// The error is a sharing violation when either open hit one ([`is_sharing_violation`]), else the
/// error of the read-write open.
fn open_lock_file(path: &Path) -> std::io::Result<fs::File> {
    let read_write = lock_file_options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path);
    match read_write {
        Ok(f) => Ok(f),
        Err(e) => lock_file_options()
            .read(true)
            .open(path)
            .map_err(|read_only| if is_sharing_violation(&read_only) { read_only } else { e }),
    }
}

/// Takes the exclusive lock on `<data_dir>/vault.lock` (created on demand, never deleted), retrying
/// every [`VAULT_LOCK_RETRY`] while another process holds it, or another program has it open
/// without sharing what this handle needs (sharing violation). Caller must hold the dir's in-process
/// vault lock ([`VAULT_LOCK`]).
/// `create_dir`: create a missing data dir first (writes). Still busy at `deadline` (the request's
/// one lock budget) -> `vault_io` "vault is busy".
fn lock_data_dir(
    data_dir: &Path,
    deadline: Instant,
    create_dir: bool,
) -> Result<DirLock, VaultError> {
    let unavailable = |why: String| {
        tracing::debug!("vault: {why}; no-write mode (reads are not claimed, writes fail)");
        Ok(DirLock::Unavailable { why })
    };
    if create_dir {
        if let Err(e) = fs::create_dir_all(data_dir) {
            return unavailable(format!("cannot create {}: {e}", data_dir.display()));
        }
    }
    let path = vault_lock_path(data_dir);
    let file = loop {
        match open_lock_file(&path) {
            Ok(f) => break f,
            // Contention, like a held lock (e.g. Explorer or a sync tool briefly holding it with
            // delete access): wait for the other handle within the budget.
            Err(e) if is_sharing_violation(&e) => {}
            Err(e) => return unavailable(format!("cannot open {}: {e}", path.display())),
        }
        wait_or_busy(deadline, VAULT_LOCK_RETRY, Busy::Program)?;
    };
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(DirLock::Held { _guard: HeldLock(file) }),
            Err(fs::TryLockError::WouldBlock) => {}
            // Not contention (e.g. a file system without lock support): no-write mode, like the
            // SQLite database next to it, which needs locks too.
            Err(fs::TryLockError::Error(e)) => {
                return unavailable(format!("cannot lock {}: {e}", path.display()))
            }
        }
        wait_or_busy(deadline, VAULT_LOCK_RETRY, Busy::Peer)?;
    }
}

/// The first of `vault.bin` / `vault.rev` that has the read-only attribute: a claim or write would
/// fail on it, so it is not attempted (no sidecar write, no rename retries).
fn readonly_file(data_dir: &Path) -> Option<&'static str> {
    [VAULT_FILE_NAME, VAULT_REV_FILE_NAME]
        .into_iter()
        .find(|name| fs::metadata(data_dir.join(name)).is_ok_and(|m| m.permissions().readonly()))
}

/// Best-effort wipe of a plaintext buffer before it is dropped / freed.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference into `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Revision of a vault file: lowercase hex of SHA-256 over its exact bytes, first 32 hex chars.
fn file_rev(file_bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(file_bytes);
    let mut rev = String::with_capacity(VAULT_REV_HEX_LEN);
    for b in &digest[..VAULT_REV_HEX_LEN / 2] {
        rev.push(char::from(HEX[usize::from(b >> 4)]));
        rev.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    rev
}

/// Exactly [`VAULT_REV_HEX_LEN`] lowercase hex chars (the form [`file_rev`] produces).
fn is_rev(s: &str) -> bool {
    s.len() == VAULT_REV_HEX_LEN && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// A non-empty string of at most [`VAULT_ID_MAX_CHARS`] chars (`epoch`).
fn valid_epoch(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= VAULT_ID_MAX_CHARS
}

/// A fresh lineage id: uuid v4 (122 random bits from the OS CSPRNG) in simple form (32 hex).
fn new_epoch() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// The rev recorded in the sidecar; `None` when it is missing, unreadable, too large or not
/// exactly 32 lowercase hex chars (surrounding ASCII whitespace is tolerated).
fn read_sidecar(data_dir: &Path) -> Option<String> {
    let mut buf = Vec::with_capacity(VAULT_REV_FILE_MAX_BYTES + 1);
    fs::File::open(vault_rev_path(data_dir))
        .ok()?
        .take(VAULT_REV_FILE_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() > VAULT_REV_FILE_MAX_BYTES {
        return None;
    }
    let rev = std::str::from_utf8(&buf).ok()?.trim_ascii();
    is_rev(rev).then(|| rev.to_owned())
}

/// Key of a data dir in [`VAULT_LOCK`]: canonical when it exists (the engine's data dir always
/// does; a `PUT` creates a missing one before looking it up).
fn mark_key(data_dir: &Path) -> PathBuf {
    fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf())
}

/// Records a successful read / claim / write of `(epoch, version, rev)`: the lineage's highest
/// version (and the rev at it) is raised, and it becomes the most recently updated one; beyond
/// [`VAULT_MARK_LINEAGES`] the least recently updated lineage is evicted.
fn note_mark(state: &mut DirState, epoch: &str, version: u64, rev: &str) {
    let seen = &mut state.lineages;
    let mut lineage = match seen.iter().position(|l| l.epoch == epoch) {
        Some(i) => seen.remove(i),
        None => Lineage {
            epoch: epoch.to_owned(),
            version,
            rev: rev.to_owned(),
        },
    };
    if version >= lineage.version {
        lineage.version = version;
        lineage.rev = rev.to_owned();
    }
    seen.push(lineage);
    if seen.len() > VAULT_MARK_LINEAGES {
        seen.remove(0);
    }
}

/// Records a successful claim or write: the mark (see [`note_mark`]), and any claim backoff of the
/// data dir ends (other bytes are on disk now).
fn note_written(state: &mut DirState, epoch: &str, version: u64, rev: &str) {
    state.backoff = None;
    note_mark(state, epoch, version, rev);
}

/// Claim rules 1-3 for an existing, decryptable file with revision `rev`; `seen` are the lineage
/// marks of its data dir.
fn foreign_reason(
    rev: &str,
    epoch: Option<&str>,
    version: u64,
    sidecar: Option<&str>,
    seen: &[Lineage],
) -> Option<Foreign> {
    if sidecar != Some(rev) {
        return Some(Foreign::Sidecar);
    }
    let Some(epoch) = epoch else {
        return Some(Foreign::NoEpoch);
    };
    match seen.iter().find(|l| l.epoch == epoch) {
        Some(l) if l.version > version || (l.version == version && l.rev != rev) => {
            Some(Foreign::BehindMark)
        }
        _ => None,
    }
}

/// Parses a decrypted payload. `rev` is not part of the payload and is left `None`.
fn parse_doc(plain: &[u8]) -> Result<VaultDoc, VaultError> {
    let value: Value = serde_json::from_slice(plain)
        .map_err(|e| VaultError::Corrupt(format!("decrypted payload is not valid JSON ({e})")))?;
    let Value::Object(mut obj) = value else {
        return Err(VaultError::Corrupt("decrypted payload is not a JSON object".into()));
    };
    let version = obj
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| VaultError::Corrupt("decrypted payload has no valid \"version\"".into()))?;
    // Absent: a vault written by v2.1.4 or older (claimed on this read, rule 2). The error text
    // never echoes the stored value (the epoch is an HMAC key on the UI side).
    let epoch = match obj.remove("epoch") {
        None => None,
        Some(Value::String(s)) if valid_epoch(&s) => Some(s),
        Some(_) => {
            return Err(VaultError::Corrupt(format!(
                "decrypted payload has an invalid \"epoch\" (must be a non-empty string of at most {VAULT_ID_MAX_CHARS} chars)"
            )))
        }
    };
    let data = match obj.remove("data") {
        Some(Value::Object(m)) => m,
        _ => {
            return Err(VaultError::Corrupt(
                "decrypted payload has no \"data\" object".into(),
            ))
        }
    };
    Ok(VaultDoc {
        version,
        data,
        epoch,
        rev: None,
    })
}

/// Reads and decrypts the vault. Caller must hold the dir's in-process vault lock (and
/// `vault.lock` when it can be taken). The revision is computed from the very bytes that are
/// decrypted (one read).
fn load_locked(path: &Path, entropy: &[u8]) -> Result<VaultDoc, VaultError> {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VaultDoc::empty()),
        Err(e) => return Err(VaultError::Io(format!("cannot read {}: {e}", path.display()))),
    };
    let Some(blob) = raw.strip_prefix(VAULT_MAGIC.as_slice()) else {
        return Err(VaultError::Corrupt("unknown file header".into()));
    };
    let mut plain = dpapi::unprotect(blob, entropy)?;
    let parsed = parse_doc(&plain);
    wipe(&mut plain);
    let mut doc = parsed?;
    doc.rev = Some(file_rev(&raw));
    Ok(doc)
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..10u64 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) => {
                // Transient sharing violations (AV scanners / indexers holding the target open).
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(20 * (attempt + 1)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

/// Writes `bytes` to `path` atomically: a temp file in the same directory (named after `path`, so
/// `vault.bin` and `vault.rev` never share a temp name) is written, flushed and fsynced, then
/// renamed over `path`. On failure the temp file is removed and `path` is untouched.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let dir = path
        .parent()
        .ok_or_else(|| VaultError::Io(format!("{} has no parent directory", path.display())))?;
    fs::create_dir_all(dir)
        .map_err(|e| VaultError::Io(format!("cannot create {}: {e}", dir.display())))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| VAULT_FILE_NAME.to_owned());
    let tmp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        rename_with_retry(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(format!("cannot write {}: {e}", path.display())));
    }
    Ok(())
}

/// Serializes `value` as JSON into a buffer allocated once with exactly the needed capacity (the
/// length is counted first), so growing by reallocation never leaves unwiped plaintext prefixes
/// in freed buffers. The caller wipes the result; on a failure the partial output is wiped here.
fn to_vec_exact<T: serde::Serialize>(value: &T) -> serde_json::Result<Vec<u8>> {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value)?;
    let mut out = Vec::with_capacity(count.0);
    if let Err(e) = serde_json::to_writer(&mut out, value) {
        wipe(&mut out);
        return Err(e);
    }
    Ok(out)
}

/// Encrypts the payload `{"version", "epoch", "data"}` into a `vault.bin` image (magic + DPAPI
/// blob). The serialized plaintext (one exact-capacity buffer) is wiped.
fn seal_payload(
    version: u64,
    epoch: &str,
    data: &Map<String, Value>,
    entropy: &[u8],
) -> Result<Vec<u8>, VaultError> {
    #[derive(serde::Serialize)]
    struct Payload<'a> {
        version: u64,
        epoch: &'a str,
        data: &'a Map<String, Value>,
    }
    let mut plain = to_vec_exact(&Payload {
        version,
        epoch,
        data,
    })
    .map_err(|e| VaultError::Io(format!("cannot serialize vault: {e}")))?;
    let blob = dpapi::protect(&plain, entropy);
    wipe(&mut plain);
    let blob = blob?;
    let mut file_bytes = Vec::with_capacity(VAULT_MAGIC.len() + blob.len());
    file_bytes.extend_from_slice(VAULT_MAGIC);
    file_bytes.extend_from_slice(&blob);
    Ok(file_bytes)
}

/// Persists a new `vault.bin` image: the sidecar first (the rev of `file_bytes`), then `vault.bin`,
/// both atomically. Caller must hold the dir's in-process vault lock and `vault.lock`. A failed
/// sidecar write changes nothing; a failed `vault.bin` write leaves a sidecar naming bytes that are
/// not on disk, so the next read claims the file again. Returns the rev only when both are written.
fn commit_locked(data_dir: &Path, file_bytes: &[u8]) -> Result<String, VaultError> {
    let rev = file_rev(file_bytes);
    atomic_write(&vault_rev_path(data_dir), rev.as_bytes())?;
    atomic_write(&vault_path(data_dir), file_bytes)?;
    Ok(rev)
}

/// Who asks for a claim: `GET` honours the claim backoff, the read inside `PUT` does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClaimFor {
    Get,
    Put,
}

/// Claims the foreign file `doc` (as read: `rev` of the bytes on disk): new epoch, same version and
/// data, re-encrypted and committed. Returns `(epoch, rev of the claimed bytes)`, or `None` when
/// the claim cannot be done now: no-write mode; a read-only `vault.bin` / `vault.rev` (detected
/// before anything is written: no sidecar write, no rename retries); a `GET` within
/// [`VaultOpts::claim_backoff`] after a failed claim of the same on-disk bytes; or a failed write
/// (which starts that backoff, with one warning per backoff window). The caller then serves the
/// file unclaimed. Records a successful claim in the dir's state. Never logs the epoch (UI-side
/// HMAC key); the version, reason and revs are not secret.
fn try_claim(
    data_dir: &Path,
    doc: &VaultDoc,
    reason: Foreign,
    opts: VaultOpts<'_>,
    state: &mut DirState,
    can_write: bool,
    asker: ClaimFor,
) -> Option<(String, String)> {
    if !can_write {
        tracing::debug!(
            reason = reason.as_str(),
            "vault: {VAULT_LOCK_FILE_NAME} unavailable; served {VAULT_FILE_NAME} unclaimed (epoch null)"
        );
        return None;
    }
    let on_disk = doc.rev.as_deref()?;
    let backing_off = state
        .backoff
        .as_ref()
        .is_some_and(|b| b.rev == on_disk && b.since.elapsed() < opts.claim_backoff);
    if backing_off && asker == ClaimFor::Get {
        tracing::debug!(
            reason = reason.as_str(),
            "vault: a claim of these {VAULT_FILE_NAME} bytes failed recently; served them unclaimed (epoch null) without a new attempt"
        );
        return None;
    }
    // Debug only: every GET of such a file passes here.
    if let Some(name) = readonly_file(data_dir) {
        tracing::debug!(
            reason = reason.as_str(),
            "vault: {name} is read-only; served {VAULT_FILE_NAME} unclaimed (epoch null)"
        );
        return None;
    }
    let epoch = new_epoch();
    let claimed = seal_payload(doc.version, &epoch, &doc.data, opts.entropy).and_then(|file_bytes| {
        opts.probe_before_write(data_dir, "claim");
        commit_locked(data_dir, &file_bytes)
    });
    match claimed {
        Ok(rev) => {
            tracing::info!(
                reason = reason.as_str(),
                version = doc.version,
                "vault: {VAULT_FILE_NAME} was not written by this engine; claimed it as a new lineage (same version and data)"
            );
            note_written(state, &epoch, doc.version, &rev);
            Some((epoch, rev))
        }
        // A PUT tried again within the window: the window keeps its one warning.
        Err(e) if backing_off => {
            tracing::debug!(
                reason = reason.as_str(),
                error = e.log_text(),
                "vault: the claim of {VAULT_FILE_NAME} failed again within the backoff; served it unclaimed (epoch null)"
            );
            None
        }
        Err(e) => {
            tracing::warn!(
                reason = reason.as_str(),
                error = e.log_text(),
                backoff_secs = opts.claim_backoff.as_secs(),
                "vault: could not claim {VAULT_FILE_NAME}; served it unclaimed (epoch null); GETs of the same bytes skip the claim for the backoff"
            );
            state.backoff = Some(ClaimBackoff {
                rev: on_disk.to_owned(),
                since: Instant::now(),
            });
            None
        }
    }
}

/// Claims the foreign file `doc` if possible (see [`try_claim`]); otherwise it stays unclaimed:
/// `epoch` `None`, `rev` of the bytes on disk (lineage unknown).
fn settle_foreign(
    data_dir: &Path,
    mut doc: VaultDoc,
    reason: Foreign,
    opts: VaultOpts<'_>,
    state: &mut DirState,
    can_write: bool,
    asker: ClaimFor,
) -> VaultDoc {
    match try_claim(data_dir, &doc, reason, opts, state, can_write, asker) {
        Some((epoch, rev)) => {
            doc.epoch = Some(epoch);
            doc.rev = Some(rev);
        }
        None => doc.epoch = None,
    }
    doc
}

/// The one read of `GET` and `PUT`: reads and decrypts the vault and applies claim rules 1-3.
/// Returns the file as it is on disk (the payload's epoch, `rev` of those bytes) and why it is
/// foreign, if it is; nothing is written. An own file is recorded in the lineage marks. Decrypt /
/// parse failures propagate unchanged (such a file is never written). Caller must hold the dir's
/// in-process vault lock (`state` is what it guards) and, when it can be taken, `vault.lock`.
fn inspect_locked(
    data_dir: &Path,
    entropy: &[u8],
    state: &mut DirState,
) -> Result<(VaultDoc, Option<Foreign>), VaultError> {
    let doc = load_locked(&vault_path(data_dir), entropy)?;
    let Some(rev) = doc.rev.as_deref() else {
        // No file: nothing to claim; nothing is written and the sidecar is left as it is.
        return Ok((doc, None));
    };
    let sidecar = read_sidecar(data_dir);
    let reason = foreign_reason(rev, doc.epoch.as_deref(), doc.version, sidecar.as_deref(), &state.lineages);
    if reason.is_none() {
        // Own files always have an epoch (rule 2).
        if let Some(epoch) = doc.epoch.as_deref() {
            note_mark(state, epoch, doc.version, rev);
        }
    }
    Ok((doc, reason))
}

/// The compare-and-write half of `PUT` on `current`, as [`inspect_locked`] read it: an own file,
/// no file, or a foreign file whose epoch was cleared (it is written with a new one). Caller must
/// hold the dir's in-process vault lock and `vault.lock`.
fn put_locked(
    data_dir: &Path,
    current: VaultDoc,
    base_version: u64,
    base_rev: &BaseRev,
    data: Map<String, Value>,
    opts: VaultOpts<'_>,
    state: &mut DirState,
) -> Result<VaultWrite, VaultError> {
    if !current.accepts(base_version, base_rev) {
        return Err(current.into_conflict());
    }
    // An own file keeps its lineage. Creating the vault from no file starts a new one, and so does
    // writing a foreign file (lineage not trusted, or unknown): this write is its claim.
    let epoch = current.epoch.unwrap_or_else(new_epoch);
    drop(current.data);
    let new_version = base_version
        .checked_add(1)
        .ok_or_else(|| VaultError::Corrupt("vault version counter overflow".into()))?;
    // Fail before anything is written (no sidecar naming bytes that never reach the disk).
    if let Some(name) = readonly_file(data_dir) {
        return Err(VaultError::Io(format!(
            "cannot write {}: {name} has the read-only attribute",
            data_dir.join(name).display()
        )));
    }
    let file_bytes = seal_payload(new_version, &epoch, &data, opts.entropy)?;
    drop(data);
    opts.probe_before_write(data_dir, "put");
    let rev = commit_locked(data_dir, &file_bytes)?;
    note_written(state, &epoch, new_version, &rev);
    Ok(VaultWrite {
        version: new_version,
        rev,
        epoch,
    })
}

/// Per-call parameters; the tests inject another entropy, a short lock budget or claim backoff,
/// and a probe inside the critical section.
#[derive(Clone, Copy)]
struct VaultOpts<'a> {
    entropy: &'a [u8],
    /// Lock budget of one request (in-process vault lock and `vault.lock` together), from its start.
    lock_timeout: Duration,
    /// How long `GET`s of the same on-disk bytes skip the claim after a claim write failed.
    claim_backoff: Duration,
    /// Called inside the critical section (both locks held) right before a claim write
    /// (`"claim"`) and a `PUT` write (`"put"`), with the data dir.
    #[cfg(test)]
    before_write: Option<&'a (dyn Fn(&Path, &'static str) + Sync)>,
}

const DEFAULT_OPTS: VaultOpts<'static> = VaultOpts {
    entropy: VAULT_DPAPI_ENTROPY,
    lock_timeout: VAULT_LOCK_TIMEOUT,
    claim_backoff: VAULT_CLAIM_BACKOFF,
    #[cfg(test)]
    before_write: None,
};

impl VaultOpts<'_> {
    /// Runs the test probe `before_write` (nothing outside unit tests).
    fn probe_before_write(&self, _data_dir: &Path, _what: &'static str) {
        #[cfg(test)]
        {
            if let Some(probe) = self.before_write {
                probe(_data_dir, _what);
            }
        }
    }
}

impl VaultDoc {
    /// Whether a `PUT` precondition (`baseVersion`, `baseRev`) holds for this file.
    fn accepts(&self, base_version: u64, base_rev: &BaseRev) -> bool {
        base_version == self.version && base_rev.matches(self.rev.as_deref())
    }

    /// The 409 that describes this file.
    fn into_conflict(self) -> VaultError {
        VaultError::Conflict {
            current: self.version,
            rev: self.rev,
            epoch: self.epoch,
        }
    }
}

/// `GET` of a request that started at `started`: its one lock budget covers the dir's in-process
/// vault lock and `vault.lock`.
fn read_vault_with(
    data_dir: &Path,
    opts: VaultOpts<'_>,
    started: Instant,
) -> Result<VaultDoc, VaultError> {
    if !dpapi::SUPPORTED {
        return Err(VaultError::Unsupported);
    }
    let deadline = started + opts.lock_timeout;
    let slot = dir_slot(data_dir);
    let mut state = vault_lock_until(&slot, deadline)?;
    read_vault_locked(data_dir, opts, deadline, &mut state)
}

/// `GET` once the dir's in-process vault lock is held (`state` is what it guards): takes
/// `vault.lock` (by `deadline`) for the read and a possible claim (no-write mode when it cannot be
/// opened or locked for another reason than contention, see [`lock_data_dir`]). A foreign file is
/// claimed before answering, or served unclaimed when that cannot be done.
fn read_vault_locked(
    data_dir: &Path,
    opts: VaultOpts<'_>,
    deadline: Instant,
    state: &mut DirState,
) -> Result<VaultDoc, VaultError> {
    let lock = lock_data_dir(data_dir, deadline, false)?;
    let can_write = matches!(lock, DirLock::Held { .. });
    let (doc, foreign) = inspect_locked(data_dir, opts.entropy, state)?;
    let doc = match foreign {
        None => doc,
        Some(reason) => settle_foreign(data_dir, doc, reason, opts, state, can_write, ClaimFor::Get),
    };
    drop(lock);
    Ok(doc)
}

/// `PUT` of a request that started at `started` (see [`read_vault_with`]).
fn write_vault_with(
    data_dir: &Path,
    base_version: u64,
    base_rev: &BaseRev,
    data: Map<String, Value>,
    opts: VaultOpts<'_>,
    started: Instant,
) -> Result<VaultWrite, VaultError> {
    if !dpapi::SUPPORTED {
        return Err(VaultError::Unsupported);
    }
    let deadline = started + opts.lock_timeout;
    // A missing data dir is created first, so it is looked up under its canonical key (a failure
    // shows up as no-write mode below).
    let _ = fs::create_dir_all(data_dir);
    let slot = dir_slot(data_dir);
    let mut state = vault_lock_until(&slot, deadline)?;
    write_vault_locked(data_dir, base_version, base_rev, data, opts, deadline, &mut state)
}

/// `PUT` once the dir's in-process vault lock is held: takes `vault.lock` (required, by
/// `deadline`) for the whole read -> detect -> compare -> claim or write sequence.
///
/// A foreign file is NOT claimed before the compare (the page may hold exactly the bytes on disk,
/// e.g. it was served them unclaimed): `baseVersion` / `baseRev` are checked against the on-disk
/// version and rev. A match writes the new content with a NEW epoch (that write is the claim); a
/// mismatch claims the file if possible (else it stays unclaimed) and the 409 describes the
/// result. Own files and no file: compare, then write (keeping the epoch; a new one from no file).
fn write_vault_locked(
    data_dir: &Path,
    base_version: u64,
    base_rev: &BaseRev,
    data: Map<String, Value>,
    opts: VaultOpts<'_>,
    deadline: Instant,
    state: &mut DirState,
) -> Result<VaultWrite, VaultError> {
    let lock = lock_data_dir(data_dir, deadline, true)?;
    if let DirLock::Unavailable { why } = &lock {
        return Err(VaultError::Io(format!("{why}; the vault cannot be written without it")));
    }
    // Decrypt failures / corruption propagate here, so an unreadable vault is never overwritten.
    let (mut current, foreign) = inspect_locked(data_dir, opts.entropy, state)?;
    if let Some(reason) = foreign {
        // Its lineage is not trusted: a write starts a new one.
        current.epoch = None;
        if !current.accepts(base_version, base_rev) {
            let settled = settle_foreign(data_dir, current, reason, opts, state, true, ClaimFor::Put);
            return Err(settled.into_conflict());
        }
    }
    let written = put_locked(data_dir, current, base_version, base_rev, data, opts, state);
    drop(lock);
    // This write was the claim of a foreign file: log it like a GET's claim (never the epoch), so
    // the engine log explains the new lineage also when no GET saw the file first.
    if let (Some(reason), Ok(w)) = (foreign, &written) {
        tracing::info!(
            reason = reason.as_str(),
            version = w.version,
            "vault: {VAULT_FILE_NAME} was not written by this engine; claimed it as a new lineage by writing this PUT over it (new version and data)"
        );
    }
    written
}

/// Reads and decrypts `<data_dir>/vault.bin` (`{version: 0, data: {}}`, no rev, no epoch when it
/// does not exist yet), claiming it first when this engine did not write it (unclaimed, with
/// epoch `None`, when that is not possible).
pub fn read_vault(data_dir: &Path) -> Result<VaultDoc, VaultError> {
    read_vault_with(data_dir, DEFAULT_OPTS, Instant::now())
}

/// Replaces the vault contents if `base_version` matches the stored version and `base_rev` the
/// revision of the bytes on disk; returns the new version, the revision just written and the
/// epoch (a new one when the file was foreign, see [`write_vault_locked`]).
pub fn write_vault(
    data_dir: &Path,
    base_version: u64,
    base_rev: &BaseRev,
    data: Map<String, Value>,
) -> Result<VaultWrite, VaultError> {
    write_vault_with(data_dir, base_version, base_rev, data, DEFAULT_OPTS, Instant::now())
}

/// A parsed `PUT /api/vault` body.
struct PutBody {
    base_version: u64,
    base_rev: BaseRev,
    data: Map<String, Value>,
}

impl fmt::Debug for PutBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutBody")
            .field("base_version", &self.base_version)
            .field("base_rev", &self.base_rev)
            .field("data", &KeyCount(self.data.len()))
            .finish()
    }
}

/// Parses a `PUT /api/vault` body: `{"baseVersion": <u64>, "data": <object>, "baseRev"?: <string|null>}`.
fn parse_put_body(raw: &[u8]) -> Result<PutBody, String> {
    let value: Value =
        serde_json::from_slice(raw).map_err(|e| format!("Invalid JSON body: {e}"))?;
    let Value::Object(mut obj) = value else {
        return Err(
            "Body must be a JSON object {\"baseVersion\": <integer>, \"data\": <object>}".into(),
        );
    };
    let base_version = match obj.get("baseVersion") {
        None | Some(Value::Null) => return Err("Missing baseVersion".into()),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "baseVersion must be a non-negative integer".to_string())?,
    };
    let data = match obj.remove("data") {
        Some(Value::Object(m)) => m,
        None | Some(Value::Null) => return Err("Missing data (must be a JSON object)".into()),
        Some(_) => return Err("data must be a JSON object".into()),
    };
    let base_rev = match obj.remove("baseRev") {
        None => BaseRev::Any,
        Some(Value::Null) => BaseRev::NoFile,
        Some(Value::String(s)) if s.chars().count() <= VAULT_ID_MAX_CHARS => BaseRev::Is(s),
        Some(_) => return Err("baseRev must be a string or null".into()),
    };
    Ok(PutBody {
        base_version,
        base_rev,
        data,
    })
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    mime == "application/json" || (mime.starts_with("application/") && mime.ends_with("+json"))
}

fn err(status: StatusCode, msg: impl ToString) -> Response {
    no_store(crate::json_err(status, msg))
}

/// `GET /api/vault` -> `{"version": u64, "data": {...}, "rev": string|null, "epoch": string|null}`.
pub async fn handle_vault_get(State(st): State<Arc<AppState>>) -> Response {
    // The lock budget counts from here, not from when the blocking task gets a thread.
    let started = Instant::now();
    let data_dir = st.config.data_dir.clone();
    match tokio::task::spawn_blocking(move || read_vault_with(&data_dir, DEFAULT_OPTS, started)).await {
        Ok(Ok(doc)) => no_store(
            Json(json!({
                "version": doc.version,
                "data": Value::Object(doc.data),
                "rev": doc.rev,
                "epoch": doc.epoch,
            }))
            .into_response(),
        ),
        Ok(Err(e)) => e.into_http(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("vault task failed: {e}")),
    }
}

/// `PUT /api/vault` with `{"baseVersion": u64, "data": {...}, "baseRev"?: string|null}` ->
/// `{"version": u64, "rev": string, "epoch": string}`.
pub async fn handle_vault_put(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let started = Instant::now();
    if !dpapi::SUPPORTED {
        return VaultError::Unsupported.into_http();
    }
    let body = match body {
        Ok(b) => b,
        Err(rej) => {
            let status = rej.status();
            let msg = if status == StatusCode::PAYLOAD_TOO_LARGE {
                format!(
                    "Vault payload exceeds the {} MiB limit",
                    VAULT_MAX_BODY_BYTES / (1024 * 1024)
                )
            } else {
                format!("Failed to read vault payload: {}", rej.body_text())
            };
            return err(status, msg);
        }
    };
    if !is_json_content_type(&headers) {
        return err(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }
    let PutBody {
        base_version,
        base_rev,
        data,
    } = match parse_put_body(&body) {
        Ok(v) => v,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    drop(body);
    let data_dir = st.config.data_dir.clone();
    match tokio::task::spawn_blocking(move || {
        write_vault_with(&data_dir, base_version, &base_rev, data, DEFAULT_OPTS, started)
    })
    .await
    {
        Ok(Ok(w)) => no_store(
            Json(json!({ "version": w.version, "rev": w.rev, "epoch": w.epoch })).into_response(),
        ),
        Ok(Err(e)) => e.into_http(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("vault task failed: {e}")),
    }
}

/// Best-effort wipe of a plaintext buffer before it is dropped / freed (shared with `updater`).
pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    wipe(buf);
}

/// Rename with transient Windows sharing-violation retries (shared with `updater`).
pub(crate) fn rename_with_retry_io(from: &Path, to: &Path) -> std::io::Result<()> {
    rename_with_retry(from, to)
}

/// Whether Windows DPAPI is supported on this build target (shared with `updater`).
pub(crate) fn dpapi_supported() -> bool {
    dpapi::SUPPORTED
}

/// DPAPI current-user encryption with caller-supplied app-specific entropy (shared with `updater`).
pub(crate) fn dpapi_protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
    dpapi::protect(plain, entropy)
}

/// DPAPI current-user decryption with caller-supplied app-specific entropy (shared with `updater`).
pub(crate) fn dpapi_unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
    dpapi::unprotect(blob, entropy)
}

#[cfg(windows)]
mod dpapi {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    use super::VaultError;

    pub const SUPPORTED: bool = true;

    fn in_blob(data: &[u8]) -> Option<CRYPT_INTEGER_BLOB> {
        Some(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).ok()?,
            pbData: data.as_ptr() as *mut u8,
        })
    }

    /// Copies a DPAPI-allocated output blob, optionally wipes it, then releases it with `LocalFree`.
    ///
    /// # Safety
    /// `blob` must come from a successful `CryptProtectData`/`CryptUnprotectData` call.
    unsafe fn take_out(blob: CRYPT_INTEGER_BLOB, wipe_after: bool) -> Vec<u8> {
        if blob.pbData.is_null() {
            return Vec::new();
        }
        let slice = std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let out = slice.to_vec();
        if wipe_after {
            super::wipe(slice);
        }
        LocalFree(blob.pbData as _);
        out
    }

    /// `CryptProtectData`, current-user scope, never shows UI.
    pub fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (Some(input), Some(ent)) = (in_blob(plain), in_blob(entropy)) else {
            return Err(VaultError::Io("vault payload too large for DPAPI".into()));
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: all pointers reference live buffers for the duration of the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                &ent,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            let os = std::io::Error::last_os_error();
            return Err(VaultError::Io(format!("CryptProtectData failed: {os}")));
        }
        // SAFETY: `out` was filled by a successful CryptProtectData call.
        Ok(unsafe { take_out(out, false) })
    }

    /// `CryptUnprotectData`; fails for blobs created by another user / machine or with other entropy.
    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (Some(input), Some(ent)) = (in_blob(blob), in_blob(entropy)) else {
            return Err(VaultError::Corrupt("vault file too large".into()));
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: all pointers reference live buffers for the duration of the call.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &ent,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            let os = std::io::Error::last_os_error();
            return Err(VaultError::Decrypt(format!("CryptUnprotectData failed: {os}")));
        }
        // SAFETY: `out` was filled by a successful CryptUnprotectData call.
        Ok(unsafe { take_out(out, true) })
    }
}

#[cfg(not(windows))]
mod dpapi {
    use super::VaultError;

    pub const SUPPORTED: bool = false;

    pub fn protect(_plain: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub fn unprotect(_blob: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }
}

#[cfg(test)]
mod vault_tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("km_vault_{tag}_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    /// Builds a `vault.bin` image (magic + DPAPI blob) for `payload` with this app's entropy, e.g. a
    /// vault written by v2.1.4 or older (no `epoch`).
    #[cfg(windows)]
    fn seal(payload: &[u8]) -> Vec<u8> {
        let mut file = VAULT_MAGIC.to_vec();
        file.extend_from_slice(&dpapi::protect(payload, VAULT_DPAPI_ENTROPY).unwrap());
        file
    }

    /// Decrypts a `vault.bin` image back to its JSON payload.
    #[cfg(windows)]
    fn unseal(file: &[u8]) -> Value {
        let blob = file.strip_prefix(VAULT_MAGIC.as_slice()).unwrap();
        serde_json::from_slice(&dpapi::unprotect(blob, VAULT_DPAPI_ENTROPY).unwrap()).unwrap()
    }

    #[cfg(windows)]
    fn conflict_of<T: std::fmt::Debug>(r: Result<T, VaultError>) -> (u64, Option<String>, Option<String>) {
        match r {
            Err(VaultError::Conflict {
                current,
                rev,
                epoch,
            }) => (current, rev, epoch),
            other => panic!("expected conflict, got {other:?}"),
        }
    }

    #[cfg(windows)]
    fn is_epoch_id(e: &str) -> bool {
        e.len() == 32 && e.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }

    /// Raw contents of the revision sidecar.
    #[cfg(windows)]
    fn sidecar_text(dir: &Path) -> Option<String> {
        fs::read_to_string(vault_rev_path(dir)).ok()
    }

    /// Runs `f` on the in-memory state of `dir`, holding its in-process vault lock (blocking).
    #[cfg(windows)]
    fn with_state<T>(dir: &Path, f: impl FnOnce(&mut DirState) -> T) -> T {
        let slot = dir_slot(dir);
        let mut state = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut state)
    }

    /// The lineage mark of `epoch` in `dir`: (highest version seen, rev at it).
    #[cfg(windows)]
    fn mark_of(dir: &Path, epoch: &str) -> Option<(u64, String)> {
        with_state(dir, |s| {
            s.lineages.iter().find(|l| l.epoch == epoch).map(|l| (l.version, l.rev.clone()))
        })
    }

    /// Number of lineages remembered for `dir`.
    #[cfg(windows)]
    fn mark_count(dir: &Path) -> usize {
        with_state(dir, |s| s.lineages.len())
    }

    /// The rev of the bytes whose claim failed last in `dir`, while its backoff is recorded.
    #[cfg(windows)]
    fn backoff_rev(dir: &Path) -> Option<String> {
        with_state(dir, |s| s.backoff.as_ref().map(|b| b.rev.clone()))
    }

    /// Simulates another engine process on the same data dir (or this one after a restart): it
    /// has no in-memory state for `dir`.
    #[cfg(windows)]
    fn forget_mark(dir: &Path) {
        with_state(dir, |s| *s = DirState::default());
    }

    /// Simulates the in-memory marks another process holds for `dir`: only this one lineage.
    #[cfg(windows)]
    fn set_mark(dir: &Path, epoch: &str, version: u64, rev: &str) {
        with_state(dir, |s| {
            s.lineages = vec![Lineage {
                epoch: epoch.to_owned(),
                version,
                rev: rev.to_owned(),
            }]
        });
    }

    /// Sets / clears the read-only attribute (what a restore from a backup medium may leave).
    #[cfg(windows)]
    fn set_readonly(p: &Path, readonly: bool) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        perm.set_readonly(readonly);
        fs::set_permissions(p, perm).unwrap();
    }

    /// Opens `p` for reading WITHOUT `FILE_SHARE_DELETE`: while the handle lives the file can still
    /// be read, but a rename over it fails (an antivirus scanner / indexer holding it). Real write
    /// failure injection that the read-only pre-check does not catch.
    #[cfg(windows)]
    fn hold_open(p: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x1;
        fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(p).unwrap()
    }

    /// Short lock budget for the lock tests.
    #[cfg(windows)]
    fn opts_timeout(ms: u64) -> VaultOpts<'static> {
        VaultOpts {
            lock_timeout: Duration::from_millis(ms),
            ..DEFAULT_OPTS
        }
    }

    /// The default options, but the claim backoff has always run out: a `GET` retries a failed
    /// claim at once (as after the 30 s).
    #[cfg(windows)]
    fn no_backoff() -> VaultOpts<'static> {
        VaultOpts {
            claim_backoff: Duration::ZERO,
            ..DEFAULT_OPTS
        }
    }

    /// `GET` with `opts`, the request starting now.
    #[cfg(windows)]
    fn read_with(dir: &Path, opts: VaultOpts<'_>) -> Result<VaultDoc, VaultError> {
        read_vault_with(dir, opts, Instant::now())
    }

    /// `PUT` with `opts`, the request starting now.
    #[cfg(windows)]
    fn write_with(
        dir: &Path,
        base_version: u64,
        base_rev: &BaseRev,
        data: Map<String, Value>,
        opts: VaultOpts<'_>,
    ) -> Result<VaultWrite, VaultError> {
        write_vault_with(dir, base_version, base_rev, data, opts, Instant::now())
    }

    /// Runs `f` with the in-process vault lock of `dir` already held and returns how long `f` took:
    /// the timing of one request without the lock wait. `f` gets the request's lock deadline
    /// (`lock_timeout` from now).
    #[cfg(windows)]
    fn timed<T>(dir: &Path, lock_timeout: Duration, f: impl FnOnce(Instant, &mut DirState) -> T) -> (T, Duration) {
        with_state(dir, |state| {
            let t = Instant::now();
            let out = f(t + lock_timeout, state);
            (out, t.elapsed())
        })
    }

    /// `GET` of `dir`, timed (see [`timed`]).
    #[cfg(windows)]
    fn timed_read(dir: &Path, opts: VaultOpts<'_>) -> (Result<VaultDoc, VaultError>, Duration) {
        timed(dir, opts.lock_timeout, |deadline, s| read_vault_locked(dir, opts, deadline, s))
    }

    /// `PUT` on `dir`, timed (see [`timed`]).
    #[cfg(windows)]
    fn timed_write(
        dir: &Path,
        base_version: u64,
        base_rev: &BaseRev,
        data: Map<String, Value>,
        opts: VaultOpts<'_>,
    ) -> (Result<VaultWrite, VaultError>, Duration) {
        timed(dir, opts.lock_timeout, |deadline, s| {
            write_vault_locked(dir, base_version, base_rev, data, opts, deadline, s)
        })
    }

    /// Runs `f` with every `tracing` event of this thread (all levels) captured; returns the text.
    #[cfg(windows)]
    fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
        let logs = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        // With exactly one live dispatcher tracing-core computes callsite interest from the
        // registering thread's default, so a callsite first hit by a parallel test thread would be
        // cached as "never" for this thread too. A second live dispatcher makes the interest the
        // union of all dispatchers (checked per event), so the capture is deterministic.
        let _keep_interest_per_event = tracing::Dispatch::new(tracing_subscriber::registry());
        let out = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        (out, logs.text())
    }

    /// Clears the read-only attribute of a file when dropped (also when a test panics).
    #[cfg(windows)]
    struct ClearReadonly(PathBuf);

    #[cfg(windows)]
    impl Drop for ClearReadonly {
        fn drop(&mut self) {
            if let Ok(meta) = fs::metadata(&self.0) {
                let mut perm = meta.permissions();
                perm.set_readonly(false);
                let _ = fs::set_permissions(&self.0, perm);
            }
        }
    }

    /// Names of the files in `dir` other than `vault.bin`, `vault.rev` and `vault.lock` (temp files
    /// left behind).
    #[cfg(windows)]
    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != VAULT_FILE_NAME && n != VAULT_REV_FILE_NAME && n != VAULT_LOCK_FILE_NAME)
            .collect()
    }

    /// `(vault.bin, vault.rev)` bytes.
    #[cfg(windows)]
    fn both_files(dir: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
        (fs::read(vault_path(dir)).unwrap(), fs::read(vault_rev_path(dir)).ok())
    }

    /// Writes `n` versions like a rev-aware UI page (each write carries the previous version + rev),
    /// starting from no file; `data(v)` is the data of version `v`. Returns every write result.
    #[cfg(windows)]
    fn write_chain(dir: &Path, n: u64, data: impl Fn(u64) -> Value) -> Vec<VaultWrite> {
        let mut out: Vec<VaultWrite> = Vec::new();
        for v in 0..n {
            let base = out.last().map_or(BaseRev::NoFile, |w| BaseRev::Is(w.rev.clone()));
            out.push(write_vault(dir, v, &base, obj(data(v + 1))).unwrap());
        }
        out
    }

    /// Captures `tracing` output of the current thread.
    #[cfg(windows)]
    #[derive(Clone, Default)]
    struct LogBuf(Arc<Mutex<Vec<u8>>>);

    #[cfg(windows)]
    impl LogBuf {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    #[cfg(windows)]
    impl Write for LogBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(windows)]
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
        type Writer = LogBuf;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn parse_put_body_validates_shape() {
        let p = parse_put_body(br#"{"baseVersion":3,"data":{"a":1}}"#).unwrap();
        assert_eq!(p.base_version, 3);
        assert_eq!(p.base_rev, BaseRev::Any, "no baseRev: only the version is checked");
        assert_eq!(p.data.get("a"), Some(&json!(1)));
        assert!(parse_put_body(br#"{"baseVersion":0,"data":[1,2]}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0,"data":"x"}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0,"data":null}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":-1,"data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":1.5,"data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":"1","data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"data":{}}"#).is_err());
        assert!(parse_put_body(br#"[]"#).is_err());
        assert!(parse_put_body(b"not json").is_err());
    }

    #[test]
    fn parse_put_body_base_rev() {
        let p = parse_put_body(br#"{"baseVersion":2,"data":{},"baseRev":"0123abcd"}"#).unwrap();
        assert_eq!(p.base_rev, BaseRev::Is("0123abcd".into()));
        let p = parse_put_body(br#"{"baseVersion":0,"data":{},"baseRev":null}"#).unwrap();
        assert_eq!(p.base_rev, BaseRev::NoFile);
        // Empty string is a (never matching) rev, not a format error: it is answered with 409.
        let p = parse_put_body(br#"{"baseVersion":0,"data":{},"baseRev":""}"#).unwrap();
        assert_eq!(p.base_rev, BaseRev::Is(String::new()));
        let max = "f".repeat(VAULT_ID_MAX_CHARS);
        let p = parse_put_body(format!(r#"{{"baseVersion":0,"data":{{}},"baseRev":"{max}"}}"#).as_bytes())
            .unwrap();
        assert_eq!(p.base_rev, BaseRev::Is(max));
        let too_long = "f".repeat(VAULT_ID_MAX_CHARS + 1);
        for bad in [
            r#"{"baseVersion":0,"data":{},"baseRev":1}"#.to_string(),
            r#"{"baseVersion":0,"data":{},"baseRev":true}"#.to_string(),
            r#"{"baseVersion":0,"data":{},"baseRev":["a"]}"#.to_string(),
            r#"{"baseVersion":0,"data":{},"baseRev":{"rev":"a"}}"#.to_string(),
            format!(r#"{{"baseVersion":0,"data":{{}},"baseRev":"{too_long}"}}"#),
        ] {
            assert_eq!(
                parse_put_body(bad.as_bytes()).unwrap_err(),
                "baseRev must be a string or null",
                "body {bad}"
            );
        }
        // baseVersion stays required even with a baseRev.
        assert!(parse_put_body(br#"{"data":{},"baseRev":null}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":null,"data":{},"baseRev":"ab"}"#).is_err());
    }

    #[test]
    fn base_rev_matching() {
        assert!(BaseRev::Any.matches(None));
        assert!(BaseRev::Any.matches(Some("ab")));
        assert!(BaseRev::NoFile.matches(None));
        assert!(!BaseRev::NoFile.matches(Some("ab")));
        assert!(BaseRev::Is("ab".into()).matches(Some("ab")));
        assert!(!BaseRev::Is("ab".into()).matches(Some("AB")), "exact match, no case folding");
        assert!(!BaseRev::Is("ab".into()).matches(None));
    }

    #[test]
    fn file_rev_is_sha256_prefix_lowercase_hex() {
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223 b00361a396177a9cb410ff61f20015ad
        assert_eq!(file_rev(b"abc"), "ba7816bf8f01cfea414140de5dae2223");
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb924 27ae41e4649b934ca495991b7852b855
        assert_eq!(file_rev(b""), "e3b0c44298fc1c149afbf4c8996fb924");
        let r = file_rev(b"KMVAULT1 anything");
        assert_eq!(r.len(), VAULT_REV_HEX_LEN);
        assert!(r.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{r}");
    }

    #[test]
    fn json_content_type_detection() {
        let mut h = HeaderMap::new();
        assert!(!is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
        assert!(is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/merge-patch+json"));
        assert!(is_json_content_type(&h));
    }

    #[test]
    fn parse_doc_rejects_malformed_payloads() {
        assert!(matches!(parse_doc(b"{}"), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":1}"#), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":1,"data":[]}"#), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":-1,"data":{}}"#), Err(VaultError::Corrupt(_))));
        let ok = parse_doc(br#"{"version":7,"data":{"k":"v"}}"#).unwrap();
        assert_eq!(ok.version, 7);
        assert_eq!(ok.data.get("k"), Some(&json!("v")));
        assert_eq!(ok.epoch, None, "pre-v2.1.5 payload has no epoch");
        assert_eq!(ok.rev, None, "rev is not part of the payload");
    }

    #[test]
    fn parse_doc_validates_epoch() {
        let ok = parse_doc(br#"{"version":2,"epoch":"e1","data":{}}"#).unwrap();
        assert_eq!(ok.epoch.as_deref(), Some("e1"));
        let max = "e".repeat(VAULT_ID_MAX_CHARS);
        let ok = parse_doc(format!(r#"{{"version":2,"epoch":"{max}","data":{{}}}}"#).as_bytes()).unwrap();
        assert_eq!(ok.epoch, Some(max));
        // Exactly 128 chars, counted as chars (not UTF-8 bytes).
        let max_wide = "\u{00e9}".repeat(VAULT_ID_MAX_CHARS);
        let ok = parse_doc(format!(r#"{{"version":2,"epoch":"{max_wide}","data":{{}}}}"#).as_bytes())
            .unwrap();
        assert_eq!(ok.epoch, Some(max_wide));
        let too_long = "e".repeat(VAULT_ID_MAX_CHARS + 1);
        for bad in [
            r#"{"version":2,"epoch":"","data":{}}"#.to_string(),
            r#"{"version":2,"epoch":null,"data":{}}"#.to_string(),
            r#"{"version":2,"epoch":5,"data":{}}"#.to_string(),
            r#"{"version":2,"epoch":["x"],"data":{}}"#.to_string(),
            r#"{"version":2,"epoch":{"id":"x"},"data":{}}"#.to_string(),
            format!(r#"{{"version":2,"epoch":"{too_long}","data":{{}}}}"#),
        ] {
            assert!(matches!(parse_doc(bad.as_bytes()), Err(VaultError::Corrupt(_))), "payload {bad}");
        }
        // The error text never echoes the stored value (the epoch is a UI-side HMAC key).
        let marker = format!("EPOCHVALUE{}", "z".repeat(VAULT_ID_MAX_CHARS));
        for bad in [
            format!(r#"{{"version":2,"epoch":"{marker}","data":{{}}}}"#),
            format!(r#"{{"version":2,"epoch":["{marker}"],"data":{{}}}}"#),
            format!(r#"{{"version":2,"epoch":{{"id":"{marker}"}},"data":{{}}}}"#),
        ] {
            let Err(VaultError::Corrupt(msg)) = parse_doc(bad.as_bytes()) else {
                panic!("expected corrupt for {bad}");
            };
            assert!(!msg.contains("EPOCHVALUE") && !msg.contains("zzzz"), "{msg}");
        }
    }

    fn lineage(epoch: &str, version: u64, rev: &str) -> Lineage {
        Lineage {
            epoch: epoch.into(),
            version,
            rev: rev.into(),
        }
    }

    #[test]
    fn claim_rules_detect_foreign_files() {
        let rev = "0123456789abcdef0123456789abcdef";
        let other = "fedcba9876543210fedcba9876543210";
        let none: &[Lineage] = &[];
        // Rule 1: the sidecar is missing or names other bytes (also when the mark agrees).
        assert_eq!(foreign_reason(rev, Some("E"), 5, None, none), Some(Foreign::Sidecar));
        assert_eq!(foreign_reason(rev, Some("E"), 5, Some(other), none), Some(Foreign::Sidecar));
        assert_eq!(
            foreign_reason(rev, Some("E"), 5, Some(other), &[lineage("E", 5, rev)]),
            Some(Foreign::Sidecar)
        );
        // Rule 2: no epoch in the payload, even with a matching sidecar.
        assert_eq!(foreign_reason(rev, None, 5, Some(rev), none), Some(Foreign::NoEpoch));
        // Rule 3: a known lineage, but it has seen a higher version ...
        assert_eq!(
            foreign_reason(rev, Some("E"), 5, Some(rev), &[lineage("E", 7, other)]),
            Some(Foreign::BehindMark)
        );
        // ... or the same version as another file (other rev).
        assert_eq!(
            foreign_reason(rev, Some("E"), 5, Some(rev), &[lineage("E", 5, other)]),
            Some(Foreign::BehindMark)
        );
        // ... also when other lineages were seen after it (R3-3: every known lineage counts).
        assert_eq!(
            foreign_reason(rev, Some("E"), 5, Some(rev), &[lineage("E", 7, other), lineage("E2", 1, other)]),
            Some(Foreign::BehindMark)
        );
        // Own files: no claim.
        assert_eq!(foreign_reason(rev, Some("E"), 5, Some(rev), none), None, "fresh process / restart");
        assert_eq!(foreign_reason(rev, Some("E"), 5, Some(rev), &[lineage("E", 5, rev)]), None);
        assert_eq!(
            foreign_reason(rev, Some("E"), 7, Some(rev), &[lineage("E", 5, other)]),
            None,
            "another process on the same data dir wrote ahead"
        );
        assert_eq!(
            foreign_reason(rev, Some("F"), 1, Some(rev), &[lineage("E", 9, other)]),
            None,
            "another process claimed a new lineage: no ping-pong"
        );
        // Reasons logged for a claim never carry the epoch.
        for f in [Foreign::Sidecar, Foreign::NoEpoch, Foreign::BehindMark] {
            assert!(!f.as_str().is_empty());
        }
    }

    #[test]
    fn lineage_marks_keep_max_version_per_epoch_and_evict_least_recently_updated() {
        let mut a = DirState::default();
        let (r1, r2, r3) = ("1".repeat(32), "2".repeat(32), "3".repeat(32));
        note_mark(&mut a, "E", 5, &r1);
        assert_eq!(a.lineages, vec![lineage("E", 5, &r1)]);
        note_mark(&mut a, "E", 3, &r2);
        assert_eq!(a.lineages, vec![lineage("E", 5, &r1)], "same epoch: max(version), rev at the max");
        note_mark(&mut a, "E", 8, &r3);
        assert_eq!(a.lineages, vec![lineage("E", 8, &r3)]);
        note_mark(&mut a, "F", 2, &r1);
        assert_eq!(
            a.lineages,
            vec![lineage("E", 8, &r3), lineage("F", 2, &r1)],
            "other epoch: added, the old lineage is kept"
        );
        // Updating E makes it the most recently updated.
        note_mark(&mut a, "E", 8, &r3);
        assert_eq!(a.lineages, vec![lineage("F", 2, &r1), lineage("E", 8, &r3)]);
        // At most VAULT_MARK_LINEAGES per dir: the least recently updated (F) is evicted first.
        for i in 0..VAULT_MARK_LINEAGES - 2 {
            note_mark(&mut a, &format!("X{i}"), 1, &r1);
        }
        assert_eq!(a.lineages.len(), VAULT_MARK_LINEAGES);
        note_mark(&mut a, "E", 9, &r2);
        note_mark(&mut a, "NEW", 1, &r1);
        assert_eq!(a.lineages.len(), VAULT_MARK_LINEAGES);
        assert!(!a.lineages.iter().any(|l| l.epoch == "F"), "F evicted");
        assert!(a.lineages.iter().any(|l| l.epoch == "X0"), "X0 updated after F: kept");
        assert_eq!(a.lineages.iter().find(|l| l.epoch == "E"), Some(&lineage("E", 9, &r2)));
        note_mark(&mut a, "NEW2", 1, &r1);
        assert!(!a.lineages.iter().any(|l| l.epoch == "X0"), "then X0 (least recently updated)");
        assert!(a.lineages.iter().any(|l| l.epoch == "E"), "E was updated recently: kept");
        // A successful claim or write ends a claim backoff of the dir; a read does not.
        a.backoff = Some(ClaimBackoff { rev: r1.clone(), since: Instant::now() });
        note_mark(&mut a, "E", 9, &r2);
        assert!(a.backoff.is_some());
        note_written(&mut a, "E", 10, &r3);
        assert!(a.backoff.is_none());
        assert_eq!(a.lineages.last(), Some(&lineage("E", 10, &r3)));
    }

    /// Every data dir has its own in-process vault lock and state (keyed canonically); one process
    /// can serve several (the unit tests), which do not wait for each other.
    #[test]
    fn in_process_vault_lock_is_per_data_dir() {
        let (d1, d2) = (tmp_dir("slot1"), tmp_dir("slot2"));
        fs::create_dir(d1.join("x")).unwrap();
        let s1 = dir_slot(&d1);
        assert!(Arc::ptr_eq(&s1, &dir_slot(&d1)), "same dir, same lock");
        assert!(Arc::ptr_eq(&s1, &dir_slot(&d1.join("x").join(".."))), "keyed by the canonical path");
        let s2 = dir_slot(&d2);
        assert!(!Arc::ptr_eq(&s1, &s2), "another dir, another lock");
        let held = s1.lock().unwrap();
        assert!(vault_lock_until(&s2, Instant::now()).is_ok(), "not blocked by another dir");
        let busy_err = vault_lock_until(&s1, Instant::now() + Duration::from_millis(50)).unwrap_err();
        assert!(matches!(&busy_err, VaultError::Io(m) if m.contains("vault is busy")), "{busy_err:?}");
        drop(held);
        assert!(vault_lock_until(&s1, Instant::now()).is_ok());
        let _ = fs::remove_dir_all(&d1);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn sidecar_must_be_exactly_32_lowercase_hex() {
        let dir = tmp_dir("sidecar");
        let p = vault_rev_path(&dir);
        assert_eq!(read_sidecar(&dir), None, "missing");
        let rev = "0123456789abcdef0123456789abcdef";
        fs::write(&p, rev).unwrap();
        assert_eq!(read_sidecar(&dir).as_deref(), Some(rev));
        fs::write(&p, format!("{rev}\r\n")).unwrap();
        assert_eq!(read_sidecar(&dir).as_deref(), Some(rev), "surrounding whitespace is tolerated");
        for bad in [
            String::new(),
            rev.to_uppercase(),
            rev[..31].to_string(),
            format!("{rev}0"),
            format!("{}g", &rev[..31]),
            format!("{rev} {rev}"),
            format!("{rev}{}", " ".repeat(VAULT_REV_FILE_MAX_BYTES)),
            "a".repeat(4096),
        ] {
            fs::write(&p, &bad).unwrap();
            assert_eq!(read_sidecar(&dir), None, "{bad:?}");
        }
        fs::write(&p, [0xffu8; 32]).unwrap();
        assert_eq!(read_sidecar(&dir), None, "not UTF-8");
        fs::remove_file(&p).unwrap();
        fs::create_dir(&p).unwrap();
        assert_eq!(read_sidecar(&dir), None, "unreadable (a directory)");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn storage_round_trip_and_version_conflict() {
        let dir = tmp_dir("rt");
        assert_eq!(read_vault(&dir).unwrap(), VaultDoc::empty());

        let secret = "s3cr3t-2fa-seed-JBSWY3DPEHPK3PXP";
        let v1 = write_vault(&dir, 0, &BaseRev::Any, obj(json!({ "accounts": [{ "password": secret }] })))
            .unwrap();
        assert_eq!(v1.version, 1);
        let doc = read_vault(&dir).unwrap();
        assert_eq!(doc.version, 1);
        assert_eq!(doc.data["accounts"][0]["password"], json!(secret));

        // On-disk file is magic + DPAPI blob: no plaintext secret, no plaintext JSON keys.
        let raw = fs::read(vault_path(&dir)).unwrap();
        assert!(raw.starts_with(VAULT_MAGIC));
        let raw_s = String::from_utf8_lossy(&raw);
        assert!(!raw_s.contains(secret));
        assert!(!raw_s.contains("accounts"));
        assert!(!raw_s.contains("epoch"));

        // Stale baseVersion -> conflict, contents unchanged.
        match write_vault(&dir, 0, &BaseRev::Any, obj(json!({ "x": 1 }))) {
            Err(VaultError::Conflict { current, .. }) => assert_eq!(current, 1),
            other => panic!("expected conflict, got {other:?}"),
        }
        match write_vault(&dir, 5, &BaseRev::Any, obj(json!({ "x": 1 }))) {
            Err(VaultError::Conflict { current, .. }) => assert_eq!(current, 1),
            other => panic!("expected conflict, got {other:?}"),
        }
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), raw);

        let v2 = write_vault(&dir, 1, &BaseRev::Any, obj(json!({ "x": 2 }))).unwrap();
        assert_eq!(v2.version, 2);
        let doc2 = read_vault(&dir).unwrap();
        assert_eq!(doc2.version, 2);
        assert_eq!(doc2.data, obj(json!({ "x": 2 })));

        // Atomic writes (vault.bin and its sidecar) leave no temp files behind.
        assert!(leftovers(&dir).is_empty(), "unexpected leftovers: {:?}", leftovers(&dir));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(v2.rev.as_str()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn rev_and_epoch_lifecycle() {
        let dir = tmp_dir("rev");
        let path = vault_path(&dir);
        // No file: rev and epoch are null.
        let doc0 = read_vault(&dir).unwrap();
        assert_eq!((doc0.version, doc0.rev, doc0.epoch), (0, None, None));
        // A PUT whose precondition fails without a file: 409 {version 0, rev None, epoch None},
        // nothing created.
        assert_eq!(conflict_of(write_vault(&dir, 1, &BaseRev::Any, Map::new())), (0, None, None), "stale version");
        assert_eq!(
            conflict_of(write_vault(&dir, 0, &BaseRev::Is("ab".repeat(16)), Map::new())),
            (0, None, None),
            "a rev, but no file"
        );
        assert!(!path.exists() && !vault_rev_path(&dir).exists());

        // Creating the vault from no file starts a lineage (uuid v4 simple) and reports the rev of
        // the exact bytes written.
        let data = obj(json!({ "k": "same" }));
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, data.clone()).unwrap();
        assert_eq!(w1.version, 1);
        let epoch = w1.epoch.clone();
        assert!(is_epoch_id(&epoch), "{epoch}");
        assert_eq!(w1.rev.len(), VAULT_REV_HEX_LEN);
        let raw1 = fs::read(&path).unwrap();
        assert_eq!(w1.rev, file_rev(&raw1));
        // The sidecar holds exactly the rev of the bytes written (nothing else, never the epoch).
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w1.rev.as_str()));
        let doc1 = read_vault(&dir).unwrap();
        assert_eq!(doc1.rev.as_deref(), Some(w1.rev.as_str()));
        assert_eq!(doc1.epoch.as_deref(), Some(epoch.as_str()));
        // The epoch lives inside the encrypted payload, never in plaintext.
        assert_eq!(unseal(&raw1), json!({ "version": 1, "epoch": epoch, "data": { "k": "same" } }));
        assert!(!String::from_utf8_lossy(&raw1).contains(&epoch));
        // Reads of a file this engine wrote change nothing (no claim).
        assert_eq!(read_vault(&dir).unwrap().rev, doc1.rev);
        assert_eq!(fs::read(&path).unwrap(), raw1);
        assert_eq!(mark_of(&dir, &epoch), Some((1, w1.rev.clone())));
        // The cross-process lock file is created on demand, empty, and stays.
        assert_eq!(fs::read(vault_lock_path(&dir)).unwrap(), b"");

        // Identical data, matching baseRev: new rev (DPAPI output is randomized), same epoch.
        let w2 = write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), data.clone()).unwrap();
        assert_eq!(w2.version, 2);
        assert_ne!(w2.rev, w1.rev, "every write yields a new rev even for identical data");
        assert_eq!(w2.epoch, epoch, "later writes keep the epoch");
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w2.rev.as_str()));
        // A pre-v2.1.5 client without baseRev still writes (only the version is checked).
        let w3 = write_vault(&dir, 2, &BaseRev::Any, data.clone()).unwrap();
        assert_eq!(w3.version, 3);
        assert_ne!(w3.rev, w2.rev);
        assert_eq!(w3.epoch, epoch);
        let raw3 = fs::read(&path).unwrap();
        assert_eq!(w3.rev, file_rev(&raw3));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w3.rev.as_str()));
        assert_eq!(mark_of(&dir, &epoch), Some((3, w3.rev.clone())));

        // Mismatches -> conflict describing the current file, file untouched.
        let want = (3, Some(w3.rev.clone()), Some(epoch.clone()));
        assert_eq!(conflict_of(write_vault(&dir, 3, &BaseRev::NoFile, Map::new())), want, "null but a file exists");
        assert_eq!(conflict_of(write_vault(&dir, 3, &BaseRev::Is(w2.rev.clone()), Map::new())), want, "stale rev");
        assert_eq!(conflict_of(write_vault(&dir, 3, &BaseRev::Is(String::new()), Map::new())), want, "empty rev");
        assert_eq!(
            conflict_of(write_vault(&dir, 3, &BaseRev::Is(w3.rev.to_uppercase()), Map::new())),
            want,
            "rev compare is exact"
        );
        assert_eq!(
            conflict_of(write_vault(&dir, 2, &BaseRev::Is(w3.rev.clone()), Map::new())),
            want,
            "baseVersion is still checked when the rev matches"
        );
        assert_eq!(fs::read(&path).unwrap(), raw3);

        // Matching version + rev succeeds.
        let w4 = write_vault(&dir, 3, &BaseRev::Is(w3.rev.clone()), obj(json!({ "k": "new" }))).unwrap();
        assert_eq!((w4.version, w4.epoch.as_str()), (4, epoch.as_str()));
        let doc4 = read_vault(&dir).unwrap();
        assert_eq!(doc4.data, obj(json!({ "k": "new" })));
        assert_eq!(doc4.rev.as_deref(), Some(w4.rev.as_str()));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn epoch_created_from_no_file_and_kept_by_engine_writes() {
        let dir = tmp_dir("epochnew");
        // A pre-v2.1.5 client (no baseRev) creating the vault from no file also starts a lineage.
        let w1 = write_vault(&dir, 0, &BaseRev::Any, Map::new()).unwrap();
        let e1 = w1.epoch.clone();
        assert!(is_epoch_id(&e1));
        let w2 = write_vault(&dir, 1, &BaseRev::Any, Map::new()).unwrap();
        assert_eq!(w2.epoch, e1);
        assert_eq!(read_vault(&dir).unwrap().epoch.as_deref(), Some(e1.as_str()));
        // Deleting the file: GET reports no rev / epoch, writes nothing and leaves the sidecar as is.
        fs::remove_file(vault_path(&dir)).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, doc.rev, doc.epoch), (0, None, None));
        assert!(!vault_path(&dir).exists());
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w2.rev.as_str()));
        // Writing again starts a NEW lineage.
        let w3 = write_vault(&dir, 0, &BaseRev::NoFile, Map::new()).unwrap();
        let e3 = w3.epoch.clone();
        assert!(is_epoch_id(&e3));
        assert_ne!(e3, e1, "a vault re-created after a delete is a new lineage");
        assert_eq!(read_vault(&dir).unwrap().epoch.as_deref(), Some(e3.as_str()));
        assert_eq!(mark_of(&dir, &e3), Some((1, w3.rev.clone())));
        assert_eq!(mark_of(&dir, &e1), Some((2, w2.rev.clone())), "the old lineage is still known");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn legacy_vault_without_epoch_is_claimed_on_first_read() {
        let dir = tmp_dir("legacy");
        let path = vault_path(&dir);
        // A vault written by v2.1.4 or older (`{"version", "data"}` only), first read after the
        // upgrade (no sidecar yet).
        let legacy = seal(br#"{"version":4,"data":{"a":1}}"#);
        fs::write(&path, &legacy).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (4, &obj(json!({ "a": 1 }))), "a claim keeps version and data");
        let epoch = doc.epoch.clone().expect("the first GET already returns the new epoch");
        assert!(is_epoch_id(&epoch), "{epoch}");
        let raw = fs::read(&path).unwrap();
        assert_ne!(raw, legacy, "re-encrypted and written back");
        assert_eq!(doc.rev, Some(file_rev(&raw)), "... and the new rev");
        assert_eq!(sidecar_text(&dir), doc.rev, "the sidecar names the claimed bytes");
        assert_eq!(unseal(&raw), json!({ "version": 4, "epoch": epoch, "data": { "a": 1 } }));
        assert_eq!(mark_of(&dir, &epoch), Some((4, file_rev(&raw))));
        // Claimed once: later reads change nothing; writes continue the claimed lineage.
        assert_eq!(read_vault(&dir).unwrap(), doc);
        assert_eq!(fs::read(&path).unwrap(), raw);
        let w5 = write_vault(&dir, 4, &BaseRev::Is(doc.rev.clone().unwrap()), obj(json!({ "a": 2 }))).unwrap();
        assert_eq!((w5.version, w5.epoch.as_str()), (5, epoch.as_str()));

        // Rule 2 on its own: a legacy payload is claimed even when the sidecar matches its bytes.
        let legacy2 = seal(br#"{"version":9,"data":{"b":2}}"#);
        fs::write(&path, &legacy2).unwrap();
        fs::write(vault_rev_path(&dir), file_rev(&legacy2)).unwrap();
        let doc2 = read_vault(&dir).unwrap();
        assert_eq!((doc2.version, &doc2.data), (9, &obj(json!({ "b": 2 }))));
        let e2 = doc2.epoch.clone().unwrap();
        assert!(is_epoch_id(&e2) && e2 != epoch, "{e2}");
        assert_ne!(doc2.rev, Some(file_rev(&legacy2)));
        assert_eq!(sidecar_text(&dir), doc2.rev);

        // The read inside PUT does not claim before the compare (R4-1): a rev-aware client holding
        // exactly the legacy bytes writes them over with a NEW epoch (the write is the claim) ...
        let legacy3 = seal(br#"{"version":2,"data":{"c":3}}"#);
        fs::write(&path, &legacy3).unwrap();
        let w3 = write_vault(&dir, 2, &BaseRev::Is(file_rev(&legacy3)), obj(json!({ "c": 4 }))).unwrap();
        assert_eq!(w3.version, 3);
        assert!(is_epoch_id(&w3.epoch) && ![&epoch, &e2].contains(&&w3.epoch));
        assert_eq!(unseal(&fs::read(&path).unwrap()), json!({ "version": 3, "epoch": w3.epoch, "data": { "c": 4 } }));
        // ... while a client holding other bytes gets a 409 that describes the file claimed by
        // that PUT (new rev + epoch, same version and data).
        fs::write(&path, &legacy3).unwrap();
        let c = conflict_of(write_vault(&dir, 2, &BaseRev::Is(w3.rev.clone()), Map::new()));
        let claimed = read_vault(&dir).unwrap();
        assert_eq!(c, (2, claimed.rev.clone(), claimed.epoch.clone()));
        assert_eq!(claimed.data, obj(json!({ "c": 3 })));
        assert!(claimed.epoch.as_deref().is_some_and(|e| is_epoch_id(e) && e != w3.epoch));
        assert_ne!(claimed.rev, Some(file_rev(&legacy3)));
        // A pre-v2.1.5 client (version-only CAS) still writes: the claim never changes the version,
        // and the write continues the claimed lineage.
        let legacy4 = seal(br#"{"version":6,"data":{"d":4}}"#);
        fs::write(&path, &legacy4).unwrap();
        let w = write_vault(&dir, 6, &BaseRev::Any, obj(json!({ "d": 5 }))).unwrap();
        assert_eq!(w.version, 7);
        assert!(is_epoch_id(&w.epoch));
        assert!(![&epoch, &e2].contains(&&w.epoch));
        assert_eq!(unseal(&fs::read(&path).unwrap()), json!({ "version": 7, "epoch": w.epoch, "data": { "d": 5 } }));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w.rev.as_str()));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn catch_up_after_delete_is_rejected_by_base_rev() {
        let dir = tmp_dir("catchup");
        let path = vault_path(&dir);
        // Page A writes the vault up to version 3 and keeps (3, rev_a).
        let mut rev = None;
        for v in 0..3u64 {
            let base = rev.clone().map_or(BaseRev::NoFile, BaseRev::Is);
            rev = Some(write_vault(&dir, v, &base, obj(json!({ "page": "A", "v": v }))).unwrap().rev);
        }
        let rev_a = rev.unwrap();
        let epoch_a = read_vault(&dir).unwrap().epoch.unwrap();

        // The file is deleted by hand: the counter restarts at 0.
        fs::remove_file(&path).unwrap();
        let fresh = read_vault(&dir).unwrap();
        assert_eq!((fresh.version, fresh.rev, fresh.epoch), (0, None, None));
        // Page B creates a new vault and writes it back up to version 3.
        let mut rev = None;
        let mut epoch_b = String::new();
        for v in 0..3u64 {
            let base = rev.clone().map_or(BaseRev::NoFile, BaseRev::Is);
            let w = write_vault(&dir, v, &base, obj(json!({ "page": "B", "v": v }))).unwrap();
            rev = Some(w.rev);
            epoch_b = w.epoch;
        }
        let rev_b = rev.unwrap();
        assert_ne!(epoch_b, epoch_a, "new lineage after the delete");
        assert_ne!(rev_b, rev_a);
        let raw_b = fs::read(&path).unwrap();

        // Stale page A: same version number, but its baseRev no longer matches -> 409, B's data kept.
        assert_eq!(
            conflict_of(write_vault(&dir, 3, &BaseRev::Is(rev_a), obj(json!({ "page": "A", "stale": true })))),
            (3, Some(rev_b.clone()), Some(epoch_b.clone()))
        );
        assert_eq!(fs::read(&path).unwrap(), raw_b);
        assert_eq!(read_vault(&dir).unwrap().data["page"], json!("B"));
        // B itself continues.
        let w = write_vault(&dir, 3, &BaseRev::Is(rev_b), obj(json!({ "page": "B", "v": 3 }))).unwrap();
        assert_eq!((w.version, w.epoch), (4, epoch_b));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn same_version_aba_copy_is_claimed_and_rejected_by_base_rev() {
        let dir = tmp_dir("aba");
        let path = vault_path(&dir);
        // An older vault (version 1, contents X) is copied away.
        let wx = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "who": "X" }))).unwrap();
        let copy_x = fs::read(&path).unwrap();
        // The vault is deleted and re-created: again version 1, other contents Y.
        fs::remove_file(&path).unwrap();
        let wy = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "who": "Y" }))).unwrap();
        assert_eq!(wy.version, 1);
        // A page holds (1, rev_y). The copy X (same version number) is put back by hand: the next
        // read claims it (same version and data, a lineage that neither X nor Y had).
        fs::write(&path, &copy_x).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (1, &obj(json!({ "who": "X" }))), "same version number, X's data");
        let claimed_epoch = doc.epoch.clone().unwrap();
        assert!(claimed_epoch != wx.epoch && claimed_epoch != wy.epoch, "a new lineage");
        let claimed_rev = doc.rev.clone().unwrap();
        assert!(claimed_rev != wy.rev && claimed_rev != file_rev(&copy_x), "{claimed_rev}");
        // The page's write is rejected (the bare version check alone would accept it).
        assert_eq!(
            conflict_of(write_vault(&dir, 1, &BaseRev::Is(wy.rev.clone()), obj(json!({ "who": "Y2" })))),
            (1, Some(claimed_rev.clone()), Some(claimed_epoch.clone()))
        );
        assert_eq!(read_vault(&dir).unwrap(), doc, "nothing written by the rejected PUT");
        // Without baseRev the old behaviour is unchanged: version 1 matches and the write goes through.
        let legacy = write_vault(&dir, 1, &BaseRev::Any, obj(json!({ "who": "legacy" }))).unwrap();
        assert_eq!((legacy.version, legacy.epoch), (2, claimed_epoch));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn older_copy_restored_is_claimed_with_its_version_and_data() {
        let dir = tmp_dir("restore");
        let path = vault_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "n": 1 }))).unwrap();
        let e = w1.epoch.clone();
        let w2 = write_vault(&dir, 1, &BaseRev::Is(w1.rev), obj(json!({ "n": 2 }))).unwrap();
        let older = fs::read(&path).unwrap();
        let w3 = write_vault(&dir, 2, &BaseRev::Is(w2.rev.clone()), obj(json!({ "n": 3 }))).unwrap();
        // Restore the older copy by hand: the first read claims it, keeping version 2 and its data,
        // with a NEW epoch (the UI must not three-way merge it with what it saw at version 3).
        fs::write(&path, &older).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (2, &obj(json!({ "n": 2 }))));
        let e2 = doc.epoch.clone().unwrap();
        assert!(is_epoch_id(&e2));
        assert_ne!(e2, e, "an older copy of the same lineage gets a new epoch on the first read");
        assert_ne!(doc.rev.as_deref(), Some(w2.rev.as_str()));
        assert_eq!(doc.rev, Some(file_rev(&fs::read(&path).unwrap())));
        assert_eq!(sidecar_text(&dir), doc.rev);
        // A page still holding (3, rev3) gets a 409 that says "other epoch, version 2".
        assert_eq!(
            conflict_of(write_vault(&dir, 3, &BaseRev::Is(w3.rev.clone()), Map::new())),
            (2, doc.rev.clone(), Some(e2.clone()))
        );
        // After reloading it continues the claimed lineage.
        let wn = write_vault(&dir, 2, &BaseRev::Is(doc.rev.clone().unwrap()), obj(json!({ "n": 30 }))).unwrap();
        assert_eq!((wn.version, wn.epoch.as_str()), (3, e2.as_str()));
        assert_ne!(wn.rev, w3.rev);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The UI counterexample to the first draft (epoch created only from no file), end to end:
    /// with that rule page A would see the same epoch and an unchanged version after the user
    /// swapped in an older copy and page B rewrote it, three-way merge, and drop the passwords it
    /// added in v6..v7 that the copy lacks.
    #[cfg(windows)]
    #[test]
    fn swapped_in_older_copy_gets_new_epoch_ui_counterexample() {
        let dir = tmp_dir("uicx");
        let path = vault_path(&dir);
        // Lineage E up to version 7; the user kept a copy of version 5.
        let mut copy_v5 = Vec::new();
        let mut last: Option<VaultWrite> = None;
        for v in 0..7u64 {
            let base = last.as_ref().map_or(BaseRev::NoFile, |w| BaseRev::Is(w.rev.clone()));
            let w = write_vault(&dir, v, &base, obj(json!({ "pw": format!("p{}", v + 1) }))).unwrap();
            if w.version == 5 {
                copy_v5 = fs::read(&path).unwrap();
            }
            last = Some(w);
        }
        // Pages A and B both read (E, v7, R7).
        let seen = read_vault(&dir).unwrap();
        assert_eq!(seen.version, 7);
        let (e, r7) = (seen.epoch.clone().unwrap(), seen.rev.clone().unwrap());

        // The user swaps in the older copy of the same lineage (E, v5).
        fs::write(&path, &copy_v5).unwrap();
        // B writes: 409. The read inside PUT already claimed the copy: same version 5 and data, NEW
        // epoch, new rev.
        let (bv, br, be) = conflict_of(write_vault(&dir, 7, &BaseRev::Is(r7.clone()), obj(json!({ "pw": "b" }))));
        assert_eq!(bv, 5, "a claim keeps the copy's version");
        let e2 = be.expect("claimed epoch in the 409");
        assert_ne!(e2, e, "the swapped-in copy is a new lineage");
        assert_ne!(br.as_deref(), Some(file_rev(&copy_v5).as_str()));
        // B rereads (no second claim) and rewrites twice: (E', v6) -> (E', v7, R7').
        let b = read_vault(&dir).unwrap();
        assert_eq!((b.version, b.epoch.as_deref(), &b.rev), (5, Some(e2.as_str()), &br));
        assert_eq!(b.data, obj(json!({ "pw": "p5" })), "the copy's data");
        let w6 = write_vault(&dir, 5, &BaseRev::Is(b.rev.clone().unwrap()), obj(json!({ "pw": "b6" }))).unwrap();
        let w7 = write_vault(&dir, 6, &BaseRev::Is(w6.rev), obj(json!({ "pw": "b7" }))).unwrap();
        assert_eq!((w7.version, w7.epoch.as_str()), (7, e2.as_str()));

        // A's PUT with baseRev R7 -> 409 describing (E', v7, R7'). A's reread shows version 7 again,
        // exactly the number it held, but a DIFFERENT epoch: A treats it as a new vault (fill only
        // empty fields, keep its own values) instead of merging its v6..v7 passwords away.
        let (av, ar, ae) = conflict_of(write_vault(&dir, 7, &BaseRev::Is(r7), obj(json!({ "pw": "a" }))));
        assert_eq!((av, ar.as_deref(), ae.as_deref()), (7, Some(w7.rev.as_str()), Some(e2.as_str())));
        let a = read_vault(&dir).unwrap();
        assert_eq!(a.version, seen.version, "same version number as A's first read ...");
        assert_ne!(a.epoch.as_deref(), Some(e.as_str()), "... but another epoch");
        assert_eq!(a.data, obj(json!({ "pw": "b7" })));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn missing_or_malformed_sidecar_is_claimed() {
        let dir = tmp_dir("nosidecar");
        let w = write_chain(&dir, 2, |v| json!({ "k": v }));
        let w2 = &w[1];
        fs::remove_file(vault_rev_path(&dir)).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (2, &obj(json!({ "k": 2 }))));
        assert_ne!(doc.epoch.as_deref(), Some(w2.epoch.as_str()), "missing sidecar -> claimed");
        assert_ne!(doc.rev.as_deref(), Some(w2.rev.as_str()));
        assert_eq!(sidecar_text(&dir), doc.rev, "sidecar re-created");
        assert_eq!(read_vault(&dir).unwrap(), doc, "claimed once");
        // Malformed sidecar contents: each one makes the next read claim once.
        let mut epochs = vec![w2.epoch.clone(), doc.epoch.clone().unwrap()];
        let upper = doc.rev.clone().unwrap().to_uppercase();
        for bad in ["", "not a rev", upper.as_str(), "0123456789abcdef0123456789abcdef"] {
            fs::write(vault_rev_path(&dir), bad).unwrap();
            let d = read_vault(&dir).unwrap();
            assert_eq!((d.version, &d.data), (2, &obj(json!({ "k": 2 }))), "sidecar {bad:?}");
            let e = d.epoch.clone().unwrap();
            assert!(!epochs.contains(&e), "new epoch for sidecar {bad:?}");
            epochs.push(e);
            assert_eq!(sidecar_text(&dir), d.rev);
            assert_eq!(read_vault(&dir).unwrap(), d, "claimed once for sidecar {bad:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn both_files_restored_while_running_is_claimed() {
        let dir = tmp_dir("bothrestore");
        let path = vault_path(&dir);
        let w = write_chain(&dir, 2, |v| json!({ "n": v }));
        let (bin2, side2) = (fs::read(&path).unwrap(), fs::read(vault_rev_path(&dir)).unwrap());
        let w3 = write_vault(&dir, 2, &BaseRev::Is(w[1].rev.clone()), obj(json!({ "n": 3 }))).unwrap();
        assert_eq!(mark_of(&dir, &w3.epoch), Some((3, w3.rev.clone())));
        // vault.bin AND vault.rev restored together from a backup while the engine runs: the sidecar
        // matches, but the in-memory mark has already seen version 3 of this epoch (rule 3).
        fs::write(&path, &bin2).unwrap();
        fs::write(vault_rev_path(&dir), &side2).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (2, &obj(json!({ "n": 2 }))));
        let e = doc.epoch.clone().unwrap();
        assert_ne!(e, w3.epoch, "restored behind the mark -> claimed");
        assert_ne!(doc.rev.as_deref(), Some(w[1].rev.as_str()));
        assert_eq!(sidecar_text(&dir), doc.rev);
        assert_eq!(mark_of(&dir, &e), Some((2, doc.rev.clone().unwrap())), "the claimed lineage is marked");
        assert_eq!(mark_of(&dir, &w3.epoch), Some((3, w3.rev.clone())), "the old one is still known");
        assert_eq!(read_vault(&dir).unwrap(), doc, "claimed once");

        // Known limit (documented): the same restore while the engine was STOPPED (no mark) is not
        // detected; the version going back is then the only signal.
        let (bin_c, side_c) = (fs::read(&path).unwrap(), fs::read(vault_rev_path(&dir)).unwrap());
        write_vault(&dir, 2, &BaseRev::Is(doc.rev.clone().unwrap()), obj(json!({ "n": 3 }))).unwrap();
        forget_mark(&dir);
        fs::write(&path, &bin_c).unwrap();
        fs::write(vault_rev_path(&dir), &side_c).unwrap();
        assert_eq!(read_vault(&dir).unwrap(), doc);
        assert_eq!(fs::read(&path).unwrap(), bin_c, "not claimed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn second_process_reading_files_another_wrote_does_not_claim() {
        let dir = tmp_dir("twoproc");
        let path = vault_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "p": 1 }))).unwrap();
        let (bin1, side1) = (fs::read(&path).unwrap(), fs::read(vault_rev_path(&dir)).unwrap());
        // "Process 2" (no in-memory mark) reads the file process 1 wrote: no claim, nothing written.
        forget_mark(&dir);
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, doc.epoch.as_deref(), doc.rev.as_deref()), (1, Some(w1.epoch.as_str()), Some(w1.rev.as_str())));
        assert_eq!((fs::read(&path).unwrap(), fs::read(vault_rev_path(&dir)).unwrap()), (bin1.clone(), side1));
        assert_eq!(mark_of(&dir, &w1.epoch), Some((1, w1.rev.clone())));
        // Process 2 writes v2; process 1 (whose mark is still at v1) reads it: no claim, mark advances.
        let w2 = write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "p": 2 }))).unwrap();
        set_mark(&dir, &w1.epoch, 1, &w1.rev);
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.epoch.as_deref(), doc.rev.as_deref()), (Some(w2.epoch.as_str()), Some(w2.rev.as_str())));
        assert_eq!(mark_of(&dir, &w2.epoch), Some((2, w2.rev.clone())));
        // Process 2 claims a swapped-in copy (new lineage). Process 1 still remembers the old lineage
        // at a higher version: it reads the claimed file without claiming again (no ping-pong).
        fs::write(&path, &bin1).unwrap();
        forget_mark(&dir);
        let claimed = read_vault(&dir).unwrap();
        let ce = claimed.epoch.clone().unwrap();
        assert!(ce != w1.epoch && claimed.version == 1);
        let claimed_bytes = fs::read(&path).unwrap();
        set_mark(&dir, &w2.epoch, 9, &w2.rev);
        assert_eq!(read_vault(&dir).unwrap(), claimed);
        assert_eq!(fs::read(&path).unwrap(), claimed_bytes, "no second claim");
        assert_eq!(mark_of(&dir, &ce), Some((1, claimed.rev.clone().unwrap())), "other epoch: added");
        assert_eq!(mark_of(&dir, &w2.epoch), Some((9, w2.rev.clone())), "and the old one kept");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn sidecar_write_failure_changes_nothing() {
        let dir = tmp_dir("sidecarfail");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        let (bin1, side1) = (fs::read(&path).unwrap(), fs::read(&side).unwrap());
        // The sidecar can be read (the file is still recognized as ours) but not replaced: a real
        // write failure (held without share-delete), not caught by the read-only pre-check.
        let held = hold_open(&side);
        assert_eq!(read_vault(&dir).unwrap().rev.as_deref(), Some(w1.rev.as_str()), "reads still work");
        let err = write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 }))).unwrap_err();
        let VaultError::Io(msg) = &err else {
            panic!("expected vault_io, got {err:?}")
        };
        assert!(msg.contains(VAULT_REV_FILE_NAME) && !msg.contains(&w1.epoch), "{msg}");
        assert_eq!((fs::read(&path).unwrap(), fs::read(&side).unwrap()), (bin1.clone(), side1.clone()), "nothing changed");
        assert_eq!(mark_of(&dir, &w1.epoch), Some((1, w1.rev.clone())));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));

        // A claim whose sidecar cannot be written: GET serves the file unclaimed (epoch None, rev of
        // the bytes on disk) and changes nothing; no epoch that is not on disk is ever returned. A
        // PUT matching its version and on-disk rev fails with vault_io, a mismatch is a 409 with
        // epoch None.
        let legacy = seal(br#"{"version":3,"data":{"old":true}}"#);
        fs::write(&path, &legacy).unwrap();
        let un = read_vault(&dir).unwrap();
        assert_eq!(
            un,
            VaultDoc { version: 3, data: obj(json!({ "old": true })), epoch: None, rev: Some(file_rev(&legacy)) }
        );
        assert!(matches!(write_vault(&dir, 3, &BaseRev::Is(file_rev(&legacy)), Map::new()), Err(VaultError::Io(_))));
        assert_eq!(conflict_of(write_vault(&dir, 2, &BaseRev::Any, Map::new())), (3, Some(file_rev(&legacy)), None));
        assert_eq!((fs::read(&path).unwrap(), fs::read(&side).unwrap()), (legacy.clone(), side1.clone()));
        assert_eq!(mark_of(&dir, &w1.epoch), Some((1, w1.rev.clone())));
        assert_eq!(mark_count(&dir), 1, "unclaimed reads are not marked");
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        drop(held);
        // Within the claim backoff a GET of the same bytes does not try again, although it would
        // work now ...
        assert_eq!(backoff_rev(&dir), Some(file_rev(&legacy)));
        assert_eq!(read_vault(&dir).unwrap(), un, "within the claim backoff: still unclaimed");
        assert_eq!(fs::read(&side).unwrap(), side1, "no claim attempted");
        // ... once it has run out the next read claims.
        let doc = read_with(&dir, no_backoff()).unwrap();
        assert_eq!((doc.version, &doc.data), (3, &obj(json!({ "old": true }))));
        assert!(doc.epoch.as_deref().is_some_and(is_epoch_id));
        assert_eq!(sidecar_text(&dir), doc.rev);
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn vault_write_failure_after_sidecar_errors_and_next_read_claims() {
        let dir = tmp_dir("binfail");
        let path = vault_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        let bin1 = fs::read(&path).unwrap();
        // vault.bin cannot be replaced (held without share-delete, e.g. by a scanner); the sidecar
        // is written first and succeeds.
        let held = hold_open(&path);
        let err = write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 }))).unwrap_err();
        let VaultError::Io(msg) = &err else {
            panic!("expected vault_io, got {err:?}")
        };
        assert!(msg.contains(VAULT_FILE_NAME) && !msg.contains(&w1.epoch), "{msg}");
        assert_eq!(fs::read(&path).unwrap(), bin1, "vault.bin untouched");
        let side = sidecar_text(&dir).unwrap();
        assert!(is_rev(&side) && side != w1.rev, "the sidecar was written first: {side}");
        assert_eq!(mark_of(&dir, &w1.epoch), Some((1, w1.rev.clone())), "no success recorded");
        // While vault.bin stays held the claim cannot be written either: GET serves the file
        // unclaimed (epoch None, rev of the bytes on disk), never an epoch that is not on disk.
        let un = read_vault(&dir).unwrap();
        assert_eq!(un, VaultDoc { version: 1, data: obj(json!({ "k": 1 })), epoch: None, rev: Some(w1.rev.clone()) });
        assert_eq!(fs::read(&path).unwrap(), bin1);
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        drop(held);
        // Within the claim backoff the same bytes are still served unclaimed (no new attempt).
        let side_failed = sidecar_text(&dir);
        assert_eq!(read_vault(&dir).unwrap(), un, "within the claim backoff");
        assert_eq!(sidecar_text(&dir), side_failed, "no claim attempted");
        // Once it has run out: the sidecar names bytes that are not on disk -> claimed (a spurious
        // new epoch is the safe direction); version and data are the ones on disk.
        let doc = read_with(&dir, no_backoff()).unwrap();
        assert_eq!((doc.version, &doc.data), (1, &obj(json!({ "k": 1 }))));
        assert_ne!(doc.epoch.as_deref(), Some(w1.epoch.as_str()));
        assert_eq!(sidecar_text(&dir), doc.rev);
        assert_eq!(doc.rev, Some(file_rev(&fs::read(&path).unwrap())));
        // The writing page's retry gets a 409 that describes the claimed file.
        assert_eq!(
            conflict_of(write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })))),
            (1, doc.rev.clone(), doc.epoch.clone())
        );
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_readers_claim_a_foreign_file_once() {
        let dir = tmp_dir("concclaim");
        fs::write(vault_path(&dir), seal(br#"{"version":3,"data":{"z":1}}"#)).unwrap();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let d = dir.clone();
                std::thread::spawn(move || read_vault(&d).unwrap())
            })
            .collect();
        let docs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(docs.iter().all(|d| *d == docs[0]), "every reader sees the one claim");
        assert_eq!(docs[0].version, 3);
        assert!(docs[0].epoch.as_deref().is_some_and(is_epoch_id));
        assert_eq!(sidecar_text(&dir), docs[0].rev);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn epoch_never_in_sidecar_logs_or_error_texts() {
        let dir = tmp_dir("secret");
        let path = vault_path(&dir);
        let logs = LogBuf::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        // With exactly one live dispatcher tracing-core computes callsite interest from the
        // registering thread's default, so a callsite first hit by a parallel test thread would be
        // cached as "never" for this thread too. A second live dispatcher makes the interest the
        // union of all dispatchers (checked per event), so the capture below is deterministic.
        let _keep_interest_per_event = tracing::Dispatch::new(tracing_subscriber::registry());
        let mut errors: Vec<String> = Vec::new();
        let mut epochs: Vec<String> = Vec::new();
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
            epochs.push(w1.epoch.clone());
            // A claim (logged) of a legacy file and of a file with a missing sidecar.
            fs::write(&path, seal(br#"{"version":4,"data":{"k":2}}"#)).unwrap();
            epochs.push(read_vault(&dir).unwrap().epoch.unwrap());
            fs::remove_file(vault_rev_path(&dir)).unwrap();
            let claimed = read_vault(&dir).unwrap();
            epochs.push(claimed.epoch.clone().unwrap());
            let w5 = write_vault(&dir, 4, &BaseRev::Is(claimed.rev.clone().unwrap()), obj(json!({ "k": 5 }))).unwrap();
            epochs.push(w5.epoch.clone());
            // A write refused because vault.bin is read-only, and a claim skipped for the same
            // reason (the file is served unclaimed); both without the epoch.
            set_readonly(&path, true);
            match write_vault(&dir, 5, &BaseRev::Is(w5.rev.clone()), Map::new()) {
                Err(VaultError::Io(m)) => errors.push(m),
                other => panic!("expected vault_io, got {other:?}"),
            }
            fs::remove_file(vault_rev_path(&dir)).unwrap();
            assert_eq!(read_vault(&dir).unwrap().epoch, None, "read-only: served unclaimed");
            set_readonly(&path, false);
            // A claim write that fails for real (vault.bin held) and a failed write of the
            // unclaimed file.
            let held = hold_open(&path);
            let un = read_vault(&dir).unwrap();
            assert_eq!(un.epoch, None, "failed claim: served unclaimed");
            match write_vault(&dir, 5, &BaseRev::Is(un.rev.clone().unwrap()), Map::new()) {
                Err(VaultError::Io(m)) => errors.push(m),
                other => panic!("expected vault_io, got {other:?}"),
            }
            drop(held);
            epochs.push(read_with(&dir, no_backoff()).unwrap().epoch.unwrap());
        });
        let log = logs.text();
        assert!(log.contains("claimed it as a new lineage"), "claims are logged: {log}");
        // A real claim write failure is a warning; the read-only skip (every GET of such a file)
        // is debug only.
        let failed: Vec<&str> = log.lines().filter(|l| l.contains("could not claim")).collect();
        assert!(!failed.is_empty() && failed.iter().all(|l| l.contains("WARN")), "failed claims are warned: {log}");
        let skipped: Vec<&str> = log.lines().filter(|l| l.contains("is read-only; served")).collect();
        assert!(
            !skipped.is_empty() && skipped.iter().all(|l| l.contains("DEBUG") && !l.contains("WARN")),
            "read-only skips are debug only: {log}"
        );
        let side = sidecar_text(&dir).unwrap();
        assert!(is_rev(&side), "the sidecar holds only a rev: {side:?}");
        for e in &epochs {
            assert!(is_epoch_id(e));
            assert!(!log.contains(e.as_str()), "epoch in a log line: {log}");
            assert!(!side.contains(e.as_str()));
            for m in &errors {
                assert!(!m.contains(e.as_str()), "epoch in an error text: {m}");
            }
        }
        // Stored epochs that are invalid are reported without echoing the value (also over HTTP).
        let marker = format!("SECRETEPOCH{}", "q".repeat(VAULT_ID_MAX_CHARS));
        fs::write(&path, seal(format!(r#"{{"version":1,"epoch":"{marker}","data":{{}}}}"#).as_bytes())).unwrap();
        let err = read_vault(&dir).unwrap_err();
        let VaultError::Corrupt(msg) = &err else {
            panic!("expected corrupt, got {err:?}")
        };
        assert!(!msg.contains("SECRETEPOCH") && !msg.contains("qqqq"), "{msg}");
        let resp = err.into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("vault_corrupt") && !body.contains("SECRETEPOCH"), "{body}");
        let resp = VaultError::Io(errors[0].clone()).into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn entropy_variants_keep_rev_and_epoch_semantics() {
        // The `_with` variants behave the same with another app entropy; a vault sealed with
        // one entropy is undecryptable (never overwritten) with the other.
        let dir = tmp_dir("entropy");
        let ent = VaultOpts {
            entropy: b"kameleo-rs/ui-vault/test-entropy",
            ..DEFAULT_OPTS
        };
        let w1 = write_with(&dir, 0, &BaseRev::NoFile, Map::new(), ent).unwrap();
        let doc = read_with(&dir, ent).unwrap();
        assert_eq!((doc.version, doc.rev.as_deref(), doc.epoch.clone()), (1, Some(w1.rev.as_str()), Some(w1.epoch.clone())));
        let raw = fs::read(vault_path(&dir)).unwrap();
        assert!(matches!(read_vault(&dir), Err(VaultError::Decrypt(_))));
        assert!(matches!(
            write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), Map::new()),
            Err(VaultError::Decrypt(_))
        ));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), raw);
        let w2 = write_with(&dir, 1, &BaseRev::Is(w1.rev), Map::new(), ent).unwrap();
        assert_eq!(w2.epoch, w1.epoch);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn undecryptable_vault_is_reported_and_never_overwritten() {
        let dir = tmp_dir("foreign");
        // Simulate a vault from another user/PC: a valid DPAPI blob that our entropy cannot open.
        let foreign_blob =
            dpapi::protect(br#"{"version":4,"data":{"a":1}}"#, b"some-other-entropy").unwrap();
        let mut foreign = VAULT_MAGIC.to_vec();
        foreign.extend_from_slice(&foreign_blob);
        fs::write(vault_path(&dir), &foreign).unwrap();

        assert!(matches!(read_vault(&dir), Err(VaultError::Decrypt(_))));
        assert!(matches!(
            write_vault(&dir, 4, &BaseRev::Any, obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        assert!(matches!(
            write_vault(&dir, 0, &BaseRev::Any, obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        // A matching baseRev does not bypass the decrypt check either.
        assert!(matches!(
            write_vault(&dir, 4, &BaseRev::Is(file_rev(&foreign)), obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        assert!(matches!(
            write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), foreign, "foreign vault must not be overwritten");

        // Garbage / unknown header is reported as corrupt and also left untouched.
        fs::write(vault_path(&dir), b"not a vault at all").unwrap();
        assert!(matches!(read_vault(&dir), Err(VaultError::Corrupt(_))));
        assert!(matches!(write_vault(&dir, 0, &BaseRev::Any, Map::new()), Err(VaultError::Corrupt(_))));
        assert!(matches!(
            write_vault(&dir, 0, &BaseRev::Is(file_rev(b"not a vault at all")), Map::new()),
            Err(VaultError::Corrupt(_))
        ));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), b"not a vault at all");

        // A decryptable payload with an invalid epoch is corrupt and also left untouched.
        for payload in [
            r#"{"version":3,"epoch":"","data":{}}"#.to_string(),
            r#"{"version":3,"epoch":null,"data":{}}"#.to_string(),
            r#"{"version":3,"epoch":42,"data":{}}"#.to_string(),
            format!(r#"{{"version":3,"epoch":"{}","data":{{}}}}"#, "e".repeat(VAULT_ID_MAX_CHARS + 1)),
        ] {
            let bad = seal(payload.as_bytes());
            fs::write(vault_path(&dir), &bad).unwrap();
            assert!(matches!(read_vault(&dir), Err(VaultError::Corrupt(_))), "{payload}");
            assert!(
                matches!(write_vault(&dir, 3, &BaseRev::Any, Map::new()), Err(VaultError::Corrupt(_))),
                "{payload}"
            );
            assert_eq!(fs::read(vault_path(&dir)).unwrap(), bad, "{payload}");
        }
        // Nothing was ever claimed or written: no sidecar, no temp files, no mark.
        assert!(!vault_rev_path(&dir).exists());
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        assert_eq!(mark_count(&dir), 0);

        // Error responses are 500 with a clear message.
        let resp = VaultError::Decrypt("x".into()).into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_writers_are_serialized() {
        let dir = tmp_dir("conc");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let d = dir.clone();
                std::thread::spawn(move || write_vault(&d, 0, &BaseRev::Any, obj(json!({ "writer": i }))))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
        assert_eq!(winners.len(), 1, "exactly one writer wins: {results:?}");
        assert_eq!(winners[0].version, 1);
        let conflicts = results
            .iter()
            .filter(|r| {
                matches!(r, Err(VaultError::Conflict { current: 1, rev: Some(rev), epoch: Some(e) })
                    if *rev == winners[0].rev && *e == winners[0].epoch)
            })
            .count();
        assert_eq!(conflicts, 7, "losers see the winner's version, rev and epoch: {results:?}");
        assert_eq!(read_vault(&dir).unwrap().version, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_creators_with_base_rev_null_are_serialized() {
        let dir = tmp_dir("concnull");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let d = dir.clone();
                std::thread::spawn(move || write_vault(&d, 0, &BaseRev::NoFile, obj(json!({ "writer": i }))))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "exactly one creator wins: {results:?}");
        assert_eq!(
            results.iter().filter(|r| matches!(r, Err(VaultError::Conflict { current: 1, .. }))).count(),
            7
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-1: `vault.lock` held by "another engine process" (a second handle: the OS lock is per
    /// handle, also inside one process) -> GET and PUT wait, then fail with vault_io "busy" and write
    /// nothing; released while a request waits -> it proceeds; released after every request.
    #[cfg(windows)]
    #[test]
    fn vault_lock_held_elsewhere_waits_then_times_out_or_proceeds() {
        let dir = tmp_dir("lockbusy");
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        let files1 = both_files(&dir);
        let other = fs::OpenOptions::new().read(true).write(true).open(vault_lock_path(&dir)).unwrap();
        other.try_lock().unwrap();

        let (res, waited) = timed_read(&dir, opts_timeout(300));
        let err = res.unwrap_err();
        let VaultError::Io(msg) = &err else {
            panic!("expected vault_io, got {err:?}")
        };
        assert!(msg.contains("vault is busy") && msg.contains(VAULT_LOCK_FILE_NAME), "{msg}");
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(3), "{waited:?}");
        let (res, waited) =
            timed_write(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })), opts_timeout(300));
        let err = res.unwrap_err();
        assert!(matches!(&err, VaultError::Io(m) if m.contains("vault is busy")), "{err:?}");
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(3), "{waited:?}");
        assert_eq!(both_files(&dir), files1, "nothing written while busy");
        let resp = err.into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], json!("vault_io"), "{body}");
        assert!(body["error"].as_str().unwrap().contains("another engine process holds vault.lock"), "{body}");

        // Released while a request waits: it proceeds (same lineage, next version). The release
        // timer starts only once the dir's in-process vault lock is held.
        let (res, waited) = timed(&dir, Duration::from_secs(10), |deadline, m| {
            let releaser = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                drop(other);
            });
            let res = write_vault_locked(
                &dir,
                1,
                &BaseRev::Is(w1.rev.clone()),
                obj(json!({ "k": 2 })),
                opts_timeout(10_000),
                deadline,
                m,
            );
            releaser.join().unwrap();
            res
        });
        let w2 = res.unwrap();
        assert!(waited >= Duration::from_millis(200), "it waited for the lock: {waited:?}");
        assert_eq!((w2.version, w2.epoch.as_str()), (2, w1.epoch.as_str()));
        // Not held: taken on the first try (zero budget); every request releases it (another
        // handle can take it).
        let (res, _) = timed_read(&dir, opts_timeout(0));
        assert_eq!(res.unwrap().rev.as_deref(), Some(w2.rev.as_str()));
        let probe = fs::OpenOptions::new().read(true).write(true).open(vault_lock_path(&dir)).unwrap();
        probe.try_lock().expect("released after the request");
        drop(probe);
        assert_eq!(fs::read(vault_lock_path(&dir)).unwrap(), b"", "the lock file stays empty");
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-1: `vault.lock` cannot be opened at all -> no-write mode: GET serves (a foreign file
    /// unclaimed), PUT fails with vault_io, nothing is written.
    #[cfg(windows)]
    #[test]
    fn unopenable_vault_lock_is_no_write_mode() {
        let dir = tmp_dir("nolock");
        let path = vault_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        // A directory named vault.lock cannot be opened as a file (like a read-only data dir
        // without an existing lock file).
        fs::remove_file(vault_lock_path(&dir)).unwrap();
        fs::create_dir(vault_lock_path(&dir)).unwrap();
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.epoch.as_deref(), doc.rev.as_deref()), (Some(w1.epoch.as_str()), Some(w1.rev.as_str())), "own file: served");
        let (bin1, side1) = both_files(&dir);
        let err = write_vault(&dir, 1, &BaseRev::Is(w1.rev.clone()), Map::new()).unwrap_err();
        assert!(matches!(&err, VaultError::Io(m) if m.contains(VAULT_LOCK_FILE_NAME) && !m.contains(&w1.epoch)), "{err:?}");
        assert_eq!(both_files(&dir), (bin1, side1.clone()), "nothing written");
        // A foreign file is served unclaimed; nothing is written.
        let legacy = seal(br#"{"version":2,"data":{"n":1}}"#);
        fs::write(&path, &legacy).unwrap();
        let un = read_vault(&dir).unwrap();
        assert_eq!(un, VaultDoc { version: 2, data: obj(json!({ "n": 1 })), epoch: None, rev: Some(file_rev(&legacy)) });
        assert!(matches!(write_vault(&dir, 2, &BaseRev::Is(file_rev(&legacy)), Map::new()), Err(VaultError::Io(_))));
        assert_eq!(both_files(&dir), (legacy.clone(), side1));
        // Once the lock file can be opened again (re-created on demand) the next read claims.
        fs::remove_dir(vault_lock_path(&dir)).unwrap();
        let claimed = read_vault(&dir).unwrap();
        assert_eq!((claimed.version, &claimed.data), (2, &un.data));
        assert!(claimed.epoch.as_deref().is_some_and(is_epoch_id));
        assert_eq!(sidecar_text(&dir), claimed.rev);
        assert!(vault_lock_path(&dir).is_file());
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-2: a read-only `vault.bin` (or `vault.rev`) is detected before anything is written: GET
    /// serves a foreign file unclaimed (epoch None, rev on disk), fast, without touching the sidecar
    /// or leaving temp files; PUTs fail with vault_io (or 409 with epoch None); after the attribute
    /// is cleared the next GET claims.
    #[cfg(windows)]
    #[test]
    fn readonly_vault_is_served_unclaimed_without_writing() {
        let dir = tmp_dir("readonly");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        let fast = Duration::from_millis(1000); // the rename retries alone take ~1.1 s

        // An engine-owned file with the read-only attribute: no claim needed, served with its
        // epoch; a PUT fails before anything is written (no sidecar desync, no later re-epoch).
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        let side1 = fs::read(&side).unwrap();
        set_readonly(&path, true);
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.epoch.as_deref(), doc.rev.as_deref()), (Some(w1.epoch.as_str()), Some(w1.rev.as_str())));
        let (res, elapsed) = timed_write(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })), DEFAULT_OPTS);
        let err = res.unwrap_err();
        let VaultError::Io(msg) = &err else {
            panic!("expected vault_io, got {err:?}")
        };
        assert!(msg.contains("read-only") && msg.contains(VAULT_FILE_NAME) && !msg.contains(&w1.epoch), "{msg}");
        assert!(elapsed < fast, "no rename retries: {elapsed:?}");
        assert_eq!(fs::read(&side).unwrap(), side1, "sidecar untouched");
        set_readonly(&path, false);
        assert_eq!(read_vault(&dir).unwrap(), doc, "no re-epoch after the refused PUT");

        // A foreign file (e.g. restored from a backup) with the read-only attribute.
        let legacy = seal(br#"{"version":6,"data":{"restored":true}}"#);
        let legacy_rev = file_rev(&legacy);
        fs::write(&path, &legacy).unwrap();
        set_readonly(&path, true);
        let (res, elapsed) = timed_read(&dir, DEFAULT_OPTS);
        let un = res.unwrap();
        assert_eq!(
            un,
            VaultDoc { version: 6, data: obj(json!({ "restored": true })), epoch: None, rev: Some(legacy_rev.clone()) }
        );
        assert!(elapsed < fast, "no write attempted, no rename retries: {elapsed:?}");
        assert_eq!(fs::read(&side).unwrap(), side1, "no sidecar write");
        assert_eq!(fs::read(&path).unwrap(), legacy);
        assert!(leftovers(&dir).is_empty(), "no temp files: {:?}", leftovers(&dir));
        assert_eq!(read_vault(&dir).unwrap(), un, "stable while read-only");
        assert_eq!(mark_count(&dir), 1, "unclaimed reads are not marked");
        // PUTs: stale -> 409 with epoch None; matching (rev-aware or version-only) -> vault_io, fast.
        let want = (6, Some(legacy_rev.clone()), None);
        assert_eq!(conflict_of(write_vault(&dir, 6, &BaseRev::Is(w1.rev.clone()), Map::new())), want);
        assert_eq!(conflict_of(write_vault(&dir, 5, &BaseRev::Any, Map::new())), want);
        for base in [BaseRev::Is(legacy_rev.clone()), BaseRev::Any] {
            let (res, elapsed) = timed_write(&dir, 6, &base, Map::new(), DEFAULT_OPTS);
            assert!(matches!(&res, Err(VaultError::Io(m)) if m.contains("read-only")), "{res:?}");
            assert!(elapsed < fast, "{base:?}: {elapsed:?}");
        }
        assert_eq!((fs::read(&path).unwrap(), fs::read(&side).unwrap()), (legacy.clone(), side1.clone()));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        // After clearing the attribute the next GET claims: same version and data, new epoch.
        set_readonly(&path, false);
        let claimed = read_vault(&dir).unwrap();
        assert_eq!((claimed.version, &claimed.data), (6, &un.data));
        assert!(claimed.epoch.as_deref().is_some_and(is_epoch_id));
        assert_ne!(claimed.epoch, Some(w1.epoch.clone()));
        assert_ne!(claimed.rev, un.rev);
        assert_eq!(claimed.rev, Some(file_rev(&fs::read(&path).unwrap())));
        assert_eq!(sidecar_text(&dir), claimed.rev);

        // A read-only sidecar alone is detected the same way.
        let legacy2 = seal(br#"{"version":2,"data":{"s":1}}"#);
        fs::write(&path, &legacy2).unwrap();
        set_readonly(&side, true);
        let side_ro = fs::read(&side).unwrap();
        let (res, elapsed) = timed_read(&dir, DEFAULT_OPTS);
        let un2 = res.unwrap();
        assert!(elapsed < fast, "{elapsed:?}");
        assert_eq!((un2.version, un2.epoch.clone(), un2.rev.clone()), (2, None, Some(file_rev(&legacy2))));
        let err = write_vault(&dir, 2, &BaseRev::Is(file_rev(&legacy2)), Map::new()).unwrap_err();
        assert!(matches!(&err, VaultError::Io(m) if m.contains(VAULT_REV_FILE_NAME) && m.contains("read-only")), "{err:?}");
        assert_eq!((fs::read(&path).unwrap(), fs::read(&side).unwrap()), (legacy2, side_ro));
        set_readonly(&side, false);
        let c2 = read_vault(&dir).unwrap();
        assert!(c2.epoch.as_deref().is_some_and(is_epoch_id));
        assert_eq!(sidecar_text(&dir), c2.rev);
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-2 / R4-1: a PUT against an unclaimed file (here: read in no-write mode) is checked against
    /// its version and on-disk rev (no claim first); a match writes the next version with a NEW
    /// epoch (the write is the claim).
    #[cfg(windows)]
    #[test]
    fn put_on_unclaimed_file_writes_a_new_lineage() {
        let dir = tmp_dir("putunclaimed");
        let path = vault_path(&dir);
        let legacy = seal(br#"{"version":4,"data":{"u":1}}"#);
        fs::write(&path, &legacy).unwrap();
        // A GET without vault.lock (no-write mode): served unclaimed, nothing written.
        let un = with_state(&dir, |state| {
            let (doc, foreign) = inspect_locked(&dir, VAULT_DPAPI_ENTROPY, state).unwrap();
            assert_eq!(foreign, Some(Foreign::Sidecar));
            settle_foreign(&dir, doc, Foreign::Sidecar, DEFAULT_OPTS, state, false, ClaimFor::Get)
        });
        assert_eq!((un.version, un.epoch.clone(), un.rev.clone()), (4, None, Some(file_rev(&legacy))));
        assert_eq!(fs::read(&path).unwrap(), legacy, "nothing written");
        assert!(!vault_rev_path(&dir).exists());
        let w = write_vault(&dir, 4, &BaseRev::Is(un.rev.clone().unwrap()), obj(json!({ "u": 2 }))).unwrap();
        assert_eq!(w.version, 5);
        assert!(is_epoch_id(&w.epoch));
        assert_eq!(unseal(&fs::read(&path).unwrap()), json!({ "version": 5, "epoch": w.epoch, "data": { "u": 2 } }));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w.rev.as_str()));
        assert_eq!(mark_of(&dir, &w.epoch), Some((5, w.rev.clone())));
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.epoch.as_deref(), doc.rev.as_deref()), (Some(w.epoch.as_str()), Some(w.rev.as_str())), "own file now");
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-3 end to end: the lineage marks remember earlier lineages, so a two-file restore of one
    /// is claimed even after other lineages were seen in between; and a restore of the same
    /// version with other bytes is claimed too.
    #[cfg(windows)]
    #[test]
    fn restore_of_an_earlier_lineage_after_other_lineages_is_claimed() {
        let dir = tmp_dir("multilineage");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        let restore = |files: &(Vec<u8>, Option<Vec<u8>>)| {
            fs::write(&path, &files.0).unwrap();
            fs::write(&side, files.1.as_ref().unwrap()).unwrap();
        };
        // Saw (E, v7); both files of v5 were backed up.
        let w = write_chain(&dir, 5, |v| json!({ "e": v }));
        let e = w[0].epoch.clone();
        let backup_v5 = both_files(&dir);
        let w6 = write_vault(&dir, 5, &BaseRev::Is(w[4].rev.clone()), obj(json!({ "e": 6 }))).unwrap();
        let w7 = write_vault(&dir, 6, &BaseRev::Is(w6.rev), obj(json!({ "e": 7 }))).unwrap();
        // Delete -> new vault (E2, v1).
        fs::remove_file(&path).unwrap();
        let e2 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "e2": 1 }))).unwrap();
        assert_ne!(e2.epoch, e);
        assert_eq!(mark_of(&dir, &e), Some((7, w7.rev.clone())), "E is still known");
        // Restore vault.bin + vault.rev of (E, v5): the sidecar matches, the epoch is E -> claimed.
        restore(&backup_v5);
        let doc = read_vault(&dir).unwrap();
        assert_eq!((doc.version, &doc.data), (5, &obj(json!({ "e": 5 }))));
        let ce = doc.epoch.clone().unwrap();
        assert!(is_epoch_id(&ce) && ce != e && ce != e2.epoch, "claimed as a new lineage");
        assert_eq!(sidecar_text(&dir), doc.rev);
        assert_eq!(read_vault(&dir).unwrap(), doc, "claimed once");

        // Same version, other bytes: lineage F reaches v2 (both files of v2a backed up); the engine
        // "restarts" and v1 is restored while it was stopped (the documented undetected case); v2
        // is written again (v2b). Restoring v2a while running: same epoch and version as the mark,
        // other rev -> claimed.
        fs::remove_file(&path).unwrap();
        let f1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "f": 1 }))).unwrap();
        let backup_f1 = both_files(&dir);
        let f2a = write_vault(&dir, 1, &BaseRev::Is(f1.rev.clone()), obj(json!({ "f": "2a" }))).unwrap();
        let backup_f2a = both_files(&dir);
        forget_mark(&dir);
        restore(&backup_f1);
        let d1 = read_vault(&dir).unwrap();
        assert_eq!((d1.version, d1.epoch.as_deref()), (1, Some(f1.epoch.as_str())), "known limit: not detected after a restart");
        let f2b = write_vault(&dir, 1, &BaseRev::Is(d1.rev.clone().unwrap()), obj(json!({ "f": "2b" }))).unwrap();
        assert_eq!((f2b.version, f2b.epoch.as_str()), (2, f2a.epoch.as_str()));
        assert_ne!(f2b.rev, f2a.rev);
        restore(&backup_f2a);
        let d = read_vault(&dir).unwrap();
        assert_eq!((d.version, &d.data), (2, &obj(json!({ "f": "2a" }))));
        let de = d.epoch.clone().unwrap();
        assert!(is_epoch_id(&de) && de != f2a.epoch, "same version, other rev -> claimed");
        assert_eq!(sidecar_text(&dir), d.rev);
        assert_eq!(mark_of(&dir, &f2a.epoch), Some((2, f2b.rev.clone())));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4-1: the read inside `PUT` does not claim a foreign file before the compare. A page that was
    /// served the unclaimed state (epoch None, on-disk rev R) and PUTs baseRev R once the file became
    /// claimable writes (with a NEW epoch: the write is the claim) instead of getting a spurious 409.
    /// A mismatch still claims (when possible) and the 409 describes the resulting file.
    #[cfg(windows)]
    #[test]
    fn put_with_the_served_unclaimed_rev_writes_once_the_file_is_claimable() {
        let dir = tmp_dir("r41");
        let path = vault_path(&dir);
        let w0 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "own": 1 }))).unwrap();
        let mut seen = vec![w0.epoch.clone()];

        // (a) Read-only attribute: GET serves it unclaimed; the attribute is cleared; the page PUTs
        // with the rev it was served.
        let legacy = seal(br#"{"version":6,"data":{"p":"L"}}"#);
        fs::write(&path, &legacy).unwrap();
        set_readonly(&path, true);
        let un = read_vault(&dir);
        set_readonly(&path, false);
        let un = un.unwrap();
        assert_eq!((un.version, un.epoch.clone(), un.rev.clone()), (6, None, Some(file_rev(&legacy))));
        let w = write_vault(&dir, 6, &BaseRev::Is(file_rev(&legacy)), obj(json!({ "p": "L2" })))
            .unwrap_or_else(|e| panic!("read-only cleared: expected a write, got {e:?}"));
        assert_eq!(w.version, 7);
        assert!(is_epoch_id(&w.epoch) && !seen.contains(&w.epoch), "a NEW epoch");
        let raw = fs::read(&path).unwrap();
        assert_eq!(w.rev, file_rev(&raw));
        assert_eq!(unseal(&raw), json!({ "version": 7, "epoch": w.epoch, "data": { "p": "L2" } }));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w.rev.as_str()), "sidecar names the written bytes");
        assert_eq!(mark_of(&dir, &w.epoch), Some((7, w.rev.clone())));
        let doc = read_vault(&dir).unwrap();
        assert_eq!(
            (doc.version, doc.epoch.as_deref(), doc.rev.as_deref()),
            (7, Some(w.epoch.as_str()), Some(w.rev.as_str())),
            "own file afterwards: no claim"
        );
        seen.push(w.epoch.clone());

        // (b) A transient claim failure (vault.bin held by a scanner): GET serves it unclaimed; the
        // handle is released; the page PUTs with the rev it was served (no GET in between).
        let legacy2 = seal(br#"{"version":9,"data":{"q":"M"}}"#);
        fs::write(&path, &legacy2).unwrap();
        let held = hold_open(&path);
        let un2 = read_vault(&dir);
        drop(held);
        let un2 = un2.unwrap();
        assert_eq!((un2.version, un2.epoch.clone(), un2.rev.clone()), (9, None, Some(file_rev(&legacy2))));
        let w2 = write_vault(&dir, 9, &BaseRev::Is(file_rev(&legacy2)), obj(json!({ "q": "M2" })))
            .unwrap_or_else(|e| panic!("claim failure gone: expected a write, got {e:?}"));
        assert_eq!(w2.version, 10);
        assert!(is_epoch_id(&w2.epoch) && !seen.contains(&w2.epoch), "a NEW epoch");
        assert_eq!(unseal(&fs::read(&path).unwrap()), json!({ "version": 10, "epoch": w2.epoch, "data": { "q": "M2" } }));
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w2.rev.as_str()));
        seen.push(w2.epoch.clone());

        // (c) A mismatching PUT on a claimable foreign file claims it and the 409 describes the claimed
        // file (a later GET sees the same file: no second claim).
        let legacy3 = seal(br#"{"version":3,"data":{"r":1}}"#);
        fs::write(&path, &legacy3).unwrap();
        let (cv, crev, cep) = conflict_of(write_vault(&dir, 3, &BaseRev::Is("0".repeat(VAULT_REV_HEX_LEN)), Map::new()));
        let g = read_vault(&dir).unwrap();
        assert_eq!((cv, crev, cep), (3, g.rev.clone(), g.epoch.clone()));
        assert_eq!(g.data, obj(json!({ "r": 1 })));
        assert!(g.epoch.as_deref().is_some_and(|e| is_epoch_id(e) && !seen.iter().any(|s| s == e)), "claimed");
        assert_ne!(g.rev, Some(file_rev(&legacy3)), "claimed bytes");
        assert_eq!(sidecar_text(&dir), g.rev);

        // (d) A mismatching PUT on a foreign file that cannot be claimed (read-only): 409 with the
        // on-disk rev and epoch None, nothing written.
        let legacy4 = seal(br#"{"version":2,"data":{"s":1}}"#);
        fs::write(&path, &legacy4).unwrap();
        let side4 = fs::read(vault_rev_path(&dir)).unwrap();
        set_readonly(&path, true);
        let c = write_vault(&dir, 1, &BaseRev::Any, Map::new());
        set_readonly(&path, false);
        assert_eq!(conflict_of(c), (2, Some(file_rev(&legacy4)), None));
        assert_eq!((fs::read(&path).unwrap(), fs::read(vault_rev_path(&dir)).unwrap()), (legacy4, side4));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// One successful `PUT` on the foreign file now in `dir` (version `v`), with no GET before it:
    /// 200 with `v + 1` and a NEW epoch (never the file's old one, nor any in `seen`), persisted in
    /// the payload, the sidecar and the marks; the next GET sees an own file.
    #[cfg(windows)]
    fn put_on_foreign(dir: &Path, base: BaseRev, v: u64, seen: &mut Vec<String>, what: &str) {
        let w = write_vault(dir, v, &base, obj(json!({ "put": what })))
            .unwrap_or_else(|e| panic!("{what}: expected a write, got {e:?}"));
        assert_eq!(w.version, v + 1, "{what}");
        assert!(is_epoch_id(&w.epoch) && !seen.contains(&w.epoch), "{what}: a NEW epoch, never the file's old one");
        let raw = fs::read(vault_path(dir)).unwrap();
        assert_eq!(w.rev, file_rev(&raw), "{what}");
        assert_eq!(unseal(&raw), json!({ "version": v + 1, "epoch": w.epoch, "data": { "put": what } }), "{what}");
        assert_eq!(sidecar_text(dir).as_deref(), Some(w.rev.as_str()), "{what}");
        assert_eq!(mark_of(dir, &w.epoch), Some((v + 1, w.rev.clone())), "{what}");
        let doc = read_vault(dir).unwrap();
        assert_eq!(
            (doc.epoch.as_deref(), doc.rev.as_deref()),
            (Some(w.epoch.as_str()), Some(w.rev.as_str())),
            "{what}: own file afterwards"
        );
        seen.push(w.epoch);
    }

    /// R4-2: a successful PUT with NO prior GET on a swapped-in copy that HAS an epoch (older copy,
    /// ABA copy, missing sidecar, both files restored behind the mark) comes back with a NEW epoch,
    /// never the file's old one: version-only (old UI) and rev-aware (baseRev = on-disk rev) alike.
    #[cfg(windows)]
    #[test]
    fn put_without_prior_get_on_a_foreign_copy_starts_a_new_epoch() {
        let dir = tmp_dir("r42");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        let mut seen: Vec<String> = Vec::new();
        for rev_aware in [false, true] {
            let mode = if rev_aware { "rev-aware" } else { "version-only" };
            let base = |bytes: &[u8]| if rev_aware { BaseRev::Is(file_rev(bytes)) } else { BaseRev::Any };

            // An older copy of the same lineage swapped in.
            let _ = fs::remove_file(&path);
            let o = write_chain(&dir, 2, |v| json!({ "o": v }));
            let older = fs::read(&path).unwrap();
            write_vault(&dir, 2, &BaseRev::Is(o[1].rev.clone()), obj(json!({ "o": 3 }))).unwrap();
            seen.push(o[0].epoch.clone());
            fs::write(&path, &older).unwrap();
            put_on_foreign(&dir, base(&older), 2, &mut seen, &format!("{mode}: older copy"));

            // ABA: lineage B's version-2 copy put back over lineage C's version 2.
            let _ = fs::remove_file(&path);
            let b = write_chain(&dir, 2, |v| json!({ "b": v }));
            let copy_b = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            let c = write_chain(&dir, 2, |v| json!({ "c": v }));
            seen.extend([b[0].epoch.clone(), c[0].epoch.clone()]);
            fs::write(&path, &copy_b).unwrap();
            put_on_foreign(&dir, base(&copy_b), 2, &mut seen, &format!("{mode}: ABA copy"));

            // The sidecar of an own file deleted.
            let own = fs::read(&path).unwrap();
            fs::remove_file(&side).unwrap();
            put_on_foreign(&dir, base(&own), 3, &mut seen, &format!("{mode}: missing sidecar"));

            // vault.bin + vault.rev restored together behind the in-memory mark.
            let _ = fs::remove_file(&path);
            let r = write_chain(&dir, 2, |v| json!({ "r": v }));
            let backup = both_files(&dir);
            write_vault(&dir, 2, &BaseRev::Is(r[1].rev.clone()), obj(json!({ "r": 3 }))).unwrap();
            seen.push(r[0].epoch.clone());
            fs::write(&path, &backup.0).unwrap();
            fs::write(&side, backup.1.as_ref().unwrap()).unwrap();
            put_on_foreign(&dir, base(&backup.0), 2, &mut seen, &format!("{mode}: both files restored behind the mark"));
        }
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4-3: `vault.lock` with the read-only attribute cannot be opened for writing; it is locked
    /// through a read handle instead, so GET and PUT still work, claims still happen, and the lock
    /// still excludes another holder during every write.
    #[cfg(windows)]
    #[test]
    fn readonly_vault_lock_still_locks_writes_and_claims() {
        let dir = tmp_dir("rolock");
        let path = vault_path(&dir);
        let lock = vault_lock_path(&dir);
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        set_readonly(&lock, true);
        let clear = ClearReadonly(lock.clone());
        assert!(fs::OpenOptions::new().write(true).open(&lock).is_err(), "not writable");
        let probes = Mutex::new(Vec::new());
        let probe = |d: &Path, what: &'static str| {
            let other = fs::File::open(vault_lock_path(d)).unwrap();
            let blocked = matches!(other.try_lock(), Err(fs::TryLockError::WouldBlock));
            probes.lock().unwrap().push((what, blocked));
        };
        let opts = VaultOpts {
            before_write: Some(&probe),
            ..DEFAULT_OPTS
        };
        // Own file: GET and PUT work.
        assert_eq!(read_with(&dir, opts).unwrap().epoch.as_deref(), Some(w1.epoch.as_str()));
        let w2 = write_with(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })), opts).unwrap();
        assert_eq!((w2.version, w2.epoch.as_str()), (2, w1.epoch.as_str()));
        // A foreign file is claimed by the next GET; writes continue the claimed lineage.
        let legacy = seal(br#"{"version":5,"data":{"ro":"lock"}}"#);
        fs::write(&path, &legacy).unwrap();
        let doc = read_with(&dir, opts).unwrap();
        assert_eq!((doc.version, &doc.data), (5, &obj(json!({ "ro": "lock" }))));
        let ce = doc.epoch.clone().unwrap();
        assert!(is_epoch_id(&ce) && ce != w1.epoch, "claimed");
        assert_eq!(sidecar_text(&dir), doc.rev);
        let w6 = write_with(&dir, 5, &BaseRev::Is(doc.rev.clone().unwrap()), obj(json!({ "ro": 6 })), opts).unwrap();
        assert_eq!((w6.version, w6.epoch.as_str()), (6, ce.as_str()));
        // A foreign file written directly by a matching PUT (new epoch).
        let legacy2 = seal(br#"{"version":8,"data":{}}"#);
        fs::write(&path, &legacy2).unwrap();
        let w9 = write_with(&dir, 8, &BaseRev::Is(file_rev(&legacy2)), Map::new(), opts).unwrap();
        assert!(w9.version == 9 && is_epoch_id(&w9.epoch) && w9.epoch != ce);
        assert_eq!(
            *probes.lock().unwrap(),
            vec![("put", true), ("claim", true), ("put", true), ("put", true)],
            "vault.lock held (through the read handle) at every write"
        );
        assert!(fs::metadata(&lock).unwrap().permissions().readonly(), "attribute left as it was");
        drop(clear);
        assert!(!fs::metadata(&lock).unwrap().permissions().readonly());
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4-4: after a failed claim write, GETs of the SAME on-disk bytes skip the claim for the
    /// backoff (fast: no sidecar rewrite, no rename retries; one warning per backoff window); other
    /// bytes, or the backoff run out, try again; PUT is not affected.
    #[cfg(windows)]
    #[test]
    fn failed_claim_backs_off_gets_of_the_same_bytes() {
        let dir = tmp_dir("backoff");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        // A claim attempt whose vault.bin rename fails takes ~1.1 s (rename retries).
        let attempted = Duration::from_millis(500);
        write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 0 }))).unwrap();
        let legacy = seal(br#"{"version":3,"data":{"b":1}}"#);
        let lrev = file_rev(&legacy);
        let unclaimed = VaultDoc {
            version: 3,
            data: obj(json!({ "b": 1 })),
            epoch: None,
            rev: Some(lrev.clone()),
        };
        fs::write(&path, &legacy).unwrap();
        let held = hold_open(&path);
        let ((), log) = capture_logs(|| {
            // First GET: the claim is attempted (sidecar written, vault.bin rename fails).
            let (r, t) = timed_read(&dir, DEFAULT_OPTS);
            assert_eq!(r.unwrap(), unclaimed);
            assert!(t >= attempted, "the claim was attempted: {t:?}");
            assert_eq!(backoff_rev(&dir), Some(lrev.clone()));
            let side_failed = fs::read(&side).unwrap();
            // Within the backoff: no attempt, fast, nothing written.
            for _ in 0..3 {
                let (r, t) = timed_read(&dir, DEFAULT_OPTS);
                assert_eq!(r.unwrap(), unclaimed);
                assert!(t < attempted, "no claim attempt: {t:?}");
            }
            assert_eq!(fs::read(&side).unwrap(), side_failed, "no sidecar rewrite");
            assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
            // A mismatching PUT is not affected: it tries the claim (fails again: 409 unclaimed,
            // no second warning in the window).
            let (c, t) = timed_write(&dir, 2, &BaseRev::Any, Map::new(), DEFAULT_OPTS);
            assert_eq!(conflict_of(c), (3, Some(lrev.clone()), None));
            assert!(t >= attempted, "PUT tried the claim: {t:?}");
            // The backoff has run out (still held): the GET tries again, fails, a new window.
            let (r, t) = timed_read(&dir, no_backoff());
            assert_eq!(r.unwrap(), unclaimed);
            assert!(t >= attempted, "attempted again: {t:?}");
        });
        let warns: Vec<&str> = log.lines().filter(|l| l.contains("could not claim")).collect();
        assert_eq!(warns.len(), 2, "one warning per backoff window: {log}");
        assert!(warns.iter().all(|l| l.contains("WARN")), "{log}");
        assert!(log.contains("failed again within the backoff"), "{log}");
        assert!(log.contains("failed recently; served them unclaimed"), "{log}");
        drop(held);
        // Released, still within the window: the same bytes are still served unclaimed ...
        assert_eq!(read_vault(&dir).unwrap(), unclaimed);
        // ... other bytes are tried at once (and claimed); a successful claim ends the backoff.
        let legacy2 = seal(br#"{"version":4,"data":{"b":2}}"#);
        fs::write(&path, &legacy2).unwrap();
        let c2 = read_vault(&dir).unwrap();
        assert_eq!((c2.version, &c2.data), (4, &obj(json!({ "b": 2 }))));
        assert!(c2.epoch.as_deref().is_some_and(is_epoch_id), "other bytes: claimed");
        assert_eq!(backoff_rev(&dir), None);
        // A matching PUT within a backoff writes (new epoch); a successful write ends the backoff.
        fs::write(&path, &legacy).unwrap();
        let held = hold_open(&path);
        assert_eq!(read_vault(&dir).unwrap(), unclaimed);
        drop(held);
        assert_eq!(backoff_rev(&dir), Some(lrev.clone()));
        let w = write_vault(&dir, 3, &BaseRev::Is(lrev.clone()), obj(json!({ "b": 3 }))).unwrap();
        assert_eq!(w.version, 4);
        assert!(is_epoch_id(&w.epoch) && Some(&w.epoch) != c2.epoch.as_ref());
        assert_eq!(backoff_rev(&dir), None);
        assert_eq!(read_vault(&dir).unwrap().epoch.as_deref(), Some(w.epoch.as_str()));
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4-7: one lock budget per request, counted from its start, covers the in-process lock AND
    /// `vault.lock`: requests queued behind one that waits for a stuck peer's `vault.lock` fail at
    /// their own deadline (not one budget after another), with the same "vault is busy" error.
    #[cfg(windows)]
    #[test]
    fn queued_requests_fail_at_their_own_deadline() {
        let dir = tmp_dir("deadline");
        write_vault(&dir, 0, &BaseRev::NoFile, Map::new()).unwrap();
        let peer = fs::OpenOptions::new().read(true).write(true).open(vault_lock_path(&dir)).unwrap();
        peer.try_lock().unwrap();
        let budget = Duration::from_millis(400);
        let start = Instant::now();
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let d = dir.clone();
                std::thread::spawn(move || {
                    let t = Instant::now();
                    let opts = opts_timeout(400);
                    let r = if i % 2 == 0 {
                        read_with(&d, opts).map(|_| ())
                    } else {
                        write_with(&d, 1, &BaseRev::Any, Map::new(), opts).map(|_| ())
                    };
                    (r, t.elapsed())
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let total = start.elapsed();
        drop(peer);
        // Each error names what that request was still waiting for: the peer's vault.lock (at
        // least the first one), or this engine's own queue (ADV4-2).
        let peer_text = "vault is busy (another engine process holds vault.lock)";
        let queue_text = "vault is busy (still queued behind earlier vault requests of this engine)";
        for (r, t) in &results {
            assert!(matches!(r, Err(VaultError::Io(m)) if m == peer_text || m == queue_text), "{r:?}");
            assert!(*t >= budget && *t < budget * 2, "failed at its own deadline: {t:?}");
        }
        assert!(
            results.iter().any(|(r, _)| matches!(r, Err(VaultError::Io(m)) if m == peer_text)),
            "{results:?}"
        );
        assert!(total < budget * 3, "not one budget after another: {total:?} {results:?}");
        assert_eq!(read_vault(&dir).unwrap().version, 1, "nothing written");
        let _ = fs::remove_dir_all(&dir);
    }

    /// ADV4-2: a request whose budget ran out while it was queued behind this engine's own earlier
    /// requests (`vault.lock` free, no other process involved) says so and does not blame another
    /// engine process; still a 500 `vault_io` with the "vault is busy" prefix.
    #[cfg(windows)]
    #[test]
    fn busy_in_process_queue_does_not_blame_another_engine() {
        let dir = tmp_dir("queuebusy");
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
        let files1 = both_files(&dir);
        let queued = "vault is busy (still queued behind earlier vault requests of this engine)";
        // An earlier request of this engine holds the dir's in-process vault lock.
        let (get, put, waited) = with_state(&dir, |_| {
            let t = Instant::now();
            let get = read_with(&dir, opts_timeout(200));
            let put = write_with(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })), opts_timeout(200));
            (get, put, t.elapsed())
        });
        assert!(matches!(&get, Err(VaultError::Io(m)) if m == queued), "{get:?}");
        assert!(matches!(&put, Err(VaultError::Io(m)) if m == queued), "{put:?}");
        assert!(waited >= Duration::from_millis(400) && waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!(both_files(&dir), files1, "nothing written");
        let free = fs::File::open(vault_lock_path(&dir)).unwrap();
        free.try_lock().expect("vault.lock was free all along");
        drop(free);
        let resp = put.unwrap_err().into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(resp.into_body(), usize::MAX))
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body, json!({ "error": format!("Vault I/O error: {queued}"), "code": "vault_io" }));
        let _ = fs::remove_dir_all(&dir);
    }

    /// ADV4-1: another program that has `vault.lock` open with DELETE access (sharing everything, as
    /// Explorer or a sync tool may) makes this engine's open of it (which does not share delete) fail
    /// with a sharing violation. That is contention like a held lock, not no-write mode: GET and PUT
    /// wait within their budget (then "vault is busy" naming the program; nothing written, a foreign
    /// file not served unclaimed) and proceed as soon as the handle is closed (the GET claims). A
    /// handle without delete access is no obstacle at all.
    #[cfg(windows)]
    #[test]
    fn vault_lock_open_elsewhere_with_delete_access_is_waited_out() {
        use std::os::windows::fs::OpenOptionsExt;
        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE: u32 = 0x0001_0000;
        const FILE_SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        let dir = tmp_dir("lockshare");
        let path = vault_path(&dir);
        let lock = vault_lock_path(&dir);
        let program_open = |access: u32| {
            fs::OpenOptions::new().access_mode(access).share_mode(FILE_SHARE_ALL).open(&lock).unwrap()
        };
        let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();

        // Read access only: no obstacle.
        let reader = program_open(GENERIC_READ);
        let w2 = write_with(&dir, 1, &BaseRev::Is(w1.rev.clone()), obj(json!({ "k": 2 })), opts_timeout(300)).unwrap();
        drop(reader);

        // Delete access: this engine's open is a sharing violation; held for the whole budget.
        let program = program_open(GENERIC_READ | DELETE);
        let refused = open_lock_file(&lock).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(32), "ERROR_SHARING_VIOLATION: {refused:?}");
        let busy_text = "vault is busy (another program has vault.lock open without sharing it)";
        let files2 = both_files(&dir);
        let (put, waited) =
            timed_write(&dir, 2, &BaseRev::Is(w2.rev.clone()), obj(json!({ "k": 3 })), opts_timeout(300));
        assert!(matches!(&put, Err(VaultError::Io(m)) if m == busy_text), "{put:?}");
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(3), "{waited:?}");
        assert_eq!(both_files(&dir), files2, "nothing written");
        let legacy = seal(br#"{"version":4,"data":{"s":4}}"#);
        fs::write(&path, &legacy).unwrap();
        let (get, waited) = timed_read(&dir, opts_timeout(300));
        assert!(matches!(&get, Err(VaultError::Io(m)) if m == busy_text), "{get:?}");
        assert!(waited >= Duration::from_millis(300) && waited < Duration::from_secs(3), "{waited:?}");
        assert_eq!(fs::read(&path).unwrap(), legacy);
        assert_eq!(sidecar_text(&dir).as_deref(), Some(w2.rev.as_str()));

        // Closed while the GET waits: it proceeds and claims the foreign file.
        let (get, waited) = timed(&dir, Duration::from_secs(10), |deadline, s| {
            let closer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                drop(program);
            });
            let r = read_vault_locked(&dir, DEFAULT_OPTS, deadline, s);
            closer.join().unwrap();
            r
        });
        let doc = get.unwrap();
        assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!((doc.version, &doc.data), (4, &obj(json!({ "s": 4 }))));
        assert!(doc.epoch.as_deref().is_some_and(|e| is_epoch_id(e) && e != w1.epoch), "claimed: {doc:?}");
        assert_eq!(sidecar_text(&dir), doc.rev);

        // Closed while the PUT waits: it writes on in the claimed lineage.
        let program = program_open(GENERIC_READ | DELETE);
        let (put, waited) = timed(&dir, Duration::from_secs(10), |deadline, s| {
            let closer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(250));
                drop(program);
            });
            let base = BaseRev::Is(doc.rev.clone().unwrap());
            let r = write_vault_locked(&dir, 4, &base, obj(json!({ "s": 5 })), DEFAULT_OPTS, deadline, s);
            closer.join().unwrap();
            r
        });
        let w5 = put.unwrap();
        assert!(waited >= Duration::from_millis(200) && waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!((w5.version, Some(w5.epoch.as_str())), (5, doc.epoch.as_deref()));
        assert!(fs::read(&lock).unwrap().is_empty());
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4C-N1: a matching PUT that writes over a foreign file (the write is its claim) is logged like
    /// a GET's claim: info level, with the reason, marked as coming from the PUT, never the epoch.
    /// A PUT on an own file or from no file logs no claim; a mismatching PUT logs the one claim it
    /// made.
    #[cfg(windows)]
    #[test]
    fn put_that_claims_a_foreign_file_is_logged() {
        let dir = tmp_dir("putclaimlog");
        let path = vault_path(&dir);
        let side = vault_rev_path(&dir);
        let (epochs, log) = capture_logs(|| {
            let w1 = write_vault(&dir, 0, &BaseRev::NoFile, obj(json!({ "k": 1 }))).unwrap();
            // Rule 2: a legacy payload whose sidecar names its bytes; rev-aware PUT, no GET first.
            let legacy = seal(br#"{"version":4,"data":{"k":4}}"#);
            fs::write(&path, &legacy).unwrap();
            fs::write(&side, file_rev(&legacy)).unwrap();
            let w5 = write_vault(&dir, 4, &BaseRev::Is(file_rev(&legacy)), obj(json!({ "k": 5 }))).unwrap();
            // Rule 1: the sidecar of the own file deleted; old-UI (version-only) PUT.
            fs::remove_file(&side).unwrap();
            let w6 = write_vault(&dir, 5, &BaseRev::Any, obj(json!({ "k": 6 }))).unwrap();
            // Rule 3: both files restored behind the in-memory mark.
            let backup = both_files(&dir);
            let w7 = write_vault(&dir, 6, &BaseRev::Is(w6.rev.clone()), obj(json!({ "k": 7 }))).unwrap();
            fs::write(&path, &backup.0).unwrap();
            fs::write(&side, backup.1.as_ref().unwrap()).unwrap();
            let w7b = write_vault(&dir, 6, &BaseRev::Is(file_rev(&backup.0)), obj(json!({ "k": 77 }))).unwrap();
            // An own file: no claim.
            let w8 = write_vault(&dir, 7, &BaseRev::Is(w7b.rev.clone()), Map::new()).unwrap();
            // A mismatching PUT on a foreign file: one claim (GET-style), no write.
            fs::write(&path, seal(br#"{"version":9,"data":{}}"#)).unwrap();
            let (_, _, ce) = conflict_of(write_vault(&dir, 8, &BaseRev::Any, Map::new()));
            vec![w1.epoch, w5.epoch, w6.epoch, w7.epoch, w7b.epoch, w8.epoch, ce.unwrap()]
        });
        let claims: Vec<&str> = log.lines().filter(|l| l.contains("claimed it as a new lineage")).collect();
        assert_eq!(claims.len(), 4, "three PUT writes that claimed + one mismatch claim: {log}");
        let by_put: Vec<&str> = claims.iter().copied().filter(|l| l.contains("by writing this PUT over it")).collect();
        assert_eq!(by_put.len(), 3, "{log}");
        for (line, (reason, version)) in by_put.iter().zip([(Foreign::NoEpoch, 5), (Foreign::Sidecar, 6), (Foreign::BehindMark, 7)]) {
            assert!(line.contains("INFO"), "{line}");
            assert!(line.contains(reason.as_str()), "reason {reason:?}: {line}");
            assert!(line.contains(&format!("version={version}")), "{line}");
        }
        assert!(claims[3].contains("(same version and data)") && claims[3].contains(Foreign::Sidecar.as_str()), "{log}");
        for e in &epochs {
            assert!(is_epoch_id(e) && !log.contains(e.as_str()), "epoch in a log line: {log}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// R4-8 / R4-6: `vault.lock` stays held across the whole read -> detect -> claim -> compare ->
    /// write sequence (a second handle cannot lock it right before any claim write or `PUT` write),
    /// and while it is held it cannot be deleted or renamed away.
    #[cfg(windows)]
    #[test]
    fn vault_lock_is_held_across_claim_and_write() {
        let dir = tmp_dir("lockspan");
        let path = vault_path(&dir);
        let moved = dir.join("vault.lock.moved");
        let probes: Mutex<Vec<(&'static str, bool, bool)>> = Mutex::new(Vec::new());
        let probe = |d: &Path, what: &'static str| {
            let lock = vault_lock_path(d);
            let other = fs::File::open(&lock).unwrap();
            let blocked = matches!(other.try_lock(), Err(fs::TryLockError::WouldBlock));
            drop(other);
            let pinned = fs::remove_file(&lock).is_err() && fs::rename(&lock, d.join("vault.lock.moved")).is_err();
            probes.lock().unwrap().push((what, blocked, pinned));
        };
        let opts = VaultOpts {
            before_write: Some(&probe),
            ..DEFAULT_OPTS
        };
        // PUT from no file; GET with a claim; PUT on the own file; a mismatching PUT on a foreign
        // file (claims); a matching PUT on a foreign file (writes, no claim).
        let w1 = write_with(&dir, 0, &BaseRev::NoFile, obj(json!({ "s": 1 })), opts).unwrap();
        fs::write(&path, seal(br#"{"version":4,"data":{"s":4}}"#)).unwrap();
        let doc = read_with(&dir, opts).unwrap();
        assert!(doc.epoch.as_deref().is_some_and(|e| is_epoch_id(e) && e != w1.epoch), "claimed");
        write_with(&dir, 4, &BaseRev::Is(doc.rev.clone().unwrap()), obj(json!({ "s": 5 })), opts).unwrap();
        let legacy = seal(br#"{"version":7,"data":{"s":7}}"#);
        fs::write(&path, &legacy).unwrap();
        let (cv, _, ce) = conflict_of(write_with(&dir, 6, &BaseRev::Any, Map::new(), opts));
        assert!(cv == 7 && ce.as_deref().is_some_and(is_epoch_id), "mismatch: claimed");
        fs::write(&path, &legacy).unwrap();
        let w8 = write_with(&dir, 7, &BaseRev::Is(file_rev(&legacy)), Map::new(), opts).unwrap();
        assert!(w8.version == 8 && Some(&w8.epoch) != ce.as_ref());
        assert_eq!(
            *probes.lock().unwrap(),
            vec![
                ("put", true, true),
                ("claim", true, true),
                ("put", true, true),
                ("claim", true, true),
                ("put", true, true),
            ],
            "(write, another handle could not lock vault.lock, it could not be deleted / renamed)"
        );
        assert!(!moved.exists() && vault_lock_path(&dir).is_file());
        // Between requests it is free (each request unlocks and closes it).
        let free = fs::File::open(vault_lock_path(&dir)).unwrap();
        free.try_lock().expect("released after every request");
        drop(free);
        assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// R3-4: `{:?}` of every type holding an epoch or vault data never shows them.
    #[test]
    fn debug_output_redacts_epoch_and_data() {
        let epoch = format!("EPOCHSECRET{}", "e".repeat(21));
        let secret = "PLAINTEXTSECRET-pw-JBSWY3DP";
        let data = obj(json!({ "accounts": [{ "password": secret }], "second": "value2" }));
        let rev = "ab".repeat(16);
        let doc = VaultDoc {
            version: 3,
            data: data.clone(),
            epoch: Some(epoch.clone()),
            rev: Some(rev.clone()),
        };
        let write = VaultWrite {
            version: 4,
            rev: rev.clone(),
            epoch: epoch.clone(),
        };
        let conflict = VaultError::Conflict {
            current: 4,
            rev: Some(rev.clone()),
            epoch: Some(epoch.clone()),
        };
        let mut marks = DirState::default();
        note_mark(&mut marks, &epoch, 4, &rev);
        let body = parse_put_body(
            format!(r#"{{"baseVersion":3,"baseRev":"{rev}","data":{{"accounts":[{{"password":"{secret}"}}]}}}}"#)
                .as_bytes(),
        )
        .unwrap();
        let texts = [
            format!("{doc:?}"),
            format!("{doc:#?}"),
            format!("{write:?}"),
            format!("{conflict:?}"),
            format!("{marks:?}"),
            format!("{body:?}"),
            format!("{:?}", Ok::<_, VaultError>(doc.clone())),
            format!("{:?}", Err::<VaultWrite, _>(conflict)),
            format!("{:?}", Ok::<_, VaultError>(write)),
        ];
        for t in &texts {
            assert!(!t.contains("EPOCHSECRET"), "epoch in {t}");
            assert!(!t.contains(secret) && !t.contains("accounts") && !t.contains("value2"), "data in {t}");
        }
        assert_eq!(
            texts[0],
            format!("VaultDoc {{ version: 3, data: <2 keys>, epoch: Some(<redacted>), rev: Some(\"{rev}\") }}")
        );
        assert_eq!(texts[2], format!("VaultWrite {{ version: 4, rev: \"{rev}\", epoch: <redacted> }}"));
        assert_eq!(
            texts[3],
            format!("Conflict {{ current: 4, rev: Some(\"{rev}\"), epoch: Some(<redacted>) }}")
        );
        assert!(texts[4].contains("<redacted>") && texts[4].contains("version: 4"), "{}", texts[4]);
        assert!(texts[5].contains("<1 keys>") && texts[5].contains(&rev), "{}", texts[5]);
        assert_eq!(
            format!("{:?}", VaultDoc::empty()),
            "VaultDoc { version: 0, data: <0 keys>, epoch: None, rev: None }"
        );
        assert_eq!(format!("{:?}", VaultError::Io("x".into())), "Io(\"x\")");
    }

    /// R3-6: the plaintext is serialized into one buffer of exactly the needed capacity (never
    /// grown by reallocation, which would leave unwiped copies in freed buffers).
    #[test]
    fn plaintext_serialization_uses_one_exact_capacity_buffer() {
        #[derive(serde::Serialize)]
        struct P<'a> {
            version: u64,
            epoch: &'a str,
            data: &'a Map<String, Value>,
        }
        let data = obj(json!({
            "accounts": [{ "password": "x".repeat(5000), "note": "\u{e9}\"\\\n\u{1f600}" }],
            "n": 12345,
            "list": (0..200).collect::<Vec<u32>>(),
        }));
        let p = P {
            version: 7,
            epoch: "0123456789abcdef0123456789abcdef",
            data: &data,
        };
        let v = to_vec_exact(&p).unwrap();
        assert_eq!(v, serde_json::to_vec(&p).unwrap());
        assert_eq!(v.capacity(), v.len(), "one exact allocation, never grown");
        let small = to_vec_exact(&json!({})).unwrap();
        assert_eq!((small.as_slice(), small.capacity()), (&b"{}"[..], 2));
    }

    #[cfg(not(windows))]
    #[test]
    fn vault_unsupported_off_windows() {
        let dir = tmp_dir("nowin");
        assert!(matches!(read_vault(&dir), Err(VaultError::Unsupported)));
        assert!(matches!(write_vault(&dir, 0, &BaseRev::Any, Map::new()), Err(VaultError::Unsupported)));
        assert_eq!(VaultError::Unsupported.into_http().status(), StatusCode::NOT_IMPLEMENTED);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn http_vault_api_round_trip_conflict_validation_and_limits() {
        use kameleo_core::config::EngineConfig;

        let tmp = tmp_dir("http");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = false;
        st_inner.api_token = "vault-test-token-123".into();
        let token = st_inner.api_token.clone();
        let data_dir = st_inner.config.data_dir.clone();
        let app = crate::build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });
        let base = format!("http://127.0.0.1:{port}/api/vault");
        let c = reqwest::Client::builder().no_proxy().build().unwrap();

        // Vault always requires the token, even in non-strict loopback mode for non-browser clients.
        let r = c.get(&base).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        let r = c
            .put(&base)
            .header("content-type", "application/json")
            .body(r#"{"baseVersion":0,"data":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 401);
        assert!(!vault_path(&data_dir).exists());

        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let v: Value = r.json().await.unwrap();
        assert_eq!(v, json!({ "version": 0, "data": {}, "rev": null, "epoch": null }));

        let put = |body: String| {
            c.put(&base)
                .header("X-Kameleo-Token", &token)
                .header("content-type", "application/json")
                .body(body)
                .send()
        };

        let r = put(r#"{"baseVersion":0,"data":{"accounts":[{"password":"pw"}]}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let w1: Value = r.json().await.unwrap();
        let disk = read_vault(&data_dir).unwrap();
        assert_eq!(
            w1,
            json!({ "version": 1, "rev": disk.rev.clone().unwrap(), "epoch": disk.epoch.clone().unwrap() })
        );

        let r = put(r#"{"baseVersion":0,"data":{"x":1}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 409);
        assert_eq!(
            r.json::<Value>().await.unwrap(),
            json!({ "error": "vault version conflict", "version": 1, "rev": disk.rev, "epoch": disk.epoch })
        );

        for bad in [
            r#"{"baseVersion":1,"data":[1,2]}"#,
            r#"{"baseVersion":1,"data":"str"}"#,
            r#"{"baseVersion":1}"#,
            r#"{"baseVersion":"1","data":{}}"#,
            r#"[1]"#,
            "nope",
        ] {
            let r = put(bad.into()).await.unwrap();
            assert_eq!(r.status().as_u16(), 400, "body {bad}");
        }

        let r = c
            .put(&base)
            .header("X-Kameleo-Token", &token)
            .header("content-type", "text/plain")
            .body(r#"{"baseVersion":1,"data":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 415);

        // > 8 MiB body -> 413 (route-specific limit), vault unchanged.
        let filler = "a".repeat(VAULT_MAX_BODY_BYTES);
        let big = format!(r#"{{"baseVersion":1,"data":{{"blob":"{filler}"}}}}"#);
        let r = put(big).await.unwrap();
        assert_eq!(r.status().as_u16(), 413);

        // A body just under the limit is accepted (proves the 8 MiB limit replaces nothing larger/smaller).
        let filler_ok = "b".repeat(VAULT_MAX_BODY_BYTES - 1024);
        let ok_body = format!(r#"{{"baseVersion":1,"data":{{"blob":"{filler_ok}"}}}}"#);
        let r = put(ok_body).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let w2: Value = r.json().await.unwrap();
        assert_eq!(w2["version"], json!(2));
        assert_eq!(w2["epoch"], w1["epoch"]);
        assert_ne!(w2["rev"], w1["rev"]);

        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["version"], json!(2));
        assert_eq!(v["data"]["blob"].as_str().map(str::len), Some(VAULT_MAX_BODY_BYTES - 1024));

        // Foreign (undecryptable) vault -> 500 and untouched.
        let foreign_blob = dpapi::protect(br#"{"version":9,"data":{}}"#, b"other-entropy").unwrap();
        let mut foreign = VAULT_MAGIC.to_vec();
        foreign.extend_from_slice(&foreign_blob);
        fs::write(vault_path(&data_dir), &foreign).unwrap();
        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 500);
        let e: Value = r.json().await.unwrap();
        assert_eq!(e["code"], json!("vault_decrypt_failed"));
        let r = put(r#"{"baseVersion":9,"data":{}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 500);
        assert_eq!(fs::read(vault_path(&data_dir)).unwrap(), foreign);

        srv.abort();
        let _ = fs::remove_dir_all(&tmp);
    }

    /// v2.1.5: `rev` / `epoch` on GET, PUT and 409, the `baseRev` precondition over HTTP (incl. the
    /// catch-up and ABA scenarios with the file deleted / replaced between calls), 400 for a bad
    /// `baseRev`, and the `/api/health` capability flag `vaultRev`.
    #[cfg(windows)]
    #[tokio::test]
    async fn http_vault_rev_epoch_base_rev_and_health_flag() {
        use kameleo_core::config::EngineConfig;

        let tmp = tmp_dir("httprev");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = false;
        st_inner.api_token = "vault-rev-test-token-456".into();
        let token = st_inner.api_token.clone();
        let data_dir = st_inner.config.data_dir.clone();
        let path = vault_path(&data_dir);
        let app = crate::build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });
        let root = format!("http://127.0.0.1:{port}");
        let base = format!("{root}/api/vault");
        let c = reqwest::Client::builder().no_proxy().build().unwrap();

        // Health advertises the capability.
        let r = c.get(format!("{root}/api/health")).header("X-Kameleo-Token", &token).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        let health: Value = r.json().await.unwrap();
        assert_eq!(health["vaultRev"], json!(true), "{health}");

        let (cr, br, tr) = (&c, &base, &token);
        let get = move || async move {
            let r = cr.get(br).header("X-Kameleo-Token", tr).send().await.unwrap();
            assert_eq!(r.status().as_u16(), 200);
            r.json::<Value>().await.unwrap()
        };
        // -> (status, cache-control, body)
        let put = move |body: Value| async move {
            let r = cr
                .put(br)
                .header("X-Kameleo-Token", tr)
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .await
                .unwrap();
            let status = r.status().as_u16();
            let cc = r.headers().get("cache-control").and_then(|v| v.to_str().ok()).map(str::to_owned);
            (status, cc, r.json::<Value>().await.unwrap())
        };
        let conflict = |version: u64, rev: &Value, epoch: &Value| {
            json!({ "error": "vault version conflict", "version": version, "rev": rev, "epoch": epoch })
        };

        assert_eq!(get().await, json!({ "version": 0, "data": {}, "rev": null, "epoch": null }));

        // Create from no file with baseRev null: new epoch, rev of the written bytes.
        let (st, cc, w1) = put(json!({ "baseVersion": 0, "baseRev": null, "data": { "a": 1 } })).await;
        assert_eq!((st, cc.as_deref()), (200, Some("no-store")), "{w1}");
        assert_eq!(w1.as_object().unwrap().len(), 3, "{w1}");
        assert_eq!(w1["version"], json!(1));
        assert_eq!(w1["rev"], json!(file_rev(&fs::read(&path).unwrap())));
        let epoch = w1["epoch"].clone();
        assert!(is_epoch_id(epoch.as_str().unwrap()), "{w1}");
        let g1 = get().await;
        assert_eq!(g1, json!({ "version": 1, "data": { "a": 1 }, "rev": w1["rev"], "epoch": epoch }));

        // baseRev null while the file exists -> 409 with the current rev/epoch (and no-store).
        let (st, cc, body) = put(json!({ "baseVersion": 1, "baseRev": null, "data": {} })).await;
        assert_eq!((st, cc.as_deref()), (409, Some("no-store")));
        assert_eq!(body, conflict(1, &w1["rev"], &epoch));

        // Same data again with the matching rev: new rev, same epoch.
        let (st, _, w2) = put(json!({ "baseVersion": 1, "baseRev": w1["rev"], "data": { "a": 1 } })).await;
        assert_eq!(st, 200, "{w2}");
        assert_eq!((w2["version"].clone(), w2["epoch"].clone()), (json!(2), epoch.clone()));
        assert_ne!(w2["rev"], w1["rev"]);
        // Stale rev with the right version -> 409.
        let (st, _, body) = put(json!({ "baseVersion": 2, "baseRev": w1["rev"], "data": {} })).await;
        assert_eq!((st, body), (409, conflict(2, &w2["rev"], &epoch)));
        // Pre-v2.1.5 client without baseRev: version-only check, still works.
        let (st, _, w3) = put(json!({ "baseVersion": 2, "data": { "legacy": true } })).await;
        assert_eq!(st, 200, "{w3}");
        assert_eq!((w3["version"].clone(), w3["epoch"].clone()), (json!(3), epoch.clone()));
        // And its stale version still gets the old 409 (error + version kept).
        let (st, _, body) = put(json!({ "baseVersion": 2, "data": {} })).await;
        assert_eq!((st, body), (409, conflict(3, &w3["rev"], &epoch)));

        // Bad baseRev -> 400, nothing written.
        let before = fs::read(&path).unwrap();
        for bad in [json!(3), json!(true), json!(["x"]), json!({ "r": 1 }), json!("f".repeat(VAULT_ID_MAX_CHARS + 1))] {
            let (st, cc, body) = put(json!({ "baseVersion": 3, "baseRev": bad, "data": {} })).await;
            assert_eq!((st, cc.as_deref()), (400, Some("no-store")), "baseRev {bad}");
            assert_eq!(body, json!({ "error": "baseRev must be a string or null" }), "baseRev {bad}");
        }
        assert_eq!(fs::read(&path).unwrap(), before);

        // Catch-up: a stale page holds (3, rev3). The file is deleted, another page re-creates it and
        // writes it back up to version 3. The stale page's write is rejected.
        let stale_rev = w3["rev"].clone();
        fs::remove_file(&path).unwrap();
        assert_eq!(get().await, json!({ "version": 0, "data": {}, "rev": null, "epoch": null }));
        // While there is no file a stale PUT (rev-aware or version-only) is a 409 {version 0, rev
        // null, epoch null}; nothing is created.
        for body in [
            json!({ "baseVersion": 3, "baseRev": stale_rev.clone(), "data": { "page": "A" } }),
            json!({ "baseVersion": 3, "data": { "page": "A" } }),
        ] {
            let (st, cc, body) = put(body).await;
            assert_eq!((st, cc.as_deref()), (409, Some("no-store")));
            assert_eq!(body, conflict(0, &Value::Null, &Value::Null));
        }
        assert!(!path.exists());
        let mut rev = Value::Null;
        let mut new_epoch = Value::Null;
        for v in 0..3u64 {
            let (st, _, w) = put(json!({ "baseVersion": v, "baseRev": rev, "data": { "page": "B" } })).await;
            assert_eq!(st, 200, "{w}");
            rev = w["rev"].clone();
            new_epoch = w["epoch"].clone();
        }
        assert_ne!(new_epoch, epoch, "re-created vault is a new lineage");
        let (st, _, body) = put(json!({ "baseVersion": 3, "baseRev": stale_rev, "data": { "page": "A" } })).await;
        assert_eq!((st, body), (409, conflict(3, &rev, &new_epoch)));
        assert_eq!(get().await["data"], json!({ "page": "B" }));

        // ABA: a copy with the same version number but other contents is put back by hand.
        let copy_b3 = fs::read(&path).unwrap();
        let (st, _, w4) = put(json!({ "baseVersion": 3, "baseRev": rev, "data": { "page": "B4" } })).await;
        assert_eq!(st, 200, "{w4}");
        let copy_b4 = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        for v in 0..4u64 {
            let cur = get().await;
            let (st, _, _) = put(json!({ "baseVersion": v, "baseRev": cur["rev"], "data": { "page": "C" } })).await;
            assert_eq!(st, 200);
        }
        let c4 = get().await;
        assert_eq!(c4["version"], json!(4));
        let mut seen_epochs = vec![epoch.clone(), new_epoch.clone(), c4["epoch"].clone()];
        // A page holding C's (4, rev) sees B's version-4 copy restored: the read inside PUT claims it
        // (same number and data, a new epoch and rev) and the 409 describes the claimed file.
        fs::write(&path, &copy_b4).unwrap();
        let (st, _, body) = put(json!({ "baseVersion": 4, "baseRev": c4["rev"], "data": { "page": "C5" } })).await;
        assert_eq!(st, 409, "{body}");
        assert!(!seen_epochs.contains(&body["epoch"]), "ABA copy claimed as a new lineage: {body}");
        assert!(body["rev"] != w4["rev"] && body["rev"] != c4["rev"], "{body}");
        assert_eq!(body, conflict(4, &body["rev"], &body["epoch"]));
        let g = get().await;
        assert_eq!(g, json!({ "version": 4, "data": { "page": "B4" }, "rev": body["rev"], "epoch": body["epoch"] }));
        seen_epochs.push(g["epoch"].clone());

        // Older copy of the same lineage restored: the first GET claims it (version 3 and B's data,
        // a NEW epoch, a new rev); a page still holding (4, rev4) gets a 409 describing it.
        fs::write(&path, &copy_b3).unwrap();
        let g = get().await;
        assert_eq!((g["version"].clone(), g["data"].clone()), (json!(3), json!({ "page": "B" })));
        assert!(is_epoch_id(g["epoch"].as_str().unwrap()) && !seen_epochs.contains(&g["epoch"]), "{g}");
        assert!(g["rev"] != rev && g["rev"] == json!(file_rev(&fs::read(&path).unwrap())), "{g}");
        assert_eq!(get().await, g, "claimed once");
        let (st, _, body) = put(json!({ "baseVersion": 4, "baseRev": w4["rev"], "data": {} })).await;
        assert_eq!((st, body), (409, conflict(3, &g["rev"], &g["epoch"])));
        seen_epochs.push(g["epoch"].clone());

        // A v2.1.4 vault (no epoch) gets an epoch on the first GET, same version and data.
        fs::write(&path, seal(br#"{"version":7,"data":{"old":true}}"#)).unwrap();
        let g = get().await;
        assert_eq!((g["version"].clone(), g["data"].clone()), (json!(7), json!({ "old": true })));
        assert!(is_epoch_id(g["epoch"].as_str().unwrap()) && !seen_epochs.contains(&g["epoch"]), "{g}");
        seen_epochs.push(g["epoch"].clone());

        // A foreign file that cannot be claimed (read-only attribute, e.g. restored from a backup):
        // GET 200 "unclaimed" (epoch null, rev of the bytes on disk); a PUT matching it -> 500
        // vault_io (no epoch reported), a stale one -> 409 with epoch null; file untouched.
        let legacy = seal(br#"{"version":2,"data":{"ro":true}}"#);
        let legacy_rev = json!(file_rev(&legacy));
        fs::write(&path, &legacy).unwrap();
        set_readonly(&path, true);
        let un = get().await;
        assert_eq!(un, json!({ "version": 2, "data": { "ro": true }, "rev": legacy_rev, "epoch": null }));
        assert_eq!(get().await, un, "stable while read-only");
        for body in [json!({ "baseVersion": 2, "baseRev": legacy_rev, "data": {} }), json!({ "baseVersion": 2, "data": {} })] {
            let (st, _, e) = put(body).await;
            assert_eq!((st, e["code"].clone()), (500, json!("vault_io")), "{e}");
            assert!(e.get("epoch").is_none(), "{e}");
        }
        let (st, _, body) = put(json!({ "baseVersion": 1, "data": {} })).await;
        assert_eq!((st, body), (409, conflict(2, &legacy_rev, &Value::Null)));
        assert_eq!(fs::read(&path).unwrap(), legacy);
        set_readonly(&path, false);
        let g = get().await;
        assert_eq!((g["version"].clone(), g["data"].clone()), (json!(2), json!({ "ro": true })));
        assert!(is_epoch_id(g["epoch"].as_str().unwrap()) && !seen_epochs.contains(&g["epoch"]), "claimed: {g}");
        seen_epochs.push(g["epoch"].clone());

        // The epoch never shows up in /api/health.
        let r = c.get(format!("{root}/api/health")).header("X-Kameleo-Token", &token).send().await.unwrap();
        let health = r.text().await.unwrap();
        assert!(health.contains("\"vaultRev\":true"), "{health}");
        for e in &seen_epochs {
            assert!(!health.contains(e.as_str().unwrap()), "epoch in /api/health: {health}");
        }

        srv.abort();
        let _ = fs::remove_dir_all(&tmp);
    }
}
