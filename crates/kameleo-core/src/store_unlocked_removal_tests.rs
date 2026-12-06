//! U1: removing the data of a deleted profile (possibly tens of thousands of files) must never run under
//! the GLOBAL `PROFILE_ID_COMMIT_LOCK`, so creates / imports / duplicates / restores of other IDs are never
//! stalled by it, while a same-ID create still never has its fresh directory deleted or parked.

use super::*;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Instant;

/// Generous bound for an operation that must not wait for the blocked removal (it normally takes ms).
const QUICK: Duration = Duration::from_secs(5);
/// How long a blocked removal waits for the test to release it (never reached when the test passes).
const RELEASE_TIMEOUT: Duration = Duration::from_secs(60);

fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
    let tmp = std::env::temp_dir().join(format!("km_store_u1_{tag}_{}", Uuid::new_v4().simple()));
    let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
    cfg.kameleo_install_dir = None;
    cfg.kameleo_legacy_workspace = None;
    cfg.c_db_path = None;
    (tmp, ProfileStore::new(cfg).unwrap())
}

fn parked_dirs(store: &ProfileStore) -> Vec<String> {
    fs::read_dir(&store.config.profiles_dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(TRASH_DIR_PREFIX))
                .collect()
        })
        .unwrap_or_default()
}

/// A profile whose data directory holds `files` small cache files (a "large" profile).
fn create_large_profile(store: &ProfileStore, id: &str, files: usize) -> PathBuf {
    store.create_profile(&json!({"id": id, "name": "Large"})).unwrap();
    let pdir = store.profile_dir(id).unwrap();
    for bucket in 0..files.div_ceil(250) {
        let d = pdir.join("browser").join("Default").join("Cache").join(format!("b{bucket}"));
        fs::create_dir_all(&d).unwrap();
        for i in 0..250.min(files - bucket * 250) {
            fs::write(d.join(format!("f_{i}")), b"cache entry of the deleted profile").unwrap();
        }
    }
    pdir
}

/// A thread running `op` whose first slow unlocked removal of kind `kind` blocks until `go` is sent.
struct Blocked<T> {
    handle: JoinHandle<(T, Vec<UnlockedRemoval>)>,
    started: mpsc::Receiver<PathBuf>,
    go: mpsc::Sender<()>,
}

fn spawn_blocked_at<T: Send + 'static>(
    kind: UnlockedRemoval,
    op: impl FnOnce() -> T + Send + 'static,
) -> Blocked<T> {
    let (started_tx, started) = mpsc::channel::<PathBuf>();
    let (go, go_rx) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen_in_hook = seen.clone();
        let mut blocked_once = false;
        UNLOCKED_REMOVAL_HOOK.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |k: UnlockedRemoval, dir: &Path| {
                seen_in_hook.borrow_mut().push(k);
                if k == kind && !blocked_once {
                    blocked_once = true;
                    let _ = started_tx.send(dir.to_path_buf());
                    let _ = go_rx.recv_timeout(RELEASE_TIMEOUT);
                }
            }))
        });
        let out = op();
        UNLOCKED_REMOVAL_HOOK.with(|h| h.borrow_mut().take());
        let kinds = seen.borrow().clone();
        (out, kinds)
    });
    Blocked { handle, started, go }
}

/// Run `f` on another thread; `Some((result, elapsed))` if it finished within `limit`.
fn finishes_within<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, Duration)> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let out = f();
        let _ = tx.send((out, t0.elapsed()));
    });
    rx.recv_timeout(limit).ok()
}

/// The verifier's reproduction, made deterministic: while a delete is removing a large profile's files
/// (held inside that removal by a test hook), an unrelated create / duplicate / import / trash restore
/// completes at once. Before the fix every one of them waited for the whole removal (3.4 s live for a
/// 40,000-file profile, against a 30-42 ms baseline).
#[test]
fn unrelated_creates_complete_quickly_while_a_large_delete_is_removing_files() {
    let (tmp, store) = temp_store("bigdel");
    const FILES: usize = 2000;
    let big = create_large_profile(&store, "big-del", FILES);
    store.create_profile(&json!({"id": "dup-src", "name": "Src"})).unwrap();
    store.create_profile(&json!({"id": "to-restore", "name": "R"})).unwrap();
    store.trash_profile("to-restore").unwrap();
    let archive = store.export_profile_zip_bytes("dup-src").unwrap();

    let deleter = store.clone();
    let del = spawn_blocked_at(UnlockedRemoval::Parked, move || deleter.delete_profile_ex("big-del"));
    let parked = del.started.recv_timeout(RELEASE_TIMEOUT).expect("the delete reached its removal");
    // The removal runs on the directory moved aside: profiles/big-del is already free.
    assert!(!big.exists(), "moved aside under the lock");
    assert!(parked.file_name().unwrap().to_string_lossy().starts_with(".trash-big-del-"), "{parked:?}");
    assert!(parked.join(PENDING_DELETE_MARKER).exists(), "still recognizable as deleted data");

    let s = store.clone();
    let created = finishes_within(QUICK, move || s.create_profile(&json!({"id": "unrelated", "name": "U"})));
    let s = store.clone();
    let duplicated = finishes_within(QUICK, move || s.duplicate_profile("dup-src", None));
    let s = store.clone();
    let imported = finishes_within(QUICK, move || s.import_profile_zip_bytes(&archive));
    let s = store.clone();
    let restored = finishes_within(QUICK, move || s.restore_trashed_profile("to-restore").map_err(|e| e.to_string()));
    let s = store.clone();
    let same_id = finishes_within(QUICK, move || s.create_profile(&json!({"id": "big-del", "name": "Again"})));
    // Release the removal before asserting, so a failure never leaves the deleting thread blocked.
    let _ = del.go.send(());
    let (out, kinds) = del.handle.join().unwrap();

    let (created, t_create) = created.expect("an unrelated create waited for the delete's file removal");
    assert_eq!(created.unwrap()["name"], "U");
    assert!(t_create < QUICK, "{t_create:?}");
    let (duplicated, _) = duplicated.expect("a duplicate waited for the delete's file removal");
    assert!(duplicated.unwrap().is_some());
    let (imported, _) = imported.expect("an import waited for the delete's file removal");
    imported.unwrap();
    let (restored, _) = restored.expect("a trash restore waited for the delete's file removal");
    restored.unwrap();
    // Even the same ID is free at once: the deleted data is no longer at profiles/big-del.
    let (same_id, _) = same_id.expect("a same-id create waited for the parked removal");
    assert_eq!(same_id.unwrap()["name"], "Again");

    let out = out.unwrap();
    assert!(out.deleted && !out.cleanup_pending, "{out:?}");
    assert_eq!(kinds, vec![UnlockedRemoval::Parked], "moved aside, never removed in place");
    assert!(!parked.exists(), "all {FILES} files of the deleted profile are gone");
    assert!(parked_dirs(&store).is_empty(), "{:?}", parked_dirs(&store));
    // The new same-id profile has a fresh directory, none of the deleted files.
    assert!(big.join("profile.json").exists());
    assert!(!big.join("browser").join("Default").join("Cache").exists());
    assert!(!big.join(PENDING_DELETE_MARKER).exists());
    let _ = fs::remove_dir_all(&tmp);
}

/// The startup purge of a row-less marked directory (a delete interrupted after its row deletion) moves it
/// aside under the lock and removes it after releasing it: creates are not stalled by it either.
#[test]
fn startup_purge_of_a_large_leftover_does_not_stall_creates() {
    let (tmp, store) = temp_store("bigpurge");
    let big = create_large_profile(&store, "big-purge", 1000);
    DELETE_CRASH_AT.with(|c| c.set(Some(DeleteCrashPoint::AfterRowDelete)));
    let out = store.delete_profile_ex("big-purge");
    DELETE_CRASH_AT.with(|c| c.set(None));
    assert!(out.unwrap().deleted);
    assert!(big.join(PENDING_DELETE_MARKER).exists(), "left marked in place, as after a crash");

    let purger = store.clone();
    let purge = spawn_blocked_at(UnlockedRemoval::Parked, move || purger.purge_pending_deletions());
    purge.started.recv_timeout(RELEASE_TIMEOUT).expect("the purge reached its removal");
    let s = store.clone();
    let created = finishes_within(QUICK, move || s.create_profile(&json!({"id": "during-purge"})));
    let _ = purge.go.send(());
    let (purged, kinds) = purge.handle.join().unwrap();
    created.expect("a create waited for the purge's file removal").0.unwrap();
    assert_eq!(purged.unwrap(), 1);
    assert_eq!(kinds, vec![UnlockedRemoval::Parked]);
    assert!(!big.exists() && parked_dirs(&store).is_empty());
    let _ = fs::remove_dir_all(&tmp);
}

/// The engine dies right after the data directory was moved aside (nothing removed yet): the deleted data
/// sits in `profiles/.trash-<id>-<rand>`. A same-ID create gets a fresh directory, a same-ID trash entry
/// restores without that data, reconciliation never adopts it, and the purge removes it.
#[test]
fn delete_crash_after_park_leaves_only_a_purgeable_trash_dir() {
    let (tmp, store) = temp_store("crashpark");
    // (a) same-ID create after the crash
    store.create_profile(&json!({"id": "park-a", "name": "Old"})).unwrap();
    let pdir_a = store.profile_dir("park-a").unwrap();
    fs::write(pdir_a.join("deleted_secret.txt"), b"secret").unwrap();
    DELETE_CRASH_AT.with(|c| c.set(Some(DeleteCrashPoint::AfterPark)));
    let out = store.delete_profile_ex("park-a");
    DELETE_CRASH_AT.with(|c| c.set(None));
    let out = out.unwrap();
    assert!(out.deleted && out.cleanup_pending, "{out:?}");
    assert!(!pdir_a.exists());
    let parked = parked_dirs(&store);
    assert_eq!(parked.len(), 1, "{parked:?}");
    let parked_a = store.config.profiles_dir.join(&parked[0]);
    assert!(parked_a.join("deleted_secret.txt").exists() && parked_a.join(PENDING_DELETE_MARKER).exists());
    assert!(store.list_profiles("", "", "").unwrap().iter().all(|p| p["id"] != "park-a"));
    store.create_profile(&json!({"id": "park-a", "name": "New"})).unwrap();
    assert!(!pdir_a.join("deleted_secret.txt").exists());

    // (b) a same-ID trash entry (without its own directory) after the crash
    store.create_profile(&json!({"id": "park-b", "name": "Orig"})).unwrap();
    let pdir_b = store.profile_dir("park-b").unwrap();
    fs::remove_dir_all(&pdir_b).unwrap();
    store.trash_profile("park-b").unwrap();
    store.create_profile(&json!({"id": "park-b", "name": "SameIdLive"})).unwrap();
    fs::write(pdir_b.join("deleted_secret.txt"), b"secret").unwrap();
    DELETE_CRASH_AT.with(|c| c.set(Some(DeleteCrashPoint::AfterPark)));
    let out = store.delete_profile_ex("park-b");
    DELETE_CRASH_AT.with(|c| c.set(None));
    assert!(out.unwrap().cleanup_pending);
    let rep = store.reconcile_trash().unwrap();
    assert!(rep.is_empty(), "the parked data is invisible to the recycle bin: {rep:?}");
    store.restore_trashed_profile("park-b").unwrap();
    assert!(!pdir_b.join("deleted_secret.txt").exists(), "deleted data never adopted");
    assert_eq!(store.get_profile("park-b").unwrap().unwrap()["name"], "Orig");

    assert_eq!(parked_dirs(&store).len(), 2);
    assert_eq!(store.purge_pending_deletions().unwrap(), 2);
    assert!(parked_dirs(&store).is_empty());
    assert!(pdir_a.join("profile.json").exists(), "live profiles untouched");
    assert!(store.get_profile("park-a").unwrap().is_some());
    let _ = fs::remove_dir_all(&tmp);
}

/// Open with READ | WRITE | DELETE sharing (what scanners / indexers do): the directory cannot be renamed
/// while it is open, but the file itself can be deleted.
#[cfg(windows)]
fn open_with_delete_sharing(p: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new().read(true).write(true).share_mode(7).open(p).unwrap()
}

/// A directory that cannot be moved aside is removed in place with the lock released and its ID registered:
/// other IDs are not stalled, a same-ID create WAITS (it neither fails nor commits into the directory being
/// removed) and then gets a fresh directory, and a concurrent purge leaves the directory to the delete.
#[cfg(windows)]
#[test]
fn in_place_removal_only_holds_back_its_own_id() {
    let (tmp, store) = temp_store("inplace");
    let pdir = create_large_profile(&store, "in-place", 500);
    fs::write(pdir.join("scanned.bin"), b"held by a scanner").unwrap();
    let scanner = open_with_delete_sharing(&pdir.join("scanned.bin"));

    let deleter = store.clone();
    let del = spawn_blocked_at(UnlockedRemoval::InPlace, move || deleter.delete_profile_ex("in-place"));
    let at = del.started.recv_timeout(RELEASE_TIMEOUT).expect("the delete reached an in-place removal");
    assert_eq!(at, pdir, "the directory could not be moved aside, so it is removed in place");
    assert!(lock_ignoring_poison(&PROFILE_ID_COMMIT_LOCK).is_removing("in-place"));

    let s = store.clone();
    let unrelated = finishes_within(QUICK, move || s.create_profile(&json!({"id": "other-id"})));
    let s = store.clone();
    let purged = finishes_within(QUICK, move || s.purge_pending_deletions());
    // The same-ID create must wait for the removal (it would otherwise commit into a directory being emptied).
    let (same_tx, same_rx) = mpsc::channel();
    let s = store.clone();
    std::thread::spawn(move || {
        let _ = same_tx.send(s.create_profile(&json!({"id": "in-place", "name": "Fresh"})));
    });
    let early = same_rx.recv_timeout(Duration::from_millis(400));
    let still_there = pdir.join("profile.json").exists();
    let _ = del.go.send(());
    let (out, kinds) = del.handle.join().unwrap();

    unrelated.expect("an unrelated create waited for another ID's in-place removal").0.unwrap();
    assert_eq!(purged.expect("the purge waited for the in-place removal").0.unwrap(), 0);
    assert!(still_there, "the purge left the directory to the running removal");
    assert!(early.is_err(), "the same-ID create did not wait for the removal: {early:?}");
    let out = out.unwrap();
    assert!(out.deleted && !out.cleanup_pending, "{out:?}");
    assert_eq!(kinds.first(), Some(&UnlockedRemoval::InPlace), "{kinds:?}");
    let fresh = same_rx.recv_timeout(RELEASE_TIMEOUT).expect("the same-ID create finished").unwrap();
    assert_eq!(fresh["name"], "Fresh");
    assert!(pdir.join("profile.json").exists());
    assert!(!pdir.join("scanned.bin").exists() && !pdir.join("browser").join("Default").join("Cache").exists());
    assert!(!pdir.join(PENDING_DELETE_MARKER).exists(), "the new directory is never marked");
    assert!(!lock_ignoring_poison(&PROFILE_ID_COMMIT_LOCK).is_removing("in-place"));
    assert!(parked_dirs(&store).is_empty());
    drop(scanner);
    let _ = fs::remove_dir_all(&tmp);
}

/// A same-ID create that finds the deleted leftover still held open (delete sharing, so the move aside fails)
/// removes it in place WITHOUT the global lock, then commits; an unrelated create is not stalled meanwhile.
#[cfg(windows)]
#[test]
fn same_id_create_clears_an_unmovable_leftover_without_the_global_lock() {
    let (tmp, store) = temp_store("leftover");
    let pdir = create_large_profile(&store, "left-over", 300);
    DELETE_CRASH_AT.with(|c| c.set(Some(DeleteCrashPoint::AfterRowDelete)));
    assert!(store.delete_profile_ex("left-over").unwrap().deleted);
    DELETE_CRASH_AT.with(|c| c.set(None));
    fs::write(pdir.join("scanned.bin"), b"held").unwrap();
    let scanner = open_with_delete_sharing(&pdir.join("scanned.bin"));

    let creator = store.clone();
    let create = spawn_blocked_at(UnlockedRemoval::InPlace, move || {
        creator.create_profile(&json!({"id": "left-over", "name": "Fresh"}))
    });
    create.started.recv_timeout(RELEASE_TIMEOUT).expect("the create reached the in-place removal");
    let s = store.clone();
    let unrelated = finishes_within(QUICK, move || s.create_profile(&json!({"id": "unrelated"})));
    let _ = create.go.send(());
    let (fresh, kinds) = create.handle.join().unwrap();
    unrelated.expect("an unrelated create waited for a same-ID leftover removal").0.unwrap();
    assert_eq!(fresh.unwrap()["name"], "Fresh");
    assert_eq!(kinds, vec![UnlockedRemoval::InPlace]);
    assert!(!pdir.join("scanned.bin").exists() && !pdir.join(PENDING_DELETE_MARKER).exists());
    assert!(parked_dirs(&store).is_empty());
    drop(scanner);
    let _ = fs::remove_dir_all(&tmp);
}
