//! v2.1.3 F3: the server-owned `lastOpenedAt` ("last opened") time. It lives only in the nullable
//! `profiles.last_opened_at` column (added to older databases on open), is overlaid on every live-profile read,
//! stamped by one `UPDATE` per successful launch, and never written to `data_json` / `<profile>/profile.json`.

use super::*;
use std::thread;

const FORGED: &str = "2000-01-01T00:00:00+00:00";

/// The exact `profiles` schema of v2.1.2 (no `last_opened_at`).
const V212_PROFILES_SCHEMA: &str = "CREATE TABLE profiles (\
        id TEXT PRIMARY KEY,\
        name TEXT NOT NULL,\
        folder TEXT NOT NULL DEFAULT 'Default',\
        tags_json TEXT NOT NULL DEFAULT '[]',\
        notes TEXT NOT NULL DEFAULT '',\
        data_json TEXT NOT NULL,\
        created_at TEXT NOT NULL,\
        updated_at TEXT NOT NULL\
    )";

fn hermetic_cfg(tmp: &Path) -> EngineConfig {
    let mut cfg = EngineConfig::discover(Some(tmp.to_path_buf()), Some(tmp.join("data")), None, None);
    cfg.kameleo_install_dir = None;
    cfg.kameleo_legacy_workspace = None;
    cfg.c_db_path = None;
    cfg
}

fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
    let tmp = std::env::temp_dir().join(format!("km_store_lo_{tag}_{}", Uuid::new_v4().simple()));
    let cfg = hermetic_cfg(&tmp);
    (tmp, ProfileStore::new(cfg).unwrap())
}

fn db(store: &ProfileStore) -> Connection {
    Connection::open(&store.db_path).unwrap()
}

/// Raw `last_opened_at` column of the row `id`.
fn column(store: &ProfileStore, id: &str) -> Option<String> {
    db(store)
        .query_row("SELECT last_opened_at FROM profiles WHERE id = ?1", params![id], |r| r.get(0))
        .unwrap()
}

fn raw_cols(store: &ProfileStore, id: &str) -> (String, String) {
    db(store)
        .query_row("SELECT data_json, updated_at FROM profiles WHERE id = ?1", params![id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
}

fn profile_json_file(store: &ProfileStore, id: &str) -> String {
    fs::read_to_string(store.profile_dir(id).unwrap().join("profile.json")).unwrap()
}

/// `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?\+00:00$`
fn is_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).map(|x| x.iter().all(u8::is_ascii_digit)).unwrap_or(false);
    let shape = b.len() >= 25
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !shape {
        return false;
    }
    let Some(frac) = s[19..].strip_suffix("+00:00") else {
        return false;
    };
    match frac.strip_prefix('.') {
        None => frac.is_empty(),
        Some(d) => (1..=9).contains(&d.len()) && d.bytes().all(|c| c.is_ascii_digit()),
    }
}

#[test]
fn rfc3339_shape_helper() {
    for ok in ["2026-12-06T08:15:30+00:00", "2026-12-06T08:15:30.1+00:00", "2026-12-06T08:15:30.123456789+00:00"] {
        assert!(is_rfc3339_utc(ok), "{ok}");
    }
    for bad in ["2026-12-06T08:15:30Z", "2026-12-06T08:15:30.+00:00", "2026-12-06T08:15:30.1234567890+00:00", "x"] {
        assert!(!is_rfc3339_utc(bad), "{bad}");
    }
}

#[test]
fn last_opened_column_migrates_a_v212_database() {
    let tmp = std::env::temp_dir().join(format!("km_store_lo_mig_{}", Uuid::new_v4().simple()));
    let data = tmp.join("data");
    fs::create_dir_all(&data).unwrap();
    let insert_v212 = "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) \
                       VALUES (?1, ?2, 'Default', '[]', '', ?3, 't', 't')";
    {
        let con = Connection::open(data.join("kameleo_local.db")).unwrap();
        con.execute_batch(V212_PROFILES_SCHEMA).unwrap();
        let prof = json!({"id": "old-one", "name": "Old", "folder": "Default", "tags": [], "notes": ""});
        con.execute(insert_v212, params!["old-one", "Old", prof.to_string()]).unwrap();
    }
    let cfg = hermetic_cfg(&tmp);
    let store = ProfileStore::new(cfg.clone()).unwrap();
    let col_info = |store: &ProfileStore| -> Vec<(String, i64, Option<String>)> {
        let con = db(store);
        let mut stmt = con
            .prepare("SELECT type, \"notnull\", dflt_value FROM pragma_table_info('profiles') WHERE name = 'last_opened_at'")
            .unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
    };
    assert_eq!(col_info(&store), vec![("TEXT".to_string(), 0, None)], "nullable TEXT, no default");
    let old = store.get_profile("old-one").unwrap().unwrap();
    assert_eq!(old["name"], "Old");
    assert!(old.get(LAST_OPENED_AT_KEY).is_none(), "an upgraded profile reads as never opened: {old}");
    let all = store.list_profiles("", "", "").unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].get(LAST_OPENED_AT_KEY).is_none());

    // Idempotent: opening the upgraded database again is fine and adds nothing.
    let store2 = ProfileStore::new(cfg).unwrap();
    assert_eq!(col_info(&store2).len(), 1);

    // Downgrade compatibility: v2.1.2 still INSERTs its 8 named columns; the new one stays NULL.
    let prof2 = json!({"id": "old-two", "name": "Old2", "folder": "Default", "tags": [], "notes": ""});
    db(&store2).execute(insert_v212, params!["old-two", "Old2", prof2.to_string()]).unwrap();
    assert_eq!(column(&store2, "old-two"), None);
    assert!(store2.get_profile("old-two").unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_none());
    assert!(store2.record_profile_opened("old-two").unwrap());
    assert!(store2.get_profile("old-two").unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_some());
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn record_profile_opened_writes_only_its_column() {
    let (tmp, store) = temp_store("stamp");
    let p = store.create_profile(&json!({"name": "Stamp"})).unwrap();
    let id = p["id"].as_str().unwrap().to_string();
    assert!(p.get(LAST_OPENED_AT_KEY).is_none(), "a new profile has never been opened");
    assert!(store.get_profile(&id).unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_none());
    assert_eq!(column(&store, &id), None);
    let (data_before, updated_before) = raw_cols(&store, &id);
    let file_before = profile_json_file(&store, &id);

    assert!(store.record_profile_opened(&id).unwrap());
    let col = column(&store, &id).expect("stamped");
    assert!(is_rfc3339_utc(&col), "{col}");
    assert!(chrono::DateTime::parse_from_rfc3339(&col).is_ok(), "{col}");
    let got = store.get_profile(&id).unwrap().unwrap();
    assert_eq!(got[LAST_OPENED_AT_KEY], json!(col));
    let listed = store.list_profiles("", "", "").unwrap();
    assert_eq!(listed[0][LAST_OPENED_AT_KEY], json!(col));
    // Nothing but the column changed: data_json, updated_at and profile.json are byte-identical.
    let (data_after, updated_after) = raw_cols(&store, &id);
    assert_eq!(data_after, data_before);
    assert!(!data_after.contains(LAST_OPENED_AT_KEY));
    assert_eq!(updated_after, updated_before);
    assert_eq!(got["updatedAt"], p["updatedAt"]);
    let file_after = profile_json_file(&store, &id);
    assert_eq!(file_after, file_before);
    assert!(!file_after.contains(LAST_OPENED_AT_KEY));

    // Unknown ids and case aliases stamp nothing (aliases never resolve, see `lookup_profile_id`).
    assert!(!store.record_profile_opened("nope").unwrap());
    assert!(!store.record_profile_opened(&id.to_ascii_uppercase()).unwrap());
    assert!(!store.record_profile_opened("../x").unwrap());
    assert_eq!(column(&store, &id).as_deref(), Some(col.as_str()));

    thread::sleep(Duration::from_millis(5));
    assert!(store.record_profile_opened(&id).unwrap());
    let col2 = column(&store, &id).unwrap();
    assert!(col2 > col, "a later open sorts after the earlier one: {col2} vs {col}");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn last_opened_is_server_owned_and_survives_writes() {
    let (tmp, store) = temp_store("owned");
    let p = store.create_profile(&json!({"name": "Owned", "notes": "a"})).unwrap();
    let id = p["id"].as_str().unwrap().to_string();
    assert!(store.record_profile_opened(&id).unwrap());
    let stamp = column(&store, &id).unwrap();
    let clean = |what: &str| {
        let (data, _) = raw_cols(&store, &id);
        assert!(!data.contains(LAST_OPENED_AT_KEY), "{what}: data_json must stay clean: {data}");
        assert!(!profile_json_file(&store, &id).contains(LAST_OPENED_AT_KEY), "{what}: profile.json must stay clean");
        assert_eq!(column(&store, &id).as_deref(), Some(stamp.as_str()), "{what}: column changed");
    };

    // Metadata-only edit (the write allowed while running): keeps and returns the stored value.
    let out = store.update_profile_metadata(&id, &json!({"name": "Renamed"})).unwrap().unwrap();
    assert_eq!(out["name"], "Renamed");
    assert_eq!(out[LAST_OPENED_AT_KEY], json!(stamp));
    clean("metadata edit");
    assert_eq!(store.get_profile(&id).unwrap().unwrap(), out);

    // Full update: a client value is ignored, the stored one is returned.
    let full = store.update_profile(&id, &json!({"name": "Full", LAST_OPENED_AT_KEY: FORGED})).unwrap().unwrap();
    assert_eq!(full["name"], "Full");
    assert_eq!(full[LAST_OPENED_AT_KEY], json!(stamp));
    clean("full update");
    assert_eq!(store.get_profile(&id).unwrap().unwrap(), full);

    // The metadata path refuses the key outright.
    assert!(store.update_profile_metadata(&id, &json!({LAST_OPENED_AT_KEY: FORGED})).is_err());
    assert!(store.update_profile_metadata(&id, &json!({"name": "x", LAST_OPENED_AT_KEY: FORGED})).is_err());
    clean("refused metadata edit");

    // Create ignores a client value.
    let c = store.create_profile(&json!({"name": "Forged", LAST_OPENED_AT_KEY: FORGED})).unwrap();
    let cid = c["id"].as_str().unwrap().to_string();
    assert!(c.get(LAST_OPENED_AT_KEY).is_none());
    assert_eq!(column(&store, &cid), None);
    assert!(store.get_profile(&cid).unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_none());

    // A duplicate is a new identity that has never been opened; the source keeps its value.
    let dup = store.duplicate_profile(&id, None).unwrap().unwrap();
    let did = dup["id"].as_str().unwrap().to_string();
    assert!(dup.get(LAST_OPENED_AT_KEY).is_none());
    assert_eq!(column(&store, &did), None);
    assert!(store.get_profile(&did).unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_none());
    assert_eq!(store.get_profile(&id).unwrap().unwrap()[LAST_OPENED_AT_KEY], json!(stamp));
    clean("duplicate");

    // Export never ships the usage history ...
    let zip = store.export_profile_zip_bytes(&id).unwrap();
    let mut za = ZipArchive::new(std::io::Cursor::new(zip.clone())).unwrap();
    let mut pj = String::new();
    za.by_name("profile.json").unwrap().read_to_string(&mut pj).unwrap();
    assert!(!pj.contains(LAST_OPENED_AT_KEY), "{pj}");
    assert_eq!(serde_json::from_str::<Value>(&pj).unwrap()["name"], "Full");
    let imported = store.import_profile_zip_bytes(&zip).unwrap();
    assert!(imported.get(LAST_OPENED_AT_KEY).is_none());
    // ... and a crafted archive carrying it imports without it.
    let mut patched: Value = serde_json::from_str(&pj).unwrap();
    patched[LAST_OPENED_AT_KEY] = json!(FORGED);
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut buf);
        zw.start_file("profile.json", SimpleFileOptions::default()).unwrap();
        zw.write_all(patched.to_string().as_bytes()).unwrap();
        zw.finish().unwrap();
    }
    let crafted = store.import_profile_zip_bytes(&buf.into_inner()).unwrap();
    let crafted_id = crafted["id"].as_str().unwrap().to_string();
    assert!(crafted.get(LAST_OPENED_AT_KEY).is_none());
    assert_eq!(column(&store, &crafted_id), None);
    assert!(store.get_profile(&crafted_id).unwrap().unwrap().get(LAST_OPENED_AT_KEY).is_none());
    clean("export / import");
    let _ = fs::remove_dir_all(&tmp);
}

/// The reason for a separate column: a stamp at start and a metadata edit (allowed during a start) are two
/// single-statement writes of disjoint columns, so neither can lose the other (a `data_json` read-modify-write at
/// start would race `update_profile_metadata`).
#[test]
fn metadata_edit_and_open_stamp_never_lose_each_other() {
    let (tmp, store) = temp_store("race");
    let p = store.create_profile(&json!({"name": "start"})).unwrap();
    let id = p["id"].as_str().unwrap().to_string();
    let stamper = {
        let (store, id) = (store.clone(), id.clone());
        thread::spawn(move || {
            let mut last = None;
            for _ in 0..200 {
                assert!(store.record_profile_opened(&id).unwrap());
                last = column(&store, &id);
            }
            last.expect("stamped")
        })
    };
    let editor = {
        let (store, id) = (store.clone(), id.clone());
        thread::spawn(move || {
            for i in 0..200 {
                store.update_profile_metadata(&id, &json!({"name": format!("n{i}")})).unwrap().unwrap();
            }
        })
    };
    let final_stamp = stamper.join().unwrap();
    editor.join().unwrap();
    let got = store.get_profile(&id).unwrap().unwrap();
    assert_eq!(got["name"], "n199", "no metadata edit was lost");
    assert_eq!(column(&store, &id).as_deref(), Some(final_stamp.as_str()), "no stamp was lost");
    assert_eq!(got[LAST_OPENED_AT_KEY], json!(final_stamp));
    let (data, _) = raw_cols(&store, &id);
    assert!(!data.contains(LAST_OPENED_AT_KEY));
    assert!(!profile_json_file(&store, &id).contains(LAST_OPENED_AT_KEY));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn search_sorts_and_filters_by_last_opened() {
    let (tmp, store) = temp_store("search");
    let mut ids = HashMap::new();
    for name in ["Never", "Old", "New", "Never2"] {
        let p = store.create_profile(&json!({"name": name})).unwrap();
        ids.insert(name, p["id"].as_str().unwrap().to_string());
        thread::sleep(Duration::from_millis(2));
    }
    let con = db(&store);
    for (name, at) in [("Old", "2026-01-01T00:00:00+00:00"), ("New", "2026-06-01T00:00:00.5+00:00")] {
        con.execute("UPDATE profiles SET last_opened_at = ?1 WHERE id = ?2", params![at, ids[name]]).unwrap();
    }
    let names = |req: TableSearchRequest| -> Vec<String> {
        store
            .search_profiles(&req, &HashMap::new())
            .unwrap()
            .items
            .iter()
            .map(|v| v["name"].as_str().unwrap().to_string())
            .collect()
    };
    let sort = |desc: bool| TableSearchRequest {
        sorting: vec![TableSort { id: "lastOpenedAt".into(), desc }],
        ..Default::default()
    };
    let filter = |id: &str, value: Value| TableSearchRequest {
        column_filters: vec![TableColumnFilter { id: id.into(), value }],
        ..Default::default()
    };
    // Default order is created_at DESC; the sort is stable, so never-opened ties keep it.
    assert_eq!(names(TableSearchRequest::default()), ["Never2", "New", "Old", "Never"]);
    assert_eq!(names(sort(true)), ["New", "Old", "Never2", "Never"], "never opened sorts last when descending");
    assert_eq!(names(sort(false)), ["Never2", "Never", "Old", "New"], "never opened sorts first when ascending");
    // Range filters compare strings; a never-opened profile matches no bounded range.
    assert_eq!(names(filter("lastOpenedAt", json!(["2026-03-01", null]))), ["New"]);
    assert_eq!(names(filter("lastOpenedAt", json!([null, "2026-03-01"]))), ["Old"]);
    assert_eq!(names(filter("lastOpenedAt", json!(["2025-12-31", "2026-12-31"]))), ["New", "Old"]);
    assert_eq!(names(filter("lastOpenedAt", json!([null, null]))).len(), 4, "an unbounded range filters nothing");
    // A plain string is a substring match.
    assert_eq!(names(filter("lastOpenedAt", json!("2026-06"))), ["New"]);
    assert_eq!(names(filter("lastOpenedAt", json!("2026-0"))), ["New", "Old"]);
    // createdAt / updatedAt ranges behave exactly as before (nothing is excluded for being "empty").
    assert_eq!(names(filter("createdAt", json!([null, "9999"]))).len(), 4);
    assert_eq!(names(filter("updatedAt", json!(["0000", null]))).len(), 4);
    drop(con);
    let _ = fs::remove_dir_all(&tmp);
}
