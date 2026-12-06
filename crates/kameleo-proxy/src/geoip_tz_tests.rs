//! Third repair round: the GeoIP parser validates time zones with the one bundled tzdata list
//! ([`crate::tzdb`]), case-insensitively, and stores the canonical spelling.

use super::*;
use serde_json::json;

fn geo(tz: Value) -> Value {
    serde_json::json!({
        "ip": "203.0.113.7", "country_code": "UA", "country": "Ukraine", "city": "Kyiv",
        "timezone": tz, "latitude": 50.45, "longitude": 30.52
    })
}

#[test]
fn geoip_timezones_are_canonicalized_case_insensitively() {
    for (raw, canon) in [
        ("europe/kyiv", "Europe/Kyiv"),
        ("EUROPE/KYIV", "Europe/Kyiv"),
        (" Europe/Kyiv ", "Europe/Kyiv"),
        ("asia/urumqi", "Asia/Urumqi"),
        ("america/coyhaique", "America/Coyhaique"),
        ("Antarctica/Vostok", "Antarctica/Vostok"),
        // Valid single-name / legacy zones the old syntactic filter refused.
        ("Singapore", "Singapore"),
        ("est5edt", "EST5EDT"),
        ("GMT", "GMT"),
        ("Etc/GMT-14", "Etc/GMT-14"),
    ] {
        let info = parse_geo_json(&geo(json!(raw)), 1.0).unwrap_or_else(|e| panic!("{raw:?}: {e:#}"));
        assert_eq!(info.timezone, canon, "{raw:?}");
        assert_eq!(info.country_code, "UA");
    }
    // ipapi-style object form too.
    let info = parse_geo_json(&geo(json!({"id": "pacific/kanton"})), 1.0).unwrap();
    assert_eq!(info.timezone, "Pacific/Kanton");
}

#[test]
fn geoip_unknown_timezones_are_rejected_and_named() {
    for bad in ["Etc/Unknown", "etc/unknown", "America/Anything", "Mars/Base", "Factory", "SystemV/EST5", "Europe/Kyiv/X"] {
        let err = parse_geo_json(&geo(json!(bad)), 1.0).expect_err(bad);
        let msg = format!("{err:#}");
        assert!(msg.contains(bad.trim()), "the error names the bad id: {msg}");
        assert!(msg.contains("unknown timezone"), "{msg}");
    }
    // Control characters in a hostile answer never reach the error text.
    let err = parse_geo_json(&geo(json!("Evil/\u{1b}[31mZone\r\nX-Injected: 1")), 1.0).unwrap_err();
    let msg = format!("{err:#}");
    assert!(!msg.contains('\u{1b}') && !msg.contains('\r') && !msg.contains('\n'), "{msg:?}");
}

#[test]
fn legacy_validator_is_the_bundled_list() {
    assert!(is_valid_iana_timezone("europe/kyiv"));
    assert!(is_valid_iana_timezone("Singapore"));
    assert!(is_valid_iana_timezone("EST5EDT"));
    assert!(!is_valid_iana_timezone("Etc/Unknown"));
    assert!(!is_valid_iana_timezone("America/Anything"));
    assert!(!is_valid_iana_timezone("Factory"));
    assert!(!is_valid_iana_timezone(""));
}

/// End to end through an HTTP proxy: a lower-case answer from the provider resolves (it used to fail
/// the whole lookup, which blocked WebRTC and kept the stored zone).
#[tokio::test]
async fn lowercase_geoip_answer_through_a_proxy_resolves() {
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = srv.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = srv.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = r#"{"ip":"203.0.113.7","country_code":"UA","timezone":"europe/kyiv","latitude":50.45,"longitude":30.52}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let raw = http_get_json_via_proxy("http", "127.0.0.1", port, "", "", "http://geo.invalid/json", Duration::from_secs(3))
        .await
        .unwrap();
    let info = parse_geo_json(&raw, 1.0).unwrap();
    assert_eq!(info.timezone, "Europe/Kyiv");
}
