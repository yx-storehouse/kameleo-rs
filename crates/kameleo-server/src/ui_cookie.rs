//! Strict-token-mode UI session cookie.
//!
//! In strict token mode (`KAMELEO_API_TOKEN` set, or non-loopback bind) `GET /` and
//! `GET /index.html` require the API token. The UI removes `?token=` from the address bar after
//! load, so a plain page refresh used to come back as 401. When the index page is authenticated
//! by a real token (`?token=`, `X-Kameleo-Token` or `Authorization: Bearer`) the response sets
//! `kameleo_ui_<port>=<binding>; HttpOnly; SameSite=Strict; Path=/`, and the two index paths
//! (ONLY those) also accept that cookie. `/api/*`, `/cdp/*` and `/profiles/*` never look at
//! cookies, so the cookie cannot be used for CSRF against the API.
//!
//! Cookies are scoped by host, not by port, so the browser also sends this cookie to every other
//! HTTP service on the same host (any local process, including one of another OS user, can bind a
//! loopback port and harvest it). The cookie therefore never carries the API token itself:
//! `<binding>` is `SHA-256(token, client IP, engine port)`, so a harvested value
//! * only works for this engine port and from the client IP it was issued to, and
//! * from this machine it is additionally subject to the same-OS-user rule of the security guard
//!   (cookie authentication never exempts a local request from the owner check), so another OS
//!   user that harvested it can neither replay it over loopback nor over the LAN address.

use std::net::IpAddr;

use axum::http::{header, HeaderMap, HeaderValue};
use sha2::{Digest, Sha256};

/// Prefix of the cookie name; the engine port is appended (`kameleo_ui_5050`), so two engines on
/// the same host never overwrite each other's cookie.
pub const UI_AUTH_COOKIE: &str = "kameleo_ui";

/// Name of the UI cookie for an engine listening on `port`.
pub fn ui_auth_cookie_name(port: u16) -> String {
    format!("{UI_AUTH_COOKIE}_{port}")
}

/// The only paths that accept the UI cookie as authentication.
pub fn is_ui_index_path(path: &str) -> bool {
    path == "/" || path == "/index.html"
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Cookie value bound to the token, the client IP and the engine port (hex SHA-256, never the token).
pub fn ui_cookie_value(token: &str, client_ip: IpAddr, port: u16) -> String {
    let mut h = Sha256::new();
    h.update(b"kameleo-rs/ui-cookie/v2\0");
    h.update((token.len() as u64).to_le_bytes());
    h.update(token.as_bytes());
    h.update(canonical_ip(client_ip).to_string().as_bytes());
    h.update(b"\0");
    h.update(port.to_le_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// `Set-Cookie` value issued after a token-authenticated index load from `client_ip`.
pub fn ui_auth_set_cookie(token: &str, client_ip: IpAddr, port: u16) -> Option<HeaderValue> {
    if token.is_empty() {
        return None;
    }
    HeaderValue::from_str(&format!(
        "{}={}; HttpOnly; SameSite=Strict; Path=/",
        ui_auth_cookie_name(port),
        ui_cookie_value(token, client_ip, port)
    ))
    .ok()
}

/// True when a `kameleo_ui_<port>` cookie in the request carries the binding for `token`, this
/// client IP and this port (constant-time compare). Several cookies with that name may arrive;
/// any exact match authenticates.
pub fn ui_cookie_matches(headers: &HeaderMap, token: &str, client_ip: IpAddr, port: u16) -> bool {
    if token.is_empty() {
        return false;
    }
    let name = ui_auth_cookie_name(port);
    let expected = ui_cookie_value(token, client_ip, port);
    let mut matched = false;
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((n, value)) = pair.split_once('=') else {
                continue;
            };
            if n.trim() != name {
                continue;
            }
            let v = value.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(v);
            if crate::constant_time_eq(v, &expected) {
                matched = true;
            }
        }
    }
    matched
}

#[cfg(test)]
mod ui_cookie_tests {
    use super::*;
    use crate::{build_router, AppState};
    use kameleo_core::config::EngineConfig;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[test]
    fn cookie_helpers() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(is_ui_index_path("/"));
        assert!(is_ui_index_path("/index.html"));
        assert!(!is_ui_index_path("/api/profiles"));
        assert!(!is_ui_index_path("/static/app.js"));
        assert_eq!(ui_auth_cookie_name(5050), "kameleo_ui_5050");

        let sc = ui_auth_set_cookie("tok en;=x", lo, 5050).unwrap();
        let sc = sc.to_str().unwrap();
        let v = ui_cookie_value("tok en;=x", lo, 5050);
        assert_eq!(v.len(), 64);
        assert_eq!(sc, format!("kameleo_ui_5050={v}; HttpOnly; SameSite=Strict; Path=/"));
        assert!(!sc.contains("tok"), "the cookie must never carry the token");
        assert!(!sc.to_ascii_lowercase().contains("secure"));
        assert!(ui_auth_set_cookie("", lo, 5050).is_none());
        // Bound to token, client IP and port; IPv4-mapped IPv6 is the same client.
        assert_ne!(v, ui_cookie_value("tok en;=y", lo, 5050));
        assert_ne!(v, ui_cookie_value("tok en;=x", other, 5050));
        assert_ne!(v, ui_cookie_value("tok en;=x", lo, 5051));
        assert_eq!(v, ui_cookie_value("tok en;=x", "::ffff:127.0.0.1".parse().unwrap(), 5050));

        let good = ui_cookie_value("abc", lo, 5050);
        let mut h = HeaderMap::new();
        assert!(!ui_cookie_matches(&h, "abc", lo, 5050));
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("a=1; kameleo_ui_5050={good}; b=2")).unwrap());
        assert!(ui_cookie_matches(&h, "abc", lo, 5050));
        assert!(!ui_cookie_matches(&h, "abd", lo, 5050));
        assert!(!ui_cookie_matches(&h, "", lo, 5050));
        assert!(!ui_cookie_matches(&h, "abc", other, 5050), "replay from another client IP");
        assert!(!ui_cookie_matches(&h, "abc", lo, 5051), "another engine port");
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("kameleo_ui_5050=\"{good}\"")).unwrap());
        assert!(ui_cookie_matches(&h, "abc", lo, 5050));
        h.insert(header::COOKIE, HeaderValue::from_str(&format!("kameleo_ui={good}; xkameleo_ui_5050={good}")).unwrap());
        assert!(!ui_cookie_matches(&h, "abc", lo, 5050));
        // The raw token is never accepted as a cookie value.
        h.insert(header::COOKIE, HeaderValue::from_static("kameleo_ui_5050=abc"));
        assert!(!ui_cookie_matches(&h, "abc", lo, 5050));
        let mut h2 = HeaderMap::new();
        h2.append(header::COOKIE, HeaderValue::from_static("kameleo_ui_5050=zzz"));
        h2.append(header::COOKIE, HeaderValue::from_str(&format!("kameleo_ui_5050={good}")).unwrap());
        assert!(ui_cookie_matches(&h2, "abc", lo, 5050));
    }

    async fn raw_req(port: u16, req_str: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req_str.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut buf)).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn set_cookie_lines(resp: &str) -> Vec<String> {
        resp.split("\r\n\r\n")
            .next()
            .unwrap_or("")
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .map(String::from)
            .collect()
    }

    async fn spawn_engine(strict: bool, token: &str) -> (u16, tokio::task::JoinHandle<()>, std::path::PathBuf) {
        let tmp = std::env::temp_dir().join(format!("km_srv_uicookie_{}", uuid::Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = strict;
        st_inner.api_token = token.into();
        let app = build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });
        (port, srv, tmp)
    }

    #[tokio::test]
    async fn strict_mode_ui_cookie_allows_refresh_but_not_api() {
        let token = "strict-ui-cookie-secret-42";
        let (port, srv, tmp) = spawn_engine(true, token).await;
        let host = format!("127.0.0.1:{port}");

        // 1. GET /?token=valid -> 200, meta injected, Set-Cookie issued.
        let r = raw_req(port, &format!("GET /?token={token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "GET /?token= must succeed: {r}");
        assert!(r.contains(r#"<meta name="kameleo-token""#), "meta must be injected");
        let sc = set_cookie_lines(&r);
        assert_eq!(sc.len(), 1, "exactly one Set-Cookie expected: {sc:?}");
        let sc_low = sc[0].to_ascii_lowercase();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let cookie_val = ui_cookie_value(token, lo, port);
        let cookie = format!("{}={cookie_val}", ui_auth_cookie_name(port));
        assert!(sc[0].contains(&cookie), "{sc:?}");
        assert!(!sc[0].contains(token), "the cookie must never carry the token: {sc:?}");
        assert!(sc_low.contains("httponly"));
        assert!(sc_low.contains("samesite=strict"));
        assert!(sc_low.contains("path=/"));
        assert!(!sc_low.contains("secure"));

        // 1b. X-Kameleo-Token header on /index.html also issues the cookie.
        let r = raw_req(port, &format!("GET /index.html HTTP/1.1\r\nHost: {host}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "GET /index.html with header must succeed: {r}");
        assert_eq!(set_cookie_lines(&r).len(), 1);

        // 2. Refresh: GET / with only the cookie -> 200 + meta (no new cookie needed).
        let r = raw_req(port, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "cookie refresh must succeed: {r}");
        assert!(r.contains(&format!(r#"<meta name="kameleo-token" content="{token}""#)));
        assert!(set_cookie_lines(&r).is_empty());
        let r = raw_req(port, &format!("GET /index.html HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "cookie on /index.html must succeed: {r}");

        // 3. API routes never accept the cookie.
        for path in ["/api/profiles", "/api/health", "/api/vault", "/cdp/some-id/json/version", "/profiles/search"] {
            let method = if path == "/profiles/search" { "POST" } else { "GET" };
            let r = raw_req(port, &format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
            assert!(r.starts_with("HTTP/1.1 401"), "{path} must not accept the UI cookie: {r}");
        }
        // ...and a same-origin browser-style API call with only the cookie is still 401.
        let r = raw_req(port, &format!("GET /api/profiles HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nSec-Fetch-Site: same-origin\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 401"), "browser API call with cookie only must be 401: {r}");

        // 4. Wrong / prefix / empty cookie -> 401 without leaking the token.
        for bad in ["wrong", "strict-ui-cookie-secret-4", "strict-ui-cookie-secret-420", "", token] {
            let r = raw_req(port, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nCookie: {}={bad}\r\nConnection: close\r\n\r\n", ui_auth_cookie_name(port))).await;
            assert!(r.starts_with("HTTP/1.1 401"), "bad cookie {bad:?} must be 401: {r}");
            assert!(!r.contains(token), "token must not leak on 401");
            assert!(set_cookie_lines(&r).is_empty());
        }
        // Wrong query token -> 401 and no cookie.
        let r = raw_req(port, &format!("GET /?token=nope HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        assert!(set_cookie_lines(&r).is_empty());

        // 5. Static assets / API with a real header token are unaffected and never set the cookie.
        let r = raw_req(port, &format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(set_cookie_lines(&r).is_empty());

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// R3 (UI #3): the rule does not depend on the client type. In strict mode every token-authenticated
    /// `GET`/`HEAD` of `/` or `/index.html` (token in `?token=`, `X-Kameleo-Token` or `Authorization: Bearer`)
    /// gets exactly one `Set-Cookie`, with or without browser headers (User-Agent, Accept, Sec-Fetch-*,
    /// Upgrade-Insecure-Requests, conditional headers), over HTTP/1.1 or HTTP/1.0. Non-strict mode never sets it.
    #[tokio::test]
    async fn ui_cookie_does_not_depend_on_the_client_type() {
        let token = "client-type-token-9";
        let browser = "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\r\n\
                       Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US\r\n\
                       Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nSec-Fetch-User: ?1\r\n\
                       Upgrade-Insecure-Requests: 1\r\nCache-Control: max-age=0\r\nIf-None-Match: \"x\"\r\n";
        let clients = [
            ("browser", browser),
            ("curl", "User-Agent: curl/8.4.0\r\nAccept: */*\r\n"),
            ("python", "User-Agent: Python-urllib/3.12\r\nAccept-Encoding: identity\r\n"),
            ("bare", ""),
        ];
        let auths = [
            ("GET", "/?token=TOK", ""),
            ("GET", "/index.html?token=TOK", ""),
            ("GET", "/?lang=en&token=TOK", ""),
            ("GET", "/", "X-Kameleo-Token: TOK\r\n"),
            ("GET", "/index.html", "Authorization: Bearer TOK\r\n"),
            ("HEAD", "/?token=TOK", ""),
        ];
        let request = |host: &str, method: &str, path: &str, auth: &str, extra: &str, version: &str| {
            format!(
                "{method} {} {version}\r\nHost: {host}\r\n{}{extra}Connection: close\r\n\r\n",
                path.replace("TOK", token),
                auth.replace("TOK", token)
            )
        };

        let (port, srv, tmp) = spawn_engine(true, token).await;
        let host = format!("127.0.0.1:{port}");
        let expected = format!(
            "{}={}",
            ui_auth_cookie_name(port),
            ui_cookie_value(token, "127.0.0.1".parse().unwrap(), port)
        );
        for (method, path, auth) in auths {
            for (client, extra) in clients {
                for version in ["HTTP/1.1", "HTTP/1.0"] {
                    let r = raw_req(port, &request(&host, method, path, auth, extra, version)).await;
                    let what = format!("{client} {method} {path} {auth:?} {version}");
                    assert!(r.starts_with("HTTP/1.1 200") || r.starts_with("HTTP/1.0 200"), "{what}: {r}");
                    let sc = set_cookie_lines(&r);
                    assert_eq!(sc.len(), 1, "{what}: {sc:?}");
                    assert!(sc[0].contains(&expected), "{what}: {sc:?}");
                }
            }
        }
        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);

        let (port, srv, tmp) = spawn_engine(false, token).await;
        let host = format!("127.0.0.1:{port}");
        for (method, path, auth) in auths {
            for (client, extra) in clients {
                let r = raw_req(port, &request(&host, method, path, auth, extra, "HTTP/1.1")).await;
                assert!(r.starts_with("HTTP/1.1 200"), "{client} {method} {path}: {r}");
                assert!(set_cookie_lines(&r).is_empty(), "non-strict {client} {method} {path}: {r}");
            }
        }
        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn non_strict_mode_never_sets_ui_cookie() {
        let token = "non-strict-token-7";
        let (port, srv, tmp) = spawn_engine(false, token).await;
        let host = format!("127.0.0.1:{port}");
        let r = raw_req(port, &format!("GET /?token={token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(set_cookie_lines(&r).is_empty(), "non-strict mode must not issue the cookie");
        let r = raw_req(port, &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
