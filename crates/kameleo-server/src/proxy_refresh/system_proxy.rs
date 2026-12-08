//! The system proxy (Clash / v2rayN ... in "系统代理" mode) as followed by `POST /api/tools/refresh-proxy`
//! (`route: "auto"`) and reported by `GET /api/tools/system-proxy`.
//!
//! Read FRESH on every request (proxy tools toggle it at any time), never cached, never written:
//! 1. `KAMELEO_SYSTEM_PROXY` (tests / power users): `off` / `none` / empty = no system proxy, otherwise ONE
//!    `http://[user:pass@]host:port` (or bare `host:port`) proxy; anything else (`socks5://`, a path, no
//!    port ...) is unsupported.
//! 2. Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`ProxyEnable`,
//!    `ProxyServer`, `ProxyOverride`, `AutoConfigURL`), opened read-only (`KEY_QUERY_VALUE`).
//! 3. Elsewhere: no system proxy.
//!
//! Parsing is pure ([`SystemProxyConfig::from_env_value`], [`SystemProxyConfig::from_registry`]) so the unit
//! tests never touch the registry. Proxy credentials are kept only for the `Proxy-Authorization` header:
//! [`ProxyEndpoint::display`], its `Debug` and every JSON field carry `host:port` only.
//!
//! A `ProxyServer` may cover only some protocols (`http=h:p` alone, `https=h:p` alone, two different
//! proxies): the status endpoint therefore reports, besides the one `server`, the proxy of each link scheme
//! (`schemes: {http, https}`, v2.1.5), exactly what [`SystemProxyConfig::proxy_for`] gives the refresh.

use std::fmt;
use std::net::IpAddr;

use reqwest::Url;
use serde_json::{json, Value};

use super::percent_decode_lossy;

/// Env override of the system proxy (see the module doc).
pub(crate) const ENV_VAR: &str = "KAMELEO_SYSTEM_PROXY";

/// Where the system proxy setting came from (`source` of `GET /api/tools/system-proxy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxySource {
    Env,
    Registry,
    None,
}

impl ProxySource {
    fn as_str(self) -> &'static str {
        match self {
            ProxySource::Env => "env",
            ProxySource::Registry => "registry",
            ProxySource::None => "none",
        }
    }
}

/// One HTTP proxy, always spoken to as a plain HTTP proxy (absolute-form `GET` for http links, `CONNECT`
/// for https links).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProxyEndpoint {
    /// As in a URL: lowercase ASCII domain, dotted IPv4 or bracketed IPv6.
    host: String,
    pub(crate) port: u16,
    /// Percent-decoded userinfo; `None` = no `Proxy-Authorization`.
    credentials: Option<(String, String)>,
}

impl ProxyEndpoint {
    /// `host:port`, never the credentials (`refresh.proxy`, `server` of the status endpoint).
    pub(crate) fn display(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The host without IPv6 brackets (for IP parsing and name resolution).
    pub(crate) fn bare_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    pub(crate) fn credentials(&self) -> Option<(&str, &str)> {
        self.credentials.as_ref().map(|(u, p)| (u.as_str(), p.as_str()))
    }
}

/// Never prints the credentials.
impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth = if self.credentials.is_some() { " (with credentials)" } else { "" };
        write!(f, "ProxyEndpoint({}{auth})", self.display())
    }
}

/// A host name as a proxy may be configured: ASCII letters, digits, `-`, `_` and `.` (the URL parser has
/// already lowercased it and converted IDN to punycode). Rejects what the WHATWG parser would accept as an
/// opaque domain, e.g. the `http=127.0.0.1` of a per-protocol entry fed to the env override.
fn plain_domain(host: &str) -> bool {
    !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && host.bytes().any(|b| b.is_ascii_alphanumeric())
}

/// One proxy entry: `host:port` or `http://host:port` (an optional trailing `/`), optional userinfo, an
/// explicit port 1..=65535, a plain host name or IP literal and nothing else. `None` = unsupported.
pub(crate) fn parse_endpoint(raw: &str) -> Option<ProxyEndpoint> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let rest = match raw.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some(_) => return None,
        None => raw,
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '?', '#', '\\']) {
        return None;
    }
    // The port must be written out: the URL parser would default a missing one to 80.
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host_part, port_str) = host_port.rsplit_once(':')?;
    if host_part.is_empty()
        || host_part.contains('%')
        || port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let url = Url::parse(&format!("http://{authority}")).ok()?;
    let port = url.port_or_known_default().filter(|p| *p != 0)?;
    let host = url.host_str()?.to_string();
    let is_ip = host.starts_with('[') || host.parse::<IpAddr>().is_ok();
    if !is_ip && !plain_domain(&host) {
        return None;
    }
    let credentials = match (url.username(), url.password()) {
        ("", None) => None,
        (user, pass) => Some((percent_decode_lossy(user), percent_decode_lossy(pass.unwrap_or("")))),
    };
    Some(ProxyEndpoint { host, port, credentials })
}

/// A parsed `ProxyServer` value (the env override is always one plain entry).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProxyServers {
    /// An entry without `proto=`: the proxy for every protocol.
    plain: Option<ProxyEndpoint>,
    http: Option<ProxyEndpoint>,
    https: Option<ProxyEndpoint>,
    /// An entry that would apply to http / https links but cannot be used: `socks=` (WinINet sends every
    /// protocol without its own entry through it; reqwest is built without SOCKS) or an unparsable plain /
    /// `http=` / `https=` entry (`socks5://...`, garbage).
    unusable: bool,
}

impl ProxyServers {
    /// The proxy for a target of `scheme`: its `proto=` entry, else the plain one.
    fn for_scheme(&self, scheme: &str) -> Option<&ProxyEndpoint> {
        match scheme {
            "https" => self.https.as_ref().or(self.plain.as_ref()),
            "http" => self.http.as_ref().or(self.plain.as_ref()),
            _ => None,
        }
    }
}

/// `ProxyServer`: `host:port`, `http://host:port`, or per protocol `http=h:p;https=h:p;ftp=h:p;socks=h:p`.
/// Only the `http=` / `https=` / plain entries are usable (reqwest is built without SOCKS support), so a
/// `socks=`-only or `socks5://` configuration yields nothing (unsupported). The first entry of each kind
/// wins; an unparsable one is skipped (and marks the configuration [`ProxyServers::unusable`]), `ftp=` and
/// other keys are ignored.
pub(crate) fn parse_proxy_server(raw: &str) -> ProxyServers {
    let mut out = ProxyServers::default();
    for entry in raw.split(';').map(str::trim).filter(|e| !e.is_empty()) {
        let keyed = entry
            .split_once('=')
            .filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric()));
        let slot = match keyed {
            Some((key, _)) if key.eq_ignore_ascii_case("http") => &mut out.http,
            Some((key, _)) if key.eq_ignore_ascii_case("https") => &mut out.https,
            Some((key, _)) if key.eq_ignore_ascii_case("socks") => {
                out.unusable = true;
                continue;
            }
            Some(_) => continue,
            None => &mut out.plain,
        };
        if slot.is_none() {
            *slot = parse_endpoint(keyed.map_or(entry, |(_, v)| v));
            if slot.is_none() {
                out.unusable = true;
            }
        }
    }
    out
}

/// `ProxyOverride`: `;`-separated patterns, empty ones dropped (kept as written for the status endpoint).
pub(crate) fn parse_bypass(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

/// Case-insensitive glob match with `*` as the only wildcard (any run of characters, also empty).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi].eq_ignore_ascii_case(&t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == b'*')
}

/// WinINet `ProxyOverride` semantics for a link's host (`url.host_str()`): case-insensitive `*` globs, and
/// `<local>` = a host name without a dot (never an IP literal).
pub(crate) fn bypass_matches(patterns: &[String], host: &str) -> bool {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    let is_ip = host.parse::<IpAddr>().is_ok();
    patterns.iter().any(|p| {
        if p.eq_ignore_ascii_case("<local>") {
            !is_ip && !host.contains('.')
        } else {
            glob_match(p, host)
        }
    })
}

/// The system proxy setting at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SystemProxyConfig {
    pub(crate) source: ProxySource,
    /// A manual proxy is switched on (registry `ProxyEnable=1`, or the env override names one).
    pub(crate) enabled: bool,
    /// PAC mode (`AutoConfigURL` set): reported, never evaluated (no PAC engine).
    pub(crate) pac: bool,
    servers: ProxyServers,
    pub(crate) bypass: Vec<String>,
}

impl SystemProxyConfig {
    pub(crate) fn none() -> Self {
        Self {
            source: ProxySource::None,
            enabled: false,
            pac: false,
            servers: ProxyServers::default(),
            bypass: Vec::new(),
        }
    }

    /// The value of [`ENV_VAR`].
    pub(crate) fn from_env_value(raw: &str) -> Self {
        let v = raw.trim();
        let off = v.is_empty() || v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("none");
        let plain = if off { None } else { parse_endpoint(v) };
        Self {
            source: ProxySource::Env,
            enabled: !off,
            pac: false,
            servers: ProxyServers {
                unusable: !off && plain.is_none(),
                plain,
                ..ProxyServers::default()
            },
            bypass: Vec::new(),
        }
    }

    /// The four `Internet Settings` values (`None` = value absent or of another type).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn from_registry(
        proxy_enable: Option<u32>,
        proxy_server: Option<&str>,
        proxy_override: Option<&str>,
        auto_config_url: Option<&str>,
    ) -> Self {
        Self {
            source: ProxySource::Registry,
            enabled: proxy_enable == Some(1),
            pac: auto_config_url.is_some_and(|u| !u.trim().is_empty()),
            servers: proxy_server.map(parse_proxy_server).unwrap_or_default(),
            bypass: proxy_override.map(parse_bypass).unwrap_or_default(),
        }
    }

    /// The proxy a link of `scheme` goes through (`None`: switched off, or nothing usable for it).
    pub(crate) fn proxy_for(&self, scheme: &str) -> Option<&ProxyEndpoint> {
        if self.enabled {
            self.servers.for_scheme(scheme)
        } else {
            None
        }
    }

    /// The configuration names a proxy the refresh cannot use (PAC, SOCKS, an unparsable entry): a link
    /// without a proxy for its scheme is then `system_proxy_unsupported`, else `no_system_proxy`.
    pub(crate) fn names_unusable_proxy(&self) -> bool {
        self.pac || (self.enabled && self.servers.unusable)
    }

    /// `GET /api/tools/system-proxy`: `server` is the proxy an https link would use (else an http link's),
    /// without credentials; `supported` = the refresh can use it; `schemes` (v2.1.5) = the proxy an `http` /
    /// an `https` link goes through, each [`Self::proxy_for`] of that scheme as `host:port` (no credentials)
    /// or `null` (switched off, PAC only, SOCKS only, unparsable, or only the other scheme has an entry).
    pub(crate) fn status_json(&self) -> Value {
        let http = self.proxy_for("http");
        let https = self.proxy_for("https");
        let server = https.or(http);
        json!({
            "source": self.source.as_str(),
            "enabled": self.enabled,
            "server": server.map(ProxyEndpoint::display),
            "pac": self.pac,
            "supported": server.is_some(),
            "bypass": self.bypass,
            "schemes": {
                "http": http.map(ProxyEndpoint::display),
                "https": https.map(ProxyEndpoint::display),
            },
        })
    }
}

/// The current system proxy: [`ENV_VAR`] when set (a non-Unicode value is unsupported), else the registry
/// (Windows), else none.
pub(crate) fn read_system_proxy() -> SystemProxyConfig {
    match std::env::var_os(ENV_VAR) {
        Some(v) => match v.to_str() {
            Some(s) => SystemProxyConfig::from_env_value(s),
            None => SystemProxyConfig {
                source: ProxySource::Env,
                enabled: true,
                servers: ProxyServers {
                    unusable: true,
                    ..ProxyServers::default()
                },
                ..SystemProxyConfig::none()
            },
        },
        None => read_registry().unwrap_or_else(SystemProxyConfig::none),
    }
}

#[cfg(windows)]
mod registry {
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, RRF_NOEXPAND,
        RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };

    const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    /// A larger string value is treated as absent.
    const MAX_VALUE_BYTES: u32 = 1024 * 1024;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Read-only key handle, closed on drop.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: the handle was opened by `RegOpenKeyExW` and is closed exactly once.
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    fn dword(key: &Key, name: &str) -> Option<u32> {
        let name = wide(name);
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: open key, NUL-terminated value name, a 4-byte buffer and its size in bytes.
        let rc = unsafe {
            RegGetValueW(
                key.0,
                ptr::null(),
                name.as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == ERROR_SUCCESS).then_some(value)
    }

    /// `REG_SZ` (or unexpanded `REG_EXPAND_SZ`) value.
    fn string(key: &Key, name: &str) -> Option<String> {
        let name = wide(name);
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size: u32 = 0;
        // SAFETY: size query (null data pointer) with a NUL-terminated value name.
        let rc = unsafe {
            RegGetValueW(key.0, ptr::null(), name.as_ptr(), flags, ptr::null_mut(), ptr::null_mut(), &mut size)
        };
        if rc != ERROR_SUCCESS || size > MAX_VALUE_BYTES {
            return None;
        }
        // The value may grow between the two calls: retry once with the new size.
        for _ in 0..2 {
            let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
            let mut cb = u32::try_from(buf.len() * 2).ok()?;
            // SAFETY: `buf` holds `cb` bytes; RegGetValueW NUL-terminates string data it returns.
            let rc = unsafe {
                RegGetValueW(
                    key.0,
                    ptr::null(),
                    name.as_ptr(),
                    flags,
                    ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut cb,
                )
            };
            if rc == ERROR_SUCCESS {
                let units = &buf[..(cb as usize / 2).min(buf.len())];
                let text = units.split(|u| *u == 0).next().unwrap_or(&[]);
                return Some(String::from_utf16_lossy(text));
            }
            if rc != ERROR_MORE_DATA || cb > MAX_VALUE_BYTES {
                return None;
            }
            size = cb;
        }
        None
    }

    /// `None` when the key cannot be opened (source `none`).
    pub(super) fn read() -> Option<super::SystemProxyConfig> {
        let path = wide(INTERNET_SETTINGS);
        let mut hk: HKEY = ptr::null_mut();
        // SAFETY: NUL-terminated key path and a valid out pointer; query-only access, never written.
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_QUERY_VALUE, &mut hk) };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let key = Key(hk);
        Some(super::SystemProxyConfig::from_registry(
            dword(&key, "ProxyEnable"),
            string(&key, "ProxyServer").as_deref(),
            string(&key, "ProxyOverride").as_deref(),
            string(&key, "AutoConfigURL").as_deref(),
        ))
    }
}

#[cfg(windows)]
fn read_registry() -> Option<SystemProxyConfig> {
    registry::read()
}

#[cfg(not(windows))]
fn read_registry() -> Option<SystemProxyConfig> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(raw: &str) -> ProxyEndpoint {
        parse_endpoint(raw).unwrap_or_else(|| panic!("{raw} should parse"))
    }

    #[test]
    fn endpoint_forms_and_garbage() {
        for (raw, shown) in [
            ("127.0.0.1:7890", "127.0.0.1:7890"),
            ("http://127.0.0.1:7890", "127.0.0.1:7890"),
            ("HTTP://127.0.0.1:7890/", "127.0.0.1:7890"),
            (" 127.0.0.1:7890 ", "127.0.0.1:7890"),
            ("Proxy.Corp.Example:8080", "proxy.corp.example:8080"),
            ("http://proxy_1.lan:3128", "proxy_1.lan:3128"),
            ("[::1]:7890", "[::1]:7890"),
            ("http://[::1]:7890", "[::1]:7890"),
            ("localhost:7890", "localhost:7890"),
            ("127.0.0.1:80", "127.0.0.1:80"),
            ("192.168.1.2:65535", "192.168.1.2:65535"),
        ] {
            let e = ep(raw);
            assert_eq!(e.display(), shown, "{raw}");
            assert!(e.credentials().is_none(), "{raw}");
        }
        assert_eq!(ep("[::1]:7890").bare_host(), "::1");
        assert_eq!(ep("127.0.0.1:7890").port, 7890);
        for bad in [
            "",
            "   ",
            "garbage",
            "127.0.0.1",
            "http://127.0.0.1",
            "http://127.0.0.1/",
            "127.0.0.1:",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:99999",
            "127.0.0.1:78a",
            ":7890",
            "::1:7890",
            "socks5://127.0.0.1:7890",
            "socks://127.0.0.1:7890",
            "https://127.0.0.1:7890",
            "ftp://127.0.0.1:21",
            "http://127.0.0.1:7890/path",
            "http://127.0.0.1:7890?x=1",
            "http://127.0.0.1:7890#f",
            "127.0.0.1:7890/x",
            "http=127.0.0.1:7890",
            "http=127.0.0.1:7890;https=127.0.0.1:7890",
            "127.0.0.1 :7890",
            "pro xy:7890",
            "a\u{0}b:7890",
            "%41.example:7890",
            "http://*:7890",
        ] {
            assert!(parse_endpoint(bad).is_none(), "{bad:?} must be unsupported");
        }
    }

    #[test]
    fn endpoint_credentials_are_decoded_and_never_shown() {
        let e = ep("http://kmuser:p%40ss%3Aw0rd@127.0.0.1:7890");
        assert_eq!(e.credentials(), Some(("kmuser", "p@ss:w0rd")));
        assert_eq!(e.display(), "127.0.0.1:7890");
        let dbg = format!("{e:?}");
        assert!(!dbg.contains("kmuser") && !dbg.contains("p@ss") && dbg.contains("127.0.0.1:7890"), "{dbg}");
        assert_eq!(ep("user@127.0.0.1:7890").credentials(), Some(("user", "")));
        let cfg = SystemProxyConfig::from_env_value("http://kmuser:SEKRITPW@127.0.0.1:7890");
        let status = cfg.status_json().to_string();
        assert!(!status.contains("kmuser") && !status.contains("SEKRITPW"), "{status}");
        assert_eq!(cfg.status_json()["server"], json!("127.0.0.1:7890"));
        assert!(!format!("{cfg:?}").contains("SEKRITPW"));
    }

    #[test]
    fn proxy_server_forms() {
        let single = parse_proxy_server("127.0.0.1:7890");
        assert_eq!(single.for_scheme("http").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(single.for_scheme("https").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:7890"));
        assert!(single.for_scheme("ftp").is_none());
        assert_eq!(parse_proxy_server("http://127.0.0.1:7890").plain, Some(ep("127.0.0.1:7890")));

        let per = parse_proxy_server("http=127.0.0.1:8080;https=127.0.0.1:8443;ftp=127.0.0.1:21;socks=127.0.0.1:1080");
        assert_eq!(per.for_scheme("http").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:8080"));
        assert_eq!(per.for_scheme("https").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:8443"));
        // Keys are case-insensitive, blanks around entries are ignored, the first entry of a kind wins.
        let per = parse_proxy_server(" HTTPS=h1:1 ; https=h2:2 ;; HTTP=http://h3:3 ");
        assert_eq!(per.for_scheme("https").map(ProxyEndpoint::display).as_deref(), Some("h1:1"));
        assert_eq!(per.for_scheme("http").map(ProxyEndpoint::display).as_deref(), Some("h3:3"));
        // Only an https entry: an http link has no proxy (and the reverse).
        let https_only = parse_proxy_server("https=127.0.0.1:7890");
        assert!(https_only.for_scheme("http").is_none());
        assert!(https_only.for_scheme("https").is_some());
        assert!(parse_proxy_server("http=127.0.0.1:7890").for_scheme("https").is_none());
        // Per-protocol entries fall back to the plain one.
        let mixed = parse_proxy_server("https=127.0.0.1:8443;127.0.0.1:7890");
        assert_eq!(mixed.for_scheme("http").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(mixed.for_scheme("https").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:8443"));
        // SOCKS only / garbage: nothing usable.
        for unusable in [
            "socks=127.0.0.1:1080",
            "socks5://127.0.0.1:7890",
            "ftp=127.0.0.1:21;socks=127.0.0.1:1080",
            "garbage",
            "",
            ";;",
            "http=socks5://127.0.0.1:1;https=",
            "=127.0.0.1:7890",
        ] {
            let s = parse_proxy_server(unusable);
            assert!(s.for_scheme("http").is_none() && s.for_scheme("https").is_none(), "{unusable:?}: {s:?}");
        }
        // `unusable`: an entry that applies to http / https links but cannot be used (SOCKS, garbage);
        // `ftp=` / unknown keys and empty entries do not count.
        for (raw, unusable) in [
            ("127.0.0.1:7890", false),
            ("http=127.0.0.1:8080", false),
            ("https=127.0.0.1:8443;ftp=127.0.0.1:21;gopher=127.0.0.1:70", false),
            ("", false),
            (";;", false),
            ("socks=127.0.0.1:1080", true),
            ("http=127.0.0.1:8080;SOCKS=127.0.0.1:1080", true),
            ("socks5://127.0.0.1:7890", true),
            ("garbage", true),
            ("http=127.0.0.1:8080;https=garbage", true),
            ("http=socks5://127.0.0.1:1;https=", true),
            ("=127.0.0.1:7890", true),
        ] {
            assert_eq!(parse_proxy_server(raw).unusable, unusable, "{raw:?}");
        }
    }

    #[test]
    fn proxy_override_matching() {
        let pats = parse_bypass(" localhost; 127.*;10.*;192.168.*;;*.LAN;<local>;*.Example.COM ;fd00:*");
        assert_eq!(pats.len(), 8, "{pats:?}");
        for host in [
            "LOCALHOST",
            "127.0.0.1",
            "10.1.2.3",
            "192.168.8.1",
            "router.lan",
            "modem",
            "modem.",
            "a.example.com",
            "x.y.example.com",
            "[fd00::1]",
        ] {
            assert!(bypass_matches(&pats, host), "{host}");
        }
        for host in ["example.com", "8.8.8.8", "provider.example", "lan", "11.0.0.1", "[::1]", "[2001:db8::1]", ""] {
            assert_eq!(bypass_matches(&pats, host), host == "lan", "{host}");
        }
        assert!(!bypass_matches(&parse_bypass("<local>"), "[::1]"), "<local> never matches an IP literal");
        assert!(!bypass_matches(&[], "modem"));
        assert!(glob_match("*", "anything") && glob_match("a*b*c", "aXXbYYc") && glob_match("**a", "a"));
        assert!(!glob_match("a*b", "aXXc") && !glob_match("abc", "abcd") && !glob_match("*.x", "x"));
    }

    #[test]
    fn env_values() {
        for off in ["off", "OFF", " none ", "None", "", "   "] {
            let c = SystemProxyConfig::from_env_value(off);
            assert_eq!((c.source, c.enabled, c.pac), (ProxySource::Env, false, false), "{off:?}");
            assert!(c.proxy_for("https").is_none());
            assert_eq!(
                c.status_json(),
                json!({"source": "env", "enabled": false, "server": null, "pac": false, "supported": false, "bypass": [],
                       "schemes": {"http": null, "https": null}})
            );
        }
        let c = SystemProxyConfig::from_env_value("127.0.0.1:7890");
        assert_eq!(c.proxy_for("http").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(c.proxy_for("https").map(ProxyEndpoint::display).as_deref(), Some("127.0.0.1:7890"));
        assert_eq!(
            c.status_json(),
            json!({"source": "env", "enabled": true, "server": "127.0.0.1:7890", "pac": false, "supported": true, "bypass": [],
                   "schemes": {"http": "127.0.0.1:7890", "https": "127.0.0.1:7890"}})
        );
        assert!(!c.names_unusable_proxy());
        for bad in ["socks5://127.0.0.1:7890", "garbage", "http=127.0.0.1:7890", "http://127.0.0.1"] {
            let c = SystemProxyConfig::from_env_value(bad);
            assert!(c.enabled && c.proxy_for("http").is_none() && c.proxy_for("https").is_none(), "{bad}");
            assert_eq!(c.status_json()["supported"], json!(false), "{bad}");
            assert_eq!(c.status_json()["server"], Value::Null, "{bad}");
            assert!(c.names_unusable_proxy(), "{bad}");
        }
        assert!(!SystemProxyConfig::from_env_value("off").names_unusable_proxy());
    }

    #[test]
    fn registry_values() {
        let on = SystemProxyConfig::from_registry(Some(1), Some("127.0.0.1:7890"), Some("localhost;127.*;<local>"), None);
        assert_eq!(
            on.status_json(),
            json!({"source": "registry", "enabled": true, "server": "127.0.0.1:7890", "pac": false,
                   "supported": true, "bypass": ["localhost", "127.*", "<local>"],
                   "schemes": {"http": "127.0.0.1:7890", "https": "127.0.0.1:7890"}})
        );
        // Clash closed with its flag cleared: the server value stays behind but is not used.
        let off = SystemProxyConfig::from_registry(Some(0), Some("127.0.0.1:7890"), None, None);
        assert!(!off.enabled && off.proxy_for("https").is_none());
        assert_eq!(off.status_json()["server"], Value::Null);
        assert!(SystemProxyConfig::from_registry(None, Some("127.0.0.1:7890"), None, None).proxy_for("http").is_none());
        assert!(SystemProxyConfig::from_registry(Some(2), Some("127.0.0.1:7890"), None, None).proxy_for("http").is_none());
        // PAC mode (Clash Verge "PAC"): reported, not usable.
        let pac = SystemProxyConfig::from_registry(Some(0), Some("127.0.0.1:7890"), None, Some("http://127.0.0.1:33331/pac"));
        assert_eq!((pac.enabled, pac.pac, pac.status_json()["supported"].clone()), (false, true, json!(false)));
        assert!(!SystemProxyConfig::from_registry(Some(0), None, None, Some("  ")).pac);
        // SOCKS only.
        let socks = SystemProxyConfig::from_registry(Some(1), Some("socks=127.0.0.1:7891"), None, None);
        assert_eq!((socks.enabled, socks.status_json()["supported"].clone()), (true, json!(false)));
        // An http-only entry is still shown (an http link can use it).
        let http_only = SystemProxyConfig::from_registry(Some(1), Some("http=127.0.0.1:8080"), None, None);
        assert_eq!(http_only.status_json()["server"], json!("127.0.0.1:8080"));
        assert!(http_only.proxy_for("https").is_none());
        assert_eq!(SystemProxyConfig::none().status_json()["source"], json!("none"));
        // Unusable = PAC, or switched on with a SOCKS / unparsable entry. An http-only entry, a switched-off
        // SOCKS entry or no ProxyServer at all is not (an uncovered link then has no system proxy).
        assert!(pac.names_unusable_proxy() && socks.names_unusable_proxy());
        assert!(SystemProxyConfig::from_registry(Some(1), Some("garbage"), None, None).names_unusable_proxy());
        assert!(!http_only.names_unusable_proxy() && !on.names_unusable_proxy() && !off.names_unusable_proxy());
        assert!(!SystemProxyConfig::from_registry(Some(0), Some("socks=127.0.0.1:7891"), None, None).names_unusable_proxy());
        assert!(!SystemProxyConfig::from_registry(Some(1), None, None, None).names_unusable_proxy());
        assert!(!SystemProxyConfig::none().names_unusable_proxy());
    }

    /// `(schemes.http, schemes.https)` of the status.
    fn schemes(c: &SystemProxyConfig) -> (Value, Value) {
        let s = c.status_json();
        (s["schemes"]["http"].clone(), s["schemes"]["https"].clone())
    }

    /// `schemes` has exactly the keys `http` / `https`, each exactly `proxy_for` of that scheme without
    /// credentials, and `server` / `supported` keep their v2.1.4 meaning next to it.
    fn assert_schemes_match_proxy_for(c: &SystemProxyConfig) {
        let s = c.status_json();
        let keys: Vec<&str> = s["schemes"].as_object().expect("schemes object").keys().map(String::as_str).collect();
        assert_eq!(keys, ["http", "https"], "{s}");
        for scheme in ["http", "https"] {
            assert_eq!(s["schemes"][scheme], json!(c.proxy_for(scheme).map(ProxyEndpoint::display)), "{scheme}: {s}");
        }
        let server = c.proxy_for("https").or_else(|| c.proxy_for("http")).map(ProxyEndpoint::display);
        assert_eq!(s["supported"], json!(server.is_some()), "{s}");
        assert_eq!(s["server"], json!(server), "{s}");
        let mut keys: Vec<&str> = s.as_object().expect("status object").keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["bypass", "enabled", "pac", "schemes", "server", "source", "supported"], "{s}");
    }

    #[test]
    fn status_schemes_per_link_scheme() {
        let reg = |server: &str| SystemProxyConfig::from_registry(Some(1), Some(server), None, None);
        let null = Value::Null;
        // Plain `host:port` (also as `http://`): both schemes.
        for raw in ["127.0.0.1:7890", "http://127.0.0.1:7890", " 127.0.0.1:7890 ;ftp=127.0.0.1:21"] {
            assert_eq!(schemes(&reg(raw)), (json!("127.0.0.1:7890"), json!("127.0.0.1:7890")), "{raw:?}");
        }
        // `http=` only: an https link goes direct; `server` still shows the http one (unchanged meaning).
        let c = reg("http=127.0.0.1:8080");
        assert_eq!(schemes(&c), (json!("127.0.0.1:8080"), null.clone()));
        let s = c.status_json();
        assert_eq!((s["server"].clone(), s["supported"].clone()), (json!("127.0.0.1:8080"), json!(true)));
        // `https=` only: an http link goes direct.
        let c = reg("HTTPS=127.0.0.1:8443");
        assert_eq!(schemes(&c), (null.clone(), json!("127.0.0.1:8443")));
        assert_eq!(c.status_json()["server"], json!("127.0.0.1:8443"));
        // Both, different: `server` stays the https one.
        let c = reg("http=127.0.0.1:8080;https=Proxy.LAN:8443");
        assert_eq!(schemes(&c), (json!("127.0.0.1:8080"), json!("proxy.lan:8443")));
        assert_eq!(c.status_json()["server"], json!("proxy.lan:8443"));
        // A `proto=` entry for one scheme, the plain entry for the other.
        let c = reg("https=127.0.0.1:8443;127.0.0.1:7890");
        assert_eq!(schemes(&c), (json!("127.0.0.1:7890"), json!("127.0.0.1:8443")));
        let c = reg("127.0.0.1:7890;http=[::1]:8080");
        assert_eq!(schemes(&c), (json!("[::1]:8080"), json!("127.0.0.1:7890")));
        // SOCKS only, `socks5://`, garbage, ftp only, empty: nothing for either scheme.
        for raw in ["socks=127.0.0.1:1080", "socks5://127.0.0.1:7890", "garbage", "ftp=127.0.0.1:21", "", ";;"] {
            let c = reg(raw);
            assert_eq!(schemes(&c), (null.clone(), null.clone()), "{raw:?}");
            assert_eq!(c.status_json()["supported"], json!(false), "{raw:?}");
        }
        // SOCKS / an unparsable entry next to a usable one: only the covered scheme is shown.
        for raw in ["http=127.0.0.1:8080;socks=127.0.0.1:1080", "http=127.0.0.1:8080;https=garbage"] {
            let c = reg(raw);
            assert_eq!(schemes(&c), (json!("127.0.0.1:8080"), null.clone()), "{raw:?}");
            assert!(c.names_unusable_proxy(), "{raw:?}");
        }
        let c = reg("https=127.0.0.1:8443;http=socks5://127.0.0.1:1080");
        assert_eq!(schemes(&c), (null.clone(), json!("127.0.0.1:8443")));
        // Switched off (flag 0 / absent / not 1), PAC only, no setting: both null although a ProxyServer value
        // is left behind.
        for c in [
            SystemProxyConfig::from_registry(Some(0), Some("http=127.0.0.1:8080;https=127.0.0.1:8443"), None, None),
            SystemProxyConfig::from_registry(None, Some("127.0.0.1:7890"), None, None),
            SystemProxyConfig::from_registry(Some(2), Some("127.0.0.1:7890"), None, None),
            SystemProxyConfig::from_registry(Some(0), Some("127.0.0.1:7890"), None, Some("http://127.0.0.1:33331/pac")),
            SystemProxyConfig::from_registry(Some(1), None, None, Some("http://127.0.0.1:33331/pac")),
            SystemProxyConfig::from_registry(None, None, None, None),
            SystemProxyConfig::none(),
        ] {
            assert_eq!(schemes(&c), (null.clone(), null.clone()), "{c:?}");
            assert_eq!(c.status_json()["server"], Value::Null, "{c:?}");
        }
        // The bypass list does not change `schemes` (it is decided per link).
        let c = SystemProxyConfig::from_registry(Some(1), Some("https=127.0.0.1:8443"), Some("*;<local>"), None);
        assert_eq!(schemes(&c), (null.clone(), json!("127.0.0.1:8443")));
    }

    #[test]
    fn status_schemes_env_override() {
        let null = Value::Null;
        // The env override is one plain entry: both schemes or neither.
        for (raw, shown) in [
            ("127.0.0.1:7890", "127.0.0.1:7890"),
            ("http://127.0.0.1:7890/", "127.0.0.1:7890"),
            ("[::1]:7890", "[::1]:7890"),
            ("Proxy.Example:8080", "proxy.example:8080"),
        ] {
            let c = SystemProxyConfig::from_env_value(raw);
            assert_eq!(schemes(&c), (json!(shown), json!(shown)), "{raw:?}");
            assert_eq!(c.status_json()["server"], json!(shown), "{raw:?}");
        }
        // Off, unsupported, or the per-protocol syntax (not accepted by the override): neither.
        for raw in ["off", "NONE", "", "socks5://127.0.0.1:7890", "garbage", "http=127.0.0.1:7890", "http://127.0.0.1"] {
            let c = SystemProxyConfig::from_env_value(raw);
            assert_eq!(schemes(&c), (null.clone(), null.clone()), "{raw:?}");
        }
        // The override wins over whatever the registry holds; a non-Unicode value is unsupported.
        let non_unicode = SystemProxyConfig {
            source: ProxySource::Env,
            enabled: true,
            servers: ProxyServers {
                unusable: true,
                ..ProxyServers::default()
            },
            ..SystemProxyConfig::none()
        };
        assert_eq!(schemes(&non_unicode), (null.clone(), null));
        assert_eq!(non_unicode.status_json()["source"], json!("env"));
    }

    #[test]
    fn status_schemes_never_show_credentials() {
        let pw = "SEKRITPW";
        for c in [
            SystemProxyConfig::from_env_value("http://kmuser:SEKRITPW@127.0.0.1:7890"),
            SystemProxyConfig::from_env_value("kmuser:SEKRITPW@127.0.0.1:7890"),
            SystemProxyConfig::from_registry(
                Some(1),
                Some("http=kmuser:SEKRITPW@127.0.0.1:7890;https=http://kmuser:SEKRITPW@127.0.0.1:7890"),
                None,
                None,
            ),
            SystemProxyConfig::from_registry(Some(1), Some("kmuser:SEKRITPW@127.0.0.1:7890"), None, None),
        ] {
            let text = c.status_json().to_string();
            assert!(!text.contains(pw) && !text.contains("kmuser") && !text.contains('@'), "{text}");
            assert_eq!(schemes(&c), (json!("127.0.0.1:7890"), json!("127.0.0.1:7890")), "{text}");
            // ... while the refresh still gets them for Proxy-Authorization.
            assert_eq!(c.proxy_for("https").and_then(ProxyEndpoint::credentials), Some(("kmuser", pw)));
        }
    }

    #[test]
    fn status_schemes_always_match_proxy_for() {
        let mut configs = vec![SystemProxyConfig::none()];
        for raw in [
            "127.0.0.1:7890",
            "http=127.0.0.1:8080",
            "https=127.0.0.1:8443",
            "http=127.0.0.1:8080;https=127.0.0.1:8443",
            "https=127.0.0.1:8443;127.0.0.1:7890",
            "socks=127.0.0.1:1080",
            "http=127.0.0.1:8080;socks=127.0.0.1:1080",
            "garbage",
            "",
        ] {
            for enable in [None, Some(0), Some(1)] {
                for pac in [None, Some("http://127.0.0.1:33331/pac")] {
                    configs.push(SystemProxyConfig::from_registry(enable, Some(raw), Some("<local>"), pac));
                }
            }
        }
        for raw in ["off", "127.0.0.1:7890", "http://u:p@127.0.0.1:7890", "socks5://127.0.0.1:7890", "garbage"] {
            configs.push(SystemProxyConfig::from_env_value(raw));
        }
        for c in &configs {
            assert_schemes_match_proxy_for(c);
        }
        // PAC next to a switched-on manual proxy: the refresh uses the manual one (no PAC engine), so does
        // `schemes`.
        let c = SystemProxyConfig::from_registry(Some(1), Some("127.0.0.1:7890"), None, Some("http://127.0.0.1:1/pac"));
        assert_eq!(schemes(&c), (json!("127.0.0.1:7890"), json!("127.0.0.1:7890")));
    }
}
