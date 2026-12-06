//! 100% Pure-Rust async proxy relay engine:
//! - SOCKS5 TCP CONNECT + RFC 1928 UDP ASSOCIATE (`CMD=0x03` for WebRTC-over-SOCKS5)
//! - HTTP CONNECT Basic Auth relay
//! - SSH v2 Dynamic SOCKS5 tunnel via `russh` (`direct-tcpip`)
//! - Strict proxy-routed GeoIP exit-IP resolver (0 local DNS / 0 direct leaks)
//! - Multi-step protocol handshake & exit-location diagnostics (1:1 Kameleo parity)

pub mod peer;
pub mod tzdb;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
type BoxedStream = Box<dyn AsyncStream>;

/// Strip surrounding `[...]` brackets from an IPv6 literal host if present.
fn strip_host_brackets(host: &str) -> &str {
    let h = host.trim();
    if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
        &h[1..h.len() - 1]
    } else {
        h
    }
}

/// Format `host:port`, bracketing IPv6 literals as `[ipv6]:port`.
fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_host_brackets(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Format HTTP `Host` header value (omitting default port 80/443, bracketing IPv6).
fn format_http_host_hdr(host: &str, port: u16, is_https: bool) -> String {
    let clean = strip_host_brackets(host);
    let default_port = if is_https { 443 } else { 80 };
    if clean.contains(':') {
        if port == default_port {
            format!("[{clean}]")
        } else {
            format!("[{clean}]:{port}")
        }
    } else if port == default_port {
        clean.to_string()
    } else {
        format!("{clean}:{port}")
    }
}

/// Strictly validate hostnames (RFC 1123) or IPv4/IPv6 literals to block HTTP CONNECT CRLF injection,
/// `--host-resolver-rules` wildcard/delimiter injection, and RFC 1928 length truncation.
pub fn is_valid_host_str(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let h = host;
    if h.starts_with('[') || h.ends_with(']') {
        if !(h.starts_with('[') && h.ends_with(']') && h.len() >= 4) {
            return false;
        }
        return h[1..h.len() - 1].parse::<Ipv6Addr>().is_ok();
    }
    if h.parse::<Ipv4Addr>().is_ok() || h.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    if h.starts_with('.') || h.ends_with('.') || h.contains("..") {
        return false;
    }
    for label in h.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') {
            return false;
        }
    }
    true
}

fn validate_host_str(host: &str) -> Result<()> {
    if !is_valid_host_str(host) {
        bail!("invalid host (must be valid RFC 1123 hostname or IPv4/IPv6 literal)");
    }
    Ok(())
}

/// Validate a browser-supplied CONNECT target host (SOCKS5 `ATYP=0x03` domain) before it is
/// forwarded to an upstream HTTP/HTTPS proxy as `CONNECT host:port`.
///
/// More permissive than [`is_valid_host_str`] in exactly the ways real browsers are: labels may
/// contain `_` (e.g. `foo_bar.example.com`, legacy S3 virtual hosts) and the name may end with
/// a single trailing dot (absolute FQDN `example.com.`). Still rejects control characters,
/// whitespace, `@`, `/`, `:` outside IPv6 literals, `*`, empty labels, over-long names, etc.,
/// so the value can never break out of the `CONNECT` request line.
fn is_valid_connect_target_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if is_valid_host_str(host) {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 || name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        let edge_ok = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        if !edge_ok(bytes[0]) || !edge_ok(bytes[bytes.len() - 1]) {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return false;
        }
    }
    true
}

/// Parse an HTTP response status line and return its numeric status code (e.g. 200, 403, 407).
fn parse_http_status_code(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    let code = parts.next()?;
    if !proto.starts_with("HTTP/") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse::<u16>().ok()
}

/// Strictly parse an HTTP response status line and return true ONLY when status code is exact `200`.
/// Rejects `403`, `407`, or spoofed banners like `HTTP/1.1 403 Forbidden (err 2001)`.
fn is_http_200_status_line(line: &str) -> bool {
    parse_http_status_code(line) == Some(200)
}

/// Read an HTTP response header block (`\r\n\r\n`) cleanly across fragmented TCP/TLS reads.
async fn read_http_response_head(stream: &mut BoxedStream, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < max_bytes {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

/// Returns true for non-fatal UDP socket errors (notably Windows `WSAECONNRESET` 10054 after ICMP unreachable).
fn is_transient_udp_err(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    ) || matches!(err.raw_os_error(), Some(10054) | Some(10040))
}

fn build_tls_connector() -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Connect to an upstream HTTP (`use_tls=false`) or HTTPS (`use_tls=true`, real TLS handshake via `rustls`) proxy.
async fn connect_upstream_http_stream(
    host: &str,
    port: u16,
    use_tls: bool,
) -> Result<BoxedStream> {
    let clean = strip_host_brackets(host);
    let tcp = TcpStream::connect((clean, port)).await?;
    if !use_tls {
        return Ok(Box::new(tcp));
    }
    let connector = build_tls_connector()?;
    let server_name = rustls_pki_types::ServerName::try_from(clean.to_string())
        .map_err(|_| anyhow!("invalid TLS SNI server name: {clean}"))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("HTTPS proxy TLS handshake failed")?;
    Ok(Box::new(tls))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticStep {
    pub step: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGeoInfo {
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub timezone: String,
    pub latitude: f64,
    pub longitude: f64,
    pub isp: String,
    pub language: String,
    pub languages: String,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyTestResult {
    pub ok: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geo: Option<ProxyGeoInfo>,
    pub steps: Vec<DiagnosticStep>,
}

/// Bind an ephemeral port on 127.0.0.1 and return it.
pub fn find_free_port() -> Result<u16> {
    let listener = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Handle to an active pure-Rust Tokio local SOCKS5 relay (SOCKS5 / HTTP / SSH).
/// Stopping or dropping this handle terminates BOTH the accept loop AND every active relayed connection.
pub struct ProxyTunnelHandle {
    local_port: u16,
    shutdown_tx: Option<watch::Sender<bool>>,
}

impl ProxyTunnelHandle {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for ProxyTunnelHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Map ISO-3166-1 alpha-2 country code to realistic primary `(language, languages)`.
///
/// Covers essentially every country / territory a proxy exit can be located in with its
/// primary browser locale (`<lang>-<CC>`), so `language=automatic` stays consistent with the
/// exit IP's country. Unknown or empty codes fall back to `en-US`.
pub fn country_to_locale(cc: &str) -> (&'static str, &'static str) {
    // `<lang>-<CC>` with `<lang>-<CC>,<lang>,en-US` accept-languages.
    macro_rules! loc {
        ($l:literal, $cc:literal) => {
            (concat!($l, "-", $cc), concat!($l, "-", $cc, ",", $l, ",en-US"))
        };
    }
    // Same, with a common secondary language before `en-US`.
    macro_rules! loc2 {
        ($l:literal, $cc:literal, $second:literal) => {
            (
                concat!($l, "-", $cc),
                concat!($l, "-", $cc, ",", $l, ",", $second, ",en-US"),
            )
        };
    }
    // English-primary countries: `en-<CC>,en`.
    macro_rules! en {
        ($cc:literal) => {
            (concat!("en-", $cc), concat!("en-", $cc, ",en"))
        };
    }
    match cc.trim().to_ascii_uppercase().as_str() {
        // --- English-primary --------------------------------------------------------------
        "US" => ("en-US", "en-US,en"),
        "GB" | "UK" => ("en-GB", "en-GB,en"),
        "CA" => ("en-CA", "en-CA,en,fr-CA"),
        "AU" => ("en-AU", "en-AU,en"),
        "NZ" => ("en-NZ", "en-NZ,en"),
        "SG" => ("en-SG", "en-SG,en,zh-CN"),
        "IN" => ("en-IN", "en-IN,en"),
        "IE" => ("en-IE", "en-IE,en"),
        "PH" => ("en-PH", "en-PH,en"),
        "ZA" => en!("ZA"),
        "NG" => en!("NG"),
        "GH" => en!("GH"),
        "KE" => en!("KE"),
        "UG" => en!("UG"),
        "ZM" => en!("ZM"),
        "ZW" => en!("ZW"),
        "BW" => en!("BW"),
        "NA" => en!("NA"),
        "MW" => en!("MW"),
        "LR" => en!("LR"),
        "SL" => en!("SL"),
        "GM" => en!("GM"),
        "LS" => en!("LS"),
        "SZ" => en!("SZ"),
        "SS" => en!("SS"),
        "MU" => en!("MU"),
        "SC" => en!("SC"),
        "JM" => en!("JM"),
        "TT" => en!("TT"),
        "BS" => en!("BS"),
        "BB" => en!("BB"),
        "BZ" => en!("BZ"),
        "AG" => en!("AG"),
        "DM" => en!("DM"),
        "GD" => en!("GD"),
        "KN" => en!("KN"),
        "LC" => en!("LC"),
        "VC" => en!("VC"),
        "GY" => en!("GY"),
        "BM" => en!("BM"),
        "KY" => en!("KY"),
        "VG" => en!("VG"),
        "VI" => en!("VI"),
        "AI" => en!("AI"),
        "MS" => en!("MS"),
        "TC" => en!("TC"),
        "FK" => en!("FK"),
        "GI" => en!("GI"),
        "IM" => en!("IM"),
        "JE" => en!("JE"),
        "GG" => en!("GG"),
        "MT" => en!("MT"),
        "GU" => en!("GU"),
        "AS" => en!("AS"),
        "MP" => en!("MP"),
        "FJ" => en!("FJ"),
        "PG" => en!("PG"),
        "SB" => en!("SB"),
        "VU" => en!("VU"),
        "KI" => en!("KI"),
        "MH" => en!("MH"),
        "FM" => en!("FM"),
        "PW" => en!("PW"),
        "NR" => en!("NR"),
        "TV" => en!("TV"),
        "TO" => en!("TO"),
        "WS" => en!("WS"),
        "CK" => en!("CK"),
        // --- East / South-East Asia ----------------------------------------------------------
        "JP" => ("ja-JP", "ja-JP,ja,en-US"),
        "KR" => ("ko-KR", "ko-KR,ko,en-US"),
        "KP" => loc!("ko", "KP"),
        "TW" => ("zh-TW", "zh-TW,zh,en-US"),
        "HK" => ("zh-HK", "zh-HK,zh,en-US"),
        "MO" => loc!("zh", "MO"),
        "CN" => ("zh-CN", "zh-CN,zh,en-US"),
        "MN" => loc!("mn", "MN"),
        "TH" => ("th-TH", "th-TH,th,en-US"),
        "VN" => ("vi-VN", "vi-VN,vi,en-US"),
        "ID" => ("id-ID", "id-ID,id,en-US"),
        "MY" => ("ms-MY", "ms-MY,ms,en-US"),
        "BN" => loc!("ms", "BN"),
        "KH" => loc!("km", "KH"),
        "LA" => loc!("lo", "LA"),
        "MM" => loc!("my", "MM"),
        "TL" => loc!("pt", "TL"),
        // --- South / Central Asia -------------------------------------------------------------
        "PK" => loc!("ur", "PK"),
        "BD" => loc!("bn", "BD"),
        "LK" => loc!("si", "LK"),
        "NP" => loc!("ne", "NP"),
        "BT" => loc!("dz", "BT"),
        "MV" => loc!("dv", "MV"),
        "AF" => loc!("fa", "AF"),
        "KZ" => loc2!("ru", "KZ", "kk"),
        "KG" => loc2!("ru", "KG", "ky"),
        "UZ" => loc2!("uz", "UZ", "ru"),
        "TJ" => loc2!("tg", "TJ", "ru"),
        "TM" => loc!("tk", "TM"),
        // --- Middle East / North Africa (Arabic, Hebrew, Persian, Turkish) --------------------
        "AE" => ("ar-AE", "ar-AE,ar,en-US"),
        "SA" => loc!("ar", "SA"),
        "QA" => loc!("ar", "QA"),
        "BH" => loc!("ar", "BH"),
        "KW" => loc!("ar", "KW"),
        "OM" => loc!("ar", "OM"),
        "YE" => loc!("ar", "YE"),
        "JO" => loc!("ar", "JO"),
        "LB" => loc!("ar", "LB"),
        "SY" => loc!("ar", "SY"),
        "IQ" => loc!("ar", "IQ"),
        "PS" => loc!("ar", "PS"),
        "EG" => loc!("ar", "EG"),
        "LY" => loc!("ar", "LY"),
        "SD" => loc!("ar", "SD"),
        "MR" => loc!("ar", "MR"),
        "EH" => loc!("ar", "EH"),
        "MA" => loc2!("ar", "MA", "fr"),
        "DZ" => loc2!("ar", "DZ", "fr"),
        "TN" => loc2!("ar", "TN", "fr"),
        "IL" => ("he-IL", "he-IL,he,en-US"),
        "IR" => loc!("fa", "IR"),
        "TR" => ("tr-TR", "tr-TR,tr,en-US"),
        // --- Western / Northern Europe --------------------------------------------------------
        "DE" => ("de-DE", "de-DE,de,en-US"),
        "AT" => ("de-AT", "de-AT,de,en-US"),
        "CH" => ("de-CH", "de-CH,de,fr-CH,en-US"),
        "LI" => loc!("de", "LI"),
        "LU" => loc2!("fr", "LU", "de"),
        "FR" => ("fr-FR", "fr-FR,fr,en-US"),
        "MC" => loc!("fr", "MC"),
        "BE" => ("nl-BE", "nl-BE,nl,fr-BE,en-US"),
        "NL" => ("nl-NL", "nl-NL,nl,en-US"),
        "ES" => ("es-ES", "es-ES,es,en-US"),
        "AD" => loc2!("ca", "AD", "es"),
        "PT" => ("pt-PT", "pt-PT,pt,en-US"),
        "IT" => ("it-IT", "it-IT,it,en-US"),
        "SM" => loc!("it", "SM"),
        "VA" => loc!("it", "VA"),
        "SE" => ("sv-SE", "sv-SE,sv,en-US"),
        "AX" => loc!("sv", "AX"),
        "NO" => ("nb-NO", "nb-NO,nb,en-US"),
        "SJ" => loc!("nb", "SJ"),
        "FI" => ("fi-FI", "fi-FI,fi,en-US"),
        "DK" => ("da-DK", "da-DK,da,en-US"),
        "GL" => loc!("da", "GL"),
        "FO" => loc!("fo", "FO"),
        "IS" => loc!("is", "IS"),
        // --- Central / Eastern / South-Eastern Europe -----------------------------------------
        "PL" => ("pl-PL", "pl-PL,pl,en-US"),
        "CZ" => loc!("cs", "CZ"),
        "SK" => loc!("sk", "SK"),
        "HU" => loc!("hu", "HU"),
        "RO" => loc!("ro", "RO"),
        "MD" => loc!("ro", "MD"),
        "BG" => loc!("bg", "BG"),
        "GR" => loc!("el", "GR"),
        "CY" => loc!("el", "CY"),
        "HR" => loc!("hr", "HR"),
        "SI" => loc!("sl", "SI"),
        "BA" => loc!("bs", "BA"),
        "RS" => loc!("sr", "RS"),
        "ME" => loc!("sr", "ME"),
        "MK" => loc!("mk", "MK"),
        "AL" => loc!("sq", "AL"),
        "XK" => loc!("sq", "XK"),
        "EE" => loc!("et", "EE"),
        "LV" => loc!("lv", "LV"),
        "LT" => loc!("lt", "LT"),
        "RU" => ("ru-RU", "ru-RU,ru,en-US"),
        "UA" => ("uk-UA", "uk-UA,uk,en-US"),
        "BY" => loc2!("ru", "BY", "be"),
        "GE" => loc!("ka", "GE"),
        "AM" => loc!("hy", "AM"),
        "AZ" => loc!("az", "AZ"),
        // --- Latin America & Caribbean (Spanish / Portuguese / French / Dutch) -----------------
        "MX" => ("es-MX", "es-MX,es,en-US"),
        "AR" => loc!("es", "AR"),
        "CL" => loc!("es", "CL"),
        "CO" => loc!("es", "CO"),
        "PE" => loc!("es", "PE"),
        "VE" => loc!("es", "VE"),
        "EC" => loc!("es", "EC"),
        "BO" => loc!("es", "BO"),
        "UY" => loc!("es", "UY"),
        "PY" => loc!("es", "PY"),
        "CR" => loc!("es", "CR"),
        "PA" => loc!("es", "PA"),
        "GT" => loc!("es", "GT"),
        "HN" => loc!("es", "HN"),
        "SV" => loc!("es", "SV"),
        "NI" => loc!("es", "NI"),
        "DO" => loc!("es", "DO"),
        "CU" => loc!("es", "CU"),
        "PR" => loc!("es", "PR"),
        "BR" => ("pt-BR", "pt-BR,pt,en-US"),
        "HT" => loc!("fr", "HT"),
        "GP" => loc!("fr", "GP"),
        "MQ" => loc!("fr", "MQ"),
        "GF" => loc!("fr", "GF"),
        "BL" => loc!("fr", "BL"),
        "MF" => loc!("fr", "MF"),
        "PM" => loc!("fr", "PM"),
        "SR" => loc!("nl", "SR"),
        "AW" => loc!("nl", "AW"),
        "CW" => loc!("nl", "CW"),
        "SX" => loc!("nl", "SX"),
        "BQ" => loc!("nl", "BQ"),
        // --- Sub-Saharan Africa (French / Portuguese / Spanish / local) -----------------------
        "SN" => loc!("fr", "SN"),
        "CI" => loc!("fr", "CI"),
        "ML" => loc!("fr", "ML"),
        "BF" => loc!("fr", "BF"),
        "NE" => loc!("fr", "NE"),
        "TD" => loc!("fr", "TD"),
        "CM" => loc!("fr", "CM"),
        "GA" => loc!("fr", "GA"),
        "CG" => loc!("fr", "CG"),
        "CD" => loc!("fr", "CD"),
        "CF" => loc!("fr", "CF"),
        "BJ" => loc!("fr", "BJ"),
        "TG" => loc!("fr", "TG"),
        "GN" => loc!("fr", "GN"),
        "MG" => loc!("fr", "MG"),
        "BI" => loc!("fr", "BI"),
        "KM" => loc!("fr", "KM"),
        "DJ" => loc!("fr", "DJ"),
        "RE" => loc!("fr", "RE"),
        "YT" => loc!("fr", "YT"),
        "AO" => loc!("pt", "AO"),
        "MZ" => loc!("pt", "MZ"),
        "CV" => loc!("pt", "CV"),
        "GW" => loc!("pt", "GW"),
        "ST" => loc!("pt", "ST"),
        "GQ" => loc!("es", "GQ"),
        "TZ" => loc!("sw", "TZ"),
        "RW" => loc!("rw", "RW"),
        "ET" => loc!("am", "ET"),
        "ER" => loc!("ti", "ER"),
        "SO" => loc!("so", "SO"),
        // --- Pacific (French territories) -----------------------------------------------------
        "NC" => loc!("fr", "NC"),
        "PF" => loc!("fr", "PF"),
        "WF" => loc!("fr", "WF"),
        _ => ("en-US", "en-US,en"),
    }
}

/// Parsed SOCKS5 request from local Chrome client (`CMD=0x01 CONNECT` or `CMD=0x03 UDP ASSOCIATE`).
struct Socks5Request {
    cmd: u8,
    host: String,
    port: u16,
    raw_request: Vec<u8>,
}

/// Complete local SOCKS5 greeting & parse the client's CONNECT or UDP ASSOCIATE request.
/// Prefers no-auth (`0x00`), and seamlessly accepts RFC 1929 (`0x02`) if Chrome sends credentials.
async fn accept_local_socks5_request(client: &mut TcpStream) -> Result<Socks5Request> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("invalid socks5 version from local client");
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if methods.contains(&0) {
        client.write_all(&[5, 0]).await?;
    } else if methods.contains(&2) {
        client.write_all(&[5, 2]).await?;
        let mut auth_head = [0u8; 2];
        client.read_exact(&mut auth_head).await?;
        let mut u_buf = vec![0u8; auth_head[1] as usize];
        client.read_exact(&mut u_buf).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut p_buf = vec![0u8; plen[0] as usize];
        client.read_exact(&mut p_buf).await?;
        client.write_all(&[1, 0]).await?;
    } else {
        let _ = client.write_all(&[5, 0xFF]).await;
        bail!("no acceptable local socks5 auth method");
    }

    let mut req_head = [0u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 5 || (req_head[1] != 1 && req_head[1] != 3) {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        bail!("unsupported socks5 command {}", req_head[1]);
    }

    let mut raw = Vec::with_capacity(64);
    raw.extend_from_slice(&req_head);
    let (host, port) = match req_head[3] {
        1 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let p = u16::from_be_bytes([b[4], b[5]]);
            (ip.to_string(), p)
        }
        3 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let len = l[0] as usize;
            let mut b = vec![0u8; len + 2];
            client.read_exact(&mut b).await?;
            raw.push(l[0]);
            raw.extend_from_slice(&b);
            let domain = String::from_utf8_lossy(&b[..len]).into_owned();
            let p = u16::from_be_bytes([b[len], b[len + 1]]);
            (domain, p)
        }
        4 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            let mut segs = [0u8; 16];
            segs.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(segs);
            let p = u16::from_be_bytes([b[16], b[17]]);
            (ip.to_string(), p)
        }
        other => bail!("unsupported socks5 atyp {other}"),
    };

    Ok(Socks5Request {
        cmd: req_head[1],
        host,
        port,
        raw_request: raw,
    })
}

async fn socks5_upstream_handshake(
    upstream: &mut TcpStream,
    username: &str,
    password: &str,
) -> Result<()> {
    if username.is_empty() && password.is_empty() {
        upstream.write_all(&[5, 1, 0]).await?;
    } else {
        upstream.write_all(&[5, 2, 0, 2]).await?;
    }
    let mut u_resp = [0u8; 2];
    upstream.read_exact(&mut u_resp).await?;
    if u_resp[0] != 5 || u_resp[1] == 0xFF {
        bail!("upstream rejected auth methods");
    }
    if u_resp[1] == 2 {
        let ub = username.as_bytes();
        let pb = password.as_bytes();
        if ub.len() > 255 || pb.len() > 255 {
            bail!("SOCKS5 RFC 1929 username/password exceeds 255-byte protocol limit");
        }
        let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
        auth.push(1);
        auth.push(ub.len() as u8);
        auth.extend_from_slice(ub);
        auth.push(pb.len() as u8);
        auth.extend_from_slice(pb);
        upstream.write_all(&auth).await?;
        let mut a_resp = [0u8; 2];
        upstream.read_exact(&mut a_resp).await?;
        if a_resp[1] != 0 {
            bail!("upstream socks5 auth failed");
        }
    }
    Ok(())
}

async fn read_socks5_reply(upstream: &mut TcpStream) -> Result<(u8, String, u16, Vec<u8>)> {
    let mut rep_head = [0u8; 4];
    upstream.read_exact(&mut rep_head).await?;
    let mut rep_raw = Vec::with_capacity(32);
    rep_raw.extend_from_slice(&rep_head);
    let (host, port) = match rep_head[3] {
        1 => {
            let mut b = [0u8; 6];
            upstream.read_exact(&mut b).await?;
            rep_raw.extend_from_slice(&b);
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            (ip.to_string(), u16::from_be_bytes([b[4], b[5]]))
        }
        3 => {
            let mut l = [0u8; 1];
            upstream.read_exact(&mut l).await?;
            let len = l[0] as usize;
            let mut b = vec![0u8; len + 2];
            upstream.read_exact(&mut b).await?;
            rep_raw.push(l[0]);
            rep_raw.extend_from_slice(&b);
            let dom = String::from_utf8_lossy(&b[..len]).into_owned();
            (dom, u16::from_be_bytes([b[len], b[len + 1]]))
        }
        4 => {
            let mut b = [0u8; 18];
            upstream.read_exact(&mut b).await?;
            rep_raw.extend_from_slice(&b);
            let mut segs = [0u8; 16];
            segs.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(segs);
            (ip.to_string(), u16::from_be_bytes([b[16], b[17]]))
        }
        other => bail!("unsupported socks5 reply atyp {other}"),
    };
    Ok((rep_head[1], host, port, rep_raw))
}

/// ============================================================================
// Local relay hardening: same-user loopback peers, UDP ASSOCIATE limits & blackhole sink
// ============================================================================

/// Max concurrent *full* UDP ASSOCIATE relay sessions per relay. Each one holds a loopback UDP
/// socket, an upstream UDP socket, an upstream TCP control connection and two datagram buffers.
/// Sessions over the cap are answered with the relay's shared blackhole sink instead (never an
/// error reply, which would make Chromium WebRTC fall back to direct host UDP STUN).
const MAX_UDP_RELAY_SESSIONS_PER_RELAY: usize = 128;
/// Max concurrent full UDP ASSOCIATE relay sessions across every relay in the process (shared pool,
/// on top of each relay's reserved minimum below).
const MAX_UDP_RELAY_SESSIONS_GLOBAL: usize = 512;
/// Full UDP ASSOCIATE sessions every relay may always open, even when the shared global pool is
/// exhausted by other profiles (per-profile fairness: a few heavy pages in one profile can no longer
/// silently blackhole WebRTC / QUIC in every other running profile).
const UDP_RELAY_RESERVED_SESSIONS: usize = 16;
/// Minimum interval between two identical WARN lines of one relay (log-flood protection).
const RELAY_WARN_INTERVAL: Duration = Duration::from_secs(60);
/// A full UDP ASSOCIATE session with no datagram in either direction for this long is torn down.
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Budget for TCP connect + SOCKS5 auth + `CMD=0x03` reply from the upstream SOCKS5 server.
const UDP_UPSTREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(15);
/// Browser datagrams buffered while the upstream association is still being set up.
const UDP_PENDING_MAX_PACKETS: usize = 32;
const UDP_PENDING_MAX_BYTES: usize = 64 * 1024;
/// Per-session datagram buffers (WebRTC / QUIC datagrams are ~1.5 KB; larger ones are dropped).
const UDP_SESSION_BUF_BYTES: usize = 16 * 1024;
/// Max distinct rejected (foreign-owned) UDP sources remembered per session.
const UDP_MAX_REJECTED_SOURCES: usize = 64;

static GLOBAL_UDP_RELAY_SESSIONS: AtomicUsize = AtomicUsize::new(0);

fn try_increment_below(counter: &AtomicUsize, max: usize) -> bool {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Per-relay (plus process-wide) cap on concurrent full UDP ASSOCIATE relay sessions.
///
/// The first `reserved_per_relay` sessions of a relay never touch the shared `global` pool, so one
/// profile can never starve the others; sessions beyond that come from the shared pool.
struct UdpSessionLimiter {
    active: AtomicUsize,
    max_per_relay: usize,
    global: &'static AtomicUsize,
    max_global: usize,
    /// Sessions currently held on this relay's reserved (non-shared) slots.
    reserved_active: AtomicUsize,
    reserved_per_relay: usize,
}

/// Which cap refused a UDP ASSOCIATE session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpLimitHit {
    PerRelay,
    Global,
}

impl UdpSessionLimiter {
    #[cfg(test)]
    fn try_acquire(self: &Arc<Self>) -> Option<UdpSessionPermit> {
        self.try_acquire_detailed().ok()
    }

    fn try_acquire_detailed(self: &Arc<Self>) -> std::result::Result<UdpSessionPermit, UdpLimitHit> {
        if !try_increment_below(&self.active, self.max_per_relay) {
            return Err(UdpLimitHit::PerRelay);
        }
        if try_increment_below(&self.reserved_active, self.reserved_per_relay) {
            return Ok(UdpSessionPermit { limiter: self.clone(), shared: false });
        }
        if try_increment_below(self.global, self.max_global) {
            return Ok(UdpSessionPermit { limiter: self.clone(), shared: true });
        }
        self.active.fetch_sub(1, Ordering::AcqRel);
        Err(UdpLimitHit::Global)
    }

    #[cfg(test)]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

/// Releases one per-relay slot and its reserved or shared (global) slot when dropped.
struct UdpSessionPermit {
    limiter: Arc<UdpSessionLimiter>,
    shared: bool,
}

impl Drop for UdpSessionPermit {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
        if self.shared {
            self.limiter.global.fetch_sub(1, Ordering::AcqRel);
        } else {
            self.limiter.reserved_active.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// UDP ASSOCIATE limits of one relay (overridable in tests).
#[derive(Clone, Copy)]
struct UdpRelayLimits {
    max_per_relay: usize,
    max_global: usize,
    global: &'static AtomicUsize,
    idle_timeout: Duration,
    setup_timeout: Duration,
    reserved_per_relay: usize,
}

impl Default for UdpRelayLimits {
    fn default() -> Self {
        Self {
            max_per_relay: MAX_UDP_RELAY_SESSIONS_PER_RELAY,
            max_global: MAX_UDP_RELAY_SESSIONS_GLOBAL,
            global: &GLOBAL_UDP_RELAY_SESSIONS,
            idle_timeout: UDP_SESSION_IDLE_TIMEOUT,
            setup_timeout: UDP_UPSTREAM_SETUP_TIMEOUT,
            reserved_per_relay: UDP_RELAY_RESERVED_SESSIONS,
        }
    }
}

/// At most one log line per `interval` for one repetitive event; the number of suppressed repeats is
/// reported with the next line that gets through (a page or local process churning UDP ASSOCIATE
/// sessions, or a dead upstream, can no longer flood the engine log).
pub(crate) struct LogThrottle {
    /// Milliseconds since [`monotonic_ms`]'s epoch of the last emitted line (`u64::MAX` = never).
    last_ms: AtomicU64,
    suppressed: AtomicU64,
}

fn monotonic_ms() -> u64 {
    static T0: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    u64::try_from(T0.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX - 1)
}

impl LogThrottle {
    pub(crate) const fn new() -> Self {
        Self { last_ms: AtomicU64::new(u64::MAX), suppressed: AtomicU64::new(0) }
    }

    /// `Some(suppressed_since_last_line)` when a line may be emitted now, else `None` (counted).
    pub(crate) fn allow(&self, interval: Duration) -> Option<u64> {
        let now = monotonic_ms();
        let last = self.last_ms.load(Ordering::Acquire);
        let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(u64::MAX);
        if last != u64::MAX && now.saturating_sub(last) < interval_ms {
            self.suppressed.fetch_add(1, Ordering::AcqRel);
            return None;
        }
        if self
            .last_ms
            .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.suppressed.fetch_add(1, Ordering::AcqRel);
            return None;
        }
        Some(self.suppressed.swap(0, Ordering::AcqRel))
    }
}

/// Per-relay WARN throttles.
struct RelayLogThrottles {
    session_limit: LogThrottle,
    upstream_failure: LogThrottle,
    local_socket: LogThrottle,
    foreign_datagram: LogThrottle,
}

/// Shared UDP ASSOCIATE state of one relay: the loopback blackhole sink and the session limiter.
#[derive(Clone)]
struct UdpAssocCtx {
    sink_port: u16,
    limiter: Arc<UdpSessionLimiter>,
    idle_timeout: Duration,
    setup_timeout: Duration,
    logs: Arc<RelayLogThrottles>,
}

impl UdpAssocCtx {
    async fn start(shutdown: watch::Receiver<bool>, limits: UdpRelayLimits) -> Result<Self> {
        let sink_port = spawn_udp_blackhole_sink(shutdown).await?;
        Ok(Self {
            sink_port,
            limiter: Arc::new(UdpSessionLimiter {
                active: AtomicUsize::new(0),
                max_per_relay: limits.max_per_relay,
                global: limits.global,
                max_global: limits.max_global,
                reserved_active: AtomicUsize::new(0),
                reserved_per_relay: limits.reserved_per_relay,
            }),
            idle_timeout: limits.idle_timeout,
            setup_timeout: limits.setup_timeout,
            logs: Arc::new(RelayLogThrottles {
                session_limit: LogThrottle::new(),
                upstream_failure: LogThrottle::new(),
                local_socket: LogThrottle::new(),
                foreign_datagram: LogThrottle::new(),
            }),
        })
    }

    /// Throttled WARN for an upstream UDP association failure of this relay.
    fn warn_upstream_failure(&self, what: &str, err: Option<&dyn std::fmt::Display>) {
        if let Some(suppressed) = self.logs.upstream_failure.allow(RELAY_WARN_INTERVAL) {
            match err {
                Some(e) => tracing::warn!(
                    error = %e,
                    suppressed_since_last = suppressed,
                    "{what}; blackholing browser UDP for this session"
                ),
                None => tracing::warn!(
                    suppressed_since_last = suppressed,
                    "{what}; blackholing browser UDP for this session"
                ),
            }
        }
    }
}

/// Bind the relay's shared loopback UDP blackhole sink (one socket per relay, not per session)
/// and drain it until the relay stops. Every datagram is dropped: zero direct host UDP leak.
async fn spawn_udp_blackhole_sink(mut shutdown: watch::Receiver<bool>) -> Result<u16> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let port = sock.local_addr()?.port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                res = sock.recv_from(&mut buf) => {
                    // Intentionally drop the datagram. Keep the socket bound on errors so the
                    // browser never sees ICMP port-unreachable for the advertised relay port.
                    if let Err(e) = res {
                        if !is_transient_udp_err(&e) {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
    });
    Ok(port)
}

/// Same-user loopback peer check for every accepted relay client (fail closed). The relays
/// cannot use SOCKS authentication (Chroma / Junglefox can't do it), so this is what stops
/// other local users / sessions from borrowing the profile's proxy credentials or SSH tunnel.
async fn relay_client_allowed(client: &TcpStream, relay_kind: &'static str) -> bool {
    let (Ok(local), Ok(peer_addr)) = (client.local_addr(), client.peer_addr()) else {
        return false;
    };
    // Batched on one dedicated checker thread (a connect flood can neither spawn a blocking-pool
    // thread per connection nor delay the API / cookie jobs). A saturated checker only delays the
    // verdict (backpressure, then a bounded direct check); it never turns into a refusal.
    let owner = peer::loopback_peer_owner_async(local, peer_addr).await;
    if !owner.is_same_user() {
        static REJECTED_LOG: LogThrottle = LogThrottle::new();
        if let Some(suppressed) = REJECTED_LOG.allow(RELAY_WARN_INTERVAL) {
            let reason = if owner == peer::PeerOwner::OtherUser {
                "client process belongs to another OS user"
            } else {
                "client process could not be verified (connection already closed?)"
            };
            tracing::warn!(
                relay = relay_kind,
                client_port = peer_addr.port(),
                suppressed_since_last = suppressed,
                "refused local proxy relay connection: {reason}; a UDP ASSOCIATE from it only gets the blackhole sink"
            );
        }
    }
    owner.is_same_user()
}

/// Max concurrent UDP associations of refused (unverified) clients held open on the blackhole sink.
const MAX_REFUSED_CLIENT_BLACKHOLES: usize = 256;

/// A client that failed the same-user check never reaches the relay: no upstream connection, no
/// credentials, no tunnel. Its SOCKS5 handshake is still answered so a failed or inconclusive check
/// can never make the browser's own UDP ASSOCIATE fail (Chromium then sends WebRTC STUN directly,
/// leaking the real IP): UDP ASSOCIATE gets a success reply pointing at the relay's loopback
/// blackhole sink (which drops every datagram), anything else REP=0x02 "not allowed by ruleset".
async fn serve_refused_relay_client(mut client: TcpStream, sink_port: u16) {
    static HELD: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let Ok(Ok(req)) = timeout(Duration::from_secs(15), accept_local_socks5_request(&mut client)).await else {
        return;
    };
    if req.cmd == 3 {
        let held = HELD
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_REFUSED_CLIENT_BLACKHOLES)))
            .clone();
        // Bounded: a refused client cannot pin an unlimited number of control connections.
        let Ok(_slot) = held.try_acquire_owned() else {
            return;
        };
        let _ = serve_blackhole_udp_associate(client, sink_port).await;
    } else {
        let _ = client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    }
}

/// Accept errors never stop a relay (a single `WSAECONNRESET` / `EMFILE` used to kill the
/// listener for the rest of the browser session); back off briefly on resource errors.
async fn relay_accept_backoff(err: &std::io::Error, relay_kind: &'static str) {
    use std::io::ErrorKind;
    if !matches!(
        err.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
    ) {
        tracing::debug!(relay = relay_kind, error = %err, "local relay accept failed; retrying");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Shared accept loop of every local relay: verifies each loopback client (same OS user, fail
/// closed), then runs `handler` until it finishes or the relay is stopped (which also aborts
/// every active relayed connection). Refused clients are answered by [`serve_refused_relay_client`]
/// (UDP ASSOCIATE -> the relay's blackhole `sink_port`), never by a bare close.
async fn run_relay_accept_loop<H, Fut>(
    listener: TcpListener,
    mut rx: watch::Receiver<bool>,
    relay_kind: &'static str,
    sink_port: u16,
    handler: Arc<H>,
) where
    H: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    loop {
        if *rx.borrow() {
            break;
        }
        tokio::select! {
            changed = rx.changed() => {
                if changed.is_err() || *rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let client = match accepted {
                    Ok((client, _)) => client,
                    Err(err) => {
                        relay_accept_backoff(&err, relay_kind).await;
                        continue;
                    }
                };
                let mut conn_rx = rx.clone();
                let h = handler.clone();
                tokio::spawn(async move {
                    if *conn_rx.borrow() {
                        return;
                    }
                    tokio::select! {
                        _ = conn_rx.changed() => {}
                        _ = async move {
                            if relay_client_allowed(&client, relay_kind).await {
                                h(client).await;
                            } else {
                                serve_refused_relay_client(client, sink_port).await;
                            }
                        } => {}
                    }
                });
            }
        }
    }
}

/// Keep a UDP ASSOCIATE control connection open until the client closes it (RFC 1928: the
/// association lives exactly as long as its TCP control connection).
async fn hold_udp_control_until_closed(client: &mut TcpStream) {
    let mut b = [0u8; 64];
    loop {
        match client.read(&mut b).await {
            Ok(n) if n > 0 => continue,
            _ => break,
        }
    }
}

/// Answer a UDP ASSOCIATE with a *success* reply pointing at the relay's shared loopback
/// blackhole sink, then hold the control connection until the browser closes it.
/// Used whenever real UDP relaying is impossible or disallowed (TCP-only upstream, upstream
/// failure, session cap, ...) so Chrome/WebRTC NEVER falls back to direct host UDP STUN.
async fn serve_blackhole_udp_associate(mut client: TcpStream, sink_port: u16) -> Result<()> {
    let mut local_rep = [5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0];
    local_rep[8..10].copy_from_slice(&sink_port.to_be_bytes());
    client.write_all(&local_rep).await?;
    hold_udp_control_until_closed(&mut client).await;
    Ok(())
}

/// Standalone local SOCKS5 UDP-ASSOCIATE blackhole sink used when a profile is proxied over
/// a direct (non-relayed) TCP-only proxy (e.g. no-auth HTTP/HTTPS, TCP-only no-auth SOCKS5,
/// or `webrtcSocks5Udp=false`). Captures 100% of Chroma's WebRTC UDP STUN traffic on loopback
/// (`0` direct host UDP packets) while preserving Chroma's rewritten public IP in SDP.
pub async fn start_webrtc_udp_blackhole_relay() -> Result<ProxyTunnelHandle> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let (tx, rx) = watch::channel(false);
    let sink_port = spawn_udp_blackhole_sink(rx.clone()).await?;

    let handler = Arc::new(move |mut client: TcpStream| async move {
        let Ok(Ok(req)) = timeout(
            Duration::from_secs(15),
            accept_local_socks5_request(&mut client),
        )
        .await
        else {
            return;
        };
        if req.cmd == 3 {
            let _ = serve_blackhole_udp_associate(client, sink_port).await;
        } else {
            let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
    });
    tokio::spawn(run_relay_accept_loop(listener, rx, "webrtc-udp-blackhole", sink_port, handler));

    Ok(ProxyTunnelHandle {
        local_port,
        shutdown_tx: Some(tx),
    })
}

/// Validate RFC 1928 §7 SOCKS5 UDP request datagram framing (`RSV=0,0`, `FRAG=0`, valid `ATYP` & length).
fn is_valid_socks5_udp_datagram(pkt: &[u8]) -> bool {
    if pkt.len() < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return false;
    }
    match pkt[3] {
        1 => pkt.len() >= 10, // 4 hdr + 4 IPv4 + 2 port
        3 => {
            let dom_len = pkt[4] as usize;
            dom_len > 0 && pkt.len() >= 7 + dom_len
        }
        4 => pkt.len() >= 22, // 4 hdr + 16 IPv6 + 2 port
        _ => false,
    }
}

/// Probe whether an upstream SOCKS5 proxy actually supports RFC 1928 `CMD=0x03 UDP ASSOCIATE`.
/// Returns `true` ONLY if upstream replies `REP=0x00` with a non-zero UDP relay port and literal IP
/// (refusing `ATYP=0x03` domain replies that would trigger local DNS resolution).
pub async fn probe_socks5_udp_support(
    upstream_host: &str,
    upstream_port: u16,
    username: &str,
    password: &str,
    timeout_secs: u64,
) -> bool {
    let dur = Duration::from_secs(timeout_secs.max(1));
    let clean = strip_host_brackets(upstream_host);
    let fut = async {
        let mut upstream = TcpStream::connect((clean, upstream_port)).await?;
        socks5_upstream_handshake(&mut upstream, username, password).await?;
        upstream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let (rep_code, bnd_host, bnd_port, rep_raw) = read_socks5_reply(&mut upstream).await?;
        let is_literal_ip = rep_raw.get(3).copied() != Some(3)
            && strip_host_brackets(&bnd_host).parse::<IpAddr>().is_ok();
        Ok::<bool, anyhow::Error>(rep_code == 0 && bnd_port != 0 && is_literal_ip)
    };
    matches!(timeout(dur, fut).await, Ok(Ok(true)))
}

/// Upstream proxy endpoint + credentials shared by every connection of one relay.
struct RelayUpstream {
    host: String,
    port: u16,
    username: String,
    password: String,
}

/// 1. Pure-Rust local no-auth SOCKS5 -> upstream SOCKS5 relay (TCP CONNECT + UDP ASSOCIATE).
pub async fn start_native_socks5_relay(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
) -> Result<ProxyTunnelHandle> {
    start_native_socks5_relay_with_udp(upstream_host, upstream_port, username, password, true).await
}

/// 1b. Pure-Rust local no-auth SOCKS5 -> upstream SOCKS5 relay with configurable UDP ASSOCIATE mode.
/// When `allow_udp` is `false`, or the upstream association cannot be used for ANY reason
/// (refused, auth failure, unreachable, timeout, domain BND, local socket error, session cap,
/// upstream dying mid-session), UDP ASSOCIATE is blackholed locally rather than answered with an
/// error, so WebRTC never silently falls back to direct host UDP STUN.
pub async fn start_native_socks5_relay_with_udp(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
    allow_udp: bool,
) -> Result<ProxyTunnelHandle> {
    let (handle, _) = start_native_socks5_relay_ctx(
        upstream_host,
        upstream_port,
        username,
        password,
        allow_udp,
        UdpRelayLimits::default(),
    )
    .await?;
    Ok(handle)
}

/// Starts the SOCKS5 relay and also returns its UDP ASSOCIATE context (sink port / limiter).
async fn start_native_socks5_relay_ctx(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
    allow_udp: bool,
    limits: UdpRelayLimits,
) -> Result<(ProxyTunnelHandle, UdpAssocCtx)> {
    validate_host_str(&upstream_host)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let (tx, rx) = watch::channel(false);
    let udp = UdpAssocCtx::start(rx.clone(), limits).await?;
    let upstream = Arc::new(RelayUpstream {
        host: upstream_host,
        port: upstream_port,
        username,
        password,
    });

    let udp_c = udp.clone();
    let handler = Arc::new(move |client: TcpStream| {
        let up = upstream.clone();
        let udp = udp_c.clone();
        async move {
            let _ = handle_socks5_upstream(
                client,
                &up.host,
                up.port,
                &up.username,
                &up.password,
                allow_udp,
                &udp,
            )
            .await;
        }
    });
    tokio::spawn(run_relay_accept_loop(listener, rx, "socks5", udp.sink_port, handler));

    Ok((
        ProxyTunnelHandle {
            local_port,
            shutdown_tx: Some(tx),
        },
        udp,
    ))
}

async fn handle_socks5_upstream(
    mut client: TcpStream,
    upstream_host: &str,
    upstream_port: u16,
    username: &str,
    password: &str,
    allow_udp: bool,
    udp: &UdpAssocCtx,
) -> Result<()> {
    let req = timeout(Duration::from_secs(15), accept_local_socks5_request(&mut client))
        .await
        .context("local socks5 handshake timeout")??;

    if req.cmd == 3 {
        // A client-supplied `ATYP=0x03` DST is only a hint of the client's own UDP source and is
        // never resolved: blackhole such associations (and every association when UDP relaying
        // is disabled) instead of replying with an error that triggers direct-UDP fallback.
        if !allow_udp || req.raw_request.get(3).copied() == Some(3) {
            return serve_blackhole_udp_associate(client, udp.sink_port).await;
        }
        return handle_socks5_udp_associate(
            client,
            &req,
            upstream_host,
            upstream_port,
            username,
            password,
            udp,
        )
        .await;
    }

    let clean_host = strip_host_brackets(upstream_host);
    let mut upstream = timeout(
        Duration::from_secs(10),
        TcpStream::connect((clean_host, upstream_port)),
    )
    .await
    .context("upstream socks5 connect timeout")??;

    if let Err(err) = timeout(
        Duration::from_secs(15),
        socks5_upstream_handshake(&mut upstream, username, password),
    )
    .await
    .context("upstream socks5 handshake timeout")
    .and_then(|r| r)
    {
        let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(err);
    }

    // Standard TCP CONNECT: forward raw_request verbatim (preserves ATYP=0x03 remote domain, 0 local DNS!)
    upstream.write_all(&req.raw_request).await?;
    let (rep_code, _, _, rep_raw) =
        timeout(Duration::from_secs(15), read_socks5_reply(&mut upstream))
            .await
            .context("upstream socks5 CONNECT reply timeout")??;
    client.write_all(&rep_raw).await?;
    if rep_code != 0 {
        return Ok(());
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// `true` for globally routable unicast addresses (not loopback / private / link-local /
/// CGNAT / ULA / multicast / broadcast / documentation / unspecified / reserved).
fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match peer::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xC0) == 64))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8))
        }
    }
}

/// Choose where the browser's SOCKS5-framed datagrams are sent for an upstream UDP ASSOCIATE
/// reply `BND.ADDR:BND.PORT` (`upstream_ip` = IP of the upstream SOCKS5 TCP connection):
/// - `0.0.0.0` / `::` (RFC 1928 practice) => the upstream server's IP;
/// - multicast / broadcast => the upstream server's IP;
/// - loopback while the upstream itself is not on loopback => the upstream server's IP
///   (browser UDP is never sent to a local port chosen by a remote server);
/// - non-public (private / link-local / CGNAT / ...) while the upstream is public => the upstream
///   server's IP (NAT'd Dante / 3proxy deployments advertise their internal interface);
/// - otherwise the advertised `BND.ADDR` (e.g. a LAN proxy advertising another LAN IP).
fn select_udp_relay_target(bnd_ip: IpAddr, bnd_port: u16, upstream_ip: IpAddr) -> SocketAddr {
    let bnd = peer::canonical_ip(bnd_ip);
    let up = peer::canonical_ip(upstream_ip);
    let use_upstream = bnd.is_unspecified()
        || bnd.is_multicast()
        || matches!(bnd, IpAddr::V4(v4) if v4.is_broadcast())
        || (bnd.is_loopback() && !up.is_loopback())
        || (!is_public_unicast_ip(bnd) && is_public_unicast_ip(up));
    SocketAddr::new(if use_upstream { up } else { bnd }, bnd_port)
}

/// Connect + authenticate to the upstream SOCKS5 server, request `CMD=0x03` and prepare a
/// connected UDP socket towards its relay address. Any failure is returned as `Err`; the caller
/// turns it into a local blackhole (never an error reply to the browser).
async fn establish_upstream_udp_association(
    upstream_host: &str,
    upstream_port: u16,
    username: &str,
    password: &str,
) -> Result<(TcpStream, UdpSocket)> {
    let clean_host = strip_host_brackets(upstream_host);
    let mut upstream = timeout(
        Duration::from_secs(10),
        TcpStream::connect((clean_host, upstream_port)),
    )
    .await
    .context("upstream socks5 connect timeout")??;
    socks5_upstream_handshake(&mut upstream, username, password).await?;
    upstream.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let (rep_code, bnd_host, bnd_port, rep_raw) = read_socks5_reply(&mut upstream).await?;
    if rep_code != 0 || bnd_port == 0 {
        bail!("upstream SOCKS5 refused UDP ASSOCIATE (REP={rep_code}, port={bnd_port})");
    }
    // Refuse ATYP=0x03 domain replies on UDP ASSOCIATE so we NEVER perform local host DNS resolution!
    if rep_raw.get(3).copied() == Some(3) {
        bail!("upstream UDP ASSOCIATE returned a domain relay address (ATYP=0x03)");
    }
    let bnd_ip: IpAddr = strip_host_brackets(&bnd_host)
        .parse()
        .map_err(|_| anyhow!("upstream UDP ASSOCIATE returned a non-IP relay address"))?;
    let upstream_ip = upstream.peer_addr()?.ip();
    let target = select_udp_relay_target(bnd_ip, bnd_port, upstream_ip);
    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let upstream_udp = UdpSocket::bind(bind_addr).await?;
    upstream_udp.connect(target).await?;
    Ok((upstream, upstream_udp))
}

/// Full RFC 1928 UDP ASSOCIATE relay (WebRTC / QUIC over SOCKS5 UDP).
///
/// Fail-closed design: the browser ALWAYS gets a success reply backed by a loopback UDP socket
/// (a dedicated one, or the relay's shared blackhole sink when the session cap is reached).
/// The upstream association is established in the background; datagrams are buffered until it
/// is ready. If it fails for any reason (connect / auth / timeout / `REP!=0` / domain `BND` /
/// local socket errors) or dies mid-session, the session keeps answering the browser and
/// silently drops its datagrams, so Chromium never falls back to direct host UDP STUN.
/// The session ends when the browser closes the control connection, after
/// [`UDP_SESSION_IDLE_TIMEOUT`] without datagrams, or when the relay stops.
async fn handle_socks5_udp_associate(
    mut client: TcpStream,
    req: &Socks5Request,
    upstream_host: &str,
    upstream_port: u16,
    username: &str,
    password: &str,
    ctx: &UdpAssocCtx,
) -> Result<()> {
    let permit = match ctx.limiter.try_acquire_detailed() {
        Ok(p) => p,
        Err(hit) => {
            // Fail closed (blackhole, never an error reply), but say which cap was hit, once per interval.
            if let Some(suppressed) = ctx.logs.session_limit.allow(RELAY_WARN_INTERVAL) {
                match hit {
                    UdpLimitHit::PerRelay => tracing::warn!(
                        limit = ctx.limiter.max_per_relay,
                        suppressed_since_last = suppressed,
                        "SOCKS5 UDP ASSOCIATE per-profile session limit reached; extra sessions of this profile use the local blackhole sink (WebRTC/QUIC UDP of those sessions is dropped)"
                    ),
                    UdpLimitHit::Global => tracing::warn!(
                        limit = ctx.limiter.max_global,
                        reserved_per_profile = ctx.limiter.reserved_per_relay,
                        suppressed_since_last = suppressed,
                        "SOCKS5 UDP ASSOCIATE process-wide shared session pool exhausted by running profiles; this profile is limited to its reserved sessions and further ones use the local blackhole sink"
                    ),
                }
            }
            return serve_blackhole_udp_associate(client, ctx.sink_port).await;
        }
    };
    let local_udp = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(err) => {
            if let Some(suppressed) = ctx.logs.local_socket.allow(RELAY_WARN_INTERVAL) {
                tracing::warn!(error = %err, suppressed_since_last = suppressed, "cannot bind loopback UDP relay socket; answering with the local blackhole sink");
            }
            drop(permit);
            return serve_blackhole_udp_associate(client, ctx.sink_port).await;
        }
    };
    let local_udp_port = match local_udp.local_addr() {
        Ok(a) => a.port(),
        Err(_) => {
            drop(local_udp);
            drop(permit);
            return serve_blackhole_udp_associate(client, ctx.sink_port).await;
        }
    };
    // Only datagrams from the control client's IP are accepted on the relay socket.
    let control_ip = client.peer_addr().ok().map(|a| peer::canonical_ip(a.ip()));

    let mut local_rep = [5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0];
    local_rep[8..10].copy_from_slice(&local_udp_port.to_be_bytes());
    client.write_all(&local_rep).await?;

    let mut setup = Some(Box::pin(timeout(
        ctx.setup_timeout,
        establish_upstream_udp_association(upstream_host, upstream_port, username, password),
    )));
    let mut up_tcp: Option<TcpStream> = None;
    let mut up_udp: Option<UdpSocket> = None;
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
    let mut pending_bytes = 0usize;
    let mut rejected_srcs: HashSet<SocketAddr> = HashSet::new();
    let mut local_broken = false;
    let mut last_activity = Instant::now();
    let mut c_buf = vec![0u8; UDP_SESSION_BUF_BYTES];
    let mut u_buf = vec![0u8; UDP_SESSION_BUF_BYTES];
    let mut tcp_c_buf = [0u8; 64];
    let mut tcp_u_buf = [0u8; 64];
    // Pre-pin if the client explicitly supplied a concrete loopback UDP port in CMD=0x03,
    // otherwise permanently pin on the FIRST valid SOCKS5-framed UDP datagram from a socket
    // owned by the current user (preventing loopback UDP reply hijacking / relay theft).
    let mut pinned_client_udp: Option<SocketAddr> = if req.port != 0 {
        req.host
            .parse::<IpAddr>()
            .ok()
            .filter(|ip| ip.is_loopback())
            .map(|ip| SocketAddr::new(ip, req.port))
    } else {
        None
    };

    loop {
        let idle_deadline = tokio::time::Instant::from_std(last_activity + ctx.idle_timeout);
        tokio::select! {
            res = async {
                match setup.as_mut() {
                    Some(f) => f.await,
                    None => std::future::pending().await,
                }
            } => {
                setup = None;
                match res {
                    Ok(Ok((tcp, udp))) => {
                        while let Some(pkt) = pending.pop_front() {
                            let _ = udp.send(&pkt).await;
                        }
                        pending_bytes = 0;
                        up_tcp = Some(tcp);
                        up_udp = Some(udp);
                    }
                    Ok(Err(err)) => {
                        ctx.warn_upstream_failure("upstream SOCKS5 UDP ASSOCIATE failed", Some(&err as &dyn std::fmt::Display));
                        pending.clear();
                        pending_bytes = 0;
                    }
                    Err(_) => {
                        ctx.warn_upstream_failure("upstream SOCKS5 UDP ASSOCIATE timed out", None);
                        pending.clear();
                        pending_bytes = 0;
                    }
                }
            }
            res = local_udp.recv_from(&mut c_buf) => {
                match res {
                    Ok((n, src)) if n > 0 => {
                        if !is_valid_socks5_udp_datagram(&c_buf[..n]) {
                            continue;
                        }
                        if control_ip.is_some_and(|ip| peer::canonical_ip(src.ip()) != ip) {
                            continue;
                        }
                        match pinned_client_udp {
                            Some(pinned) if pinned != src => continue,
                            Some(_) => {}
                            None => {
                                if rejected_srcs.contains(&src) {
                                    continue;
                                }
                                // Once the per-session list of rejected sources is full, unknown sources
                                // are dropped without another owner lookup (bounded work per session).
                                if rejected_srcs.len() >= UDP_MAX_REJECTED_SOURCES {
                                    continue;
                                }
                                let owner = peer::loopback_udp_peer_owner_async(src).await;
                                if !owner.is_same_user() {
                                    rejected_srcs.insert(src);
                                    if owner == peer::PeerOwner::OtherUser {
                                        if let Some(suppressed) = ctx.logs.foreign_datagram.allow(RELAY_WARN_INTERVAL) {
                                            tracing::warn!(
                                                src_port = src.port(),
                                                suppressed_since_last = suppressed,
                                                "dropping SOCKS5 UDP datagram from a loopback socket owned by another OS user"
                                            );
                                        }
                                    } else {
                                        // No owner row: typically the browser's last datagram, which arrives after
                                        // its socket was closed (normal at browser shutdown). Dropped, not an attack.
                                        tracing::debug!(
                                            src_port = src.port(),
                                            "dropping SOCKS5 UDP datagram whose source socket has no verifiable owner (already closed?)"
                                        );
                                    }
                                    continue;
                                }
                                pinned_client_udp = Some(src);
                            }
                        }
                        last_activity = Instant::now();
                        if let Some(u) = up_udp.as_ref() {
                            let _ = u.send(&c_buf[..n]).await;
                        } else if setup.is_some()
                            && pending.len() < UDP_PENDING_MAX_PACKETS
                            && pending_bytes + n <= UDP_PENDING_MAX_BYTES
                        {
                            pending_bytes += n;
                            pending.push_back(c_buf[..n].to_vec());
                        }
                        // else: upstream association failed / died => blackhole (drop).
                    }
                    Ok(_) => continue,
                    Err(e) if is_transient_udp_err(&e) => continue,
                    Err(_) => {
                        local_broken = true;
                        break;
                    }
                }
            }
            res = async {
                match up_udp.as_ref() {
                    Some(u) => u.recv(&mut u_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                match res {
                    Ok(n) if n > 0 => {
                        last_activity = Instant::now();
                        if let Some(dst) = pinned_client_udp {
                            let _ = local_udp.send_to(&u_buf[..n], dst).await;
                        }
                    }
                    Ok(_) => {}
                    Err(e) if is_transient_udp_err(&e) => {}
                    Err(err) => {
                        ctx.warn_upstream_failure("upstream SOCKS5 UDP relay socket failed (rest of the session)", Some(&err as &dyn std::fmt::Display));
                        up_udp = None;
                        up_tcp = None;
                    }
                }
            }
            res = async {
                match up_tcp.as_mut() {
                    Some(t) => t.read(&mut tcp_u_buf).await,
                    None => std::future::pending().await,
                }
            } => {
                if !matches!(res, Ok(n) if n > 0) {
                    ctx.warn_upstream_failure("upstream SOCKS5 UDP association closed (rest of the session)", None);
                    up_tcp = None;
                    up_udp = None;
                }
            }
            res = client.read(&mut tcp_c_buf) => {
                if !matches!(res, Ok(n) if n > 0) {
                    break;
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!("SOCKS5 UDP ASSOCIATE session idle; tearing it down");
                break;
            }
        }
    }

    drop(setup);
    drop(up_tcp);
    drop(up_udp);
    if local_broken {
        // The loopback relay socket failed: keep the browser's control connection open (as a
        // pure blackhole) rather than closing it, so the browser does not fall back to direct UDP.
        drop(local_udp);
        let _ = timeout(ctx.idle_timeout, hold_udp_control_until_closed(&mut client)).await;
    }
    drop(permit);
    Ok(())
}

/// 2. Pure-Rust local no-auth SOCKS5 -> upstream HTTP CONNECT proxy relay (plain TCP).
pub async fn start_native_http_relay(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
) -> Result<ProxyTunnelHandle> {
    start_native_http_relay_with_tls(upstream_host, upstream_port, username, password, false).await
}

/// 2b. Pure-Rust local no-auth SOCKS5 -> upstream HTTPS CONNECT proxy relay (real TLS via `tokio-rustls`).
pub async fn start_native_https_relay(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
) -> Result<ProxyTunnelHandle> {
    start_native_http_relay_with_tls(upstream_host, upstream_port, username, password, true).await
}

async fn start_native_http_relay_with_tls(
    upstream_host: String,
    upstream_port: u16,
    username: String,
    password: String,
    use_tls: bool,
) -> Result<ProxyTunnelHandle> {
    validate_host_str(&upstream_host)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let (tx, rx) = watch::channel(false);
    let sink_port = spawn_udp_blackhole_sink(rx.clone()).await?;
    let upstream = Arc::new(RelayUpstream {
        host: upstream_host,
        port: upstream_port,
        username,
        password,
    });

    let handler = Arc::new(move |client: TcpStream| {
        let up = upstream.clone();
        async move {
            let _ = handle_http_upstream(
                client,
                &up.host,
                up.port,
                &up.username,
                &up.password,
                use_tls,
                sink_port,
            )
            .await;
        }
    });
    let kind = if use_tls { "https" } else { "http" };
    tokio::spawn(run_relay_accept_loop(listener, rx, kind, sink_port, handler));

    Ok(ProxyTunnelHandle {
        local_port,
        shutdown_tx: Some(tx),
    })
}

// Fast prefix check so a TLS ClientHello (`0x16 0x03 ...`) or other binary protocol on a
/// 403-rejected non-443 port fails immediately instead of stalling 15s waiting for `\r\n\r\n`.
fn looks_like_http_method_prefix(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if buf.is_empty() {
        return true;
    }
    METHODS.iter().any(|m| {
        if buf.len() < m.len() {
            m.starts_with(buf)
        } else {
            buf.starts_with(m)
        }
    })
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Strictly parse an HTTP/1.1 header field line per RFC 9112 §5.1:
/// rejects obs-fold (leading SP/HTAB), whitespace before `:`, bare CR/LF, and non-token field names.
fn parse_strict_http_header_line(line: &str) -> Option<(&str, &str)> {
    if line.is_empty()
        || line.starts_with(' ')
        || line.starts_with('\t')
        || line.contains('\r')
        || line.contains('\n')
    {
        return None;
    }
    let (name, val) = line.split_once(':')?;
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return None;
    }
    if val.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t') || b == 0x7F) {
        return None;
    }
    Some((name, val))
}

fn header_has_any_transfer_encoding(head_raw: &str) -> bool {
    for line in head_raw.split("\r\n").skip(1) {
        if let Some((name, _)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                return true;
            }
        }
    }
    false
}

/// Strictly validate `Transfer-Encoding` headers on HTTP requests per RFC 9112 §6.3:
/// - Returns `Ok(false)` when no `Transfer-Encoding` header is present.
/// - Returns `Ok(true)` ONLY when `chunked` appears ONCE and is the FINAL transfer-coding.
/// - Returns `Err(...)` for duplicate `chunked`, non-final `chunked` (e.g. `chunked, gzip`),
///   malformed header names (`Transfer-Encoding : chunked`), or non-chunked TE.
fn header_validate_request_te(head_raw: &str) -> Result<bool> {
    let mut codings: Vec<String> = Vec::new();
    for line in head_raw.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = parse_strict_http_header_line(line) else {
            bail!("malformed HTTP header line");
        };
        if name.eq_ignore_ascii_case("transfer-encoding") {
            let mut saw_any = false;
            for tok in val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if t.is_empty() {
                    bail!("empty Transfer-Encoding token");
                }
                codings.push(t);
                saw_any = true;
            }
            if !saw_any {
                bail!("empty Transfer-Encoding header");
            }
        }
    }
    if codings.is_empty() {
        return Ok(false);
    }
    let chunked_count = codings.iter().filter(|c| c.as_str() == "chunked").count();
    if chunked_count != 1 || codings.last().map(String::as_str) != Some("chunked") {
        bail!("Transfer-Encoding must end with a single final 'chunked' coding");
    }
    Ok(true)
}

fn header_has_expect_100(head_raw: &str) -> bool {
    for line in head_raw.split("\r\n").skip(1) {
        if let Some((name, val)) = parse_strict_http_header_line(line) {
            if name.eq_ignore_ascii_case("expect")
                && val.trim().eq_ignore_ascii_case("100-continue")
            {
                return true;
            }
        }
    }
    false
}

/// Rewrite a plain HTTP/1.x request head from origin-form (`GET /path HTTP/1.1`) to proxy
/// absolute-URI form (`GET http://host/path HTTP/1.1`) for standard HTTP proxies (e.g. Squid
/// when `CONNECT host:80` is denied with `403 Forbidden`).
/// Strictly enforces RFC 9112 §5.1 & §6.3: rejects obs-fold, whitespace-before-colon,
/// CL+TE smuggling, conflicting Content-Length, non-final/non-chunked Transfer-Encoding,
/// duplicate Host headers, absolute-URI target-host mismatch, or bare CR/LF characters.
fn rewrite_plain_http_for_proxy(
    raw_head: &[u8],
    target_host: &str,
    target_port: u16,
    auth_hdr: &str,
) -> Option<Vec<u8>> {
    let head_str = std::str::from_utf8(raw_head).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    if req_line.contains('\r') || req_line.contains('\n') {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let valid_method = matches!(
        method,
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    );
    if !valid_method || !version.starts_with("HTTP/") {
        return None;
    }

    // RFC 9112 §5.1 & §6.3: validate all header field lines strictly and reject CL+TE / malformed TE/CL
    let has_chunked_te = header_validate_request_te(head_str).ok()?;
    let cl_parsed = header_content_length_strict(head_str).ok()?;
    if has_chunked_te && cl_parsed.is_some() {
        return None;
    }

    let clean_target = strip_host_brackets(target_host);
    let host_hdr = format_http_host_hdr(target_host, target_port, false);
    let abs_uri = if uri.starts_with("http://") || uri.starts_with("https://") {
        let (is_https, u_host, u_port, _u_path) = parse_http_url(uri).ok()?;
        // Block proxy target-host confusion / SSRF: absolute URI MUST match SOCKS5 CONNECT target!
        if is_https || !u_host.eq_ignore_ascii_case(clean_target) || u_port != target_port {
            return None;
        }
        uri.to_string()
    } else if uri.starts_with('/') {
        format!("http://{host_hdr}{uri}")
    } else {
        return None;
    };

    // Collect any extra hop-by-hop header names declared via `Connection: ...`
    let mut parsed_headers: Vec<(&str, &str)> = Vec::new();
    let mut hop_by_hop: Vec<String> = Vec::new();
    let mut host_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, val) = parse_strict_http_header_line(line)?;
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            if host_count > 1 {
                return None;
            }
        }
        if name.eq_ignore_ascii_case("connection") {
            for tok in val.split(',') {
                let t = tok.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    hop_by_hop.push(t);
                }
            }
        }
        parsed_headers.push((name, val));
    }

    let mut out = format!("{method} {abs_uri} {version}\r\n");
    for (name, val) in parsed_headers {
        let low = name.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive"
        ) || (low != "host"
            && low != "content-length"
            && low != "transfer-encoding"
            && hop_by_hop.iter().any(|h| h == &low))
        {
            continue;
        }
        out.push_str(name);
        out.push(':');
        out.push_str(val);
        out.push_str("\r\n");
    }
    if host_count == 0 {
        out.push_str(&format!("Host: {host_hdr}\r\n"));
    }
    if !auth_hdr.is_empty() {
        out.push_str(auth_hdr);
    }
    out.push_str("Proxy-Connection: close\r\nConnection: close\r\n\r\n");
    Some(out.into_bytes())
}

/// Rewrite an HTTP/1.x response head to force `Connection: close` so the client never reuses
/// a single-shot 403-fallback socket for subsequent unrewritten origin-form HTTP requests.
fn rewrite_response_head_force_close(raw_head: &[u8]) -> (Option<u16>, Vec<u8>) {
    let head_str = String::from_utf8_lossy(raw_head);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP/1.1 502 Bad Gateway");
    let status_code = parse_http_status_code(status_line);
    let mut out = format!("{status_line}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("connection:") || lower.starts_with("proxy-connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    (status_code, out.into_bytes())
}

/// Forward a single chunked HTTP body stream from `src` to `dst`, stopping right after the
/// terminating `0\r\n...trailer...\r\n` chunk without reading/forwarding any subsequent keep-alive request.
async fn forward_chunked_stream<R, W>(src: &mut R, dst: &mut W, initial: &[u8]) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = initial.to_vec();
    let mut tmp = [0u8; 8192];
    loop {
        // Parse chunk size line (`<hex>[;ext]\r\n`)
        let rn = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 8192 {
                bail!("oversized chunk header line");
            }
            let n = src.read(&mut tmp).await?;
            if n == 0 {
                if !buf.is_empty() {
                    dst.write_all(&buf).await?;
                }
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let len_str = std::str::from_utf8(&buf[..rn]).context("invalid UTF-8 in chunk size")?;
        let hex_tok = len_str.split(';').next().unwrap_or("").trim();
        if hex_tok.is_empty() || !hex_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid hex chunk size: {hex_tok}");
        }
        let size = usize::from_str_radix(hex_tok, 16).context("invalid hex chunk size")?;
        dst.write_all(&buf[..rn + 2]).await?;
        buf.drain(..rn + 2);

        if size == 0 {
            // Read optional trailer headers terminated by `\r\n` (empty line if no trailers)
            loop {
                if buf.starts_with(b"\r\n") {
                    dst.write_all(b"\r\n").await?;
                    return Ok(());
                }
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    dst.write_all(&buf[..end + 4]).await?;
                    return Ok(());
                }
                if buf.len() > 32 * 1024 {
                    bail!("oversized chunk trailers");
                }
                let n = src.read(&mut tmp).await?;
                if n == 0 {
                    if !buf.is_empty() {
                        dst.write_all(&buf).await?;
                    }
                    return Ok(());
                }
                buf.extend_from_slice(&tmp[..n]);
            }
        }

        let mut remaining = size
            .checked_add(2)
            .ok_or_else(|| anyhow!("chunk size overflow"))?;
        if !buf.is_empty() {
            let take = buf.len().min(remaining);
            dst.write_all(&buf[..take]).await?;
            buf.drain(..take);
            remaining -= take;
        }
        while remaining > 0 {
            let want = tmp.len().min(remaining);
            let n = src.read(&mut tmp[..want]).await?;
            if n == 0 {
                return Ok(());
            }
            dst.write_all(&tmp[..n]).await?;
            remaining -= n;
        }
    }
}

/// Forward exactly `len` bytes from `initial` then `src` into `dst`.
async fn forward_exact_bytes<R, W>(src: &mut R, dst: &mut W, initial: &[u8], mut len: usize) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !initial.is_empty() && len > 0 {
        let take = initial.len().min(len);
        dst.write_all(&initial[..take]).await?;
        len -= take;
    }
    let mut tmp = [0u8; 8192];
    while len > 0 {
        let want = tmp.len().min(len);
        let n = src.read(&mut tmp[..want]).await?;
        if n == 0 {
            break;
        }
        dst.write_all(&tmp[..n]).await?;
        len -= n;
    }
    Ok(())
}

async fn read_next_http_head_from_buf(
    upstream: &mut BoxedStream,
    resp_buf: &mut Vec<u8>,
    wait: Duration,
) -> Result<Option<usize>> {
    if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Ok(Some(pos));
    }
    let mut tmp = [0u8; 4096];
    timeout(wait, async {
        while resp_buf.len() < 65536 {
            let n = upstream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<Option<usize>, anyhow::Error>(None);
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos));
            }
        }
        Ok(None)
    })
    .await
    .context("upstream plain HTTP response head timeout")?
}

/// Perform a single-request/single-response HTTP exchange over a 403-rejected HTTP proxy:
/// enforces RFC 9112 §6.3 framing rules, transparently relays `1xx` interim responses (e.g.
/// `100 Continue`) without tearing down the connection, forces `Connection: close` on the
/// final response head back to the client, forwards the single response body cleanly, and
/// closes the socket so keep-alive clients open a fresh connection.
async fn forward_single_plain_http_exchange(
    client: &mut TcpStream,
    upstream: &mut BoxedStream,
    orig_req_head: &[u8],
    rewritten_req_head: &[u8],
    leftover_req_body: &[u8],
) -> Result<()> {
    let orig_head_str = String::from_utf8_lossy(orig_req_head);
    let req_method = orig_head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let req_chunked = match header_validate_request_te(&orig_head_str) {
        Ok(v) => v,
        Err(err) => {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            let _ = client.shutdown().await;
            return Err(err);
        }
    };
    let req_cl = header_content_length_strict(&orig_head_str)?;
    if req_chunked && req_cl.is_some() {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        bail!("rejected conflicting Transfer-Encoding and Content-Length headers");
    }
    let _ = header_has_any_transfer_encoding;

    let expect_100 = header_has_expect_100(&orig_head_str);
    let has_req_body = req_chunked || req_cl.unwrap_or(0) > 0;
    let mut resp_buf = Vec::with_capacity(4096);
    let mut skip_req_body = false;

    upstream.write_all(rewritten_req_head).await?;
    upstream.flush().await?;

    // If client requested `Expect: 100-continue` and has not yet pipelined body bytes,
    // wait briefly for upstream `100 Continue` (or early final error like 417/401) first.
    if expect_100 && has_req_body && leftover_req_body.is_empty() {
        if let Ok(Some(pos)) =
            read_next_http_head_from_buf(upstream, &mut resp_buf, Duration::from_secs(2)).await
        {
            let first_line = String::from_utf8_lossy(&resp_buf[..pos])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let code = parse_http_status_code(&first_line);
            if matches!(code, Some(100..=199)) && code != Some(101) {
                client.write_all(&resp_buf[..pos + 4]).await?;
                client.flush().await?;
                resp_buf.drain(..pos + 4);
            } else {
                // Upstream returned a final response (e.g. 401/417) without asking for the body.
                skip_req_body = true;
            }
        }
    }

    if !skip_req_body {
        if req_chunked {
            forward_chunked_stream(client, upstream, leftover_req_body).await?;
        } else if let Some(cl) = req_cl {
            if cl > 0 {
                forward_exact_bytes(client, upstream, leftover_req_body, cl).await?;
            }
        }
        upstream.flush().await?;
    }

    // Read response heads, forwarding any 1xx interim responses (100 Continue, 102, 103)
    // verbatim without injecting `Connection: close` or closing the socket prematurely.
    let mut interim_count = 0usize;
    let pos = loop {
        let sep = read_next_http_head_from_buf(upstream, &mut resp_buf, Duration::from_secs(30))
            .await?;
        let Some(p) = sep else {
            if !resp_buf.is_empty() {
                let _ = client.write_all(&resp_buf).await;
            }
            let _ = client.shutdown().await;
            return Ok(());
        };
        let first_line = String::from_utf8_lossy(&resp_buf[..p])
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        let code = parse_http_status_code(&first_line);
        if matches!(code, Some(100..=199)) && code != Some(101) {
            interim_count += 1;
            if interim_count > 8 {
                bail!("too many 1xx interim responses from upstream proxy");
            }
            client.write_all(&resp_buf[..p + 4]).await?;
            client.flush().await?;
            resp_buf.drain(..p + 4);
            continue;
        }
        break p;
    };

    let raw_resp_head = &resp_buf[..pos];
    let resp_head_str = String::from_utf8_lossy(raw_resp_head);
    let (status_code, rewritten_resp_head) = rewrite_response_head_force_close(raw_resp_head);
    client.write_all(&rewritten_resp_head).await?;

    let leftover_resp_body = &resp_buf[pos + 4..];
    let no_body = req_method == "HEAD" || matches!(status_code, Some(100..=199 | 204 | 304));
    if !no_body {
        if header_has_chunked_te(&resp_head_str) {
            let _ = forward_chunked_stream(upstream, client, leftover_resp_body).await;
        } else if let Some(cl) = header_content_length(&resp_head_str) {
            let _ = forward_exact_bytes(upstream, client, leftover_resp_body, cl).await;
        } else {
            if !leftover_resp_body.is_empty() {
                let _ = client.write_all(leftover_resp_body).await;
            }
            let _ = tokio::io::copy(upstream, client).await;
        }
    }
    let _ = client.flush().await;
    let _ = client.shutdown().await;
    Ok(())
}

async fn handle_http_upstream(
    mut client: TcpStream,
    upstream_host: &str,
    upstream_port: u16,
    username: &str,
    password: &str,
    use_tls: bool,
    udp_sink_port: u16,
) -> Result<()> {
    let req = timeout(Duration::from_secs(15), accept_local_socks5_request(&mut client))
        .await
        .context("local socks5 handshake timeout")??;
    if req.cmd == 3 {
        return serve_blackhole_udp_associate(client, udp_sink_port).await;
    }
    if req.cmd != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    // Browsers accept `_` in labels and absolute FQDNs with a trailing dot: forward them like a
    // direct HTTP proxy connection would (still rejecting anything that could inject into the
    // CONNECT request line).
    if !is_valid_connect_target_host(&req.host) {
        let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        bail!("rejected unsafe CONNECT target host");
    }
    let mut upstream = timeout(
        Duration::from_secs(10),
        connect_upstream_http_stream(upstream_host, upstream_port, use_tls),
    )
    .await
    .context("upstream http(s) proxy connect timeout")??;

    let auth_hdr = if !username.is_empty() || !password.is_empty() {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        format!("Proxy-Authorization: Basic {token}\r\n")
    } else {
        String::new()
    };
    let host_port = format_host_port(&req.host, req.port);
    let connect_req = format!(
        "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\nProxy-Connection: Keep-Alive\r\n{auth_hdr}\r\n"
    );
    let resp_buf = timeout(Duration::from_secs(15), async {
        upstream.write_all(connect_req.as_bytes()).await?;
        read_http_response_head(&mut upstream, 8192).await
    })
    .await
    .context("upstream HTTP CONNECT response timeout")??;
    let header_str = String::from_utf8_lossy(&resp_buf);
    let first_line = header_str.lines().next().unwrap_or("");
    if is_http_200_status_line(first_line) {
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Standard HTTP proxies (e.g. Squid) reject `CONNECT host:80` (and other non-SSL ports) with
    // 403 (`CONNECT !SSL_ports`), expecting absolute-URI HTTP proxy requests (`GET http://host/path HTTP/1.1`).
    // Never fall back on 407 (Proxy Authentication Required) or on HTTPS port 443 (where 403 is an ACL block
    // and falling back would stall TLS ClientHello waiting for `\r\n\r\n`).
    let status_code = parse_http_status_code(first_line);
    if matches!(status_code, Some(403 | 405 | 501)) && req.port != 443 {
        drop(upstream);
        client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;

        let mut req_buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 4096];
        let head_end = timeout(Duration::from_secs(15), async {
            while req_buf.len() < 65536 {
                let n = client.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if !looks_like_http_method_prefix(&req_buf) {
                    return Ok::<Option<usize>, anyhow::Error>(None);
                }
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok::<Option<usize>, anyhow::Error>(Some(pos));
                }
            }
            Ok(None)
        })
        .await
        .context("client plain HTTP request read timeout")??;

        let Some(pos) = head_end else {
            bail!("CONNECT rejected ({first_line}) and client did not send plain HTTP request");
        };
        let Some(rewritten) =
            rewrite_plain_http_for_proxy(&req_buf[..pos], &req.host, req.port, &auth_hdr)
        else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            let _ = client.shutdown().await;
            bail!("CONNECT rejected ({first_line}) for malformed or non-HTTP request");
        };

        let mut fresh_upstream = timeout(
            Duration::from_secs(10),
            connect_upstream_http_stream(upstream_host, upstream_port, use_tls),
        )
        .await
        .context("upstream http(s) proxy reconnect timeout")??;
        let leftover = if req_buf.len() > pos + 4 {
            &req_buf[pos + 4..]
        } else {
            &[]
        };
        forward_single_plain_http_exchange(
            &mut client,
            &mut fresh_upstream,
            &req_buf[..pos],
            &rewritten,
            leftover,
        )
        .await?;
        return Ok(());
    }

    let socks_rep = if status_code == Some(403) { 2 } else { 1 };
    let _ = client.write_all(&[5, socks_rep, 0, 1, 0, 0, 0, 0, 0, 0]).await;
    bail!("HTTP CONNECT failed: {first_line}");
}

/// 3. 100% Pure-Rust SSH v2 Dynamic SOCKS5 Tunnel via `russh` (`direct-tcpip`) with auto-reconnect
/// and SSH host key verification (known_hosts + TOFU pinning + optional strict mode / explicit fingerprints).
static SSH_KNOWN_HOSTS_OVERRIDE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static SSH_KNOWN_HOSTS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
/// In-memory TOFU pins: canonical host token -> `(key_type, SHA256 fingerprint)` entries.
static SSH_PINNED_KEYS_MEM: OnceLock<Mutex<HashMap<String, Vec<(String, String)>>>> = OnceLock::new();

/// Configure the persistent `ssh_known_hosts` file path used by Kameleo's SSH proxy verifier.
pub fn set_ssh_known_hosts_path(path: PathBuf) {
    let cell = SSH_KNOWN_HOSTS_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = cell.lock() {
        *g = Some(path);
    }
}

fn canonical_ssh_host_token(host: &str, port: u16) -> String {
    let clean = strip_host_brackets(host).trim().to_ascii_lowercase();
    if port == 22 {
        clean
    } else {
        format!("[{clean}]:{port}")
    }
}

fn default_kameleo_ssh_known_hosts_path() -> Option<PathBuf> {
    if let Ok(env_p) = std::env::var("KAMELEO_SSH_KNOWN_HOSTS") {
        let t = env_p.trim();
        if !t.is_empty() {
            return Some(PathBuf::from(t));
        }
    }
    if let Some(cell) = SSH_KNOWN_HOSTS_OVERRIDE.get() {
        if let Ok(g) = cell.lock() {
            if let Some(ref p) = *g {
                return Some(p.clone());
            }
        }
    }
    #[cfg(test)]
    {
        return None;
    }
    #[cfg(not(test))]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return Some(PathBuf::from(appdata).join("KameleoLocalRust").join("ssh_known_hosts"));
        }
        if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
            return Some(PathBuf::from(home).join(".kameleo_ssh_known_hosts"));
        }
        None
    }
}

fn user_openssh_known_hosts_path() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|h| PathBuf::from(h).join(".ssh").join("known_hosts"))
        .filter(|p| p.is_file())
}

fn ssh_known_hosts_line_matches_host(hosts_field: &str, canonical: &str, clean_host: &str, port: u16) -> bool {
    let bracketed_with_port = format!("[{clean_host}]:{port}");
    for pat in hosts_field.split(',') {
        let p = pat.trim().to_ascii_lowercase();
        if p.is_empty() || p.starts_with("|1|") {
            continue;
        }
        if p == canonical || p == bracketed_with_port || (port == 22 && p == clean_host) {
            return true;
        }
    }
    false
}

/// Normalize an SSH key / signature algorithm name to the public-key type family written in
/// `known_hosts` (`rsa-sha2-256` / `rsa-sha2-512` / `ssh-rsa` are all RSA keys; OpenSSH
/// certificate suffixes are stripped).
fn ssh_key_family(key_type: &str) -> String {
    let k = key_type.trim().to_ascii_lowercase();
    let k = k
        .strip_suffix("-cert-v01@openssh.com")
        .map(str::to_string)
        .unwrap_or(k);
    match k.as_str() {
        "rsa-sha2-256" | "rsa-sha2-512" | "ssh-rsa" => "ssh-rsa".to_string(),
        _ => k,
    }
}

/// Placeholder key type written by older TOFU pins when the key type was unknown: it matches
/// any presented key type (fingerprint comparison only).
const SSH_ANY_KEY_TYPE: &str = "ssh-key";

/// Result of looking a presented host key up in one `known_hosts` source.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KnownHostsLookup {
    /// No usable entry for this host.
    NoEntry,
    /// An entry for this host matches the presented key.
    Match,
    /// The host has an entry of the SAME key type with a different key (MITM / key rotation).
    Mismatch,
    /// The host is only known with OTHER key types (listed); not evidence of MITM.
    OtherTypesOnly(Vec<String>),
    /// The presented key is marked `@revoked`.
    Revoked,
}

/// One parsed `known_hosts` line: optional `@marker`, host patterns, key type, key data
/// (base64 OpenSSH blob, or `SHA256:` fingerprint for Kameleo's own TOFU file).
struct KnownHostsLine<'a> {
    marker: Option<&'a str>,
    hosts: &'a str,
    key_type: &'a str,
    key_data: &'a str,
}

fn parse_known_hosts_line(raw: &str) -> Option<KnownHostsLine<'_>> {
    let line = raw.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let first = parts.next()?;
    let (marker, hosts) = if first.starts_with('@') {
        (Some(first), parts.next()?)
    } else {
        (None, first)
    };
    let key_type = parts.next()?;
    let key_data = parts.next()?;
    Some(KnownHostsLine {
        marker,
        hosts,
        key_type,
        key_data,
    })
}

/// Does a `known_hosts` key (OpenSSH blob or stored fingerprint) equal the presented key?
fn known_hosts_key_matches(key_type: &str, key_data: &str, presented_fp: &str) -> bool {
    if key_data == presented_fp {
        return true;
    }
    let openssh_str = format!("{key_type} {key_data}");
    russh::keys::ssh_key::PublicKey::from_openssh(&openssh_str)
        .map(|pk| {
            pk.fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
                .to_string()
                == presented_fp
        })
        .unwrap_or(false)
}

/// Inspect `known_hosts` content for the presented `(key_type, fingerprint)` of `(host, port)`.
/// - `@revoked` lines whose key equals the presented key => `Revoked` (for any host: a revoked
///   key must never be accepted), regardless of other matching lines;
/// - `@cert-authority` (and unknown markers) are ignored: they never vouch for a plain host key
///   and never count as "host known";
/// - otherwise `Match` > `Mismatch` (same key type, different key) > `OtherTypesOnly` > `NoEntry`.
fn lookup_known_hosts_content(
    content: &str,
    host: &str,
    port: u16,
    presented_type: &str,
    presented_fp: &str,
) -> KnownHostsLookup {
    let canonical = canonical_ssh_host_token(host, port);
    let clean_host = strip_host_brackets(host).trim().to_ascii_lowercase();
    let presented_family = ssh_key_family(presented_type);
    let presented_any = presented_family.is_empty() || presented_family == SSH_ANY_KEY_TYPE;
    let mut matched = false;
    let mut same_type_mismatch = false;
    let mut other_types: Vec<String> = Vec::new();
    for raw_line in content.lines() {
        let Some(line) = parse_known_hosts_line(raw_line) else { continue };
        match line.marker {
            Some(m) if m.eq_ignore_ascii_case("@revoked") => {
                if known_hosts_key_matches(line.key_type, line.key_data, presented_fp) {
                    return KnownHostsLookup::Revoked;
                }
                continue;
            }
            Some(_) => continue,
            None => {}
        }
        if !ssh_known_hosts_line_matches_host(line.hosts, &canonical, &clean_host, port) {
            continue;
        }
        if known_hosts_key_matches(line.key_type, line.key_data, presented_fp) {
            matched = true;
            continue;
        }
        let family = ssh_key_family(line.key_type);
        if presented_any || family == SSH_ANY_KEY_TYPE || family == presented_family {
            same_type_mismatch = true;
        } else if !other_types.iter().any(|t| t == line.key_type) {
            other_types.push(line.key_type.to_string());
        }
    }
    if matched {
        KnownHostsLookup::Match
    } else if same_type_mismatch {
        KnownHostsLookup::Mismatch
    } else if !other_types.is_empty() {
        KnownHostsLookup::OtherTypesOnly(other_types)
    } else {
        KnownHostsLookup::NoEntry
    }
}

/// Read a `known_hosts` file as raw bytes and decode it lossily, so a single non-UTF-8 byte
/// (e.g. a GBK / ANSI comment saved by Notepad) only affects its own line instead of making
/// the whole file look empty. Returns `Ok(None)` when the file does not exist.
fn read_known_hosts_file(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Key types recorded for `(host, port)` in `known_hosts` content (non-revoked, non-CA lines).
fn known_host_key_types_in(content: &str, host: &str, port: u16, out: &mut Vec<String>) {
    let canonical = canonical_ssh_host_token(host, port);
    let clean_host = strip_host_brackets(host).trim().to_ascii_lowercase();
    for raw_line in content.lines() {
        let Some(line) = parse_known_hosts_line(raw_line) else { continue };
        if line.marker.is_some()
            || !ssh_known_hosts_line_matches_host(line.hosts, &canonical, &clean_host, port)
        {
            continue;
        }
        let kt = line.key_type.trim();
        if kt.is_empty() || ssh_key_family(kt) == SSH_ANY_KEY_TYPE {
            continue;
        }
        if !out.iter().any(|t| t == kt) {
            out.push(kt.to_string());
        }
    }
}

fn ssh_pinned_keys_mem() -> &'static Mutex<HashMap<String, Vec<(String, String)>>> {
    SSH_PINNED_KEYS_MEM.get_or_init(|| Mutex::new(HashMap::new()))
}

/// In-memory TOFU pins for `canonical` rendered as `known_hosts` content.
fn ssh_pinned_keys_mem_content(canonical: &str) -> String {
    let guard = ssh_pinned_keys_mem()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard
        .get(canonical)
        .map(|entries| {
            entries
                .iter()
                .map(|(kt, fp)| format!("{canonical} {kt} {fp}\n"))
                .collect::<String>()
        })
        .unwrap_or_default()
}

/// Every key type `known_hosts` sources record for `(host, port)`, used to prefer those host
/// key algorithms during SSH negotiation (like OpenSSH does).
fn ssh_known_host_key_types(host: &str, port: u16, known_hosts_override: Option<&Path>) -> Vec<String> {
    let mut out = Vec::new();
    if known_hosts_override.is_none() {
        if let Some(p) = user_openssh_known_hosts_path() {
            if let Ok(Some(c)) = read_known_hosts_file(&p) {
                known_host_key_types_in(&c, host, port, &mut out);
            }
        }
    }
    let kh_path = known_hosts_override
        .map(Path::to_path_buf)
        .or_else(default_kameleo_ssh_known_hosts_path);
    if let Some(p) = kh_path {
        if let Ok(Some(c)) = read_known_hosts_file(&p) {
            known_host_key_types_in(&c, host, port, &mut out);
        }
    }
    if known_hosts_override.is_none() {
        let canonical = canonical_ssh_host_token(host, port);
        known_host_key_types_in(&ssh_pinned_keys_mem_content(&canonical), host, port, &mut out);
    }
    out
}

/// russh host-key algorithm preference with every algorithm whose key type is already known for
/// the host moved to the front (default order otherwise kept), so a server that has both an
/// ed25519 and the known ecdsa / rsa key presents the known one instead of tripping a
/// "key changed" rejection.
fn preferred_host_key_algorithms(known_types: &[String]) -> Vec<russh::keys::Algorithm> {
    let default: Vec<russh::keys::Algorithm> = russh::Preferred::DEFAULT.key.to_vec();
    if known_types.is_empty() {
        return default;
    }
    let known: HashSet<String> = known_types.iter().map(|t| ssh_key_family(t)).collect();
    let (mut first, rest): (Vec<_>, Vec<_>) = default
        .into_iter()
        .partition(|a| known.contains(&ssh_key_family(a.as_str())));
    first.extend(rest);
    first
}

/// Outcome of SSH host key verification.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SshHostKeyVerdict {
    /// Matches a `known_hosts` entry / pinned key / explicit allowlist.
    Trusted,
    /// Unknown host, accepted and pinned (TOFU).
    PinnedNew,
    /// Malformed host / fingerprint / key type input.
    Invalid,
    /// `KAMELEO_SSH_TRUSTED_FINGERPRINTS` is set and does not contain the key.
    NotAllowlisted,
    /// Same key type recorded for this host with a different key.
    Mismatch,
    /// The presented key is `@revoked`.
    Revoked,
    /// The host is known only with other key types and the server offered none of them.
    OtherTypesOnly(Vec<String>),
    /// Unknown host in strict mode.
    UnknownStrict,
    /// A `known_hosts` file exists but could not be read (fail closed).
    Unreadable(String),
}

impl SshHostKeyVerdict {
    fn accepted(&self) -> bool {
        matches!(self, SshHostKeyVerdict::Trusted | SshHostKeyVerdict::PinnedNew)
    }

    /// Human-readable rejection reason (contains no secrets).
    fn rejection_message(&self, host: &str, port: u16, key_type: &str, fingerprint: &str) -> String {
        let target = format_host_port(host, port);
        match self {
            SshHostKeyVerdict::Trusted | SshHostKeyVerdict::PinnedNew => {
                format!("SSH host key for {target} accepted")
            }
            SshHostKeyVerdict::Invalid => {
                format!("SSH host key verification failed for {target}: malformed host or key data")
            }
            SshHostKeyVerdict::NotAllowlisted => format!(
                "SSH host key verification failed for {target}: {key_type} key {fingerprint} is not in KAMELEO_SSH_TRUSTED_FINGERPRINTS"
            ),
            SshHostKeyVerdict::Mismatch => format!(
                "SSH host key verification failed for {target}: the server presented a {key_type} key ({fingerprint}) that does NOT match the {key_type} key recorded in known_hosts (possible man-in-the-middle attack or host key rotation). Refusing to connect"
            ),
            SshHostKeyVerdict::Revoked => format!(
                "SSH host key verification failed for {target}: the server presented a {key_type} key ({fingerprint}) that is marked @revoked in known_hosts. Refusing to connect"
            ),
            SshHostKeyVerdict::OtherTypesOnly(types) => format!(
                "SSH host key verification failed for {target}: known_hosts only lists {} key(s) for this host, but the server did not offer any of those key types (it presented {key_type} {fingerprint}). Verify the server's {key_type} host key out of band and add it to known_hosts",
                types.join(", ")
            ),
            SshHostKeyVerdict::UnknownStrict => format!(
                "SSH host key verification failed for {target}: host is not in known_hosts and strict host key checking is enabled ({key_type} {fingerprint})"
            ),
            SshHostKeyVerdict::Unreadable(path) => format!(
                "SSH host key verification failed for {target}: cannot read known_hosts file {path}; refusing to connect"
            ),
        }
    }
}

/// Verify an SSH server host key against explicit trusted fingerprints, OpenSSH `~/.ssh/known_hosts`,
/// Kameleo's persisted `ssh_known_hosts`, and in-memory TOFU pin table.
/// - Mismatched key of the SAME key type for a previously known host is ALWAYS rejected (`Ok(false)`),
///   blocking MITM; a key marked `@revoked` is always rejected.
/// - A host known only with other key types is rejected (host key algorithm negotiation already
///   prefers the known types, so reaching this means the server cannot offer any of them).
/// - Unknown hosts are rejected in strict mode (`strict=true` or `KAMELEO_SSH_STRICT_HOST_KEY=1`),
///   or pinned via TOFU (memory + disk) in default interactive mode so subsequent connections enforce exact match.
pub fn verify_or_pin_ssh_host_key(
    host: &str,
    port: u16,
    key_type: &str,
    fingerprint: &str,
    strict: bool,
    known_hosts_override: Option<&Path>,
) -> Result<bool> {
    Ok(evaluate_ssh_host_key(host, port, key_type, fingerprint, strict, known_hosts_override).accepted())
}

fn evaluate_ssh_host_key(
    host: &str,
    port: u16,
    key_type: &str,
    fingerprint: &str,
    strict: bool,
    known_hosts_override: Option<&Path>,
) -> SshHostKeyVerdict {
    let host_t = host.trim();
    let fp = fingerprint.trim();
    let clean_kt = key_type.trim();
    if host_t.is_empty()
        || fp.is_empty()
        || !is_valid_host_str(host_t)
        || fp.chars().any(|c| c.is_control() || c.is_whitespace())
        || clean_kt.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return SshHostKeyVerdict::Invalid;
    }

    // 1. Optional explicit pinned fingerprint allowlist (`KAMELEO_SSH_TRUSTED_FINGERPRINTS=SHA256:...,SHA256:...`)
    if let Ok(allow) = std::env::var("KAMELEO_SSH_TRUSTED_FINGERPRINTS") {
        let items: Vec<&str> = allow
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !items.is_empty() {
            return if items.iter().any(|allowed| *allowed == fp) {
                SshHostKeyVerdict::Trusted
            } else {
                SshHostKeyVerdict::NotAllowlisted
            };
        }
    }

    let _io_guard = SSH_KNOWN_HOSTS_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    // 2. Collect lookups in precedence order: user's OpenSSH ~/.ssh/known_hosts (only when no
    //    explicit override file was given), Kameleo's persistent ssh_known_hosts, in-memory pins.
    let mut lookups: Vec<KnownHostsLookup> = Vec::new();
    if known_hosts_override.is_none() {
        if let Some(openssh_kh) = user_openssh_known_hosts_path() {
            match read_known_hosts_file(&openssh_kh) {
                Ok(Some(content)) => {
                    lookups.push(lookup_known_hosts_content(&content, host, port, clean_kt, fp))
                }
                Ok(None) => {}
                Err(_) => return SshHostKeyVerdict::Unreadable(openssh_kh.display().to_string()),
            }
        }
    }
    let kh_path_owned = known_hosts_override
        .map(Path::to_path_buf)
        .or_else(default_kameleo_ssh_known_hosts_path);
    if let Some(ref kh_path) = kh_path_owned {
        match read_known_hosts_file(kh_path) {
            Ok(Some(content)) => {
                lookups.push(lookup_known_hosts_content(&content, host, port, clean_kt, fp))
            }
            Ok(None) => {}
            Err(_) => return SshHostKeyVerdict::Unreadable(kh_path.display().to_string()),
        }
    }
    let canonical = canonical_ssh_host_token(host, port);
    if known_hosts_override.is_none() {
        let mem = ssh_pinned_keys_mem_content(&canonical);
        if !mem.is_empty() {
            lookups.push(lookup_known_hosts_content(&mem, host, port, clean_kt, fp));
        }
    }

    // 3. A revoked key is rejected no matter what any other source says.
    if lookups.iter().any(|l| *l == KnownHostsLookup::Revoked) {
        return SshHostKeyVerdict::Revoked;
    }
    // 4. First source with an entry of the presented key type decides; sources that only know
    //    other key types are remembered (a later source may still have pinned this key type).
    let mut other_types: Vec<String> = Vec::new();
    for lookup in &lookups {
        match lookup {
            KnownHostsLookup::Match => return SshHostKeyVerdict::Trusted,
            KnownHostsLookup::Mismatch => return SshHostKeyVerdict::Mismatch,
            KnownHostsLookup::OtherTypesOnly(types) => {
                for t in types {
                    if !other_types.contains(t) {
                        other_types.push(t.clone());
                    }
                }
            }
            KnownHostsLookup::NoEntry | KnownHostsLookup::Revoked => {}
        }
    }
    if !other_types.is_empty() {
        return SshHostKeyVerdict::OtherTypesOnly(other_types);
    }

    // 5. Host never seen before: enforce strict mode or perform TOFU pin
    let env_strict = std::env::var("KAMELEO_SSH_STRICT_HOST_KEY")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if strict || env_strict {
        return SshHostKeyVerdict::UnknownStrict;
    }

    let kt = if clean_kt.is_empty() { SSH_ANY_KEY_TYPE } else { clean_kt };
    if let Some(ref kh_path) = kh_path_owned {
        if let Some(parent) = kh_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(kh_path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{canonical} {kt} {fp}");
        }
    }
    if known_hosts_override.is_none() {
        let mut guard = ssh_pinned_keys_mem()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entries = guard.entry(canonical).or_default();
        if !entries.iter().any(|(k, f)| k == kt && f == fp) {
            entries.push((kt.to_string(), fp.to_string()));
        }
    }
    SshHostKeyVerdict::PinnedNew
}

struct KameleoSshHandler {
    host: String,
    port: u16,
    known_hosts_override: Option<PathBuf>,
    /// Why the host key was rejected (surfaced instead of russh's generic `UnknownKey`).
    rejection: Arc<Mutex<Option<String>>>,
}

impl KameleoSshHandler {
    fn new(
        host: &str,
        port: u16,
        known_hosts_override: Option<PathBuf>,
        rejection: Arc<Mutex<Option<String>>>,
    ) -> Self {
        Self {
            host: strip_host_brackets(host).trim().to_string(),
            port,
            known_hosts_override,
            rejection,
        }
    }
}

#[async_trait::async_trait]
impl russh::client::Handler for KameleoSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let fp = server_public_key
            .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
            .to_string();
        let kt = server_public_key.algorithm().as_str().to_string();
        let verdict = evaluate_ssh_host_key(
            &self.host,
            self.port,
            &kt,
            &fp,
            false,
            self.known_hosts_override.as_deref(),
        );
        if !verdict.accepted() {
            let msg = verdict.rejection_message(&self.host, self.port, &kt, &fp);
            tracing::warn!("{msg}");
            if let Ok(mut g) = self.rejection.lock() {
                *g = Some(msg);
            }
        }
        Ok(verdict.accepted())
    }
}

async fn connect_ssh_session(
    ssh_host: &str,
    ssh_port: u16,
    username: &str,
    password: &str,
    timeout_dur: Duration,
) -> Result<russh::client::Handle<KameleoSshHandler>> {
    connect_ssh_session_with_known_hosts(ssh_host, ssh_port, username, password, timeout_dur, None).await
}

async fn connect_ssh_session_with_known_hosts(
    ssh_host: &str,
    ssh_port: u16,
    username: &str,
    password: &str,
    timeout_dur: Duration,
    known_hosts_override: Option<PathBuf>,
) -> Result<russh::client::Handle<KameleoSshHandler>> {
    let clean_host = strip_host_brackets(ssh_host);
    // Prefer host key algorithms whose key type known_hosts already records for this host.
    let known_types = ssh_known_host_key_types(clean_host, ssh_port, known_hosts_override.as_deref());
    let mut preferred = russh::Preferred::default();
    preferred.key = std::borrow::Cow::Owned(preferred_host_key_algorithms(&known_types));
    let config = Arc::new(russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(600)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        preferred,
        ..Default::default()
    });
    let rejection: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let connect_res = timeout(
        timeout_dur,
        russh::client::connect(
            config,
            (clean_host, ssh_port),
            KameleoSshHandler::new(clean_host, ssh_port, known_hosts_override, rejection.clone()),
        ),
    )
    .await
    .context("SSH TCP/handshake timed out")?;
    let mut session = match connect_res {
        Ok(s) => s,
        Err(err) => {
            let reason = rejection.lock().ok().and_then(|g| g.clone());
            if let Some(msg) = reason {
                bail!("{msg}");
            }
            return Err(err.into());
        }
    };

    let auth_ok = timeout(timeout_dur, async {
        if !password.is_empty() {
            session
                .authenticate_password(username.to_string(), password.to_string())
                .await
                .context("SSH password auth failed")
        } else {
            session
                .authenticate_none(username.to_string())
                .await
                .context("SSH none auth failed")
        }
    })
    .await
    .context("SSH authentication timed out")??;
    if !auth_ok {
        let _ = session
            .disconnect(russh::Disconnect::ByApplication, "auth failed", "en")
            .await;
        bail!("SSH authentication rejected for user '{username}'");
    }
    Ok(session)
}

struct SshSessionPool {
    host: String,
    port: u16,
    username: String,
    password: String,
    session: tokio::sync::Mutex<Option<Arc<russh::client::Handle<KameleoSshHandler>>>>,
}

impl SshSessionPool {
    async fn get_session(&self) -> Result<Arc<russh::client::Handle<KameleoSshHandler>>> {
        let mut guard = self.session.lock().await;
        if let Some(ref sess) = *guard {
            if !sess.is_closed() {
                return Ok(sess.clone());
            }
        }
        let fresh = Arc::new(
            connect_ssh_session(
                &self.host,
                self.port,
                &self.username,
                &self.password,
                Duration::from_secs(12),
            )
            .await?,
        );
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn reconnect_if_stale(
        &self,
        failed: &Arc<russh::client::Handle<KameleoSshHandler>>,
    ) -> Result<Arc<russh::client::Handle<KameleoSshHandler>>> {
        let mut guard = self.session.lock().await;
        if let Some(ref cur) = *guard {
            if !Arc::ptr_eq(cur, failed) && !cur.is_closed() {
                return Ok(cur.clone());
            }
        }
        let fresh = Arc::new(
            connect_ssh_session(
                &self.host,
                self.port,
                &self.username,
                &self.password,
                Duration::from_secs(12),
            )
            .await?,
        );
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    async fn disconnect(&self) {
        let sess = self.session.lock().await.take();
        if let Some(s) = sess {
            let _ = s
                .disconnect(russh::Disconnect::ByApplication, "closed", "en")
                .await;
        }
    }
}

pub async fn start_native_ssh_socks5_relay(
    ssh_host: String,
    ssh_port: u16,
    username: String,
    password: String,
) -> Result<ProxyTunnelHandle> {
    validate_host_str(&ssh_host)?;
    let initial = connect_ssh_session(
        &ssh_host,
        ssh_port,
        &username,
        &password,
        Duration::from_secs(12),
    )
    .await?;

    let pool = Arc::new(SshSessionPool {
        host: ssh_host,
        port: ssh_port,
        username,
        password,
        session: tokio::sync::Mutex::new(Some(Arc::new(initial))),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let (tx, rx) = watch::channel(false);
    let sink_port = spawn_udp_blackhole_sink(rx.clone()).await?;

    let pool_c = pool.clone();
    let handler = Arc::new(move |client: TcpStream| {
        let pool = pool_c.clone();
        async move {
            let _ = handle_ssh_socks5_client(client, pool, sink_port).await;
        }
    });
    tokio::spawn(async move {
        run_relay_accept_loop(listener, rx, "ssh", sink_port, handler).await;
        pool.disconnect().await;
    });

    Ok(ProxyTunnelHandle {
        local_port,
        shutdown_tx: Some(tx),
    })
}

async fn handle_ssh_socks5_client(
    mut client: TcpStream,
    pool: Arc<SshSessionPool>,
    udp_sink_port: u16,
) -> Result<()> {
    let req = timeout(Duration::from_secs(15), accept_local_socks5_request(&mut client))
        .await
        .context("local socks5 handshake timeout")??;
    if req.cmd == 3 {
        return serve_blackhole_udp_associate(client, udp_sink_port).await;
    }
    if req.cmd != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let session = match pool.get_session().await {
        Ok(s) => s,
        Err(err) => {
            let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(err);
        }
    };
    let open_res = timeout(
        Duration::from_secs(15),
        session.channel_open_direct_tcpip(&req.host, req.port as u32, "127.0.0.1", 0),
    )
    .await;

    let channel = match open_res {
        Ok(Ok(ch)) => ch,
        Ok(Err(first_err)) => {
            // If SSH session dropped or disconnected, reconnect once transparently and retry
            let should_retry = session.is_closed()
                || matches!(
                    first_err,
                    russh::Error::Disconnect
                        | russh::Error::SendError
                        | russh::Error::IO(_)
                        | russh::Error::InactivityTimeout
                );
            if should_retry {
                match pool.reconnect_if_stale(&session).await {
                    Ok(fresh) => match timeout(
                        Duration::from_secs(15),
                        fresh.channel_open_direct_tcpip(&req.host, req.port as u32, "127.0.0.1", 0),
                    )
                    .await
                    {
                        Ok(Ok(ch)) => ch,
                        Ok(Err(err)) => {
                            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            return Err(err.into());
                        }
                        Err(_) => {
                            let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                            bail!("SSH direct-tcpip open timed out after reconnect");
                        }
                    },
                    Err(err) => {
                        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        return Err(err);
                    }
                }
            } else {
                let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(first_err.into());
            }
        }
        Err(_) => {
            // A half-open/silently-dropped SSH session can stall `channel_open_direct_tcpip`
            // until timeout: reconnect once cleanly instead of leaving a poisoned session in the pool.
            match pool.reconnect_if_stale(&session).await {
                Ok(fresh) => match timeout(
                    Duration::from_secs(15),
                    fresh.channel_open_direct_tcpip(&req.host, req.port as u32, "127.0.0.1", 0),
                )
                .await
                {
                    Ok(Ok(ch)) => ch,
                    Ok(Err(err)) => {
                        let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        return Err(err.into());
                    }
                    Err(_) => {
                        let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                        bail!("SSH direct-tcpip open timed out after reconnect");
                    }
                },
                Err(err) => {
                    let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return Err(err);
                }
            }
        }
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut ssh_stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut client, &mut ssh_stream).await;
    Ok(())
}

// ============================================================================
// Pure-Rust Proxy-Routed HTTP GET & GeoIP Exit-IP Resolver (Zero Direct Leaks)
// ============================================================================

/// Parse `http://` or `https://` URL (including bracketed IPv6 `[::1]:8080/path`).
fn parse_http_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("GeoIP URL must use http:// or https:// (got {url})");
    };
    let default_port = if is_https { 443 } else { 80 };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| anyhow!("malformed IPv6 authority in URL: {url}"))?;
        let h = &authority[1..close];
        let after = &authority[close + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().unwrap_or(default_port)
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().unwrap_or(default_port);
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    Ok((is_https, host, port, path.to_string()))
}

/// Returns true if an HTTP header block contains a `Transfer-Encoding` header with a `chunked` token
/// (handling whitespace and comma-separated lists like `Transfer-Encoding: gzip, chunked`).
fn header_has_chunked_te(head_raw: &str) -> bool {
    for line in head_raw.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Extract numeric `Content-Length` strictly: rejects malformed or conflicting duplicate `Content-Length` headers.
fn header_content_length_strict(head_raw: &str) -> Result<Option<usize>> {
    let mut found: Option<usize> = None;
    for line in head_raw.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("malformed Content-Length header: {val}");
                    }
                    let n = t
                        .parse::<usize>()
                        .map_err(|_| anyhow!("Content-Length overflow: {val}"))?;
                    if let Some(prev) = found {
                        if prev != n {
                            bail!("conflicting duplicate Content-Length headers ({prev} vs {n})");
                        }
                    } else {
                        found = Some(n);
                    }
                }
            }
        }
    }
    Ok(found)
}

/// Extract numeric `Content-Length` from an HTTP header block, if present and consistent.
fn header_content_length(head_raw: &str) -> Option<usize> {
    header_content_length_strict(head_raw).ok().flatten()
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body using checked arithmetic so crafted
/// hex lengths like `ffffffffffffffff` can never overflow `i + size` or panic.
fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(rn) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            bail!("malformed chunked body: missing CRLF after chunk size");
        };
        let len_str = std::str::from_utf8(&raw[i..i + rn])
            .map_err(|_| anyhow!("invalid UTF-8 in chunk size"))?;
        let hex_tok = len_str.split(';').next().unwrap_or("").trim();
        if hex_tok.is_empty() || !hex_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid hex chunk size: {hex_tok}");
        }
        let size = usize::from_str_radix(hex_tok, 16)
            .map_err(|_| anyhow!("invalid hex chunk size: {hex_tok}"))?;
        i = i
            .checked_add(rn)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| anyhow!("chunked offset overflow"))?;
        if size == 0 {
            return Ok(out);
        }
        let end = i
            .checked_add(size)
            .ok_or_else(|| anyhow!("chunk size overflow"))?;
        if end > raw.len() {
            bail!("truncated chunked body");
        }
        out.extend_from_slice(&raw[i..end]);
        let next = end
            .checked_add(2)
            .ok_or_else(|| anyhow!("chunked trailer offset overflow"))?;
        if next > raw.len() || &raw[end..next] != b"\r\n" {
            bail!("missing CRLF after chunk payload");
        }
        i = next;
    }
    bail!("truncated chunked body: missing terminating 0 chunk")
}

/// Returns true once a buffered chunked HTTP body has received the terminating `0\r\n...\r\n` chunk.
fn chunked_body_is_complete(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        let Some(rn) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(len_str) = std::str::from_utf8(&raw[i..i + rn]) else {
            return true; // malformed -> stop waiting
        };
        let hex_tok = len_str.split(';').next().unwrap_or("").trim();
        if hex_tok.is_empty() || !hex_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true; // malformed -> stop waiting
        }
        let Ok(size) = usize::from_str_radix(hex_tok, 16) else {
            return true; // malformed -> stop waiting
        };
        let Some(after_hdr) = i.checked_add(rn).and_then(|v| v.checked_add(2)) else {
            return true;
        };
        if size == 0 {
            let rest = &raw[after_hdr..];
            return rest.starts_with(b"\r\n")
                || rest.windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(next) = after_hdr.checked_add(size).and_then(|v| v.checked_add(2)) else {
            return true;
        };
        if next > raw.len() {
            return false;
        }
        i = next;
    }
    false
}

/// Read a complete HTTP/1.1 response (headers + body) respecting `Content-Length` and
/// `Transfer-Encoding: chunked` framing so keep-alive proxies/servers never stall `read_to_end`!
async fn read_http_response_complete(stream: &mut BoxedStream, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut sep_opt: Option<usize> = None;

    // 1. Read until `\r\n\r\n` header terminator
    while buf.len() < max_bytes {
        let want = tmp.len().min(max_bytes - buf.len());
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            sep_opt = Some(pos);
            break;
        }
        if buf.len() >= 32 * 1024 {
            bail!("HTTP response headers exceeded 32 KB limit");
        }
    }

    let Some(sep) = sep_opt else {
        return Ok(buf);
    };
    let head_raw = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let body_start = sep + 4;

    if header_has_chunked_te(&head_raw) {
        while !chunked_body_is_complete(&buf[body_start..]) && buf.len() < max_bytes {
            let want = tmp.len().min(max_bytes - buf.len());
            let n = stream.read(&mut tmp[..want]).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        return Ok(buf);
    }

    if let Some(cl) = header_content_length(&head_raw) {
        let target_len = body_start.saturating_add(cl).min(max_bytes);
        while buf.len() < target_len {
            let want = tmp.len().min(target_len - buf.len());
            let n = stream.read(&mut tmp[..want]).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        buf.truncate(target_len);
        return Ok(buf);
    }

    // Fallback when neither Content-Length nor chunked TE is present: read until EOF up to max_bytes
    while buf.len() < max_bytes {
        let want = tmp.len().min(max_bytes - buf.len());
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

fn parse_http_json_response(raw_resp: &[u8]) -> Result<(Option<u16>, Value)> {
    let sep = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from GeoIP"))?;
    let head_raw = String::from_utf8_lossy(&raw_resp[..sep]);
    let status_code = head_raw.lines().next().and_then(parse_http_status_code);
    if !matches!(status_code, Some(200..=299)) {
        bail!("GeoIP endpoint returned HTTP {:?}", status_code);
    }
    let mut body = raw_resp[sep + 4..].to_vec();
    if header_has_chunked_te(&head_raw) {
        body = decode_chunked_body(&body)?;
    }
    let parsed: Value = serde_json::from_slice(&body).context("invalid JSON from GeoIP endpoint")?;
    Ok((status_code, parsed))
}

async fn http_get_json_via_proxy(
    scheme: &str,
    proxy_host: &str,
    proxy_port: u16,
    username: &str,
    password: &str,
    target_url: &str,
    timeout_dur: Duration,
) -> Result<Value> {
    const MAX_GEOIP_RESP_BYTES: usize = 256 * 1024;
    let (is_https, t_host, t_port, t_path) = parse_http_url(target_url)?;
    validate_host_str(&t_host)?;
    validate_host_str(proxy_host)?;
    let scheme_l = scheme.trim().to_ascii_lowercase();
    let host_hdr = format_http_host_hdr(&t_host, t_port, is_https);
    let host_port = format_host_port(&t_host, t_port);

    // For HTTP/HTTPS proxies fetching plain `http://` GeoIP URLs, use standard RFC 9110
    // absolute-URI proxy forwarding FIRST (Squid rejects `CONNECT :80` with 403 Forbidden!).
    // If a CONNECT-only proxy rejects/closes absolute-URI without 407, fall back to CONNECT.
    if (scheme_l == "http" || scheme_l == "https") && !is_https {
        let use_tls = scheme_l == "https";
        let auth_hdr = if !username.is_empty() || !password.is_empty() {
            let tok = base64::engine::general_purpose::STANDARD
                .encode(format!("{username}:{password}"));
            format!("Proxy-Authorization: Basic {tok}\r\n")
        } else {
            String::new()
        };
        let abs_req = format!(
            "GET http://{host_hdr}{t_path} HTTP/1.1\r\nHost: {host_hdr}\r\n{auth_hdr}User-Agent: Mozilla/5.0\r\nAccept: application/json\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n"
        );
        let direct_attempt = timeout(timeout_dur, async {
            let mut s = connect_upstream_http_stream(proxy_host, proxy_port, use_tls).await?;
            s.write_all(abs_req.as_bytes()).await?;
            read_http_response_complete(&mut s, MAX_GEOIP_RESP_BYTES).await
        })
        .await;

        if let Ok(Ok(raw_resp)) = direct_attempt {
            if !raw_resp.is_empty() {
                let first_line = String::from_utf8_lossy(&raw_resp)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let code = parse_http_status_code(&first_line);
                if code == Some(407) {
                    bail!("HTTP proxy authentication failed: {first_line}");
                }
                if let Ok((_, parsed)) = parse_http_json_response(&raw_resp) {
                    return Ok(parsed);
                }
            }
        }
    }

    let mut stream: BoxedStream = timeout(timeout_dur, async {
        let raw_stream: BoxedStream = match scheme_l.as_str() {
            "socks5" => {
                let clean_px = strip_host_brackets(proxy_host);
                let mut s = TcpStream::connect((clean_px, proxy_port)).await?;
                socks5_upstream_handshake(&mut s, username, password).await?;
                // Send ATYP=0x01 (IPv4), ATYP=0x04 (IPv6), or ATYP=0x03 (domain -> 0 local DNS!)
                let mut req = vec![5u8, 1, 0];
                if let Ok(ipv4) = t_host.parse::<Ipv4Addr>() {
                    req.push(1);
                    req.extend_from_slice(&ipv4.octets());
                } else if let Ok(ipv6) = t_host.parse::<Ipv6Addr>() {
                    req.push(4);
                    req.extend_from_slice(&ipv6.octets());
                } else {
                    let hb = t_host.as_bytes();
                    if hb.len() > 255 {
                        bail!("SOCKS5 target hostname exceeds 255 bytes");
                    }
                    req.push(3);
                    req.push(hb.len() as u8);
                    req.extend_from_slice(hb);
                }
                req.extend_from_slice(&t_port.to_be_bytes());
                s.write_all(&req).await?;
                let (rep, _, _, _) = read_socks5_reply(&mut s).await?;
                if rep != 0 {
                    bail!("SOCKS5 CONNECT rejected with code {rep}");
                }
                Box::new(s)
            }
            "http" | "https" => {
                let use_tls = scheme_l == "https";
                let mut s = connect_upstream_http_stream(proxy_host, proxy_port, use_tls).await?;
                let auth_hdr = if !username.is_empty() || !password.is_empty() {
                    let tok = base64::engine::general_purpose::STANDARD
                        .encode(format!("{username}:{password}"));
                    format!("Proxy-Authorization: Basic {tok}\r\n")
                } else {
                    String::new()
                };
                let c_req = format!(
                    "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\nProxy-Connection: close\r\n{auth_hdr}\r\n"
                );
                s.write_all(c_req.as_bytes()).await?;
                let rbuf = read_http_response_head(&mut s, 4096).await?;
                let first = String::from_utf8_lossy(&rbuf)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !is_http_200_status_line(&first) {
                    bail!("HTTP CONNECT failed: {first}");
                }
                s
            }
            other => bail!("unsupported scheme for proxy HTTP GET: {other}"),
        };

        if is_https {
            let connector = build_tls_connector()?;
            let sni = rustls_pki_types::ServerName::try_from(t_host.clone())
                .map_err(|_| anyhow!("invalid GeoIP TLS SNI server name: {t_host}"))?;
            let tls = connector
                .connect(sni, raw_stream)
                .await
                .context("GeoIP HTTPS TLS handshake failed")?;
            Ok::<BoxedStream, anyhow::Error>(Box::new(tls))
        } else {
            Ok::<BoxedStream, anyhow::Error>(raw_stream)
        }
    })
    .await
    .context("proxy tunnel timeout")??;

    let http_req = format!(
        "GET {t_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Mozilla/5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );

    let raw_resp = timeout(timeout_dur, async {
        stream.write_all(http_req.as_bytes()).await?;
        read_http_response_complete(&mut stream, MAX_GEOIP_RESP_BYTES).await
    })
    .await
    .context("proxy GeoIP read timeout")??;

    let (_, parsed) = parse_http_json_response(&raw_resp)?;
    Ok(parsed)
}

fn sanitize_geo_text(raw: &str, max_len: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(max_len)
        .collect::<String>()
        .trim()
        .to_string()
}

/// `true` when `tz` is a time zone of the bundled tzdata list ([`tzdb::canonical_iana_timezone`], matched
/// case-insensitively). This is the same single validator the profile store and the runtime use; there is
/// no separate syntactic check any more (that one was case-sensitive and accepted `Etc/Unknown` or
/// `America/Anything`).
pub fn is_valid_iana_timezone(tz: &str) -> bool {
    tzdb::is_known_iana_timezone(tz)
}

fn json_val_to_f64(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

fn parse_geo_json(v: &Value, latency_ms: f64) -> Result<ProxyGeoInfo> {
    if v.get("status").and_then(Value::as_str) == Some("fail")
        || v.get("success").and_then(Value::as_bool) == Some(false)
        || v.get("error").and_then(Value::as_bool) == Some(true)
    {
        let msg = v
            .get("message")
            .or_else(|| v.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("fail");
        bail!("GeoIP lookup failed: {}", sanitize_geo_text(msg, 128));
    }
    let ip_raw = v
        .get("query")
        .or_else(|| v.get("ip"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if ip_raw.is_empty() {
        bail!("GeoIP JSON missing IP address");
    }
    let parsed_ip: IpAddr = ip_raw
        .parse()
        .map_err(|_| anyhow!("GeoIP JSON returned invalid IP address"))?;
    let ip = parsed_ip.to_string();

    let cc_raw = v
        .get("countryCode")
        .or_else(|| v.get("country_code"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    // Never invent a country: a response without a country code is a failed lookup (the caller
    // tries the next provider) instead of silently becoming a US identity.
    let country_code = if cc_raw.is_empty() {
        bail!("GeoIP JSON missing countryCode");
    } else if cc_raw.len() == 2 && cc_raw.bytes().all(|b| b.is_ascii_alphabetic()) {
        cc_raw.to_ascii_uppercase()
    } else {
        bail!("GeoIP JSON returned invalid countryCode");
    };

    let country = sanitize_geo_text(
        v.get("country")
            .or_else(|| v.get("country_name"))
            .and_then(Value::as_str)
            .unwrap_or(&country_code),
        96,
    );
    let region = sanitize_geo_text(
        v.get("regionName")
            .or_else(|| v.get("region"))
            .and_then(Value::as_str)
            .unwrap_or(""),
        96,
    );
    let city = sanitize_geo_text(v.get("city").and_then(Value::as_str).unwrap_or(""), 96);

    let tz_raw = v
        .get("timezone")
        .and_then(|tz| {
            tz.as_str()
                .map(String::from)
                .or_else(|| tz.get("id").and_then(Value::as_str).map(String::from))
        })
        .unwrap_or_default();
    // Never invent a timezone (previously America/New_York): missing => failed lookup. The answer is
    // checked against the one bundled tzdata list (case-insensitively) and stored in its canonical
    // spelling (`europe/kyiv` -> `Europe/Kyiv`); an unknown id (`Etc/Unknown`, `Mars/Base`, `Factory`)
    // rejects this provider's answer (the next provider is tried) and the error names the id.
    let timezone = if tz_raw.trim().is_empty() {
        bail!("GeoIP JSON missing timezone");
    } else if let Some(canon) = tzdb::canonical_iana_timezone(&tz_raw) {
        canon.to_string()
    } else {
        bail!(
            "GeoIP JSON returned the unknown timezone {:?} (not an IANA time zone)",
            sanitize_geo_text(&tz_raw, 64)
        );
    };

    let latitude = match v.get("lat").or_else(|| v.get("latitude")) {
        Some(raw) if !raw.is_null() => {
            let lat = json_val_to_f64(raw)
                .ok_or_else(|| anyhow!("GeoIP JSON returned non-numeric latitude"))?;
            if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
                bail!("GeoIP JSON returned out-of-range latitude");
            }
            lat
        }
        // Never invent coordinates (previously New York): missing => failed lookup.
        _ => bail!("GeoIP JSON missing latitude"),
    };
    let longitude = match v.get("lon").or_else(|| v.get("longitude")) {
        Some(raw) if !raw.is_null() => {
            let lon = json_val_to_f64(raw)
                .ok_or_else(|| anyhow!("GeoIP JSON returned non-numeric longitude"))?;
            if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
                bail!("GeoIP JSON returned out-of-range longitude");
            }
            lon
        }
        _ => bail!("GeoIP JSON missing longitude"),
    };

    let isp = sanitize_geo_text(
        v.get("isp")
            .or_else(|| v.get("org"))
            .or_else(|| v.get("organization_name"))
            .or_else(|| v.pointer("/connection/isp"))
            .or_else(|| v.pointer("/connection/org"))
            .and_then(Value::as_str)
            .unwrap_or(""),
        128,
    );

    let (lang, langs) = country_to_locale(&country_code);
    Ok(ProxyGeoInfo {
        ip,
        country,
        country_code,
        region,
        city,
        timezone,
        latitude,
        longitude,
        isp,
        language: lang.to_string(),
        languages: langs.to_string(),
        latency_ms: (latency_ms * 10.0).round() / 10.0,
    })
}

/// Resolve the proxy's real exit IP, timezone, coordinates, and locale strictly THROUGH the proxy.
/// Uses HTTPS-only providers by default so proxies / MITMs cannot tamper with plaintext GeoIP responses.
/// Supports `KAMELEO_GEOIP_URL` env override for deterministic offline testing or self-hosted GeoIP,
/// and optional `KAMELEO_ALLOW_PLAINTEXT_GEOIP=1` if legacy plaintext fallback is explicitly desired.
pub async fn resolve_proxy_geoip(
    scheme: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: u64,
) -> Result<ProxyGeoInfo> {
    let scheme_l = scheme.trim().to_ascii_lowercase();
    let dur = Duration::from_secs(timeout_secs.max(2));
    let t0 = Instant::now();

    let mut urls = Vec::new();
    if let Ok(custom) = std::env::var("KAMELEO_GEOIP_URL") {
        let trimmed = custom.trim().to_string();
        if !trimmed.is_empty() {
            urls.push(trimmed);
        }
    }
    if urls.is_empty() {
        urls.push("https://ipwho.is/".to_string());
        urls.push("https://ipapi.co/json/".to_string());
        urls.push("https://get.geojs.io/v1/ip/geo.json".to_string());
        let allow_plaintext = std::env::var("KAMELEO_ALLOW_PLAINTEXT_GEOIP")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if allow_plaintext {
            urls.push(
                "http://ip-api.com/json/?fields=status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,query"
                    .to_string(),
            );
        }
    }

    // For SSH, spin up an ephemeral local SOCKS5 relay over `russh` for the GeoIP check
    let mut ssh_relay: Option<ProxyTunnelHandle> = None;
    let (eff_scheme, eff_host, eff_port, eff_user, eff_pass) = if scheme_l == "ssh" {
        let h = start_native_ssh_socks5_relay(
            host.to_string(),
            port,
            username.to_string(),
            password.to_string(),
        )
        .await?;
        let lp = h.local_port();
        ssh_relay = Some(h);
        ("socks5", "127.0.0.1", lp, "", "")
    } else {
        (scheme_l.as_str(), host, port, username, password)
    };

    let mut last_err = anyhow!("GeoIP resolution failed");
    for url in &urls {
        match http_get_json_via_proxy(eff_scheme, eff_host, eff_port, eff_user, eff_pass, url, dur).await {
            Ok(val) => match parse_geo_json(&val, t0.elapsed().as_secs_f64() * 1000.0) {
                Ok(info) => {
                    drop(ssh_relay);
                    return Ok(info);
                }
                Err(e) => last_err = e,
            },
            Err(e) => last_err = e,
        }
    }
    drop(ssh_relay);
    Err(last_err)
}

/// Backward-compatible wrapper: runs DNS -> TCP -> protocol auth -> optional GeoIP exit-IP step.
pub async fn test_proxy_connection(
    scheme: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: u64,
) -> ProxyTestResult {
    test_proxy_connection_full(scheme, host, port, username, password, timeout_secs, true).await
}

/// Full Kameleo-aligned multi-step proxy diagnostic (DNS -> TCP -> Handshake/Auth -> ProxyLocation GeoIP).
pub async fn test_proxy_connection_full(
    scheme: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout_secs: u64,
    check_geoip: bool,
) -> ProxyTestResult {
    let scheme_l = scheme.trim().to_ascii_lowercase();
    let mut steps = Vec::new();
    if scheme_l == "none" || scheme_l.is_empty() {
        return ProxyTestResult {
            ok: true,
            status: "success".into(),
            scheme: Some("none".into()),
            geo: None,
            steps: vec![DiagnosticStep {
                step: "direct".into(),
                ok: true,
                detail: "No proxy configured".into(),
            }],
        };
    }

    if host.trim().is_empty() {
        steps.push(DiagnosticStep {
            step: "validate_config".into(),
            ok: false,
            detail: format!("Incomplete proxy configuration: scheme '{scheme_l}' requires a non-empty host"),
        });
        return ProxyTestResult {
            ok: false,
            status: "failed".into(),
            scheme: Some(scheme_l),
            geo: None,
            steps,
        };
    }

    if port == 0 {
        steps.push(DiagnosticStep {
            step: "validate_config".into(),
            ok: false,
            detail: format!("Incomplete proxy configuration: scheme '{scheme_l}' requires a port in 1..=65535 (got 0)"),
        });
        return ProxyTestResult {
            ok: false,
            status: "failed".into(),
            scheme: Some(scheme_l),
            geo: None,
            steps,
        };
    }

    if let Err(err) = validate_host_str(host) {
        steps.push(DiagnosticStep {
            step: "validate_host".into(),
            ok: false,
            detail: err.to_string(),
        });
        return ProxyTestResult {
            ok: false,
            status: "failed".into(),
            scheme: Some(scheme_l),
            geo: None,
            steps,
        };
    }

    let clean_host = strip_host_brackets(host);
    let dur = Duration::from_secs(timeout_secs.max(1));
    let t0 = Instant::now();
    let resolved_addrs: Vec<SocketAddr> = match timeout(dur, tokio::net::lookup_host((clean_host, port))).await {
        Ok(Ok(iter)) => {
            let addrs: Vec<SocketAddr> = iter.collect();
            if addrs.is_empty() {
                steps.push(DiagnosticStep {
                    step: "dns_resolve".into(),
                    ok: false,
                    detail: "No addresses resolved".into(),
                });
                return ProxyTestResult {
                    ok: false,
                    status: "failed".into(),
                    scheme: Some(scheme_l),
                    geo: None,
                    steps,
                };
            }
            let summary = if addrs.len() == 1 {
                format!("{} -> {}", host, addrs[0].ip())
            } else {
                let list: Vec<String> = addrs.iter().take(4).map(|a| a.ip().to_string()).collect();
                format!("{} -> [{}]", host, list.join(", "))
            };
            steps.push(DiagnosticStep {
                step: "dns_resolve".into(),
                ok: true,
                detail: summary,
            });
            addrs
        }
        Ok(Err(err)) => {
            steps.push(DiagnosticStep {
                step: "dns_resolve".into(),
                ok: false,
                detail: err.to_string(),
            });
            return ProxyTestResult {
                ok: false,
                status: "failed".into(),
                scheme: Some(scheme_l),
                geo: None,
                steps,
            };
        }
        Err(_) => {
            steps.push(DiagnosticStep {
                step: "dns_resolve".into(),
                ok: false,
                detail: "DNS resolution timed out".into(),
            });
            return ProxyTestResult {
                ok: false,
                status: "failed".into(),
                scheme: Some(scheme_l),
                geo: None,
                steps,
            };
        }
    };

    // Try every resolved address (handles dual-stack hosts like `localhost` where `::1` resolves before `127.0.0.1`)
    let mut connected: Option<(SocketAddr, TcpStream)> = None;
    let mut last_connect_err = String::from("TCP connect failed");
    let deadline = Instant::now() + dur;
    for (idx, addr) in resolved_addrs.iter().copied().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            last_connect_err = "TCP connect timed out".into();
            break;
        }
        let left_count = (resolved_addrs.len() - idx) as u32;
        let slice = if left_count > 1 {
            (rem / left_count).max(Duration::from_millis(500)).min(rem)
        } else {
            rem
        };
        match timeout(slice, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                connected = Some((addr, s));
                break;
            }
            Ok(Err(err)) => {
                last_connect_err = format!("{addr}: {err}");
            }
            Err(_) => {
                last_connect_err = format!("{addr}: TCP connect timed out");
            }
        }
    }

    let (resolved, mut stream) = match connected {
        Some((addr, s)) => {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            steps.push(DiagnosticStep {
                step: "tcp_connect".into(),
                ok: true,
                detail: format!("Connected to {} in {:.1} ms", addr.ip(), ms),
            });
            (addr, s)
        }
        None => {
            steps.push(DiagnosticStep {
                step: "tcp_connect".into(),
                ok: false,
                detail: last_connect_err,
            });
            return ProxyTestResult {
                ok: false,
                status: "failed".into(),
                scheme: Some(scheme_l),
                geo: None,
                steps,
            };
        }
    };

    let handshake_res: Result<bool> = timeout(dur, async {
        match scheme_l.as_str() {
            "socks5" => {
                let greeting: &[u8] = if username.is_empty() && password.is_empty() {
                    &[5, 1, 0]
                } else {
                    &[5, 2, 0, 2]
                };
                stream.write_all(greeting).await?;
                let mut resp = [0u8; 2];
                stream.read_exact(&mut resp).await?;
                if resp[0] != 5 || resp[1] == 0xFF {
                    steps.push(DiagnosticStep {
                        step: "socks5_greeting".into(),
                        ok: false,
                        detail: format!("Rejected: {:02x}{:02x}", resp[0], resp[1]),
                    });
                    return Ok(false);
                }
                steps.push(DiagnosticStep {
                    step: "socks5_greeting".into(),
                    ok: true,
                    detail: format!("Method={}", resp[1]),
                });
                if resp[1] == 2 {
                    let ub = username.as_bytes();
                    let pb = password.as_bytes();
                    if ub.len() > 255 || pb.len() > 255 {
                        steps.push(DiagnosticStep {
                            step: "socks5_auth".into(),
                            ok: false,
                            detail: "Username or password exceeds 255-byte RFC 1929 limit".into(),
                        });
                        return Ok(false);
                    }
                    let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
                    auth.push(1);
                    auth.push(ub.len() as u8);
                    auth.extend_from_slice(ub);
                    auth.push(pb.len() as u8);
                    auth.extend_from_slice(pb);
                    stream.write_all(&auth).await?;
                    let mut a_resp = [0u8; 2];
                    stream.read_exact(&mut a_resp).await?;
                    if a_resp[1] != 0 {
                        steps.push(DiagnosticStep {
                            step: "socks5_auth".into(),
                            ok: false,
                            detail: format!("Auth failed: {:02x}{:02x}", a_resp[0], a_resp[1]),
                        });
                        return Ok(false);
                    }
                    steps.push(DiagnosticStep {
                        step: "socks5_auth".into(),
                        ok: true,
                        detail: "Authenticated".into(),
                    });
                }
                Ok(true)
            }
            "http" | "https" => {
                let mut http_stream: BoxedStream = if scheme_l == "https" {
                    let connector = build_tls_connector()?;
                    let sni = rustls_pki_types::ServerName::try_from(clean_host.to_string())
                        .map_err(|_| anyhow!("invalid TLS SNI server name: {clean_host}"))?;
                    match connector.connect(sni, stream).await {
                        Ok(tls) => {
                            steps.push(DiagnosticStep {
                                step: "tls_handshake".into(),
                                ok: true,
                                detail: format!("TLS established with {clean_host}:{port}"),
                            });
                            Box::new(tls)
                        }
                        Err(err) => {
                            steps.push(DiagnosticStep {
                                step: "tls_handshake".into(),
                                ok: false,
                                detail: format!("TLS handshake failed: {err}"),
                            });
                            return Ok(false);
                        }
                    }
                } else {
                    Box::new(stream)
                };
                let auth_hdr = if !username.is_empty() || !password.is_empty() {
                    let token = base64::engine::general_purpose::STANDARD
                        .encode(format!("{username}:{password}"));
                    format!("Proxy-Authorization: Basic {token}\r\n")
                } else {
                    String::new()
                };
                let req = format!(
                    "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{auth_hdr}\r\n"
                );
                http_stream.write_all(req.as_bytes()).await?;
                let rbuf = read_http_response_head(&mut http_stream, 4096).await?;
                let text = String::from_utf8_lossy(&rbuf);
                let banner = sanitize_geo_text(text.lines().next().unwrap_or(""), 160);
                // Strictly require exact HTTP 200 (never treat 403 / 407 / "403 Error 2001" as OK!)
                let ok = is_http_200_status_line(&banner);
                steps.push(DiagnosticStep {
                    step: "http_connect".into(),
                    ok,
                    detail: if banner.is_empty() {
                        "Empty HTTP proxy response".into()
                    } else {
                        banner
                    },
                });
                Ok(ok)
            }
            "ssh" => {
                // Drop initial probe TCP socket and perform a REAL SSH v2 KEX + authentication handshake via `russh`
                // so wrong credentials or banner-only endpoints NEVER report `ok: true`.
                drop(stream);
                let known_types = ssh_known_host_key_types(clean_host, port, None);
                let mut preferred = russh::Preferred::default();
                preferred.key =
                    std::borrow::Cow::Owned(preferred_host_key_algorithms(&known_types));
                let config = Arc::new(russh::client::Config {
                    inactivity_timeout: Some(dur),
                    preferred,
                    ..Default::default()
                });
                let rejection: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
                let mut sess = match russh::client::connect(
                    config,
                    resolved,
                    KameleoSshHandler::new(clean_host, port, None, rejection.clone()),
                )
                .await
                {
                    Ok(s) => {
                        steps.push(DiagnosticStep {
                            step: "ssh_handshake".into(),
                            ok: true,
                            detail: "SSH v2 key exchange established".into(),
                        });
                        s
                    }
                    Err(err) => {
                        let reason = rejection.lock().ok().and_then(|g| g.clone());
                        steps.push(DiagnosticStep {
                            step: "ssh_handshake".into(),
                            ok: false,
                            detail: match reason {
                                Some(msg) => msg,
                                None => format!("SSH handshake failed: {err}"),
                            },
                        });
                        return Ok(false);
                    }
                };
                let auth_res = if !password.is_empty() {
                    sess.authenticate_password(username.to_string(), password.to_string())
                        .await
                } else {
                    sess.authenticate_none(username.to_string()).await
                };
                let _ = sess
                    .disconnect(russh::Disconnect::ByApplication, "probe complete", "en")
                    .await;
                match auth_res {
                    Ok(true) => {
                        steps.push(DiagnosticStep {
                            step: "ssh_auth".into(),
                            ok: true,
                            detail: format!("Authenticated user '{username}'"),
                        });
                        Ok(true)
                    }
                    Ok(false) => {
                        steps.push(DiagnosticStep {
                            step: "ssh_auth".into(),
                            ok: false,
                            detail: format!("SSH authentication rejected for user '{username}'"),
                        });
                        Ok(false)
                    }
                    Err(err) => {
                        steps.push(DiagnosticStep {
                            step: "ssh_auth".into(),
                            ok: false,
                            detail: format!("SSH auth error: {err}"),
                        });
                        Ok(false)
                    }
                }
            }
            _ => Err(anyhow!("Unsupported proxy scheme: {}", scheme_l)),
        }
    })
    .await
    .unwrap_or_else(|_| Err(anyhow!("Handshake timed out")));

    let handshake_ok = match handshake_res {
        Ok(ok) => ok,
        Err(err) => {
            steps.push(DiagnosticStep {
                step: "handshake".into(),
                ok: false,
                detail: err.to_string(),
            });
            false
        }
    };

    if !handshake_ok {
        return ProxyTestResult {
            ok: false,
            status: "failed".into(),
            scheme: Some(scheme_l),
            geo: None,
            steps,
        };
    }

    // Step 4: ProxyLocation exit IP + GeoIP probe strictly through the proxy
    let mut geo = None;
    let mut status = "success".to_string();
    if check_geoip {
        let geo_timeout = timeout_secs.min(4).max(2);
        match resolve_proxy_geoip(&scheme_l, host, port, username, password, geo_timeout).await {
            Ok(info) => {
                steps.push(DiagnosticStep {
                    step: "proxy_location".into(),
                    ok: true,
                    detail: format!(
                        "{} ({}, {} | {} | {:.0} ms)",
                        info.ip, info.country_code, info.city, info.timezone, info.latency_ms
                    ),
                });
                geo = Some(info);
            }
            Err(err) => {
                status = "partial_success".into();
                steps.push(DiagnosticStep {
                    step: "proxy_location".into(),
                    ok: false,
                    detail: format!("Handshake OK, GeoIP unreachable ({err})"),
                });
            }
        }
    }

    ProxyTestResult {
        ok: true,
        status,
        scheme: Some(scheme_l),
        geo,
        steps,
    }
}

#[cfg(test)]
mod hardening_tests;
#[cfg(test)]
mod repair_tests;
#[cfg(test)]
mod geoip_tz_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn test_mock_socks5_auth_probe_and_relay() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = srv.accept().await else { break };
                tokio::spawn(async move {
                    let mut h = [0u8; 2];
                    if s.read_exact(&mut h).await.is_err() { return; }
                    let mut m = vec![0u8; h[1] as usize];
                    if s.read_exact(&mut m).await.is_err() { return; }
                    let _ = s.write_all(&[5, 2]).await;
                    let mut ah = [0u8; 2];
                    if s.read_exact(&mut ah).await.is_err() { return; }
                    let mut u = vec![0u8; ah[1] as usize];
                    if s.read_exact(&mut u).await.is_err() { return; }
                    let mut pl = [0u8; 1];
                    if s.read_exact(&mut pl).await.is_err() { return; }
                    let mut p = vec![0u8; pl[0] as usize];
                    if s.read_exact(&mut p).await.is_err() { return; }
                    let ok = u == b"alice" && p == b"s3cr3t";
                    let _ = s.write_all(&[1, if ok { 0 } else { 1 }]).await;
                });
            }
        });

        let ok = test_proxy_connection_full("socks5", "127.0.0.1", port, "alice", "s3cr3t", 3, false).await;
        assert!(ok.ok, "expected valid auth to pass: {:?}", ok);
        let bad = test_proxy_connection_full("socks5", "127.0.0.1", port, "alice", "wrong", 3, false).await;
        assert!(!bad.ok, "expected wrong auth to fail");
    }

    #[tokio::test]
    async fn test_socks5_udp_associate_relay_roundtrip() {
        // Upstream mock authenticated SOCKS5 server supporting UDP ASSOCIATE echo
        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_udp_port = upstream_udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, src)) = upstream_udp.recv_from(&mut buf).await {
                let _ = upstream_udp.send_to(&buf[..n], src).await;
            }
        });

        let upstream_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_tcp.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream_tcp.accept().await {
                let mut h = [0u8; 2];
                let _ = s.read_exact(&mut h).await;
                let mut m = vec![0u8; h[1] as usize];
                let _ = s.read_exact(&mut m).await;
                let _ = s.write_all(&[5, 2]).await;
                let mut ah = [0u8; 2];
                let _ = s.read_exact(&mut ah).await;
                let mut u = vec![0u8; ah[1] as usize];
                let _ = s.read_exact(&mut u).await;
                let mut pl = [0u8; 1];
                let _ = s.read_exact(&mut pl).await;
                let mut p = vec![0u8; pl[0] as usize];
                let _ = s.read_exact(&mut p).await;
                let _ = s.write_all(&[1, 0]).await;

                // Read UDP ASSOCIATE request (10 bytes for IPv4 0.0.0.0:0)
                let mut req = [0u8; 10];
                let _ = s.read_exact(&mut req).await;
                assert_eq!(req[1], 3, "expected CMD=0x03 UDP ASSOCIATE");
                let mut rep = [5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                rep[8..10].copy_from_slice(&upstream_udp_port.to_be_bytes());
                let _ = s.write_all(&rep).await;
                let mut hold = [0u8; 8];
                let _ = s.read(&mut hold).await;
            }
        });

        let mut relay = start_native_socks5_relay(
            "127.0.0.1".into(),
            upstream_port,
            "u".into(),
            "p".into(),
        )
        .await
        .unwrap();

        let mut ctrl = TcpStream::connect(("127.0.0.1", relay.local_port()))
            .await
            .unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        let local_udp_port = u16::from_be_bytes([rep[8], rep[9]]);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x14\xe9STUN_UDP_OK";
        client_udp
            .send_to(pkt, ("127.0.0.1", local_udp_port))
            .await
            .unwrap();
        let mut echo = [0u8; 256];
        let (n, _) = timeout(Duration::from_secs(3), client_udp.recv_from(&mut echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echo[..n], pkt);
        drop(ctrl);
        relay.stop();
    }

    #[tokio::test]
    async fn test_http_403_rejected_and_https_initiates_real_tls() {
        // 1. Mock HTTP proxy returning 403 Forbidden MUST fail (`ok == false`)
        let srv_403 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_403 = srv_403.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = srv_403.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            }
        });
        let r403 = test_proxy_connection_full("http", "127.0.0.1", port_403, "", "", 3, false).await;
        assert!(!r403.ok, "HTTP 403 must NOT be treated as connected: {:?}", r403);
        assert_eq!(r403.status, "failed");

        // 2. Mock HTTP proxy returning 200 Connection Established MUST pass
        let srv_200 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_200 = srv_200.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = srv_200.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
            }
        });
        let r200 = test_proxy_connection_full("http", "127.0.0.1", port_200, "", "", 3, false).await;
        assert!(r200.ok, "HTTP 200 should pass: {:?}", r200);

        // 3. `https` scheme MUST send a real TLS ClientHello record (0x16 0x03), NEVER plaintext CONNECT!
        let srv_tls_spy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port_tls_spy = srv_tls_spy.local_addr().unwrap().port();
        let (tx, rx) = oneshot::channel::<Vec<u8>>();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = srv_tls_spy.accept().await {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let _ = tx.send(buf[..n].to_vec());
            }
        });
        let r_tls = test_proxy_connection_full("https", "127.0.0.1", port_tls_spy, "", "", 3, false).await;
        assert!(!r_tls.ok, "TLS handshake against non-TLS socket must fail");
        let first_bytes = rx.await.unwrap();
        assert!(
            first_bytes.len() >= 2 && first_bytes[0] == 0x16 && first_bytes[1] == 0x03,
            "expected real TLS ClientHello (0x16 0x03), got: {:?}",
            &first_bytes[..first_bytes.len().min(16)]
        );
    }

    #[test]
    fn test_host_crlf_and_http_200_parser_strictness() {
        assert!(validate_host_str("proxy.example.com").is_ok());
        assert!(validate_host_str("2001:db8::1").is_ok());
        assert!(validate_host_str("[2001:db8::1]").is_ok());
        assert!(validate_host_str("[::1]").is_ok());
        assert!(validate_host_str("[not-ipv6]").is_err());
        assert!(validate_host_str("[::1").is_err());
        assert!(validate_host_str("evil.com\r\nX-Injected: 1").is_err());
        assert!(validate_host_str("1.2.3.4 , EXCLUDE *").is_err());
        assert!(validate_host_str(&"a".repeat(256)).is_err());

        assert!(is_http_200_status_line("HTTP/1.1 200 Connection Established"));
        assert!(is_http_200_status_line("HTTP/1.0 200 OK"));
        assert!(!is_http_200_status_line("HTTP/1.1 403 Forbidden (code 2001)"));
        assert!(!is_http_200_status_line("HTTP/1.1 407 Proxy Auth Required 200"));
        assert!(!is_http_200_status_line("200 OK"));

        let (tls, h, p, path) = parse_http_url("http://[::1]:8080/geoip").unwrap();
        assert!(!tls && h == "::1" && p == 8080 && path == "/geoip");
        let (tls2, h2, p2, path2) = parse_http_url("https://ipwho.is/").unwrap();
        assert!(tls2 && h2 == "ipwho.is" && p2 == 443 && path2 == "/");

        let e_10054 = std::io::Error::from_raw_os_error(10054);
        assert!(is_transient_udp_err(&e_10054));
        let e_rst = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(is_transient_udp_err(&e_rst));
    }

    #[tokio::test]
    async fn test_squid_rejects_connect_80_works_via_absolute_uri() {
        // Mock Squid proxy: rejects CONNECT *:80 with 403 Forbidden, serves GET http://... cleanly
        let squid = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let squid_port = squid.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = squid.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    while buf.len() < 8192 {
                        let Ok(n) = s.read(&mut tmp).await else { return };
                        if n == 0 { return; }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req = String::from_utf8_lossy(&buf);
                    let first = req.lines().next().unwrap_or("");
                    if first.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                    } else if first.starts_with("GET http://") {
                        let body = r#"{"status":"success","query":"203.0.113.88","countryCode":"US","timezone":"America/New_York"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    }
                });
            }
        });

        // 1. GeoIP lookup via Squid must succeed using absolute-URI GET
        let geo_val = http_get_json_via_proxy(
            "http",
            "127.0.0.1",
            squid_port,
            "u",
            "p",
            "http://example.invalid/geoip",
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(geo_val["query"], "203.0.113.88");

        // 2. Local SOCKS5 -> HTTP relay over Squid must fall back to absolute-URI on CONNECT :80 403
        let mut relay = start_native_http_relay("127.0.0.1".into(), squid_port, "u".into(), "p".into())
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c.read_exact(&mut g).await.unwrap();
        let dom = b"example.invalid";
        let mut s5req = vec![5u8, 1, 0, 3, dom.len() as u8];
        s5req.extend_from_slice(dom);
        s5req.extend_from_slice(&80u16.to_be_bytes());
        c.write_all(&s5req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        c.write_all(b"GET /geoip HTTP/1.1\r\nHost: example.invalid\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        c.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("203.0.113.88"), "expected Squid absolute-URI response, got: {resp_str}");
        relay.stop();
    }

    #[tokio::test]
    async fn test_ssh_banner_only_and_fragmented_http_and_tcp_only_socks5_probe() {
        // 1. Banner-only fake SSH server MUST fail test_proxy_connection_full (real auth required!)
        let fake_ssh = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake_ssh_port = fake_ssh.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = fake_ssh.accept().await else { break };
                tokio::spawn(async move {
                    let _ = s.write_all(b"SSH-2.0-OpenSSH_9.0\r\n").await;
                    let _ = s.shutdown().await;
                });
            }
        });
        let ssh_res = test_proxy_connection_full("ssh", "127.0.0.1", fake_ssh_port, "root", "wrong", 3, false).await;
        assert!(!ssh_res.ok, "banner-only SSH server must NOT report ok=true: {:?}", ssh_res);

        // 2. Fragmented HTTP 200 response (arriving 1 chunk at a time) must still pass!
        let frag_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frag_port = frag_http.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = frag_http.accept().await {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                for part in [b"HTTP/".as_slice(), b"1.1 ", b"200 ", b"OK\r\n\r\n"] {
                    let _ = s.write_all(part).await;
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        });
        let frag_res = test_proxy_connection_full("http", "127.0.0.1", frag_port, "", "", 3, false).await;
        assert!(frag_res.ok, "fragmented HTTP 200 response must pass: {:?}", frag_res);

        // 3. TCP-only SOCKS5 server returning REP=0x07 on CMD=0x03 -> probe returns false & relay blackholes UDP
        let tcp_only_s5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_only_port = tcp_only_s5.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = tcp_only_s5.accept().await else { break };
                tokio::spawn(async move {
                    let mut h = [0u8; 2];
                    if s.read_exact(&mut h).await.is_err() { return; }
                    let mut m = vec![0u8; h[1] as usize];
                    if s.read_exact(&mut m).await.is_err() { return; }
                    let _ = s.write_all(&[5, 0]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() { return; }
                    // Reject UDP ASSOCIATE with REP=0x07
                    let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                });
            }
        });
        assert!(
            !probe_socks5_udp_support("127.0.0.1", tcp_only_port, "", "", 2).await,
            "TCP-only SOCKS5 returning REP=0x07 must probe as UDP unsupported"
        );
        let mut relay = start_native_socks5_relay("127.0.0.1".into(), tcp_only_port, "".into(), "".into())
            .await
            .unwrap();
        let mut ctrl = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl.read_exact(&mut g).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0, "TCP-only SOCKS5 relay should blackhole UDP ASSOCIATE (REP=0x00) instead of triggering direct fallback");
        relay.stop();
    }

    #[tokio::test]
    async fn test_https_403_fails_fast_and_ipwhois_error_rejected() {
        // 1. ipwho.is rate-limit/error JSON (`success: false` with an `ip` field) MUST be rejected!
        let err_json = serde_json::json!({
            "ip": "1.2.3.4",
            "success": false,
            "message": "You've hit the monthly limit"
        });
        assert!(
            parse_geo_json(&err_json, 12.0).is_err(),
            "ipwho.is success=false must fail GeoIP instead of fabricating US/NYC defaults"
        );

        // 2. Squid returning 403 on CONNECT :443 must fail IMMEDIATELY (not hang 15s waiting for HTTP head!)
        let sq403 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sq403_port = sq403.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = sq403.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                });
            }
        });
        let mut relay = start_native_http_relay("127.0.0.1".into(), sq403_port, "".into(), "".into())
            .await
            .unwrap();

        // 2a. Port 443 -> immediate SOCKS5 error reply (REP=0x02) in < 1s
        let t0 = Instant::now();
        let mut c443 = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c443.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c443.read_exact(&mut g).await.unwrap();
        let dom = b"blocked.example";
        let mut req443 = vec![5u8, 1, 0, 3, dom.len() as u8];
        req443.extend_from_slice(dom);
        req443.extend_from_slice(&443u16.to_be_bytes());
        c443.write_all(&req443).await.unwrap();
        let mut rep443 = [0u8; 10];
        c443.read_exact(&mut rep443).await.unwrap();
        assert_ne!(rep443[1], 0, "403 on port 443 must NOT reply SOCKS5 success");
        assert!(t0.elapsed() < Duration::from_secs(2), "port 443 403 took too long: {:?}", t0.elapsed());

        // 2b. Non-443 port (8443) with TLS ClientHello bytes -> aborts immediately without 15s hang!
        let t1 = Instant::now();
        let mut c8443 = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c8443.write_all(&[5, 1, 0]).await.unwrap();
        c8443.read_exact(&mut g).await.unwrap();
        let mut req8443 = vec![5u8, 1, 0, 3, dom.len() as u8];
        req8443.extend_from_slice(dom);
        req8443.extend_from_slice(&8443u16.to_be_bytes());
        c8443.write_all(&req8443).await.unwrap();
        let mut rep8443 = [0u8; 10];
        c8443.read_exact(&mut rep8443).await.unwrap();
        // Send TLS ClientHello record header (no \r\n\r\n)
        c8443.write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]).await.unwrap();
        let mut drain = [0u8; 16];
        let n = timeout(Duration::from_secs(2), c8443.read(&mut drain)).await.unwrap().unwrap_or(0);
        assert_eq!(n, 0, "non-HTTP TLS payload on 403 port must close immediately");
        assert!(t1.elapsed() < Duration::from_secs(2), "TLS ClientHello on 403 port hung: {:?}", t1.elapsed());
        relay.stop();
    }

    #[tokio::test]
    async fn test_real_ssh_auth_direct_tcpip_and_session_drop_reconnect() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct TestSshHandler {
            echo_port: u16,
            active_session_drop: Arc<tokio::sync::Mutex<Option<oneshot::Sender<()>>>>,
        }

        #[async_trait::async_trait]
        impl russh::server::Handler for TestSshHandler {
            type Error = russh::Error;

            async fn auth_password(
                &mut self,
                user: &str,
                password: &str,
            ) -> std::result::Result<russh::server::Auth, Self::Error> {
                if user == "alice" && password == "s3cr3t" {
                    Ok(russh::server::Auth::Accept)
                } else {
                    Ok(russh::server::Auth::Reject {
                        proceed_with_methods: None,
                    })
                }
            }

            async fn channel_open_direct_tcpip(
                &mut self,
                channel: russh::Channel<russh::server::Msg>,
                _host_to_connect: &str,
                _port_to_connect: u32,
                _originator_address: &str,
                _originator_port: u32,
                _session: &mut russh::server::Session,
            ) -> std::result::Result<bool, Self::Error> {
                let echo_port = self.echo_port;
                let mut stream = channel.into_stream();
                tokio::spawn(async move {
                    if let Ok(mut target) = TcpStream::connect(("127.0.0.1", echo_port)).await {
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                    }
                });
                let _ = &self.active_session_drop;
                Ok(true)
            }
        }

        // Local TCP echo target behind SSH tunnel
        let echo_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_srv.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        if n > 0 {
                            let _ = s.write_all(&buf[..n]).await;
                        }
                    }
                });
            }
        });

        let key = russh::keys::ssh_key::PrivateKey::from(
            russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]),
        );
        let ssh_cfg = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(10)),
            ..Default::default()
        });

        let ssh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ssh_port = ssh_listener.local_addr().unwrap().port();
        let conn_count = Arc::new(AtomicUsize::new(0));
        let drop_slot: Arc<tokio::sync::Mutex<Option<oneshot::Sender<()>>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let cc_clone = conn_count.clone();
        let ds_clone = drop_slot.clone();
        let cfg_clone = ssh_cfg.clone();

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = ssh_listener.accept().await else { break };
                cc_clone.fetch_add(1, Ordering::SeqCst);
                let cfg = cfg_clone.clone();
                let ds = ds_clone.clone();
                let (kill_tx, kill_rx) = oneshot::channel::<()>();
                *ds.lock().await = Some(kill_tx);
                tokio::spawn(async move {
                    let handler = TestSshHandler {
                        echo_port,
                        active_session_drop: ds,
                    };
                    if let Ok(rs) = russh::server::run_stream(cfg, tcp, handler).await {
                        let h = rs.handle();
                        tokio::select! {
                            _ = rs => {}
                            _ = kill_rx => {
                                let _ = h
                                    .disconnect(
                                        russh::Disconnect::ByApplication,
                                        "server killed".into(),
                                        "en".into(),
                                    )
                                    .await;
                            }
                        }
                    }
                });
            }
        });

        // 1. Real SSH auth check: valid creds -> ok=true, wrong creds -> ok=false!
        let ok_res = test_proxy_connection_full("ssh", "127.0.0.1", ssh_port, "alice", "s3cr3t", 4, false).await;
        assert!(ok_res.ok, "valid SSH credentials must pass real auth: {:?}", ok_res);
        let bad_res = test_proxy_connection_full("ssh", "127.0.0.1", ssh_port, "alice", "wrongpass", 4, false).await;
        assert!(!bad_res.ok, "wrong SSH password must fail real auth: {:?}", bad_res);

        // 2. Real SSH dynamic SOCKS5 relay forwards direct-tcpip traffic
        let mut relay = start_native_ssh_socks5_relay(
            "127.0.0.1".into(),
            ssh_port,
            "alice".into(),
            "s3cr3t".into(),
        )
        .await
        .unwrap();

        async fn socks5_echo(port: u16, msg: &[u8]) -> Result<Vec<u8>> {
            let mut c = TcpStream::connect(("127.0.0.1", port)).await?;
            c.write_all(&[5, 1, 0]).await?;
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await?;
            let mut req = vec![5u8, 1, 0, 1, 127, 0, 0, 1];
            req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&req).await?;
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await?;
            if rep[1] != 0 {
                bail!("socks5 connect rep={}", rep[1]);
            }
            c.write_all(msg).await?;
            let mut out = vec![0u8; msg.len()];
            c.read_exact(&mut out).await?;
            Ok(out)
        }

        let r1 = socks5_echo(relay.local_port(), b"SSH_ROUND_1").await.unwrap();
        assert_eq!(&r1, b"SSH_ROUND_1");

        // 3. Abruptly kill the live SSH server session -> next SOCKS5 request MUST transparently reconnect!
        let conns_before = conn_count.load(Ordering::SeqCst);
        if let Some(kill) = drop_slot.lock().await.take() {
            let _ = kill.send(());
        }
        tokio::time::sleep(Duration::from_millis(80)).await;

        let r2 = socks5_echo(relay.local_port(), b"SSH_RECONNECT_OK").await.unwrap();
        assert_eq!(&r2, b"SSH_RECONNECT_OK");
        assert!(
            conn_count.load(Ordering::SeqCst) > conns_before,
            "expected SshSessionPool to establish a fresh SSH session after server drop"
        );

        relay.stop();
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_v4_udp_peer_pinning_and_atyp03_rejected_without_local_dns() {
        // 1. Upstream SOCKS5 server returning ATYP=0x03 domain on UDP ASSOCIATE MUST be rejected!
        let bad_s5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = bad_s5.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = bad_s5.accept().await else { break };
                tokio::spawn(async move {
                    let mut h = [0u8; 2];
                    if s.read_exact(&mut h).await.is_err() { return; }
                    let mut m = vec![0u8; h[1] as usize];
                    if s.read_exact(&mut m).await.is_err() { return; }
                    let _ = s.write_all(&[5, 0]).await;
                    let mut req = [0u8; 10];
                    if s.read_exact(&mut req).await.is_err() { return; }
                    let dom = b"dns-leak-canary.invalid";
                    let mut rep = vec![5u8, 0, 0, 3, dom.len() as u8];
                    rep.extend_from_slice(dom);
                    rep.extend_from_slice(&9999u16.to_be_bytes());
                    let _ = s.write_all(&rep).await;
                });
            }
        });
        assert!(
            !probe_socks5_udp_support("127.0.0.1", bad_port, "", "", 2).await,
            "UDP ASSOCIATE returning ATYP=0x03 must fail probe"
        );
        let mut bad_relay = start_native_socks5_relay("127.0.0.1".into(), bad_port, "".into(), "".into())
            .await
            .unwrap();
        let mut ctrl_bad = TcpStream::connect(("127.0.0.1", bad_relay.local_port())).await.unwrap();
        ctrl_bad.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        ctrl_bad.read_exact(&mut g).await.unwrap();
        ctrl_bad.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep_bad = [0u8; 10];
        ctrl_bad.read_exact(&mut rep_bad).await.unwrap();
        // proxy#0: an ATYP=0x03 upstream UDP reply is never resolved; the browser now gets a
        // SUCCESS reply backed by a local blackhole (an error reply would make Chromium fall
        // back to direct host UDP STUN).
        assert_eq!(rep_bad[1], 0, "ATYP=0x03 UDP reply must be blackholed with REP=0x00");
        assert_eq!(&rep_bad[4..8], &[127, 0, 0, 1]);
        assert_ne!(u16::from_be_bytes([rep_bad[8], rep_bad[9]]), 0);
        bad_relay.stop();

        // 2. UDP client peer pinning: second local socket CANNOT hijack replies from pinned client!
        let upstream_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_udp_port = upstream_udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, src)) = upstream_udp.recv_from(&mut buf).await {
                let _ = upstream_udp.send_to(&buf[..n], src).await;
            }
        });
        let upstream_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_tcp.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = upstream_tcp.accept().await {
                let mut h = [0u8; 2];
                let _ = s.read_exact(&mut h).await;
                let mut m = vec![0u8; h[1] as usize];
                let _ = s.read_exact(&mut m).await;
                let _ = s.write_all(&[5, 0]).await;
                let mut req = [0u8; 10];
                let _ = s.read_exact(&mut req).await;
                let mut rep = [5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                rep[8..10].copy_from_slice(&upstream_udp_port.to_be_bytes());
                let _ = s.write_all(&rep).await;
                let mut hold = [0u8; 8];
                let _ = s.read(&mut hold).await;
            }
        });

        let mut relay = start_native_socks5_relay("127.0.0.1".into(), upstream_port, "".into(), "".into())
            .await
            .unwrap();
        let mut ctrl = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        ctrl.write_all(&[5, 1, 0]).await.unwrap();
        ctrl.read_exact(&mut g).await.unwrap();
        ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        let local_udp_port = u16::from_be_bytes([rep[8], rep[9]]);

        // Malformed non-SOCKS5 datagram from attacker first must NOT pin attacker!
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker.send_to(b"GARBAGE_HIJACK", ("127.0.0.1", local_udp_port)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // Legitimate client sends first valid SOCKS5 UDP datagram -> permanently pinned!
        let legit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt1 = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x14\xe9LEGIT_1";
        legit.send_to(pkt1, ("127.0.0.1", local_udp_port)).await.unwrap();
        let mut echo = [0u8; 256];
        let (n1, _) = timeout(Duration::from_secs(2), legit.recv_from(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo[..n1], pkt1);

        // Now attacker sends a valid SOCKS5 UDP datagram -> MUST be dropped & NOT receive reply or steal pin!
        let attack_pkt = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x14\xe9HIJACK_ATTEMPT";
        attacker.send_to(attack_pkt, ("127.0.0.1", local_udp_port)).await.unwrap();
        assert!(
            timeout(Duration::from_millis(200), attacker.recv_from(&mut echo)).await.is_err(),
            "unpinned second UDP socket must NOT receive echoed reply"
        );

        // Legit client still receives its own subsequent replies!
        let pkt2 = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x14\xe9LEGIT_2";
        legit.send_to(pkt2, ("127.0.0.1", local_udp_port)).await.unwrap();
        let (n2, _) = timeout(Duration::from_secs(2), legit.recv_from(&mut echo)).await.unwrap().unwrap();
        assert_eq!(&echo[..n2], pkt2);

        drop(ctrl);
        relay.stop();
    }

    #[tokio::test]
    async fn test_v5_b6_chunked_overflow_te_matching_keepalive_geoip_and_403_close() {
        // 1. Huge hex chunk size MUST return Err (never panic or overflow!)
        assert!(decode_chunked_body(b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"fffffffffffffffe\r\nhello\r\n0\r\n\r\n").is_err());

        // 2. Transfer-Encoding header matching handles whitespace & comma lists
        assert!(header_has_chunked_te("HTTP/1.1 200 OK\r\nTransfer-Encoding:  gzip, chunked\r\n"));
        assert!(header_has_chunked_te("HTTP/1.1 200 OK\r\ntransfer-encoding:\tCHUNKED\r\n"));
        assert!(!header_has_chunked_te("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n"));

        let chunked_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  gzip, chunked\r\n\r\n15\r\n{\"query\":\"198.51.100.\r\n4\r\n77\"}\r\n0\r\n\r\n";
        let (_, parsed) = parse_http_json_response(chunked_resp).unwrap();
        assert_eq!(parsed["query"], "198.51.100.77");

        // 3. Keep-alive mock GeoIP proxy that NEVER closes TCP socket returns immediately (< 1s)!
        let ka_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ka_port = ka_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ka_srv.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf);
                    if req.contains("/chunked") {
                        let body = r#"{"status":"success","query":"203.0.113.55","countryCode":"DE","timezone":"Europe/Berlin"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding:  chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let body = r#"{"status":"success","query":"203.0.113.54","countryCode":"JP","timezone":"Asia/Tokyo"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                    // Deliberately keep socket open for 10 seconds to prove GeoIP client does not hang!
                    tokio::time::sleep(Duration::from_secs(10)).await;
                });
            }
        });

        let t0 = Instant::now();
        let g1 = http_get_json_via_proxy("http", "127.0.0.1", ka_port, "", "", "http://example.invalid/cl", Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(g1["query"], "203.0.113.54");
        assert!(t0.elapsed() < Duration::from_secs(2), "keep-alive Content-Length GeoIP stalled: {:?}", t0.elapsed());

        let t1 = Instant::now();
        let g2 = http_get_json_via_proxy("http", "127.0.0.1", ka_port, "", "", "http://example.invalid/chunked", Duration::from_secs(4))
            .await
            .unwrap();
        assert_eq!(g2["query"], "203.0.113.55");
        assert!(t1.elapsed() < Duration::from_secs(2), "keep-alive chunked GeoIP stalled: {:?}", t1.elapsed());

        // 4. Plain-HTTP 403 fallback rewrites response Connection: keep-alive -> Connection: close and closes cleanly!
        let ka_squid = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ka_squid_port = ka_squid.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ka_squid.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                    } else if req.starts_with("GET http://") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK").await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                });
            }
        });
        let mut relay = start_native_http_relay("127.0.0.1".into(), ka_squid_port, "u".into(), "p".into())
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c.read_exact(&mut g).await.unwrap();
        let dom = b"example.invalid";
        let mut s5req = vec![5u8, 1, 0, 3, dom.len() as u8];
        s5req.extend_from_slice(dom);
        s5req.extend_from_slice(&80u16.to_be_bytes());
        c.write_all(&s5req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);
        c.write_all(b"GET /first HTTP/1.1\r\nHost: example.invalid\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let t2 = Instant::now();
        timeout(Duration::from_secs(3), c.read_to_end(&mut resp)).await.unwrap().unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.to_ascii_lowercase().contains("connection: close"), "expected forced Connection: close, got: {resp_str}");
        assert!(resp_str.ends_with("\r\n\r\nOK"));
        assert!(t2.elapsed() < Duration::from_secs(2));
        relay.stop();

        // 5. Strict RFC 1123 host validation rejects wildcards, delimiters, and trailing CRLF/whitespace
        assert!(!is_valid_host_str("*"));
        assert!(!is_valid_host_str("*.example.com"));
        assert!(!is_valid_host_str("1.2.3.4 EXCLUDE *"));
        assert!(!is_valid_host_str("-bad.example.com"));
        assert!(!is_valid_host_str("bad-.example.com"));
        assert!(!is_valid_host_str("a..b.com"));
        assert!(!is_valid_host_str("example.com\r\n"));
        assert!(!is_valid_host_str(" example.com"));
        assert!(is_valid_host_str("proxy-01.example.com"));
        assert!(is_valid_host_str("127.0.0.1"));
        assert!(is_valid_host_str("[::1]"));

        // 6. Truncated chunked body without terminating `0\r\n` & conflicting Content-Length rejected
        assert!(decode_chunked_body(b"5\r\nhello\r\n").is_err());
        assert!(decode_chunked_body(b"").is_err());
        assert!(header_content_length_strict("POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 10\r\n").is_err());
        assert_eq!(header_content_length_strict("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n").unwrap(), Some(5));

        // 7. Pipelined HTTP/1.1 requests over 403 fallback MUST NOT smuggle second unrewritten request to upstream
        let smuggled_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let smuggled_flag = smuggled_seen.clone();
        let pipe_squid = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pipe_port = pipe_squid.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = pipe_squid.accept().await else { break };
                let flag = smuggled_flag.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/smuggled") {
                        flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    if req.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                    } else if req.starts_with("GET http://") || req.starts_with("POST http://") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nDONE").await;
                        // Wait briefly to see if any smuggled trailing bytes arrive
                        let mut extra = [0u8; 512];
                        if let Ok(Ok(m)) = timeout(Duration::from_millis(200), s.read(&mut extra)).await {
                            if m > 0 && String::from_utf8_lossy(&extra[..m]).contains("/smuggled") {
                                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                        }
                    }
                });
            }
        });
        let mut pipe_relay = start_native_http_relay("127.0.0.1".into(), pipe_port, "u".into(), "p".into())
            .await
            .unwrap();
        for payload in [
            b"GET /first HTTP/1.1\r\nHost: example.invalid\r\nConnection: keep-alive\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: example.invalid\r\n\r\n".as_slice(),
            b"POST /chunk HTTP/1.1\r\nHost: example.invalid\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Tr: 1\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: example.invalid\r\n\r\n".as_slice(),
        ] {
            let mut c = TcpStream::connect(("127.0.0.1", pipe_relay.local_port())).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let dom = b"example.invalid";
            let mut s5req = vec![5u8, 1, 0, 3, dom.len() as u8];
            s5req.extend_from_slice(dom);
            s5req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&s5req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0);
            c.write_all(payload).await.unwrap();
            let mut resp = Vec::new();
            timeout(Duration::from_secs(3), c.read_to_end(&mut resp)).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&resp).ends_with("DONE"));
        }
        assert!(
            !smuggled_seen.load(std::sync::atomic::Ordering::SeqCst),
            "pipelined second request must NEVER be forwarded unrewritten after 403 fallback"
        );
        pipe_relay.stop();
    }

    #[tokio::test]
    async fn test_p0_test_proxy_fail_closed_on_incomplete_config() {
        let direct = test_proxy_connection_full("none", "", 0, "", "", 2, false).await;
        assert!(direct.ok);

        let port0 = test_proxy_connection_full("socks5", "127.0.0.1", 0, "", "", 2, false).await;
        assert!(!port0.ok && port0.status == "failed", "socks5 port=0 must fail closed: {:?}", port0);

        let no_host = test_proxy_connection_full("http", "", 8080, "", "", 2, false).await;
        assert!(!no_host.ok && no_host.status == "failed", "http empty host must fail closed: {:?}", no_host);
    }

    #[test]
    fn test_v211_ssh_host_key_tofu_mitm_and_strict_mode() {
        let kh = std::env::temp_dir().join(format!(
            "km_ssh_kh_{}.txt",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&kh);

        // Strict mode MUST reject unknown host
        assert!(
            !verify_or_pin_ssh_host_key("ssh.example.test", 2222, "ssh-ed25519", "SHA256:AAAA1111", true, Some(&kh)).unwrap(),
            "strict mode must reject unknown SSH host key"
        );
        // TOFU mode pins key on first contact
        assert!(
            verify_or_pin_ssh_host_key("ssh.example.test", 2222, "ssh-ed25519", "SHA256:AAAA1111", false, Some(&kh)).unwrap(),
            "TOFU mode must pin first-seen key"
        );
        // Repeat contact with identical key passes even in strict mode
        assert!(
            verify_or_pin_ssh_host_key("ssh.example.test", 2222, "ssh-ed25519", "SHA256:AAAA1111", true, Some(&kh)).unwrap(),
            "matching pinned key must pass"
        );
        // Active MITM presenting a DIFFERENT key MUST be rejected!
        assert!(
            !verify_or_pin_ssh_host_key("ssh.example.test", 2222, "ssh-ed25519", "SHA256:MITM_EVIL", false, Some(&kh)).unwrap(),
            "mismatched SSH host key must be rejected (MITM blocked)"
        );

        let _ = std::fs::remove_file(&kh);
    }

    #[test]
    fn test_v211_geoip_validation_blocks_spoofed_ip_tz_coords() {
        // XSS / invalid IP rejected
        let bad_ip = serde_json::json!({
            "query": "198.51.100.1\";alert(1);//",
            "countryCode": "US",
            "timezone": "America/New_York",
            "lat": 40.7,
            "lon": -74.0
        });
        assert!(parse_geo_json(&bad_ip, 10.0).is_err(), "malformed IP must be rejected");

        // Bogus timezone rejected
        let bad_tz = serde_json::json!({
            "ip": "198.51.100.1",
            "country_code": "US",
            "timezone": "Evil/Tampered_TZ",
            "latitude": 40.7,
            "longitude": -74.0
        });
        assert!(parse_geo_json(&bad_tz, 10.0).is_err(), "invalid IANA timezone must be rejected");

        // Out-of-range latitude/longitude rejected
        let bad_coord = serde_json::json!({
            "ip": "198.51.100.1",
            "country_code": "US",
            "timezone": "America/New_York",
            "latitude": 999.123,
            "longitude": -999.456
        });
        assert!(parse_geo_json(&bad_coord, 10.0).is_err(), "out-of-range coords must be rejected");

        // Valid geojs.io string-encoded coordinates & ipapi.co country_name succeed
        let good = serde_json::json!({
            "ip": "198.51.100.42",
            "country_code": "de",
            "country_name": "Germany",
            "city": "Frankfurt",
            "timezone": "Europe/Berlin",
            "latitude": "50.1109",
            "longitude": "8.6821",
            "organization_name": "TestISP"
        });
        let info = parse_geo_json(&good, 12.3).unwrap();
        assert_eq!(info.ip, "198.51.100.42");
        assert_eq!(info.country_code, "DE");
        assert_eq!(info.timezone, "Europe/Berlin");
        assert!((info.latitude - 50.1109).abs() < 1e-4);
    }

    #[tokio::test]
    async fn test_v211_squid_403_rejects_cl_te_smuggling_and_relays_100_continue() {
        // 1. Unit check: CL+TE smuggling rejected at rewrite layer
        let cl_te = b"POST /smuggle HTTP/1.1\r\nHost: target.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked";
        assert!(
            rewrite_plain_http_for_proxy(cl_te, "target.local", 80, "").is_none(),
            "CL+TE request must be rejected per RFC 9112 §6.3"
        );

        // 2. Live relay check: upstream rejects CONNECT:80 with 403, then replies `100 Continue` + `200 OK`
        let up_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_srv.local_addr().unwrap().port();
        let cl_te_reached_upstream = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cl_te_flag = cl_te_reached_upstream.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = up_srv.accept().await else { break };
                let flag = cl_te_flag.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("/smuggle") {
                        flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    if req.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
                    } else if req.starts_with("POST http://") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nSUCCESS",
                            )
                            .await;
                    }
                });
            }
        });

        let mut relay = start_native_http_relay("127.0.0.1".into(), up_port, "u".into(), "p".into())
            .await
            .unwrap();

        // Send Expect: 100-continue POST -> MUST receive BOTH 100 Continue and 200 OK SUCCESS!
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let dom = b"target.local";
            let mut s5req = vec![5u8, 1, 0, 3, dom.len() as u8];
            s5req.extend_from_slice(dom);
            s5req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&s5req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0);
            c.write_all(b"POST /upload HTTP/1.1\r\nHost: target.local\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
            let mut resp = Vec::new();
            timeout(Duration::from_secs(3), c.read_to_end(&mut resp)).await.unwrap().unwrap();
            let txt = String::from_utf8_lossy(&resp);
            assert!(txt.contains("100 Continue"), "missing 100 Continue: {txt}");
            assert!(txt.contains("200 OK") && txt.ends_with("SUCCESS"), "missing final 200 OK body: {txt}");
        }

        // Send CL+TE smuggling request -> MUST receive 400 Bad Request and NEVER reach upstream!
        {
            let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            let mut g = [0u8; 2];
            c.read_exact(&mut g).await.unwrap();
            let dom = b"target.local";
            let mut s5req = vec![5u8, 1, 0, 3, dom.len() as u8];
            s5req.extend_from_slice(dom);
            s5req.extend_from_slice(&80u16.to_be_bytes());
            c.write_all(&s5req).await.unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            c.write_all(b"POST /smuggle HTTP/1.1\r\nHost: target.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                .await
                .unwrap();
            let mut resp = Vec::new();
            timeout(Duration::from_secs(3), c.read_to_end(&mut resp)).await.unwrap().unwrap();
            let txt = String::from_utf8_lossy(&resp);
            assert!(txt.contains("400 Bad Request"), "expected 400 on CL+TE: {txt}");
        }
        assert!(
            !cl_te_reached_upstream.load(std::sync::atomic::Ordering::SeqCst),
            "CL+TE smuggled request must never reach upstream proxy"
        );
        relay.stop();
    }

    #[tokio::test]
    async fn test_v211_stop_tunnel_aborts_active_tcp_and_dual_stack_localhost_probe() {
        // 1. Dual-stack localhost probe against IPv4 127.0.0.1-only mock HTTP proxy
        let echo_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_srv.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        let Ok(n) = s.read(&mut buf).await else { break };
                        if n == 0 { break; }
                        if s.write_all(&buf[..n]).await.is_err() { break; }
                    }
                });
            }
        });

        let up_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_http.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = up_http.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("CONNECT ") {
                        let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                        if let Ok(mut target) = TcpStream::connect(("127.0.0.1", echo_port)).await {
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut target).await;
                        }
                    }
                });
            }
        });

        // Probe via "localhost" (which may resolve ::1 first on Windows!) -> MUST succeed via IPv4 fallback!
        let probe = test_proxy_connection_full("http", "localhost", up_port, "", "", 4, false).await;
        assert!(probe.ok, "dual-stack localhost probe must fall back to IPv4: {:?}", probe);

        // 2. Establish active tunnel, verify echo works, call relay.stop(), verify active connection terminates!
        let mut relay = start_native_http_relay("127.0.0.1".into(), up_port, "".into(), "".into())
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c.read_exact(&mut g).await.unwrap();
        let mut s5req = vec![5u8, 1, 0, 1, 127, 0, 0, 1];
        s5req.extend_from_slice(&echo_port.to_be_bytes());
        c.write_all(&s5req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0);

        c.write_all(b"BEFORE_STOP").await.unwrap();
        let mut out = [0u8; 11];
        c.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"BEFORE_STOP");

        // Stop relay: active TCP tunnel MUST tear down immediately!
        relay.stop();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = c.write_all(b"AFTER_STOP").await;
        let mut after = [0u8; 16];
        let read_res = timeout(Duration::from_millis(500), c.read(&mut after)).await;
        assert!(
            matches!(read_res, Ok(Ok(0)) | Ok(Err(_))),
            "active TCP tunnel must close on relay.stop(), got: {:?}",
            read_res
        );
    }

    #[test]
    fn test_r2_http_smuggling_ssrf_chunk_plus_and_ssh_known_hosts_hardening() {
        // 1. Whitespace-before-colon header smuggling MUST be rejected
        assert!(rewrite_plain_http_for_proxy(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection : keep-alive",
            "example.com",
            80,
            ""
        )
        .is_none());
        assert!(rewrite_plain_http_for_proxy(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding : chunked",
            "example.com",
            80,
            ""
        )
        .is_none());
        // 2. obs-fold continuation line MUST be rejected
        assert!(rewrite_plain_http_for_proxy(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n X-Fold: bad",
            "example.com",
            80,
            ""
        )
        .is_none());
        // 3. Non-final or duplicate chunked TE MUST be rejected
        assert!(rewrite_plain_http_for_proxy(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, gzip",
            "example.com",
            80,
            ""
        )
        .is_none());
        assert!(rewrite_plain_http_for_proxy(
            b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, chunked",
            "example.com",
            80,
            ""
        )
        .is_none());
        // 4. Duplicate Host header MUST be rejected
        assert!(rewrite_plain_http_for_proxy(
            b"GET / HTTP/1.1\r\nHost: example.com\r\nHost: evil.com",
            "example.com",
            80,
            ""
        )
        .is_none());
        // 5. Absolute-URI authority mismatch (proxy SSRF confusion) MUST be rejected; matching authority allowed
        assert!(rewrite_plain_http_for_proxy(
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254",
            "example.com",
            80,
            ""
        )
        .is_none());
        assert!(rewrite_plain_http_for_proxy(
            b"GET https://example.com/secret HTTP/1.1\r\nHost: example.com",
            "example.com",
            80,
            ""
        )
        .is_none());
        assert!(rewrite_plain_http_for_proxy(
            b"GET http://example.com/ok HTTP/1.1\r\nHost: example.com",
            "example.com",
            80,
            ""
        )
        .is_some());
        // 6. Chunked body `+5` sign-prefix smuggling MUST be rejected
        assert!(decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert_eq!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), b"hello");

        // 7. SSH known_hosts rejects newline/whitespace injection and matches `[host]:22` syntax
        let tmp = std::env::temp_dir().join(format!("km_ssh_r2_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let kh = tmp.join("kh");
        let _ = std::fs::remove_file(&kh);
        assert!(!verify_or_pin_ssh_host_key("evil.com\n1.2.3.4", 22, "ssh-ed25519", "SHA256:aaa", false, Some(&kh)).unwrap());
        assert!(!verify_or_pin_ssh_host_key("good.example", 22, "ssh-ed25519\nevil", "SHA256:aaa", false, Some(&kh)).unwrap());
        assert!(!verify_or_pin_ssh_host_key("good.example", 22, "ssh-ed25519", "SHA256:aaa\nevil", false, Some(&kh)).unwrap());
        std::fs::write(&kh, "[openssh-p22.example]:22 ssh-ed25519 SHA256:P22KEY\n").unwrap();
        assert!(verify_or_pin_ssh_host_key("openssh-p22.example", 22, "ssh-ed25519", "SHA256:P22KEY", true, Some(&kh)).unwrap());
        assert!(!verify_or_pin_ssh_host_key("openssh-p22.example", 22, "ssh-ed25519", "SHA256:MITM", true, Some(&kh)).unwrap());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_round3_password_only_auth_and_host_validation_and_banner_sanitize() {
        // 1. Invalid upstream_host must be rejected immediately on relay startup
        assert!(
            start_native_socks5_relay_with_udp("bad host\r\n".into(), 1080, "".into(), "".into(), false)
                .await
                .is_err()
        );
        assert!(
            start_native_http_relay("bad host".into(), 8080, "".into(), "".into())
                .await
                .is_err()
        );

        // 2. Password-only SOCKS5 auth (`username=""`, `password="tok-only"`) MUST negotiate method 2 and authenticate
        let s5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s5_port = s5.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = s5.accept().await else { break };
                tokio::spawn(async move {
                    let mut h = [0u8; 2];
                    if s.read_exact(&mut h).await.is_err() { return; }
                    let mut m = vec![0u8; h[1] as usize];
                    if s.read_exact(&mut m).await.is_err() { return; }
                    if !m.contains(&2) {
                        let _ = s.write_all(&[5, 0xFF]).await;
                        return;
                    }
                    let _ = s.write_all(&[5, 2]).await;
                    let mut ah = [0u8; 2];
                    if s.read_exact(&mut ah).await.is_err() { return; }
                    let mut u = vec![0u8; ah[1] as usize];
                    if s.read_exact(&mut u).await.is_err() { return; }
                    let mut pl = [0u8; 1];
                    if s.read_exact(&mut pl).await.is_err() { return; }
                    let mut p = vec![0u8; pl[0] as usize];
                    if s.read_exact(&mut p).await.is_err() { return; }
                    let ok = u.is_empty() && p == b"tok-only";
                    let _ = s.write_all(&[1, if ok { 0 } else { 1 }]).await;
                });
            }
        });
        let s5_ok = test_proxy_connection_full("socks5", "127.0.0.1", s5_port, "", "tok-only", 3, false).await;
        assert!(s5_ok.ok, "password-only SOCKS5 auth must succeed: {:?}", s5_ok);
        let s5_bad = test_proxy_connection_full("socks5", "127.0.0.1", s5_port, "", "wrong", 3, false).await;
        assert!(!s5_bad.ok, "wrong password-only SOCKS5 auth must fail");

        // 3. Password-only HTTP proxy auth + control-char sanitization in response banner
        let hp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hp_port = hp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let expected = format!(
                "Proxy-Authorization: Basic {}",
                base64::engine::general_purpose::STANDARD.encode(":http-tok")
            );
            if let Ok((mut s, _)) = hp.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains(&expected) {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\x07\x1b[31mBanner\r\n\r\n")
                        .await;
                } else {
                    let _ = s.write_all(b"HTTP/1.1 407 Auth Required\r\n\r\n").await;
                }
            }
        });
        let hp_ok = test_proxy_connection_full("http", "127.0.0.1", hp_port, "", "http-tok", 3, false).await;
        assert!(hp_ok.ok, "password-only HTTP auth must succeed: {:?}", hp_ok);
        let detail = hp_ok
            .steps
            .iter()
            .find(|s| s.step == "http_connect")
            .map(|s| s.detail.as_str())
            .unwrap_or("");
        assert!(!detail.chars().any(char::is_control), "banner detail must strip control chars: {detail:?}");
    }
}
