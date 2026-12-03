//! Realistic offline fingerprint synthesizer & preset catalog seeded by `c.db`.
//!
//! Features:
//! - Exact Chromium GREASE brand + 3-brand permutation algorithm (`components/embedder_support/user_agent_utils.cc`)
//! - Real 60+ GPU PCI Device ID + Dawn/WebGPU microarchitecture mapper (plus explicit `0xXXXX` extraction)
//! - OS-strict `c.db` Visitor GPU filtering (rejects cross-OS Direct3D-on-macOS, NULL/Generic/SwiftShader)
//! - Seeded per-profile variance across optional OS fonts, taskbar/dock metrics, OS builds, and secondary voices

use std::path::Path;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto_ic::{load_visitor_catalog, VisitorEntry};

// Authentic built-in OS system fonts guaranteed present on stock Windows 10/11 installations
// (Never drop mandatory OS fonts — IPhey `cdn.iphey.com` FontFace `local(...)` & MixVisit check full stock coverage!)
const CORE_FONTS_WINDOWS: &[&str] = &[
    "Aldhabi", "Arial", "Arial Black", "Bahnschrift", "Calibri", "Calibri Light", "Cambria",
    "Cambria Math", "Candara", "Candara Light", "Comic Sans MS", "Consolas", "Constantia", "Corbel",
    "Corbel Light", "Courier New", "Ebrima", "Franklin Gothic Heavy", "Franklin Gothic Medium",
    "Gabriola", "Gadugi", "Georgia", "HoloLens MDL2 Assets", "Impact", "Ink Free", "Javanese Text",
    "Leelawadee UI", "Leelawadee UI Semilight", "Lucida Console", "Lucida Sans Unicode",
    "Malgun Gothic", "Malgun Gothic Semilight", "Marlett", "Microsoft Himalaya",
    "Microsoft JhengHei", "Microsoft JhengHei Light", "Microsoft JhengHei UI",
    "Microsoft JhengHei UI Light", "Microsoft New Tai Lue", "Microsoft PhagsPa",
    "Microsoft Sans Serif", "Microsoft Tai Le", "Microsoft YaHei", "Microsoft YaHei Light",
    "Microsoft YaHei UI", "Microsoft YaHei UI Light", "Microsoft Yi Baiti", "MingLiU-ExtB",
    "Mongolian Baiti", "MS Gothic", "MS PGothic", "MS UI Gothic", "MV Boli", "Myanmar Text",
    "Nirmala UI", "Nirmala UI Semilight", "NSimSun", "Palatino Linotype", "PMingLiU-ExtB",
    "Segoe MDL2 Assets", "Segoe Print", "Segoe Script", "Segoe UI", "Segoe UI Black",
    "Segoe UI Emoji", "Segoe UI Historic", "Segoe UI Light", "Segoe UI Semibold",
    "Segoe UI Semilight", "Segoe UI Symbol", "SimSun", "SimSun-ExtB", "Sitka Banner",
    "Sitka Display", "Sitka Heading", "Sitka Small", "Sitka Subheading", "Sitka Text", "Sylfaen",
    "Symbol", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana", "Webdings", "Wingdings",
    "Yu Gothic", "Yu Gothic Light", "Yu Gothic Medium", "Yu Gothic UI", "Yu Gothic UI Light",
    "Yu Gothic UI Semibold", "Yu Gothic UI Semilight",
];

// Built-in Windows 11-exclusive system fonts (only included when platformVersion >= 13.0.0, i.e. Win11)
const CORE_FONTS_WINDOWS_11: &[&str] = &[
    "Sans Serif Collection", "Segoe Fluent Icons", "Segoe UI Variable",
    "Segoe UI Variable Display", "Segoe UI Variable Small", "Segoe UI Variable Text",
];

// Genuine optional Windows fonts (Microsoft Office, Adobe, Visual Studio / developer packs) sampled per seed
const OPTIONAL_FONTS_WINDOWS: &[&str] = &[
    "Agency FB", "Algerian", "Aptos", "Arial Narrow", "Arial Rounded MT Bold", "Baskerville Old Face",
    "Bell MT", "Berlin Sans FB", "Bernard MT Condensed", "Bodoni MT", "Book Antiqua", "Bookman Old Style",
    "Bradley Hand ITC", "Britannic Bold", "Broadway", "Brush Script MT", "Californian FB", "Calisto MT",
    "Cascadia Code", "Cascadia Mono", "Castellar", "Centaur", "Century", "Century Gothic",
    "Century Schoolbook", "Chiller", "Colonna MT", "Cooper Black", "Copperplate Gothic Bold",
    "Curlz MT", "Dubai", "Edwardian Script ITC", "Elephant", "Engravers MT", "Eras Bold ITC",
    "Felix Titling", "Fira Code", "Footlight MT Light", "Forte", "Freestyle Script", "French Script MT",
    "Garamond", "Gigi", "Gill Sans MT", "Goudy Old Style", "Haettenschweiler", "Harlow Solid Italic",
    "Harrington", "High Tower Text", "Imprint MT Shadow", "Informal Roman", "JetBrains Mono",
    "Jokerman", "Juice ITC", "Kristen ITC", "Kunstler Script", "Lucida Bright", "Lucida Calligraphy",
    "Lucida Fax", "Lucida Handwriting", "Magneto", "Maiandra GD", "Mistral", "Modern No. 20",
    "Monotype Corsiva", "Niagara Engraved", "OCR A Extended", "Old English Text MT", "Onyx",
    "Palace Script MT", "Papyrus", "Parchment", "Perpetua", "Playbill", "Poor Richard", "Pristina",
    "Rage Italic", "Ravie", "Rockwell", "Script MT Bold", "Showcard Gothic", "Snap ITC", "Stencil",
    "Tempus Sans ITC", "Tw Cen MT", "Viner Hand ITC", "Vivaldi", "Vladimir Script", "Wide Latin",
    "Wingdings 2", "Wingdings 3",
];

// Authentic built-in OS system fonts guaranteed present on stock macOS 13-15 installations
const CORE_FONTS_MACOS: &[&str] = &[
    "American Typewriter", "American Typewriter Semibold", "Andale Mono", "Apple Braille",
    "Apple Chancery", "Apple Color Emoji", "Apple SD Gothic Neo", "Apple SD Gothic Neo ExtraBold",
    "Apple Symbols", "AppleGothic", "AppleMyungjo", "Arial", "Arial Black", "Arial Hebrew",
    "Arial Narrow", "Arial Rounded MT Bold", "Arial Unicode MS", "Avenir", "Avenir Black",
    "Avenir Heavy", "Avenir Light", "Avenir Medium", "Avenir Next", "Avenir Next Condensed",
    "Avenir Next Condensed Demi Bold", "Avenir Next Condensed Heavy",
    "Avenir Next Condensed Medium", "Avenir Next Condensed Ultra Light", "Avenir Next Demi Bold",
    "Avenir Next Heavy", "Avenir Next Medium", "Avenir Next Ultra Light", "Baskerville",
    "Big Caslon", "Bodoni 72", "Bradley Hand",
    "Brush Script MT", "Chalkboard", "Chalkboard SE", "Chalkduster", "Charter", "Cochin",
    "Comic Sans MS", "Copperplate", "Courier", "Courier New", "Didot", "Futura", "Futura Bold",
    "Galvji", "Geeza Pro", "Geneva", "Georgia", "Gill Sans", "Helvetica", "Helvetica Neue",
    "Herculanum", "Hiragino Kaku Gothic Pro", "Hiragino Kaku Gothic ProN",
    "Hiragino Kaku Gothic ProN W6", "Hiragino Maru Gothic Pro", "Hiragino Maru Gothic ProN",
    "Hiragino Mincho Pro", "Hiragino Mincho ProN", "Hiragino Mincho ProN W6", "Hiragino Sans",
    "Hiragino Sans W1", "Hiragino Sans W2", "Hiragino Sans W5", "Hiragino Sans W7", "Hoefler Text",
    "Impact", "InaiMathi", "InaiMathi Bold", "Kefa",
    "Kohinoor Bangla", "Kohinoor Devanagari", "Kohinoor Devanagari Medium", "Kohinoor Gujarati",
    "Kohinoor Telugu", "Lucida Grande", "Luminari", "Marker Felt", "Menlo", "Monaco",
    "MuktaMahee", "MuktaMahee Regular", "Myanmar MN", "Noteworthy",
    "Noto Sans Canadian Aboriginal", "Noto Sans Canadian Aboriginal Regular",
    "Noto Sans Gunjala Gondi", "Noto Sans Gunjala Gondi Regular",
    "Noto Sans Masaram Gondi", "Noto Sans Masaram Gondi Regular",
    "Noto Serif Yezidi", "Noto Serif Yezidi Regular",
    "Optima", "Palatino", "Papyrus", "Phosphate", "PingFang HK", "PingFang HK Light",
    "PingFang SC", "PingFang TC", "Rockwell", "San Francisco", "Savoye LET", "Seravek",
    "Seravek ExtraLight", "Seravek Light", "Seravek Medium", "SF Mono",
    "SF Pro", "SF Pro Display", "SF Pro Text", "SignPainter", "SignPainter-HouseScript Semibold",
    "Skia", "Snell Roundhand", "Songti SC", "STHeiti", "STIX Two Math", "STIX Two Math Regular",
    "STIX Two Text", "STIX Two Text Regular", "Tahoma", "Thonburi", "Times", "Times New Roman",
    "Trebuchet MS", "Verdana", "Zapf Dingbats", "Zapfino",
];

const OPTIONAL_FONTS_MACOS: &[&str] = &[
    "Al Bayan", "Al Nile", "Al Tarikh", "Ayuthaya", "Baghdad", "Bangla MN", "Bangla Sangam MN",
    "Corsiva Hebrew", "Damascus", "DecoType Naskh", "Devanagari MT", "Devanagari Sangam MN",
    "Diwan Kufi", "Diwan Thuluth", "Euphemia UCAS", "Farah", "Farisi", "Fira Code", "Gurmukhi MN",
    "ITF Devanagari", "JetBrains Mono", "Kailasa", "Kannada MN", "Khmer MN", "Kokonor", "Krungthep",
    "Lao MN", "Malayalam MN", "Mishafi", "Mshtakan", "Muna", "Nadeem", "New Peninim MT",
    "New York", "Oriya MN", "Plantagenet Cherokee", "PT Mono", "PT Sans", "PT Serif",
    "Sana", "Sathu", "Shree Devanagari 714", "Silom", "Sinhala MN", "Sukhumvit Set", "Tamil MN",
    "Telugu MN", "Trattatello", "Waseem",
];

const CORE_FONTS_LINUX: &[&str] = &[
    "Arimo", "Chilanka", "Cousine", "DejaVu Sans", "DejaVu Sans Mono", "DejaVu Serif",
    "FreeMono", "FreeSans", "FreeSerif", "Liberation Mono", "Liberation Sans", "Liberation Serif",
    "MONO", "Noto Color Emoji", "Noto Sans", "Noto Serif", "Ubuntu", "Ubuntu Mono",
];

const OPTIONAL_FONTS_LINUX: &[&str] = &[
    "Cantarell", "Droid Sans Fallback", "Fira Sans", "Hack", "IBM Plex Sans", "Jomolhari",
    "Lato", "Noto Mono", "Noto Sans CJK SC", "Open Sans", "Roboto", "Source Code Pro",
    "Ubuntu Condensed",
];

const CORE_FONTS_ANDROID: &[&str] = &[
    "Dancing Script", "Droid Sans Mono", "Noto Color Emoji", "Noto Sans", "Noto Serif",
    "Roboto", "Roboto Condensed",
];

const OPTIONAL_FONTS_ANDROID: &[&str] = &[
    "Carrois Gothic SC", "Coming Soon", "Cutive Mono", "Noto Naskh Arabic", "Noto Sans CJK JP",
    "Noto Sans CJK SC", "Noto Sans Devanagari", "Roboto Slab",
];

const SCREEN_DESKTOP: &[(u32, u32, u32, u32)] = &[
    (1920, 1080, 24, 40),
    (1920, 1080, 24, 48),
    (2560, 1440, 24, 40),
    (2560, 1440, 24, 48),
    (1536, 864, 24, 48),
    (1440, 900, 24, 40),
    (1680, 1050, 24, 40),
    (1366, 768, 24, 40),
    (1920, 1200, 24, 48),
    (3440, 1440, 24, 48),
];

const SCREEN_MAC: &[(u32, u32, u32, u32, f64)] = &[
    (1728, 1117, 30, 67, 2.0),
    (1512, 982, 30, 62, 2.0),
    (1440, 900, 24, 55, 2.0),
    (1470, 956, 30, 60, 2.0),
    (1680, 1050, 24, 55, 2.0),
    (2560, 1440, 30, 58, 1.0),
    (2560, 1600, 30, 62, 2.0),
];

const SCREEN_MOBILE: &[(u32, u32, u32, f64)] = &[
    (412, 915, 24, 2.625),
    (390, 844, 24, 3.0),
    (393, 873, 24, 2.75),
    (360, 800, 24, 3.0),
    (412, 892, 24, 2.625),
    (384, 854, 24, 2.8125),
];

const MOBILE_DEVICES: &[(&str, &str)] = &[
    ("SM-S918B", "14"),
    ("SM-S928B", "15"),
    ("Pixel 8", "14"),
    ("Pixel 9 Pro", "15"),
    ("CPH2449", "14"),
    ("23049PCD8G", "13"),
    ("2311DRK48C", "14"),
];

/// Exact Chromium GREASE brand + 3-brand permutation algorithm (`GenerateBrandVersionList`).
/// Guarantees `Sec-CH-UA` & `navigator.userAgentData.brands` match real Chrome/Edge for any major version.
pub fn build_chromium_brand_lists(
    major_version: u32,
    full_version: &str,
    browser_product: &str,
) -> (Value, Value) {
    const GREASE_CHARS: &[&str] = &[" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
    const GREASE_VERSIONS: &[&str] = &["8", "99", "24"];
    const PERMS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];

    let seed = major_version as usize;
    let c1 = GREASE_CHARS[seed % GREASE_CHARS.len()];
    let c2 = GREASE_CHARS[(seed + 1) % GREASE_CHARS.len()];
    let grease_brand = format!("Not{c1}A{c2}Brand");
    let grease_ver = GREASE_VERSIONS[seed % GREASE_VERSIONS.len()];
    let grease_full = format!("{grease_ver}.0.0.0");

    let major_s = major_version.to_string();
    let product_brand = if browser_product.eq_ignore_ascii_case("edge") {
        "Microsoft Edge"
    } else {
        "Google Chrome"
    };

    let base_short = [
        json!({"brand": grease_brand, "version": grease_ver}),
        json!({"brand": "Chromium", "version": major_s}),
        json!({"brand": product_brand, "version": major_s}),
    ];
    let base_full = [
        json!({"brand": grease_brand, "version": grease_full}),
        json!({"brand": "Chromium", "version": full_version}),
        json!({"brand": product_brand, "version": full_version}),
    ];

    let order = PERMS[seed % 6];
    let mut short_arr = [Value::Null, Value::Null, Value::Null];
    let mut full_arr = [Value::Null, Value::Null, Value::Null];
    for i in 0..3 {
        short_arr[order[i]] = base_short[i].clone();
        full_arr[order[i]] = base_full[i].clone();
    }
    (Value::Array(short_arr.to_vec()), Value::Array(full_arr.to_vec()))
}

/// Build a deduplicated BCP-47 `languages` stack from a primary language tag without
/// duplicating short tags (e.g. `"fr"` -> `"fr"`, `"fr-FR"` -> `"fr-FR,fr"`, `"en-US"` -> `"en-US,en"`).
pub fn build_default_languages(language: &str) -> String {
    let lang = language.trim();
    if lang.is_empty() {
        return "en-US,en".to_string();
    }
    let primary = lang.split(['-', '_']).next().unwrap_or(lang).trim();
    if primary.is_empty() || primary.eq_ignore_ascii_case(lang) {
        lang.to_string()
    } else {
        format!("{lang},{primary}")
    }
}

/// Extract an explicit PCI hex device ID like `(0x00001506)` or `0x2684` from a WebGL renderer string.
fn extract_explicit_pci_id(renderer: &str) -> Option<String> {
    let bytes = renderer.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - start >= 4 && end - start <= 8 {
                if let Ok(val) = u32::from_str_radix(&renderer[start..end], 16) {
                    let low16 = val & 0xFFFF;
                    if low16 != 0 {
                        return Some(format!("0x{low16:04x}"));
                    }
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    None
}

fn clean_gpu_description(renderer: &str, default_desc: &str) -> String {
    if let Some(inner) = renderer
        .strip_prefix("ANGLE (")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        let raw = if parts.len() >= 2 { parts[1] } else { parts[0] };
        let stripped = raw
            .split("Direct3D")
            .next()
            .unwrap_or(raw)
            .split("vs_")
            .next()
            .unwrap_or(raw)
            .replace("ANGLE Metal Renderer: ", "")
            .replace(" OpenGL Engine", "")
            .replace("/PCIe/SSE2", "")
            .trim()
            .to_string();
        if !stripped.is_empty() {
            return stripped;
        }
    }
    let cleaned = renderer
        .replace(" OpenGL Engine", "")
        .replace("/PCIe/SSE2", "")
        .trim()
        .to_string();
    if cleaned.is_empty() {
        default_desc.to_string()
    } else {
        cleaned
    }
}

/// Model-accurate PCI Device ID & WebGPU microarchitecture mapper (60+ real GPUs + explicit `0xXXXX` parsing).
pub fn infer_webgpu_from_webgl(vendor: &str, renderer: &str) -> Value {
    let text = format!("{vendor} {renderer}").to_ascii_lowercase();
    let explicit_id = extract_explicit_pci_id(renderer);

    // 1. Apple Silicon (macOS Metal reports device="" on WebGPU)
    if text.contains("apple") || text.contains("apple m") {
        let desc = if text.contains("m4") {
            "Apple M4"
        } else if text.contains("m3 max") {
            "Apple M3 Max"
        } else if text.contains("m3 pro") {
            "Apple M3 Pro"
        } else if text.contains("m3") {
            "Apple M3"
        } else if text.contains("m2 max") {
            "Apple M2 Max"
        } else if text.contains("m2 pro") {
            "Apple M2 Pro"
        } else if text.contains("m2") {
            "Apple M2"
        } else if text.contains("m1 max") {
            "Apple M1 Max"
        } else if text.contains("m1 pro") {
            "Apple M1 Pro"
        } else if text.contains("m1") {
            "Apple M1"
        } else {
            "Apple GPU"
        };
        return json!({
            "block": false,
            "vendor": "apple",
            "architecture": "metal-3",
            "device": "",
            "description": desc
        });
    }

    // 2. NVIDIA (exact PCI Device ID & microarchitecture per GPU model)
    if text.contains("nvidia") || text.contains("geforce") || text.contains("quadro") || text.contains("rtx") || text.contains("gtx") {
        let desc = clean_gpu_description(renderer, "NVIDIA GeForce GPU");
        let (arch, mapped_id): (&str, &str) = if text.contains("5090") {
            ("blackwell", "0x2b85")
        } else if text.contains("5080") {
            ("blackwell", "0x2c02")
        } else if text.contains("5070 ti") {
            ("blackwell", "0x2c05")
        } else if text.contains("5070") {
            ("blackwell", "0x2f04")
        } else if text.contains("5060") {
            ("blackwell", "0x2f08")
        } else if text.contains("4090") {
            ("ada-lovelace", "0x2684")
        } else if text.contains("4080") {
            ("ada-lovelace", "0x2704")
        } else if text.contains("4070 ti") {
            ("ada-lovelace", "0x2782")
        } else if text.contains("4070") {
            ("ada-lovelace", "0x2786")
        } else if text.contains("4060 ti") {
            ("ada-lovelace", "0x2803")
        } else if text.contains("4060") {
            ("ada-lovelace", "0x2882")
        } else if text.contains("4050") {
            ("ada-lovelace", "0x28a1")
        } else if text.contains("3090") {
            ("ampere", "0x2204")
        } else if text.contains("3080 ti") {
            ("ampere", "0x2208")
        } else if text.contains("3080") {
            ("ampere", "0x2206")
        } else if text.contains("3070 ti") {
            ("ampere", "0x2482")
        } else if text.contains("3070") {
            ("ampere", "0x2484")
        } else if text.contains("3060 ti") {
            ("ampere", "0x2486")
        } else if text.contains("3060") {
            ("ampere", "0x2504")
        } else if text.contains("3050") {
            ("ampere", "0x2507")
        } else if text.contains("2080 ti") {
            ("turing", "0x1e07")
        } else if text.contains("2080 super") {
            ("turing", "0x1e81")
        } else if text.contains("2080") {
            ("turing", "0x1e87")
        } else if text.contains("2070 super") {
            ("turing", "0x1e84")
        } else if text.contains("2070") {
            ("turing", "0x1f07")
        } else if text.contains("2060 super") {
            ("turing", "0x1f06")
        } else if text.contains("2060") {
            ("turing", "0x1f08")
        } else if text.contains("1660 super") {
            ("turing", "0x21c4")
        } else if text.contains("1660 ti") {
            ("turing", "0x2182")
        } else if text.contains("1660") {
            ("turing", "0x2184")
        } else if text.contains("1650") {
            ("turing", "0x1f82")
        } else if text.contains("1080 ti") {
            ("pascal", "0x1b06")
        } else if text.contains("1080") {
            ("pascal", "0x1b80")
        } else if text.contains("1070 ti") {
            ("pascal", "0x1b82")
        } else if text.contains("1070") {
            ("pascal", "0x1b81")
        } else if text.contains("1060") {
            ("pascal", "0x1c03")
        } else if text.contains("1050 ti") {
            ("pascal", "0x1c82")
        } else if text.contains("1050") {
            ("pascal", "0x1c81")
        } else if text.contains("1030") {
            ("pascal", "0x1d01")
        } else if text.contains("980 ti") {
            ("maxwell", "0x17c8")
        } else if text.contains("980") {
            ("maxwell", "0x13c0")
        } else if text.contains("970") {
            ("maxwell", "0x13c2")
        } else if text.contains("960") {
            ("maxwell", "0x1401")
        } else if text.contains("950") {
            ("maxwell", "0x1402")
        } else if text.contains("750") {
            ("maxwell", "0x1380")
        } else if text.contains("gt 6") || text.contains("gtx 6") || text.contains("gt 7") || text.contains("gtx 7") {
            ("kepler", "0x1184")
        } else if text.contains("mx450") || text.contains("mx350") || text.contains("mx250") || text.contains("mx150") {
            ("pascal", "0x1d10")
        } else {
            // Deterministic modern pool fallback rather than always 0x2684
            let h = Sha256::digest(text.as_bytes());
            const NV_POOL: &[(&str, &str)] = &[
                ("turing", "0x1f08"),
                ("turing", "0x2184"),
                ("pascal", "0x1c03"),
                ("ampere", "0x2504"),
            ];
            NV_POOL[h[0] as usize % NV_POOL.len()]
        };
        return json!({
            "block": false,
            "vendor": "nvidia",
            "architecture": arch,
            "device": explicit_id.unwrap_or_else(|| mapped_id.to_string()),
            "description": desc
        });
    }

    // 3. AMD / ATI Radeon (exact PCI Device ID & RDNA/GCN microarchitecture)
    if text.contains("amd") || text.contains("radeon") || text.contains("ati technologies") {
        let desc = clean_gpu_description(renderer, "AMD Radeon(TM) Graphics");
        let is_legacy_hd = text.contains("radeon hd") || text.contains("hd 5") || text.contains("hd 6") || text.contains("hd 7") || text.contains("hd 8");
        let (arch, mapped_id): (&str, &str) = if is_legacy_hd {
            ("gcn-1", "0x683d")
        } else if text.contains("7900") {
            ("rdna-3", "0x744c")
        } else if text.contains("7800") || text.contains("7700") {
            ("rdna-3", "0x747e")
        } else if text.contains("7600") {
            ("rdna-3", "0x7480")
        } else if text.contains("6900") || text.contains("6800") {
            ("rdna-2", "0x73bf")
        } else if text.contains("6700") || text.contains("6750") {
            ("rdna-2", "0x73df")
        } else if text.contains("6600") || text.contains("6650") {
            ("rdna-2", "0x73ff")
        } else if text.contains("6500") || text.contains("6400") {
            ("rdna-2", "0x743f")
        } else if text.contains("5700") || text.contains("5600") {
            ("rdna-1", "0x731f")
        } else if text.contains("5500") || text.contains("5300") {
            ("rdna-1", "0x7340")
        } else if text.contains("590") || text.contains("580") || text.contains("570") || text.contains("575") || text.contains("560") || text.contains("polaris") {
            ("gcn-4", "0x67df")
        } else if text.contains("480") || text.contains("470") {
            ("gcn-4", "0x67df")
        } else if text.contains("460") || text.contains("555") {
            ("gcn-4", "0x67ef")
        } else if text.contains("r9 200") || text.contains("r9 290") || text.contains("r9 390") {
            ("gcn-2", "0x67b1")
        } else if text.contains("r9 m") || text.contains("r9 280") || text.contains("r9 380") {
            ("gcn-3", "0x6939")
        } else if text.contains("vega") {
            ("gcn-5", "0x15d8")
        } else if text.contains("680m") || text.contains("780m") {
            ("rdna-3", "0x15bf")
        } else {
            let h = Sha256::digest(text.as_bytes());
            const AMD_POOL: &[(&str, &str)] = &[
                ("gcn-5", "0x1638"),
                ("gcn-5", "0x15d8"),
                ("rdna-2", "0x164d"),
                ("gcn-4", "0x67df"),
            ];
            AMD_POOL[h[0] as usize % AMD_POOL.len()]
        };
        return json!({
            "block": false,
            "vendor": "amd",
            "architecture": arch,
            "device": explicit_id.unwrap_or_else(|| mapped_id.to_string()),
            "description": desc
        });
    }

    // 4. Mobile GPUs (Qualcomm Adreno / ARM Mali / PowerVR Imagination / Samsung Xclipse)
    if text.contains("qualcomm") || text.contains("adreno") {
        let desc = clean_gpu_description(renderer, "Qualcomm Adreno");
        return json!({
            "block": false,
            "vendor": "qualcomm",
            "architecture": "adreno",
            "device": explicit_id.unwrap_or_default(),
            "description": desc
        });
    }
    if text.contains("mali")
        || text.contains("immortalis")
        || text.contains("(arm)")
        || text.contains("(arm,")
    {
        let desc = clean_gpu_description(renderer, "ARM Mali");
        let arch = if text.contains("immortalis") || text.contains("g720") || text.contains("g620") {
            "5th-gen"
        } else {
            "valhall"
        };
        return json!({
            "block": false,
            "vendor": "arm",
            "architecture": arch,
            "device": explicit_id.unwrap_or_default(),
            "description": desc
        });
    }
    if text.contains("powervr") || text.contains("imagination") {
        let desc = clean_gpu_description(renderer, "PowerVR Rogue");
        let arch = if text.contains("b-series") || text.contains("bxs") || text.contains("bxm") {
            "b-series"
        } else if text.contains("d-series") || text.contains("dxt") {
            "d-series"
        } else {
            "rogue"
        };
        return json!({
            "block": false,
            "vendor": "img-tec",
            "architecture": arch,
            "device": explicit_id.unwrap_or_default(),
            "description": desc
        });
    }
    if text.contains("xclipse") || (text.contains("samsung") && !text.contains("intel")) {
        let desc = clean_gpu_description(renderer, "Samsung Xclipse");
        let arch = if text.contains("940") || text.contains("950") || text.contains("540") {
            "rdna-3"
        } else {
            "rdna-2"
        };
        return json!({
            "block": false,
            "vendor": "samsung",
            "architecture": arch,
            "device": explicit_id.unwrap_or_default(),
            "description": desc
        });
    }

    // 5. Intel (Arc / Iris Xe / UHD / Iris Plus / HD Graphics)
    if text.contains("intel")
        || text.contains("iris")
        || text.contains("uhd")
        || text.contains("hd graphics")
        || text.contains("arc ")
    {
        let desc = clean_gpu_description(renderer, "Intel(R) UHD Graphics");
        let (arch, mapped_id): (&str, &str) = if text.contains("arc a770") || text.contains("arc a750") {
            ("xe-lpg", "0x56a0")
        } else if text.contains("arc a380") || text.contains("arc") {
            ("xe-lpg", "0x56a5")
        } else if text.contains("iris(r) xe") || text.contains("iris xe") {
            ("gen-12lp", "0x9a49")
        } else if text.contains("uhd graphics 770") || text.contains("uhd graphics 750") || text.contains("uhd graphics 730") {
            ("gen-12lp", "0x4680")
        } else if text.contains("uhd graphics 630") {
            ("gen-9", "0x3e92")
        } else if text.contains("uhd graphics 620") {
            ("gen-9", "0x5917")
        } else if text.contains("uhd graphics 610") {
            ("gen-9", "0x3e93")
        } else if text.contains("uhd graphics 605") || text.contains("uhd graphics 600") {
            ("gen-9", "0x3185")
        } else if text.contains("iris") && (text.contains("655") || text.contains("645") || text.contains("640")) {
            ("gen-9", "0x3ea5")
        } else if text.contains("iris") && (text.contains("550") || text.contains("540")) {
            ("gen-9", "0x1927")
        } else if text.contains("hd graphics 630") {
            ("gen-9", "0x5912")
        } else if text.contains("hd graphics 620") {
            ("gen-9", "0x5916")
        } else if text.contains("hd graphics 530") {
            ("gen-9", "0x1912")
        } else if text.contains("hd graphics 520") {
            ("gen-9", "0x1916")
        } else if text.contains("hd graphics 5300") || text.contains("hd graphics 5500") {
            ("gen-8", "0x1616")
        } else {
            let h = Sha256::digest(text.as_bytes());
            const INTEL_POOL: &[(&str, &str)] = &[
                ("gen-12lp", "0x46a6"),
                ("gen-12lp", "0x9a49"),
                ("gen-9", "0x3e92"),
                ("gen-9", "0x5917"),
            ];
            INTEL_POOL[h[0] as usize % INTEL_POOL.len()]
        };
        return json!({
            "block": false,
            "vendor": "intel",
            "architecture": arch,
            "device": explicit_id.unwrap_or_else(|| mapped_id.to_string()),
            "description": desc
        });
    }

    // 6. Unknown custom GPU vendor: never mis-map onto Intel gen-12lp / 0x46a6!
    let desc = clean_gpu_description(renderer, "GPU");
    json!({
        "block": false,
        "vendor": "",
        "architecture": "",
        "device": explicit_id.unwrap_or_default(),
        "description": desc
    })
}

/// Filter out noisy/legacy/impossible cross-OS GPU rows from `c.db` `Visitors`
/// (rejects bare `"Google Inc."`, non-ANGLE strings, driver-version suffixes, VM/software renderers).
pub fn is_os_coherent_gpu(os_family: &str, vendor: &str, renderer: &str) -> bool {
    if vendor.trim().is_empty() || renderer.trim().is_empty() {
        return false;
    }
    let v = vendor.trim().to_ascii_lowercase();
    let r = renderer.trim().to_ascii_lowercase();
    // Always reject software renderers, VM adapters, NULL/Unknown placeholders, corrupt tabs, and obsolete shader models
    for bad in [
        "swiftshader",
        "llvmpipe",
        "generic renderer",
        "microsoft basic",
        "basic render driver",
        "direct3d9",
        "google inc. (null)",
        "(null,",
        "google inc. (unknown)",
        "(unknown,",
        "vmware",
        "virtualbox",
        "parallels",
        "@oem",
        "igdumd",
        "vs_3_0",
        "ps_3_0",
        "vs_4_0",
        "ps_4_0",
        "vs_4_1",
        "ps_4_1",
        "\t",
    ] {
        if v.contains(bad) || r.contains(bad) {
            return false;
        }
    }
    // Modern Chromium 94+ ALWAYS wraps vendor as `Google Inc. (<vendor>)` and renderer as `ANGLE (...)`
    if !(v.starts_with("google inc. (") && v.ends_with(')') && r.starts_with("angle (") && r.ends_with(')')) {
        return false;
    }
    match os_family {
        "macos" => {
            if r.contains("direct3d")
                || r.contains("d3d11")
                || r.contains("pcie/sse2")
                || r.contains("x.org")
                || r.contains("apple gpu")
                || r.contains("mesa")
                || r.contains("adreno")
                || r.contains("mali")
                || r.contains("powervr")
                || r.contains("xclipse")
                || r.contains("opengl 3.")
                || r.contains("intel-")
                || r.contains("nvidia")
                || r.contains("geforce")
                || r.contains("ati radeon hd")
            {
                return false;
            }
            r.contains("apple") || r.contains("metal") || r.contains("opengl engine") || r.contains("opengl 4.1") || r.contains("iris")
        }
        "windows" => {
            if r.contains("apple")
                || r.contains("metal")
                || r.contains("opengl")
                || r.contains("mesa")
                || r.contains("adreno")
                || r.contains("mali")
                || r.contains("powervr")
                || r.contains("xclipse")
                || r.contains("x.org")
                || r.contains("geforce gtx 4")
                || r.contains("geforce gtx 5")
                || r.contains("geforce gtx 6")
                || r.contains("geforce gts 4")
                || r.contains("geforce gt 2")
                || r.contains("geforce gt 4")
                || r.contains("geforce gt 5")
                || r.contains("geforce gt 6")
                || r.contains("geforce gt 7")
                || r.contains("nvidia nvs ")
                || r.contains("quadro 600")
                || r.contains("quadro 2000")
                || r.contains("quadro 4000")
                || r.contains("quadro k")
                || r.contains("hd graphics 2")
                || r.contains("hd graphics 3")
                || r.contains("hd graphics 4")
                || r.contains("iris(tm) graphics 5100")
                || r.contains("radeon hd ")
                || r.contains("radeon(tm) r3")
                || r.contains("radeon(tm) r5")
                || r.contains("radeon r7 2")
                || r.contains("  ")
            {
                return false;
            }
            r.contains("direct3d11")
                && r.contains("vs_5_0")
                && r.contains("ps_5_0")
                && r.ends_with(", d3d11)")
        }
        "linux" => {
            if r.contains("direct3d")
                || r.contains("d3d11")
                || r.contains("apple")
                || r.contains("metal")
                || r.contains("adreno")
                || r.contains("mali")
                || r.contains("powervr")
                || r.contains("xclipse")
                || r.contains("opengl 3.")
                || r.contains("opengl 4.2")
                || r.contains("hd graphics 4000")
            {
                return false;
            }
            true
        }
        "android" => {
            if r.contains("direct3d")
                || r.contains("d3d11")
                || r.contains("apple")
                || r.contains("metal")
                || r.contains("nvidia")
                || r.contains("geforce")
                || r.contains("radeon")
                || r.contains("intel")
            {
                return false;
            }
            (r.contains("adreno") || r.contains("mali") || r.contains("immortalis") || r.contains("powervr") || r.contains("xclipse"))
                && r.contains("opengl es 3.")
        }
        _ => true,
    }
}

fn sample_os_fonts(os_family: &str, os_ver: &str, rng: &mut StdRng) -> Vec<&'static str> {
    let (core, opt): (&[&str], &[&str]) = match os_family {
        "macos" | "ios" => (CORE_FONTS_MACOS, OPTIONAL_FONTS_MACOS),
        "linux" => (CORE_FONTS_LINUX, OPTIONAL_FONTS_LINUX),
        "android" => (CORE_FONTS_ANDROID, OPTIONAL_FONTS_ANDROID),
        _ => (CORE_FONTS_WINDOWS, OPTIONAL_FONTS_WINDOWS),
    };
    let mut out: Vec<&'static str> = core.to_vec();
    if os_family == "windows" {
        let win_major: u32 = os_ver
            .split('.')
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(14);
        if win_major >= 13 {
            out.extend_from_slice(CORE_FONTS_WINDOWS_11);
        }
    }
    let mut opt_pool: Vec<&'static str> = opt.to_vec();
    opt_pool.shuffle(rng);
    let min_take = (opt_pool.len() * 45) / 100;
    let max_take = ((opt_pool.len() * 85) / 100).max(min_take + 1).min(opt_pool.len());
    let take = rng.gen_range(min_take..=max_take);
    out.extend_from_slice(&opt_pool[..take]);
    out.sort_unstable();
    out.dedup();
    out
}

pub fn default_speech_voices(language: &str) -> Value {
    default_speech_voices_for_os("windows", language)
}

/// OS-authentic SpeechSynthesis voice list so macOS / Linux / Android profiles NEVER leak Microsoft voices,
/// and non-English languages dynamically receive authentic locale-matched voices.
pub fn default_speech_voices_for_os(os_family: &str, language: &str) -> Value {
    let os = os_family.trim().to_ascii_lowercase();
    let short = language.split(['-', '_']).next().unwrap_or("en").to_ascii_lowercase();

    match os.as_str() {
        "macos" | "ios" => match short.as_str() {
            "ja" => json!([
                {"default": true, "name": "Kyoko", "lang": "ja-JP", "voiceURI": "Kyoko", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google 日本語", "lang": "ja-JP", "voiceURI": "Google 日本語", "localService": false}
            ]),
            "de" => json!([
                {"default": true, "name": "Anna", "lang": "de-DE", "voiceURI": "Anna", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google Deutsch", "lang": "de-DE", "voiceURI": "Google Deutsch", "localService": false}
            ]),
            "zh" if language.eq_ignore_ascii_case("zh-TW") || language.eq_ignore_ascii_case("zh-HK") => json!([
                {"default": true, "name": "Meijia", "lang": "zh-TW", "voiceURI": "Meijia", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google 國語（臺灣）", "lang": "zh-TW", "voiceURI": "Google 國語（臺灣）", "localService": false}
            ]),
            "zh" => json!([
                {"default": true, "name": "Tingting", "lang": "zh-CN", "voiceURI": "Tingting", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google 普通话（中国大陆）", "lang": "zh-CN", "voiceURI": "Google 普通话（中国大陆）", "localService": false}
            ]),
            "fr" => json!([
                {"default": true, "name": "Thomas", "lang": "fr-FR", "voiceURI": "Thomas", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google français", "lang": "fr-FR", "voiceURI": "Google français", "localService": false}
            ]),
            "es" => json!([
                {"default": true, "name": "Mónica", "lang": "es-ES", "voiceURI": "Mónica", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google español", "lang": "es-ES", "voiceURI": "Google español", "localService": false}
            ]),
            "ko" => json!([
                {"default": true, "name": "Yuna", "lang": "ko-KR", "voiceURI": "Yuna", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google 한국의", "lang": "ko-KR", "voiceURI": "Google 한국의", "localService": false}
            ]),
            "it" => json!([
                {"default": true, "name": "Alice", "lang": "it-IT", "voiceURI": "Alice", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google italiano", "lang": "it-IT", "voiceURI": "Google italiano", "localService": false}
            ]),
            "pt" => json!([
                {"default": true, "name": "Luciana", "lang": "pt-BR", "voiceURI": "Luciana", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google português do Brasil", "lang": "pt-BR", "voiceURI": "Google português do Brasil", "localService": false}
            ]),
            "ru" => json!([
                {"default": true, "name": "Milena", "lang": "ru-RU", "voiceURI": "Milena", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google русский", "lang": "ru-RU", "voiceURI": "Google русский", "localService": false}
            ]),
            "nl" => json!([
                {"default": true, "name": "Xander", "lang": "nl-NL", "voiceURI": "Xander", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google Nederlands", "lang": "nl-NL", "voiceURI": "Google Nederlands", "localService": false}
            ]),
            "pl" => json!([
                {"default": true, "name": "Zosia", "lang": "pl-PL", "voiceURI": "Zosia", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google polski", "lang": "pl-PL", "voiceURI": "Google polski", "localService": false}
            ]),
            _ if language.eq_ignore_ascii_case("en-GB") => json!([
                {"default": true, "name": "Daniel", "lang": "en-GB", "voiceURI": "Daniel", "localService": true},
                {"default": false, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Google UK English Female", "lang": "en-GB", "voiceURI": "Google UK English Female", "localService": false}
            ]),
            _ => json!([
                {"default": true, "name": "Samantha", "lang": "en-US", "voiceURI": "Samantha", "localService": true},
                {"default": false, "name": "Eddy (English (US))", "lang": "en-US", "voiceURI": "Eddy (English (US))", "localService": true},
                {"default": false, "name": "Daniel", "lang": "en-GB", "voiceURI": "Daniel", "localService": true},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
        },
        "linux" | "android" => match short.as_str() {
            "ja" => json!([
                {"default": true, "name": "Google 日本語", "lang": "ja-JP", "voiceURI": "Google 日本語", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "de" => json!([
                {"default": true, "name": "Google Deutsch", "lang": "de-DE", "voiceURI": "Google Deutsch", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "zh" => json!([
                {"default": true, "name": "Google 普通话（中国大陆）", "lang": "zh-CN", "voiceURI": "Google 普通话（中国大陆）", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "fr" => json!([
                {"default": true, "name": "Google français", "lang": "fr-FR", "voiceURI": "Google français", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "es" => json!([
                {"default": true, "name": "Google español", "lang": "es-ES", "voiceURI": "Google español", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "ko" => json!([
                {"default": true, "name": "Google 한국의", "lang": "ko-KR", "voiceURI": "Google 한국의", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "it" => json!([
                {"default": true, "name": "Google italiano", "lang": "it-IT", "voiceURI": "Google italiano", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "pt" => json!([
                {"default": true, "name": "Google português do Brasil", "lang": "pt-BR", "voiceURI": "Google português do Brasil", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "ru" => json!([
                {"default": true, "name": "Google русский", "lang": "ru-RU", "voiceURI": "Google русский", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "nl" => json!([
                {"default": true, "name": "Google Nederlands", "lang": "nl-NL", "voiceURI": "Google Nederlands", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            "pl" => json!([
                {"default": true, "name": "Google polski", "lang": "pl-PL", "voiceURI": "Google polski", "localService": false},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
            _ if language.eq_ignore_ascii_case("en-GB") => json!([
                {"default": true, "name": "Google UK English Female", "lang": "en-GB", "voiceURI": "Google UK English Female", "localService": false},
                {"default": false, "name": "Google UK English Male", "lang": "en-GB", "voiceURI": "Google UK English Male", "localService": false}
            ]),
            _ => json!([
                {"default": true, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false},
                {"default": false, "name": "Google UK English Female", "lang": "en-GB", "voiceURI": "Google UK English Female", "localService": false}
            ]),
        },
        _ => match short.as_str() {
            "ja" => json!([
                {"default": true, "name": "Microsoft Ayumi - Japanese (Japan)", "lang": "ja-JP", "voiceURI": "Microsoft Ayumi - Japanese (Japan)", "localService": true},
                {"default": false, "name": "Google 日本語", "lang": "ja-JP", "voiceURI": "Google 日本語", "localService": false}
            ]),
            "de" => json!([
                {"default": true, "name": "Microsoft Hedda - German (Germany)", "lang": "de-DE", "voiceURI": "Microsoft Hedda - German (Germany)", "localService": true},
                {"default": false, "name": "Google Deutsch", "lang": "de-DE", "voiceURI": "Google Deutsch", "localService": false}
            ]),
            "zh" if language.eq_ignore_ascii_case("zh-TW") || language.eq_ignore_ascii_case("zh-HK") => json!([
                {"default": true, "name": "Microsoft Hanhan - Chinese (Traditional, Taiwan)", "lang": "zh-TW", "voiceURI": "Microsoft Hanhan - Chinese (Traditional, Taiwan)", "localService": true},
                {"default": false, "name": "Google 國語（臺灣）", "lang": "zh-TW", "voiceURI": "Google 國語（臺灣）", "localService": false}
            ]),
            "zh" => json!([
                {"default": true, "name": "Microsoft Huihui - Chinese (Simplified, PRC)", "lang": "zh-CN", "voiceURI": "Microsoft Huihui - Chinese (Simplified, PRC)", "localService": true},
                {"default": false, "name": "Google 普通话（中国大陆）", "lang": "zh-CN", "voiceURI": "Google 普通话（中国大陆）", "localService": false}
            ]),
            "fr" => json!([
                {"default": true, "name": "Microsoft Hortense - French (France)", "lang": "fr-FR", "voiceURI": "Microsoft Hortense - French (France)", "localService": true},
                {"default": false, "name": "Google français", "lang": "fr-FR", "voiceURI": "Google français", "localService": false}
            ]),
            "es" => json!([
                {"default": true, "name": "Microsoft Helena - Spanish (Spain)", "lang": "es-ES", "voiceURI": "Microsoft Helena - Spanish (Spain)", "localService": true},
                {"default": false, "name": "Google español", "lang": "es-ES", "voiceURI": "Google español", "localService": false}
            ]),
            "ko" => json!([
                {"default": true, "name": "Microsoft Heami - Korean (Korea)", "lang": "ko-KR", "voiceURI": "Microsoft Heami - Korean (Korea)", "localService": true},
                {"default": false, "name": "Google 한국의", "lang": "ko-KR", "voiceURI": "Google 한국의", "localService": false}
            ]),
            "it" => json!([
                {"default": true, "name": "Microsoft Elsa - Italian (Italy)", "lang": "it-IT", "voiceURI": "Microsoft Elsa - Italian (Italy)", "localService": true},
                {"default": false, "name": "Google italiano", "lang": "it-IT", "voiceURI": "Google italiano", "localService": false}
            ]),
            "pt" => json!([
                {"default": true, "name": "Microsoft Maria - Portuguese (Brazil)", "lang": "pt-BR", "voiceURI": "Microsoft Maria - Portuguese (Brazil)", "localService": true},
                {"default": false, "name": "Google português do Brasil", "lang": "pt-BR", "voiceURI": "Google português do Brasil", "localService": false}
            ]),
            "ru" => json!([
                {"default": true, "name": "Microsoft Irina - Russian (Russia)", "lang": "ru-RU", "voiceURI": "Microsoft Irina - Russian (Russia)", "localService": true},
                {"default": false, "name": "Google русский", "lang": "ru-RU", "voiceURI": "Google русский", "localService": false}
            ]),
            "nl" => json!([
                {"default": true, "name": "Microsoft Frank - Dutch (Netherlands)", "lang": "nl-NL", "voiceURI": "Microsoft Frank - Dutch (Netherlands)", "localService": true},
                {"default": false, "name": "Google Nederlands", "lang": "nl-NL", "voiceURI": "Google Nederlands", "localService": false}
            ]),
            "pl" => json!([
                {"default": true, "name": "Microsoft Paulina - Polish (Poland)", "lang": "pl-PL", "voiceURI": "Microsoft Paulina - Polish (Poland)", "localService": true},
                {"default": false, "name": "Google polski", "lang": "pl-PL", "voiceURI": "Google polski", "localService": false}
            ]),
            _ if language.eq_ignore_ascii_case("en-GB") => json!([
                {"default": true, "name": "Microsoft George - English (United Kingdom)", "lang": "en-GB", "voiceURI": "Microsoft George - English (United Kingdom)", "localService": true},
                {"default": false, "name": "Google UK English Female", "lang": "en-GB", "voiceURI": "Google UK English Female", "localService": false}
            ]),
            _ => json!([
                {"default": true, "name": "Microsoft David - English (United States)", "lang": "en-US", "voiceURI": "Microsoft David - English (United States)", "localService": true},
                {"default": false, "name": "Microsoft Zira - English (United States)", "lang": "en-US", "voiceURI": "Microsoft Zira - English (United States)", "localService": true},
                {"default": false, "name": "Google US English", "lang": "en-US", "voiceURI": "Google US English", "localService": false}
            ]),
        },
    }
}

/// Curated modern ANGLE GPU pools per OS (used directly for macOS/Linux/Android where `c.db` is
/// sparse/outdated, and as fallback for Windows).
fn curated_gpu_pool(os_family: &str) -> &'static [(&'static str, &'static str)] {
    match os_family {
        // Use genuine macOS ANGLE OpenGL 4.1 renderer strings (never claiming `ANGLE Metal Renderer:`
        // on a Windows host where `WEBGL_debug_shaders` emits HLSL rather than MSL, which triggers
        // `hasInconsistentWebGLShaderLang` on DeviceAndBrowserInfo).
        "macos" => &[
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M1, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M1 Pro, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M1 Max, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M2, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M2 Pro, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M2 Max, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M3, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M3 Max, OpenGL 4.1)"),
            ("Google Inc. (Apple)", "ANGLE (Apple, Apple M4, OpenGL 4.1)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon Pro 5500M OpenGL Engine, OpenGL 4.1)"),
            ("Google Inc. (Intel Inc.)", "ANGLE (Intel Inc., Intel(R) UHD Graphics 630, OpenGL 4.1)"),
        ],
        "linux" => &[
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070/PCIe/SSE2, OpenGL 4.5.0)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060/PCIe/SSE2, OpenGL 4.5.0)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070/PCIe/SSE2, OpenGL 4.5.0)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.5.0)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER/PCIe/SSE2, OpenGL 4.5.0)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2), OpenGL 4.6)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CML GT2), OpenGL 4.6)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 770 (ADL-S GT1), OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 17.0.6), OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 16.0.6), OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 16.0.6), OpenGL 4.6)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon 780M (radeonsi, gfx1103_r1, LLVM 17.0.6), OpenGL 4.6)"),
        ],
        "android" => &[
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 730, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 725, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 660, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 650, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Immortalis-G720, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G710, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G615, OpenGL ES 3.2)"),
            ("Google Inc. (Samsung)", "ANGLE (Samsung, Samsung Xclipse 940, OpenGL ES 3.2)"),
            ("Google Inc. (Imagination Technologies)", "ANGLE (Imagination Technologies, PowerVR BXS-4-64, OpenGL ES 3.2)"),
        ],
        _ => &[
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 (0x00002184) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT (0x000073DF) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)"),
        ],
    }
}

fn curated_firefox_gpu_pool(os_family: &str) -> &'static [(&'static str, &'static str)] {
    match os_family {
        "macos" => &[
            ("Apple", "Apple M3, or similar"),
            ("Apple", "Apple M2, or similar"),
            ("Apple", "Apple M1, or similar"),
            ("Apple", "Apple M1 Pro, or similar"),
            ("Intel Inc.", "Intel(R) Iris(TM) Plus Graphics, or similar"),
        ],
        "linux" => &[
            ("Intel", "Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2), or similar"),
            ("Intel", "Mesa Intel(R) UHD Graphics 630 (CML GT2), or similar"),
            ("AMD", "AMD Radeon RX 6700 XT (radeonsi, navi22), or similar"),
            ("NVIDIA Corporation", "NVIDIA GeForce RTX 3060/PCIe/SSE2"),
        ],
        _ => &[
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0), or similar"),
            ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0), or similar"),
        ],
    }
}

fn fallback_gpu(os_family: &str, rng: &mut StdRng) -> (String, String) {
    let pool = curated_gpu_pool(os_family);
    let (v, r) = pool[rng.gen_range(0..pool.len())];
    (v.to_string(), r.to_string())
}

fn pick_gpu_for_browser(
    c_db_path: Option<&Path>,
    os_family: &str,
    browser_product: &str,
    rng: &mut StdRng,
) -> (String, String) {
    if browser_product == "safari" || os_family == "ios" {
        return ("Apple Inc.".to_string(), "Apple GPU".to_string());
    }
    if browser_product == "firefox" {
        let pool = curated_firefox_gpu_pool(os_family);
        let (v, r) = pool[rng.gen_range(0..pool.len())];
        return (v.to_string(), r.to_string());
    }
    pick_gpu(c_db_path, os_family, rng)
}

fn pick_gpu(c_db_path: Option<&Path>, os_family: &str, rng: &mut StdRng) -> (String, String) {
    // macOS, Linux, and Android rows in legacy `c.db` are sparse/outdated;
    // prefer modern curated ANGLE pools for those OSes (using OpenGL 4.1 on macOS so Windows host
    // ANGLE shader translation never trips `hasInconsistentWebGLShaderLang`).
    if matches!(os_family, "macos" | "linux" | "android") {
        return fallback_gpu(os_family, rng);
    }
    if let Some(p) = c_db_path {
        let catalog = load_visitor_catalog(p);
        let filtered: Vec<&VisitorEntry> = catalog
            .iter()
            .filter(|v| {
                v.os_family == os_family
                    && is_os_coherent_gpu(os_family, &v.gpu_vendor, &v.gpu_renderer)
            })
            .collect();
        if !filtered.is_empty() {
            let pick = filtered[rng.gen_range(0..filtered.len())];
            return (pick.gpu_vendor.clone(), pick.gpu_renderer.clone());
        }
    }
    fallback_gpu(os_family, rng)
}

#[derive(Debug, Clone)]
pub struct GenerateFpParams {
    pub device_type: String,
    pub os_family: String,
    pub browser_product: String,
    pub major_version: u32,
    pub full_version: String,
    pub language: String,
    pub languages: Option<String>,
    pub timezone: String,
    pub seed: Option<String>,
}

impl Default for GenerateFpParams {
    fn default() -> Self {
        Self {
            device_type: "desktop".into(),
            os_family: "windows".into(),
            browser_product: "chrome".into(),
            major_version: 158,
            full_version: "158.0.8127.37".into(),
            language: "en-US".into(),
            languages: None,
            timezone: "America/New_York".into(),
            seed: None,
        }
    }
}

pub fn generate_fingerprint(c_db_path: Option<&Path>, p: GenerateFpParams) -> Value {
    let seed_str = p.seed.unwrap_or_else(|| Uuid::new_v4().to_string());
    let hash = Sha256::digest(seed_str.as_bytes());
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&hash);
    let mut rng = StdRng::from_seed(seed_arr);

    let mut os_family = p.os_family.trim().to_ascii_lowercase();
    if os_family.is_empty() {
        os_family = "windows".into();
    }
    let mut device_type = p.device_type.trim().to_ascii_lowercase();
    if device_type.is_empty() {
        device_type = "desktop".into();
    }
    let mut browser_product = p.browser_product.trim().to_ascii_lowercase();
    if browser_product.is_empty() {
        browser_product = "chrome".into();
    }
    // Enforce browser-OS coherence matching official Kameleo v5.5.0
    if browser_product == "safari" {
        if os_family == "ios" || device_type == "mobile" {
            os_family = "ios".into();
            device_type = "mobile".into();
        } else {
            os_family = "macos".into();
            device_type = "desktop".into();
        }
    } else if browser_product == "firefox" {
        device_type = "desktop".into();
        if os_family == "android" || os_family == "ios" {
            os_family = "windows".into();
        }
    } else if device_type == "mobile" && os_family != "android" && os_family != "ios" {
        os_family = "android".into();
    }

    let (gpu_vendor, gpu_renderer) =
        pick_gpu_for_browser(c_db_path, &os_family, &browser_product, &mut rng);
    let webgpu = infer_webgpu_from_webgl(&gpu_vendor, &gpu_renderer);

    let (platform_str, os_ver, ua_os, ch_platform, ch_arch, ch_model, mobile, dpr, w, h, aw, ah, cd, hw, mem, touch, mut dev_name): (
        &str, String, String, &str, &str, String, bool, f64, u32, u32, u32, u32, u32, u32, f64, u32, String
    ) = match os_family.as_str() {
        "macos" => {
            let ver = if browser_product == "safari" {
                "10.15.7.0".to_string()
            } else {
                ["14.5.0", "14.6.1", "15.1.0", "15.3.1"][rng.gen_range(0..4)].to_string()
            };
            let arch = if gpu_renderer.contains("Apple M") || gpu_renderer.contains("Apple GPU") {
                "arm"
            } else {
                "x86"
            };
            let (w, h, cd, dock, dpr) = SCREEN_MAC[rng.gen_range(0..SCREEN_MAC.len())];
            let hw = [8, 10, 12, 16][rng.gen_range(0..4)];
            // W3C Device Memory spec in Chromium hard-caps navigator.deviceMemory at 8 GB
            let mem = [8.0, 8.0, 4.0][rng.gen_range(0..3)];
            (
                "MacIntel", ver, "Macintosh; Intel Mac OS X 10_15_7".into(), "macOS", arch,
                String::new(), false, dpr, w, h, w, h.saturating_sub(dock), cd, hw, mem, 0, String::new(),
            )
        }
        "linux" => {
            let (w, h, cd, bar) = SCREEN_DESKTOP[rng.gen_range(0..SCREEN_DESKTOP.len())];
            let hw = [4, 8, 12, 16][rng.gen_range(0..4)];
            let mem = [4.0, 8.0, 8.0][rng.gen_range(0..3)];
            let ver = ["6.6.0", "6.8.0", "6.11.0"][rng.gen_range(0..3)].to_string();
            (
                "Linux x86_64", ver, "X11; Linux x86_64".into(), "Linux", "x86",
                String::new(), false, 1.0, w, h, w, h.saturating_sub(bar), cd, hw, mem, 0, String::new(),
            )
        }
        "android" => {
            let (dev, ver) = MOBILE_DEVICES[rng.gen_range(0..MOBILE_DEVICES.len())];
            device_type = "mobile".into();
            let (w, h, cd, dpr) = SCREEN_MOBILE[rng.gen_range(0..SCREEN_MOBILE.len())];
            let hw = [6, 8][rng.gen_range(0..2)];
            let mem = [4.0, 8.0][rng.gen_range(0..2)];
            (
                "Linux armv8l", format!("{ver}.0.0"), format!("Linux; Android {ver}; {dev}"), "Android", "arm",
                dev.into(), true, dpr, w, h, w, h, cd, hw, mem, 5, dev.into(),
            )
        }
        "ios" => {
            const IOS_SCREENS: &[(u32, u32, u32, f64)] = &[
                (390, 844, 24, 3.0),
                (393, 852, 24, 3.0),
                (430, 932, 24, 3.0),
            ];
            let ver = ["17.6", "18.1", "18.2", "18.3"][rng.gen_range(0..4)].to_string();
            let ver_us = ver.replace('.', "_");
            device_type = "mobile".into();
            let (w, h, cd, dpr) = IOS_SCREENS[rng.gen_range(0..IOS_SCREENS.len())];
            (
                "iPhone", ver, format!("iPhone; CPU iPhone OS {ver_us} like Mac OS X"), "iOS", "arm",
                "iPhone".into(), true, dpr, w, h, w, h, cd, 6, 4.0, 5, "iPhone".into(),
            )
        }
        _ => {
            os_family = "windows".into();
            let ver = ["10.0.0", "14.0.0", "15.0.0", "19.0.0"][rng.gen_range(0..4)].to_string();
            let (w, h, cd, bar) = SCREEN_DESKTOP[rng.gen_range(0..SCREEN_DESKTOP.len())];
            let hw = [4, 8, 12, 16][rng.gen_range(0..4)];
            let mem = [4.0, 8.0, 8.0][rng.gen_range(0..3)];
            (
                "Win32", ver, "Windows NT 10.0; Win64; x64".into(), "Windows", "x86",
                String::new(), false, 1.0, w, h, w, h.saturating_sub(bar), cd, hw, mem, 0, String::new(),
            )
        }
    };
    if browser_product == "safari" && dev_name.is_empty() {
        dev_name = "Mac".into();
    }

    let fonts = sample_os_fonts(&os_family, &os_ver, &mut rng);

    let os_cpu = match os_family.as_str() {
        "macos" => "Intel Mac OS X 10.15",
        "ios" => "iPhone OS 18_2",
        "linux" => "Linux x86_64",
        _ => "Windows NT 10.0; Win64; x64",
    };

    let sanitize_dotted_ver = |raw: &str| -> Option<String> {
        let t = raw.trim();
        if t.is_empty()
            || t.len() > 32
            || t.starts_with('.')
            || t.ends_with('.')
            || t.contains("..")
            || t.split('.').count() > 4
            || !t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return None;
        }
        Some(t.to_string())
    };

    let (eff_major, full_v, ua_full, ua_reduced, ua_metadata, has_screen_details, nav_caps, dev_mem_val) =
        if browser_product == "firefox" {
            let ff_major = if p.major_version == 0 { 158 } else { p.major_version };
            let ff_full = format!("{ff_major}.0");
            let ff_os_tok = match os_family.as_str() {
                "macos" => "Macintosh; Intel Mac OS X 10.15",
                "linux" => "X11; Linux x86_64",
                _ => "Windows NT 10.0; Win64; x64",
            };
            let ua = format!("Mozilla/5.0 ({ff_os_tok}; rv:{ff_major}.0) Gecko/20100101 Firefox/{ff_major}.0");
            (
                ff_major,
                ff_full,
                ua.clone(),
                ua,
                Value::Null,
                false,
                json!({"hasConnection": false, "hasGetBattery": false, "devicePosture": false, "bluetooth": "no-api"}),
                Value::Null,
            )
        } else if browser_product == "safari" {
            let saf_major = if p.major_version == 0 || p.major_version >= 100 {
                if os_family == "ios" { 18 } else { 27 }
            } else {
                p.major_version
            };
            let clean_full = sanitize_dotted_ver(&p.full_version);
            let full_major = clean_full
                .as_deref()
                .and_then(|s| s.split('.').next())
                .and_then(|s| s.parse::<u32>().ok());
            let saf_full = match clean_full {
                Some(cf) if p.major_version > 0 && p.major_version < 100 && full_major == Some(saf_major) => cf,
                _ => {
                    if os_family == "ios" {
                        os_ver.clone()
                    } else {
                        format!("{saf_major}.0.1")
                    }
                }
            };
            let ua = if os_family == "ios" {
                format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf_full} Mobile/15E148 Safari/604.1")
            } else {
                format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf_full} Safari/605.1.15")
            };
            (
                saf_major,
                saf_full,
                ua.clone(),
                ua,
                Value::Null,
                false,
                json!({"hasConnection": false, "hasGetBattery": false, "devicePosture": false, "bluetooth": "no-api"}),
                Value::Null,
            )
        } else {
            let eff_major = if p.major_version == 0 { 158 } else { p.major_version };
            let major_s = eff_major.to_string();
            let full_v = sanitize_dotted_ver(&p.full_version)
                .unwrap_or_else(|| format!("{major_s}.0.0.0"));
            let ua_reduced_os = if mobile && os_family == "android" {
                "Linux; Android 10; K".to_string()
            } else {
                ua_os.clone()
            };
            let mobile_tok = if mobile { " Mobile" } else { "" };
            let (brand_list, brand_full_list) =
                build_chromium_brand_lists(eff_major, &full_v, &browser_product);
            let (ua_full, ua_reduced) = if os_family == "ios" {
                let ios_ver_tok = if browser_product == "edge" {
                    format!("EdgiOS/{full_v}")
                } else {
                    format!("CriOS/{full_v}")
                };
                let ios_red_tok = if browser_product == "edge" {
                    format!("EdgiOS/{major_s}.0.0.0")
                } else {
                    format!("CriOS/{major_s}.0.0.0")
                };
                (
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) {ios_ver_tok} Mobile/15E148 Safari/604.1"),
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) {ios_red_tok} Mobile/15E148 Safari/604.1"),
                )
            } else if browser_product == "edge" {
                let edg_tok = if mobile && os_family == "android" { "EdgA" } else { "Edg" };
                (
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_v}{mobile_tok} Safari/537.36 {edg_tok}/{full_v}"),
                    format!("Mozilla/5.0 ({ua_reduced_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major_s}.0.0.0{mobile_tok} Safari/537.36 {edg_tok}/{major_s}.0.0.0"),
                )
            } else {
                (
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_v}{mobile_tok} Safari/537.36"),
                    format!("Mozilla/5.0 ({ua_reduced_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major_s}.0.0.0{mobile_tok} Safari/537.36"),
                )
            };
            let meta = json!({
                "brandVersionList": brand_list,
                "brandFullVersionList": brand_full_list,
                "formFactors": if mobile { json!(["Mobile"]) } else { json!(["Desktop"]) },
                "fullVersion": full_v,
                "platform": ch_platform,
                "platformVersion": os_ver,
                "architecture": ch_arch,
                "model": ch_model,
                "mobile": mobile,
                "bitness": "64",
                "wow64": false
            });
            (
                eff_major,
                full_v,
                ua_full,
                ua_reduced,
                if os_family == "ios" { Value::Null } else { meta },
                os_family != "ios",
                json!({
                    "hasConnection": os_family != "ios",
                    "hasGetBattery": os_family != "ios",
                    "devicePosture": os_family != "ios",
                    "bluetooth": if os_family == "ios" { "no-api" } else { "available" }
                }),
                if os_family == "ios" { Value::Null } else { json!(mem) },
            )
        };

    let fp_hash = Sha256::digest(
        format!("{ua_os}|{browser_product}|{gpu_renderer}|{w}x{h}|{}", rng.gen::<u64>()).as_bytes(),
    );
    let fp_id = fp_hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let lang = if p.language.is_empty() {
        "en-US".to_string()
    } else {
        p.language
    };
    let lang_stack = p
        .languages
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| build_default_languages(&lang));
    let tz = if p.timezone.is_empty() {
        "America/New_York".to_string()
    } else {
        p.timezone
    };

    json!({
        "id": fp_id,
        "version": "1.0",
        "device": {"type": device_type, "name": dev_name},
        "os": {"family": os_family, "version": os_ver, "platform": platform_str, "osCpu": os_cpu},
        "browser": {"product": browser_product, "major": eff_major, "version": full_v},
        "userAgent": {
            "full": ua_full,
            "reduced": ua_reduced,
            "metadata": ua_metadata
        },
        "navigator": nav_caps,
        "webglMeta": {"vendor": gpu_vendor, "renderer": gpu_renderer},
        "webGPUAdapterInfo": webgpu,
        "screen": {
            "width": w,
            "height": h,
            "availWidth": aw,
            "availHeight": ah,
            "colorDepth": cd,
            "isExtended": false,
            "devicePixelRatio": dpr,
            "hasScreenDetails": has_screen_details
        },
        "hardwareConcurrency": hw,
        "deviceMemory": dev_mem_val,
        "maxTouchPoints": touch,
        "fonts": fonts,
        "language": lang,
        "languages": lang_stack,
        "timezone": tz,
        "speechSynthesisVoice": default_speech_voices_for_os(&os_family, &lang)
    })
}

pub fn search_c_db_fingerprints(
    c_db_path: Option<&Path>,
    device_type: Option<&str>,
    os_family: Option<&str>,
    browser_product: Option<&str>,
    query: Option<&str>,
    limit: usize,
    major_version: u32,
) -> Vec<Value> {
    let default_full = if browser_product
        .map(|b| b.eq_ignore_ascii_case("firefox"))
        .unwrap_or(false)
    {
        format!("{major_version}.0")
    } else if browser_product
        .map(|b| b.eq_ignore_ascii_case("safari"))
        .unwrap_or(false)
    {
        let saf_major = if major_version == 0 || major_version >= 100 {
            27
        } else {
            major_version
        };
        format!("{saf_major}.0.1")
    } else {
        format!("{major_version}.0.8127.37")
    };
    search_c_db_fingerprints_with_version(
        c_db_path,
        device_type,
        os_family,
        browser_product,
        query,
        limit,
        major_version,
        &default_full,
    )
}

pub fn search_c_db_fingerprints_with_version(
    c_db_path: Option<&Path>,
    device_type: Option<&str>,
    os_family: Option<&str>,
    browser_product: Option<&str>,
    query: Option<&str>,
    limit: usize,
    major_version: u32,
    full_version: &str,
) -> Vec<Value> {
    let q = query.unwrap_or("").trim().to_ascii_lowercase();
    let dt = device_type.unwrap_or("").trim().to_ascii_lowercase();
    let osf = os_family.unwrap_or("").trim().to_ascii_lowercase();
    let bp = browser_product.unwrap_or("").trim().to_ascii_lowercase();

    // Dedicated Firefox & Safari search branches so default Chrome/Edge search never leaks non-Chromium rows
    if bp == "firefox" {
        if dt == "mobile" || (!osf.is_empty() && !matches!(osf.as_str(), "windows" | "macos" | "linux")) {
            return Vec::new();
        }
        let mut results = Vec::new();
        let os_list: Vec<&str> = if !osf.is_empty() {
            vec![osf.as_str()]
        } else {
            vec!["windows", "macos", "linux"]
        };
        let mut idx = 0usize;
        for &c_os in &os_list {
            for &(v, r) in curated_firefox_gpu_pool(c_os) {
                if !q.is_empty() && !format!("firefox {c_os} {v} {r}").to_ascii_lowercase().contains(&q) {
                    continue;
                }
                let mut fp = generate_fingerprint(
                    None,
                    GenerateFpParams {
                        device_type: "desktop".into(),
                        os_family: c_os.into(),
                        browser_product: "firefox".into(),
                        major_version,
                        full_version: full_version.to_string(),
                        seed: Some(format!("firefox|{c_os}|{r}|{idx}")),
                        ..Default::default()
                    },
                );
                fp["webglMeta"] = json!({"vendor": v, "renderer": r});
                results.push(fp);
                idx += 1;
                if results.len() >= limit {
                    return results;
                }
            }
        }
        return results;
    }
    if bp == "safari" {
        if (!osf.is_empty() && osf != "macos") || dt == "mobile" {
            return Vec::new();
        }
        let saf_major = if major_version == 0 || major_version >= 100 {
            27
        } else {
            major_version
        };
        let full_major = full_version
            .trim()
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok());
        let saf_full = if major_version == 0
            || major_version >= 100
            || full_version.trim().is_empty()
            || full_major != Some(saf_major)
        {
            format!("{saf_major}.0.1")
        } else {
            full_version.to_string()
        };
        let mut results = Vec::new();
        for idx in 0..limit.min(8) {
            if !q.is_empty() && !"safari macos apple gpu".contains(&q) {
                break;
            }
            results.push(generate_fingerprint(
                None,
                GenerateFpParams {
                    device_type: "desktop".into(),
                    os_family: "macos".into(),
                    browser_product: "safari".into(),
                    major_version: saf_major,
                    full_version: saf_full.clone(),
                    seed: Some(format!("safari|macos|{saf_major}|{idx}")),
                    ..Default::default()
                },
            ));
        }
        return results;
    }

    let catalog = c_db_path.map(load_visitor_catalog).unwrap_or_default();

    let mut candidates: Vec<VisitorEntry> = catalog
        .into_iter()
        .filter(|e| {
            let e_os = e.os_family.as_str();
            // For macOS/Linux/Android, c.db rows are sparse/legacy; curated modern pools are injected below.
            if matches!(e_os, "ios" | "macos" | "linux" | "android")
                || !is_os_coherent_gpu(e_os, &e.gpu_vendor, &e.gpu_renderer)
            {
                return false;
            }
            if dt == "mobile" && e_os != "android" {
                return false;
            }
            if dt == "desktop" && (e_os == "android" || e_os == "ios") {
                return false;
            }
            if !osf.is_empty() && e_os != osf {
                return false;
            }
            if !bp.is_empty() && e.browser_product != bp {
                return false;
            }
            if !q.is_empty()
                && !format!("{e_os} {} {}", e.gpu_vendor, e.gpu_renderer)
                    .to_ascii_lowercase()
                    .contains(&q)
            {
                return false;
            }
            true
        })
        .collect();

    // Inject curated modern ANGLE GPU catalogs for macOS, Linux, and Android (plus Windows
    // whenever `c.db` is unavailable or yielded zero matching Windows entries, e.g. RTX 40-series queries).
    let has_win_candidates = candidates.iter().any(|c| c.os_family == "windows");
    let curated_oses: &[&str] = if !has_win_candidates {
        &["windows", "macos", "linux", "android"]
    } else {
        &["macos", "linux", "android"]
    };
    for &c_os in curated_oses {
        if dt == "mobile" && c_os != "android" {
            continue;
        }
        if dt == "desktop" && c_os == "android" {
            continue;
        }
        if !osf.is_empty() && c_os != osf {
            continue;
        }
        let prod = if bp == "edge" { "edge" } else { "chrome" };
        for &(v, r) in curated_gpu_pool(c_os) {
            if !q.is_empty() && !format!("{c_os} {v} {r}").to_ascii_lowercase().contains(&q) {
                continue;
            }
            candidates.push(VisitorEntry {
                os_family: c_os.to_string(),
                browser_product: prod.to_string(),
                gpu_vendor: v.to_string(),
                gpu_renderer: r.to_string(),
            });
        }
    }

    let mut rng = rand::thread_rng();
    let mut results = Vec::new();
    if !candidates.is_empty() {
        candidates.shuffle(&mut rng);
        for (idx, item) in candidates.into_iter().take(limit).enumerate() {
            let mut fp = generate_fingerprint(
                None,
                GenerateFpParams {
                    device_type: if item.os_family == "android" {
                        "mobile".into()
                    } else {
                        "desktop".into()
                    },
                    os_family: item.os_family.clone(),
                    browser_product: if bp == "edge" || (bp.is_empty() && item.browser_product == "edge") {
                        "edge".into()
                    } else {
                        "chrome".into()
                    },
                    major_version,
                    full_version: full_version.to_string(),
                    seed: Some(format!("{}|{}|{idx}", item.os_family, item.gpu_renderer)),
                    ..Default::default()
                },
            );
            fp["webglMeta"] = json!({"vendor": item.gpu_vendor, "renderer": item.gpu_renderer});
            fp["webGPUAdapterInfo"] = infer_webgpu_from_webgl(&item.gpu_vendor, &item.gpu_renderer);
            if item.os_family == "macos" {
                let arch = if item.gpu_renderer.contains("Apple M") || item.gpu_renderer.contains("Apple GPU") {
                    "arm"
                } else {
                    "x86"
                };
                if let Some(meta) = fp.pointer_mut("/userAgent/metadata").and_then(Value::as_object_mut) {
                    meta.insert("architecture".into(), json!(arch));
                }
            }
            results.push(fp);
        }
    } else {
        let target_os = if !osf.is_empty() {
            osf
        } else if dt == "mobile" {
            "android".into()
        } else {
            "windows".into()
        };
        for i in 0..limit.min(10) {
            results.push(generate_fingerprint(
                c_db_path,
                GenerateFpParams {
                    device_type: if dt.is_empty() { "desktop".into() } else { dt.clone() },
                    os_family: target_os.clone(),
                    browser_product: if bp.is_empty() { "chrome".into() } else { bp.clone() },
                    major_version,
                    full_version: full_version.to_string(),
                    seed: Some(format!("fallback-{target_os}-{i}")),
                    ..Default::default()
                },
            ));
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chromium_156_exact_grease_formula() {
        let (short, full) = build_chromium_brand_lists(156, "156.0.8078.36", "chrome");
        assert_eq!(short[0]["brand"], "Not:A-Brand");
        assert_eq!(short[0]["version"], "8");
        assert_eq!(short[1]["brand"], "Chromium");
        assert_eq!(short[1]["version"], "156");
        assert_eq!(short[2]["brand"], "Google Chrome");
        assert_eq!(full[1]["version"], "156.0.8078.36");
    }

    #[test]
    fn test_webgpu_model_specific_pci_ids() {
        let rtx3060 = infer_webgpu_from_webgl("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)");
        let gtx1080 = infer_webgpu_from_webgl("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1080 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)");
        let rx6700 = infer_webgpu_from_webgl("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)");
        let explicit = infer_webgpu_from_webgl("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)");

        assert_eq!(rtx3060["device"], "0x2504");
        assert_eq!(rtx3060["architecture"], "ampere");
        assert_eq!(gtx1080["device"], "0x1b06");
        assert_eq!(gtx1080["architecture"], "pascal");
        assert_eq!(rx6700["device"], "0x73df");
        assert_eq!(rx6700["architecture"], "rdna-2");
        assert_eq!(explicit["device"], "0x46a6");
    }

    #[test]
    fn test_os_coherent_gpu_rejects_cross_os_noise() {
        assert!(!is_os_coherent_gpu("macos", "Google Inc.", "ANGLE (NVIDIA GeForce RTX 2080 Ti Direct3D11 vs_5_0 ps_5_0)"));
        assert!(!is_os_coherent_gpu("macos", "Apple Inc.", "Apple GPU"));
        assert!(!is_os_coherent_gpu("macos", "Apple", "Apple M1"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (NULL)", "ANGLE (NULL, Generic Renderer Direct3D11 vs_5_0 ps_5_0)"));
        assert!(is_os_coherent_gpu("macos", "Google Inc. (ATI Technologies Inc.)", "ANGLE (ATI Technologies Inc., AMD Radeon Pro 575X OpenGL Engine, OpenGL 4.1)"));
        assert!(is_os_coherent_gpu("macos", "Google Inc. (Apple)", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)"));
        assert!(is_os_coherent_gpu("windows", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1080 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)"));
    }

    #[test]
    fn test_windows_fonts_match_platform_version_win10_vs_win11() {
        let mut rng10 = StdRng::seed_from_u64(42);
        let f10 = sample_os_fonts("windows", "10.0.0", &mut rng10);
        assert!(f10.contains(&"Yu Gothic Light"));
        assert!(f10.contains(&"Corbel Light"));
        assert!(f10.contains(&"Microsoft YaHei Light"));
        assert!(f10.contains(&"Franklin Gothic Heavy"));
        assert!(!f10.contains(&"Segoe UI Variable Display"));
        assert!(!f10.contains(&"Sans Serif Collection"));

        let mut rng11 = StdRng::seed_from_u64(42);
        let f11 = sample_os_fonts("windows", "15.0.0", &mut rng11);
        assert!(f11.contains(&"Yu Gothic Light"));
        assert!(f11.contains(&"Segoe UI Variable Display"));
        assert!(f11.contains(&"Sans Serif Collection"));
        assert!(f11.contains(&"Segoe Fluent Icons"));
    }

    #[test]
    fn test_grease_scatter_permutation_for_mod6_3_and_4() {
        // major=159 => 159 % 6 == 3 => Chromium order=[1,2,0] puts grease@1, Chromium@2, Chrome@0
        let (s159, _) = build_chromium_brand_lists(159, "159.0.0.0", "chrome");
        assert_eq!(s159[0]["brand"], "Google Chrome");
        assert!(s159[1]["brand"].as_str().unwrap().starts_with("Not"));
        assert_eq!(s159[2]["brand"], "Chromium");

        // major=160 => 160 % 6 == 4 => Chromium order=[2,0,1] puts grease@2, Chromium@0, Chrome@1
        let (s160, _) = build_chromium_brand_lists(160, "160.0.0.0", "chrome");
        assert_eq!(s160[0]["brand"], "Chromium");
        assert_eq!(s160[1]["brand"], "Google Chrome");
        assert!(s160[2]["brand"].as_str().unwrap().starts_with("Not"));
    }

    #[test]
    fn test_powervr_xclipse_webgpu_and_tightened_gpu_filter() {
        let pvr = infer_webgpu_from_webgl(
            "Google Inc. (Imagination Technologies)",
            "ANGLE (Imagination Technologies, PowerVR Rogue GE8320, OpenGL ES 3.2)",
        );
        assert_eq!(pvr["vendor"], "img-tec");
        assert_eq!(pvr["architecture"], "rogue");
        assert_ne!(pvr["device"], "0x46a6");

        let xcl = infer_webgpu_from_webgl(
            "Google Inc. (Samsung)",
            "ANGLE (Samsung, Samsung Xclipse 940, OpenGL ES 3.2)",
        );
        assert_eq!(xcl["vendor"], "samsung");
        assert_eq!(xcl["architecture"], "rdna-3");

        // Tightened filter rejects bare "Google Inc.", non-ANGLE Android, and driver-version suffixes
        assert!(!is_os_coherent_gpu("windows", "Google Inc.", "ANGLE (NVIDIA GeForce GTX 1060 Direct3D11 vs_5_0 ps_5_0)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (AMD)", "ANGLE (Radeon HD 5850 Direct3D11 vs_5_0 ps_5_0, D3D11-8.17.10.1404)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (AMD)", "ANGLE (AMD, Radeon HD 3200 Graphics Direct3D11 vs_4_1 ps_4_1)"));
        assert!(!is_os_coherent_gpu("macos", "Google Inc. (Intel Inc.)", "ANGLE (Intel Inc., Intel(R) HD Graphics 6000, OpenGL 4.1 INTEL-10.36.32)"));
        assert!(!is_os_coherent_gpu("android", "ARM", "Mali-G57"));
        assert!(is_os_coherent_gpu("android", "Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)"));

        // Legacy 2010-2013 Windows c.db rows & corrupt multi-space strings rejected
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTS 450 Direct3D11 vs_5_0 ps_5_0, D3D11)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics 4000 Direct3D11 vs_5_0 ps_5_0, D3D11)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA NVS 310 Direct3D11 vs_5_0 ps_5_0, D3D11)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA Quadro 600 Direct3D11 vs_5_0 ps_5_0, D3D11)"));
        assert!(!is_os_coherent_gpu("windows", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GT 710    Direct3D11 vs_5_0 ps_5_0, D3D11)"));

        // RTX 50-series Blackwell mapping & Traditional Chinese voices
        let rtx5070 = infer_webgpu_from_webgl("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 5070 Direct3D11 vs_5_0 ps_5_0, D3D11)");
        assert_eq!(rtx5070["architecture"], "blackwell");
        assert_eq!(rtx5070["device"], "0x2f04");
        assert_eq!(default_speech_voices_for_os("windows", "zh-TW")[0]["lang"], "zh-TW");
        assert_eq!(default_speech_voices_for_os("macos", "zh-TW")[0]["lang"], "zh-TW");

        // Search without c.db and without os_family filter still includes Windows curated GPUs
        let all_no_cdb = search_c_db_fingerprints_with_version(None, None, None, None, None, 60, 156, "156.0.8078.36");
        assert!(
            all_no_cdb.iter().any(|fp| fp.pointer("/os/family").and_then(Value::as_str) == Some("windows")),
            "curated search without c.db must still include Windows profiles"
        );

        assert_eq!(build_default_languages("fr"), "fr");
        assert_eq!(build_default_languages("fr-FR"), "fr-FR,fr");
        assert_eq!(build_default_languages("en-US"), "en-US,en");

        // Safari search honors caller-specified major/full version (including Safari 15.x!) instead of hardcoding 27/27.0.1
        let saf18 = search_c_db_fingerprints_with_version(
            None,
            None,
            Some("macos"),
            Some("safari"),
            None,
            2,
            18,
            "18.3",
        );
        assert_eq!(saf18.len(), 2);
        assert_eq!(saf18[0].pointer("/browser/major").and_then(Value::as_u64), Some(18));
        assert_eq!(saf18[0].pointer("/browser/version").and_then(Value::as_str), Some("18.3"));
        assert!(saf18[0].pointer("/userAgent/full").and_then(Value::as_str).unwrap().contains("Version/18.3 Safari/605.1.15"));

        let saf15 = search_c_db_fingerprints_with_version(
            None,
            None,
            Some("macos"),
            Some("safari"),
            None,
            1,
            15,
            "15.6",
        );
        assert_eq!(saf15[0].pointer("/browser/major").and_then(Value::as_u64), Some(15));
        assert_eq!(saf15[0].pointer("/browser/version").and_then(Value::as_str), Some("15.6"));
        assert!(saf15[0].pointer("/userAgent/full").and_then(Value::as_str).unwrap().contains("Version/15.6 Safari/605.1.15"));
    }
}
