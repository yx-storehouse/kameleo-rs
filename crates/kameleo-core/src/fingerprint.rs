//! Realistic offline fingerprint synthesizer & preset catalog seeded by `c.db`.
//!
//! Features:
//! - Exact Chromium GREASE brand + 3-brand permutation algorithm (`components/embedder_support/user_agent_utils.cc`)
//! - Real Microsoft Edge build numbers for the `Microsoft Edge` brand / `Edg/` token (never the Chromium build)
//! - Dawn/WebGPU vendor + architecture mapper restricted to architecture names Dawn really reports
//!   (`GPUAdapterInfo.device` / `.description` stay empty, exactly like stock Chrome)
//! - OS-strict `c.db` Visitor GPU filtering (rejects cross-OS Direct3D-on-macOS, NULL/Generic/SwiftShader)
//! - Coherent hardware tuples: Apple Silicon chip <-> cores/memory/panel, Android model <-> SoC GPU <-> screen,
//!   PC GPU class <-> cores/memory/screen, WebKit `hardwareConcurrency` clamping
//! - Browser-specific SpeechSynthesis inventories (Chrome network voices, Edge online voices, WebKit, Gecko)
//! - Per-installation salt mixed into every seeded synthesis so installations never share a fingerprint catalog

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto_ic::{load_visitor_catalog, VisitorEntry};

// ---------------------------------------------------------------------------------------------
// Per-installation seed salt (audit fingerprint#3)
// ---------------------------------------------------------------------------------------------

static INSTALL_SALT: AtomicU64 = AtomicU64::new(0);
static INSTALL_SALT_SET: AtomicBool = AtomicBool::new(false);
static PROCESS_SALT: OnceLock<u64> = OnceLock::new();

/// Install the per-installation salt that is mixed into every seeded synthesis (the constant
/// `/api/fingerprints/search` catalog seeds as well as explicit `GenerateFpParams::seed`s).
///
/// Without a salt every installation would derive the exact same finite fingerprint catalog from the
/// constant search seeds. Call this once at startup with a random value persisted in the data
/// directory; until it is called a random per-process salt is used (never a global constant).
pub fn set_install_salt(salt: u64) {
    INSTALL_SALT.store(salt, Ordering::SeqCst);
    INSTALL_SALT_SET.store(true, Ordering::SeqCst);
}

/// Effective seed salt: the installed one, else a random per-process salt.
pub fn install_salt() -> u64 {
    if INSTALL_SALT_SET.load(Ordering::SeqCst) {
        INSTALL_SALT.load(Ordering::SeqCst)
    } else {
        *PROCESS_SALT.get_or_init(rand::random::<u64>)
    }
}

fn salted_seed_bytes(salt: u64, seed: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kameleo-fp-seed-v2\0");
    h.update(salt.to_le_bytes());
    h.update([0u8]);
    h.update(seed.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Weighted pick over `(item, weight)` pairs (weights of 0 are never chosen unless all are 0).
fn weighted_pick<T: Copy>(items: &[(T, u32)], rng: &mut StdRng) -> T {
    let total: u32 = items.iter().map(|(_, w)| *w).sum();
    if total == 0 {
        return items[0].0;
    }
    let mut roll = rng.gen_range(0..total);
    for (item, w) in items {
        if roll < *w {
            return *item;
        }
        roll -= *w;
    }
    items[items.len() - 1].0
}

/// Parse a dotted numeric version (`"158.0.8127.37"`) into its numeric components (empty on garbage).
fn version_parts(v: &str) -> Vec<u32> {
    let t = v.trim();
    if t.is_empty() || t.len() > 32 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in t.split('.') {
        match part.parse::<u32>() {
            Ok(n) if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) => out.push(n),
            _ => return Vec::new(),
        }
    }
    out
}

/// Strict dotted-version sanitizer (digits and single dots only, at most 4 components).
fn sanitize_dotted_ver(raw: &str) -> Option<String> {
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
}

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


// Authentic built-in OS system fonts present on every stock macOS 13+ installation.
// The system UI faces ("San Francisco", "SF Pro*", "SF Mono", "New York") are deliberately absent:
// they are hidden from font-family matching (only reachable via `system-ui` / `ui-*`), and SF Mono
// lives inside Terminal.app rather than the system font library (audit fingerprint#21).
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
    "PingFang SC", "PingFang TC", "Rockwell", "Savoye LET", "Seravek",
    "Seravek ExtraLight", "Seravek Light", "Seravek Medium",
    "SignPainter", "SignPainter-HouseScript Semibold",
    "Skia", "Snell Roundhand", "Songti SC", "STHeiti", "STIX Two Math", "STIX Two Math Regular",
    "STIX Two Text", "STIX Two Text Regular", "Tahoma", "Thonburi", "Times", "Times New Roman",
    "Trebuchet MS", "Verdana", "Zapf Dingbats", "Zapfino",
];

// Stock macOS "Supplemental" library fonts. They ship with every macOS install, so a real Mac exposes
// ALL of them (a random 45-85% subset of stock fonts never occurs on a real machine).
const STOCK_SUPPLEMENTAL_FONTS_MACOS: &[&str] = &[
    "Al Bayan", "Al Nile", "Al Tarikh", "Ayuthaya", "Baghdad", "Bangla MN", "Bangla Sangam MN",
    "Corsiva Hebrew", "Damascus", "DecoType Naskh", "Devanagari MT", "Devanagari Sangam MN",
    "Diwan Kufi", "Diwan Thuluth", "Euphemia UCAS", "Farah", "Farisi", "Gurmukhi MN",
    "ITF Devanagari", "Kailasa", "Kannada MN", "Khmer MN", "Kokonor", "Krungthep",
    "Lao MN", "Malayalam MN", "Mishafi", "Mshtakan", "Muna", "Nadeem", "New Peninim MT",
    "Oriya MN", "Plantagenet Cherokee", "PT Mono", "PT Sans", "PT Serif",
    "Sana", "Sathu", "Shree Devanagari 714", "Silom", "Sinhala MN", "Sukhumvit Set", "Tamil MN",
    "Telugu MN", "Trattatello", "Waseem",
];

// Popular user-installed font families (developer / designer machines). Only Chromium/Gecko on macOS
// can see them: WebKit never exposes user-installed fonts to web content.
const USER_FONTS_MACOS: &[&str] = &[
    "Fira Code", "Inter", "JetBrains Mono", "Lato", "Montserrat", "Open Sans", "Roboto",
    "Source Code Pro",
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


// ---------------------------------------------------------------------------------------------
// Hardware / panel catalogs (audit fingerprint#16, #18, #19, #20)
// ---------------------------------------------------------------------------------------------

/// Desktop Chrome/Edge 158 report `navigator.deviceMemory` well above the old 8 GB cap (a 32 GB host
/// reports 32). We never emit more than 32 so the value stays inside what current Chrome reports.
const DESKTOP_DEVICE_MEMORY_CAP_GB: f64 = 32.0;
/// Android Chrome keeps the conservative 8 GB bucket ceiling.
const ANDROID_DEVICE_MEMORY_CAP_GB: f64 = 8.0;

/// Windows laptop panels in CSS px (`(w, h, devicePixelRatio)`): 125%/150% scaling is the OEM default,
/// so 1920x1080 panels mostly surface as 1536x864@1.25 or 1280x720@1.5.
const SCREEN_WIN_LAPTOP: &[((u32, u32, f64), u32)] = &[
    ((1536, 864, 1.25), 30),
    ((1920, 1080, 1.0), 22),
    ((1366, 768, 1.0), 12),
    ((1280, 720, 1.5), 10),
    ((1536, 960, 1.25), 6),
    ((1280, 800, 1.5), 6),
    ((1600, 900, 1.0), 4),
    ((1440, 900, 1.0), 3),
    ((1707, 1067, 1.5), 2),
];

/// Windows desktop monitors in CSS px.
const SCREEN_WIN_DESKTOP: &[((u32, u32, f64), u32)] = &[
    ((1920, 1080, 1.0), 44),
    ((2560, 1440, 1.0), 20),
    ((1536, 864, 1.25), 6),
    ((3440, 1440, 1.0), 5),
    ((1920, 1200, 1.0), 5),
    ((1680, 1050, 1.0), 3),
    ((1600, 900, 1.0), 3),
    ((2048, 1152, 1.25), 3),
    ((1707, 960, 1.5), 3),
    ((1366, 768, 1.0), 3),
    ((2560, 1080, 1.0), 2),
];

/// Linux desktops (GNOME/KDE fractional scaling is rare; 4K panels usually run at 200%).
const SCREEN_LINUX: &[((u32, u32, f64), u32)] = &[
    ((1920, 1080, 1.0), 50),
    ((2560, 1440, 1.0), 15),
    ((1366, 768, 1.0), 8),
    ((1920, 1200, 1.0), 7),
    ((1600, 900, 1.0), 5),
    ((1920, 1080, 2.0), 4),
    ((3440, 1440, 1.0), 3),
];

/// Top/bottom panel height reserved from `availHeight` on Linux (GNOME top bar, KDE, Cinnamon, Xfce).
const LINUX_PANEL: &[(u32, u32)] = &[(32, 50), (44, 25), (40, 15), (28, 10)];

/// Height the macOS Dock reserves at the bottom of the visible frame (0 = auto-hide).
const MAC_DOCK_RESERVE: &[(u32, u32)] = &[(0, 35), (58, 20), (64, 25), (70, 15), (76, 5)];

/// macOS panel: CSS size, Chrome colorDepth (30 on P3 panels), menu-bar height, devicePixelRatio.
#[derive(Clone, Copy, Debug)]
struct MacScreen {
    w: u32,
    h: u32,
    depth: u32,
    menu: u32,
    dpr: f64,
}

const MAC_MBA13: MacScreen = MacScreen { w: 1440, h: 900, depth: 30, menu: 25, dpr: 2.0 }; // M1 Air / 13" MBP
const MAC_MBA13_NOTCH: MacScreen = MacScreen { w: 1470, h: 956, depth: 30, menu: 37, dpr: 2.0 };
const MAC_MBA15: MacScreen = MacScreen { w: 1710, h: 1112, depth: 30, menu: 37, dpr: 2.0 };
const MAC_MBP14: MacScreen = MacScreen { w: 1512, h: 982, depth: 30, menu: 38, dpr: 2.0 };
const MAC_MBP16: MacScreen = MacScreen { w: 1728, h: 1117, depth: 30, menu: 38, dpr: 2.0 };
const MAC_IMAC24: MacScreen = MacScreen { w: 2240, h: 1260, depth: 30, menu: 25, dpr: 2.0 };
const MAC_EXT_QHD: MacScreen = MacScreen { w: 2560, h: 1440, depth: 24, menu: 25, dpr: 1.0 };
const MAC_EXT_4K: MacScreen = MacScreen { w: 1920, h: 1080, depth: 24, menu: 25, dpr: 2.0 };
const MAC_STUDIO_DISPLAY: MacScreen = MacScreen { w: 2560, h: 1440, depth: 30, menu: 25, dpr: 2.0 };
const MAC_MBP16_INTEL: MacScreen = MacScreen { w: 1536, h: 960, depth: 30, menu: 25, dpr: 2.0 };

/// Mac hardware keyed by the GPU named in the WebGL renderer. Apple Silicon CPU core counts and memory
/// options are fixed per chip (e.g. M1 = 8 cores / 8-16 GB, M3 Pro = 11-12 cores / 18-36 GB).
struct MacModel {
    /// Lower-case substring matched against the WebGL renderer.
    pat: &'static str,
    apple_silicon: bool,
    cores: &'static [(u32, u32)],
    mem_gb: &'static [(u32, u32)],
    screens: &'static [(MacScreen, u32)],
    min_macos: u32,
    max_macos: u32,
    /// Population weight when the chip is hidden (Safari "Apple GPU", Firefox "Apple M1, or similar").
    weight: u32,
}

const MAC_MODELS: &[MacModel] = &[
    MacModel { pat: "apple m1 max", apple_silicon: true, cores: &[(10, 1)], mem_gb: &[(32, 3), (64, 1)], screens: &[(MAC_MBP14, 2), (MAC_MBP16, 2), (MAC_STUDIO_DISPLAY, 2)], min_macos: 12, max_macos: 99, weight: 3 },
    MacModel { pat: "apple m1 pro", apple_silicon: true, cores: &[(8, 1), (10, 3)], mem_gb: &[(16, 3), (32, 2)], screens: &[(MAC_MBP14, 1), (MAC_MBP16, 1)], min_macos: 12, max_macos: 99, weight: 5 },
    MacModel { pat: "apple m1", apple_silicon: true, cores: &[(8, 1)], mem_gb: &[(8, 3), (16, 2)], screens: &[(MAC_MBA13, 5), (MAC_IMAC24, 2), (MAC_EXT_QHD, 1), (MAC_EXT_4K, 1)], min_macos: 11, max_macos: 99, weight: 14 },
    MacModel { pat: "apple m2 max", apple_silicon: true, cores: &[(12, 1)], mem_gb: &[(32, 3), (64, 2), (96, 1)], screens: &[(MAC_MBP14, 1), (MAC_MBP16, 1), (MAC_STUDIO_DISPLAY, 1)], min_macos: 13, max_macos: 99, weight: 2 },
    MacModel { pat: "apple m2 pro", apple_silicon: true, cores: &[(10, 1), (12, 2)], mem_gb: &[(16, 3), (32, 2)], screens: &[(MAC_MBP14, 2), (MAC_MBP16, 2), (MAC_EXT_QHD, 1)], min_macos: 13, max_macos: 99, weight: 4 },
    MacModel { pat: "apple m2", apple_silicon: true, cores: &[(8, 1)], mem_gb: &[(8, 3), (16, 3), (24, 1)], screens: &[(MAC_MBA13_NOTCH, 4), (MAC_MBA15, 2), (MAC_MBA13, 1), (MAC_EXT_QHD, 1)], min_macos: 12, max_macos: 99, weight: 12 },
    MacModel { pat: "apple m3 max", apple_silicon: true, cores: &[(14, 1), (16, 2)], mem_gb: &[(36, 2), (48, 2), (64, 1), (128, 1)], screens: &[(MAC_MBP14, 1), (MAC_MBP16, 2)], min_macos: 14, max_macos: 99, weight: 2 },
    MacModel { pat: "apple m3 pro", apple_silicon: true, cores: &[(11, 2), (12, 1)], mem_gb: &[(18, 3), (36, 1)], screens: &[(MAC_MBP14, 2), (MAC_MBP16, 1)], min_macos: 14, max_macos: 99, weight: 4 },
    MacModel { pat: "apple m3", apple_silicon: true, cores: &[(8, 1)], mem_gb: &[(8, 2), (16, 3), (24, 1)], screens: &[(MAC_MBA13_NOTCH, 3), (MAC_MBA15, 2), (MAC_MBP14, 1), (MAC_IMAC24, 1)], min_macos: 14, max_macos: 99, weight: 10 },
    MacModel { pat: "apple m4 max", apple_silicon: true, cores: &[(14, 1), (16, 2)], mem_gb: &[(36, 2), (48, 2), (64, 1), (128, 1)], screens: &[(MAC_MBP14, 1), (MAC_MBP16, 2), (MAC_STUDIO_DISPLAY, 1)], min_macos: 15, max_macos: 99, weight: 2 },
    MacModel { pat: "apple m4 pro", apple_silicon: true, cores: &[(12, 1), (14, 2)], mem_gb: &[(24, 3), (48, 2)], screens: &[(MAC_MBP14, 2), (MAC_MBP16, 1), (MAC_EXT_QHD, 1)], min_macos: 15, max_macos: 99, weight: 4 },
    MacModel { pat: "apple m4", apple_silicon: true, cores: &[(10, 1)], mem_gb: &[(16, 3), (24, 2), (32, 1)], screens: &[(MAC_MBA13_NOTCH, 3), (MAC_MBA15, 2), (MAC_MBP14, 1), (MAC_IMAC24, 1), (MAC_EXT_QHD, 1)], min_macos: 15, max_macos: 99, weight: 10 },
    // Intel Macs (16" MacBook Pro 2019 with Radeon Pro 5x00M, Mac mini 2018 with UHD 630, 13" Iris models)
    MacModel { pat: "radeon", apple_silicon: false, cores: &[(12, 2), (16, 1)], mem_gb: &[(16, 2), (32, 1)], screens: &[(MAC_MBP16_INTEL, 1)], min_macos: 10, max_macos: 15, weight: 0 },
    MacModel { pat: "uhd graphics 630", apple_silicon: false, cores: &[(4, 1), (6, 1), (12, 2)], mem_gb: &[(8, 2), (16, 2), (32, 1)], screens: &[(MAC_EXT_QHD, 1), (MAC_EXT_4K, 1)], min_macos: 10, max_macos: 15, weight: 0 },
    MacModel { pat: "intel", apple_silicon: false, cores: &[(4, 1), (8, 2)], mem_gb: &[(8, 2), (16, 1)], screens: &[(MAC_MBA13, 1)], min_macos: 10, max_macos: 15, weight: 0 },
];

/// Chrome-reported macOS versions (UA-CH `platformVersion`) with their major for chip gating.
const MACOS_VERSIONS: &[(&str, u32, u32)] = &[
    ("14.5.0", 14, 1),
    ("14.6.1", 14, 2),
    ("15.1.0", 15, 1),
    ("15.3.1", 15, 2),
    ("15.5.0", 15, 2),
    ("26.1.0", 26, 2),
];

/// Every iPhone since the A12 has a 6-core CPU (2P + 4E).
const IPHONE_CPU_CORES: u32 = 6;

/// iPhone viewports in CSS px (all 3x panels).
const IOS_SCREENS: &[((u32, u32, f64), u32)] = &[
    ((393, 852, 3.0), 35),
    ((390, 844, 3.0), 25),
    ((430, 932, 3.0), 20),
    ((402, 874, 3.0), 12),
    ((440, 956, 3.0), 8),
];

/// iOS releases whose bundled Safari version equals the iOS version (`Version/x.y` == `iPhone OS x_y`).
const IOS_RELEASES: &[(u32, &[&str])] = &[
    (16, &["16.5", "16.6"]),
    (17, &["17.5", "17.6"]),
    (18, &["18.1", "18.2", "18.3", "18.4", "18.5", "18.6"]),
    (26, &["26.0", "26.1"]),
];

/// A real Android handset: model, OS versions it ships/updates to, SoC GPU, Chrome viewport, CPU cores, RAM.
#[derive(Debug)]
struct AndroidDevice {
    model: &'static str,
    versions: &'static [&'static str],
    gpu_vendor: &'static str,
    gpu_renderer: &'static str,
    w: u32,
    h: u32,
    dpr: f64,
    cores: u32,
    ram_gb: &'static [(u32, u32)],
    weight: u32,
}

const ANDROID_DEVICES: &[AndroidDevice] = &[
    // Galaxy S24 Ultra / S25 Ultra (Snapdragon for Galaxy; FHD+ default 1080x2340 => 384x832 @2.8125)
    AndroidDevice { model: "SM-S928B", versions: &["14", "15", "16"], gpu_vendor: "Google Inc. (Qualcomm)", gpu_renderer: "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)", w: 384, h: 832, dpr: 2.8125, cores: 8, ram_gb: &[(12, 1)], weight: 14 },
    AndroidDevice { model: "SM-S938B", versions: &["15", "16"], gpu_vendor: "Google Inc. (Qualcomm)", gpu_renderer: "ANGLE (Qualcomm, Adreno (TM) 830, OpenGL ES 3.2)", w: 384, h: 832, dpr: 2.8125, cores: 8, ram_gb: &[(12, 1)], weight: 10 },
    // Galaxy S23 / S25 (1080x2340 => 360x780 @3)
    AndroidDevice { model: "SM-S911B", versions: &["13", "14", "15", "16"], gpu_vendor: "Google Inc. (Qualcomm)", gpu_renderer: "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)", w: 360, h: 780, dpr: 3.0, cores: 8, ram_gb: &[(8, 1)], weight: 12 },
    AndroidDevice { model: "SM-S931B", versions: &["15", "16"], gpu_vendor: "Google Inc. (Qualcomm)", gpu_renderer: "ANGLE (Qualcomm, Adreno (TM) 830, OpenGL ES 3.2)", w: 360, h: 780, dpr: 3.0, cores: 8, ram_gb: &[(12, 1)], weight: 10 },
    // Galaxy A54 (Exynos 1380, Mali-G68 MP5; 1080x2340 => 412x892 @2.625)
    AndroidDevice { model: "SM-A546B", versions: &["13", "14", "15"], gpu_vendor: "Google Inc. (ARM)", gpu_renderer: "ANGLE (ARM, Mali-G68, OpenGL ES 3.2)", w: 412, h: 892, dpr: 2.625, cores: 8, ram_gb: &[(6, 1), (8, 2)], weight: 12 },
    // Pixel 7 / 7a (Tensor G2, Mali-G710, octa-core; 1080x2400 => 412x915 @2.625)
    AndroidDevice { model: "Pixel 7", versions: &["13", "14", "15", "16"], gpu_vendor: "Google Inc. (ARM)", gpu_renderer: "ANGLE (ARM, Mali-G710, OpenGL ES 3.2)", w: 412, h: 915, dpr: 2.625, cores: 8, ram_gb: &[(8, 1)], weight: 10 },
    AndroidDevice { model: "Pixel 7a", versions: &["13", "14", "15", "16"], gpu_vendor: "Google Inc. (ARM)", gpu_renderer: "ANGLE (ARM, Mali-G710, OpenGL ES 3.2)", w: 412, h: 915, dpr: 2.625, cores: 8, ram_gb: &[(8, 1)], weight: 8 },
    // Pixel 8 / 8a (Tensor G3, Mali-G715, nona-core 1+4+4)
    AndroidDevice { model: "Pixel 8", versions: &["14", "15", "16"], gpu_vendor: "Google Inc. (ARM)", gpu_renderer: "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)", w: 412, h: 915, dpr: 2.625, cores: 9, ram_gb: &[(8, 1)], weight: 10 },
    AndroidDevice { model: "Pixel 8a", versions: &["14", "15", "16"], gpu_vendor: "Google Inc. (ARM)", gpu_renderer: "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)", w: 412, h: 915, dpr: 2.625, cores: 9, ram_gb: &[(8, 1)], weight: 6 },
    // Xiaomi 13 (Snapdragon 8 Gen 2; 1080x2400 => 393x873 @2.75)
    AndroidDevice { model: "2211133G", versions: &["13", "14", "15"], gpu_vendor: "Google Inc. (Qualcomm)", gpu_renderer: "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)", w: 393, h: 873, dpr: 2.75, cores: 8, ram_gb: &[(8, 1), (12, 1)], weight: 8 },
];

/// Coarse PC performance class inferred from the WebGL renderer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PcClass {
    HighEnd,
    UpperMid,
    Mid,
    LowDgpu,
    IgpuModern,
    IgpuOld,
    /// Atom-class Celeron/Pentium Silver iGPUs (Braswell / Apollo Lake / Gemini Lake): 2-4 cores, 4-8 GB.
    IgpuAtom,
    Unknown,
}

/// Atom-class Intel iGPU model names (matched as whole model numbers: `HD Graphics 400` but not `4000`).
const ATOM_IGPU_MODELS: &[&str] = &["uhd graphics 600", "uhd graphics 605", "hd graphics 500", "hd graphics 505", "hd graphics 400", "hd graphics 405"];

fn contains_model(r: &str, model: &str) -> bool {
    r.match_indices(model).any(|(i, m)| {
        !r[i + m.len()..].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
    })
}

/// Mobile GPU model numbers carry an `M` suffix (`940M`, `Quadro M1000M`, `RX 6800M`, `Radeon 780M`).
fn has_mobile_gpu_suffix(r: &str) -> bool {
    r.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
        let b = w.as_bytes();
        b.len() >= 3 && b[b.len() - 1] == b'm' && b[b.len() - 2].is_ascii_digit()
    })
}

/// Classify a PC GPU and return the probability that the machine is a laptop.
fn pc_gpu_class(renderer: &str) -> (PcClass, f64) {
    use PcClass::*;
    let r = renderer.to_ascii_lowercase();
    if r.contains("laptop") || r.contains("max-q") || r.contains("geforce mx") {
        let class = if r.contains("geforce mx") { LowDgpu } else { pc_gpu_class_raw(&r).unwrap_or(Mid) };
        return (class, 1.0);
    }
    if r.contains(", or similar") {
        // Firefox-sanitized bucket: the real model is hidden, only the vendor survives.
        if r.contains("geforce") || r.contains("nvidia") || r.contains("radeon") {
            return (Mid, 0.3);
        }
        if r.contains("intel") {
            return (IgpuModern, 0.75);
        }
        return (Unknown, 0.4);
    }
    if has_mobile_gpu_suffix(&r) {
        return (pc_gpu_class_raw(&r).unwrap_or(PcClass::Mid), 0.95);
    }
    match pc_gpu_class_raw(&r) {
        Some(c @ (HighEnd | UpperMid | Mid | LowDgpu)) => (c, 0.07),
        Some(IgpuModern) => {
            let desktop_igpu = r.contains("uhd graphics 7");
            let generic_amd = r.contains("radeon(tm) graphics") || r.contains("radeon graphics");
            (IgpuModern, if desktop_igpu { 0.15 } else if generic_amd { 0.6 } else { 0.85 })
        }
        Some(IgpuAtom) => (IgpuAtom, 0.8),
        Some(IgpuOld) => {
            let desktop_igpu = r.contains("uhd graphics 630") || r.contains("hd graphics 630") || r.contains("hd graphics 530");
            (IgpuOld, if desktop_igpu { 0.35 } else { 0.75 })
        }
        _ => (Unknown, 0.3),
    }
}

fn pc_gpu_class_raw(r: &str) -> Option<PcClass> {
    use PcClass::*;
    if ATOM_IGPU_MODELS.iter().any(|m| contains_model(r, m)) {
        return Some(IgpuAtom);
    }
    const RULES: &[(&str, PcClass)] = &[
        ("rtx 5090", HighEnd), ("rtx 5080", HighEnd), ("rtx 4090", HighEnd), ("rtx 4080", HighEnd),
        ("rtx 3090", HighEnd), ("rtx 3080", HighEnd), ("rtx 4070 ti", HighEnd), ("titan", HighEnd),
        ("rx 9070", HighEnd), ("rx 7900", HighEnd), ("rx 6950", HighEnd), ("rx 6900", HighEnd), ("rx 6800", HighEnd),
        ("rtx 5070", UpperMid), ("rtx 4070", UpperMid), ("rtx 3070", UpperMid), ("rtx 2080", UpperMid),
        ("rtx 4060 ti", UpperMid), ("rtx 5060 ti", UpperMid),
        ("rx 9060", UpperMid), ("rx 7800", UpperMid), ("rx 7700", UpperMid), ("rx 6750", UpperMid), ("rx 6700", UpperMid),
        ("rtx 5060", Mid), ("rtx 4060", Mid), ("rtx 3060", Mid), ("rtx 2070", Mid), ("rtx 2060", Mid),
        ("rtx 4050", Mid), ("rtx 3050", Mid), ("gtx 1660", Mid), ("gtx 1080", Mid), ("gtx 1070", Mid),
        ("gtx 1650", Mid), ("quadro", Mid), ("rtx a", Mid),
        ("rx 7600", Mid), ("rx 6650", Mid), ("rx 6600", Mid), ("rx 5700", Mid), ("rx 5600", Mid),
        ("rx 590", Mid), ("rx 580", Mid), ("vega 56", Mid), ("vega 64", Mid),
        ("arc(tm) a", Mid), ("arc a", Mid), ("arc(tm) b", Mid), ("arc b", Mid),
        ("gtx 1060", LowDgpu), ("gtx 1050", LowDgpu), ("gt 1030", LowDgpu), ("gtx 9", LowDgpu),
        ("gtx 7", LowDgpu), ("gt 7", LowDgpu), ("gt 6", LowDgpu),
        ("rx 6500", LowDgpu), ("rx 6400", LowDgpu), ("rx 5500", LowDgpu), ("rx 5300", LowDgpu),
        ("rx 570", LowDgpu), ("rx 560", LowDgpu), ("rx 550", LowDgpu), ("r9 ", LowDgpu), ("r7 ", LowDgpu),
        ("radeon hd", LowDgpu),
        ("890m", IgpuModern), ("880m", IgpuModern), ("780m", IgpuModern), ("760m", IgpuModern),
        ("740m", IgpuModern), ("680m", IgpuModern), ("660m", IgpuModern), ("610m", IgpuModern),
        ("radeon(tm) graphics", IgpuModern), ("radeon graphics", IgpuModern),
        ("arc(tm) graphics", IgpuModern), ("arc graphics", IgpuModern), ("arc(tm) 1", IgpuModern),
        ("iris(r) xe", IgpuModern), ("iris xe", IgpuModern), ("uhd graphics 7", IgpuModern),
        ("vega", IgpuOld), ("uhd graphics", IgpuOld), ("iris", IgpuOld), ("hd graphics", IgpuOld),
    ];
    RULES.iter().find(|(p, _)| r.contains(p)).map(|(_, c)| *c)
}

/// Logical-core and nominal-RAM distributions per PC class.
fn pc_cores_ram(class: PcClass, laptop: bool) -> (&'static [(u32, u32)], &'static [(u32, u32)]) {
    match class {
        PcClass::HighEnd => (&[(16, 30), (24, 25), (20, 15), (32, 15), (12, 10), (28, 5)], &[(32, 55), (16, 25), (64, 20)]),
        PcClass::UpperMid => (&[(12, 30), (16, 30), (20, 12), (24, 10), (8, 12), (14, 6)], &[(16, 45), (32, 45), (64, 10)]),
        PcClass::Mid => (&[(12, 32), (16, 25), (8, 20), (6, 8), (20, 8), (24, 4), (4, 3)], &[(16, 55), (32, 28), (8, 17)]),
        PcClass::LowDgpu => (&[(4, 30), (8, 38), (12, 16), (6, 10), (16, 6)], &[(8, 45), (16, 42), (4, 6), (32, 7)]),
        PcClass::IgpuModern if laptop => (&[(8, 20), (12, 28), (16, 22), (14, 10), (22, 6), (4, 6), (20, 8)], &[(16, 52), (8, 22), (32, 26)]),
        PcClass::IgpuModern => (&[(12, 25), (16, 25), (20, 20), (8, 15), (24, 10), (6, 5)], &[(16, 50), (32, 30), (8, 20)]),
        PcClass::IgpuOld => (&[(4, 40), (8, 40), (12, 12), (2, 4), (6, 4)], &[(8, 50), (16, 25), (4, 25)]),
        PcClass::IgpuAtom => (&[(2, 35), (4, 65)], &[(4, 55), (8, 45)]),
        PcClass::Unknown => (&[(8, 30), (12, 20), (16, 25), (4, 15), (6, 5), (20, 5)], &[(16, 45), (8, 30), (32, 20), (4, 5)]),
    }
}

/// Chromium `ApproximatedDeviceMemory`: round physical RAM to the nearest power of two (ties go down),
/// then clamp to `[0.25, cap]`.
fn chromium_approx_device_memory(physical_mb: u64, cap_gb: f64) -> f64 {
    if physical_mb == 0 {
        return 0.25;
    }
    let mut power = 0u32;
    let mut v = physical_mb;
    while v > 1 {
        v >>= 1;
        power += 1;
    }
    let lower = 1u64 << power;
    let upper = 2u64 << power;
    let approx_mb = if physical_mb - lower <= upper - physical_mb { lower } else { upper };
    (approx_mb as f64 / 1024.0).clamp(0.25, cap_gb)
}

/// Snap an arbitrary (stored / user-entered) `navigator.deviceMemory` value in GB to what Chromium could
/// report: the same nearest-power-of-two rule (ties go down) as the generator, clamped to `[0.25, cap_gb]`.
/// Non-finite or non-positive input yields `8.0` (clamped to the cap). Already-valid values are unchanged.
pub fn approx_device_memory_gb(raw_gb: f64, cap_gb: f64) -> f64 {
    if !raw_gb.is_finite() || raw_gb <= 0.0 {
        return 8.0f64.clamp(0.25, cap_gb);
    }
    let mb = (raw_gb * 1024.0).round().clamp(1.0, 1024.0 * 1024.0) as u64;
    chromium_approx_device_memory(mb, cap_gb)
}

/// `navigator.deviceMemory` for a machine with `nominal_gb` of RAM (the OS sees ~3% less after
/// firmware / iGPU reservations, e.g. a 32 GB host reports 31.7 GB => 32).
fn device_memory_for_ram(nominal_gb: u32, cap_gb: f64) -> f64 {
    let physical_mb = u64::from(nominal_gb) * 1024 * 97 / 100;
    chromium_approx_device_memory(physical_mb, cap_gb)
}

/// WebKit's `navigator.hardwareConcurrency`: 8 when the device has 8+ logical cores, else 4
/// (`Navigator::hardwareConcurrency`, fingerprinting mitigation). Every browser on iOS uses WebKit.
pub fn webkit_hardware_concurrency(logical_cores: u32) -> u32 {
    if logical_cores < 8 {
        4
    } else {
        8
    }
}

/// `navigator.hardwareConcurrency` of every iPhone: WebKit reports 4 below 8 logical cores and no
/// iPhone has more than 6 (iPads and Macs with 8+ cores report 8).
pub const IPHONE_HARDWARE_CONCURRENCY: u32 = 4;

/// WebKit's reported `hardwareConcurrency` for a device: always [`IPHONE_HARDWARE_CONCURRENCY`] on an
/// iPhone (whatever value was stored or entered manually), else [`webkit_hardware_concurrency`].
pub fn webkit_hardware_concurrency_for_device(is_iphone: bool, logical_cores: u32) -> u32 {
    if is_iphone {
        IPHONE_HARDWARE_CONCURRENCY
    } else {
        webkit_hardware_concurrency(logical_cores)
    }
}

/// True when a fingerprint describes an iPhone (platform `iPhone`, device name `iPhone`, or an
/// `(iPhone; ...)` user agent). iPads (`iPad` / `MacIntel` platform) are not iPhones.
pub fn is_iphone_fingerprint(fp: &Value) -> bool {
    let platform = fp.pointer("/os/platform").and_then(Value::as_str).unwrap_or("");
    let device = fp.pointer("/device/name").and_then(Value::as_str).unwrap_or("");
    let ua = fp.pointer("/userAgent/full").and_then(Value::as_str).unwrap_or("");
    platform.eq_ignore_ascii_case("iphone") || device.eq_ignore_ascii_case("iphone") || ua.contains("(iPhone;")
}

fn pick_mac_model(renderer: &str, is_safari: bool, rng: &mut StdRng) -> &'static MacModel {
    let r = renderer.to_ascii_lowercase();
    // Safari's "Apple GPU" and Firefox's sanitized "Apple M1, or similar" hide the real chip.
    let hidden = is_safari || r.contains("apple gpu") || (r.contains("apple") && r.contains(", or similar"));
    if !hidden {
        if let Some(m) = MAC_MODELS.iter().find(|m| r.contains(m.pat)) {
            return m;
        }
        if r.contains("amd") || r.contains("ati ") {
            if let Some(m) = MAC_MODELS.iter().find(|m| m.pat == "radeon") {
                return m;
            }
        }
    }
    let apple: Vec<(&'static MacModel, u32)> =
        MAC_MODELS.iter().filter(|m| m.apple_silicon).map(|m| (m, m.weight)).collect();
    weighted_pick(&apple, rng)
}

fn pick_macos_version(model: &MacModel, rng: &mut StdRng) -> String {
    let allowed: Vec<(&'static str, u32)> = MACOS_VERSIONS
        .iter()
        .filter(|(_, major, _)| *major >= model.min_macos && *major <= model.max_macos)
        .map(|(v, _, w)| (*v, *w))
        .collect();
    if allowed.is_empty() {
        return "15.3.1".to_string();
    }
    weighted_pick(&allowed, rng).to_string()
}

fn pick_android_device(forced_renderer: Option<&str>, rng: &mut StdRng) -> &'static AndroidDevice {
    let matching: Vec<(&'static AndroidDevice, u32)> = match forced_renderer {
        Some(r) => ANDROID_DEVICES
            .iter()
            .filter(|d| d.gpu_renderer.eq_ignore_ascii_case(r.trim()))
            .map(|d| (d, d.weight))
            .collect(),
        None => Vec::new(),
    };
    if !matching.is_empty() {
        return weighted_pick(&matching, rng);
    }
    let all: Vec<(&'static AndroidDevice, u32)> = ANDROID_DEVICES.iter().map(|d| (d, d.weight)).collect();
    weighted_pick(&all, rng)
}

/// `(major, full)` Safari version. iOS Safari ships with the OS, so on iOS this is also the iOS version.
/// Safari jumped from 18 straight to 26, so 19..=25 never exist.
fn resolve_safari_version(os_family: &str, major_in: u32, full_in: &str, rng: &mut StdRng) -> (u32, String) {
    let ios = os_family == "ios";
    let requested = major_in > 0 && major_in < 100;
    let mut major = if requested {
        major_in
    } else if ios {
        18
    } else {
        27
    };
    if (19..=25).contains(&major) {
        major = 18;
    }
    let clean = sanitize_dotted_ver(full_in).filter(|s| s.split('.').count() <= 3);
    let full_major = clean
        .as_deref()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<u32>().ok());
    let full = match clean {
        Some(cf) if requested && full_major == Some(major) => {
            if ios {
                normalize_ios_version(&cf)
            } else {
                cf
            }
        }
        _ => {
            if ios {
                default_ios_release(major, rng)
            } else {
                format!("{major}.0.1")
            }
        }
    };
    (major, full)
}

/// `"18"` -> `"18.0"`, `"18.3.0"` -> `"18.3"`; other values unchanged.
fn normalize_ios_version(v: &str) -> String {
    let parts: Vec<&str> = v.split('.').collect();
    match parts.as_slice() {
        [maj] => format!("{maj}.0"),
        [maj, min, "0"] => format!("{maj}.{min}"),
        _ => v.to_string(),
    }
}

fn default_ios_release(major: u32, rng: &mut StdRng) -> String {
    match IOS_RELEASES.iter().find(|(m, _)| *m == major) {
        Some((_, list)) => list[rng.gen_range(0..list.len())].to_string(),
        None => format!("{major}.0"),
    }
}

/// iOS version for CriOS / EdgiOS (independent of the browser version).
fn pick_ios_version_for_browser(browser_product: &str, rng: &mut StdRng) -> String {
    let pool: &[(&str, u32)] = if browser_product == "edge" {
        // EdgiOS carries a `Version/<iOS major>.0` token; stay on iOS 18 where both readings agree.
        &[("18.5", 1), ("18.6", 2)]
    } else {
        &[("18.5", 1), ("18.6", 2), ("26.0", 1), ("26.1", 3)]
    };
    weighted_pick(pool, rng).to_string()
}

/// Launch-time repair of a stored WebKit user agent (Safari / every iOS browser), fingerprint#7: profiles
/// created before the generator fix (or imported / hand-edited) may carry impossible combinations such as
/// `iPhone OS 17_6 ... Version/27.0.1`. Rules (same as the generator):
/// * iOS Safari `Version/X.Y`: X >= 26 => OS token `18_6` (frozen by WebKit); X <= 18 => the token's
///   major.minor equals X.Y (a patch component like `17_6_1` is kept); X in 19..=25 never existed => 18.6.
/// * Other iOS browsers (CriOS / EdgiOS / FxiOS): the token can never be above `18_6`.
/// * macOS Safari: the OS token is frozen at `10_15_7`.
/// Anything that is not one of these UA shapes is returned unchanged.
pub fn normalize_webkit_user_agent(ua: &str) -> String {
    fn token_span(ua: &str) -> Option<(usize, usize)> {
        for tag in ["iPhone OS ", "CPU OS "] {
            if let Some(p) = ua.find(tag) {
                let start = p + tag.len();
                let end = ua[start..].find(' ').map(|e| start + e)?;
                return Some((start, end));
            }
        }
        None
    }
    fn version_span(ua: &str) -> Option<(usize, usize)> {
        let p = ua.find("Version/")? + "Version/".len();
        let end = ua[p..].find(|c: char| c != '.' && !c.is_ascii_digit()).map(|e| p + e).unwrap_or(ua.len());
        (end > p).then_some((p, end))
    }
    let mut out = ua.to_string();
    let is_other_ios_browser = ["CriOS/", "EdgiOS/", "FxiOS/", "OPiOS/"].iter().any(|t| ua.contains(t));
    if let Some((ts, te)) = token_span(ua) {
        let token = &ua[ts..te];
        let tok_parts: Vec<u32> = token.split('_').map(|x| x.parse::<u32>().unwrap_or(0)).collect();
        let tok_major = tok_parts.first().copied().unwrap_or(0);
        if is_other_ios_browser {
            if tok_major >= 19 {
                out.replace_range(ts..te, "18_6");
                // EdgiOS carries `Version/<os major>.0`.
                if ua.contains("EdgiOS/") {
                    if let Some((vs, ve)) = version_span(&out) {
                        out.replace_range(vs..ve, "18.0");
                    }
                }
            }
            return out;
        }
        let Some((vs, ve)) = version_span(ua) else { return out };
        let version = ua[vs..ve].to_string();
        let v_parts: Vec<u32> = version.split('.').map(|x| x.parse::<u32>().unwrap_or(0)).collect();
        let v_major = v_parts.first().copied().unwrap_or(0);
        let v_minor = v_parts.get(1).copied().unwrap_or(0);
        if v_major >= 26 {
            if token != "18_6" {
                out.replace_range(ts..te, "18_6");
            }
        } else if (19..=25).contains(&v_major) || v_major == 0 {
            // Version/19..25 never existed: settle on iOS 18.6 / Safari 18.6 (Version first: it comes later).
            out.replace_range(vs..ve, "18.6");
            out.replace_range(ts..te, "18_6");
        } else {
            let tok_minor = tok_parts.get(1).copied().unwrap_or(0);
            if tok_major != v_major || tok_minor != v_minor {
                out.replace_range(ts..te, &format!("{v_major}_{v_minor}"));
            }
        }
        return out;
    }
    if ua.contains("Macintosh") && ua.contains("Version/") && ua.contains("Safari/") && !ua.contains("Chrome/") {
        if let Some(p) = ua.find("Mac OS X ") {
            let start = p + "Mac OS X ".len();
            if let Some(end) = ua[start..].find([')', ';']).map(|e| start + e) {
                if &ua[start..end] != "10_15_7" {
                    out.replace_range(start..end, "10_15_7");
                }
            }
        }
    }
    out
}

/// OS token WebKit puts in the UA. Since iOS 26 WebKit freezes it at `18_6` (like macOS `10_15_7`),
/// while Safari's `Version/` keeps carrying the real version (26.x, 27.x, ...).
fn ios_ua_os_token(ios_version: &str) -> String {
    let major = ios_version
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(18);
    if major >= 26 {
        "18_6".to_string()
    } else {
        ios_version.replace('.', "_")
    }
}

// ---------------------------------------------------------------------------------------------
// Brand lists, Edge / Chrome build numbers (audit fingerprint#9, runtime-chromium#5, fingerprint#21)
// ---------------------------------------------------------------------------------------------

/// Exact Chromium GREASE brand + 3-brand permutation algorithm (`GenerateBrandVersionList`).
/// Guarantees `Sec-CH-UA` & `navigator.userAgentData.brands` match real Chrome/Edge for any major version.
///
/// `full_version` is the **Chromium** build (e.g. the kernel's `158.0.8127.37`). For Edge the
/// `Microsoft Edge` brand automatically receives the matching Edge build from
/// [`edge_full_version_for`] (real Edge never reports the Chromium build for its own brand).
pub fn build_chromium_brand_lists(
    major_version: u32,
    full_version: &str,
    browser_product: &str,
) -> (Value, Value) {
    let product_full = if browser_product.eq_ignore_ascii_case("edge") {
        edge_full_version_for(full_version)
    } else {
        full_version.to_string()
    };
    build_chromium_brand_lists_with_product_version(major_version, full_version, &product_full, browser_product)
}

/// Same as [`build_chromium_brand_lists`] but with an explicit full version for the product brand
/// (`Google Chrome` / `Microsoft Edge`), while `Chromium` keeps `chromium_full_version`.
pub fn build_chromium_brand_lists_with_product_version(
    major_version: u32,
    chromium_full_version: &str,
    product_full_version: &str,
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
        json!({"brand": "Chromium", "version": chromium_full_version}),
        json!({"brand": product_brand, "version": product_full_version}),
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

/// Microsoft Edge stable builds: `(major, Edge build, latest stable patch)`.
/// 155-158 come from Microsoft Edge Update history (158.0.4370.61 is the current stable build);
/// older rows follow the public Edge stable release history. Majors in between are interpolated.
const EDGE_STABLE_BUILDS: &[(u32, u32, u32)] = &[
    (109, 1518, 78),
    (110, 1587, 69),
    (111, 1661, 62),
    (112, 1722, 64),
    (113, 1774, 57),
    (114, 1823, 67),
    (115, 1901, 203),
    (116, 1938, 81),
    (117, 2045, 60),
    (118, 2088, 76),
    (119, 2151, 97),
    (120, 2210, 91),
    (121, 2277, 128),
    (122, 2365, 92),
    (123, 2420, 81),
    (124, 2478, 80),
    (125, 2535, 92),
    (126, 2592, 113),
    (127, 2651, 105),
    (128, 2739, 79),
    (129, 2792, 89),
    (130, 2849, 80),
    (131, 2903, 112),
    (132, 2957, 140),
    (133, 3065, 92),
    (134, 3124, 95),
    (135, 3179, 85),
    (136, 3240, 76),
    (137, 3296, 93),
    (138, 3351, 95),
    (139, 3405, 86),
    (140, 3485, 54),
    (141, 3537, 57),
    (142, 3595, 53),
    (143, 3650, 66),
    (155, 4283, 45),
    (156, 4314, 58),
    (157, 4341, 60),
    (158, 4370, 61),
];

/// Recent Edge cadence (155 -> 158) is ~29 builds per major.
const EDGE_BUILDS_PER_MAJOR_RECENT: u32 = 29;
/// Patch numbers used for majors without a known release (typical early/mid-cycle stable patches).
const SYNTH_STABLE_PATCHES: &[u32] = &[45, 52, 58, 61, 64, 71];

/// `(build, patch, exact)` of the Edge stable release for `major`.
fn edge_build_for_major(major: u32) -> (u32, u32, bool) {
    if let Some(&(_, b, p)) = EDGE_STABLE_BUILDS.iter().find(|(m, _, _)| *m == major) {
        return (b, p, true);
    }
    let synth_patch = SYNTH_STABLE_PATCHES[(major as usize) % SYNTH_STABLE_PATCHES.len()];
    let (first_m, first_b, _) = EDGE_STABLE_BUILDS[0];
    let (last_m, last_b, _) = EDGE_STABLE_BUILDS[EDGE_STABLE_BUILDS.len() - 1];
    if major < first_m {
        let back = (first_m - major).saturating_mul(60);
        return (first_b.saturating_sub(back).max(100), synth_patch, false);
    }
    if major > last_m {
        let fwd = (major - last_m).saturating_mul(EDGE_BUILDS_PER_MAJOR_RECENT);
        return (last_b.saturating_add(fwd), synth_patch, false);
    }
    // Linear interpolation between the surrounding known majors.
    let lo = EDGE_STABLE_BUILDS.iter().filter(|(m, _, _)| *m < major).last().copied();
    let hi = EDGE_STABLE_BUILDS.iter().find(|(m, _, _)| *m > major).copied();
    match (lo, hi) {
        (Some((lm, lb, _)), Some((hm, hb, _))) => {
            let span = (hm - lm) as u64;
            let b = lb as u64 + (hb.saturating_sub(lb) as u64) * ((major - lm) as u64) / span;
            (b as u32, synth_patch, false)
        }
        _ => (last_b, synth_patch, false),
    }
}

/// Realistic Microsoft Edge full version for a Chromium full version.
///
/// Edge's own build numbers are unrelated to Chromium's (Chromium `158.0.8127.x` ships as Edge
/// `158.0.4370.x`), so `fullVersionList` / `uaFullVersion` / `Edg/` must never reuse the Chromium build.
/// Known majors map to a real stable Edge release; unknown majors are interpolated/extrapolated from
/// the release history. An input that already carries an Edge build for its major is returned as-is,
/// so calling this twice is harmless.
pub fn edge_full_version_for(chromium_full_version: &str) -> String {
    let parts = version_parts(chromium_full_version);
    let major = parts.first().copied().filter(|m| (1..=9999).contains(m)).unwrap_or(158);
    let (build, patch, _exact) = edge_build_for_major(major);
    if parts.len() == 4 && parts[1] == 0 && parts[2] > 0 && parts[2].abs_diff(build) < 1000 {
        return format!("{}.0.{}.{}", parts[0], parts[2], parts[3]);
    }
    format!("{major}.0.{build}.{patch}")
}

/// Google Chrome stable build per major (desktop & iOS share the build number).
/// 156/158 match the Chroma kernels (`156.0.8078.x`, `158.0.8127.x`).
const CHROME_STABLE_BUILDS: &[(u32, u32)] = &[
    (120, 6099),
    (121, 6167),
    (122, 6261),
    (123, 6312),
    (124, 6367),
    (125, 6422),
    (126, 6478),
    (127, 6533),
    (128, 6613),
    (129, 6668),
    (130, 6723),
    (131, 6778),
    (132, 6834),
    (133, 6943),
    (134, 6998),
    (135, 7049),
    (136, 7103),
    (137, 7151),
    (138, 7204),
    (139, 7258),
    (140, 7339),
    (141, 7390),
    (142, 7444),
    (143, 7499),
    (156, 8078),
    (158, 8127),
];

fn chrome_build_for_major(major: u32) -> u32 {
    if let Some(&(_, b)) = CHROME_STABLE_BUILDS.iter().find(|(m, _)| *m == major) {
        return b;
    }
    let (first_m, first_b) = CHROME_STABLE_BUILDS[0];
    let (last_m, last_b) = CHROME_STABLE_BUILDS[CHROME_STABLE_BUILDS.len() - 1];
    if major < first_m {
        return first_b.saturating_sub((first_m - major).saturating_mul(60)).max(100);
    }
    if major > last_m {
        return last_b.saturating_add((major - last_m).saturating_mul(25));
    }
    let lo = CHROME_STABLE_BUILDS.iter().filter(|(m, _)| *m < major).last().copied();
    let hi = CHROME_STABLE_BUILDS.iter().find(|(m, _)| *m > major).copied();
    match (lo, hi) {
        (Some((lm, lb)), Some((hm, hb))) => {
            let b = lb as u64 + (hb.saturating_sub(lb) as u64) * ((major - lm) as u64) / ((hm - lm) as u64);
            b as u32
        }
        _ => last_b,
    }
}

/// A full 4-part Chrome version for `major`: the given one when it is a real build string,
/// otherwise an estimated stable build (CriOS never uses the reduced `<major>.0.0.0` form).
fn chrome_full_version_or_estimate(full: &str, major: u32) -> String {
    let parts = version_parts(full);
    if parts.len() == 4 && parts[0] == major && parts[2] > 0 {
        return format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]);
    }
    const CRIOS_PATCHES: &[u32] = &[54, 69, 85, 102, 119];
    let patch = CRIOS_PATCHES[(major as usize) % CRIOS_PATCHES.len()];
    format!("{major}.0.{}.{patch}", chrome_build_for_major(major))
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


// ---------------------------------------------------------------------------------------------
// WebGPU adapter info (audit fingerprint#11)
// ---------------------------------------------------------------------------------------------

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

fn explicit_pci_id(renderer: &str) -> Option<u32> {
    extract_explicit_pci_id(renderer).and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
}

/// Dawn `gpu_info` NVIDIA families (device-id mask 0xFF00).
fn nvidia_arch_from_pci(id: u32) -> Option<&'static str> {
    match id & 0xFF00 {
        0x0D00 => Some("fermi"),
        0x0F00 | 0x1000 | 0x1100 | 0x1200 => Some("kepler"),
        0x1300 | 0x1400 | 0x1600 | 0x1700 => Some("maxwell"),
        0x1500 | 0x1B00 | 0x1C00 | 0x1D00 => Some("pascal"),
        0x1E00 | 0x1F00 | 0x2100 => Some("turing"),
        0x2000 | 0x2200 | 0x2400 | 0x2500 => Some("ampere"),
        0x2600 | 0x2700 | 0x2800 => Some("lovelace"),
        0x2B00 | 0x2C00 | 0x2D00 | 0x2F00 => Some("blackwell"),
        _ => None,
    }
}

/// Dawn `gpu_info` Intel families (device-id mask 0xFF00, Apollo Lake exceptions first).
fn intel_arch_from_pci(id: u32) -> Option<&'static str> {
    if matches!(id, 0x0A84 | 0x1A84 | 0x1A85 | 0x5A84 | 0x5A85) {
        return Some("gen-9");
    }
    match id & 0xFF00 {
        0x0100 | 0x0400 | 0x0A00 | 0x0D00 | 0x0F00 => Some("gen-7"),
        0x1600 | 0x2200 => Some("gen-8"),
        0x1900 | 0x3100 | 0x3E00 | 0x5900 | 0x5A00 | 0x8700 | 0x9B00 => Some("gen-9"),
        0x8A00 | 0x4E00 | 0x4500 => Some("gen-11"),
        0x4600 | 0x4C00 | 0x4900 | 0x9A00 | 0xA700 => Some("gen-12lp"),
        0x4F00 | 0x5600 => Some("gen-12hp"),
        0x7D00 => Some("xe-lpg"),
        0x6400 => Some("xe-2lpg"),
        0xE200 => Some("xe-2hpg"),
        0xB000 => Some("xe-3lpg"),
        _ => None,
    }
}

/// AMD device ids: well-known APU ids first, then Dawn-style 0xFFF0 family masks.
fn amd_arch_from_pci(id: u32) -> Option<&'static str> {
    match id {
        0x15D8 | 0x15DD | 0x15E7 | 0x1636 | 0x1638 | 0x164C => return Some("gcn-5"),
        0x164E | 0x1681 | 0x1506 => return Some("rdna-2"),
        0x15BF | 0x15C8 | 0x150E => return Some("rdna-3"),
        _ => {}
    }
    match id & 0xFFF0 {
        0x6600 | 0x6610 | 0x6660 | 0x6790 | 0x6800 | 0x6810 | 0x6820 | 0x6830 => Some("gcn-1"),
        // 0x1300 / 0x1310: Kaveri / Godavari APUs, 0x9830: Kabini, 0x9850: Mullins.
        0x1300 | 0x1310 | 0x6640 | 0x6650 | 0x67A0 | 0x67B0 | 0x9830 | 0x9850 => Some("gcn-2"),
        // 0x9870: Carrizo / Bristol Ridge APUs, 0x98E0: Stoney.
        0x6900 | 0x6920 | 0x6930 | 0x7300 | 0x9870 | 0x98E0 => Some("gcn-3"),
        0x67C0 | 0x67D0 | 0x67E0 | 0x67F0 | 0x6980 | 0x6990 => Some("gcn-4"),
        0x6860 | 0x6870 | 0x6880 | 0x69A0 => Some("gcn-5"),
        0x7310 | 0x7340 | 0x7360 => Some("rdna-1"),
        0x73A0 | 0x73B0 | 0x73C0 | 0x73D0 | 0x73E0 | 0x73F0 | 0x7420 | 0x7430 => Some("rdna-2"),
        0x7440 | 0x7470 | 0x7480 => Some("rdna-3"),
        0x7550 | 0x7590 => Some("rdna-4"),
        _ => None,
    }
}

fn first_rule<'a>(t: &str, rules: &'a [(&'a str, &'static str)]) -> Option<&'static str> {
    rules.iter().find(|(p, _)| t.contains(p)).map(|(_, a)| *a)
}

fn nvidia_arch_from_name(t: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("ada generation", "lovelace"),
        (" ada ", "lovelace"),
        ("rtx 50", "blackwell"),
        ("rtx pro", "blackwell"),
        ("rtx 40", "lovelace"),
        ("rtx 30", "ampere"),
        ("rtx a", "ampere"),
        ("mx570", "ampere"),
        ("titan rtx", "turing"),
        ("quadro rtx", "turing"),
        ("rtx 20", "turing"),
        ("gtx 16", "turing"),
        ("mx550", "turing"),
        ("mx450", "turing"),
        ("quadro t", "turing"),
        (" t400", "turing"),
        (" t500", "turing"),
        (" t550", "turing"),
        (" t600", "turing"),
        (" t1000", "turing"),
        (" t1200", "turing"),
        ("titan xp", "pascal"),
        ("titan x (pascal)", "pascal"),
        ("gtx 10", "pascal"),
        ("gt 1030", "pascal"),
        ("mx350", "pascal"),
        ("mx330", "pascal"),
        ("mx250", "pascal"),
        ("mx230", "pascal"),
        ("mx150", "pascal"),
        ("quadro p", "pascal"),
        ("titan x", "maxwell"),
        ("gtx 9", "maxwell"),
        ("gtx 750", "maxwell"),
        ("gtx 745", "maxwell"),
        ("mx130", "maxwell"),
        ("mx110", "maxwell"),
        ("quadro m", "maxwell"),
        ("940m", "maxwell"),
        ("930m", "maxwell"),
        ("920m", "maxwell"),
        ("840m", "maxwell"),
        ("830m", "maxwell"),
        ("nvs 810", "maxwell"),
        ("titan v", "volta"),
        ("quadro gv100", "volta"),
        ("titan black", "kepler"),
        ("titan z", "kepler"),
        ("gtx titan", "kepler"),
        ("quadro 410", "kepler"),
        ("nvs 510", "kepler"),
        ("gtx 7", "kepler"),
        ("gtx 6", "kepler"),
        ("gt 7", "kepler"),
        ("gt 6", "kepler"),
        ("quadro k", "kepler"),
        ("gtx 5", "fermi"),
        ("gtx 4", "fermi"),
        ("gt 5", "fermi"),
        ("gt 4", "fermi"),
        // Fermi Quadro / NVS boards (numbered without a K / M / P / T generation letter).
        ("quadro 500m", "fermi"),
        ("quadro 1000m", "fermi"),
        ("quadro 2000", "fermi"),
        ("quadro 3000m", "fermi"),
        ("quadro 4000", "fermi"),
        ("quadro 5000", "fermi"),
        ("quadro 5010m", "fermi"),
        ("quadro 6000", "fermi"),
        ("quadro 600", "fermi"),
        ("nvs 4200m", "fermi"),
        ("nvs 5200m", "fermi"),
        ("nvs 5400m", "fermi"),
        ("nvs 310", "fermi"),
        ("nvs 315", "fermi"),
    ];
    first_rule(t, RULES)
}

/// Lowercased AMD marketing name in the form the AMD rules expect: `(tm)` / `(r)` dropped, runs of
/// spaces collapsed and a space after `rx` ("Radeon (TM) RX550/550 Series" -> "radeon rx 550/550 series").
fn normalized_amd_name(t: &str) -> String {
    let t = t.to_ascii_lowercase().replace("(tm)", " ").replace("(r)", " ").replace("rx", "rx ");
    let mut out = String::with_capacity(t.len());
    let mut last_space = false;
    for c in t.chars() {
        if c == ' ' {
            if !last_space {
                out.push(' ');
            }
            last_space = true;
        } else {
            out.push(c);
            last_space = false;
        }
    }
    out
}

/// Dawn architecture of an AMD GPU from its marketing name (the PCI id families of
/// [`amd_arch_from_pci`], expressed as product names). Order matters: specific names first.
fn amd_arch_from_name(t: &str) -> Option<&'static str> {
    let t = normalized_amd_name(t);
    const RULES: &[(&str, &str)] = &[
        // RDNA 4 / 3 / 2 discrete and integrated parts.
        ("rx 90", "rdna-4"),
        ("8060s", "rdna-3"),
        ("8050s", "rdna-3"),
        ("8040s", "rdna-3"),
        ("890m", "rdna-3"),
        ("880m", "rdna-3"),
        ("860m", "rdna-3"),
        ("840m", "rdna-3"),
        ("780m", "rdna-3"),
        ("760m", "rdna-3"),
        ("740m", "rdna-3"),
        ("radeon pro w7", "rdna-3"),
        ("rx 7", "rdna-3"),
        ("680m", "rdna-2"),
        ("660m", "rdna-2"),
        ("610m", "rdna-2"),
        ("radeon pro w6", "rdna-2"),
        // RX 640 is a Polaris (Lexa) part, not an RX 6000.
        ("rx 640", "gcn-4"),
        ("rx 6", "rdna-2"),
        ("5700", "rdna-1"),
        ("5600", "rdna-1"),
        ("5500", "rdna-1"),
        ("5300", "rdna-1"),
        // GCN 4 (Polaris).
        ("rx 590", "gcn-4"),
        ("rx 580", "gcn-4"),
        ("rx 570", "gcn-4"),
        ("rx 560", "gcn-4"),
        ("rx 550", "gcn-4"),
        ("rx 540", "gcn-4"),
        ("rx 480", "gcn-4"),
        ("rx 470", "gcn-4"),
        ("rx 460", "gcn-4"),
        ("pro wx 9100", "gcn-5"),
        ("pro wx", "gcn-4"),
        ("pro 5", "gcn-4"),
        ("polaris", "gcn-4"),
        // Radeon 500 / 600 OEM parts (no "RX"): Oland/Banks (gcn-1), Topaz/Weston (gcn-3), Lexa (gcn-4).
        ("radeon 520", "gcn-1"),
        ("radeon 530", "gcn-3"),
        ("radeon 535", "gcn-3"),
        ("radeon 540", "gcn-4"),
        ("radeon 550", "gcn-4"),
        ("radeon 610", "gcn-1"),
        ("radeon 620", "gcn-3"),
        ("radeon 625", "gcn-3"),
        ("radeon 630", "gcn-4"),
        // GCN 5 (Vega).
        ("radeon vii", "gcn-5"),
        ("vega", "gcn-5"),
        // Kaveri / Kabini / Mullins / Carrizo / Bristol Ridge / Stoney APUs ("AMD Radeon R2 ... R7 Graphics");
        // checked before the numbered R5 / R7 families. In "R7 Graphics + R7 200 Dual Graphics" the APU part
        // is what Chrome / Dawn reports, and Dual Graphics with an R7 240 / 250 (200 series) board only exists
        // for the FM2+ Kaveri / Godavari APUs (PCI 0x13xx), which Dawn maps to GCN 2. The bare R3-R7
        // "Graphics" names are ambiguous between Kaveri (gcn-2) and Carrizo / Bristol Ridge (gcn-3).
        ("200 dual graphics", "gcn-2"),
        ("r1e graphics", "gcn-2"),
        ("r2e graphics", "gcn-2"),
        ("r2 graphics", "gcn-2"),
        ("r3 graphics", "gcn-3"),
        ("r4 graphics", "gcn-3"),
        ("r5 graphics", "gcn-3"),
        ("r6 graphics", "gcn-3"),
        ("r7 graphics", "gcn-3"),
        // FirePro workstation cards.
        ("firepro w2100", "gcn-1"),
        ("firepro w4100", "gcn-1"),
        ("firepro w4170", "gcn-1"),
        ("firepro w4300", "gcn-2"),
        ("firepro w5000", "gcn-1"),
        ("firepro w5100", "gcn-2"),
        ("firepro w600", "gcn-1"),
        ("firepro w7000", "gcn-1"),
        ("firepro w7100", "gcn-3"),
        ("firepro w8100", "gcn-2"),
        ("firepro w9000", "gcn-1"),
        ("firepro w9100", "gcn-2"),
        // GCN 3 / 2 / 1 desktop R9 / R7 / R5 families.
        ("fury", "gcn-3"),
        ("r9 nano", "gcn-3"),
        ("r9 380", "gcn-3"),
        ("r9 285", "gcn-3"),
        ("r9 m295", "gcn-3"),
        ("r9 m3", "gcn-3"),
        ("r9 m290", "gcn-1"),
        ("r9 m2", "gcn-2"),
        ("r9 390", "gcn-2"),
        ("r9 290", "gcn-2"),
        ("r9 200", "gcn-2"),
        ("r9 360", "gcn-2"),
        ("r9 370", "gcn-1"),
        ("r9 280", "gcn-1"),
        ("r9 270", "gcn-1"),
        ("r9 255", "gcn-1"),
        ("r7 360", "gcn-2"),
        ("r7 260", "gcn-2"),
        ("r7 m", "gcn-3"),
        ("r7 370", "gcn-1"),
        ("r7 265", "gcn-1"),
        ("r7 250", "gcn-1"),
        ("r7 240", "gcn-1"),
        // R7 200 Series (R7 240 / 250 boards), R7 340 / 350, R7 430 / 435 / 450: Oland / Cape Verde.
        ("r7 2", "gcn-1"),
        ("r7 3", "gcn-1"),
        ("r7 4", "gcn-1"),
        ("r5 m315", "gcn-3"),
        ("r5 m", "gcn-1"),
        ("r5 240", "gcn-1"),
        // R5 220 / 230 / 235 are Caicos (TeraScale 2) rebrands.
        ("r5 2", "terascale-2"),
        // R5 330 / 340 / 340X / 430 / 435: Oland.
        ("r5 3", "gcn-1"),
        ("r5 4", "gcn-1"),
        // Radeon HD 7000 / 8000: Kabini / Temash APUs are gcn-2, HD 7790 is Bonaire, the 7700-7900 cards
        // are GCN 1, the lower HD 7000 numbers are TeraScale 2 rebrands.
        ("hd 8180", "gcn-2"),
        ("hd 8210", "gcn-2"),
        ("hd 8240", "gcn-2"),
        ("hd 8250", "gcn-2"),
        ("hd 8280", "gcn-2"),
        ("hd 8330", "gcn-2"),
        ("hd 8400", "gcn-2"),
        ("hd 7790", "gcn-2"),
        ("hd 77", "gcn-1"),
        ("hd 78", "gcn-1"),
        ("hd 79", "gcn-1"),
        ("hd 7", "terascale-2"),
        ("hd 8", "gcn-1"),
        ("hd 6", "terascale-2"),
        ("hd 5", "terascale-2"),
    ];
    first_rule(&t, RULES)
}

fn intel_arch_from_name(t: &str) -> Option<&'static str> {
    const RULES: &[(&str, &str)] = &[
        ("arc(tm) b", "xe-2hpg"),
        ("arc b5", "xe-2hpg"),
        ("140v", "xe-2lpg"),
        ("130v", "xe-2lpg"),
        ("140t", "xe-lpg"),
        ("130t", "xe-lpg"),
        ("arc(tm) a", "gen-12hp"),
        ("arc a", "gen-12hp"),
        ("arc(tm) graphics", "xe-lpg"),
        ("arc graphics", "xe-lpg"),
        ("iris(r) xe", "gen-12lp"),
        ("iris xe", "gen-12lp"),
        ("xe graphics", "gen-12lp"),
        ("uhd graphics 7", "gen-12lp"),
        ("(adl", "gen-12lp"),
        ("(tgl", "gen-12lp"),
        ("(rpl", "gen-12lp"),
        ("plus graphics 6", "gen-9"),
        // Skylake / Kaby Lake Xeon & Iris parts written with "(R)" / "P" spellings (all gen-9), and the
        // Haswell / Broadwell Iris (Pro) parts (gen-7 / gen-8); checked before the generic Iris rules.
        ("graphics 6100", "gen-8"),
        ("graphics 6200", "gen-8"),
        ("graphics 5100", "gen-7"),
        ("pro graphics 5200", "gen-7"),
        ("graphics 5200", "gen-7"),
        ("pro graphics 6200", "gen-8"),
        ("pro graphics 580", "gen-9"),
        ("pro graphics p580", "gen-9"),
        ("graphics p5", "gen-9"),
        ("graphics p6", "gen-9"),
        ("iris(r) graphics 5", "gen-9"),
        ("iris(r) graphics 6", "gen-9"),
        ("iris graphics 5", "gen-9"),
        ("iris graphics 6", "gen-9"),
        ("iris(r) plus", "gen-11"),
        ("iris(tm) plus", "gen-11"),
        ("iris plus", "gen-11"),
        ("(icl", "gen-11"),
        ("(jsl", "gen-11"),
        ("(ehl", "gen-11"),
        ("hd graphics 6000", "gen-8"),
        ("hd graphics 5000", "gen-7"),
        ("hd graphics 5300", "gen-8"),
        ("hd graphics 5500", "gen-8"),
        ("hd graphics 5600", "gen-8"),
        ("graphics 6100", "gen-8"),
        ("graphics 6200", "gen-8"),
        ("hd graphics 400", "gen-8"),
        ("hd graphics 405", "gen-8"),
        ("uhd graphics 6", "gen-9"),
        ("hd graphics 6", "gen-9"),
        ("hd graphics 5", "gen-9"),
        ("iris(tm) graphics 5", "gen-9"),
        ("iris(tm) graphics 6", "gen-9"),
        ("(cml", "gen-9"),
        ("(cfl", "gen-9"),
        ("(kbl", "gen-9"),
        ("(whl", "gen-9"),
        ("(glk", "gen-9"),
        ("(skl", "gen-9"),
        ("hd graphics 4", "gen-7"),
        ("hd graphics 25", "gen-7"),
        ("iris pro", "gen-7"),
        ("iris(tm) pro", "gen-7"),
        ("iris opengl", "gen-7"),
    ];
    first_rule(t, RULES).or_else(|| {
        // Un-numbered "HD Graphics" / "HD Graphics Family" (never "UHD"): Bay Trail / Cherry Trail /
        // Braswell era parts, never a gen-11 / gen-12 GPU.
        let bare_hd = t.contains("hd graphics") && !t.contains("uhd") && {
            let after = &t[t.find("hd graphics").unwrap_or(0) + "hd graphics".len()..];
            !after.trim_start().starts_with(|c: char| c.is_ascii_digit() || c == 'p')
        };
        bare_hd.then_some("gen-8")
    })
}

fn adreno_arch(t: &str) -> &'static str {
    let Some(pos) = t.find("adreno") else { return "" };
    let digits: String = t[pos..]
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    match digits.len() {
        3 => match digits.as_bytes()[0] {
            b'4' => "adreno-4xx",
            b'5' => "adreno-5xx",
            b'6' => "adreno-6xx",
            b'7' => "adreno-7xx",
            b'8' => "adreno-8xx",
            _ => "",
        },
        _ => "",
    }
}

fn mali_arch(t: &str) -> &'static str {
    if t.contains("mali-t") {
        return "midgard";
    }
    let model: Option<u32> = ["mali-g", "immortalis-g"].iter().find_map(|tag| {
        let pos = t.find(tag)?;
        let digits: String = t[pos + tag.len()..].chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u32>().ok()
    });
    match model {
        Some(720 | 620 | 925 | 725 | 625) => "gen-5",
        Some(715 | 615 | 710 | 610 | 510 | 310 | 78 | 77 | 68 | 57) => "valhall",
        Some(76 | 72 | 71 | 52 | 51 | 31) => "bifrost",
        _ => "",
    }
}

/// `(vendor, architecture)` exactly as Dawn reports them in `GPUAdapterInfo`.
fn infer_webgpu_vendor_arch(vendor: &str, renderer: &str) -> (&'static str, &'static str) {
    let text = format!("{vendor} {renderer}").to_ascii_lowercase();
    let pci = explicit_pci_id(renderer);
    let h = Sha256::digest(text.as_bytes())[0] as usize;

    // 1. Apple Silicon / Apple GPUs (Metal backend reports the GPU family).
    if text.contains("apple") {
        return ("apple", "metal-3");
    }
    // 2. NVIDIA: PCI id family first, then model name; unknown models stay "" rather than a random family.
    if text.contains("nvidia") || text.contains("geforce") || text.contains("quadro") || text.contains("rtx") || text.contains("gtx") {
        let arch = pci.and_then(nvidia_arch_from_pci).or_else(|| nvidia_arch_from_name(&text)).unwrap_or("");
        return ("nvidia", arch);
    }
    // 3. AMD / ATI Radeon.
    if text.contains("amd") || text.contains("radeon") || text.contains("ati technologies") {
        let arch = pci.and_then(amd_arch_from_pci).or_else(|| amd_arch_from_name(&text)).unwrap_or_else(|| {
            if text.contains("radeon(tm) graphics") || text.contains("radeon graphics") {
                // Generic APU name: Renoir/Cezanne (gcn-5), Rembrandt/Raphael (rdna-2) or Phoenix (rdna-3).
                ["gcn-5", "rdna-2", "rdna-3"][h % 3]
            } else {
                ""
            }
        });
        return ("amd", arch);
    }
    // 4. Mobile GPUs (Qualcomm Adreno / ARM Mali / PowerVR Imagination / Samsung Xclipse).
    if text.contains("qualcomm") || text.contains("adreno") {
        return ("qualcomm", adreno_arch(&text));
    }
    if text.contains("mali") || text.contains("immortalis") || text.contains("(arm)") || text.contains("(arm,") {
        return ("arm", mali_arch(&text));
    }
    if text.contains("powervr") || text.contains("imagination") {
        let arch = if text.contains("b-series") || text.contains("bxs") || text.contains("bxm") {
            "b-series"
        } else if text.contains("d-series") || text.contains("dxt") {
            "d-series"
        } else {
            "rogue"
        };
        return ("img-tec", arch);
    }
    if text.contains("xclipse") || (text.contains("samsung") && !text.contains("intel")) {
        let arch = if text.contains("940") || text.contains("950") || text.contains("540") {
            "rdna-3"
        } else {
            "rdna-2"
        };
        return ("samsung", arch);
    }
    // 5. Intel (Arc / Iris Xe / UHD / Iris Plus / HD Graphics).
    if text.contains("intel")
        || text.contains("iris")
        || text.contains("uhd")
        || text.contains("hd graphics")
        || text.contains("arc ")
        || text.contains("arc(tm)")
    {
        let arch = pci.and_then(intel_arch_from_pci).or_else(|| intel_arch_from_name(&text)).unwrap_or_else(|| {
            // Bare "Intel(R) UHD/HD Graphics": Comet Lake (gen-9), Jasper Lake (gen-11) or Tiger/Alder Lake (gen-12lp).
            ["gen-9", "gen-11", "gen-12lp"][h % 3]
        });
        return ("intel", arch);
    }
    // 6. Unknown vendor: never invent a family.
    ("", "")
}

/// WebGPU `GPUAdapterInfo` derived from the WebGL vendor/renderer.
///
/// Stock Chrome exposes only `vendor` and `architecture`; `device` and `description` are empty strings
/// unless the "WebGPU Developer Features" flag is on, so they are always empty here. Architecture names
/// are restricted to the ones Dawn really reports (`lovelace`, `gen-12hp`, `adreno-7xx`, `gen-5`, ...).
pub fn infer_webgpu_from_webgl(vendor: &str, renderer: &str) -> Value {
    let (v, arch) = infer_webgpu_vendor_arch(vendor, renderer);
    json!({
        "block": false,
        "vendor": v,
        "architecture": arch,
        "device": "",
        "description": ""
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


#[cfg_attr(not(test), allow(dead_code))]
fn sample_os_fonts(os_family: &str, os_ver: &str, rng: &mut StdRng) -> Vec<&'static str> {
    sample_os_fonts_for(os_family, os_ver, "chrome", rng)
}

fn sample_os_fonts_for(os_family: &str, os_ver: &str, browser_product: &str, rng: &mut StdRng) -> Vec<&'static str> {
    if matches!(os_family, "macos" | "ios") {
        // A Mac exposes the complete stock library; only genuinely user-installed families vary.
        let mut out: Vec<&'static str> = CORE_FONTS_MACOS.to_vec();
        out.extend_from_slice(STOCK_SUPPLEMENTAL_FONTS_MACOS);
        if os_family == "macos" && browser_product != "safari" {
            let mut pool: Vec<&'static str> = USER_FONTS_MACOS.to_vec();
            pool.shuffle(rng);
            let take = weighted_pick(&[(0usize, 45), (1, 25), (2, 18), (3, 12)], rng).min(pool.len());
            out.extend_from_slice(&pool[..take]);
        }
        out.sort_unstable();
        out.dedup();
        return out;
    }
    let (core, opt): (&[&str], &[&str]) = match os_family {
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

// ---------------------------------------------------------------------------------------------
// SpeechSynthesis voice inventories (audit fingerprint#10)
// ---------------------------------------------------------------------------------------------

/// Windows OneCore voices as listed by Chromium-based browsers (`Microsoft <Name> - <Language>`).
const WIN_ONECORE_VOICES: &[(&str, &str)] = &[
    ("de-DE", "Microsoft Hedda - German (Germany)"),
    ("de-DE", "Microsoft Katja - German (Germany)"),
    ("de-DE", "Microsoft Stefan - German (Germany)"),
    ("en-AU", "Microsoft Catherine - English (Australia)"),
    ("en-AU", "Microsoft James - English (Australia)"),
    ("en-CA", "Microsoft Linda - English (Canada)"),
    ("en-CA", "Microsoft Richard - English (Canada)"),
    ("en-GB", "Microsoft George - English (United Kingdom)"),
    ("en-GB", "Microsoft Hazel - English (United Kingdom)"),
    ("en-GB", "Microsoft Susan - English (United Kingdom)"),
    ("en-IE", "Microsoft Sean - English (Ireland)"),
    ("en-IN", "Microsoft Heera - English (India)"),
    ("en-IN", "Microsoft Ravi - English (India)"),
    ("en-US", "Microsoft David - English (United States)"),
    ("en-US", "Microsoft Mark - English (United States)"),
    ("en-US", "Microsoft Zira - English (United States)"),
    ("es-ES", "Microsoft Helena - Spanish (Spain)"),
    ("es-ES", "Microsoft Laura - Spanish (Spain)"),
    ("es-ES", "Microsoft Pablo - Spanish (Spain)"),
    ("es-MX", "Microsoft Raul - Spanish (Mexico)"),
    ("es-MX", "Microsoft Sabina - Spanish (Mexico)"),
    ("fr-CA", "Microsoft Caroline - French (Canada)"),
    ("fr-CA", "Microsoft Claude - French (Canada)"),
    ("fr-CA", "Microsoft Nathalie - French (Canada)"),
    ("fr-FR", "Microsoft Hortense - French (France)"),
    ("fr-FR", "Microsoft Julie - French (France)"),
    ("fr-FR", "Microsoft Paul - French (France)"),
    ("it-IT", "Microsoft Elsa - Italian (Italy)"),
    ("it-IT", "Microsoft Cosimo - Italian (Italy)"),
    ("ja-JP", "Microsoft Ayumi - Japanese (Japan)"),
    ("ja-JP", "Microsoft Haruka - Japanese (Japan)"),
    ("ja-JP", "Microsoft Ichiro - Japanese (Japan)"),
    ("ja-JP", "Microsoft Sayaka - Japanese (Japan)"),
    ("ko-KR", "Microsoft Heami - Korean (Korea)"),
    ("nl-NL", "Microsoft Frank - Dutch (Netherlands)"),
    ("pl-PL", "Microsoft Paulina - Polish (Poland)"),
    ("pt-BR", "Microsoft Maria - Portuguese (Brazil)"),
    ("pt-BR", "Microsoft Daniel - Portuguese (Brazil)"),
    ("ru-RU", "Microsoft Irina - Russian (Russia)"),
    ("ru-RU", "Microsoft Pavel - Russian (Russia)"),
    ("zh-CN", "Microsoft Huihui - Chinese (Simplified, PRC)"),
    ("zh-CN", "Microsoft Kangkang - Chinese (Simplified, PRC)"),
    ("zh-CN", "Microsoft Yaoyao - Chinese (Simplified, PRC)"),
    ("zh-HK", "Microsoft Tracy - Chinese (Traditional, Hong Kong S.A.R.)"),
    ("zh-HK", "Microsoft Danny - Chinese (Traditional, Hong Kong S.A.R.)"),
    ("zh-TW", "Microsoft Hanhan - Chinese (Traditional, Taiwan)"),
    ("zh-TW", "Microsoft Yating - Chinese (Traditional, Taiwan)"),
    ("zh-TW", "Microsoft Zhiwei - Chinese (Traditional, Taiwan)"),
];

/// Classic SAPI 5 desktop voices as enumerated by Firefox (`urn:moz-tts:sapi:` voices).
const WIN_SAPI_DESKTOP_VOICES: &[(&str, &str)] = &[
    ("de-DE", "Microsoft Hedda Desktop - German"),
    ("en-GB", "Microsoft Hazel Desktop - English (Great Britain)"),
    ("en-US", "Microsoft David Desktop - English (United States)"),
    ("en-US", "Microsoft Zira Desktop - English (United States)"),
    ("es-ES", "Microsoft Helena Desktop - Spanish (Spain)"),
    ("fr-FR", "Microsoft Hortense Desktop - French"),
    ("it-IT", "Microsoft Elsa Desktop - Italian (Italy)"),
    ("ja-JP", "Microsoft Haruka Desktop - Japanese"),
    ("ko-KR", "Microsoft Heami Desktop - Korean"),
    ("pl-PL", "Microsoft Paulina Desktop - Polish"),
    ("pt-BR", "Microsoft Maria Desktop - Portuguese(Brazil)"),
    ("ru-RU", "Microsoft Irina Desktop - Russian"),
    ("zh-CN", "Microsoft Huihui Desktop - Chinese (Simplified)"),
    ("zh-HK", "Microsoft Tracy Desktop - Chinese(Traditional, HongKong SAR)"),
    ("zh-TW", "Microsoft Hanhan Desktop - Chinese (Taiwan)"),
];

/// Google Chrome's bundled network TTS voices (desktop Windows/macOS/Linux only; never in Edge,
/// Safari, Firefox, Android or iOS), in Chrome's listing order.
const GOOGLE_NETWORK_VOICES: &[(&str, &str)] = &[
    ("Google Deutsch", "de-DE"),
    ("Google US English", "en-US"),
    ("Google UK English Female", "en-GB"),
    ("Google UK English Male", "en-GB"),
    ("Google español", "es-ES"),
    ("Google español de Estados Unidos", "es-US"),
    ("Google français", "fr-FR"),
    ("Google हिन्दी", "hi-IN"),
    ("Google Bahasa Indonesia", "id-ID"),
    ("Google italiano", "it-IT"),
    ("Google 日本語", "ja-JP"),
    ("Google 한국의", "ko-KR"),
    ("Google Nederlands", "nl-NL"),
    ("Google polski", "pl-PL"),
    ("Google português do Brasil", "pt-BR"),
    ("Google русский", "ru-RU"),
    ("Google 普通话（中国大陆）", "zh-CN"),
    ("Google 粤語（香港）", "zh-HK"),
    ("Google 國語（臺灣）", "zh-TW"),
];

/// Microsoft Edge "Read aloud" online neural voices exposed through `speechSynthesis`
/// (`Microsoft <Name> Online (Natural) - <Language>`): `(lang, name, language label)`.
const EDGE_ONLINE_VOICES: &[(&str, &str, &str)] = &[
    ("ar-SA", "Hamed", "Arabic (Saudi Arabia)"),
    ("ar-SA", "Zariyah", "Arabic (Saudi Arabia)"),
    ("cs-CZ", "Antonin", "Czech (Czechia)"),
    ("cs-CZ", "Vlasta", "Czech (Czechia)"),
    ("da-DK", "Christel", "Danish (Denmark)"),
    ("da-DK", "Jeppe", "Danish (Denmark)"),
    ("de-AT", "Ingrid", "German (Austria)"),
    ("de-AT", "Jonas", "German (Austria)"),
    ("de-CH", "Jan", "German (Switzerland)"),
    ("de-CH", "Leni", "German (Switzerland)"),
    ("de-DE", "Amala", "German (Germany)"),
    ("de-DE", "Conrad", "German (Germany)"),
    ("de-DE", "FlorianMultilingual", "German (Germany)"),
    ("de-DE", "Katja", "German (Germany)"),
    ("de-DE", "Killian", "German (Germany)"),
    ("de-DE", "SeraphinaMultilingual", "German (Germany)"),
    ("el-GR", "Athina", "Greek (Greece)"),
    ("el-GR", "Nestoras", "Greek (Greece)"),
    ("en-AU", "Natasha", "English (Australia)"),
    ("en-AU", "William", "English (Australia)"),
    ("en-CA", "Clara", "English (Canada)"),
    ("en-CA", "Liam", "English (Canada)"),
    ("en-GB", "Libby", "English (United Kingdom)"),
    ("en-GB", "Maisie", "English (United Kingdom)"),
    ("en-GB", "Ryan", "English (United Kingdom)"),
    ("en-GB", "Sonia", "English (United Kingdom)"),
    ("en-GB", "Thomas", "English (United Kingdom)"),
    ("en-HK", "Sam", "English (Hong Kong SAR)"),
    ("en-HK", "Yan", "English (Hong Kong SAR)"),
    ("en-IE", "Connor", "English (Ireland)"),
    ("en-IE", "Emily", "English (Ireland)"),
    ("en-IN", "Neerja", "English (India)"),
    ("en-IN", "Prabhat", "English (India)"),
    ("en-KE", "Asilia", "English (Kenya)"),
    ("en-KE", "Chilemba", "English (Kenya)"),
    ("en-NG", "Abeo", "English (Nigeria)"),
    ("en-NG", "Ezinne", "English (Nigeria)"),
    ("en-NZ", "Mitchell", "English (New Zealand)"),
    ("en-NZ", "Molly", "English (New Zealand)"),
    ("en-PH", "James", "English (Philippines)"),
    ("en-PH", "Rosa", "English (Philippines)"),
    ("en-SG", "Luna", "English (Singapore)"),
    ("en-SG", "Wayne", "English (Singapore)"),
    ("en-TZ", "Elimu", "English (Tanzania)"),
    ("en-TZ", "Imani", "English (Tanzania)"),
    ("en-US", "Ana", "English (United States)"),
    ("en-US", "Andrew", "English (United States)"),
    ("en-US", "AndrewMultilingual", "English (United States)"),
    ("en-US", "Aria", "English (United States)"),
    ("en-US", "Ava", "English (United States)"),
    ("en-US", "AvaMultilingual", "English (United States)"),
    ("en-US", "Brian", "English (United States)"),
    ("en-US", "BrianMultilingual", "English (United States)"),
    ("en-US", "Christopher", "English (United States)"),
    ("en-US", "Emma", "English (United States)"),
    ("en-US", "EmmaMultilingual", "English (United States)"),
    ("en-US", "Eric", "English (United States)"),
    ("en-US", "Guy", "English (United States)"),
    ("en-US", "Jenny", "English (United States)"),
    ("en-US", "Michelle", "English (United States)"),
    ("en-US", "Roger", "English (United States)"),
    ("en-US", "Steffan", "English (United States)"),
    ("en-ZA", "Leah", "English (South Africa)"),
    ("en-ZA", "Luke", "English (South Africa)"),
    ("es-AR", "Elena", "Spanish (Argentina)"),
    ("es-AR", "Tomas", "Spanish (Argentina)"),
    ("es-CO", "Gonzalo", "Spanish (Colombia)"),
    ("es-CO", "Salome", "Spanish (Colombia)"),
    ("es-ES", "Alvaro", "Spanish (Spain)"),
    ("es-ES", "Elvira", "Spanish (Spain)"),
    ("es-ES", "Ximena", "Spanish (Spain)"),
    ("es-MX", "Dalia", "Spanish (Mexico)"),
    ("es-MX", "Jorge", "Spanish (Mexico)"),
    ("es-US", "Alonso", "Spanish (United States)"),
    ("es-US", "Paloma", "Spanish (United States)"),
    ("fi-FI", "Harri", "Finnish (Finland)"),
    ("fi-FI", "Noora", "Finnish (Finland)"),
    ("fr-BE", "Charline", "French (Belgium)"),
    ("fr-BE", "Gerard", "French (Belgium)"),
    ("fr-CA", "Antoine", "French (Canada)"),
    ("fr-CA", "Jean", "French (Canada)"),
    ("fr-CA", "Sylvie", "French (Canada)"),
    ("fr-CA", "Thierry", "French (Canada)"),
    ("fr-CH", "Ariane", "French (Switzerland)"),
    ("fr-CH", "Fabrice", "French (Switzerland)"),
    ("fr-FR", "Denise", "French (France)"),
    ("fr-FR", "Eloise", "French (France)"),
    ("fr-FR", "Henri", "French (France)"),
    ("fr-FR", "RemyMultilingual", "French (France)"),
    ("fr-FR", "VivienneMultilingual", "French (France)"),
    ("he-IL", "Avri", "Hebrew (Israel)"),
    ("he-IL", "Hila", "Hebrew (Israel)"),
    ("hi-IN", "Madhur", "Hindi (India)"),
    ("hi-IN", "Swara", "Hindi (India)"),
    ("hu-HU", "Noemi", "Hungarian (Hungary)"),
    ("hu-HU", "Tamas", "Hungarian (Hungary)"),
    ("id-ID", "Ardi", "Indonesian (Indonesia)"),
    ("id-ID", "Gadis", "Indonesian (Indonesia)"),
    ("it-IT", "Diego", "Italian (Italy)"),
    ("it-IT", "Elsa", "Italian (Italy)"),
    ("it-IT", "GiuseppeMultilingual", "Italian (Italy)"),
    ("it-IT", "Isabella", "Italian (Italy)"),
    ("ja-JP", "Keita", "Japanese (Japan)"),
    ("ja-JP", "Nanami", "Japanese (Japan)"),
    ("ko-KR", "HyunsuMultilingual", "Korean (Korea)"),
    ("ko-KR", "InJoon", "Korean (Korea)"),
    ("ko-KR", "SunHi", "Korean (Korea)"),
    ("nb-NO", "Finn", "Norwegian Bokmål (Norway)"),
    ("nb-NO", "Pernille", "Norwegian Bokmål (Norway)"),
    ("nl-BE", "Arnaud", "Dutch (Belgium)"),
    ("nl-BE", "Dena", "Dutch (Belgium)"),
    ("nl-NL", "Colette", "Dutch (Netherlands)"),
    ("nl-NL", "Fenna", "Dutch (Netherlands)"),
    ("nl-NL", "Maarten", "Dutch (Netherlands)"),
    ("pl-PL", "Marek", "Polish (Poland)"),
    ("pl-PL", "Zofia", "Polish (Poland)"),
    ("pt-BR", "Antonio", "Portuguese (Brazil)"),
    ("pt-BR", "Francisca", "Portuguese (Brazil)"),
    ("pt-BR", "ThalitaMultilingual", "Portuguese (Brazil)"),
    ("pt-PT", "Duarte", "Portuguese (Portugal)"),
    ("pt-PT", "Raquel", "Portuguese (Portugal)"),
    ("ro-RO", "Alina", "Romanian (Romania)"),
    ("ro-RO", "Emil", "Romanian (Romania)"),
    ("ru-RU", "Dmitry", "Russian (Russia)"),
    ("ru-RU", "Svetlana", "Russian (Russia)"),
    ("sv-SE", "Mattias", "Swedish (Sweden)"),
    ("sv-SE", "Sofie", "Swedish (Sweden)"),
    ("th-TH", "Niwat", "Thai (Thailand)"),
    ("th-TH", "Premwadee", "Thai (Thailand)"),
    ("uk-UA", "Ostap", "Ukrainian (Ukraine)"),
    ("uk-UA", "Polina", "Ukrainian (Ukraine)"),
    ("vi-VN", "HoaiMy", "Vietnamese (Vietnam)"),
    ("vi-VN", "NamMinh", "Vietnamese (Vietnam)"),
    ("zh-CN", "Xiaoxiao", "Chinese (Mainland)"),
    ("zh-CN", "Xiaoyi", "Chinese (Mainland)"),
    ("zh-CN", "Yunjian", "Chinese (Mainland)"),
    ("zh-CN", "Yunxi", "Chinese (Mainland)"),
    ("zh-CN", "Yunxia", "Chinese (Mainland)"),
    ("zh-CN", "Yunyang", "Chinese (Mainland)"),
    ("zh-HK", "HiuGaai", "Chinese (Cantonese Traditional)"),
    ("zh-HK", "HiuMaan", "Chinese (Cantonese Traditional)"),
    ("zh-HK", "WanLung", "Chinese (Cantonese Traditional)"),
    ("zh-TW", "HsiaoChen", "Chinese (Taiwan)"),
    ("zh-TW", "HsiaoYu", "Chinese (Taiwan)"),
    ("zh-TW", "YunJhe", "Chinese (Taiwan)"),
];

/// Stock macOS / iOS compact voices: `(display name, lang, identifier suffix)`.
const APPLE_COMPACT_VOICES: &[(&str, &str, &str)] = &[
    ("Majed", "ar-001", "Maged"),
    ("Daria", "bg-BG", "Daria"),
    ("Montse", "ca-ES", "Montserrat"),
    ("Zuzana", "cs-CZ", "Zuzana"),
    ("Sara", "da-DK", "Sara"),
    ("Anna", "de-DE", "Anna"),
    ("Melina", "el-GR", "Melina"),
    ("Karen", "en-AU", "Karen"),
    ("Daniel", "en-GB", "Daniel"),
    ("Moira", "en-IE", "Moira"),
    ("Rishi", "en-IN", "Rishi"),
    ("Samantha", "en-US", "Samantha"),
    ("Tessa", "en-ZA", "Tessa"),
    ("Mónica", "es-ES", "Monica"),
    ("Paulina", "es-MX", "Paulina"),
    ("Satu", "fi-FI", "Satu"),
    ("Amélie", "fr-CA", "Amelie"),
    ("Thomas", "fr-FR", "Thomas"),
    ("Carmit", "he-IL", "Carmit"),
    ("Lekha", "hi-IN", "Lekha"),
    ("Lana", "hr-HR", "Lana"),
    ("Tünde", "hu-HU", "Mariska"),
    ("Damayanti", "id-ID", "Damayanti"),
    ("Alice", "it-IT", "Alice"),
    ("Kyoko", "ja-JP", "Kyoko"),
    ("Yuna", "ko-KR", "Yuna"),
    ("Amira", "ms-MY", "Amira"),
    ("Nora", "nb-NO", "Nora"),
    ("Ellen", "nl-BE", "Ellen"),
    ("Xander", "nl-NL", "Xander"),
    ("Zosia", "pl-PL", "Zosia"),
    ("Luciana", "pt-BR", "Luciana"),
    ("Joana", "pt-PT", "Joana"),
    ("Ioana", "ro-RO", "Ioana"),
    ("Milena", "ru-RU", "Milena"),
    ("Laura", "sk-SK", "Laura"),
    ("Alva", "sv-SE", "Alva"),
    ("Kanya", "th-TH", "Kanya"),
    ("Yelda", "tr-TR", "Yelda"),
    ("Lesya", "uk-UA", "Lesya"),
    ("Linh", "vi-VN", "Linh"),
    ("Tingting", "zh-CN", "Tingting"),
    ("Sinji", "zh-HK", "Sinji"),
    ("Meijia", "zh-TW", "Meijia"),
];

/// Classic Apple novelty voices (all en-US): `(display name, identifier suffix)`.
const APPLE_NOVELTY_VOICES: &[(&str, &str)] = &[
    ("Albert", "Albert"),
    ("Bad News", "BadNews"),
    ("Bahh", "Bahh"),
    ("Bells", "Bells"),
    ("Boing", "Boing"),
    ("Bubbles", "Bubbles"),
    ("Cellos", "Cellos"),
    ("Fred", "Fred"),
    ("Good News", "GoodNews"),
    ("Jester", "Hysterical"),
    ("Junior", "Junior"),
    ("Kathy", "Kathy"),
    ("Organ", "Organ"),
    ("Ralph", "Ralph"),
    ("Superstar", "Princess"),
    ("Trinoids", "Trinoids"),
    ("Whisper", "Whisper"),
    ("Wobble", "Deranged"),
    ("Zarvox", "Zarvox"),
];

const APPLE_ELOQUENCE_VOICES: &[&str] = &["Eddy", "Flo", "Grandma", "Grandpa", "Reed", "Rocko", "Sandy", "Shelley"];

/// Android system TTS locales as surfaced by Chrome on Android (`<language> <country>` names).
const ANDROID_TTS_VOICES: &[(&str, &str)] = &[
    ("de-DE", "Deutsch Deutschland"),
    ("en-AU", "English Australia"),
    ("en-GB", "English United Kingdom"),
    ("en-IN", "English India"),
    ("en-US", "English United States"),
    ("es-ES", "español España"),
    ("es-US", "español Estados Unidos"),
    ("fr-CA", "français Canada"),
    ("fr-FR", "français France"),
    ("hi-IN", "हिन्दी भारत"),
    ("it-IT", "italiano Italia"),
    ("ja-JP", "日本語 日本"),
    ("ko-KR", "한국어 대한민국"),
    ("nl-NL", "Nederlands Nederland"),
    ("pl-PL", "polski Polska"),
    ("pt-BR", "português Brasil"),
    ("pt-PT", "português Portugal"),
    ("ru-RU", "русский Россия"),
    ("th-TH", "ไทย ไทย"),
    ("tr-TR", "Türkçe Türkiye"),
    ("vi-VN", "Tiếng Việt Việt Nam"),
    ("zh-CN", "中文 中国"),
    ("zh-TW", "中文 台灣"),
];

struct VoiceSpec {
    name: String,
    lang: String,
    uri: String,
    local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AppleVoiceUri {
    /// Chromium on macOS: `voiceURI == name`.
    Name,
    /// WebKit (Safari, every iOS browser): the voice identifier.
    Identifier,
    /// Firefox on macOS: `urn:moz-tts:osx:<identifier>`.
    MozOsx,
}

/// Canonical locale used to pick OS voices for a profile language (`"fr"` -> `"fr-FR"`, `"zh-Hant-TW"` -> `"zh-TW"`).
fn voice_locale(language: &str) -> String {
    let norm = language.trim().replace('_', "-").to_ascii_lowercase();
    let mut it = norm.split('-');
    let primary = it.next().unwrap_or("en").to_string();
    let rest: Vec<&str> = it.collect();
    let has = |r: &str| rest.iter().any(|x| *x == r);
    let loc = match primary.as_str() {
        "en" => {
            if has("gb") || has("uk") {
                "en-GB"
            } else if has("au") {
                "en-AU"
            } else if has("in") {
                "en-IN"
            } else if has("ca") {
                "en-CA"
            } else if has("ie") {
                "en-IE"
            } else if has("za") {
                "en-ZA"
            } else {
                "en-US"
            }
        }
        "zh" => {
            if has("tw") || has("hant") {
                "zh-TW"
            } else if has("hk") || has("mo") {
                "zh-HK"
            } else {
                "zh-CN"
            }
        }
        "pt" => if has("pt") { "pt-PT" } else { "pt-BR" },
        "es" => if has("mx") || has("419") || has("us") || has("ar") || has("co") { "es-MX" } else { "es-ES" },
        "fr" => if has("ca") { "fr-CA" } else { "fr-FR" },
        "nl" => if has("be") { "nl-BE" } else { "nl-NL" },
        "de" => "de-DE",
        "it" => "it-IT",
        "ja" => "ja-JP",
        "ko" => "ko-KR",
        "ru" => "ru-RU",
        "pl" => "pl-PL",
        "sv" => "sv-SE",
        "da" => "da-DK",
        "fi" => "fi-FI",
        "nb" | "no" => "nb-NO",
        "tr" => "tr-TR",
        "cs" => "cs-CZ",
        "el" => "el-GR",
        "he" | "iw" => "he-IL",
        "hi" => "hi-IN",
        "hu" => "hu-HU",
        "id" | "in" => "id-ID",
        "ro" => "ro-RO",
        "sk" => "sk-SK",
        "th" => "th-TH",
        "uk" => "uk-UA",
        "vi" => "vi-VN",
        "ar" => "ar-SA",
        _ => "en-US",
    };
    loc.to_string()
}

fn primary_lang(locale: &str) -> &str {
    locale.split('-').next().unwrap_or("en")
}

/// Windows voices with the profile language's default voice first (it becomes `default: true`),
/// then the remaining installed voices in token-key order; en-US voices ship on every Windows SKU.
fn windows_voice_list(table: &'static [(&'static str, &'static str)], locale: &str) -> Vec<(&'static str, &'static str)> {
    let lang_of = |want: &str| -> Vec<(&'static str, &'static str)> {
        table.iter().filter(|(l, _)| l.eq_ignore_ascii_case(want)).copied().collect()
    };
    let mut group = lang_of(locale);
    if group.is_empty() && primary_lang(locale) != "en" {
        if let Some((first_lang, _)) = table.iter().find(|(l, _)| primary_lang(l) == primary_lang(locale)) {
            group = lang_of(first_lang);
        }
    }
    if group.is_empty() {
        group = lang_of("en-US");
    }
    let mut rest: Vec<(&'static str, &'static str)> = group[1..].to_vec();
    if !group[0].0.eq_ignore_ascii_case("en-US") {
        rest.extend(lang_of("en-US"));
    }
    rest.sort_by(|a, b| {
        (a.0.replace('-', "").to_ascii_lowercase(), a.1).cmp(&(b.0.replace('-', "").to_ascii_lowercase(), b.1))
    });
    let mut out = vec![group[0]];
    out.extend(rest);
    out
}

fn apple_voice_list(locale: &str, style: AppleVoiceUri) -> Vec<VoiceSpec> {
    // (name, lang, identifier, is_compact)
    let mut all: Vec<(String, String, String, bool)> = Vec::new();
    for (name, lang, id) in APPLE_COMPACT_VOICES {
        all.push((name.to_string(), lang.to_string(), format!("com.apple.voice.compact.{lang}.{id}"), true));
    }
    for (name, id) in APPLE_NOVELTY_VOICES {
        all.push((name.to_string(), "en-US".into(), format!("com.apple.speech.synthesis.voice.{id}"), false));
    }
    for base in APPLE_ELOQUENCE_VOICES {
        for (lang, label) in [("en-US", "English (US)"), ("en-GB", "English (UK)")] {
            all.push((format!("{base} ({label})"), lang.into(), format!("com.apple.eloquence.{lang}.{base}"), false));
        }
    }
    all.sort_by(|a, b| a.2.cmp(&b.2));
    let primary = primary_lang(locale).to_string();
    let default_idx = all
        .iter()
        .position(|v| v.3 && v.1.eq_ignore_ascii_case(locale))
        .or_else(|| if primary == "en" { None } else { all.iter().position(|v| v.3 && primary_lang(&v.1) == primary) })
        .or_else(|| all.iter().position(|v| v.3 && v.0 == "Samantha"))
        .unwrap_or(0);
    let def = all.remove(default_idx);
    all.insert(0, def);
    all.into_iter()
        .map(|(name, lang, id, _)| {
            let uri = match style {
                AppleVoiceUri::Name => name.clone(),
                AppleVoiceUri::Identifier => id,
                AppleVoiceUri::MozOsx => format!("urn:moz-tts:osx:{id}"),
            };
            VoiceSpec { name, lang, uri, local: true }
        })
        .collect()
}

fn google_network_voices() -> Vec<VoiceSpec> {
    GOOGLE_NETWORK_VOICES
        .iter()
        .map(|(name, lang)| VoiceSpec { name: name.to_string(), lang: lang.to_string(), uri: name.to_string(), local: false })
        .collect()
}

fn edge_online_voices() -> Vec<VoiceSpec> {
    let mut v: Vec<&(&str, &str, &str)> = EDGE_ONLINE_VOICES.iter().collect();
    v.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    v.into_iter()
        .map(|(lang, n, label)| {
            let name = format!("Microsoft {n} Online (Natural) - {label}");
            VoiceSpec { uri: name.clone(), name, lang: lang.to_string(), local: false }
        })
        .collect()
}

fn android_voice_list(locale: &str) -> Vec<VoiceSpec> {
    let mut all: Vec<(&str, &str)> = ANDROID_TTS_VOICES.to_vec();
    let idx = all
        .iter()
        .position(|(l, _)| l.eq_ignore_ascii_case(locale))
        .or_else(|| all.iter().position(|(l, _)| primary_lang(l) == primary_lang(locale)))
        .or_else(|| all.iter().position(|(l, _)| *l == "en-US"))
        .unwrap_or(0);
    let first = all.remove(idx);
    all.insert(0, first);
    all.into_iter()
        .map(|(lang, name)| VoiceSpec { name: name.to_string(), lang: lang.to_string(), uri: name.to_string(), local: true })
        .collect()
}

fn voices_to_json(list: Vec<VoiceSpec>) -> Value {
    // Chromium & WebKit flag the first listed voice (the OS default voice) as `default`.
    Value::Array(
        list.into_iter()
            .enumerate()
            .map(|(i, v)| {
                json!({"default": i == 0, "name": v.name, "lang": v.lang, "voiceURI": v.uri, "localService": v.local})
            })
            .collect(),
    )
}

pub fn default_speech_voices(language: &str) -> Value {
    default_speech_voices_for_os("windows", language)
}

/// OS-authentic SpeechSynthesis voice list (Chrome flavour, kept for existing callers).
/// Prefer [`default_speech_voices_for`], which also matches the browser.
pub fn default_speech_voices_for_os(os_family: &str, language: &str) -> Value {
    default_speech_voices_for(os_family, "chrome", language)
}

/// SpeechSynthesis voices matching OS **and** browser:
/// - Chrome desktop: OS voices + Google's 19 network voices (Linux Chrome has only the network voices)
/// - Edge: OS voices + Microsoft `... Online (Natural)` voices, never Google voices
/// - Safari / any iOS browser (WebKit): Apple voices with identifier `voiceURI`s, never Google voices
/// - Firefox: OS voices only (`urn:moz-tts:*` URIs; none on stock Linux without speech-dispatcher)
/// - Android: the system TTS locales
pub fn default_speech_voices_for(os_family: &str, browser_product: &str, language: &str) -> Value {
    let os = os_family.trim().to_ascii_lowercase();
    let browser = browser_product.trim().to_ascii_lowercase();
    let locale = voice_locale(language);
    let win_specs = |table: &'static [(&'static str, &'static str)], moz: bool| -> Vec<VoiceSpec> {
        windows_voice_list(table, &locale)
            .into_iter()
            .map(|(lang, name)| VoiceSpec {
                uri: if moz { format!("urn:moz-tts:sapi:{name}?{lang}") } else { name.to_string() },
                name: name.to_string(),
                lang: lang.to_string(),
                local: true,
            })
            .collect()
    };
    let list: Vec<VoiceSpec> = match (os.as_str(), browser.as_str()) {
        ("ios", _) | ("macos", "safari") => apple_voice_list(&locale, AppleVoiceUri::Identifier),
        ("macos", "firefox") => apple_voice_list(&locale, AppleVoiceUri::MozOsx),
        ("macos", "edge") => {
            let mut v = apple_voice_list(&locale, AppleVoiceUri::Name);
            v.extend(edge_online_voices());
            v
        }
        ("macos", _) => {
            let mut v = apple_voice_list(&locale, AppleVoiceUri::Name);
            v.extend(google_network_voices());
            v
        }
        ("android", _) => android_voice_list(&locale),
        ("linux", "firefox") => Vec::new(),
        ("linux", "edge") => edge_online_voices(),
        ("linux", _) => google_network_voices(),
        (_, "firefox") => win_specs(WIN_SAPI_DESKTOP_VOICES, true),
        (_, "safari") => apple_voice_list(&locale, AppleVoiceUri::Identifier),
        (_, "edge") => {
            let mut v = win_specs(WIN_ONECORE_VOICES, false);
            v.extend(edge_online_voices());
            v
        }
        _ => {
            let mut v = win_specs(WIN_ONECORE_VOICES, false);
            v.extend(google_network_voices());
            v
        }
    };
    voices_to_json(list)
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
        // Only SoC GPUs of the handsets in `ANDROID_DEVICES`, so model <-> GPU <-> screen stay one real device.
        "android" => &[
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 830, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)"),
            ("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G710, OpenGL ES 3.2)"),
            ("Google Inc. (ARM)", "ANGLE (ARM, Mali-G68, OpenGL ES 3.2)"),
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

/// Firefox (`webgl.sanitize-unmasked-renderer`, on by default) only ever reports one of a few
/// representative "bucket" GPUs per vendor, suffixed with `, or similar`: `(vendor, renderer, weight)`.
fn curated_firefox_gpu_pool(os_family: &str) -> &'static [(&'static str, &'static str, u32)] {
    match os_family {
        "macos" => &[
            ("Apple", "Apple M1, or similar", 8),
            ("Intel Inc.", "Intel(R) HD Graphics 400, or similar", 1),
            ("ATI Technologies Inc.", "Radeon R9 200 Series, or similar", 1),
        ],
        "linux" => &[
            ("Intel", "Intel(R) HD Graphics 400, or similar", 3),
            ("Intel", "Intel(R) HD Graphics, or similar", 2),
            ("AMD", "Radeon R9 200 Series, or similar", 2),
            ("NVIDIA Corporation", "NVIDIA GeForce GTX 980/PCIe/SSE2, or similar", 3),
        ],
        _ => &[
            ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar", 4),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar", 3),
            ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar", 1),
            ("Google Inc. (AMD)", "ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar", 2),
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
        let pool: Vec<((&str, &str), u32)> = curated_firefox_gpu_pool(os_family)
            .iter()
            .map(|(v, r, w)| ((*v, *r), *w))
            .collect();
        let (v, r) = weighted_pick(&pool, rng);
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

/// OS / device half of a fingerprint: everything that must agree with the picked hardware.
struct OsShape {
    platform: &'static str,
    os_ver: String,
    ua_os: String,
    ch_platform: &'static str,
    ch_arch: &'static str,
    ch_model: String,
    mobile: bool,
    dpr: f64,
    w: u32,
    h: u32,
    aw: u32,
    ah: u32,
    cd: u32,
    hw: u32,
    mem: f64,
    touch: u32,
    dev_name: String,
    os_cpu: String,
}

/// Windows UA-CH `platformVersion` (`10.0.0` = Windows 10, `>= 13` = Windows 11 releases).
const WINDOWS_PLATFORM_VERSIONS: &[(&str, u32)] = &[("10.0.0", 35), ("14.0.0", 3), ("15.0.0", 17), ("19.0.0", 45)];
const LINUX_KERNELS: &[(&str, u32)] = &[("6.8.0", 30), ("6.11.0", 15), ("6.12.0", 20), ("6.14.0", 20), ("6.6.0", 15)];

fn pick_screen(table: &[((u32, u32, f64), u32)], rng: &mut StdRng) -> (u32, u32, f64) {
    weighted_pick(table, rng)
}

fn shape_windows(gpu_renderer: &str, rng: &mut StdRng) -> OsShape {
    let ver = weighted_pick(WINDOWS_PLATFORM_VERSIONS, rng).to_string();
    let win11 = ver.split('.').next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(10) >= 13;
    let (class, laptop_p) = pc_gpu_class(gpu_renderer);
    let laptop = rng.gen_bool(laptop_p.clamp(0.0, 1.0));
    let (w, h, dpr) = pick_screen(if laptop { SCREEN_WIN_LAPTOP } else { SCREEN_WIN_DESKTOP }, rng);
    // Taskbar height in DIPs: 40 on Windows 10, 48 on Windows 11.
    let taskbar = if win11 { 48 } else { 40 };
    let (cores_t, ram_t) = pc_cores_ram(class, laptop);
    let hw = weighted_pick(cores_t, rng);
    let mem = device_memory_for_ram(weighted_pick(ram_t, rng), DESKTOP_DEVICE_MEMORY_CAP_GB);
    OsShape {
        platform: "Win32",
        os_ver: ver,
        ua_os: "Windows NT 10.0; Win64; x64".into(),
        ch_platform: "Windows",
        ch_arch: "x86",
        ch_model: String::new(),
        mobile: false,
        dpr,
        w,
        h,
        aw: w,
        ah: h.saturating_sub(taskbar),
        cd: 24,
        hw,
        mem,
        touch: 0,
        dev_name: String::new(),
        os_cpu: "Windows NT 10.0; Win64; x64".into(),
    }
}

fn shape_linux(gpu_renderer: &str, rng: &mut StdRng) -> OsShape {
    let ver = weighted_pick(LINUX_KERNELS, rng).to_string();
    let (class, laptop_p) = pc_gpu_class(gpu_renderer);
    let laptop = rng.gen_bool(laptop_p.clamp(0.0, 1.0));
    let (w, h, dpr) = pick_screen(SCREEN_LINUX, rng);
    let panel = weighted_pick(LINUX_PANEL, rng);
    let (cores_t, ram_t) = pc_cores_ram(class, laptop);
    let hw = weighted_pick(cores_t, rng);
    let mem = device_memory_for_ram(weighted_pick(ram_t, rng), DESKTOP_DEVICE_MEMORY_CAP_GB);
    OsShape {
        platform: "Linux x86_64",
        os_ver: ver,
        ua_os: "X11; Linux x86_64".into(),
        ch_platform: "Linux",
        ch_arch: "x86",
        ch_model: String::new(),
        mobile: false,
        dpr,
        w,
        h,
        aw: w,
        ah: h.saturating_sub(panel),
        cd: 24,
        hw,
        mem,
        touch: 0,
        dev_name: String::new(),
        os_cpu: "Linux x86_64".into(),
    }
}

fn shape_macos(gpu_renderer: &str, browser_product: &str, rng: &mut StdRng) -> OsShape {
    let is_safari = browser_product == "safari";
    let model = pick_mac_model(gpu_renderer, is_safari, rng);
    let ver = if is_safari {
        // Safari exposes no UA-CH; keep the frozen UA token's version.
        "10.15.7.0".to_string()
    } else {
        pick_macos_version(model, rng)
    };
    let screen = weighted_pick(model.screens, rng);
    let dock = weighted_pick(MAC_DOCK_RESERVE, rng);
    let cores = weighted_pick(model.cores, rng);
    let ram = weighted_pick(model.mem_gb, rng);
    let hw = if is_safari { webkit_hardware_concurrency(cores) } else { cores };
    let mem = device_memory_for_ram(ram, DESKTOP_DEVICE_MEMORY_CAP_GB);
    OsShape {
        platform: "MacIntel",
        os_ver: ver,
        ua_os: "Macintosh; Intel Mac OS X 10_15_7".into(),
        ch_platform: "macOS",
        ch_arch: if model.apple_silicon { "arm" } else { "x86" },
        ch_model: String::new(),
        mobile: false,
        dpr: screen.dpr,
        w: screen.w,
        h: screen.h,
        aw: screen.w,
        ah: screen.h.saturating_sub(screen.menu + dock),
        // Safari always reports 24 for screen.colorDepth; Chromium reports 30 on wide-gamut panels.
        cd: if is_safari { 24 } else { screen.depth },
        hw,
        mem,
        touch: 0,
        dev_name: if is_safari { "Mac".into() } else { String::new() },
        os_cpu: "Intel Mac OS X 10.15".into(),
    }
}

fn shape_android(dev: &AndroidDevice, rng: &mut StdRng) -> OsShape {
    let ver = dev.versions[rng.gen_range(0..dev.versions.len())];
    let ram = weighted_pick(dev.ram_gb, rng);
    OsShape {
        platform: "Linux armv8l",
        os_ver: format!("{ver}.0.0"),
        ua_os: format!("Linux; Android {ver}; {}", dev.model),
        ch_platform: "Android",
        ch_arch: "arm",
        ch_model: dev.model.to_string(),
        mobile: true,
        dpr: dev.dpr,
        w: dev.w,
        h: dev.h,
        aw: dev.w,
        ah: dev.h,
        cd: 24,
        hw: dev.cores,
        mem: device_memory_for_ram(ram, ANDROID_DEVICE_MEMORY_CAP_GB),
        touch: 5,
        dev_name: dev.model.to_string(),
        os_cpu: "Linux armv8l".into(),
    }
}

fn shape_ios(ios_version: &str, rng: &mut StdRng) -> OsShape {
    let tok = ios_ua_os_token(ios_version);
    let (w, h, dpr) = pick_screen(IOS_SCREENS, rng);
    OsShape {
        platform: "iPhone",
        os_ver: ios_version.to_string(),
        ua_os: format!("iPhone; CPU iPhone OS {tok} like Mac OS X"),
        ch_platform: "iOS",
        ch_arch: "arm",
        ch_model: "iPhone".into(),
        mobile: true,
        dpr,
        w,
        h,
        aw: w,
        ah: h,
        cd: 24,
        hw: webkit_hardware_concurrency_for_device(true, IPHONE_CPU_CORES),
        mem: 4.0,
        touch: 5,
        dev_name: "iPhone".into(),
        os_cpu: format!("iPhone OS {tok}"),
    }
}

pub fn generate_fingerprint(c_db_path: Option<&Path>, p: GenerateFpParams) -> Value {
    generate_fingerprint_impl(c_db_path, p, None, install_salt())
}

/// Generator core. `forced_gpu` pins the WebGL vendor/renderer (catalog search) so that every
/// hardware attribute is derived from it instead of being overwritten afterwards; `salt` is the
/// per-installation seed salt.
fn generate_fingerprint_impl(
    c_db_path: Option<&Path>,
    p: GenerateFpParams,
    forced_gpu: Option<(&str, &str)>,
    salt: u64,
) -> Value {
    let seed_str = p.seed.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
    let mut rng = StdRng::from_seed(salted_seed_bytes(salt, &seed_str));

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
    if !matches!(os_family.as_str(), "windows" | "macos" | "linux" | "android" | "ios") {
        os_family = "windows".into();
    }
    if matches!(os_family.as_str(), "android" | "ios") {
        device_type = "mobile".into();
    }

    // Safari on iOS ships with the OS: the Safari version IS the iOS version.
    let safari_ver = if browser_product == "safari" {
        Some(resolve_safari_version(&os_family, p.major_version, &p.full_version, &mut rng))
    } else {
        None
    };

    // GPU first: every other hardware attribute is derived from it.
    let android_dev = if os_family == "android" {
        Some(pick_android_device(forced_gpu.map(|(_, r)| r), &mut rng))
    } else {
        None
    };
    let (gpu_vendor, gpu_renderer) = if let Some(d) = android_dev {
        (d.gpu_vendor.to_string(), d.gpu_renderer.to_string())
    } else if browser_product == "safari" || os_family == "ios" {
        ("Apple Inc.".to_string(), "Apple GPU".to_string())
    } else if let Some((v, r)) = forced_gpu {
        (v.to_string(), r.to_string())
    } else {
        pick_gpu_for_browser(c_db_path, &os_family, &browser_product, &mut rng)
    };
    let webgpu = infer_webgpu_from_webgl(&gpu_vendor, &gpu_renderer);

    let shape = match os_family.as_str() {
        "macos" => shape_macos(&gpu_renderer, &browser_product, &mut rng),
        "linux" => shape_linux(&gpu_renderer, &mut rng),
        "android" => shape_android(android_dev.expect("android device picked above"), &mut rng),
        "ios" => {
            let ios_version = match &safari_ver {
                Some((_, full)) => full.clone(),
                None => pick_ios_version_for_browser(&browser_product, &mut rng),
            };
            shape_ios(&ios_version, &mut rng)
        }
        _ => shape_windows(&gpu_renderer, &mut rng),
    };
    let OsShape {
        platform: platform_str,
        os_ver,
        ua_os,
        ch_platform,
        ch_arch,
        ch_model,
        mobile,
        dpr,
        w,
        h,
        aw,
        ah,
        cd,
        hw,
        mem,
        touch,
        dev_name,
        os_cpu,
    } = shape;

    let fonts = sample_os_fonts_for(&os_family, &os_ver, &browser_product, &mut rng);

    let no_chromium_apis =
        json!({"hasConnection": false, "hasGetBattery": false, "devicePosture": false, "bluetooth": "no-api"});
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
            (ff_major, ff_full, ua.clone(), ua, Value::Null, false, no_chromium_apis, Value::Null)
        } else if let Some((saf_major, saf_full)) = safari_ver {
            let ua = if os_family == "ios" {
                format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf_full} Mobile/15E148 Safari/604.1")
            } else {
                format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{saf_full} Safari/605.1.15")
            };
            (saf_major, saf_full, ua.clone(), ua, Value::Null, false, no_chromium_apis, Value::Null)
        } else {
            let eff_major = if p.major_version == 0 { 158 } else { p.major_version };
            let major_s = eff_major.to_string();
            let full_v = sanitize_dotted_ver(&p.full_version).unwrap_or_else(|| format!("{major_s}.0.0.0"));
            let is_edge = browser_product == "edge";
            // Edge's own build (`158.0.4370.61`) differs from the Chromium build (`158.0.8127.37`).
            let edge_full = edge_full_version_for(&full_v);
            let ua_reduced_os = if mobile && os_family == "android" {
                "Linux; Android 10; K".to_string()
            } else {
                ua_os.clone()
            };
            let mobile_tok = if mobile { " Mobile" } else { "" };
            let (brand_list, brand_full_list) = build_chromium_brand_lists(eff_major, &full_v, &browser_product);
            let (ua_full, ua_reduced) = if os_family == "ios" {
                // Chrome/Edge on iOS are WebKit shells whose UA is NOT reduced: full build numbers.
                let ua = if is_edge {
                    let ios_major = os_ver.split('.').next().unwrap_or("18");
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{ios_major}.0 EdgiOS/{edge_full} Mobile/15E148 Safari/605.1.15")
                } else {
                    let crios_full = chrome_full_version_or_estimate(&full_v, eff_major);
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/{crios_full} Mobile/15E148 Safari/604.1")
                };
                (ua.clone(), ua)
            } else if is_edge {
                let edg_tok = if mobile && os_family == "android" { "EdgA" } else { "Edg" };
                (
                    format!("Mozilla/5.0 ({ua_os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{full_v}{mobile_tok} Safari/537.36 {edg_tok}/{edge_full}"),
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
                "fullVersion": if is_edge { edge_full.clone() } else { full_v.clone() },
                "platform": ch_platform,
                "platformVersion": os_ver,
                "architecture": ch_arch,
                "model": ch_model,
                "mobile": mobile,
                "bitness": "64",
                "wow64": false
            });
            let ios = os_family == "ios";
            (
                eff_major,
                full_v,
                ua_full,
                ua_reduced,
                if ios { Value::Null } else { meta },
                // getScreenDetails() (Window Management API) does not exist on Android or iOS.
                !mobile && !ios,
                json!({
                    "hasConnection": !ios,
                    "hasGetBattery": !ios,
                    "devicePosture": !ios,
                    "bluetooth": if ios { "no-api" } else { "available" }
                }),
                if ios { Value::Null } else { json!(mem) },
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
    let voices = default_speech_voices_for(&os_family, &browser_product, &lang);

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
        "speechSynthesisVoice": voices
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
    search_impl(
        c_db_path,
        device_type,
        os_family,
        browser_product,
        query,
        limit,
        major_version,
        full_version,
        install_salt(),
    )
}

/// Variants generated per Firefox GPU bucket (the sanitized bucket list itself is tiny).
const FIREFOX_SEARCH_VARIANTS: usize = 4;
/// Upper bound of Safari (macOS) search results per call.
const SAFARI_SEARCH_MAX: usize = 24;

#[allow(clippy::too_many_arguments)]
fn search_impl(
    c_db_path: Option<&Path>,
    device_type: Option<&str>,
    os_family: Option<&str>,
    browser_product: Option<&str>,
    query: Option<&str>,
    limit: usize,
    major_version: u32,
    full_version: &str,
    salt: u64,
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
        for variant in 0..FIREFOX_SEARCH_VARIANTS {
            for &c_os in &os_list {
                for &(v, r, _) in curated_firefox_gpu_pool(c_os) {
                    if !q.is_empty() && !format!("firefox {c_os} {v} {r}").to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    let fp = generate_fingerprint_impl(
                        None,
                        GenerateFpParams {
                            device_type: "desktop".into(),
                            os_family: c_os.into(),
                            browser_product: "firefox".into(),
                            major_version,
                            full_version: full_version.to_string(),
                            seed: Some(format!("firefox|{c_os}|{r}|{variant}|{idx}")),
                            ..Default::default()
                        },
                        Some((v, r)),
                        salt,
                    );
                    results.push(fp);
                    idx += 1;
                    if results.len() >= limit {
                        return results;
                    }
                }
            }
        }
        return results;
    }
    if bp == "safari" {
        if (!osf.is_empty() && osf != "macos") || dt == "mobile" {
            return Vec::new();
        }
        if !q.is_empty() && !"safari macos apple gpu".contains(&q) {
            return Vec::new();
        }
        let mut seed_rng = StdRng::seed_from_u64(0);
        let (saf_major, saf_full) = resolve_safari_version("macos", major_version, full_version, &mut seed_rng);
        let mut results = Vec::new();
        for idx in 0..limit.min(SAFARI_SEARCH_MAX) {
            results.push(generate_fingerprint_impl(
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
                None,
                salt,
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
            // The candidate GPU is passed INTO the generator so cores/memory/screen/model are derived
            // from it (Apple chip tables, Android device tuples) instead of patched in afterwards.
            let fp = generate_fingerprint_impl(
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
                Some((item.gpu_vendor.as_str(), item.gpu_renderer.as_str())),
                salt,
            );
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
            results.push(generate_fingerprint_impl(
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
                None,
                salt,
            ));
        }
    }
    results
}
/// Repair round: launch-time WebKit UA normalization, Intel / AMD architecture names.
#[cfg(test)]
mod webkit_gpu_repair_tests {
    use super::*;

    #[test]
    fn stored_impossible_ios_uas_are_repaired() {
        let old = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0.1 Mobile/15E148 Safari/604.1";
        assert_eq!(
            normalize_webkit_user_agent(old),
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0.1 Mobile/15E148 Safari/604.1"
        );
        let mism = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_3 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1";
        assert!(normalize_webkit_user_agent(mism).contains("iPhone OS 17_6 like"));
        let never = "Mozilla/5.0 (iPhone; CPU iPhone OS 21_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/21.0 Mobile/15E148 Safari/604.1";
        let fixed = normalize_webkit_user_agent(never);
        assert!(fixed.contains("iPhone OS 18_6 like") && fixed.contains("Version/18.6 Mobile"), "{fixed}");
        // Already-valid UAs (incl. a patch token) are unchanged.
        for ok in [
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.8127.37 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0.1 Safari/605.1.15",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
        ] {
            assert_eq!(normalize_webkit_user_agent(ok), ok);
        }
        let crios = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.8127.37 Mobile/15E148 Safari/604.1";
        assert!(normalize_webkit_user_agent(crios).contains("iPhone OS 18_6 like"));
        let edg = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 EdgiOS/158.0.4370.61 Mobile/15E148 Safari/605.1.15";
        let e = normalize_webkit_user_agent(edg);
        assert!(e.contains("iPhone OS 18_6 like") && e.contains("Version/18.0 EdgiOS"), "{e}");
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15";
        assert!(normalize_webkit_user_agent(mac).contains("Intel Mac OS X 10_15_7)"));
        // Every generated iOS / macOS Safari UA is a fixed point.
        for seed in 0..60u64 {
            for (os, br) in [("ios", "safari"), ("ios", "chrome"), ("ios", "edge"), ("macos", "safari")] {
                let fp = generate_fingerprint(
                    None,
                    GenerateFpParams {
                        os_family: os.into(),
                        browser_product: br.into(),
                        device_type: if os == "ios" { "mobile".into() } else { "desktop".into() },
                        major_version: 0,
                        full_version: String::new(),
                        seed: Some(format!("wk-{seed}")),
                        ..Default::default()
                    },
                );
                let ua = fp["userAgent"]["full"].as_str().unwrap();
                assert_eq!(normalize_webkit_user_agent(ua), ua, "{os}/{br} seed {seed}");
            }
        }
    }

    #[test]
    fn intel_and_amd_names_map_to_their_real_generation() {
        let arch = |r: &str| infer_webgpu_vendor_arch("Google Inc. (Intel)", r).1;
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(R) Graphics 540 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(R) Graphics 650 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(TM) Pro Graphics 5200 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-7");
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(R) Graphics 5100 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-7");
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(R) Pro Graphics 6200 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-8");
        assert_eq!(arch("ANGLE (Intel, Intel(R) HD Graphics P530 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) UHD Graphics P630 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) HD Graphics Family Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-8");
        assert_eq!(arch("ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-8");
        assert_eq!(arch("ANGLE (Intel, Intel(R) HD Graphics 520 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-12lp");
        let amd = |r: &str| infer_webgpu_vendor_arch("Google Inc. (AMD)", r).1;
        assert_eq!(amd("ANGLE (AMD, Radeon RX550/550 Series Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gcn-4");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon RX 580 Series Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gcn-4");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R7 Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gcn-3");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R5 Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gcn-3");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"), "rdna-2");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon RX Vega 11 Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gcn-5");
    }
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

        // Stock Chrome exposes neither a PCI device id nor a description in GPUAdapterInfo
        // (audit fingerprint#11): only vendor + Dawn architecture survive.
        assert_eq!(rtx3060["device"], "");
        assert_eq!(rtx3060["description"], "");
        assert_eq!(rtx3060["architecture"], "ampere");
        assert_eq!(gtx1080["device"], "");
        assert_eq!(gtx1080["architecture"], "pascal");
        assert_eq!(rx6700["device"], "");
        assert_eq!(rx6700["architecture"], "rdna-2");
        assert_eq!(explicit["device"], "");
        assert_eq!(explicit["architecture"], "gen-12lp");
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
        assert_eq!(rtx5070["device"], "");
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

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    const TEST_SALT: u64 = 0x5EED_0F_F1A6;

    /// Architecture names Dawn can report (string table of the Chroma 158 `chrome.dll`).
    pub(super) const DAWN_ARCHS: &[&str] = &[
        "", "terascale-2", "gcn-1", "gcn-2", "gcn-3", "gcn-4", "gcn-5", "rdna-1", "rdna-2", "rdna-3",
        "rdna-4", "cdna-1", "midgard", "bifrost", "valhall", "gen-5", "videocore", "rogue", "furian",
        "b-series", "d-series", "gen-7", "gen-8", "gen-9", "gen-11", "gen-12lp", "gen-12hp", "xe-lpg",
        "xe-2lpg", "xe-2hpg", "xe-3lpg", "xe-3lpg-xs", "warp", "fermi", "kepler", "maxwell", "pascal",
        "volta", "turing", "ampere", "lovelace", "blackwell", "adreno-4xx", "adreno-5xx", "adreno-6xx",
        "adreno-7xx", "adreno-8xx", "maleoon", "metal-3",
    ];
    const DAWN_VENDORS: &[&str] = &[
        "", "amd", "apple", "arm", "broadcom", "img-tec", "intel", "mesa", "microsoft", "nvidia",
        "qualcomm", "samsung", "huawei", "verisilicon",
    ];

    fn gen(os: &str, browser: &str, device: &str, major: u32, full: &str, seed: &str) -> Value {
        generate_fingerprint_impl(
            None,
            GenerateFpParams {
                device_type: device.into(),
                os_family: os.into(),
                browser_product: browser.into(),
                major_version: major,
                full_version: full.into(),
                seed: Some(seed.into()),
                ..Default::default()
            },
            None,
            TEST_SALT,
        )
    }

    fn gen_gpu(os: &str, browser: &str, vendor: &str, renderer: &str, seed: &str) -> Value {
        generate_fingerprint_impl(
            None,
            GenerateFpParams {
                device_type: if os == "android" { "mobile".into() } else { "desktop".into() },
                os_family: os.into(),
                browser_product: browser.into(),
                seed: Some(seed.into()),
                ..Default::default()
            },
            Some((vendor, renderer)),
            TEST_SALT,
        )
    }

    fn s<'a>(v: &'a Value, ptr: &str) -> &'a str {
        v.pointer(ptr).and_then(Value::as_str).unwrap_or("")
    }

    fn u(v: &Value, ptr: &str) -> u64 {
        v.pointer(ptr).and_then(Value::as_u64).unwrap_or(u64::MAX)
    }

    fn f(v: &Value, ptr: &str) -> f64 {
        v.pointer(ptr).and_then(Value::as_f64).unwrap_or(-1.0)
    }

    fn ids(list: &[Value]) -> Vec<String> {
        list.iter().map(|fp| s(fp, "/id").to_string()).collect()
    }

    fn mac_model_for(renderer: &str) -> &'static MacModel {
        let r = renderer.to_ascii_lowercase();
        MAC_MODELS.iter().find(|m| r.contains(m.pat)).unwrap_or_else(|| panic!("no Mac model for {renderer}"))
    }

    // ---- fingerprint#3: per-installation salt ----

    #[test]
    fn salt_is_mixed_into_generation_and_search_seeds() {
        let p = || GenerateFpParams { seed: Some("constant-seed".into()), ..Default::default() };
        let a1 = generate_fingerprint_impl(None, p(), None, 1);
        let a2 = generate_fingerprint_impl(None, p(), None, 1);
        let b = generate_fingerprint_impl(None, p(), None, 2);
        assert_eq!(a1, a2, "same salt + seed must stay deterministic");
        assert_ne!(a1["id"], b["id"], "different installs must not share the seeded fingerprint");

        let saf = |salt| ids(&search_impl(None, None, Some("macos"), Some("safari"), None, 8, 27, "27.0.1", salt));
        assert_eq!(saf(7), saf(7));
        let (x, y) = (saf(7), saf(8));
        assert_eq!(x.len(), 8);
        assert!(x.iter().all(|id| !y.contains(id)), "Safari catalog must differ per install");

        let ff = |salt| ids(&search_impl(None, None, Some("windows"), Some("firefox"), None, 6, 158, "158.0", salt));
        let (x, y) = (ff(7), ff(8));
        assert!(x.iter().all(|id| !y.contains(id)), "Firefox catalog must differ per install");

        let fb = |salt| ids(&search_impl(None, None, Some("windows"), Some("chrome"), Some("zz-no-such-gpu"), 3, 158, "158.0.8127.37", salt));
        let (x, y) = (fb(7), fb(8));
        assert_eq!(x.len(), 3);
        assert!(x.iter().all(|id| !y.contains(id)), "fallback catalog must differ per install");

        // Safari search is no longer capped at 8 fingerprints.
        assert_eq!(search_impl(None, None, Some("macos"), Some("safari"), None, 20, 27, "27.0.1", 1).len(), 20);

        set_install_salt(0xABCD_1234_5678);
        assert_eq!(install_salt(), 0xABCD_1234_5678);
        let g1 = generate_fingerprint(None, p());
        let g2 = generate_fingerprint_impl(None, p(), None, 0xABCD_1234_5678);
        assert_eq!(g1["id"], g2["id"], "public generator must use the installed salt");
    }

    // ---- fingerprint#9 / runtime-chromium#5: Edge build numbers ----

    #[test]
    fn edge_full_version_uses_real_edge_builds() {
        assert_eq!(edge_full_version_for("158.0.8127.37"), "158.0.4370.61");
        assert_eq!(edge_full_version_for("157.0.8100.12"), "157.0.4341.60");
        assert_eq!(edge_full_version_for("156.0.8078.36"), "156.0.4314.58");
        assert_eq!(edge_full_version_for("158.0.0.0"), "158.0.4370.61");
        assert_eq!(edge_full_version_for("158"), "158.0.4370.61");
        assert_eq!(edge_full_version_for("garbage\r\n"), "158.0.4370.61");
        // Idempotent: an Edge build passes through unchanged.
        assert_eq!(edge_full_version_for("158.0.4370.61"), "158.0.4370.61");
        assert_eq!(edge_full_version_for("158.0.4370.44"), "158.0.4370.44");

        let mut prev_build = 0;
        for major in 140u32..=175 {
            let v = edge_full_version_for(&format!("{major}.0.{}.10", chrome_build_for_major(major)));
            let parts = version_parts(&v);
            assert_eq!(parts.len(), 4, "{v}");
            assert_eq!(parts[0], major, "{v}");
            assert_eq!(parts[1], 0, "{v}");
            assert!(parts[2] > prev_build, "Edge builds must increase with the major: {v}");
            assert!(parts[2] + 1500 < chrome_build_for_major(major), "Edge build must not be Chromium's: {v}");
            assert!((40..=210).contains(&parts[3]), "unrealistic patch: {v}");
            prev_build = parts[2];
        }

        let (_, full_edge) = build_chromium_brand_lists(158, "158.0.8127.37", "edge");
        let brand_ver = |list: &Value, brand: &str| -> String {
            list.as_array()
                .unwrap()
                .iter()
                .find(|b| b["brand"] == brand)
                .map(|b| b["version"].as_str().unwrap().to_string())
                .unwrap()
        };
        assert_eq!(brand_ver(&full_edge, "Microsoft Edge"), "158.0.4370.61");
        assert_eq!(brand_ver(&full_edge, "Chromium"), "158.0.8127.37");
        let (_, full_chrome) = build_chromium_brand_lists(158, "158.0.8127.37", "chrome");
        assert_eq!(brand_ver(&full_chrome, "Google Chrome"), "158.0.8127.37");

        let fp = gen("windows", "edge", "desktop", 158, "158.0.8127.37", "edge-1");
        assert!(s(&fp, "/userAgent/full").ends_with("Chrome/158.0.8127.37 Safari/537.36 Edg/158.0.4370.61"), "{}", s(&fp, "/userAgent/full"));
        assert!(s(&fp, "/userAgent/reduced").ends_with("Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0"));
        assert_eq!(s(&fp, "/userAgent/metadata/fullVersion"), "158.0.4370.61");
        assert_eq!(brand_ver(&fp["userAgent"]["metadata"]["brandFullVersionList"], "Microsoft Edge"), "158.0.4370.61");
        assert_eq!(brand_ver(&fp["userAgent"]["metadata"]["brandFullVersionList"], "Chromium"), "158.0.8127.37");
        assert_eq!(s(&fp, "/browser/version"), "158.0.8127.37");

        let fpa = gen("android", "edge", "mobile", 158, "158.0.8127.37", "edge-a");
        assert!(s(&fpa, "/userAgent/full").contains("EdgA/158.0.4370.61"));
        assert!(!s(&fpa, "/userAgent/full").contains("EdgA/158.0.8127.37"));
    }

    // ---- fingerprint#7: iOS UA internal consistency ----

    #[test]
    fn ios_os_token_agrees_with_safari_version() {
        let cases: &[(u32, &str)] = &[(0, ""), (17, "17.6"), (18, "18.3"), (26, "26.1"), (27, "27.0.1"), (158, "158.0.8127.37"), (21, "21.0")];
        for &(major, full) in cases {
            for seed in 0..8 {
                let fp = gen("ios", "safari", "mobile", major, full, &format!("ios-{major}-{seed}"));
                let ua = s(&fp, "/userAgent/full");
                let tok = ua.split("iPhone OS ").nth(1).and_then(|r| r.split(' ').next()).unwrap();
                let ver = ua.split("Version/").nth(1).and_then(|r| r.split(' ').next()).unwrap();
                let vmaj: u32 = ver.split('.').next().unwrap().parse().unwrap();
                assert!(vmaj <= 18 || vmaj >= 26, "Safari 19-25 never existed: {ua}");
                if vmaj >= 26 {
                    assert_eq!(tok, "18_6", "iOS 26+ freezes the OS token: {ua}");
                } else {
                    assert_eq!(tok, ver.replace('.', "_"), "iOS <=18 token must equal Version/: {ua}");
                }
                assert_eq!(s(&fp, "/os/version"), ver, "{ua}");
                assert!(ua.ends_with("Mobile/15E148 Safari/604.1"), "{ua}");
            }
        }
        let fp27 = gen("ios", "safari", "mobile", 27, "27.0.1", "ios27");
        let ua27 = s(&fp27, "/userAgent/full");
        assert!(ua27.contains("iPhone OS 18_6 like Mac OS X") && ua27.contains("Version/27.0.1 Mobile/15E148"), "{ua27}");
        let fp17 = gen("ios", "safari", "mobile", 17, "17.6", "ios17");
        assert!(s(&fp17, "/userAgent/full").contains("iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 "));

        for seed in 0..12 {
            let c = gen("ios", "chrome", "mobile", 158, "158.0.8127.37", &format!("crios-{seed}"));
            let ua = s(&c, "/userAgent/full");
            let tok = ua.split("iPhone OS ").nth(1).and_then(|r| r.split(' ').next()).unwrap();
            let os_major: u32 = s(&c, "/os/version").split('.').next().unwrap().parse().unwrap();
            if os_major >= 26 {
                assert_eq!(tok, "18_6", "{ua}");
            } else {
                assert_eq!(tok, s(&c, "/os/version").replace('.', "_"), "{ua}");
            }
            let e = gen("ios", "edge", "mobile", 158, "158.0.8127.37", &format!("edgios-{seed}"));
            let eua = s(&e, "/userAgent/full");
            let etok = eua.split("iPhone OS ").nth(1).and_then(|r| r.split(' ').next()).unwrap();
            let tok_major = etok.split('_').next().unwrap();
            assert!(eua.contains(&format!("Version/{tok_major}.0 EdgiOS/158.0.4370.61 Mobile/15E148 Safari/605.1.15")), "{eua}");
        }
    }

    // ---- fingerprint#8: WebKit hardwareConcurrency ----

    #[test]
    fn webkit_reports_only_4_or_8_cores() {
        assert_eq!(webkit_hardware_concurrency(6), 4);
        assert_eq!(webkit_hardware_concurrency(4), 4);
        assert_eq!(webkit_hardware_concurrency(8), 8);
        assert_eq!(webkit_hardware_concurrency(16), 8);
        for seed in 0..40 {
            let mac = gen("macos", "safari", "desktop", 27, "27.0.1", &format!("saf-{seed}"));
            assert!(matches!(u(&mac, "/hardwareConcurrency"), 4 | 8), "{}", mac["hardwareConcurrency"]);
            assert_eq!(u(&mac, "/screen/colorDepth"), 24);
            for browser in ["safari", "chrome", "edge"] {
                let ios = gen("ios", browser, "mobile", 0, "", &format!("ios-hw-{browser}-{seed}"));
                assert_eq!(u(&ios, "/hardwareConcurrency"), 4, "every iOS browser is WebKit on a 6-core iPhone");
            }
        }
    }

    // ---- fingerprint#16: Apple Silicon chip <-> cores / memory ----

    #[test]
    fn mac_chip_determines_cores_memory_and_panel() {
        let check = |fp: &Value| {
            let renderer = s(fp, "/webglMeta/renderer");
            let m = mac_model_for(renderer);
            let hw = u(fp, "/hardwareConcurrency") as u32;
            assert!(m.cores.iter().any(|(c, _)| *c == hw), "{renderer}: {hw} cores impossible");
            let mem = f(fp, "/deviceMemory");
            assert!(
                m.mem_gb.iter().any(|(g, _)| device_memory_for_ram(*g, DESKTOP_DEVICE_MEMORY_CAP_GB) == mem),
                "{renderer}: deviceMemory {mem} impossible"
            );
            let (w, h) = (u(fp, "/screen/width") as u32, u(fp, "/screen/height") as u32);
            assert!(m.screens.iter().any(|(sc, _)| sc.w == w && sc.h == h), "{renderer}: panel {w}x{h}");
            let arch = s(fp, "/userAgent/metadata/architecture");
            assert_eq!(arch, if m.apple_silicon { "arm" } else { "x86" });
        };
        for seed in 0..80 {
            check(&gen("macos", "chrome", "desktop", 158, "158.0.8127.37", &format!("mac-{seed}")));
        }
        let m1 = gen_gpu("macos", "chrome", "Google Inc. (Apple)", "ANGLE (Apple, Apple M1, OpenGL 4.1)", "m1");
        assert_eq!(u(&m1, "/hardwareConcurrency"), 8);
        assert!(matches!(f(&m1, "/deviceMemory") as u32, 8 | 16));
        for seed in 0..20 {
            let m3p = gen_gpu("macos", "chrome", "Google Inc. (Apple)", "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)", &format!("m3p-{seed}"));
            assert!(matches!(u(&m3p, "/hardwareConcurrency"), 11 | 12));
            assert!(matches!(f(&m3p, "/deviceMemory") as u32, 16 | 32));
        }
        for fp in search_impl(None, None, Some("macos"), Some("chrome"), None, 40, 158, "158.0.8127.37", TEST_SALT) {
            check(&fp);
        }
    }

    // ---- fingerprint#10: SpeechSynthesis voices per browser ----

    #[test]
    fn speech_voices_match_the_browser() {
        fn names(v: &Value) -> Vec<String> {
            v.as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
        }
        fn uris(v: &Value) -> Vec<String> {
            v.as_array().unwrap().iter().map(|x| x["voiceURI"].as_str().unwrap().to_string()).collect()
        }
        fn one_default_first(v: &Value) {
            let a = v.as_array().unwrap();
            if a.is_empty() {
                return;
            }
            assert_eq!(a[0]["default"], true);
            assert_eq!(a.iter().filter(|x| x["default"] == true).count(), 1);
        }

        let chrome_win = default_speech_voices_for("windows", "chrome", "en-US");
        let n = names(&chrome_win);
        assert!(n.contains(&"Microsoft David - English (United States)".to_string()));
        assert!(n.contains(&"Google US English".to_string()));
        assert_eq!(n.iter().filter(|x| x.starts_with("Google ")).count(), GOOGLE_NETWORK_VOICES.len());
        assert!(!n.iter().any(|x| x.contains("Online (Natural)")));
        assert_eq!(chrome_win, default_speech_voices_for_os("windows", "en-US"), "legacy fn keeps the Chrome flavour");
        assert_eq!(default_speech_voices("en-US"), chrome_win);

        let edge_win = default_speech_voices_for("windows", "edge", "en-US");
        let n = names(&edge_win);
        assert!(n.contains(&"Microsoft Aria Online (Natural) - English (United States)".to_string()));
        assert!(n.contains(&"Microsoft Zira - English (United States)".to_string()));
        assert!(!n.iter().any(|x| x.starts_with("Google")), "Edge never ships Google voices");

        let saf = default_speech_voices_for("macos", "safari", "en-US");
        assert!(!names(&saf).iter().any(|x| x.starts_with("Google") || x.starts_with("Microsoft")));
        assert!(uris(&saf).iter().all(|x| x.starts_with("com.apple.")));
        assert_eq!(saf[0]["name"], "Samantha");
        assert_eq!(saf[0]["voiceURI"], "com.apple.voice.compact.en-US.Samantha");

        let chrome_mac = default_speech_voices_for("macos", "chrome", "en-US");
        assert!(names(&chrome_mac).contains(&"Google US English".to_string()));
        assert_eq!(chrome_mac[0]["voiceURI"], "Samantha");

        let ff_win = default_speech_voices_for("windows", "firefox", "en-US");
        assert!(!ff_win.as_array().unwrap().is_empty());
        assert!(uris(&ff_win).iter().all(|x| x.starts_with("urn:moz-tts:sapi:")));
        assert!(!names(&ff_win).iter().any(|x| x.starts_with("Google")));
        assert!(uris(&default_speech_voices_for("macos", "firefox", "en-US")).iter().all(|x| x.starts_with("urn:moz-tts:osx:com.apple.")));
        assert!(default_speech_voices_for("linux", "firefox", "en-US").as_array().unwrap().is_empty());
        assert!(!names(&default_speech_voices_for("linux", "edge", "en-US")).iter().any(|x| x.starts_with("Google")));

        let android = default_speech_voices_for("android", "chrome", "de-DE");
        assert_eq!(android[0]["lang"], "de-DE");
        assert!(!names(&android).iter().any(|x| x.starts_with("Google") || x.starts_with("Microsoft")));

        let ios = default_speech_voices_for("ios", "chrome", "ja");
        assert_eq!(ios[0]["lang"], "ja-JP");
        assert!(uris(&ios).iter().all(|x| x.starts_with("com.apple.")));

        for (os, br, lang, want) in [
            ("windows", "chrome", "de", "de-DE"),
            ("windows", "edge", "fr-CA", "fr-CA"),
            ("windows", "firefox", "ja-JP", "ja-JP"),
            ("macos", "safari", "zh-TW", "zh-TW"),
            ("macos", "chrome", "pt-PT", "pt-PT"),
            ("windows", "chrome", "xx-YY", "en-US"),
        ] {
            let v = default_speech_voices_for(os, br, lang);
            one_default_first(&v);
            assert_eq!(v[0]["lang"], want, "{os}/{br}/{lang}");
        }

        let fp = gen("windows", "edge", "desktop", 158, "158.0.8127.37", "edge-voices");
        assert!(names(&fp["speechSynthesisVoice"]).iter().any(|x| x.contains("Online (Natural)")));
        let fp = gen("macos", "safari", "desktop", 27, "27.0.1", "saf-voices");
        assert!(!names(&fp["speechSynthesisVoice"]).iter().any(|x| x.starts_with("Google")));
    }

    // ---- fingerprint#11: Dawn-shaped GPUAdapterInfo ----

    #[test]
    fn webgpu_info_has_empty_device_description_and_dawn_architecture() {
        let mut all: Vec<(String, String)> = Vec::new();
        for os in ["windows", "macos", "linux", "android"] {
            all.extend(curated_gpu_pool(os).iter().map(|(v, r)| (v.to_string(), r.to_string())));
            all.extend(curated_firefox_gpu_pool(os).iter().map(|(v, r, _)| (v.to_string(), r.to_string())));
        }
        all.push(("Apple Inc.".into(), "Apple GPU".into()));
        all.push(("Google Inc. (NVIDIA)".into(), "ANGLE (NVIDIA, NVIDIA GeForce RTX 5070 Direct3D11 vs_5_0 ps_5_0, D3D11)".into()));
        all.push(("Google Inc. (Intel)".into(), "ANGLE (Intel, Intel(R) Arc(TM) A770 Graphics (0x000056A0) Direct3D11 vs_5_0 ps_5_0, D3D11)".into()));
        all.push(("Google Inc. (AMD)".into(), "ANGLE (AMD, AMD Radeon(TM) Graphics (0x00001638) Direct3D11 vs_5_0 ps_5_0, D3D11)".into()));
        all.push(("Google Inc. (ARM)".into(), "ANGLE (ARM, Immortalis-G720, OpenGL ES 3.2)".into()));
        for (v, r) in &all {
            let info = infer_webgpu_from_webgl(v, r);
            assert_eq!(info["device"], "", "{r}");
            assert_eq!(info["description"], "", "{r}");
            assert_eq!(info["block"], false);
            let arch = info["architecture"].as_str().unwrap();
            assert!(DAWN_ARCHS.contains(&arch), "{r} -> non-Dawn architecture {arch}");
            assert!(DAWN_VENDORS.contains(&info["vendor"].as_str().unwrap()), "{r} -> {}", info["vendor"]);
        }
        let arch = |v: &str, r: &str| infer_webgpu_from_webgl(v, r)["architecture"].as_str().unwrap().to_string();
        assert_eq!(arch("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "lovelace");
        assert_eq!(arch("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 (0x00002184) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "turing");
        assert_eq!(arch("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-12lp");
        assert_eq!(arch("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-9");
        assert_eq!(arch("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) Arc(TM) A770 Graphics (0x000056A0) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "gen-12hp");
        assert_eq!(arch("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)"), "rdna-2");
        assert_eq!(arch("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 17.0.6), OpenGL 4.6)"), "rdna-3");
        assert_eq!(arch("Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)"), "adreno-7xx");
        assert_eq!(arch("Google Inc. (ARM)", "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)"), "valhall");
        assert_eq!(arch("Google Inc. (Apple)", "ANGLE (Apple, Apple M2, OpenGL 4.1)"), "metal-3");
        let unknown = infer_webgpu_from_webgl("Foo", "Bar 3D Accelerator");
        assert_eq!((unknown["vendor"].as_str().unwrap(), unknown["architecture"].as_str().unwrap()), ("", ""));
        for seed in 0..30 {
            let fp = gen("windows", "chrome", "desktop", 158, "158.0.8127.37", &format!("gpu-{seed}"));
            assert_eq!(fp["webGPUAdapterInfo"]["device"], "");
            assert!(DAWN_ARCHS.contains(&fp["webGPUAdapterInfo"]["architecture"].as_str().unwrap()));
        }
    }

    // ---- fingerprint#18: realistic deviceMemory ----

    #[test]
    fn device_memory_follows_chromium_rounding() {
        assert_eq!(device_memory_for_ram(32, DESKTOP_DEVICE_MEMORY_CAP_GB), 32.0);
        assert_eq!(device_memory_for_ram(64, DESKTOP_DEVICE_MEMORY_CAP_GB), 32.0);
        assert_eq!(device_memory_for_ram(16, DESKTOP_DEVICE_MEMORY_CAP_GB), 16.0);
        assert_eq!(device_memory_for_ram(24, DESKTOP_DEVICE_MEMORY_CAP_GB), 16.0);
        assert_eq!(device_memory_for_ram(8, DESKTOP_DEVICE_MEMORY_CAP_GB), 8.0);
        assert_eq!(device_memory_for_ram(4, DESKTOP_DEVICE_MEMORY_CAP_GB), 4.0);
        assert_eq!(device_memory_for_ram(12, ANDROID_DEVICE_MEMORY_CAP_GB), 8.0);
        assert_eq!(device_memory_for_ram(6, ANDROID_DEVICE_MEMORY_CAP_GB), 4.0);
        // A 32 GB host shows ~31.7 GB to the OS and Chrome 158 reports 32.
        assert_eq!(chromium_approx_device_memory(32 * 1024 - 300, DESKTOP_DEVICE_MEMORY_CAP_GB), 32.0);
        // Ties round down (24 GB exactly -> 16).
        assert_eq!(chromium_approx_device_memory(24 * 1024, DESKTOP_DEVICE_MEMORY_CAP_GB), 16.0);

        let mut seen_above_8 = false;
        for seed in 0..150 {
            for os in ["windows", "linux", "macos"] {
                let fp = gen(os, "chrome", "desktop", 158, "158.0.8127.37", &format!("mem-{os}-{seed}"));
                let mem = f(&fp, "/deviceMemory");
                assert!([4.0, 8.0, 16.0, 32.0].contains(&mem), "{os}: deviceMemory {mem}");
                seen_above_8 |= mem > 8.0;
            }
            let a = gen("android", "chrome", "mobile", 158, "158.0.8127.37", &format!("mem-a-{seed}"));
            assert!([4.0, 8.0].contains(&f(&a, "/deviceMemory")));
        }
        assert!(seen_above_8, "desktop profiles must include 16/32 GB machines");
    }

    // ---- fingerprint#19: Android model / GPU / screen tuple ----

    #[test]
    fn android_model_gpu_and_screen_are_one_real_device() {
        let check = |fp: &Value| {
            let model = s(fp, "/device/name");
            let d = ANDROID_DEVICES.iter().find(|d| d.model == model).unwrap_or_else(|| panic!("unknown model {model}"));
            assert_eq!(s(fp, "/webglMeta/renderer"), d.gpu_renderer, "{model}");
            assert_eq!(s(fp, "/webglMeta/vendor"), d.gpu_vendor, "{model}");
            assert_eq!(u(fp, "/screen/width") as u32, d.w, "{model}");
            assert_eq!(u(fp, "/screen/height") as u32, d.h, "{model}");
            assert_eq!(f(fp, "/screen/devicePixelRatio"), d.dpr, "{model}");
            assert_eq!(u(fp, "/hardwareConcurrency") as u32, d.cores, "{model}");
            assert_eq!(s(fp, "/userAgent/metadata/model"), model);
            assert!(s(fp, "/userAgent/full").contains(&format!("; {model})")), "{}", s(fp, "/userAgent/full"));
            assert_eq!(fp["screen"]["hasScreenDetails"], false, "no Window Management API on Android");
            assert_eq!(s(fp, "/os/platform"), "Linux armv8l");
            assert_eq!(s(fp, "/os/osCpu"), "Linux armv8l");
        };
        for seed in 0..60 {
            check(&gen("android", "chrome", "mobile", 158, "158.0.8127.37", &format!("and-{seed}")));
        }
        for fp in search_impl(None, Some("mobile"), Some("android"), None, None, 30, 158, "158.0.8127.37", TEST_SALT) {
            check(&fp);
        }
        for seed in 0..10 {
            let fp = gen_gpu("android", "chrome", "Google Inc. (Qualcomm)", "ANGLE (Qualcomm, Adreno (TM) 750, OpenGL ES 3.2)", &format!("a750-{seed}"));
            check(&fp);
            assert_eq!(s(&fp, "/device/name"), "SM-S928B");
        }
        // An unknown forced GPU still yields one coherent catalog device (never a mixed tuple).
        check(&gen_gpu("android", "chrome", "Google Inc. (ARM)", "ANGLE (ARM, Mali-G57 MC2, OpenGL ES 3.2)", "odd"));
    }

    #[test]
    fn pc_gpu_class_drives_cores_memory_and_form_factor() {
        assert_eq!(pc_gpu_class("ANGLE (Intel, Intel(R) UHD Graphics 600 Direct3D11 vs_5_0 ps_5_0, D3D11)").0, PcClass::IgpuAtom);
        assert_eq!(pc_gpu_class("ANGLE (Intel, Intel(R) HD Graphics 400 (0x000022B1) Direct3D11 vs_5_0 ps_5_0, D3D11)").0, PcClass::IgpuAtom);
        assert_ne!(pc_gpu_class("ANGLE (Intel, Intel(R) HD Graphics 4000 Direct3D11 vs_5_0 ps_5_0, D3D11)").0, PcClass::IgpuAtom);
        assert_ne!(pc_gpu_class("ANGLE (Intel, Intel(R) HD Graphics 5000 Direct3D11 vs_5_0 ps_5_0, D3D11)").0, PcClass::IgpuAtom);
        assert!(pc_gpu_class("ANGLE (NVIDIA, NVIDIA Quadro M1000M Direct3D11 vs_5_0 ps_5_0, D3D11)").1 >= 0.9);
        assert!(pc_gpu_class("ANGLE (NVIDIA, NVIDIA GeForce 940M Direct3D11 vs_5_0 ps_5_0, D3D11)").1 >= 0.9);
        assert!(pc_gpu_class("ANGLE (AMD, AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 17.0.6), OpenGL 4.6)").1 < 0.5);
        assert_eq!(pc_gpu_class("ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)").0, PcClass::HighEnd);
        for seed in 0..30 {
            let atom = gen_gpu("windows", "chrome", "Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 600 Direct3D11 vs_5_0 ps_5_0, D3D11)", &format!("atom-{seed}"));
            assert!(matches!(u(&atom, "/hardwareConcurrency"), 2 | 4));
            assert!([4.0, 8.0].contains(&f(&atom, "/deviceMemory")));
            let big = gen_gpu("windows", "chrome", "Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)", &format!("big-{seed}"));
            assert!(u(&big, "/hardwareConcurrency") >= 12);
            assert!(f(&big, "/deviceMemory") >= 16.0);
        }
    }

    // ---- fingerprint#20: screen distribution & availHeight ----

    #[test]
    fn desktop_avail_height_reserves_taskbar_dock_or_panel() {
        let mut common = std::collections::HashMap::new();
        for seed in 0..300 {
            let fp = gen("windows", "chrome", "desktop", 158, "158.0.8127.37", &format!("scr-{seed}"));
            let (w, h, aw, ah) = (u(&fp, "/screen/width"), u(&fp, "/screen/height"), u(&fp, "/screen/availWidth"), u(&fp, "/screen/availHeight"));
            let win_major: u32 = s(&fp, "/os/version").split('.').next().unwrap().parse().unwrap();
            assert_eq!(h - ah, if win_major >= 13 { 48 } else { 40 }, "taskbar height");
            assert_eq!(aw, w);
            *common.entry((w, h)).or_insert(0u32) += 1;
        }
        let top = common.iter().max_by_key(|(_, c)| **c).map(|(k, _)| *k).unwrap();
        assert!(top == (1920, 1080) || top == (1536, 864), "most common Windows screen: {top:?}");
        assert!(common.contains_key(&(1536, 864)) && common.contains_key(&(2560, 1440)));
        for seed in 0..60 {
            let mac = gen("macos", "chrome", "desktop", 158, "158.0.8127.37", &format!("scr-mac-{seed}"));
            let gap = u(&mac, "/screen/height") - u(&mac, "/screen/availHeight");
            assert!((25..=38 + 76).contains(&gap), "menu bar + dock: {gap}");
            let lin = gen("linux", "chrome", "desktop", 158, "158.0.8127.37", &format!("scr-lin-{seed}"));
            let gap = u(&lin, "/screen/height") - u(&lin, "/screen/availHeight");
            assert!([28, 32, 40, 44].contains(&gap), "linux panel: {gap}");
            let and = gen("android", "chrome", "mobile", 158, "158.0.8127.37", &format!("scr-and-{seed}"));
            assert_eq!(u(&and, "/screen/height"), u(&and, "/screen/availHeight"));
        }
    }

    // ---- fingerprint#21: CriOS, Linux Firefox renderer, macOS fonts ----

    #[test]
    fn crios_full_version_firefox_buckets_and_mac_fonts() {
        let c = gen("ios", "chrome", "mobile", 158, "158.0.8127.37", "crios");
        assert!(s(&c, "/userAgent/full").contains("CriOS/158.0.8127.37 Mobile/15E148 Safari/604.1"));
        assert!(s(&c, "/userAgent/reduced").contains("CriOS/158.0.8127.37"), "CriOS is never reduced");
        let c0 = gen("ios", "chrome", "mobile", 158, "158.0.0.0", "crios0");
        assert!(s(&c0, "/userAgent/full").contains("CriOS/158.0.8127."), "{}", s(&c0, "/userAgent/full"));
        assert!(!s(&c0, "/userAgent/full").contains("CriOS/158.0.0.0"));

        for (_, r, _) in curated_firefox_gpu_pool("linux") {
            assert!(r.ends_with(", or similar"), "{r}");
        }
        assert!(curated_firefox_gpu_pool("linux").iter().any(|(_, r, _)| *r == "NVIDIA GeForce GTX 980/PCIe/SSE2, or similar"));
        for os in ["windows", "macos", "linux"] {
            for seed in 0..20 {
                let fp = gen(os, "firefox", "desktop", 158, "158.0", &format!("ff-{os}-{seed}"));
                assert!(s(&fp, "/webglMeta/renderer").ends_with(", or similar"), "{}", s(&fp, "/webglMeta/renderer"));
            }
        }

        const HIDDEN: &[&str] = &["San Francisco", "SF Pro", "SF Pro Display", "SF Pro Text", "SF Mono", "New York"];
        let saf_a = gen("macos", "safari", "desktop", 27, "27.0.1", "fonts-a");
        let saf_b = gen("macos", "safari", "desktop", 27, "27.0.1", "fonts-b");
        assert_eq!(saf_a["fonts"], saf_b["fonts"], "a stock Mac exposes one fixed font set to Safari");
        for seed in 0..20 {
            let fp = gen("macos", "chrome", "desktop", 158, "158.0.8127.37", &format!("fonts-{seed}"));
            let fonts: Vec<&str> = fp["fonts"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            for hidden in HIDDEN {
                assert!(!fonts.contains(hidden), "{hidden} is not web-exposed");
            }
            for stock in STOCK_SUPPLEMENTAL_FONTS_MACOS.iter().chain(CORE_FONTS_MACOS) {
                assert!(fonts.contains(stock), "stock font {stock} missing");
            }
        }
        let saf_fonts = serde_json::to_string(&saf_a["fonts"]).unwrap();
        for user_font in USER_FONTS_MACOS {
            assert!(!saf_fonts.contains(&format!("\"{user_font}\"")), "Safari never exposes user fonts");
        }
    }
}

/// Integration (v2.1.2): the runtime's deviceMemory clamp shares the generator's Chromium rounding.
#[cfg(test)]
mod integration_fix_tests {
    use super::*;

    #[test]
    fn approx_device_memory_matches_chromium_buckets() {
        for v in [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0] {
            assert_eq!(approx_device_memory_gb(v, 32.0), v, "generator bucket {v} passes through");
        }
        assert_eq!(approx_device_memory_gb(12.0, 32.0), 8.0, "tie goes down");
        assert_eq!(approx_device_memory_gb(13.0, 32.0), 16.0);
        assert_eq!(approx_device_memory_gb(6.0, 32.0), 4.0);
        assert_eq!(approx_device_memory_gb(31.7, 32.0), 32.0, "a 32 GB host reports 32 in Chrome 158");
        assert_eq!(approx_device_memory_gb(128.0, 32.0), 32.0);
        assert_eq!(approx_device_memory_gb(16.0, 8.0), 8.0, "mobile cap");
        assert_eq!(approx_device_memory_gb(0.01, 32.0), 0.25);
        assert_eq!(approx_device_memory_gb(f64::INFINITY, 32.0), 8.0);
        assert_eq!(approx_device_memory_gb(0.0, 4.0), 4.0, "fallback 8 is clamped to the cap");
    }
}

/// Round 2 (fingerprint#11 leftover): every GPU the generator can emit for a known vendor gets the Dawn
/// architecture of its real generation, never `""`; iPhones always report 4 logical cores.
#[cfg(test)]
mod webgpu_arch_sweep_tests {
    use super::*;

    /// Ground truth `(model, Dawn architecture)` for every GPU model of the `c.db` Windows catalogue that the
    /// generator accepts, the curated pools, the Android device table and some extra known parts. Model =
    /// the renderer string without `ANGLE (<vendor>, ` and the backend suffix (see [`model_of`]).
    const EXPECTED: &[(&str, &str)] = &[
        // AMD (c.db Windows rows).
        ("AMD FirePro W4300", "gcn-2"),
        ("AMD Radeon R5 430", "gcn-1"),
        ("AMD Radeon R7 350 Series", "gcn-1"),
        ("AMD Radeon(TM) 530", "gcn-3"),
        ("AMD Radeon(TM) R2 Graphics", "gcn-2"),
        ("AMD Radeon(TM) R6 Graphics", "gcn-3"),
        ("AMD Radeon (TM) R7 360 Series", "gcn-2"),
        ("AMD Radeon (TM) R9 200 Series", "gcn-2"),
        ("AMD Radeon R9 200 Series", "gcn-2"),
        ("AMD Radeon (TM) R9 380 Series", "gcn-3"),
        ("AMD Radeon R5 Graphics", "gcn-3"),
        ("AMD Radeon R7 Graphics + R7 200 Dual Graphics", "gcn-2"),
        ("AMD Radeon R7 Graphics", "gcn-3"),
        ("AMD Radeon(TM) R4 Graphics", "gcn-3"),
        ("AMD Radeon(TM) R7 Graphics", "gcn-3"),
        ("AMD Radeon (TM) RX 580", "gcn-4"),
        ("AMD Radeon(TM) RX 560 Series", "gcn-4"),
        ("Radeon (TM) RX 470 Graphics", "gcn-4"),
        ("Radeon (TM) RX 480 Graphics", "gcn-4"),
        ("Radeon (TM) RX 570 Graphics", "gcn-4"),
        ("Radeon RX 560 Series", "gcn-4"),
        ("Radeon RX 570 Series", "gcn-4"),
        ("Radeon RX 580 Series", "gcn-4"),
        ("Radeon RX 590 Series", "gcn-4"),
        ("Radeon RX550/550 Series", "gcn-4"),
        ("Radeon(TM) RX 460 Graphics", "gcn-4"),
        ("Radeon(TM) RX 550", "gcn-4"),
        ("Radeon(TM) RX 560 Graphics", "gcn-4"),
        ("AMD Radeon RX Vega 8 Graphics", "gcn-5"),
        ("AMD Radeon(TM) RX Vega 10 Graphics", "gcn-5"),
        ("AMD Radeon(TM) RX Vega 11 Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 11 Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 3 Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 3 Mobile Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 6 Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 8 Graphics", "gcn-5"),
        ("AMD Radeon(TM) Vega 8 Mobile Graphics", "gcn-5"),
        ("Radeon RX Vega", "gcn-5"),
        ("AMD Radeon RX 5500", "rdna-1"),
        ("AMD Radeon RX 5600 XT", "rdna-1"),
        ("AMD Radeon RX 5700 XT", "rdna-1"),
        ("Radeon RX 5500 XT", "rdna-1"),
        ("AMD Radeon RX 6500 XT", "rdna-2"),
        ("AMD Radeon RX 6600", "rdna-2"),
        ("AMD Radeon RX 6600 XT", "rdna-2"),
        ("AMD Radeon RX 6700 XT", "rdna-2"),
        // AMD (curated Linux / macOS pools and other known parts).
        ("AMD Radeon RX 7800 XT", "rdna-3"),
        ("AMD Radeon 780M", "rdna-3"),
        ("AMD Radeon Pro 5500M", "rdna-1"),
        ("Radeon R9 200 Series", "gcn-2"),
        ("AMD Radeon R7 240", "gcn-1"),
        ("AMD Radeon R7 200 Series", "gcn-1"),
        ("AMD Radeon(TM) R5 340X", "gcn-1"),
        ("AMD Radeon(TM) R3 Graphics", "gcn-3"),
        ("AMD Radeon 520", "gcn-1"),
        ("AMD Radeon 540X", "gcn-4"),
        ("AMD Radeon 610M", "rdna-2"),
        ("AMD Radeon RX 640", "gcn-4"),
        ("AMD FirePro W7100", "gcn-3"),
        ("AMD Radeon PRO W7900", "rdna-3"),
        ("AMD Radeon Pro WX 3100", "gcn-4"),
        ("AMD Radeon HD 8400 / R3 Series", "gcn-2"),
        ("AMD Radeon HD 7700 Series", "gcn-1"),
        ("AMD Radeon HD 7500M/7600M Series", "terascale-2"),
        ("AMD Radeon RX 9070 XT", "rdna-4"),
        // Intel.
        ("Intel(R) Iris(R) Plus Graphics", "gen-11"),
        ("Intel(R) Iris(R) Xe Graphics", "gen-12lp"),
        ("Intel(R) UHD Graphics 730", "gen-12lp"),
        ("Intel(R) UHD Graphics 750", "gen-12lp"),
        ("Intel(R) UHD Graphics 770", "gen-12lp"),
        ("Intel(R) Iris(TM) Pro Graphics 5200", "gen-7"),
        ("Intel(R) HD Graphics", "gen-8"),
        ("Intel(R) HD Graphics Family", "gen-8"),
        ("Intel(R) HD Graphics 5300", "gen-8"),
        ("Intel(R) HD Graphics 5500", "gen-8"),
        ("Intel(R) HD Graphics 6000", "gen-8"),
        ("Intel(R) Iris(TM) Graphics 6100", "gen-8"),
        ("Intel(R) HD Graphics 400", "gen-8"),
        ("Intel(R) HD Graphics 500", "gen-9"),
        ("Intel(R) HD Graphics 505", "gen-9"),
        ("Intel(R) HD Graphics 510", "gen-9"),
        ("Intel(R) HD Graphics 515", "gen-9"),
        ("Intel(R) HD Graphics 520", "gen-9"),
        ("Intel(R) HD Graphics 530", "gen-9"),
        ("Intel(R) HD Graphics 610", "gen-9"),
        ("Intel(R) HD Graphics 620", "gen-9"),
        ("Intel(R) HD Graphics 630", "gen-9"),
        ("Intel(R) HD Graphics P530", "gen-9"),
        ("Intel(R) Iris(R) Graphics 540", "gen-9"),
        ("Intel(R) Iris(R) Plus Graphics 650", "gen-9"),
        ("Intel(R) Iris(R) Plus Graphics 655", "gen-9"),
        ("Intel(R) UHD Graphics 600", "gen-9"),
        ("Intel(R) UHD Graphics 605", "gen-9"),
        ("Intel(R) UHD Graphics 610", "gen-9"),
        ("Intel(R) UHD Graphics 615", "gen-9"),
        ("Intel(R) UHD Graphics 620", "gen-9"),
        ("Intel(R) UHD Graphics 630", "gen-9"),
        // NVIDIA.
        ("NVIDIA Quadro 500M", "fermi"),
        ("NVIDIA GeForce GTX 760", "kepler"),
        ("NVIDIA GeForce GTX 760 (192-bit)", "kepler"),
        ("NVIDIA GeForce GTX 780", "kepler"),
        ("NVIDIA GeForce GTX 750", "maxwell"),
        ("NVIDIA GeForce GTX 750 Ti", "maxwell"),
        ("NVIDIA GeForce GTX 950", "maxwell"),
        ("NVIDIA GeForce GTX 950M", "maxwell"),
        ("NVIDIA GeForce GTX 960", "maxwell"),
        ("NVIDIA GeForce GTX 970", "maxwell"),
        ("NVIDIA GeForce GTX 970M", "maxwell"),
        ("NVIDIA GeForce GTX 980", "maxwell"),
        ("NVIDIA GeForce GTX 980M", "maxwell"),
        ("NVIDIA GeForce GTX TITAN X", "maxwell"),
        ("NVIDIA Quadro M1000M", "maxwell"),
        ("NVIDIA Quadro M4000M", "maxwell"),
        ("NVIDIA GeForce 840M", "maxwell"),
        ("NVIDIA GeForce GT 1030", "pascal"),
        ("NVIDIA GeForce GTX 1050", "pascal"),
        ("NVIDIA GeForce GTX 1050 Ti", "pascal"),
        ("NVIDIA GeForce GTX 1060", "pascal"),
        ("NVIDIA GeForce GTX 1060 3GB", "pascal"),
        ("NVIDIA GeForce GTX 1060 6GB", "pascal"),
        ("NVIDIA GeForce GTX 1060 with Max-Q Design", "pascal"),
        ("NVIDIA GeForce GTX 1070", "pascal"),
        ("NVIDIA GeForce GTX 1070 Ti", "pascal"),
        ("NVIDIA GeForce GTX 1080", "pascal"),
        ("NVIDIA GeForce GTX 1080 Ti", "pascal"),
        ("NVIDIA Quadro P2000", "pascal"),
        ("NVIDIA Quadro P2200", "pascal"),
        ("NVIDIA Quadro P400", "pascal"),
        ("NVIDIA Quadro P4000", "pascal"),
        ("NVIDIA Quadro P620", "pascal"),
        ("NVIDIA TITAN X (Pascal)", "pascal"),
        ("NVIDIA TITAN V", "volta"),
        ("NVIDIA GeForce GTX 1650", "turing"),
        ("NVIDIA GeForce GTX 1650 SUPER", "turing"),
        ("NVIDIA GeForce GTX 1650 Ti", "turing"),
        ("NVIDIA GeForce GTX 1660", "turing"),
        ("NVIDIA GeForce GTX 1660 SUPER", "turing"),
        ("NVIDIA GeForce GTX 1660 Ti", "turing"),
        ("NVIDIA GeForce RTX 2060", "turing"),
        ("NVIDIA GeForce RTX 2060 SUPER", "turing"),
        ("NVIDIA GeForce RTX 2070", "turing"),
        ("NVIDIA GeForce RTX 2070 SUPER", "turing"),
        ("NVIDIA GeForce RTX 2070 Super", "turing"),
        ("NVIDIA GeForce RTX 2070 with Max-Q Design", "turing"),
        ("NVIDIA GeForce RTX 2080", "turing"),
        ("NVIDIA GeForce RTX 2080 SUPER", "turing"),
        ("NVIDIA GeForce RTX 3050", "ampere"),
        ("NVIDIA GeForce RTX 3050 Laptop GPU", "ampere"),
        ("NVIDIA GeForce RTX 3050 Ti Laptop GPU", "ampere"),
        ("NVIDIA GeForce RTX 3060", "ampere"),
        ("NVIDIA GeForce RTX 3060 Laptop GPU", "ampere"),
        ("NVIDIA GeForce RTX 3060 Ti", "ampere"),
        ("NVIDIA GeForce RTX 3070", "ampere"),
        ("NVIDIA GeForce RTX 3070 Ti", "ampere"),
        ("NVIDIA GeForce RTX 3080", "ampere"),
        ("NVIDIA GeForce RTX 3090", "ampere"),
        ("NVIDIA GeForce RTX 4060", "lovelace"),
        ("NVIDIA GeForce RTX 4070", "lovelace"),
        // Apple / mobile.
        ("Apple GPU", "metal-3"),
        ("Apple M1", "metal-3"),
        ("Apple M3 Max", "metal-3"),
        ("Adreno (TM) 740", "adreno-7xx"),
        ("Adreno (TM) 750", "adreno-7xx"),
        ("Adreno (TM) 830", "adreno-8xx"),
        ("Mali-G68", "valhall"),
        ("Mali-G710", "valhall"),
        ("Mali-G715", "valhall"),
    ];

    /// Generic names Dawn resolves per device id: any of these real families is acceptable.
    const GENERIC: &[(&str, &[&str])] = &[
        ("AMD Radeon(TM) Graphics", &["gcn-5", "rdna-2", "rdna-3"]),
        ("AMD Radeon Graphics", &["gcn-5", "rdna-2", "rdna-3"]),
        ("Intel(R) UHD Graphics", &["gen-9", "gen-11", "gen-12lp"]),
    ];

    /// Vendors whose GPUs always have a known Dawn architecture.
    const KNOWN_VENDORS: &[&str] = &["nvidia", "amd", "intel", "apple", "qualcomm", "arm", "img-tec", "samsung"];

    fn model_of(renderer: &str) -> String {
        let r = renderer.trim();
        let mut s = match r.strip_prefix("ANGLE (") {
            // Drop the vendor field ("AMD, ", "Intel, ", "ATI Technologies Inc., "), when present.
            Some(rest) if rest.contains(", ") && !rest.starts_with("Radeon") => &rest[rest.find(", ").unwrap() + 2..],
            Some(rest) => rest,
            None => r,
        };
        for cut in [" Direct3D", " (0x", ", OpenGL", "/PCIe", " OpenGL Engine", "), or similar", ", or similar", " (radeonsi"] {
            if let Some(i) = s.find(cut) {
                s = &s[..i];
            }
        }
        let mut m = s.trim().to_string();
        if let Some(rest) = m.strip_prefix("Mesa ") {
            m = rest.split(" (").next().unwrap_or(rest).trim().to_string();
        }
        m
    }

    /// `Some(allowed architectures)` for a model the ground-truth tables know.
    fn expected_for(model: &str) -> Option<Vec<&'static str>> {
        if let Some((_, a)) = EXPECTED.iter().find(|(m, _)| *m == model) {
            return Some(vec![*a]);
        }
        // Every Apple GPU (M1 ... M4 families, "Apple GPU") is reported by the Metal backend as metal-3.
        if model.starts_with("Apple ") {
            return Some(vec!["metal-3"]);
        }
        GENERIC.iter().find(|(m, _)| *m == model).map(|(_, a)| a.to_vec())
    }

    fn check(fp_or_gpu: (&str, &str), arch: &str, vendor: &str, unknown: &mut Vec<String>) {
        let (v, r) = fp_or_gpu;
        assert!(
            super::audit_fix_tests::DAWN_ARCHS.contains(&arch),
            "{v} | {r}: '{arch}' is not an architecture Dawn reports"
        );
        if KNOWN_VENDORS.contains(&vendor) {
            assert!(!arch.is_empty(), "{v} | {r}: known vendor '{vendor}' must never get an empty architecture");
        }
        let model = model_of(r);
        match expected_for(&model) {
            Some(allowed) => assert!(
                allowed.contains(&arch),
                "{v} | {r} (model '{model}'): got '{arch}', expected one of {allowed:?}"
            ),
            None => unknown.push(model),
        }
        // A PCI id and the model name must never disagree about the generation.
        if let Some(id) = explicit_pci_id(r) {
            let text = format!("{v} {r}").to_ascii_lowercase();
            let pair = match vendor {
                "amd" => (amd_arch_from_pci(id), amd_arch_from_name(&text)),
                "intel" => (intel_arch_from_pci(id), intel_arch_from_name(&text)),
                "nvidia" => (nvidia_arch_from_pci(id), nvidia_arch_from_name(&text)),
                _ => (None, None),
            };
            if let (Some(by_pci), Some(by_name)) = pair {
                assert_eq!(by_pci, by_name, "{r}: PCI id and model name disagree");
            }
        }
    }

    fn c_db_for_tests() -> Option<std::path::PathBuf> {
        let candidates = [
            std::env::var_os("KAMELEO_TEST_C_DB").map(std::path::PathBuf::from),
            Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../c.db")),
        ];
        candidates.into_iter().flatten().find(|p| p.is_file())
    }

    #[test]
    fn previously_empty_amd_and_nvidia_names_get_their_generation() {
        let amd = |r: &str| infer_webgpu_vendor_arch("Google Inc. (AMD)", r);
        for (model, arch) in [
            ("AMD Radeon R7 350 Series", "gcn-1"),
            ("AMD Radeon R5 430", "gcn-1"),
            ("AMD Radeon(TM) R2 Graphics", "gcn-2"),
            ("AMD Radeon(TM) R6 Graphics", "gcn-3"),
            ("AMD FirePro W4300", "gcn-2"),
            ("AMD Radeon(TM) 530", "gcn-3"),
        ] {
            let r = format!("ANGLE (AMD, {model} Direct3D11 vs_5_0 ps_5_0, D3D11)");
            assert_eq!(amd(&r), ("amd", arch), "{model}");
        }
        assert_eq!(
            infer_webgpu_vendor_arch("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA Quadro 500M Direct3D11 vs_5_0 ps_5_0, D3D11)"),
            ("nvidia", "fermi")
        );
        // Rule-order traps: FirePro W7100 is not a Radeon PRO W7000 (RDNA 3), RX 640 is not an RX 6000.
        assert_eq!(amd("ANGLE (AMD, AMD FirePro W7100 Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-3");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon RX 640 Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-4");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon PRO W7900 Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "rdna-3");
        // Kaveri / Godavari Dual Graphics: the APU decides (GCN 2), not the generic "R7 Graphics" rule.
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R7 Graphics + R7 200 Dual Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-2");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R5 Graphics + R7 200 Dual Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-2");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R7 Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-3");
        // Dawn's AMD APU PCI families: Kaveri / Godavari 0x13xx, Kabini 0x983x, Mullins 0x985x (GCN 2),
        // Carrizo / Bristol Ridge 0x987x, Stoney 0x98Ex (GCN 3). An explicit id wins over the ambiguous name.
        for (id, arch) in [
            (0x1304u32, "gcn-2"),
            (0x130F, "gcn-2"),
            (0x1313, "gcn-2"),
            (0x9830, "gcn-2"),
            (0x983D, "gcn-2"),
            (0x9851, "gcn-2"),
            (0x9874, "gcn-3"),
            (0x98E4, "gcn-3"),
        ] {
            assert_eq!(amd_arch_from_pci(id), Some(arch), "{id:#06x}");
        }
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R7 Graphics (0x00001313) Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-2");
        assert_eq!(amd("ANGLE (AMD, AMD Radeon R7 Graphics (0x00009874) Direct3D11 vs_5_0 ps_5_0, D3D11)").1, "gcn-3");
    }

    #[test]
    fn ground_truth_table_matches_the_mapper() {
        let mut unknown = Vec::new();
        for model in EXPECTED.iter().map(|(m, _)| *m).chain(GENERIC.iter().map(|(m, _)| *m)) {
            let vendor_field = if model.contains("NVIDIA") {
                "NVIDIA"
            } else if model.contains("Intel") {
                "Intel"
            } else if model.contains("Adreno") {
                "Qualcomm"
            } else if model.contains("Mali") {
                "ARM"
            } else if model.contains("Apple") {
                "Apple"
            } else {
                "AMD"
            };
            let r = format!("ANGLE ({vendor_field}, {model} Direct3D11 vs_5_0 ps_5_0, D3D11)");
            let v = format!("Google Inc. ({vendor_field})");
            assert_eq!(model_of(&r), model);
            let (vendor, arch) = infer_webgpu_vendor_arch(&v, &r);
            check((&v, &r), arch, vendor, &mut unknown);
        }
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    /// Thousands of generated fingerprints (every OS / browser, curated pools, Android devices, Safari) plus,
    /// when a real `c.db` is available (`KAMELEO_TEST_C_DB` or `<repo>/c.db`), random catalogue picks and
    /// every catalogue GPU the generator accepts.
    #[test]
    fn generated_fingerprints_never_get_an_empty_or_wrong_generation_architecture() {
        let cdb = c_db_for_tests();
        let combos: &[(&str, &str, &str)] = &[
            ("windows", "chrome", "desktop"),
            ("windows", "edge", "desktop"),
            ("windows", "firefox", "desktop"),
            ("macos", "chrome", "desktop"),
            ("macos", "edge", "desktop"),
            ("macos", "safari", "desktop"),
            ("macos", "firefox", "desktop"),
            ("linux", "chrome", "desktop"),
            ("linux", "firefox", "desktop"),
            ("android", "chrome", "mobile"),
            ("android", "edge", "mobile"),
            ("ios", "safari", "mobile"),
            ("ios", "chrome", "mobile"),
            ("ios", "edge", "mobile"),
        ];
        let mut unknown = Vec::new();
        let mut checked = 0usize;
        let mut iphones = 0usize;
        for &(os, browser, device) in combos {
            for i in 0..200 {
                let fp = generate_fingerprint_impl(
                    cdb.as_deref(),
                    GenerateFpParams {
                        device_type: device.into(),
                        os_family: os.into(),
                        browser_product: browser.into(),
                        major_version: if browser == "safari" { 18 } else { 158 },
                        full_version: if browser == "safari" { "18.6".into() } else { "158.0.8127.37".into() },
                        seed: Some(format!("arch-sweep|{os}|{browser}|{i}")),
                        ..Default::default()
                    },
                    None,
                    0x5EED,
                );
                let v = fp.pointer("/webglMeta/vendor").and_then(Value::as_str).unwrap_or("");
                let r = fp.pointer("/webglMeta/renderer").and_then(Value::as_str).unwrap_or("");
                let vendor = fp.pointer("/webGPUAdapterInfo/vendor").and_then(Value::as_str).unwrap_or("");
                let arch = fp.pointer("/webGPUAdapterInfo/architecture").and_then(Value::as_str).unwrap_or("");
                // Firefox's sanitized "..., or similar" buckets are not Dawn adapters; only the vendor/arch pairing
                // rules apply to them.
                if browser != "firefox" {
                    check((v, r), arch, vendor, &mut unknown);
                } else if KNOWN_VENDORS.contains(&vendor) {
                    assert!(!arch.is_empty(), "{v} | {r}");
                }
                if os == "ios" {
                    assert!(is_iphone_fingerprint(&fp), "{fp}");
                    assert_eq!(fp["hardwareConcurrency"], json!(IPHONE_HARDWARE_CONCURRENCY), "iPhone {browser} seed {i}");
                    iphones += 1;
                }
                checked += 1;
            }
        }
        assert!(checked >= 2800 && iphones == 600, "{checked} / {iphones}");

        // Every catalogue GPU the Windows generator / search can emit (forced through the generator).
        if let Some(p) = cdb.as_deref() {
            let catalog = load_visitor_catalog(p);
            let accepted: Vec<&VisitorEntry> = catalog
                .iter()
                .filter(|e| e.os_family == "windows" && is_os_coherent_gpu("windows", &e.gpu_vendor, &e.gpu_renderer))
                .collect();
            assert!(accepted.len() > 50, "c.db at {} looks empty", p.display());
            for (i, e) in accepted.iter().enumerate() {
                for browser in ["chrome", "edge"] {
                    let fp = generate_fingerprint_impl(
                        None,
                        GenerateFpParams {
                            browser_product: browser.into(),
                            seed: Some(format!("catalog|{i}|{browser}")),
                            ..Default::default()
                        },
                        Some((e.gpu_vendor.as_str(), e.gpu_renderer.as_str())),
                        0x5EED,
                    );
                    let vendor = fp.pointer("/webGPUAdapterInfo/vendor").and_then(Value::as_str).unwrap_or("");
                    let arch = fp.pointer("/webGPUAdapterInfo/architecture").and_then(Value::as_str).unwrap_or("");
                    check((&e.gpu_vendor, &e.gpu_renderer), arch, vendor, &mut unknown);
                }
            }
            // The search API (c.db candidates + curated pools) as well.
            for fp in search_impl(Some(p), None, Some("windows"), None, None, 400, 158, "158.0.8127.37", 0x5EED) {
                let v = fp.pointer("/webglMeta/vendor").and_then(Value::as_str).unwrap_or("");
                let r = fp.pointer("/webglMeta/renderer").and_then(Value::as_str).unwrap_or("");
                let vendor = fp.pointer("/webGPUAdapterInfo/vendor").and_then(Value::as_str).unwrap_or("");
                let arch = fp.pointer("/webGPUAdapterInfo/architecture").and_then(Value::as_str).unwrap_or("");
                check((v, r), arch, vendor, &mut unknown);
            }
            // Ground truth must cover the whole catalogue the generator uses.
            unknown.sort();
            unknown.dedup();
            assert!(unknown.is_empty(), "catalogue models missing from the ground-truth table: {unknown:?}");
        } else {
            eprintln!("c.db not found (set KAMELEO_TEST_C_DB): swept the curated pools only");
        }
    }

    #[test]
    fn iphone_hardware_concurrency_is_always_four() {
        assert_eq!(webkit_hardware_concurrency_for_device(true, 16), 4);
        assert_eq!(webkit_hardware_concurrency_for_device(true, 2), 4);
        assert_eq!(webkit_hardware_concurrency_for_device(false, 16), 8);
        assert_eq!(webkit_hardware_concurrency_for_device(false, 6), 4);
        let ipad = json!({"os": {"platform": "MacIntel"}, "device": {"name": "iPad"}, "userAgent": {"full": "Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X)"}});
        assert!(!is_iphone_fingerprint(&ipad));
        let by_ua = json!({"userAgent": {"full": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X)"}});
        assert!(is_iphone_fingerprint(&by_ua));
    }
}
